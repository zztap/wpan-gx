import { describe, expect, test } from "bun:test";
import {
  buildCompleteMultipartXml,
  isAlreadyCompletedUpload,
  normalizeEtag,
  s3ErrorCode,
  xmlParts,
  xmlUnescape,
} from "../src/s3-xml.ts";

describe("xmlUnescape", () => {
  test("decodes numeric quote entities used by some S3 ListParts replies", () => {
    expect(xmlUnescape("&#34;abc&#34;")).toBe('"abc"');
    expect(xmlUnescape("&#x22;abc&#x22;")).toBe('"abc"');
    expect(xmlUnescape("&quot;abc&quot;")).toBe('"abc"');
  });
});

describe("normalizeEtag", () => {
  test("wraps a bare checksum in quotes", () => {
    expect(normalizeEtag("d01556f18fd2b20f2349eae8927f1636")).toBe('"d01556f18fd2b20f2349eae8927f1636"');
  });
  test("keeps an already quoted etag as a single pair of quotes", () => {
    expect(normalizeEtag('"d01556f18fd2b20f2349eae8927f1636"')).toBe('"d01556f18fd2b20f2349eae8927f1636"');
  });
  test("strips a weak validator prefix", () => {
    expect(normalizeEtag('W/"abc"')).toBe('"abc"');
  });
});

describe("xmlParts", () => {
  test("parses AWS-style ListParts XML with quoted ETags", () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<ListPartsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Part>
    <PartNumber>1</PartNumber>
    <ETag>"d01556f18fd2b20f2349eae8927f1636"</ETag>
    <Size>5242880</Size>
  </Part>
  <Part>
    <PartNumber>2</PartNumber>
    <ETag>"3a9273a4f8c5215daa5b46ab88a3ad48"</ETag>
    <Size>1048576</Size>
  </Part>
</ListPartsResult>`;
    expect(xmlParts(xml)).toEqual([
      { part: 1, etag: '"d01556f18fd2b20f2349eae8927f1636"' },
      { part: 2, etag: '"3a9273a4f8c5215daa5b46ab88a3ad48"' },
    ]);
  });

  test("parses ETags escaped as numeric entities (would previously complete with the wrong value)", () => {
    const xml = `<ListPartsResult>
  <Part><PartNumber>1</PartNumber><ETag>&#34;d01556f18fd2b20f2349eae8927f1636&#34;</ETag></Part>
  <Part><PartNumber>2</PartNumber><ETag>&quot;3a9273a4f8c5215daa5b46ab88a3ad48&quot;</ETag></Part>
</ListPartsResult>`;
    const parts = xmlParts(xml);
    expect(parts).toEqual([
      { part: 1, etag: '"d01556f18fd2b20f2349eae8927f1636"' },
      { part: 2, etag: '"3a9273a4f8c5215daa5b46ab88a3ad48"' },
    ]);
    const complete = buildCompleteMultipartXml(parts);
    expect(complete).toContain('<ETag>"d01556f18fd2b20f2349eae8927f1636"</ETag>');
    expect(complete).not.toContain("&quot;");
    expect(complete).not.toContain("&#34;");
  });

  test("parses unquoted ETags from some compatible stores and quotes them for Complete", () => {
    const xml = `<ListPartsResult>
  <Part><PartNumber>1</PartNumber><ETag>93b885adfe0da089cdf634904fd59f71</ETag></Part>
</ListPartsResult>`;
    const parts = xmlParts(xml);
    expect(parts[0]).toEqual({ part: 1, etag: '"93b885adfe0da089cdf634904fd59f71"' });
    expect(buildCompleteMultipartXml(parts)).toContain('<ETag>"93b885adfe0da089cdf634904fd59f71"</ETag>');
  });

  test("ignores Owner blocks and returns parts in document order", () => {
    const xml = `<ListPartsResult>
  <Owner><ID>test1</ID><DisplayName>test1</DisplayName></Owner>
  <Part><PartNumber>3</PartNumber><ETag>"c"</ETag></Part>
  <Part><PartNumber>1</PartNumber><ETag>"a"</ETag></Part>
</ListPartsResult>`;
    expect(xmlParts(xml).map((p) => p.part)).toEqual([3, 1]);
    expect(buildCompleteMultipartXml(xmlParts(xml))).toBe(
      '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"a"</ETag></Part><Part><PartNumber>3</PartNumber><ETag>"c"</ETag></Part></CompleteMultipartUpload>',
    );
  });
});

describe("already-completed MPU errors", () => {
  test("detects NoSuchUpload after a successful merge", () => {
    const xml = `<?xml version="1.0"?><Error><Code>NoSuchUpload</Code><Message>The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.</Message></Error>`;
    expect(s3ErrorCode(xml)).toBe("NoSuchUpload");
    expect(isAlreadyCompletedUpload(404, xml)).toBe(true);
    expect(isAlreadyCompletedUpload(200, "")).toBe(false);
    expect(isAlreadyCompletedUpload(500, "<Error><Code>InternalError</Code></Error>")).toBe(false);
  });
});

describe("resume-after-99% complete decision", () => {
  type State = {
    metaExists: boolean;
    objectExists: boolean;
    listError?: { status: number; xml: string };
    listed: number;
    expected: number;
    completeError?: { status: number; xml: string };
  };

  function decide(s: State): "success" | "need-parts" | "complete-failed" | "not-ready" {
    if (s.metaExists && s.objectExists) return "success";
    if (s.listError) {
      if (s.objectExists && isAlreadyCompletedUpload(s.listError.status, s.listError.xml)) return "success";
      if (s.objectExists) return "success";
      return "not-ready";
    }
    if (s.listed < s.expected) {
      if (s.objectExists) return "success";
      return "need-parts";
    }
    if (s.completeError) {
      if (s.objectExists) return "success";
      return "complete-failed";
    }
    if (s.objectExists) return "success";
    return "not-ready";
  }

  const noSuch = { status: 404, xml: "<Error><Code>NoSuchUpload</Code></Error>" };

  test("first visit: all parts listed, complete works, object appears → success", () => {
    expect(decide({ metaExists: false, objectExists: true, listed: 31, expected: 31 })).toBe("success");
  });

  test("the reported bug: all parts uploaded, complete already succeeded, resume ListParts gets NoSuchUpload", () => {
    expect(decide({ metaExists: false, objectExists: true, listError: noSuch, listed: 0, expected: 31 })).toBe("success");
  });

  test("resume after complete+insert, browser missed the 200", () => {
    expect(decide({ metaExists: true, objectExists: true, listError: noSuch, listed: 0, expected: 31 })).toBe("success");
  });

  test("still missing parts and no object yet → ask to resume parts", () => {
    expect(decide({ metaExists: false, objectExists: false, listed: 30, expected: 31 })).toBe("need-parts");
  });

  test("complete fails and the object is not there → not silently treated as done", () => {
    expect(decide({
      metaExists: false,
      objectExists: false,
      listed: 31,
      expected: 31,
      completeError: { status: 400, xml: "<Error><Code>InvalidPart</Code></Error>" },
    })).toBe("complete-failed");
  });
});
