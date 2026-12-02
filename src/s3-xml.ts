// S3 分片协议用到的 XML / ETag 处理。单独放出来方便单测，不依赖存储桶。

export function xmlUnescape(s: string): string {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(Number(d)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

export function xmlFirst(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "i"));
  return m ? xmlUnescape(m[1]!.trim()) : null;
}

export function xmlEscapeText(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function normalizeEtag(etag: string): string {
  let v = etag.trim();
  if (/^W\//i.test(v)) v = v.slice(2).trim();
  v = v.replace(/^"+|"+$/g, "");
  return `"${v}"`;
}

export function xmlParts(xml: string): { part: number; etag: string }[] {
  const out: { part: number; etag: string }[] = [];
  const re = /<Part>([\s\S]*?)<\/Part>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml))) {
    const block = m[1] || "";
    const part = Number(xmlFirst(block, "PartNumber"));
    const etag = xmlFirst(block, "ETag");
    if (Number.isInteger(part) && part > 0 && etag) out.push({ part, etag: normalizeEtag(etag) });
  }
  return out;
}

export function s3ErrorCode(xml: string): string {
  return (xmlFirst(xml, "Code") || "").trim();
}

export function isAlreadyCompletedUpload(status: number, xml: string): boolean {
  const code = s3ErrorCode(xml).toLowerCase();
  if (code === "nosuchupload" || code === "nosuchkey") return true;
  // 有的兼容实现在分片已合并后仍回 404 / 400，没有标准 Code
  if ((status === 404 || status === 400) && /no such upload|not exist|already (?:been )?complet/i.test(xml)) return true;
  return false;
}

export function buildCompleteMultipartXml(parts: { part: number; etag: string }[]): string {
  const sorted = parts.slice().sort((a, b) => a.part - b.part);
  return (
    "<CompleteMultipartUpload>" +
    sorted
      .map((p) => `<Part><PartNumber>${p.part}</PartNumber><ETag>${xmlEscapeText(normalizeEtag(p.etag))}</ETag></Part>`)
      .join("") +
    "</CompleteMultipartUpload>"
  );
}
