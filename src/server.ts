// 文件分享站 — Prisma Compute 免费档演示项目
// 文件本体存在 Prisma 的 S3 桶存储里，文件名/大小等信息存在 Postgres 里。
// 上传生成分享链接，别人点开就能下载。
import { SQL } from "bun";
import service from "./service.ts";
import { buildCompleteMultipartXml, isAlreadyCompletedUpload, normalizeEtag, s3ErrorCode, xmlFirst, xmlParts } from "./s3-xml.ts";

const { db, store } = service.load();
const sql = new SQL({ url: db.url, max: 1, idleTimeout: 10, prepare: false });
const s3 = new Bun.S3Client({
  endpoint: store.url,
  bucket: store.bucket,
  accessKeyId: store.accessKeyId,
  secretAccessKey: store.secretAccessKey,
});

const MAX_FILE_SIZE = 1024 * 1024 * 1024; // 单个文件上限 1GB（流式传输，不占内存）

await sql`
  CREATE TABLE IF NOT EXISTS file_meta (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    mime TEXT NOT NULL DEFAULT 'application/octet-stream',
    size BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`;
// 分享密码：每个文件单独设，在文件卡片上改。新密码用 argon2id 哈希存储；
// 旧版明文或无盐 SHA256 仍能验证，验证成功后自动升级为哈希，不用手动迁移。
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS password TEXT`;

await sql`
  CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`;
await sql`ALTER TABLE file_meta ADD COLUMN IF NOT EXISTS folder_id TEXT`;
await sql`CREATE INDEX IF NOT EXISTS file_meta_folder_id_idx ON file_meta (folder_id)`;
const fkRows = (await sql`
  SELECT 1 AS ok FROM pg_constraint WHERE conname = 'file_meta_folder_id_fkey'
`) as { ok: number }[];
if (fkRows.length === 0) {
  await sql.unsafe(
    "ALTER TABLE file_meta ADD CONSTRAINT file_meta_folder_id_fkey FOREIGN KEY (folder_id) REFERENCES folders(id) ON DELETE SET NULL",
  );
}
const folderCount = (await sql`SELECT count(*)::int AS n FROM folders`) as { n: number }[];
if ((folderCount[0]?.n ?? 0) === 0) {
  await sql`INSERT INTO folders (id, name) VALUES ('docs', '文档')`;
  await sql`INSERT INTO folders (id, name) VALUES ('video', '视频')`;
  await sql`INSERT INTO folders (id, name) VALUES ('shots', '截图')`;
}

function sha256Hex(s: string): string {
  return new Bun.CryptoHasher("sha256").update(s).digest("hex");
}
function isArgonHash(s: string): boolean {
  return s.startsWith("$argon2");
}
function isLegacySha256(s: string): boolean {
  return /^[a-f0-9]{64}$/.test(s);
}
async function hashSecret(pw: string): Promise<string> {
  return Bun.password.hash(pw, { algorithm: "argon2id" });
}
// 校验密码：新哈希直接验；旧 SHA256 / 明文验过之后建议升级
async function verifySecret(pw: string, stored: string): Promise<{ ok: boolean; upgradeTo?: string }> {
  if (isArgonHash(stored)) return { ok: await Bun.password.verify(pw, stored) };
  if (isLegacySha256(stored)) {
    if (sha256Hex(pw) !== stored) return { ok: false };
    return { ok: true, upgradeTo: await hashSecret(pw) };
  }
  if (pw !== stored) return { ok: false };
  return { ok: true, upgradeTo: await hashSecret(pw) };
}
// 解锁后发给浏览器的通行证：由文件 id + 当前存储值算出，改不了、猜不到
function unlockToken(id: string, pwHash: string): string {
  return sha256Hex(`${id}:${pwHash}`);
}

function isHttps(req: Request): boolean {
  if (new URL(req.url).protocol === "https:") return true;
  const xf = (req.headers.get("x-forwarded-proto") ?? "").split(",")[0]!.trim().toLowerCase();
  return xf === "https";
}
function cookieSuffix(req: Request): string {
  return `HttpOnly; Path=/; SameSite=Lax${isHttps(req) ? "; Secure" : ""}`;
}
function adminCookie(req: Request, token: string, maxAge: number): string {
  return `fs_admin=${token}; ${cookieSuffix(req)}; Max-Age=${maxAge}`;
}
function unlockCookie(req: Request, id: string, token: string): string {
  // 会话 cookie：关掉浏览器或换无痕后需要重新输入文件密码；同一次访问里预览/下载仍可用
  return `fs_unlock_${id}=${token}; ${cookieSuffix(req)}`;
}
function isFileUnlocked(req: Request, id: string, password: string | null): boolean {
  if (!password) return true;
  return parseCookie(req, `fs_unlock_${id}`) === unlockToken(id, password);
}
function passwordedDownloadHeaders(): Record<string, string> {
  return {
    "cache-control": "private, no-store, no-cache, must-revalidate",
    "pragma": "no-cache",
    vary: "Cookie",
  };
}
function parseCookie(req: Request, name: string): string | null {
  const m = (req.headers.get("cookie") ?? "").match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? decodeURIComponent(m[1]!) : null;
}
function requestOrigin(req: Request): string {
  const url = new URL(req.url);
  const proto = ((req.headers.get("x-forwarded-proto") ?? "").split(",")[0]!.trim() || url.protocol.replace(":", "")).toLowerCase();
  const host = ((req.headers.get("x-forwarded-host") ?? req.headers.get("host") ?? "").split(",")[0]!.trim() || url.host);
  return `${proto}://${host}`;
}
function redirectTo(req: Request, path: string): Response {
  return Response.redirect(requestOrigin(req) + path, 303);
}
function originOk(req: Request): boolean {
  const expected = requestOrigin(req);
  const origin = req.headers.get("origin");
  if (origin) return origin === expected;
  const referer = req.headers.get("referer");
  if (!referer) return true; // 没有 Origin/Referer 时改靠 CSRF token
  try { return new URL(referer).origin === expected; } catch { return false; }
}
const csrfForRequest = new WeakMap<Request, { token: string; isNew: boolean }>();
function getCsrfToken(req: Request): { token: string; isNew: boolean } {
  const cached = csrfForRequest.get(req);
  if (cached) return cached;
  const existing = parseCookie(req, "fs_csrf");
  let result: { token: string; isNew: boolean };
  if (existing && /^[a-f0-9]{32}$/.test(existing)) {
    result = { token: existing, isNew: false };
  } else {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    const token = [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
    result = { token, isNew: true };
  }
  csrfForRequest.set(req, result);
  return result;
}
function csrfSetCookie(req: Request, token: string): string {
  return `fs_csrf=${token}; ${cookieSuffix(req)}; Max-Age=604800`;
}
async function csrfOk(req: Request): Promise<boolean> {
  if (!originOk(req)) return false;
  const cookie = parseCookie(req, "fs_csrf");
  if (!cookie) return false;
  if (req.headers.get("x-csrf-token") === cookie) return true;
  const ct = req.headers.get("content-type") ?? "";
  if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
    const form = await req.clone().formData().catch(() => null);
    return String(form?.get("csrf") ?? "") === cookie;
  }
  return false;
}
function htmlPage(req: Request, html: string, status = 200): Response {
  const { token, isNew } = getCsrfToken(req);
  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store, no-cache, must-revalidate",
  });
  if (isNew) headers.append("set-cookie", csrfSetCookie(req, token));
  return new Response(html, { status, headers });
}

// 网站登录密码（可选）：存在数据库里，在首页就能设置/修改，不用改代码。
// 首页、文件列表和分享下载公开；上传、删除、改文件夹和网站设置需要先登录。
await sql`CREATE TABLE IF NOT EXISTS site_config (key TEXT PRIMARY KEY, value TEXT)`;
let adminPwHash: string | null = null;
async function loadAdminPw() {
  const rows = (await sql`SELECT value FROM site_config WHERE key = 'admin_password'`) as { value: string }[];
  adminPwHash = rows.length ? rows[0]!.value : null;
}
await loadAdminPw();
function adminToken(): string {
  return new Bun.CryptoHasher("sha256").update(`admin:${adminPwHash}`).digest("hex");
}
function isAuthed(req: Request): boolean {
  if (!adminPwHash) return false;
  return parseCookie(req, "fs_admin") === adminToken();
}
function canManage(req: Request): boolean {
  return !!adminPwHash && isAuthed(req);
}
function denyManage(asJson = true): Response {
  const msg = adminPwHash ? "需要先登录" : "请先设置管理员密码";
  if (asJson) return Response.json({ error: msg }, { status: 401 });
  return new Response(msg, { status: 401 });
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}
// RFC 5987 filename*：encodeURIComponent 不会编码 '()* ，而这些不属于 attr-char，再转义一次
function encodeFilename(s: string): string {
  return encodeURIComponent(s).replace(/['()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));
}

function fmtSize(n: number): string {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}

// 本站下载字节按北京时间（Asia/Shanghai）自然月累计，不是 Prisma 控制台的出站用量
function shanghaiMonthKey(now = new Date()): string {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit" }).format(now);
}
function downloadBytesKey(now = new Date()): string {
  return "download_bytes_" + shanghaiMonthKey(now);
}
async function addDownloadBytes(n: number): Promise<void> {
  if (!Number.isFinite(n) || n <= 0) return;
  const bytes = Math.floor(n);
  const key = downloadBytesKey();
  try {
    await sql`
      INSERT INTO site_config (key, value) VALUES (${key}, ${String(bytes)})
      ON CONFLICT (key) DO UPDATE SET value = (CAST(site_config.value AS BIGINT) + ${bytes})::text
    `;
  } catch (e) {
    console.error(e);
  }
}
async function monthDownloadBytes(): Promise<number> {
  const rows = (await sql`SELECT value FROM site_config WHERE key = ${downloadBytesKey()}`) as { value: string }[];
  if (!rows.length) return 0;
  const n = Number(rows[0]!.value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function newId(): string {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let id = "";
  const buf = new Uint8Array(10);
  crypto.getRandomValues(buf);
  for (const b of buf) id += chars[b % chars.length];
  return id;
}

// 按扩展名给文件分个类，页面上显示不同颜色的标签
function fileKind(name: string): { kind: string; label: string; cls: string } {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico"].includes(ext)) return { kind: "IMG", label: "图片", cls: "img" };
  if (["mp4", "mov", "mkv", "webm", "avi"].includes(ext)) return { kind: "VID", label: "视频", cls: "vid" };
  if (["mp3", "wav", "flac", "ogg", "m4a"].includes(ext)) return { kind: "AUD", label: "音频", cls: "aud" };
  if (["zip", "rar", "7z", "tar", "gz"].includes(ext)) return { kind: "ZIP", label: "压缩包", cls: "zip" };
  if (["pdf"].includes(ext)) return { kind: "PDF", label: "PDF", cls: "pdf" };
  if (["doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md"].includes(ext)) return { kind: "DOC", label: "文档", cls: "doc" };
  if (["htm", "html"].includes(ext)) return { kind: "WEB", label: "网页", cls: "web" };
  if (["exe", "msi", "dmg", "apk"].includes(ext)) return { kind: "APP", label: "应用", cls: "app" };
  return { kind: "BIN", label: "文件", cls: "gen" };
}

const FOLDER_HINTS: Record<string, string> = { docs: "Doc / PDF", video: "MP4", shots: "HTM / PNG" };

function folderIdByExt(name: string): string | null {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (["doc", "docx", "pdf"].includes(ext)) return "docs";
  if (ext === "mp4") return "video";
  if (["htm", "html", "png"].includes(ext)) return "shots";
  return null;
}

function normalizeFolderName(raw: unknown): string | null {
  const name = typeof raw === "string" ? raw.trim().replace(/\s+/g, " ") : "";
  if (!name || name.length > 40) return null;
  return name;
}

function isFolderId(id: string): boolean {
  return /^[a-zA-Z0-9]{1,32}$/.test(id);
}

async function existingFolderId(id: string | null | undefined): Promise<string | null> {
  if (!id || !isFolderId(id)) return null;
  const rows = (await sql`SELECT id FROM folders WHERE id = ${id}`) as { id: string }[];
  return rows[0]?.id ?? null;
}

async function resolveUploadFolder(requested: unknown, fileName: string): Promise<string | null> {
  const raw = typeof requested === "string" ? requested.trim() : "";
  if (!raw || raw === "auto") return existingFolderId(folderIdByExt(fileName));
  if (raw === "uncat") return null;
  return existingFolderId(raw);
}

type FolderRow = { id: string; name: string; created_at: string };

async function listFolders(): Promise<FolderRow[]> {
  return (await sql`
    SELECT id, name, created_at FROM folders ORDER BY created_at ASC, name ASC
  `) as FolderRow[];
}

const ICON_RENAME = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>`;
const ICON_DELETE = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/></svg>`;

// 全站共用的干净深黑主题：近纯黑背景、中性灰文字/边框、淡蓝强调，不用等宽字体和发光效果
const THEME_CSS = `:root, html[data-theme="dark"] {
  color-scheme: dark;
  --bg: #000000;
  --panel: #0a0a0a;
  --panel-2: #111111;
  --line: #2a2a2a;
  --line-strong: #3d3d3d;
  --text: #ececec;
  --muted: #8a8a8a;
  --faint: #5c5c5c;
  --accent: #8bb4d9;
  --accent-dim: rgba(139, 180, 217, 0.12);
  --danger: #e88a8a;
  --danger-dim: rgba(232, 138, 138, 0.12);
  --selection: #243447;
  --selection-fg: #fff;
  --placeholder: #6a6a6a;
  --btn-hover: #1a1a1a;
  --primary-bg: #f2f2f2;
  --primary-fg: #111;
  --primary-hover: #ffffff;
  --bar-track: #1a1a1a;
  --input-bg: #000;
  --header-fg: #ececec;
  --header-muted: #8a8a8a;
  --switch-bg: #0a0a0a;
  --switch-active-bg: #1a1a1a;
  --switch-active-fg: #ececec;
  --card-shadow: none;
  --card-radius: 10px;
  --tag-radius: 6px;
  --preview-bg: #000;
  --scroll-thumb: #333;
  --scroll-thumb-hover: #4a4a4a;
}
html[data-theme="light"] {
  color-scheme: light;
  --bg: #f2f7f5;
  --panel: #ffffff;
  --panel-2: #eef5f2;
  --line: #d4e2dc;
  --line-strong: #b7cbc3;
  --text: #17302a;
  --muted: #4f6b63;
  --faint: #7e9790;
  --accent: #1f8a75;
  --accent-dim: rgba(31, 138, 117, 0.10);
  --danger: #c45c5c;
  --danger-dim: rgba(196, 92, 92, 0.10);
  --selection: #cfe8e1;
  --selection-fg: #17302a;
  --placeholder: #8aa59d;
  --btn-hover: #e7f1ed;
  --primary-bg: #1f8a75;
  --primary-fg: #fff;
  --primary-hover: #187463;
  --bar-track: #ddeae5;
  --input-bg: #fff;
  --header-gradient: linear-gradient(180deg, #c5e8e0 0%, #d4eef0 52%, #f2f7f5 100%);
  --header-fg: #17302a;
  --header-muted: #4f6b63;
  --switch-bg: rgba(255,255,255,0.78);
  --switch-active-bg: #1f8a75;
  --switch-active-fg: #fff;
  --card-shadow: none;
  --card-radius: 8px;
  --tag-radius: 4px;
  --preview-bg: #e8eeec;
  --scroll-thumb: #c5d4ce;
  --scroll-thumb-hover: #a9bdb6;
  --grid-size: 20px;
  --grid-line: rgba(25, 50, 42, 0.08);
  --grid-dot: rgba(10, 25, 20, 0.22);
  --grid-dot-size: 0.9px;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", sans-serif;
  background-color: var(--bg);
  color: var(--text);
  min-height: 100vh;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
html[data-theme="light"] body {
  background-image:
    radial-gradient(circle, var(--grid-dot) var(--grid-dot-size), transparent calc(var(--grid-dot-size) + 0.4px)),
    linear-gradient(var(--grid-line) 1px, transparent 1px),
    linear-gradient(90deg, var(--grid-line) 1px, transparent 1px);
  background-size: var(--grid-size) var(--grid-size), var(--grid-size) var(--grid-size), var(--grid-size) var(--grid-size);
  background-position:
    calc(var(--grid-size) / 2) calc(var(--grid-size) / 2),
    0 0,
    0 0;
}
::selection { background: var(--selection); color: var(--selection-fg); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
::-webkit-scrollbar { width: 10px; height: 10px; }
::-webkit-scrollbar-track { background: var(--bg); }
::-webkit-scrollbar-thumb { background: var(--scroll-thumb); border-radius: 8px; border: 2px solid var(--bg); }
::-webkit-scrollbar-thumb:hover { background: var(--scroll-thumb-hover); }
input, button, textarea, select { font: inherit; color: inherit; }
input::placeholder { color: var(--placeholder); }
.btn {
  display: inline-flex; align-items: center; justify-content: center;
  border: 1px solid var(--line); background: var(--panel-2); border-radius: 7px;
  padding: 7px 12px; font-size: 13px; cursor: pointer; color: var(--text);
  transition: background .15s, border-color .15s, color .15s;
  text-decoration: none; line-height: 1.3;
}
.btn:hover { border-color: var(--line-strong); background: var(--btn-hover); }
.btn.primary { border-color: transparent; color: var(--primary-fg); background: var(--primary-bg); }
.btn.primary:hover { background: var(--primary-hover); color: var(--primary-fg); }
.btn.danger { color: var(--danger); }
.btn.danger:hover { border-color: var(--danger); background: var(--danger-dim); }
.btn:disabled { opacity: .5; cursor: not-allowed; }
.theme-switch {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 0; border: 0; border-radius: 0; background: transparent; flex-shrink: 0;
}
.theme-switch button {
  border: 1px solid var(--line-strong);
  background: var(--panel);
  color: var(--text);
  padding: 7px 12px;
  border-radius: 12px;
  font-size: 12px;
  font-weight: 600;
  line-height: 1.3;
  cursor: pointer;
  white-space: nowrap;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
}
.theme-switch button:hover { border-color: var(--accent); }
.theme-switch button[aria-checked="true"] {
  background: var(--switch-active-bg);
  color: var(--switch-active-fg);
  border-color: transparent;
  font-weight: 700;
}
.theme-switch .ico,
.theme-switch .ico svg,
.theme-switch svg {
  width: 14px; height: 14px; display: block; flex-shrink: 0;
}
@media (max-width: 640px) {
  .theme-switch { gap: 6px; }
  .theme-switch button {
    padding: 0; width: 40px; height: 40px; min-width: 40px; min-height: 40px;
    border-radius: 12px;
  }
  .theme-switch .lbl { display: none; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition: none !important; }
}
`;


const SHELL_CSS = `body {
  display: flex; align-items: flex-start; justify-content: center;
  padding: 64px 20px 32px; min-height: 100vh;
}
html[data-theme="light"] body::before {
  content: ""; position: fixed; inset: 0 auto auto 0; right: 0; height: 160px;
  background: var(--header-gradient); pointer-events: none; z-index: 0;
}
.page-bar { position: fixed; top: 16px; right: 16px; z-index: 10; }
@media (max-width: 640px) {
  body { padding: 58px 14px 28px; }
  html[data-theme="light"] body::before { height: 120px; }
  .page-bar { top: 10px; right: 10px; }
  .body { padding: 22px 16px 24px; }
}
.win {
  position: relative; z-index: 1;
  width: min(var(--win-w, 440px), 100%);
  background: var(--panel); border: 1px solid var(--line);
  border-radius: var(--card-radius); overflow: hidden;
}
.body { padding: 28px 22px 30px; }
.big { font-size: 18px; font-weight: 600; margin-bottom: 8px; }
.sub, .fname, .fsub, .foot { color: var(--muted); }
.sub { font-size: 13px; margin-bottom: 20px; }
.fname { word-break: break-all; }
input[type="password"], input[type="text"] {
  width: 100%; background: var(--input-bg); border: 1px solid var(--line); border-radius: 8px;
  color: var(--text); padding: 11px 12px; outline: none;
}
input:focus { border-color: var(--accent); }
.submit {
  margin-top: 14px; width: 100%; border: 0; border-radius: 8px; padding: 11px;
  font-weight: 600; cursor: pointer; background: var(--primary-bg); color: var(--primary-fg);
}
.submit:hover { background: var(--primary-hover); }
.err { color: var(--danger); font-size: 13px; margin-top: 12px; min-height: 16px; }
`;


const HOME_CSS = `.wrap { max-width: 1080px; margin: 0 auto; padding: 8px 20px 64px; }
  .site-header { padding: 40px 20px 52px; }
  html[data-theme="light"] .site-header { background: var(--header-gradient); color: var(--header-fg); }
  html[data-theme="dark"] .site-header { background: transparent; padding: 40px 20px 8px; }
  .header-inner { max-width: 1080px; margin: 0 auto; display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
  .header-actions { display: flex; align-items: center; gap: 10px; flex-shrink: 0; padding-top: 2px; }
  h1 { font-size: 26px; font-weight: 600; letter-spacing: -0.02em; color: var(--header-fg); }
  .tagline { color: var(--header-muted); font-size: 14px; margin-top: 4px; }
  .usage { border: 1px solid var(--line); border-radius: var(--card-radius); padding: 14px 16px; margin-bottom: 16px; background: var(--panel); font-size: 13px; box-shadow: var(--card-shadow); }
  .usage-top { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 6px; color: var(--muted); margin-bottom: 10px; }
  .usage-top b { color: var(--text); font-weight: 600; }
  .bar-track { height: 6px; background: var(--bar-track); border-radius: 99px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--accent); border-radius: 99px; max-width: 100%; }
  #drop { border: 1px dashed var(--line-strong); border-radius: var(--card-radius); background: var(--panel); padding: 36px 20px; text-align: center; cursor: pointer; transition: border-color .15s, background .15s; margin-bottom: 16px; box-shadow: var(--card-shadow); }
  #drop:hover, #drop.over, #drop:focus-visible { border-color: var(--accent); background: var(--accent-dim); }
  #drop .icon { width: 48px; height: 48px; margin: 0 auto 12px; border: 1px solid var(--line); border-radius: 12px; display: flex; align-items: center; justify-content: center; background: var(--panel-2); }
  #drop .icon svg { width: 22px; height: 22px; }
  #drop .big { font-size: 16px; font-weight: 600; margin-bottom: 6px; }
  #drop .small { color: var(--muted); font-size: 13px; }
  .uploads { border: 1px solid var(--line); border-radius: var(--card-radius); padding: 6px 12px; margin-bottom: 16px; background: var(--panel); }
  .upload-item { padding: 10px 0; border-bottom: 1px solid var(--line); }
  .upload-item:last-child { border-bottom: 0; }
  .upload-item .row { display: flex; align-items: center; justify-content: space-between; gap: 8px 12px; font-size: 13px; margin-bottom: 6px; flex-wrap: wrap; }
  .upload-item .name { word-break: break-all; color: var(--muted); flex: 1 1 140px; min-width: 0; }
  .upload-item .st { flex-shrink: 0; color: var(--muted); }
  .upload-item .st.ok { color: var(--accent); }
  .upload-item .st.err { color: var(--danger); }
  .upload-item .acts { display: flex; gap: 6px; flex-shrink: 0; margin-left: auto; }
  .upload-item .acts .btn { width: auto; min-height: 32px; padding: 4px 10px; font-size: 12px; white-space: nowrap; }
  .upload-item .bar { height: 6px; background: var(--bar-track); border-radius: 99px; overflow: hidden; }
  .upload-item .fill { height: 100%; width: 0; background: var(--accent); border-radius: 99px; transition: width .2s ease; }
  @media (max-width: 640px) {
    .upload-item .acts .btn { min-height: 36px; }
  }
  .toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 4px 0 12px; }
  .toolbar input[type="search"], .toolbar select {
    background: var(--input-bg); border: 1px solid var(--line); border-radius: 8px; color: var(--text);
    padding: 8px 10px; outline: none; font: inherit; min-width: 0;
  }
  .toolbar input[type="search"] { flex: 1 1 180px; }
  .toolbar select { flex: 0 0 auto; }
  .toolbar input:focus, .toolbar select:focus { border-color: var(--accent); }
  .list-count { font-size: 13px; color: var(--muted); margin-left: auto; }
  .pager { display: flex; align-items: center; justify-content: center; gap: 12px; margin: 8px 0 16px; font-size: 13px; color: var(--muted); }
  .pager[hidden], .empty[hidden] { display: none; }
  .list-title { font-size: 13px; color: var(--muted); margin: 8px 2px 12px; }
  .card { position: relative; display: flex; align-items: center; gap: 14px; background: var(--panel); border: 1px solid var(--line); border-radius: var(--card-radius); padding: 14px 16px; margin-bottom: 10px; transition: border-color .15s; box-shadow: var(--card-shadow); overflow: visible; }
  .card:hover { border-color: var(--line-strong); }
  @media (max-width: 640px) {
    .card { flex-wrap: wrap; align-items: flex-start; gap: 10px 12px; }
    .meta { flex: 1 1 calc(100% - 52px); }
    .actions { flex: 1 1 100%; width: 100%; }
  }
  .tag { flex-shrink: 0; font-size: 11px; font-weight: 600; padding: 4px 8px; border: 1px solid; border-radius: var(--tag-radius); }
  .tag.img { color: #d6b896; border-color: #3d3428; background: #16120e; }
  .tag.vid { color: #c9b0d4; border-color: #3a2f40; background: #151018; }
  .tag.aud { color: #a8c4d8; border-color: #2c3842; background: #101418; }
  .tag.zip { color: #c4c4c4; border-color: #333; background: #141414; }
  .tag.pdf { color: #d4a0a0; border-color: #3d2c2c; background: #161010; }
  .tag.doc { color: #a8b8d4; border-color: #2c3340; background: #101218; }
  .tag.app { color: #b0c4b0; border-color: #2e3a2e; background: #101410; }
  .tag.gen { color: #9a9a9a; border-color: #333; background: #141414; }

  html[data-theme="light"] .tag.img { color: #8a5a22; border-color: #ecd9c0; background: #fbf4ea; }
  html[data-theme="light"] .tag.vid { color: #6b3d7a; border-color: #e4d0ea; background: #f8f1fa; }
  html[data-theme="light"] .tag.aud { color: #2b6280; border-color: #c9dde8; background: #eef6fa; }
  html[data-theme="light"] .tag.zip { color: #555; border-color: #d5d5d5; background: #f4f4f4; }
  html[data-theme="light"] .tag.pdf { color: #8a3535; border-color: #ebcccc; background: #fbf0f0; }
  html[data-theme="light"] .tag.doc { color: #2f4d86; border-color: #cfd8ea; background: #eef2fa; }
  html[data-theme="light"] .tag.app { color: #2d6a3e; border-color: #cde0d2; background: #eef6f0; }
  html[data-theme="light"] .tag.gen { color: #555; border-color: #d5d5d5; background: #f4f4f4; }

  .meta { flex: 1; min-width: 0; }
  .fname { font-size: 14.5px; font-weight: 600; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-width: 0; max-width: 100%; }
  .fname.is-expandable { cursor: pointer; }
  .fname.is-expanded {
    white-space: normal;
    overflow: visible;
    text-overflow: unset;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .fsub { font-size: 12px; color: var(--muted); margin-top: 3px; }
  .actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; flex-wrap: nowrap; }
  .actions .btn,
  .actions a.btn,
  .actions .more-btn { width: auto !important; max-width: none; flex: 0 0 auto; white-space: nowrap; }
  .actions .btn.primary { flex: 1 1 auto; min-width: 5.5em; }
  .more-btn {
    width: 36px; min-width: 36px; height: 36px; padding: 0;
    display: inline-flex; align-items: center; justify-content: center;
    font-weight: 700; letter-spacing: 0;
  }
  .more-dots { font-size: 18px; line-height: 1; transform: translateY(-1px); }
  .card-menu {
    position: absolute; right: 12px; top: calc(100% - 8px);
    z-index: 45; min-width: 200px; max-width: min(260px, calc(100vw - 28px));
    background: var(--panel);
    border: 1px solid var(--line-strong);
    border-radius: 12px;
    box-shadow: 0 10px 30px rgba(15, 23, 42, 0.16), 0 0 0 1px rgba(15,23,42,0.04);
    padding: 6px;
  }
  html[data-theme="dark"] .card-menu {
    box-shadow: 0 12px 32px rgba(0,0,0,.45), 0 0 0 1px rgba(255,255,255,0.04);
  }
  .card-menu[hidden] { display: none; }
  .menu-label {
    font-size: 11px; font-weight: 600; color: var(--muted);
    padding: 6px 12px 4px; letter-spacing: .02em;
  }
  .menu-item {
    display: flex; align-items: center; width: 100%;
    border: 0; background: transparent; color: var(--text);
    text-align: left; padding: 10px 12px; border-radius: 8px;
    font-size: 14px; line-height: 1.3; cursor: pointer; font: inherit;
  }
  .menu-item:hover, .menu-item:focus-visible { background: var(--btn-hover); outline: none; }
  .menu-item.danger { color: var(--danger); }
  .menu-item.danger:hover, .menu-item.danger:focus-visible { background: var(--danger-dim); }
  .menu-item.menu-back { color: var(--muted); font-size: 13px; }
  .menu-panel[hidden] { display: none; }
  .card-menu .del-form { display: block; width: 100%; margin: 0; }
  .card-menu .del-form .menu-item { width: 100%; }
  @media (max-width: 640px) {
    .actions .btn, .actions a.btn { min-height: 40px; }
    .more-btn { flex: 0 0 40px; width: 40px; min-width: 40px; height: 40px; padding: 0; }
  }
  .empty { text-align: center; color: var(--muted); padding: 40px 16px 20px; font-size: 14px; }
  .empty .big { color: var(--text); font-size: 15px; font-weight: 600; margin-bottom: 6px; }
  footer { text-align: center; color: var(--faint); font-size: 12px; margin-top: 24px; line-height: 1.8; padding-bottom: 8px; }
  #toast { position: fixed; left: 50%; bottom: max(28px, calc(16px + env(safe-area-inset-bottom, 0px))); transform: translateX(-50%) translateY(12px); background: var(--panel-2); color: var(--text); border: 1px solid var(--line-strong); padding: 10px 18px; border-radius: 8px; font-size: 13.5px; opacity: 0; pointer-events: none; transition: opacity .2s, transform .2s; max-width: 90vw; text-align: center; z-index: 60; }
  #toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
  .pv-overlay { position: fixed; inset: 0; background: rgba(0,0,0,.82); z-index: 70; display: flex; align-items: center; justify-content: center; padding: 18px; }
  @media (max-width: 640px) {
    .pv-overlay { padding: 12px; align-items: flex-end; }
    .pv-win, .modal-win { width: 100%; max-height: min(92vh, calc(100vh - 24px)); }
  }
  .pv-win { width: min(880px, 100%); max-height: 92vh; display: flex; flex-direction: column; background: var(--panel); border: 1px solid var(--line); border-radius: var(--card-radius); overflow: hidden; }
  .pv-bar { display: flex; align-items: center; gap: 12px; padding: 12px 14px; background: var(--panel-2); border-bottom: 1px solid var(--line); font-size: 13px; color: var(--muted); }
  .pv-bar #pv-title { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text); font-weight: 550; }
  .pv-close { margin-left: auto; background: transparent; border: 1px solid var(--line); color: var(--text); width: 28px; height: 28px; border-radius: 6px; cursor: pointer; font-size: 18px; line-height: 1; }
  .pv-close:hover { border-color: var(--danger); color: var(--danger); background: var(--danger-dim); }
  .pv-body { overflow: auto; display: flex; align-items: center; justify-content: center; background: var(--preview-bg); min-height: 200px; }
  .pv-body img { max-width: 100%; max-height: 78vh; display: block; }
  .pv-body video { width: 100%; max-height: 78vh; display: block; background: #000; }
  .pv-body audio { width: 92%; margin: 28px 0; }
  .pv-body iframe { width: 100%; height: 76vh; border: 0; background: #fff; }
  .pv-body pre { width: 100%; max-height: 76vh; overflow: auto; padding: 16px 18px; font-size: 13px; line-height: 1.6; color: var(--text); white-space: pre-wrap; word-break: break-word; text-align: left; font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
  .settings { border: 1px solid var(--line); border-radius: var(--card-radius); background: var(--panel); margin-bottom: 16px; padding: 0 14px 12px; box-shadow: var(--card-shadow); }
  .settings > summary { cursor: pointer; padding: 12px 0; color: var(--muted); font-size: 13px; list-style: none; display: flex; align-items: center; justify-content: space-between; user-select: none; }
  .settings > summary::-webkit-details-marker { display: none; }
  .settings > summary::after { content: "▾"; color: var(--faint); font-size: 12px; }
  .settings[open] > summary { border-bottom: 1px solid var(--line); margin-bottom: 12px; }
  .settings[open] > summary::after { content: "▴"; }
  .settings .hint { color: var(--muted); font-size: 12px; margin-bottom: 12px; }
  .pwrow { display: flex; align-items: center; gap: 10px; font-size: 13px; color: var(--muted); }
  .pwrow input { flex: 1; background: var(--input-bg); border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 8px 10px; outline: none; min-width: 0; }
  .pwrow input:focus { border-color: var(--accent); }
  .pwrow.err { color: var(--danger); margin-top: 10px; }
  .pv-lock { padding: 28px 20px; text-align: center; width: 100%; }
  .pv-lock .big { color: var(--text); font-size: 16px; font-weight: 600; margin-bottom: 6px; }
  .pv-lock .small { color: var(--muted); font-size: 13px; margin-bottom: 16px; }
  .pv-lock input { background: var(--input-bg); border: 1px solid var(--line); border-radius: 6px; color: var(--text); padding: 9px 12px; outline: none; width: min(280px, 80%); text-align: center; }
  .pv-lock input:focus { border-color: var(--accent); }
  .pv-lock .err { color: var(--danger); font-size: 12px; min-height: 18px; margin-top: 10px; }
  .modal-win { width: min(420px, 100%); background: var(--panel); border: 1px solid var(--line); border-radius: var(--card-radius); overflow: hidden; }
  .modal-body { padding: 20px 18px 22px; }
  .modal-body .fname { font-size: 13px; color: var(--muted); word-break: break-all; margin-bottom: 12px; }
  .modal-body .hint { color: var(--muted); font-size: 12px; margin: 8px 0 16px; }
  .modal-body input { width: 100%; background: var(--input-bg); border: 1px solid var(--line); border-radius: 8px; color: var(--text); padding: 10px 12px; outline: none; }
  .modal-body input:focus { border-color: var(--accent); }
  .modal-actions { display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
  .modal-actions .btn { min-height: 36px; }
  @media (max-width: 640px) {
    .wrap { padding: 24px 14px 48px; }
    .header-inner { flex-direction: column; align-items: stretch; }
    .header-actions { flex-wrap: wrap; }
    .card { flex-wrap: wrap; }
    h1 { font-size: 22px; }
    .pwrow { flex-direction: column; align-items: stretch; }
    .pwrow form { flex-direction: column; }
    .pwrow form .btn { width: 100%; min-height: 36px; }
    .toolbar { flex-direction: column; align-items: stretch; }
    .toolbar .list-count { margin-left: 0; }
    .toolbar input[type="search"], .toolbar select { width: 100%; }
    .upload-target { align-items: stretch; flex-direction: column; }
    .upload-target select { width: 100%; min-width: 0; }
  }
  .upload-block {
    border: 1px dashed var(--line-strong);
    border-radius: var(--card-radius);
    background: var(--panel);
    margin-bottom: 16px;
    box-shadow: var(--card-shadow);
    overflow: hidden;
  }
  .upload-block #drop { border: 0; margin-bottom: 0; box-shadow: none; border-radius: 0; }
  .upload-block:has(#drop:hover),
  .upload-block:has(#drop.over),
  .upload-block:has(#drop:focus-visible) { border-color: var(--accent); }
  .upload-target {
    display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px;
    padding: 12px 16px; border-top: 1px solid var(--line);
    background: var(--panel); font-size: 13px; color: var(--muted);
  }
  .upload-target .lbl { flex-shrink: 0; }
  .upload-target select {
    background: var(--input-bg); border: 1px solid var(--line); border-radius: 8px;
    color: var(--text); padding: 6px 10px; outline: none; font: inherit; min-width: 160px;
  }
  .upload-target select:focus { border-color: var(--accent); }
  .upload-target .map-hint { color: var(--faint); font-size: 12px; flex: 1 1 240px; line-height: 1.5; }
  .workspace { display: grid; grid-template-columns: 232px minmax(0, 1fr); gap: 16px; align-items: start; }
  .folders, .files { min-width: 0; }
  .folders {
    position: sticky; top: 16px; border: 1px solid var(--line); border-radius: var(--card-radius);
    background: var(--panel); box-shadow: var(--card-shadow); padding: 12px 8px 12px;
  }
  .folders-head { font-size: 12px; font-weight: 600; color: var(--muted); padding: 2px 10px 10px; }
  .folders-scroll { display: contents; }
  .folder-list { display: flex; flex-direction: column; gap: 2px; }
  .folder-sep { height: 1px; background: var(--line); margin: 8px 8px; }
  .folder-item { display: flex; align-items: center; gap: 0; border-radius: 8px; }
  .folder-item.is-active { background: var(--accent-dim); }
  .folder-main {
    flex: 1; min-width: 0; display: grid; grid-template-columns: 1fr auto; grid-template-rows: auto auto;
    column-gap: 8px; align-items: center; border: 0; background: transparent; color: var(--text);
    text-align: left; padding: 7px 8px 7px 10px; border-radius: 8px; cursor: pointer;
  }
  .folder-name { grid-column: 1; grid-row: 1; font-size: 13.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .folder-ext { grid-column: 1; grid-row: 2; font-size: 11px; color: var(--faint); line-height: 1.3; }
  .folder-count { grid-column: 2; grid-row: 1 / span 2; font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .folder-item.is-active .folder-name,
  .folder-item.is-active .folder-count { color: var(--accent); }
  .folder-actions { display: flex; flex-shrink: 0; padding-right: 4px; gap: 0; }
  .icon-btn {
    width: 26px; height: 26px; border: 0; background: transparent; color: var(--faint); border-radius: 6px;
    cursor: pointer; display: inline-flex; align-items: center; justify-content: center; padding: 0;
  }
  .icon-btn:hover { color: var(--text); background: var(--btn-hover); }
  .icon-btn.danger:hover { color: var(--danger); background: var(--danger-dim); }
  .icon-btn svg { width: 14px; height: 14px; display: block; }
  .new-folder-btn { width: 100%; margin-top: 10px; border-style: dashed; color: var(--muted); background: transparent; }
  .new-folder-btn:hover { color: var(--text); border-color: var(--accent); background: var(--accent-dim); }
  .folder-selected-bar { display: none; }
  .tag.web { color: #a8c8bc; border-color: #2c3a36; background: #101614; }
  html[data-theme="light"] .tag.web { color: #3d5a52; border-color: #cfe0da; background: #eef6f3; }
  .modal-body .hint strong { color: var(--text); font-weight: 600; }
  @media (max-width: 800px) {
    .workspace { grid-template-columns: minmax(0, 1fr); }
    .folders { position: static; padding: 12px 10px; min-width: 0; }
    .folders-head { padding: 0 4px 8px; }
    .folders-scroll { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; max-width: 100%; }
    .folder-list { display: contents; }
    .folder-sep { display: none; }
    .folder-item { flex: 0 0 auto; border: 1px solid var(--line); background: var(--panel-2); border-radius: 999px; }
    .folder-item.is-active { border-color: var(--accent); background: var(--accent-dim); }
    .folder-main { display: flex; flex-wrap: nowrap; gap: 8px; padding: 6px 12px; align-items: center; }
    .folder-ext { display: none; }
    .folder-count { margin: 0; }
    .folder-actions { display: none; }
    .new-folder-btn { width: auto; margin-top: 0; flex: 0 0 auto; border-radius: 999px; white-space: nowrap; padding: 6px 12px; }
    .folder-selected-bar {
      display: none; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 10px;
      padding-top: 10px; border-top: 1px solid var(--line); font-size: 13px; color: var(--muted);
    }
    .folder-selected-bar.is-on { display: flex; }
    .folder-selected-bar .sel-name { color: var(--text); font-weight: 600; margin-right: auto; }
  }
  .side-extras { margin-top: 2px; }
  .side-sep { height: 1px; background: var(--line); margin: 8px 8px; }
  .side-block { padding: 2px 8px 2px; }
  .side-head { font-size: 12px; font-weight: 600; color: var(--muted); padding: 2px 2px 6px; }
  .side-date {
    font-size: 13.5px; font-weight: 650; color: var(--text);
    font-variant-numeric: tabular-nums; letter-spacing: -0.02em; line-height: 1.4;
  }
  .side-file {
    font-size: 12px; color: var(--muted); margin-top: 3px;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis; line-height: 1.4;
    min-width: 0; max-width: 100%;
  }
  .side-stat { font-size: 13px; color: var(--text); font-variant-numeric: tabular-nums; line-height: 1.45; }
  .side-stat b { font-weight: 650; }
  .side-hint { font-size: 11px; color: var(--faint); margin-top: 3px; line-height: 1.4; }
  @media (max-width: 800px) {
    .side-extras {
      display: grid; grid-template-columns: 1fr 1fr; gap: 10px 12px;
      margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--line);
    }
    .side-sep { display: none; }
    .side-block {
      padding: 8px 10px 10px; border: 1px solid var(--line);
      border-radius: 8px; background: var(--panel-2);
    }
  }
  @media (max-width: 520px) {
    .side-extras { grid-template-columns: 1fr; }
  }
`;


const HEADER_CSS = `/* ===== preview: slim nav + hero only; usage bar + rest stay as production ===== */
  body {
    font-family: "Noto Sans CJK SC", "Noto Sans SC", "Source Han Sans SC", -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  }
  .wrap { padding-top: 16px; }
  .site-nav {
    position: relative;
    z-index: 40;
    overflow: visible;
    background: transparent;
    border: 1px solid var(--line);
    border-radius: 16px;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
    margin-bottom: 16px;
    padding: 0 8px;
  }
  .site-nav::before {
    content: "";
    position: absolute;
    inset: 0;
    z-index: -1;
    pointer-events: none;
    border-radius: inherit;
    background: rgba(255, 255, 255, 0.92);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
  }
  html[data-theme="dark"] .site-nav {
    box-shadow: none;
  }
  html[data-theme="dark"] .site-nav::before {
    background: rgba(10, 10, 10, 0.92);
  }
  .nav-inner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 72px;
    gap: 16px;
    padding: 0 12px;
  }
  .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .brand-mark {
    flex-shrink: 0;
    width: 42px; height: 42px;
    display: flex; align-items: center; justify-content: center;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 12px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
  }
  .brand-mark svg { width: 32px; height: 32px; display: block; }
  .brand-text { min-width: 0; }
  .brand-text .logo {
    font-size: 18.4px;
    font-weight: 700;
    letter-spacing: -0.02em;
    line-height: 1.25;
    color: var(--text);
    margin: 0;
  }
  .brand-text .sub-logo {
    display: block;
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
    line-height: 1.3;
    margin-top: 1px;
  }

  .hero {
    position: relative;
    overflow: hidden;
    border: 1px solid #cfe8e1;
    border-radius: 16px;
    padding: 14px 20px 12px;
    margin: 0 0 16px;
    background:
      radial-gradient(ellipse 80% 60% at 100% 0%, rgba(31, 138, 117, 0.22), transparent 55%),
      radial-gradient(ellipse 60% 50% at 0% 100%, rgba(197, 232, 224, 0.5), transparent 50%),
      linear-gradient(135deg, #e8f6f2 0%, #f4fbf8 45%, #ffffff 100%);
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
    color: var(--text);
  }
  html[data-theme="dark"] .hero {
    border-color: var(--line);
    background:
      radial-gradient(ellipse 80% 60% at 100% 0%, rgba(139, 180, 217, 0.16), transparent 55%),
      radial-gradient(ellipse 60% 50% at 0% 100%, rgba(31, 138, 117, 0.12), transparent 50%),
      linear-gradient(135deg, #0a0a0a 0%, #111111 50%, #0a0a0a 100%);
    box-shadow: none;
  }
  .hero-dots {
    position: absolute; inset: 0; pointer-events: none;
    background-image: radial-gradient(rgba(31, 138, 117, 0.16) 1px, transparent 1px);
    background-size: 18px 18px;
  }
  html[data-theme="dark"] .hero-dots {
    background-image: radial-gradient(rgba(139, 180, 217, 0.14) 1px, transparent 1px);
  }
  .hero-inner { position: relative; z-index: 1; }
  .hero-top-row {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    margin-bottom: 4px;
  }
  .hero-tag {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 700;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #187463;
    background: rgba(31, 138, 117, 0.12);
    border: 1px solid rgba(31, 138, 117, 0.28);
  }
  html[data-theme="dark"] .hero-tag {
    color: #9fd0c4;
    background: rgba(31, 138, 117, 0.16);
    border-color: rgba(139, 180, 217, 0.25);
  }
  .hero-toggle {
    flex-shrink: 0;
    background: rgba(255, 255, 255, 0.9);
    border: 1px solid #b7cbc3;
    color: var(--accent);
    font-size: 11px;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 999px;
    cursor: pointer;
    line-height: 1.3;
  }
  html[data-theme="dark"] .hero-toggle {
    background: rgba(17, 17, 17, 0.9);
    border-color: var(--line-strong);
    color: var(--accent);
  }
  .hero-toggle:hover { border-color: var(--accent); }
  .hero h2 {
    font-size: 22px;
    font-weight: 800;
    letter-spacing: -0.03em;
    line-height: 1.15;
    color: var(--text);
    margin: 0 0 4px;
  }
  .hero h2 .slash {
    color: #0f9d8a;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-weight: 700;
    letter-spacing: -0.08em;
    padding: 0 2px;
  }
  html[data-theme="dark"] .hero h2 .slash { color: #7dd3c7; }
  .hero h2 .accent { color: var(--accent); }
  .hero-lead {
    color: var(--muted);
    font-size: 13px;
    max-width: 640px;
    line-height: 1.45;
    margin: 0 0 8px;
  }
  .hero-chips { display: flex; flex-wrap: wrap; gap: 8px; }
  .hero-chip {
    font-size: 11px;
    font-weight: 600;
    color: var(--accent);
    background: rgba(255, 255, 255, 0.9);
    border: 1px solid #b7cbc3;
    padding: 2px 10px;
    border-radius: 999px;
  }
  html[data-theme="dark"] .hero-chip {
    background: rgba(17, 17, 17, 0.9);
    border-color: var(--line-strong);
    color: var(--accent);
  }
  .hero.is-collapsed .hero-chips { display: none; }
  .hero.is-collapsed .hero-lead { margin-bottom: 0; }

  @media (max-width: 640px) {
    .wrap { padding: 12px 14px 48px; max-width: 100%; }
    body { overflow-x: hidden; }
    .site-nav { margin-bottom: 12px; padding: 0 4px; }
    .nav-inner { min-height: 60px; padding: 8px 8px; gap: 10px; }
    .brand { gap: 10px; }
    .brand-mark { width: 36px; height: 36px; border-radius: 10px; }
    .brand-mark svg { width: 28px; height: 28px; }
    .brand-text .logo { font-size: 16px; }
    .brand-text .sub-logo { font-size: 11px; }
    .hero { padding: 12px 14px 10px; border-radius: 14px; margin-bottom: 10px; }
    .hero h2 { font-size: 20px; }
    .hero-lead { font-size: 13px; margin-bottom: 0; }
    .hero-tag { font-size: 9px; padding: 2px 8px; }
    .hero-top-row { margin-bottom: 4px; }
    .site-nav { margin-bottom: 10px; }
    .usage { margin-bottom: 10px; }
    .upload-block { margin-bottom: 10px; }
    .settings { margin-bottom: 10px; }
    .workspace { gap: 10px; }
    /* flex-basis from desktop row layout must not become height in a column */
    .upload-target .map-hint { flex: 0 0 auto; height: auto; min-height: 0; }
    .upload-target { align-items: stretch; padding: 10px 14px; }
    #drop { padding: 16px 14px; }
    #drop .icon { width: 40px; height: 40px; margin: 0 auto 8px; }
    #drop .small { word-break: break-word; overflow-wrap: anywhere; }
    .toolbar { flex-direction: column; align-items: stretch; gap: 8px; }
    .toolbar input[type="search"],
    .toolbar select {
      flex: 0 0 auto;
      width: 100%;
      height: 40px;
      min-height: 40px;
      max-height: 40px;
      padding: 8px 10px;
      line-height: 1.3;
    }
    .card { flex-direction: column; align-items: stretch; gap: 10px; max-width: 100%; min-width: 0; }
    .meta { flex: 0 1 auto; width: 100%; max-width: 100%; min-width: 0; }
    .tag { align-self: flex-start; max-width: 100%; }
    .fname { max-width: 100%; min-width: 0; }
    .fsub { overflow-wrap: anywhere; word-break: break-word; }
    .side-file { min-width: 0; max-width: 100%; }
    #file-list, .files { max-width: 100%; min-width: 0; }
    html { overflow-x: hidden; }
    .folder-item .folder-main { min-height: 40px; padding: 8px 14px; }
    .new-folder-btn { min-height: 40px; padding: 8px 14px; }
    .folders-scroll { gap: 8px; }
  }

  .nav-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; position: relative; }
  .auth-btn {
    border: 1px solid var(--line-strong);
    background: var(--panel);
    color: var(--text);
    padding: 7px 12px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: 600;
    line-height: 1.3;
    cursor: pointer;
    white-space: nowrap;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  }
  .auth-btn:hover { border-color: var(--accent); }
  .auth-btn.primary { border-color: transparent; background: var(--primary-bg); color: var(--primary-fg); }
  .auth-btn.primary:hover { background: var(--primary-hover); }
  .authed-badge { font-size: 12px; font-weight: 600; color: var(--muted); white-space: nowrap; }
  .settings-pop { position: static; flex-shrink: 0; }
  .settings-pop > summary { list-style: none; }
  .settings-pop > summary::-webkit-details-marker,
  .settings-pop > summary::marker { display: none; content: none; }
  .settings-panel {
    position: absolute;
    top: calc(100% + 8px);
    right: 0;
    z-index: 50;
    box-sizing: border-box;
    width: 340px;
    max-width: calc(100vw - 32px);
    max-height: min(70vh, 480px);
    overflow: auto;
    padding: 14px 14px 16px;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: var(--card-radius);
    box-shadow: 0 8px 28px rgba(15, 23, 42, 0.12);
    color: var(--text);
    text-align: left;
  }
  html[data-theme="dark"] .settings-panel {
    box-shadow: 0 8px 28px rgba(0, 0, 0, 0.45);
  }
  .settings-panel .settings-title {
    font-size: 14px;
    font-weight: 700;
    margin: 0 0 8px;
    color: var(--text);
  }
  .settings-panel .hint {
    color: var(--muted);
    font-size: 12px;
    line-height: 1.5;
    margin: 0 0 12px;
  }
  .settings-form { display: flex; flex-direction: column; gap: 8px; }
  .settings-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
  }
  .settings-field input {
    background: var(--input-bg);
    border: 1px solid var(--line);
    border-radius: 6px;
    color: var(--text);
    padding: 8px 10px;
    outline: none;
    font-weight: 400;
    width: 100%;
    box-sizing: border-box;
  }
  .settings-field input:focus { border-color: var(--accent); }
  .settings-form .btn { align-self: flex-end; min-height: 36px; }
  .settings-panel .err { color: var(--danger); font-size: 12px; margin-top: 8px; }
  body.is-guest .manage-only { display: none !important; }
  body.is-authed .guest-only { display: none !important; }
  .guest-upload {
    border: 1px dashed var(--line-strong);
    border-radius: var(--card-radius);
    background: var(--panel);
    padding: 14px 16px;
    margin-bottom: 16px;
    font-size: 13px;
    line-height: 1.55;
    color: var(--muted);
  }
  .guest-upload p { margin: 0; }
  .login-modal .hint { color: var(--muted); font-size: 13px; margin: 8px 0 14px; }
  .login-modal form { display: flex; flex-direction: column; gap: 10px; }
  .login-modal input[type="password"] {
    background: var(--input-bg); border: 1px solid var(--line); border-radius: 8px;
    color: var(--text); padding: 9px 12px; outline: none;
  }
  .login-modal input:focus { border-color: var(--accent); }
  .login-modal .err { color: var(--danger); font-size: 12px; min-height: 18px; }
  @media (max-width: 640px) {
    .nav-inner { flex-wrap: wrap; }
    .nav-actions { margin-left: auto; }
    .guest-upload { margin-bottom: 10px; padding: 12px 14px; }
    .auth-btn { min-height: 40px; padding: 8px 12px; }
    .authed-badge { display: none; }
    .settings-panel {
      width: min(340px, calc(100vw - 28px));
      right: 0;
    }
  }
`;

const THEME_BOOT_SCRIPT = `<script>
(function () {
  var KEY = "wpan-theme";
  var mode = "system";
  try {
    var s = localStorage.getItem(KEY);
    if (s === "light" || s === "dark" || s === "system") mode = s;
  } catch (e) {}
  var dark = mode === "dark" || (mode !== "light" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  var theme = dark ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", theme);
  document.documentElement.style.colorScheme = theme;
  var meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", theme === "dark" ? "#000000" : "#c5e8e0");
})();
</script>`;

const THEME_SWITCH_HTML = `<div class="theme-switch" role="radiogroup" aria-label="主题">
  <button type="button" role="radio" data-mode="system"><span class="ico" aria-hidden="true"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M8 20h8M12 18v2"/></svg></span><span class="lbl">跟随系统</span></button>
  <button type="button" role="radio" data-mode="light"><span class="ico" aria-hidden="true"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M3 12h2M19 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"/></svg></span><span class="lbl">亮色</span></button>
  <button type="button" role="radio" data-mode="dark"><span class="ico" aria-hidden="true"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 14.5A8.5 8.5 0 1 1 9.5 3 7 7 0 0 0 21 14.5z"/></svg></span><span class="lbl">暗色</span></button>
</div>`;

const THEME_SWITCH_SCRIPT = `<script>
(function () {
  var KEY = "wpan-theme";
  function current() {
    try {
      var s = localStorage.getItem(KEY);
      if (s === "light" || s === "dark" || s === "system") return s;
    } catch (e) {}
    return "system";
  }
  function resolved(mode) {
    if (mode === "light" || mode === "dark") return mode;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function apply(mode, persist) {
    var theme = resolved(mode);
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.style.colorScheme = theme;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "dark" ? "#000000" : "#c5e8e0");
    document.querySelectorAll(".theme-switch [data-mode]").forEach(function (btn) {
      btn.setAttribute("aria-checked", btn.getAttribute("data-mode") === mode ? "true" : "false");
    });
    if (persist) try { localStorage.setItem(KEY, mode); } catch (e) {}
  }
  document.querySelectorAll(".theme-switch [data-mode]").forEach(function (btn) {
    btn.addEventListener("click", function () { apply(btn.getAttribute("data-mode"), true); });
  });
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () {
    if (current() === "system") apply("system", false);
  });
  apply(current(), false);
})();
(function () {
  var pop = document.querySelector("details.settings-pop");
  if (!pop) return;
  document.addEventListener("click", function (e) {
    if (!pop.open) return;
    var actions = document.querySelector(".nav-actions");
    if (actions && actions.contains(e.target)) return;
    pop.open = false;
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && pop.open) {
      pop.open = false;
      var sum = pop.querySelector("summary");
      if (sum) sum.focus();
    }
  });
})();
</script>`;

const BRAND_MARK_HTML = `<span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 100 100" fill="none">
            <rect x="3" y="3" width="94" height="94" rx="22" stroke="#10B981" stroke-width="5"/>
            <path d="M50 14L80 25C80 50 70 72 50 86C30 72 20 50 20 25L50 14Z" fill="#10B981"/>
            <path d="M30 44h16l5 5h19v26H30V44z" fill="#064E3B" opacity="0.85"/>
            <path d="M32 48h36v20H32z" fill="#047857"/>
            <path d="M36 54h16v2.8H36z" fill="#A7F3D0"/>
            <path d="M36 60h28v2.8H36z" fill="#ECFDF5"/>
            <circle cx="62" cy="42" r="5" fill="#F59E0B"/>
          </svg>
        </span>`;

const SUBPAGE_CHROME_CSS = `
  body { display: block; padding: 0; min-height: 100vh; }
  html[data-theme="light"] body::before { display: none; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 16px 20px 64px; }
  .win { margin: 8px auto 0; }
  a.brand { text-decoration: none; color: inherit; cursor: pointer; }
  a.brand:hover .logo, a.brand:focus-visible .logo { color: var(--accent); }
  a.brand:focus-visible { outline: 2px solid var(--accent); outline-offset: 4px; border-radius: 12px; }
  @media (max-width: 640px) {
    .wrap { padding: 12px 14px 48px; max-width: 100%; }
    body { overflow-x: hidden; }
  }
`;

function settingsMenuHtml(req: Request, open: boolean, pwErr: boolean): string {
  const csrf = getCsrfToken(req).token;
  const setupMode = !adminPwHash;
  const authed = isAuthed(req);
  if (!authed && !setupMode) return "";
  const summaryLabel = setupMode && !authed ? "设置密码" : "设置";
  const summaryClass = setupMode && !authed ? "auth-btn primary" : "auth-btn";
  return `<details class="settings-pop"${open ? " open" : ""}>
    <summary class="${summaryClass}" id="setup-btn">${summaryLabel}</summary>
    <div class="settings-panel" role="dialog" aria-labelledby="settings-title">
      <div class="settings-title" id="settings-title">网站设置</div>
      <p class="hint">设置管理员密码后，上传、删除、改文件夹和网站设置需要先登录。首页、文件列表和分享下载仍然公开。</p>
      <form class="settings-form" method="post" action="/set-password">
        <input type="hidden" name="csrf" value="${csrf}">
        ${adminPwHash ? `<label class="settings-field">当前密码<input name="old" type="password" autocomplete="current-password" placeholder="当前密码" aria-label="当前密码"></label>` : ""}
        <label class="settings-field">${adminPwHash ? "新密码" : "登录密码"}<input name="new" type="password" autocomplete="new-password" placeholder="${adminPwHash ? "留空 = 取消登录密码" : "设置后，上传和管理需要登录"}" aria-label="${adminPwHash ? "新密码" : "登录密码"}"></label>
        <button class="btn primary" type="submit">${adminPwHash ? "修改" : "设置"}</button>
      </form>
      ${pwErr ? `<div class="err">当前密码不对，未修改</div>` : ""}
    </div>
  </details>`;
}

function siteNavHtml(req: Request, kind: "home" | "sub" = "sub"): string {
  const csrf = getCsrfToken(req).token;
  const authed = isAuthed(req);
  const setupMode = !adminPwHash;
  const navUrl = new URL(req.url);
  const pwErr = navUrl.searchParams.has("pwerr");
  const openSettings = pwErr || navUrl.searchParams.has("setup");
  let authAction: string;
  if (authed) {
    authAction = `<span class="authed-badge">已登录</span>${settingsMenuHtml(req, openSettings, pwErr)}<form method="post" action="/logout"><input type="hidden" name="csrf" value="${csrf}"><button class="auth-btn" type="submit">退出</button></form>`;
  } else if (setupMode) {
    authAction = settingsMenuHtml(req, openSettings, pwErr);
  } else {
    authAction = kind === "home"
      ? `<button type="button" class="auth-btn primary" id="login-btn">登录</button>`
      : `<a class="auth-btn primary" href="/?login=1">登录</a>`;
  }
  const brandTag = kind === "home" ? "div" : "a";
  const brandAttr = kind === "home" ? ' class="brand"' : ' class="brand" href="/" title="返回首页" aria-label="返回首页"';
  return `<header class="site-nav">
    <div class="nav-inner">
      <${brandTag}${brandAttr}>
        ${BRAND_MARK_HTML}
        <div class="brand-text">
          <h1 class="logo">文件分享站</h1>
          <span class="sub-logo">WPAN-GX</span>
        </div>
      </${brandTag}>
      <div class="nav-actions">
        ${THEME_SWITCH_HTML}
        ${authAction}
      </div>
    </div>
  </header>`;
}

type FileRow = { id: string; name: string; mime: string; size: number; created_at: string; password: string | null; folder_id: string | null };

async function listFiles(): Promise<FileRow[]> {
  return (await sql`
    SELECT id, name, mime, size, created_at, password, folder_id FROM file_meta ORDER BY created_at DESC
  `) as FileRow[];
}

function folderItemHtml(id: string, name: string, count: number): string {
  const hint = FOLDER_HINTS[id];
  const hintHtml = hint ? `<span class="folder-ext">${esc(hint)}</span>` : "";
  return `<div class="folder-item" data-folder="${esc(id)}" data-custom="1">
            <button type="button" class="folder-main">
              <span class="folder-name">${esc(name)}</span>
              ${hintHtml}
              <span class="folder-count" data-count-for="${esc(id)}">${count}</span>
            </button>
            <div class="folder-actions manage-only">
              <button type="button" class="icon-btn" data-act="rename" aria-label="重命名 ${esc(name)}" title="重命名">${ICON_RENAME}</button>
              <button type="button" class="icon-btn danger" data-act="delete" aria-label="删除 ${esc(name)}" title="删除">${ICON_DELETE}</button>
            </div>
          </div>`;
}

async function renderHome(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const csrf = getCsrfToken(req).token;
  const authed = canManage(req);
  const setupMode = !adminPwHash;
  const loginErr = url.searchParams.has("loginerr");
  const openLogin = url.searchParams.has("login") || loginErr;
  const files = await listFiles();
  const folders = await listFolders();
  const folderNames = new Map(folders.map((f) => [f.id, f.name]));
  const counts: Record<string, number> = { all: files.length, uncat: 0 };
  for (const f of folders) counts[f.id] = 0;
  for (const f of files) {
    const fid = f.folder_id && folderNames.has(f.folder_id) ? f.folder_id : "uncat";
    counts[fid] = (counts[fid] || 0) + 1;
  }
  const total = files.reduce((s, f) => s + Number(f.size), 0);
  // 列表已按 created_at 倒序，第一条就是最近上传
  const latest = files[0] ?? null;
  const lastUploadAt = latest ? new Date(latest.created_at).toLocaleString("zh-CN", { hour12: false }) : "";
  // 用量条按约 10GB 做视觉参考（免费档出站流量额度），不是桶容量上限
  const usagePct = Math.min(100, Math.round((total / (10 * 1024 * 1024 * 1024)) * 100));
  // 侧边栏流量是本站累计的下载/预览字节，不是 Prisma 控制台出站用量
  const monthBytes = await monthDownloadBytes();
  const cards = files
    .map((f) => {
      const k = fileKind(f.name);
      const folderId = f.folder_id && folderNames.has(f.folder_id) ? f.folder_id : "uncat";
      const folderLabel = folderId === "uncat" ? "未分类" : folderNames.get(folderId)!;
      // 图片/视频/音频/PDF/文本可以在页面里直接预览；网页用文本预览，避免同域执行上传的 HTML
      const canPreview = ["IMG", "VID", "AUD", "PDF", "WEB"].includes(k.kind) || f.mime.startsWith("text/");
      return `<div class="card" data-id="${f.id}" data-folder="${esc(folderId)}" data-locked="${f.password ? "1" : "0"}" data-name="${esc(f.name)}" data-kind="${k.kind}">
        <div class="tag ${k.cls}">${k.label}</div>
        <div class="meta">
          <div class="fname" title="${esc(f.name)}">${esc(f.name)}</div>
          <div class="fsub">${fmtSize(Number(f.size))} · ${new Date(f.created_at).toLocaleString("zh-CN", { hour12: false })}${f.password ? " · 有密码" : ""}<span class="folder-mark"> · ${esc(folderLabel)}</span></div>
        </div>
        <div class="actions">
          <button type="button" class="btn primary" onclick="copyLink('${f.id}')">复制链接</button>
          <a class="btn" href="/f/${f.id}${f.password ? "" : "?dl=1"}">下载</a>
          <button type="button" class="btn more-btn manage-only" aria-label="更多操作" aria-haspopup="menu" aria-expanded="false" data-act="more">
            <span class="more-dots" aria-hidden="true">⋯</span>
          </button>
        </div>
        <div class="card-menu manage-only" role="menu" hidden>
          <div class="menu-panel" data-panel="root">
            ${canPreview ? `<button type="button" class="menu-item" role="menuitem" data-act="preview">预览</button>` : ""}
            <button type="button" class="menu-item" role="menuitem" data-act="password">${f.password ? "改密码" : "设密码"}</button>
            <button type="button" class="menu-item" role="menuitem" data-act="move" aria-haspopup="true">移动到…</button>
            <form method="post" action="/delete/${f.id}" class="del-form" onsubmit="return confirm('删除这个文件？')">
              <input type="hidden" name="csrf" value="${csrf}">
              <button class="menu-item danger" role="menuitem" type="submit">删除</button>
            </form>
          </div>
          <div class="menu-panel" data-panel="move" hidden>
            <button type="button" class="menu-item menu-back" data-act="move-back">← 返回</button>
            <div class="menu-label">移动到</div>
            <div class="move-list"></div>
          </div>
        </div>
      </div>`;
    })
    .join("");
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${THEME_BOOT_SCRIPT}
<meta name="theme-color" content="#000000">
<meta name="csrf-token" content="${csrf}">
<title>文件分享站</title>
<style>
${THEME_CSS}
${HOME_CSS}
${HEADER_CSS}
</style>
</head>
<body class="${authed ? "is-authed" : "is-guest"}${setupMode ? " needs-setup" : ""}">
<div class="wrap">
  ${siteNavHtml(req, "home")}

  <section class="hero" id="heroCard">
    <div class="hero-dots" aria-hidden="true"></div>
    <div class="hero-inner">
      <div class="hero-top-row">
        <span class="hero-tag">⚡ EDGE-NATIVE FILE PIPELINE</span>
        <button type="button" class="hero-toggle" id="heroToggle">收起 ▴</button>
      </div>
      <h2><span>WPAN</span> <span class="slash">//</span> <span class="accent">FILES</span></h2>
      <p class="hero-lead">上传文件，生成分享链接，对方打开即可预览或下载</p>
      <div class="hero-chips">
        <span class="hero-chip">直传对象存储</span>
        <span class="hero-chip">密码分享</span>
        <span class="hero-chip">扩展名自动归类</span>
      </div>
    </div>
  </section>

  <div class="usage">
    <div class="usage-top"><span>存储用量</span><span>已用 <b>${fmtSize(total)}</b> · 共 ${files.length} 个文件</span></div>
    <div class="bar-track" aria-hidden="true"><div class="bar-fill" style="width:${usagePct}%"></div></div>
  </div>

  <div class="guest-upload guest-only">
    <p>${setupMode ? "要上传或管理文件，请先在右上角设置管理员密码。设置后，首页和下载仍然公开。" : "登录后可以上传、删除和管理文件夹。浏览和下载无需登录。"}</p>
  </div>
  <div class="upload-block manage-only">
    <div id="drop" role="button" tabindex="0" aria-label="上传一个或多个文件，拖到这里或按回车选择">
      <div class="icon">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/></svg>
      </div>
      <div class="big">把文件拖到这里，或点击选择</div>
      <div class="small">可一次选择多个文件 · 单个文件上限 1GB（建议 100MB 以内，传得更快更稳）· 上传后自动生成分享链接</div>
      <input id="file" type="file" multiple hidden>
    </div>
    <div class="upload-target">
      <span class="lbl" id="upload-target-label">上传后归入</span>
      <select id="upload-folder" aria-labelledby="upload-target-label">
        <option value="auto" selected>自动（按扩展名）</option>
        <option value="uncat">未分类</option>
        ${folders.map((f) => `<option value="${esc(f.id)}">${esc(f.name)}</option>`).join("")}
      </select>
      <span class="map-hint">doc / pdf → 文档 · mp4 → 视频 · htm / png → 截图 · 其他 → 未分类</span>
    </div>
  </div>

  <div id="uploads" class="uploads" hidden></div>

  <div class="workspace">
    <aside class="folders" aria-label="文件夹">
      <div class="folders-head">文件夹</div>
      <div class="folders-scroll">
        <nav class="folder-list" id="folder-list">
          <div class="folder-item is-active" data-folder="all">
            <button type="button" class="folder-main">
              <span class="folder-name">全部</span>
              <span class="folder-count" data-count-for="all">${counts.all || 0}</span>
            </button>
          </div>
          <div class="folder-item" data-folder="uncat">
            <button type="button" class="folder-main">
              <span class="folder-name">未分类</span>
              <span class="folder-count" data-count-for="uncat">${counts.uncat || 0}</span>
            </button>
          </div>
          <div class="folder-sep" role="separator"></div>
          ${folders.map((f) => folderItemHtml(f.id, f.name, counts[f.id] || 0)).join("")}
        </nav>
        <button type="button" class="btn new-folder-btn manage-only" id="new-folder-btn">+ 新建文件夹</button>
      </div>
      <div class="side-extras">
        <div class="side-sep" role="separator"></div>
        <section class="side-block" aria-labelledby="last-upload-head">
          <div class="side-head" id="last-upload-head">最后上传</div>
          ${latest ? `<div class="side-date">${esc(lastUploadAt)}</div>
          <div class="side-file" title="${esc(latest.name)}">${esc(latest.name)}</div>` : `<div class="side-file">暂无上传</div>`}
        </section>
        <div class="side-sep" role="separator"></div>
        <section class="side-block" aria-labelledby="traffic-head">
          <div class="side-head" id="traffic-head">本月下载流量</div>
          <div class="side-stat">已用 <b>${esc(fmtSize(monthBytes))}</b> / 10 GB</div>
          <div class="side-hint">本站统计，上线后开始累计，与控制台出站用量可能不同。免费档每月 10GB，超出后当月暂停、下月恢复</div>
        </section>
      </div>
      <div class="folder-selected-bar manage-only" id="folder-selected-bar" hidden>
        <span class="sel-name" id="sel-bar-name"></span>
        <button type="button" class="btn" id="sel-bar-rename">重命名</button>
        <button type="button" class="btn danger" id="sel-bar-delete">删除</button>
      </div>
    </aside>
    <section class="files" aria-label="文件列表">
      <div class="toolbar">
        <input type="search" id="q" placeholder="搜索文件名" aria-label="搜索文件名">
        <select id="kind" aria-label="按类型筛选">
          <option value="">全部类型</option>
          <option value="IMG">图片</option>
          <option value="VID">视频</option>
          <option value="AUD">音频</option>
          <option value="PDF">PDF</option>
          <option value="DOC">文档</option>
          <option value="WEB">网页</option>
          <option value="ZIP">压缩包</option>
          <option value="APP">应用</option>
          <option value="BIN">其他</option>
        </select>
        <span id="list-count" class="list-count"></span>
      </div>
      <div id="file-list">${cards}</div>
      <div class="empty" id="filter-empty"${files.length === 0 ? "" : " hidden"}>
        <div class="big" id="filter-empty-title">${files.length === 0 ? "还没有文件" : "没有符合条件的文件"}</div>
        <div id="filter-empty-sub">${files.length === 0 ? "把文件拖到上面，或点击选择上传" : "试试改一下搜索词或类型筛选"}</div>
      </div>
      <div class="pager" id="pager" hidden>
        <button type="button" class="btn" id="prev-page">上一页</button>
        <span id="page-info"></span>
        <button type="button" class="btn" id="next-page">下一页</button>
      </div>
    </section>
  </div>

  <footer>知道链接的人都能浏览和下载，请不要公开网址。<br>免费档每月下载流量 10GB，超出后当月暂停、下月恢复。</footer>
</div>
<div id="login-modal" class="pv-overlay login-modal" style="display:${openLogin ? "flex" : "none"}" role="dialog" aria-modal="true" aria-labelledby="login-modal-title">
  <div class="modal-win">
    <div class="modal-body">
      <div id="login-modal-title" class="fname" style="font-size:16px;font-weight:700;color:var(--text)">管理员登录</div>
      <p class="hint">登录后可以上传、删除和管理文件夹。浏览和下载无需登录。</p>
      <form method="post" action="/login">
        <input type="hidden" name="csrf" value="${csrf}">
        <input type="password" name="password" autocomplete="current-password" placeholder="登录密码" aria-label="登录密码" ${openLogin ? "autofocus" : ""}>
        <button class="btn primary" type="submit">登录</button>
      </form>
      <div class="err">${loginErr ? "密码不对，请再试一次" : ""}</div>
    </div>
  </div>
</div>
<div id="toast" role="status" aria-live="polite"></div>
<div id="preview" class="pv-overlay" style="display:none" role="dialog" aria-modal="true" aria-labelledby="pv-title">
  <div class="pv-win">
    <div class="pv-bar">
      <span id="pv-title">预览</span>
      <button class="pv-close" type="button" onclick="closePreview()" aria-label="关闭预览">×</button>
    </div>
    <div class="pv-body" id="pv-body"></div>
  </div>
</div>
<div id="pw-modal" class="pv-overlay" style="display:none" role="dialog" aria-modal="true" aria-labelledby="pw-modal-title">
  <div class="modal-win">
    <div class="pv-bar">
      <span id="pw-modal-title">设置分享密码</span>
      <button class="pv-close" type="button" id="pw-modal-close" aria-label="关闭">×</button>
    </div>
    <div class="modal-body">
      <div class="fname" id="pw-modal-name"></div>
      <input id="pw-modal-input" type="password" autocomplete="new-password" placeholder="输入分享密码" aria-label="分享密码">
      <p class="hint" id="pw-modal-hint">设置后，打开分享链接需要先输入密码。留空并保存，或点「清除密码」，即可取消保护。</p>
      <div class="modal-actions">
        <button type="button" class="btn" id="pw-modal-clear" hidden>清除密码</button>
        <button type="button" class="btn primary" id="pw-modal-save">保存</button>
      </div>
    </div>
  </div>
</div>
<div id="del-folder-modal" class="pv-overlay" style="display:none" role="dialog" aria-modal="true" aria-labelledby="del-folder-title">
  <div class="modal-win">
    <div class="pv-bar">
      <span id="del-folder-title">删除文件夹</span>
      <button class="pv-close" type="button" id="del-folder-close" aria-label="关闭">×</button>
    </div>
    <div class="modal-body">
      <div class="fname" id="del-folder-name"></div>
      <p class="hint" id="del-folder-hint"></p>
      <div class="modal-actions">
        <button type="button" class="btn" id="del-folder-cancel">取消</button>
        <button type="button" class="btn danger" id="del-folder-confirm">删除文件夹</button>
      </div>
    </div>
  </div>
</div>
<div id="name-folder-modal" class="pv-overlay" style="display:none" role="dialog" aria-modal="true" aria-labelledby="name-folder-title">
  <div class="modal-win">
    <div class="pv-bar">
      <span id="name-folder-title">新建文件夹</span>
      <button class="pv-close" type="button" id="name-folder-close" aria-label="关闭">×</button>
    </div>
    <div class="modal-body">
      <input id="name-folder-input" type="text" maxlength="40" placeholder="文件夹名称" aria-label="文件夹名称">
      <p class="hint">名称会显示在左侧列表里，之后还可以改。</p>
      <div class="modal-actions">
        <button type="button" class="btn" id="name-folder-cancel">取消</button>
        <button type="button" class="btn primary" id="name-folder-save">保存</button>
      </div>
    </div>
  </div>
</div>
<script>
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
  function api(url, opts = {}) {
    const headers = Object.assign({ 'x-csrf-token': csrfToken }, opts.headers || {});
    return fetch(url, Object.assign({}, opts, { headers }));
  }
  const canManage = document.body.classList.contains('is-authed');
  const needsSetup = document.body.classList.contains('needs-setup');
  const loginModal = document.getElementById('login-modal');
  function openLoginModal() {
    if (needsSetup) {
      openSetup();
      return;
    }
    if (!loginModal) return;
    loginModal.style.display = 'flex';
    const inp = loginModal.querySelector('input[name="password"]');
    if (inp) inp.focus();
  }
  function closeLoginModal() {
    if (loginModal) loginModal.style.display = 'none';
  }
  function openSetup() {
    const box = document.querySelector('details.settings-pop');
    if (box) {
      box.open = true;
      const inp = box.querySelector('input[name="new"]') || box.querySelector('input[name="old"]');
      if (inp) inp.focus();
    }
    showToast('请先设置管理员密码');
  }
  function requireManage() {
    if (canManage) return true;
    if (needsSetup) openSetup();
    else openLoginModal();
    return false;
  }
  document.getElementById('login-btn')?.addEventListener('click', openLoginModal);
  if (loginModal) {
    loginModal.addEventListener('click', function (e) { if (e.target === loginModal) closeLoginModal(); });
  }
  (function initHero() {
    var hero = document.getElementById('heroCard');
    var btn = document.getElementById('heroToggle');
    if (!hero || !btn) return;
    function update() { btn.textContent = hero.classList.contains('is-collapsed') ? '展开 ▾' : '收起 ▴'; }
    if (window.innerWidth < 640) hero.classList.add('is-collapsed');
    update();
    btn.addEventListener('click', function () {
      hero.classList.toggle('is-collapsed');
      update();
    });
  })();
  const drop = document.getElementById('drop');
  const input = document.getElementById('file');
  const toast = document.getElementById('toast');
  const uploads = document.getElementById('uploads');
  let toastTimer;
  function showToast(text) {
    toast.textContent = text;
    toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove('show'), 2600);
  }
  if (drop && input) {
  drop.addEventListener('click', () => { if (!requireManage()) return; input.click(); });
  drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (!requireManage()) return; input.click(); } });
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); if (!requireManage()) return; if (e.dataTransfer.files.length) uploadAll(e.dataTransfer.files); });
  input.addEventListener('change', () => { if (input.files.length) uploadAll(input.files); });
  }
  const PART_SIZE = 8 * 1024 * 1024;
  const PART_CONCURRENCY = 4;
  const PART_RETRIES = 3;
  const RESUME_KEY = 'wpan-upload-resume';
  function loadResumeList() {
    try {
      const raw = localStorage.getItem(RESUME_KEY);
      const list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch (err) { return []; }
  }
  function saveResumeList(list) {
    try { localStorage.setItem(RESUME_KEY, JSON.stringify(list)); } catch (err) {}
  }
  function jobMatch(a, b) {
    return a && b && a.name === b.name && Number(a.size) === Number(b.size);
  }
  function upsertResume(job) {
    const list = loadResumeList().filter(function (j) { return !jobMatch(j, job); });
    list.push(job);
    saveResumeList(list);
  }
  function removeResume(job) {
    saveResumeList(loadResumeList().filter(function (j) { return !jobMatch(j, job); }));
  }
  function findResume(file) {
    return loadResumeList().find(function (j) { return j.name === file.name && Number(j.size) === Number(file.size); }) || null;
  }
  function fileMeta(file, extra) {
    const job = {
      name: file.name,
      size: file.size,
      lastModified: file.lastModified || 0,
      type: file.type || 'application/octet-stream',
      folder_id: (document.getElementById('upload-folder') && document.getElementById('upload-folder').value) || 'auto',
      id: '',
      uploadId: '',
      parts: Math.max(1, Math.ceil(file.size / PART_SIZE)),
      done: [],
      status: 'paused'
    };
    if (extra) Object.assign(job, extra);
    return job;
  }
  function doneEntries(done) {
    if (!Array.isArray(done)) return [];
    const out = [];
    const seen = {};
    done.forEach(function (d) {
      const part = typeof d === 'number' ? d : Number(d && d.part);
      const etag = (d && typeof d === 'object' && d.etag) ? String(d.etag) : '';
      if (!Number.isInteger(part) || part < 1 || seen[part]) return;
      seen[part] = true;
      out.push({ part: part, etag: etag });
    });
    return out;
  }
  function doneCount(done) {
    return doneEntries(done).length;
  }
  function abortXhr(xhr) {
    if (xhr) { try { xhr.abort(); } catch (err) {} }
  }
  function abortInflight(ctrl) {
    abortXhr(ctrl && ctrl.xhr);
    ((ctrl && ctrl.xhrs) || []).slice().forEach(abortXhr);
  }
  async function abortServer(id, parts) {
    if (!id) return;
    try {
      await api('/upload-abort', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: id, parts: parts || 0 }) });
    } catch (err) {}
  }
  async function abortMultipart(id, uploadId) {
    if (!id || !uploadId) return;
    try {
      await api('/upload-multipart-abort', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: id, uploadId: uploadId }) });
    } catch (err) {}
  }
  function addUploadItem(name) {
    const el = document.createElement('div');
    el.className = 'upload-item';
    el.innerHTML = '<div class="row"><span class="name"></span><span class="st">准备中</span><span class="acts"></span></div><div class="bar"><div class="fill"></div></div>';
    el.querySelector('.name').textContent = name;
    const fill = el.querySelector('.fill');
    const st = el.querySelector('.st');
    const acts = el.querySelector('.acts');
    uploads.appendChild(el);
    uploads.hidden = false;
    function makeBtn(label, cls, fn) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn' + (cls ? ' ' + cls : '');
      b.textContent = label;
      b.addEventListener('click', function (e) { e.preventDefault(); e.stopPropagation(); fn(); });
      return b;
    }
    function setActs(kind) {
      acts.textContent = '';
      if (kind === 'run') {
        acts.appendChild(makeBtn('暂停', '', function () { if (item.onPause) item.onPause(); }));
        acts.appendChild(makeBtn('取消', 'danger', function () { if (item.onCancel) item.onCancel(); }));
      } else if (kind === 'paused') {
        acts.appendChild(makeBtn('续传', 'primary', function () { if (item.onResume) item.onResume(); }));
        acts.appendChild(makeBtn('取消', 'danger', function () { if (item.onCancel) item.onCancel(); }));
      } else if (kind === 'pick') {
        acts.appendChild(makeBtn('选择文件续传', 'primary', function () { if (item.onPick) item.onPick(); }));
        acts.appendChild(makeBtn('取消', 'danger', function () { if (item.onCancel) item.onCancel(); }));
      }
    }
    const item = {
      el: el,
      onPause: null,
      onCancel: null,
      onResume: null,
      onPick: null,
      setProgress: function (p) { fill.style.width = p + '%'; st.textContent = p + '%'; st.className = 'st'; },
      setStatus: function (text, cls) { st.textContent = text; st.className = 'st' + (cls ? ' ' + cls : ''); },
      setDone: function (text, ok) {
        if (ok) fill.style.width = '100%';
        st.textContent = text;
        st.className = 'st ' + (ok ? 'ok' : 'err');
        setActs('');
      },
      setMode: setActs
    };
    return item;
  }
  async function uploadAll(fileList) {
    if (!requireManage()) return;
    const files = Array.from(fileList);
    if (!files.length) return;
    uploads.hidden = false;
    let ok = 0, fail = 0, paused = 0, cancelled = 0;
    for (const file of files) {
      const item = addUploadItem(file.name);
      try {
        if (file.size > 1024 * 1024 * 1024) throw Object.assign(new Error('超过 1GB 上限'), { fatal: true });
        await uploadOne(file, item, findResume(file));
        item.setDone('完成', true);
        ok++;
      } catch (err) {
        if (err && err.paused) {
          item.setStatus((err.message && err.message !== '已暂停') ? err.message : '已暂停');
          item.setMode('paused');
          wirePausedItem(item, file, findResume(file));
          paused++;
        } else if (err && err.cancelled) {
          item.setDone('已取消', false);
          cancelled++;
        } else {
          item.setDone((err && err.message) || '失败', false);
          fail++;
        }
      }
    }
    input.value = '';
    if (ok && !paused && !fail) showToast(ok === 1 ? '上传成功' : '已上传 ' + ok + ' 个文件');
    else if (paused && !ok && !fail) showToast('上传已暂停，可点续传继续');
    else if (cancelled && !ok && !paused && !fail) showToast('已取消上传');
    else showToast('上传完成：' + ok + ' 个成功' + (paused ? '，' + paused + ' 个暂停' : '') + (fail ? '，' + fail + ' 个失败' : '') + (cancelled ? '，' + cancelled + ' 个取消' : ''));
    if (ok && !paused) setTimeout(function () { location.reload(); }, 800);
  }
  function wirePausedItem(item, file, job) {
    item.onResume = function () {
      item.setMode('run');
      uploadOne(file, item, findResume(file) || job).then(function () {
        item.setDone('完成', true);
        showToast('上传成功');
        setTimeout(function () { location.reload(); }, 800);
      }).catch(function (err) {
        if (err && err.paused) {
          item.setStatus((err.message && err.message !== '已暂停') ? err.message : '已暂停');
          item.setMode('paused');
          wirePausedItem(item, file, findResume(file));
        } else if (err && err.cancelled) {
          item.setDone('已取消', false);
        } else {
          item.setDone((err && err.message) || '失败', false);
        }
      });
    };
    item.onCancel = function () {
      const cur = findResume(file) || job || {};
      if (cur.uploadId) abortMultipart(cur.id, cur.uploadId);
      else abortServer(cur.id, cur.parts);
      removeResume(cur);
      item.setDone('已取消', false);
    };
  }
  async function readApiError(r, fallback) {
    try {
      const data = await r.json();
      if (data && data.error) return data.error;
    } catch (err) {}
    return fallback;
  }
  function onAuthFail(msg) {
    showToast(msg);
    if (needsSetup) openSetup();
    else openLoginModal();
  }
  function lastJson(text) {
    const lines = String(text || "").trim().split(/\\n+/).filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i--) {
      try { return JSON.parse(lines[i]); } catch (err) {}
    }
    return null;
  }
  function timeoutMessage(status, text) {
    if (status === 504 || /gateway time-out|openresty/i.test(String(text || ""))) {
      return "文件较大，上传超时。请强制刷新页面、登录后重试，并保持标签页开着。";
    }
    return "";
  }
  function sleep(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }
  function putDirect(url, file, contentType, onProgress, ctrl) {
    return new Promise(function (resolve, reject) {
      const xhr = new XMLHttpRequest();
      ctrl.xhr = xhr;
      xhr.open('PUT', url);
      if (contentType) xhr.setRequestHeader('Content-Type', contentType);
      xhr.upload.onprogress = function (e) {
        if (e.lengthComputable && onProgress) onProgress(Math.round(e.loaded / e.total * 100));
      };
      xhr.onload = function () {
        if (xhr.status >= 200 && xhr.status < 300) resolve();
        else reject(new Error('put:' + xhr.status));
      };
      xhr.onerror = function () { reject(new Error('put')); };
      xhr.onabort = function () {
        if (ctrl.cancelled) reject(Object.assign(new Error('已取消'), { cancelled: true, fatal: true }));
        else if (ctrl.paused) reject(Object.assign(new Error('已暂停'), { paused: true, fatal: true }));
        else reject(new Error('put'));
      };
      xhr.send(file);
    });
  }
  function putPart(url, blob, partNo, ctrl, inflight, report) {
    return new Promise(function (resolve, reject) {
      const xhr = new XMLHttpRequest();
      ctrl.xhrs = ctrl.xhrs || [];
      ctrl.xhrs.push(xhr);
      inflight.set(partNo, { loaded: 0 });
      xhr.open('PUT', url);
      xhr.upload.onprogress = function (e) {
        if (e.lengthComputable) {
          inflight.set(partNo, { loaded: e.loaded });
          if (report) report();
        }
      };
      function drop() {
        inflight.delete(partNo);
        ctrl.xhrs = (ctrl.xhrs || []).filter(function (x) { return x !== xhr; });
      }
      xhr.onload = function () {
        drop();
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(xhr.getResponseHeader('ETag') || xhr.getResponseHeader('etag') || '');
        } else reject(new Error('put:' + xhr.status));
      };
      xhr.onerror = function () { drop(); reject(new Error('put')); };
      xhr.onabort = function () {
        drop();
        if (ctrl.cancelled) reject(Object.assign(new Error('已取消'), { cancelled: true, fatal: true }));
        else if (ctrl.paused) reject(Object.assign(new Error('已暂停'), { paused: true, fatal: true }));
        else reject(new Error('put'));
      };
      xhr.send(blob);
    });
  }
  async function uploadViaDirectParts(file, item, onProgress, ctrl, resume) {
    const folder_id = (resume && resume.folder_id) || (document.getElementById('upload-folder') && document.getElementById('upload-folder').value) || 'auto';
    const total = Math.max(1, Math.ceil(file.size / PART_SIZE));
    let id = '';
    let uploadId = '';
    let doneParts = [];
    if (resume && resume.id && resume.uploadId) {
      id = resume.id;
      uploadId = resume.uploadId;
      doneParts = doneEntries(resume.done);
    } else if (resume && resume.id && !resume.uploadId) {
      abortServer(resume.id, resume.parts);
    }
    if (!id || !uploadId) {
      const init = await api('/upload-multipart-init', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: file.name, type: file.type || 'application/octet-stream', size: file.size, folder_id: folder_id }),
      });
      if (!init.ok) {
        const msg = await readApiError(init, '无法开始上传');
        if (init.status === 401) onAuthFail(msg);
        throw new Error(msg);
      }
      const started = await init.json();
      id = started.id;
      uploadId = started.uploadId;
      doneParts = [];
    }
    ctrl.uploadId = id;
    ctrl.s3UploadId = uploadId;
    function persist(status) {
      upsertResume(fileMeta(file, { folder_id: folder_id, id: id, uploadId: uploadId, parts: total, done: doneParts, status: status || 'paused' }));
    }
    persist('uploading');
    const inflight = new Map();
    function report() {
      let loaded = 0;
      for (let i = 1; i <= total; i++) {
        const start = (i - 1) * PART_SIZE;
        const size = Math.min(PART_SIZE, file.size - start);
        if (doneParts.some(function (d) { return d.part === i; })) loaded += size;
        else if (inflight.has(i)) loaded += Math.min(size, inflight.get(i).loaded || 0);
      }
      if (onProgress) onProgress(Math.min(99, Math.round(loaded / file.size * 100)));
    }
    report();
    try {
      const pending = [];
      for (let i = 1; i <= total; i++) {
        if (!doneParts.some(function (d) { return d.part === i; })) pending.push(i);
      }
      if (pending.length) {
        const urlRes = await api('/upload-multipart-urls', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: id, uploadId: uploadId, parts: pending }),
        });
        if (!urlRes.ok) {
          const msg = await readApiError(urlRes, '无法开始分片直传');
          if (urlRes.status === 401) onAuthFail(msg);
          throw new Error(msg);
        }
        const urlData = await urlRes.json();
        if (Array.isArray(urlData.listed) && urlData.listed.length) {
          urlData.listed.forEach(function (row) {
            const part = Number(row && row.part);
            const etag = row && row.etag ? String(row.etag) : '';
            if (!Number.isInteger(part) || !etag) return;
            if (!doneParts.some(function (d) { return d.part === part; })) doneParts.push({ part: part, etag: etag });
          });
          persist('uploading');
          report();
        }
        const urlMap = {};
        (urlData.urls || []).forEach(function (row) { if (row && row.part && row.url) urlMap[row.part] = row.url; });
        const queue = pending.filter(function (part) { return !doneParts.some(function (d) { return d.part === part; }); });
        async function uploadPart(partNo) {
          const start = (partNo - 1) * PART_SIZE;
          const blob = file.slice(start, Math.min(file.size, start + PART_SIZE), 'application/octet-stream');
          const partUrl = urlMap[partNo];
          if (!partUrl) throw new Error('缺少分片地址');
          let lastErr = null;
          for (let attempt = 1; attempt <= PART_RETRIES; attempt++) {
            if (ctrl.cancelled) throw Object.assign(new Error('已取消'), { cancelled: true, fatal: true });
            if (ctrl.paused) throw Object.assign(new Error('已暂停'), { paused: true, fatal: true });
            try {
              const etag = await putPart(partUrl, blob, partNo, ctrl, inflight, report);
              doneParts.push({ part: partNo, etag: etag });
              persist('uploading');
              report();
              return;
            } catch (err) {
              if (err && (err.paused || err.cancelled)) throw err;
              lastErr = err;
              if (attempt < PART_RETRIES) await sleep(400 * attempt);
            }
          }
          persist('paused');
          throw Object.assign(new Error((lastErr && lastErr.message && lastErr.message !== 'put') ? '分片上传失败，已暂停，可点续传继续' : '分片上传失败，已暂停，可点续传继续'), { paused: true, fatal: true });
        }
        let cursor = 0;
        async function worker() {
          while (true) {
            if (ctrl.cancelled) throw Object.assign(new Error('已取消'), { cancelled: true, fatal: true });
            if (ctrl.paused) throw Object.assign(new Error('已暂停'), { paused: true, fatal: true });
            const idx = cursor++;
            if (idx >= queue.length) return;
            await uploadPart(queue[idx]);
          }
        }
        const workers = [];
        const n = Math.min(PART_CONCURRENCY, queue.length);
        for (let i = 0; i < n; i++) workers.push(worker());
        try {
          await Promise.all(workers);
        } catch (err) {
          abortInflight(ctrl);
          throw err;
        }
      }
      if (ctrl.cancelled) throw Object.assign(new Error('已取消'), { cancelled: true, fatal: true });
      if (ctrl.paused) throw Object.assign(new Error('已暂停'), { paused: true, fatal: true });
      if (onProgress) onProgress(99);
      let lastMsg = '文件还差最后一步，请点续传再试';
      let finished = false;
      for (let attempt = 1; attempt <= 3; attempt++) {
        if (ctrl.cancelled) throw Object.assign(new Error('已取消'), { cancelled: true, fatal: true });
        if (ctrl.paused) throw Object.assign(new Error('已暂停'), { paused: true, fatal: true });
        const fin = await api('/upload-multipart-complete', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: id, uploadId: uploadId, name: file.name, type: file.type || 'application/octet-stream', size: file.size, folder_id: folder_id }),
        });
        if (fin.ok) { finished = true; break; }
        lastMsg = await readApiError(fin, lastMsg);
        if (fin.status === 401) { onAuthFail(lastMsg); break; }
        var missing = /还缺分片/.test(lastMsg);
        if (missing && attempt >= 2) break;
        if (attempt < 3) await sleep(500 * attempt);
      }
      if (!finished) {
        persist('paused');
        throw Object.assign(new Error(lastMsg || '文件还差最后一步，请点续传再试'), { paused: true, fatal: true });
      }
      if (onProgress) onProgress(100);
      removeResume(fileMeta(file));
    } catch (err) {
      if (err && err.cancelled) {
        await abortMultipart(id, uploadId);
        removeResume(fileMeta(file));
        throw err;
      }
      if (err && err.paused) {
        persist('paused');
        throw err;
      }
      persist('paused');
      throw Object.assign(new Error((err && err.message) || '分片上传失败，已暂停，可点续传继续'), { paused: true, fatal: true });
    }
  }
  async function uploadOne(file, item, resumeFrom) {
    const ctrl = { xhr: null, xhrs: [], paused: false, cancelled: false, uploadId: '', s3UploadId: '' };
    item.onPause = function () { ctrl.paused = true; abortInflight(ctrl); };
    item.onCancel = function () {
      ctrl.cancelled = true;
      ctrl.paused = false;
      abortInflight(ctrl);
      if (ctrl.s3UploadId) abortMultipart(ctrl.uploadId, ctrl.s3UploadId);
      else if (ctrl.uploadId) abortServer(ctrl.uploadId, (resumeFrom && resumeFrom.parts) || 0);
    };
    item.setMode('run');
    const mime = file.type || 'application/octet-stream';
    const folder_id = (resumeFrom && resumeFrom.folder_id) || (document.getElementById('upload-folder') && document.getElementById('upload-folder').value) || 'auto';
    const completeBody = function (id) {
      return JSON.stringify({ id: id, name: file.name, type: mime, size: file.size, folder_id: folder_id });
    };
    const useMultipart = file.size > PART_SIZE || (resumeFrom && resumeFrom.uploadId);
    if (useMultipart) {
      await uploadViaDirectParts(file, item, function (p) { item.setProgress(p); }, ctrl, resumeFrom);
      return;
    }
    try {
      const r = await api('/upload-url', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: file.name, type: mime, size: file.size }) });
      if (!r.ok) {
        const msg = await readApiError(r, '无法开始上传');
        if (r.status === 401 || r.status === 403) throw Object.assign(new Error(msg), { fatal: true, auth: r.status === 401 });
        throw new Error('url');
      }
      const data = await r.json();
      const id = data.id;
      const url = data.url;
      const signedType = data.type || mime;
      ctrl.uploadId = id;
      item.onCancel = function () {
        ctrl.cancelled = true;
        ctrl.paused = false;
        abortInflight(ctrl);
        abortServer(id, 0);
        removeResume(fileMeta(file));
      };
      await putDirect(url, file, signedType, function (p) { item.setProgress(p); }, ctrl);
      let c = await api('/complete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: completeBody(id) });
      if (!c.ok) {
        const first = await readApiError(c, '登记失败');
        if (c.status === 401 || c.status === 403) throw Object.assign(new Error(first), { fatal: true, auth: c.status === 401 });
        await new Promise(function (resolve) { setTimeout(resolve, 800); });
        c = await api('/complete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: completeBody(id) });
        if (!c.ok) {
          const msg = await readApiError(c, first || '登记失败');
          if (c.status === 401 || c.status === 403) throw Object.assign(new Error(msg), { fatal: true, auth: c.status === 401 });
          throw Object.assign(new Error(msg || '登记失败'), { fatal: true, uploaded: true });
        }
      }
      removeResume(fileMeta(file));
    } catch (e) {
      if (e && e.auth) onAuthFail(e.message);
      if (e && e.cancelled) {
        if (ctrl.uploadId) await abortServer(ctrl.uploadId, 0);
        removeResume(fileMeta(file));
        throw e;
      }
      if (e && e.paused) {
        if (ctrl.uploadId) await abortServer(ctrl.uploadId, 0);
        upsertResume(fileMeta(file, { folder_id: folder_id, id: '', done: [], status: 'paused' }));
        throw e;
      }
      if (e && e.fatal) throw e;
      if (ctrl.uploadId) await abortServer(ctrl.uploadId, 0);
      var raw = (e && e.message) || '';
      var msg = '直传到存储桶失败，已停止，不会改走分片转发';
      if (raw === 'url') msg = '无法开始直传，已停止，不会改走分片转发';
      else if (/^put:\d+$/.test(raw)) msg = '直传到存储桶失败（' + raw.slice(4) + '），已停止，不会改走分片转发';
      else if (raw && raw !== 'put') msg = raw;
      throw new Error(msg);
    }
  }
  function restorePausedJobs() {
    if (!canManage || !uploads) return;
    const list = loadResumeList();
    if (!list.length) return;
    uploads.hidden = false;
    list.forEach(function (job) {
      const item = addUploadItem(job.name);
      const pct = job.parts ? Math.round((doneCount(job.done) / job.parts) * 100) : 0;
      item.setProgress(pct);
      item.setStatus('已暂停，请选择同一文件后续传');
      item.setMode('pick');
      item.onPick = function () {
        const helper = document.createElement('input');
        helper.type = 'file';
        helper.addEventListener('change', function () {
          const f = helper.files && helper.files[0];
          if (!f) return;
          if (f.name !== job.name || Number(f.size) !== Number(job.size)) {
            showToast('请选择同一个文件：' + job.name);
            return;
          }
          item.setMode('run');
          uploadOne(f, item, findResume(f) || job).then(function () {
            item.setDone('完成', true);
            showToast('上传成功');
            setTimeout(function () { location.reload(); }, 800);
          }).catch(function (err) {
            if (err && err.paused) {
              item.setStatus((err.message && err.message !== '已暂停') ? err.message : '已暂停');
              item.setMode('paused');
              wirePausedItem(item, f, findResume(f) || job);
            } else if (err && err.cancelled) {
              item.setDone('已取消', false);
            } else {
              item.setDone((err && err.message) || '失败', false);
            }
          });
        });
        helper.click();
      };
      item.onCancel = function () {
        if (job.uploadId) abortMultipart(job.id, job.uploadId);
        else abortServer(job.id, job.parts);
        removeResume(job);
        item.setDone('已取消', false);
      };
    });
  }
  if (canManage) restorePausedJobs();

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try { return document.execCommand('copy'); }
    finally { document.body.removeChild(ta); }
  }
  function copyLink(id) {
    const url = location.origin + '/f/' + id;
    const done = () => showToast('链接已复制，发给别人就能打开');
    const fail = () => showToast('复制失败，请手动复制：' + url);
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(url).then(done).catch(() => { if (fallbackCopy(url)) done(); else fail(); });
    } else if (fallbackCopy(url)) done();
    else fail();
  }
  const pwModal = document.getElementById('pw-modal');
  const pwInput = document.getElementById('pw-modal-input');
  const pwClear = document.getElementById('pw-modal-clear');
  let pwModalId = '';
  let pwModalHas = false;
  let pwModalOpener = null;
  function closePwModal() {
    pwModal.style.display = 'none';
    pwInput.value = '';
    if (pwModalOpener && typeof pwModalOpener.focus === 'function') pwModalOpener.focus();
    pwModalOpener = null;
  }
  function setFilePassword(id, has, ev) {
    if (!requireManage()) return;
    pwModalId = id;
    pwModalHas = has;
    pwModalOpener = ev && ev.currentTarget ? ev.currentTarget : document.activeElement;
    const card = document.querySelector('[data-id="' + id + '"]');
    const name = card ? card.querySelector('.fname').textContent : '';
    document.getElementById('pw-modal-title').textContent = has ? '修改分享密码' : '设置分享密码';
    document.getElementById('pw-modal-name').textContent = name;
    document.getElementById('pw-modal-hint').textContent = has
      ? '输入新密码后保存。留空并保存，或点「清除密码」，即可取消保护。'
      : '设置后，打开分享链接需要先输入密码。';
    pwClear.hidden = !has;
    pwInput.value = '';
    pwModal.style.display = 'flex';
    pwInput.focus();
  }
  async function submitFilePassword(pw) {
    const r = await api('/set-file-password/' + pwModalId, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: pw }) });
    if (r.ok) { closePwModal(); showToast(pw ? '密码已更新' : '已取消密码保护'); setTimeout(() => location.reload(), 500); }
    else showToast('设置失败');
  }
  document.getElementById('pw-modal-save').addEventListener('click', () => submitFilePassword(pwInput.value.trim()));
  document.getElementById('pw-modal-clear').addEventListener('click', () => submitFilePassword(''));
  document.getElementById('pw-modal-close').addEventListener('click', closePwModal);
  pwModal.addEventListener('click', (e) => { if (e.target.id === 'pw-modal') closePwModal(); });
  pwInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitFilePassword(pwInput.value.trim()); } });

  function preview(id, tag) {
    const card = document.querySelector('[data-id="' + id + '"]');
    document.getElementById('pv-title').textContent = card ? card.querySelector('.fname').textContent : '预览';
    document.getElementById('preview').style.display = 'flex';
    // 有密码的文件：先输密码，解锁后才能预览
    if (card && card.dataset.locked === '1') {
      const body = document.getElementById('pv-body');
      body.innerHTML = '<div class="pv-lock"><div class="big">这个文件有密码</div><div class="small">输入分享密码后按回车</div><input id="pv-pw" type="password" autocomplete="off" placeholder="分享密码"><div class="err" id="pv-err"></div></div>';
      const input = document.getElementById('pv-pw');
      input.focus();
      input.addEventListener('keydown', async (e) => {
        if (e.key !== 'Enter') return;
        const r = await api('/unlock/' + id, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: input.value }) });
        if (r.ok) loadPreview(id, tag);
        else document.getElementById('pv-err').textContent = '密码不对，请再试一次';
      });
      return;
    }
    loadPreview(id, tag);
  }
  function loadPreview(id, tag) {
    const body = document.getElementById('pv-body');
    const url = '/view/' + id;
    if (tag === 'IMG') body.innerHTML = '<img src="' + url + '" alt="">';
    else if (tag === 'VID') body.innerHTML = '<video src="' + url + '" controls></video>';
    else if (tag === 'AUD') body.innerHTML = '<audio src="' + url + '" controls></audio>';
    else if (tag === 'PDF') body.innerHTML = '<iframe src="' + url + '" title="PDF 预览"></iframe>';
    else {
      body.innerHTML = '<pre>加载中…</pre>';
      fetch(url).then(r => r.text()).then(t => {
        body.innerHTML = '';
        const pre = document.createElement('pre');
        pre.textContent = t.slice(0, 100000) + (t.length > 100000 ? '\\n…（太长，只显示前 100KB）' : '');
        body.appendChild(pre);
      }).catch(() => { body.innerHTML = '<pre>预览加载失败</pre>'; });
    }
  }
  function closePreview() {
    document.getElementById('preview').style.display = 'none';
    document.getElementById('pv-body').innerHTML = '';
  }
  document.getElementById('preview').addEventListener('click', (e) => { if (e.target.id === 'preview') closePreview(); });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const delF = document.getElementById('del-folder-modal');
    const nameF = document.getElementById('name-folder-modal');
    if (delF && delF.style.display !== 'none') { delF.style.display = 'none'; return; }
    if (nameF && nameF.style.display !== 'none') { nameF.style.display = 'none'; return; }
    if (pwModal.style.display !== 'none') { closePwModal(); return; }
    if (document.getElementById('preview').style.display !== 'none') closePreview();
  });
  (function initFoldersAndList() {
    const list = document.getElementById('file-list');
    const q = document.getElementById('q');
    const kind = document.getElementById('kind');
    const count = document.getElementById('list-count');
    const empty = document.getElementById('filter-empty');
    const emptyTitle = document.getElementById('filter-empty-title');
    const emptySub = document.getElementById('filter-empty-sub');
    const pager = document.getElementById('pager');
    const pageInfo = document.getElementById('page-info');
    const prev = document.getElementById('prev-page');
    const next = document.getElementById('next-page');
    const uploadSelect = document.getElementById('upload-folder');
    const folderList = document.getElementById('folder-list');
    const selBar = document.getElementById('folder-selected-bar');
    const selBarName = document.getElementById('sel-bar-name');
    const PAGE_SIZE = 7;
    let page = 1;
    let currentFolder = 'all';
    const SYSTEM = { all: 1, uncat: 1 };

    function folderName(id) {
      if (id === 'all') return '全部';
      if (id === 'uncat') return '未分类';
      const el = document.querySelector('.folder-item[data-folder="' + CSS.escape(id) + '"] .folder-name');
      return el ? el.textContent.trim() : id;
    }
    function customFolders() {
      return Array.from(document.querySelectorAll(".folder-item[data-custom='1']")).map(function (el) {
        return { id: el.dataset.folder, name: el.querySelector('.folder-name').textContent.trim() };
      });
    }
    function refreshUploadOptions(keep) {
      if (!uploadSelect) return;
      const cur = keep !== undefined ? keep : uploadSelect.value;
      const options = [['auto', '自动（按扩展名）'], ['uncat', '未分类']].concat(customFolders().map(function (f) { return [f.id, f.name]; }));
      uploadSelect.innerHTML = options.map(function (pair) {
        return '<option value="' + pair[0] + '"></option>';
      }).join('');
      Array.from(uploadSelect.options).forEach(function (opt, i) { opt.textContent = options[i][1]; });
      uploadSelect.value = options.some(function (pair) { return pair[0] === cur; }) ? cur : 'auto';
    }
    function moveFolderOptions(current) {
      return [['uncat', '未分类']].concat(customFolders().map(function (f) { return [f.id, f.name]; }))
        .filter(function (pair) { return pair[0] !== current; });
    }
    function fillMoveMenu(card) {
      const box = card.querySelector('.move-list');
      if (!box) return;
      box.textContent = '';
      moveFolderOptions(card.dataset.folder).forEach(function (pair) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'menu-item';
        b.setAttribute('role', 'menuitem');
        b.dataset.act = 'move-to';
        b.dataset.folder = pair[0];
        b.textContent = pair[1];
        box.appendChild(b);
      });
    }
    function refreshAllMoveMenus() {
      if (!list) return;
      list.querySelectorAll('.card').forEach(fillMoveMenu);
    }
    var openCardMenu = null;
    function closeCardMenu() {
      document.querySelectorAll('.card-menu').forEach(function (menu) {
        menu.hidden = true;
        var root = menu.querySelector('[data-panel="root"]');
        var move = menu.querySelector('[data-panel="move"]');
        if (root) root.hidden = false;
        if (move) move.hidden = true;
      });
      document.querySelectorAll('.more-btn[aria-expanded="true"]').forEach(function (btn) {
        btn.setAttribute('aria-expanded', 'false');
      });
      var prev = openCardMenu;
      openCardMenu = null;
      return prev;
    }
    function showMenuPanel(menu, name) {
      menu.querySelectorAll('.menu-panel').forEach(function (p) { p.hidden = p.dataset.panel !== name; });
      var first = menu.querySelector('.menu-panel:not([hidden]) .menu-item');
      if (first) first.focus();
    }
    function openCardMore(card, btn) {
      var already = openCardMenu === card;
      closeCardMenu();
      if (already) { btn.focus(); return; }
      var menu = card.querySelector('.card-menu');
      if (!menu) return;
      fillMoveMenu(card);
      menu.hidden = false;
      btn.setAttribute('aria-expanded', 'true');
      openCardMenu = card;
      showMenuPanel(menu, 'root');
    }
    async function moveCardTo(card, dest) {
      if (!requireManage()) return;
      var r = await api('/move-file/' + encodeURIComponent(card.dataset.id), {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ folder_id: dest === 'uncat' ? null : dest })
      });
      if (!r.ok) {
        var msg = '移动失败';
        try { msg = (await r.json()).error || msg; } catch (err) {}
        showToast(msg);
        return;
      }
      card.dataset.folder = dest;
      var mark = card.querySelector('.folder-mark');
      if (mark) mark.textContent = ' · ' + folderName(dest);
      refreshAllMoveMenus();
      recount();
      apply();
      showToast('已移到「' + folderName(dest) + '」');
    }
    function recount() {
      const cards = list ? Array.from(list.querySelectorAll('.card')) : [];
      const map = { all: cards.length };
      cards.forEach(function (c) {
        const id = c.dataset.folder || 'uncat';
        map[id] = (map[id] || 0) + 1;
      });
      document.querySelectorAll('[data-count-for]').forEach(function (el) {
        el.textContent = String(map[el.getAttribute('data-count-for')] || 0);
      });
      return map;
    }
    function apply() {
      if (!list || !q || !kind || !count || !empty || !pager) return;
      const needle = (q.value || '').trim().toLowerCase();
      const k = kind.value;
      const cards = Array.from(list.querySelectorAll('.card'));
      const matched = cards.filter(function (c) {
        const name = (c.getAttribute('data-name') || '').toLowerCase();
        const ck = c.getAttribute('data-kind') || '';
        const cf = c.getAttribute('data-folder') || 'uncat';
        const inFolder = currentFolder === 'all' || cf === currentFolder;
        return inFolder && (!needle || name.includes(needle)) && (!k || ck === k);
      });
      const pages = Math.max(1, Math.ceil(matched.length / PAGE_SIZE));
      if (page > pages) page = pages;
      if (page < 1) page = 1;
      cards.forEach(function (c) {
        c.style.display = 'none';
        const mark = c.querySelector('.folder-mark');
        if (mark) mark.style.display = currentFolder === 'all' ? '' : 'none';
      });
      const start = (page - 1) * PAGE_SIZE;
      matched.slice(start, start + PAGE_SIZE).forEach(function (c) { c.style.display = ''; });
      empty.hidden = matched.length !== 0;
      if (emptyTitle && emptySub) {
        if (cards.length === 0) {
          emptyTitle.textContent = '还没有文件';
          emptySub.textContent = '把文件拖到上面，或点击选择上传';
        } else if (matched.length === 0 && currentFolder !== 'all' && !needle && !k) {
          emptyTitle.textContent = '这个文件夹还没有文件';
          emptySub.textContent = '可以把文件移过来，或上传时选这个文件夹';
        } else {
          emptyTitle.textContent = '没有符合条件的文件';
          emptySub.textContent = '试试改一下搜索词或类型筛选';
        }
      }
      const totalInFolder = currentFolder === 'all' ? cards.length : cards.filter(function (c) {
        return (c.getAttribute('data-folder') || 'uncat') === currentFolder;
      }).length;
      count.textContent = (needle || k)
        ? ('显示 ' + matched.length + ' / 共 ' + totalInFolder + ' 个')
        : ('共 ' + matched.length + ' 个');
      const needPager = matched.length > PAGE_SIZE;
      pager.hidden = !needPager;
      if (needPager) {
        pageInfo.textContent = page + ' / ' + pages;
        prev.disabled = page <= 1;
        next.disabled = page >= pages;
      }
      requestAnimationFrame(markExpandableNames);
    }
    function markExpandableNames() {
      if (!list) return;
      list.querySelectorAll('.fname').forEach(function (el) {
        var card = el.closest('.card');
        if (card && card.style.display === 'none') {
          el.classList.remove('is-expanded', 'is-expandable');
          el.removeAttribute('aria-expanded');
          el.removeAttribute('role');
          el.removeAttribute('tabindex');
          return;
        }
        if (el.classList.contains('is-expanded')) {
          el.classList.add('is-expandable');
          el.setAttribute('role', 'button');
          el.setAttribute('tabindex', '0');
          el.setAttribute('aria-expanded', 'true');
          return;
        }
        var overflow = el.scrollWidth > el.clientWidth + 1;
        el.classList.toggle('is-expandable', overflow);
        if (overflow) {
          el.setAttribute('role', 'button');
          el.setAttribute('tabindex', '0');
          el.setAttribute('aria-expanded', 'false');
        } else {
          el.removeAttribute('aria-expanded');
          el.removeAttribute('role');
          el.removeAttribute('tabindex');
        }
      });
    }
    function toggleFname(el) {
      if (!el || !el.classList.contains('is-expandable') && !el.classList.contains('is-expanded')) return;
      var open = !el.classList.contains('is-expanded');
      list.querySelectorAll('.fname.is-expanded').forEach(function (other) {
        if (other !== el) {
          other.classList.remove('is-expanded');
          other.setAttribute('aria-expanded', 'false');
        }
      });
      el.classList.toggle('is-expanded', open);
      el.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (!open) requestAnimationFrame(markExpandableNames);
    }
    function selectFolder(id, syncUpload) {
      currentFolder = id;
      document.querySelectorAll('.folder-item').forEach(function (el) {
        el.classList.toggle('is-active', el.dataset.folder === id);
      });
      const custom = !!document.querySelector('.folder-item[data-folder="' + CSS.escape(id) + '"][data-custom="1"]');
      if (custom) {
        selBar.hidden = false;
        selBar.classList.add('is-on');
        selBarName.textContent = '已选「' + folderName(id) + '」';
      } else {
        selBar.hidden = true;
        selBar.classList.remove('is-on');
      }
      if (syncUpload && uploadSelect) uploadSelect.value = id === 'all' ? 'auto' : id;
      page = 1;
      apply();
    }

    const delModal = document.getElementById('del-folder-modal');
    let pendingDelete = null;
    function openDelete(id) {
      if (!requireManage()) return;
      pendingDelete = id;
      const n = recount()[id] || 0;
      document.getElementById('del-folder-name').textContent = folderName(id);
      document.getElementById('del-folder-hint').innerHTML = '删除后，该文件夹里的 <strong>' + n + '</strong> 个文件会移到「未分类」，文件本身不会被删除。此操作不可撤销。';
      delModal.style.display = 'flex';
    }
    function closeDelete() { delModal.style.display = 'none'; pendingDelete = null; }
    document.getElementById('del-folder-close').addEventListener('click', closeDelete);
    document.getElementById('del-folder-cancel').addEventListener('click', closeDelete);
    delModal.addEventListener('click', function (e) { if (e.target === delModal) closeDelete(); });
    document.getElementById('del-folder-confirm').addEventListener('click', async function () {
      if (!pendingDelete) return;
      const id = pendingDelete;
      const r = await api('/delete-folder/' + encodeURIComponent(id), { method: 'POST' });
      if (!r.ok) {
        let msg = '删除失败';
        try { msg = (await r.json()).error || msg; } catch (e) {}
        showToast(msg);
        return;
      }
      if (list) list.querySelectorAll('.card[data-folder="' + CSS.escape(id) + '"]').forEach(function (card) {
        card.dataset.folder = 'uncat';
        const mark = card.querySelector('.folder-mark');
        if (mark) mark.textContent = ' · 未分类';
      });
      const item = document.querySelector('.folder-item[data-folder="' + CSS.escape(id) + '"]');
      if (item) item.remove();
      closeDelete();
      refreshUploadOptions(uploadSelect && uploadSelect.value === id ? 'auto' : undefined);
      refreshAllMoveMenus();
      recount();
      selectFolder(currentFolder === id ? 'uncat' : currentFolder, false);
      showToast('文件夹已删除，文件已移到「未分类」');
    });

    const nameModal = document.getElementById('name-folder-modal');
    const nameInput = document.getElementById('name-folder-input');
    const nameTitle = document.getElementById('name-folder-title');
    let renameId = null;
    function openCreate() {
      if (!requireManage()) return;
      renameId = null;
      nameTitle.textContent = '新建文件夹';
      nameInput.value = '';
      nameModal.style.display = 'flex';
      setTimeout(function () { nameInput.focus(); }, 30);
    }
    function openRename(id) {
      if (!requireManage()) return;
      renameId = id;
      nameTitle.textContent = '重命名文件夹';
      nameInput.value = folderName(id);
      nameModal.style.display = 'flex';
      setTimeout(function () { nameInput.focus(); nameInput.select(); }, 30);
    }
    function closeName() { nameModal.style.display = 'none'; renameId = null; }
    document.getElementById('new-folder-btn').addEventListener('click', openCreate);
    document.getElementById('sel-bar-rename').addEventListener('click', function () {
      if (currentFolder && !SYSTEM[currentFolder]) openRename(currentFolder);
    });
    document.getElementById('sel-bar-delete').addEventListener('click', function () {
      if (currentFolder && !SYSTEM[currentFolder]) openDelete(currentFolder);
    });
    document.getElementById('name-folder-close').addEventListener('click', closeName);
    document.getElementById('name-folder-cancel').addEventListener('click', closeName);
    nameModal.addEventListener('click', function (e) { if (e.target === nameModal) closeName(); });
    async function saveFolderName() {
      const name = (nameInput.value || '').trim();
      if (!name) { nameInput.focus(); return; }
      if (renameId) {
        const r = await api('/rename-folder/' + encodeURIComponent(renameId), {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: name })
        });
        if (!r.ok) {
          let msg = '重命名失败';
          try { msg = (await r.json()).error || msg; } catch (e) {}
          showToast(msg);
          return;
        }
        const item = document.querySelector('.folder-item[data-folder="' + CSS.escape(renameId) + '"]');
        if (item) {
          item.querySelector('.folder-name').textContent = name;
          const rn = item.querySelector('[data-act="rename"]');
          const del = item.querySelector('[data-act="delete"]');
          if (rn) rn.setAttribute('aria-label', '重命名 ' + name);
          if (del) del.setAttribute('aria-label', '删除 ' + name);
        }
        if (list) list.querySelectorAll('.card[data-folder="' + CSS.escape(renameId) + '"] .folder-mark').forEach(function (m) {
          m.textContent = ' · ' + name;
        });
        refreshUploadOptions(uploadSelect ? uploadSelect.value : undefined);
        refreshAllMoveMenus();
        if (currentFolder === renameId) selBarName.textContent = '已选「' + name + '」';
        showToast('已重命名为「' + name + '」');
      } else {
        const r = await api('/folders', {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: name })
        });
        if (!r.ok) {
          let msg = '创建失败';
          try { msg = (await r.json()).error || msg; } catch (e) {}
          showToast(msg);
          return;
        }
        const data = await r.json();
        const item = document.createElement('div');
        item.className = 'folder-item';
        item.dataset.folder = data.id;
        item.dataset.custom = '1';
        item.innerHTML = '<button type="button" class="folder-main"><span class="folder-name"></span><span class="folder-count" data-count-for="" >0</span></button>' +
          '<div class="folder-actions">' +
          '<button type="button" class="icon-btn" data-act="rename" title="重命名">' +
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg></button>' +
          '<button type="button" class="icon-btn danger" data-act="delete" title="删除">' +
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/></svg></button>' +
          '</div>';
        item.querySelector('.folder-name').textContent = data.name;
        const countEl = item.querySelector('[data-count-for]');
        countEl.setAttribute('data-count-for', data.id);
        item.querySelector('[data-act="rename"]').setAttribute('aria-label', '重命名 ' + data.name);
        item.querySelector('[data-act="delete"]').setAttribute('aria-label', '删除 ' + data.name);
        folderList.appendChild(item);
        refreshUploadOptions(uploadSelect ? uploadSelect.value : undefined);
        refreshAllMoveMenus();
        showToast('已新建「' + data.name + '」');
      }
      closeName();
    }
    document.getElementById('name-folder-save').addEventListener('click', saveFolderName);
    nameInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); saveFolderName(); } });

    folderList.addEventListener('click', function (e) {
      const act = e.target.closest('[data-act]');
      const item = e.target.closest('.folder-item');
      if (!item) return;
      if (act) {
        e.preventDefault();
        if (act.dataset.act === 'delete') openDelete(item.dataset.folder);
        if (act.dataset.act === 'rename') openRename(item.dataset.folder);
        return;
      }
      if (e.target.closest('.folder-main')) selectFolder(item.dataset.folder, true);
    });

    if (list) list.addEventListener('click', function (e) {
      var fnameEl = e.target.closest('.fname');
      if (fnameEl && list.contains(fnameEl)) {
        toggleFname(fnameEl);
        if (!e.target.closest('.card-menu') && !e.target.closest('.more-btn')) closeCardMenu();
        return;
      }
      var actEl = e.target.closest('[data-act]');
      if (!actEl) {
        if (!e.target.closest('.card-menu') && !e.target.closest('.more-btn')) closeCardMenu();
        return;
      }
      var act = actEl.dataset.act;
      var card = actEl.closest('.card');
      if (act === 'more') {
        e.preventDefault();
        e.stopPropagation();
        openCardMore(card, actEl);
        return;
      }
      if (act === 'password') {
        e.preventDefault();
        closeCardMenu();
        setFilePassword(card.dataset.id, card.dataset.locked === '1', e);
        return;
      }
      if (act === 'preview') {
        e.preventDefault();
        closeCardMenu();
        preview(card.dataset.id, card.dataset.kind);
        return;
      }
      if (act === 'move') {
        e.preventDefault();
        showMenuPanel(actEl.closest('.card-menu'), 'move');
        return;
      }
      if (act === 'move-back') {
        e.preventDefault();
        showMenuPanel(actEl.closest('.card-menu'), 'root');
        return;
      }
      if (act === 'move-to') {
        e.preventDefault();
        var dest = actEl.dataset.folder;
        closeCardMenu();
        moveCardTo(card, dest);
        return;
      }
    });
    document.addEventListener('click', function (e) {
      if (!e.target.closest('.card-menu') && !e.target.closest('.more-btn')) closeCardMenu();
    });
    document.addEventListener('keydown', function (e) {
      if (!openCardMenu) return;
      if (e.key === 'Escape') {
        var btn = openCardMenu.querySelector('.more-btn');
        closeCardMenu();
        if (btn) btn.focus();
        e.preventDefault();
        return;
      }
      var menu = openCardMenu.querySelector('.card-menu');
      if (!menu || menu.hidden) return;
      var panel = menu.querySelector('.menu-panel:not([hidden])');
      var items = panel ? Array.from(panel.querySelectorAll('.menu-item')) : [];
      if (!items.length) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        var i = items.indexOf(document.activeElement);
        var next = e.key === 'ArrowDown'
          ? items[(i + 1) % items.length]
          : items[(i - 1 + items.length) % items.length];
        next.focus();
      } else if (e.key === 'Home') { e.preventDefault(); items[0].focus(); }
      else if (e.key === 'End') { e.preventDefault(); items[items.length - 1].focus(); }
    });

    if (q) q.addEventListener('input', function () { page = 1; apply(); });
    if (kind) kind.addEventListener('change', function () { page = 1; apply(); });
    if (prev) prev.addEventListener('click', function () { page--; apply(); });
    if (next) next.addEventListener('click', function () { page++; apply(); });
    if (list) list.addEventListener('keydown', function (e) {
      var fnameEl = e.target.closest && e.target.closest('.fname');
      if (!fnameEl || !list.contains(fnameEl)) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        toggleFname(fnameEl);
      }
    });
    window.addEventListener('resize', function () { requestAnimationFrame(markExpandableNames); });

    refreshUploadOptions('auto');
    refreshAllMoveMenus();
    recount();
    selectFolder('all', true);
  })();
</script>
${THEME_SWITCH_SCRIPT}
</body>
</html>`;
  return htmlPage(req, html);
}

async function handleUpload(req: Request): Promise<Response> {
  // 前端把文件本身作为请求体发过来，文件名/类型放在请求头里。
  // 服务端把收到的内容流式转发到桶存储（预签名直传），不把整个文件读进内存。
  // 平台要求 60 秒内必须开始返回，否则客户端会收到 504。大文件先立刻写出流，
  // 再边收边传到桶，并用换行心跳避免连接被当成空闲。
  const rawName = req.headers.get("x-file-name");
  if (!rawName || !req.body) {
    return Response.json({ error: "没有收到文件" }, { status: 400 });
  }
  const name = decodeURIComponent(rawName);
  const mime = req.headers.get("x-file-type") || "application/octet-stream";
  const declared = Number(req.headers.get("content-length") || 0);
  if (declared > MAX_FILE_SIZE) {
    return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
  }
  const body = req.body;
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter();
  const enc = new TextEncoder();
  const writeText = (s: string) => writer.write(enc.encode(s));
  // 先写出足够大的一块，避免代理把单个换行缓冲住，仍然触发 60 秒超时
  const firstFlush = writeText("\n".repeat(4096));
  void (async () => {
    let tooLarge = false;
    let id = "";
    const beat = setInterval(() => { writeText("\n").catch(() => {}); }, 3000);
    try {
      await firstFlush;
      const folderId = await resolveUploadFolder(req.headers.get("x-folder-id"), name);
      id = newId();
      let size = 0;
      const counter = new TransformStream({
        transform(chunk, controller) {
          size += chunk.byteLength;
          if (size > MAX_FILE_SIZE) {
            tooLarge = true;
            throw new Error("too-large");
          }
          controller.enqueue(chunk);
        },
      });
      const putUrl = s3.presign(id, { method: "PUT", expiresIn: 3600 });
      const res = await fetch(putUrl, {
        method: "PUT",
        body: body.pipeThrough(counter),
        headers: declared > 0 ? { "content-length": String(declared) } : undefined,
        // @ts-ignore 流式请求体需要 duplex
        duplex: "half",
      });
      if (!res.ok) throw new Error("bucket PUT failed: " + res.status);
      if (!(await s3.file(id).exists())) {
        throw new Error("object missing after PUT");
      }
      await sql`
        INSERT INTO file_meta (id, name, mime, size, folder_id)
        VALUES (${id}, ${name}, ${mime}, ${size}, ${folderId})
      `;
      await writeText(JSON.stringify({ id, url: "/f/" + id }));
    } catch (e) {
      if (id) try { await s3.delete(id); } catch {}
      console.error(e);
      const msg = tooLarge ? "文件超过 1GB 上限" : "文件保存失败，请重试";
      try { await writeText(JSON.stringify({ error: msg })); } catch {}
    } finally {
      clearInterval(beat);
      try { await writer.close(); } catch {}
    }
  })();
  return new Response(readable, {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-accel-buffering": "no",
    },
  });
}

// 浏览器直传的 S3 分片（CreateMultipartUpload / 预签名 UploadPart / Complete / Abort）。
// 走存储桶自己的分片协议，不经过 /upload-part 的服务器转发。
// Bun.S3Client 只提供对象级 presign 和 writer 内部的分片，没有这些 API，
// 所以这里用与 Bun 相同的 SigV4（region=auto、path-style、UNSIGNED-PAYLOAD）自行签名。
const MULTIPART_PART_SIZE = 8 * 1024 * 1024;
const MULTIPART_MAX_PARTS = 128;

function s3HashHex(data: string | Uint8Array): string {
  return new Bun.CryptoHasher("sha256").update(data).digest("hex");
}
function s3Hmac(key: string | Uint8Array, data: string): Uint8Array {
  return new Uint8Array(new Bun.CryptoHasher("sha256", key).update(data).digest());
}
function s3HmacHex(key: Uint8Array, data: string): string {
  return new Bun.CryptoHasher("sha256", key).update(data).digest("hex");
}
function amzDateNow(d = new Date()): { amzDate: string; date: string } {
  const iso = d.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return { amzDate: iso, date: iso.slice(0, 8) };
}
function encodeRfc3986(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}
function canonicalQuery(params: Record<string, string>): string {
  return Object.keys(params)
    .sort()
    .map((k) => encodeRfc3986(k) + "=" + encodeRfc3986(params[k]!))
    .join("&");
}
function s3Config() {
  const origin = String(store.url || "").replace(/\/+$/, "") || "https://t3.storage.dev";
  const host = new URL(origin).host;
  return {
    origin,
    host,
    bucket: String(store.bucket || ""),
    region: "auto",
    accessKeyId: String(store.accessKeyId || ""),
    secretAccessKey: String(store.secretAccessKey || ""),
  };
}
function s3SigningKey(secret: string, date: string, region: string): Uint8Array {
  const kDate = s3Hmac("AWS4" + secret, date);
  const kRegion = s3Hmac(kDate, region);
  const kService = s3Hmac(kRegion, "s3");
  return s3Hmac(kService, "aws4_request");
}
function objectPath(bucket: string, key: string): string {
  return `/${bucket}/${key}`;
}
function signedS3Url(key: string, method: string, query: Record<string, string>, expiresIn: number): string {
  const cfg = s3Config();
  const { amzDate, date } = amzDateNow();
  const params: Record<string, string> = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${cfg.accessKeyId}/${date}/${cfg.region}/s3/aws4_request`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(expiresIn),
    "X-Amz-SignedHeaders": "host",
    ...query,
  };
  const path = objectPath(cfg.bucket, key);
  const qs = canonicalQuery(params);
  const canonical = `${method}\n${path}\n${qs}\nhost:${cfg.host}\n\nhost\nUNSIGNED-PAYLOAD`;
  const scope = `${date}/${cfg.region}/s3/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${s3HashHex(canonical)}`;
  const sig = s3HmacHex(s3SigningKey(cfg.secretAccessKey, date, cfg.region), stringToSign);
  return `${cfg.origin}${path}?${qs}&X-Amz-Signature=${sig}`;
}
async function s3Xml(call: {
  method: string;
  key: string;
  query?: Record<string, string>;
  headers?: Record<string, string>;
  body?: string | null;
  unsigned?: boolean;
}): Promise<{ status: number; text: string }> {
  const cfg = s3Config();
  const { amzDate, date } = amzDateNow();
  const path = objectPath(cfg.bucket, call.key);
  const qs = canonicalQuery(call.query || {});
  const body = call.body == null ? "" : call.body;
  const payloadHash = call.unsigned ? "UNSIGNED-PAYLOAD" : s3HashHex(body);
  const headers: Record<string, string> = {
    host: cfg.host,
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    ...(call.headers || {}),
  };
  const signedHeaderNames = Object.keys(headers).map((n) => n.toLowerCase()).sort();
  const canonicalHeaders = signedHeaderNames.map((n) => {
    const src = Object.keys(headers).find((k) => k.toLowerCase() === n)!;
    return `${n}:${headers[src]!.trim().replace(/\s+/g, " ")}`;
  }).join("\n");
  const canonical = `${call.method}\n${path}\n${qs}\n${canonicalHeaders}\n\n${signedHeaderNames.join(";")}\n${payloadHash}`;
  const scope = `${date}/${cfg.region}/s3/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${s3HashHex(canonical)}`;
  const sig = s3HmacHex(s3SigningKey(cfg.secretAccessKey, date, cfg.region), stringToSign);
  const auth = `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${scope}, SignedHeaders=${signedHeaderNames.join(";")}, Signature=${sig}`;
  const url = `${cfg.origin}${path}${qs ? "?" + qs : ""}`;
  const reqHeaders: Record<string, string> = { Authorization: auth };
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== "host") reqHeaders[k] = v;
  }
  const res = await fetch(url, {
    method: call.method,
    headers: reqHeaders,
    body: call.method === "GET" || call.method === "HEAD" || call.body == null ? undefined : body,
  });
  return { status: res.status, text: await res.text() };
}
function isS3UploadId(s: string): boolean {
  return s.length >= 8 && s.length <= 2048 && !/[\x00-\x1f]/.test(s);
}
async function createMultipartUpload(key: string, type: string): Promise<string> {
  const res = await s3Xml({
    method: "POST",
    key,
    query: { uploads: "" },
    headers: { "content-type": type },
    body: "",
    unsigned: true,
  });
  if (res.status >= 300) throw new Error("CreateMultipartUpload failed: " + res.status + " " + res.text.slice(0, 300));
  const uploadId = xmlFirst(res.text, "UploadId");
  if (!uploadId) throw new Error("CreateMultipartUpload missing UploadId");
  return uploadId;
}
async function listMultipartParts(key: string, uploadId: string): Promise<{ part: number; etag: string }[]> {
  const all: { part: number; etag: string }[] = [];
  let marker = "";
  for (let i = 0; i < 20; i++) {
    const query: Record<string, string> = { uploadId };
    if (marker) query["part-number-marker"] = marker;
    const res = await s3Xml({ method: "GET", key, query, body: null, unsigned: true });
    if (res.status >= 300) {
      throw Object.assign(new Error("ListParts failed: " + res.status + " " + (s3ErrorCode(res.text) || res.text.slice(0, 200))), { status: res.status, text: res.text, code: s3ErrorCode(res.text) });
    }
    all.push(...xmlParts(res.text));
    const truncated = (xmlFirst(res.text, "IsTruncated") || "").toLowerCase() === "true";
    if (!truncated) break;
    marker = xmlFirst(res.text, "NextPartNumberMarker") || "";
    if (!marker) break;
  }
  const byPart = new Map<number, string>();
  for (const p of all) byPart.set(p.part, normalizeEtag(p.etag));
  return [...byPart.entries()].sort((a, b) => a[0] - b[0]).map(([part, etag]) => ({ part, etag }));
}
async function completeMultipartUpload(key: string, uploadId: string, parts: { part: number; etag: string }[]): Promise<void> {
  const xml = buildCompleteMultipartXml(parts);
  const res = await s3Xml({
    method: "POST",
    key,
    query: { uploadId },
    headers: { "content-type": "application/xml" },
    body: xml,
  });
  if (res.status >= 300) {
    const code = s3ErrorCode(res.text) || "error";
    throw Object.assign(new Error("CompleteMultipartUpload failed: " + res.status + " " + code + " " + res.text.slice(0, 400)), { status: res.status, code, text: res.text });
  }
}
async function abortMultipartUpload(key: string, uploadId: string): Promise<void> {
  const res = await s3Xml({
    method: "DELETE",
    key,
    query: { uploadId },
    body: null,
    unsigned: true,
  });
  if (res.status >= 300 && res.status !== 404) {
    throw new Error("AbortMultipartUpload failed: " + res.status + " " + res.text.slice(0, 300));
  }
}


// 直传桶：浏览器先向服务器要一张临时通行证（预签名链接），然后把文件直接传进桶，
// 不经过服务器转发，绕开平台「60 秒内必须开始返回」的限制，大文件也能慢慢传完。
// 预签名必须带上 Content-Type，并与浏览器 PUT 时发出的头一致，否则签名校验失败，
// 浏览器会退回到经服务器的分片转发，国内线路会非常慢。
function safeMime(s: string): string {
  const t = (s || "").trim();
  if (/^[a-zA-Z0-9!#$&^_.+-]+\/[a-zA-Z0-9!#$&^_.+-]+$/.test(t)) return t;
  return "application/octet-stream";
}
async function handleUploadUrl(req: Request): Promise<Response> {
  const body = (await req.json()) as { name?: string; type?: string; size?: number };
  const name = (body.name ?? "").trim();
  const size = Number(body.size ?? 0);
  if (!name || !(size > 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  if (size > MAX_FILE_SIZE) return Response.json({ error: `文件太大了，单个文件上限 ${fmtSize(MAX_FILE_SIZE)}` }, { status: 413 });
  const id = newId();
  const type = safeMime(body.type ?? "");
  const url = s3.presign(id, { method: "PUT", expiresIn: 3600, type });
  return Response.json({ id, url, type });
}

// 直传完成后浏览器回来登记：确认文件真的在桶里，再把信息写进数据库
async function handleComplete(req: Request): Promise<Response> {
  const body = (await req.json()) as { id?: string; name?: string; type?: string; size?: number; folder_id?: string | null };
  const id = (body.id ?? "").trim();
  const name = (body.name ?? "").trim();
  if (!id || !name) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  const obj = s3.file(id);
  if (!(await obj.exists())) return Response.json({ error: "文件还没传完" }, { status: 400 });
  const size = obj.size > 0 ? obj.size : Number(body.size ?? 0);
  const folderId = await resolveUploadFolder(body.folder_id, name);
  await sql`INSERT INTO file_meta (id, name, mime, size, folder_id) VALUES (${id}, ${name}, ${body.type || "application/octet-stream"}, ${size}, ${folderId})`;
  return Response.json({ id, url: `/f/${id}` });
}

const PART_MAX = 16 * 1024 * 1024;
const PART_LIMIT = 128;
function partKey(id: string, n: number): string {
  return `${id}.part.${n}`;
}
async function deleteParts(id: string, parts: number) {
  const max = Math.min(Math.max(parts, 0), PART_LIMIT);
  for (let i = 1; i <= max; i++) {
    try { await s3.delete(partKey(id, i)); } catch {}
  }
}

async function handleUploadInit(req: Request): Promise<Response> {
  const body = (await req.json()) as { name?: string; type?: string; size?: number };
  const name = (body.name ?? "").trim();
  const size = Number(body.size ?? 0);
  if (!name || !(size > 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  if (size > MAX_FILE_SIZE) return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
  return Response.json({ id: newId() });
}

async function handleUploadPart(req: Request): Promise<Response> {
  const id = (req.headers.get("x-upload-id") ?? "").trim();
  const n = Number(req.headers.get("x-part-number") ?? 0);
  if (!isFolderId(id) || !Number.isInteger(n) || n < 1 || n > PART_LIMIT) {
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  }
  if (!req.body) return Response.json({ error: "没有收到文件" }, { status: 400 });
  const declared = Number(req.headers.get("content-length") || 0);
  if (declared > PART_MAX) return Response.json({ error: "分片太大了" }, { status: 413 });
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.byteLength === 0) return Response.json({ error: "没有收到文件" }, { status: 400 });
  if (buf.byteLength > PART_MAX) return Response.json({ error: "分片太大了" }, { status: 413 });
  await s3.file(partKey(id, n)).write(buf);
  return Response.json({ ok: true, part: n, size: buf.byteLength });
}

async function handleUploadFinish(req: Request): Promise<Response> {
  const body = (await req.json()) as { id?: string; name?: string; type?: string; size?: number; folder_id?: string | null; parts?: number };
  const id = (body.id ?? "").trim();
  const name = (body.name ?? "").trim();
  const parts = Number(body.parts ?? 0);
  if (!isFolderId(id) || !name || !Number.isInteger(parts) || parts < 1 || parts > PART_LIMIT) {
    return Response.json({ error: "缺少文件信息" }, { status: 400 });
  }
  try {
    let size = 0;
    const writer = s3.file(id).writer();
    for (let i = 1; i <= parts; i++) {
      const part = s3.file(partKey(id, i));
      if (!(await part.exists())) {
        await deleteParts(id, parts);
        try { await s3.delete(id); } catch {}
        return Response.json({ error: `缺少第 ${i} 个分片，请重新上传` }, { status: 400 });
      }
      const buf = new Uint8Array(await part.arrayBuffer());
      size += buf.byteLength;
      if (size > MAX_FILE_SIZE) {
        await deleteParts(id, parts);
        try { await s3.delete(id); } catch {}
        return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
      }
      writer.write(buf);
    }
    await writer.end();
    if (!(await s3.file(id).exists())) {
      await deleteParts(id, parts);
      return Response.json({ error: "文件保存失败，请重试" }, { status: 500 });
    }
    const folderId = await resolveUploadFolder(body.folder_id, name);
    await sql`
      INSERT INTO file_meta (id, name, mime, size, folder_id)
      VALUES (${id}, ${name}, ${body.type || "application/octet-stream"}, ${size}, ${folderId})
    `;
    await deleteParts(id, parts);
    return Response.json({ id, url: "/f/" + id });
  } catch (e) {
    console.error(e);
    await deleteParts(id, parts);
    try { await s3.delete(id); } catch {}
    return Response.json({ error: "文件保存失败，请重试" }, { status: 500 });
  }
}

async function handleUploadAbort(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; parts?: number };
  const id = (body.id ?? "").trim();
  if (!isFolderId(id)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  await deleteParts(id, Number(body.parts ?? PART_LIMIT));
  try { await s3.delete(id); } catch {}
  return Response.json({ ok: true });
}

async function handleMultipartInit(req: Request): Promise<Response> {
  const body = (await req.json()) as { name?: string; type?: string; size?: number };
  const name = (body.name ?? "").trim();
  const size = Number(body.size ?? 0);
  if (!name || !(size > 0)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  if (size > MAX_FILE_SIZE) return Response.json({ error: `文件太大了，单个文件上限 ${fmtSize(MAX_FILE_SIZE)}` }, { status: 413 });
  const type = safeMime(body.type ?? "");
  const id = newId();
  const uploadId = await createMultipartUpload(id, type);
  const parts = Math.max(1, Math.ceil(size / MULTIPART_PART_SIZE));
  return Response.json({ id, uploadId, type, partSize: MULTIPART_PART_SIZE, parts });
}

async function handleMultipartUrls(req: Request): Promise<Response> {
  const body = (await req.json()) as { id?: string; uploadId?: string; parts?: number[] };
  const id = (body.id ?? "").trim();
  const uploadId = (body.uploadId ?? "").trim();
  if (!isFolderId(id) || !isS3UploadId(uploadId) || !Array.isArray(body.parts)) {
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  }
  const partNums = [...new Set(body.parts.map((n) => Number(n)))];
  if (!partNums.length || partNums.length > MULTIPART_MAX_PARTS) {
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  }
  if (partNums.some((n) => !Number.isInteger(n) || n < 1 || n > MULTIPART_MAX_PARTS)) {
    return Response.json({ error: "分片信息不对" }, { status: 400 });
  }
  const urls = partNums.map((part) => ({
    part,
    url: signedS3Url(id, "PUT", { partNumber: String(part), uploadId }, 3600),
  }));
  let listed: { part: number; etag: string }[] = [];
  try { listed = await listMultipartParts(id, uploadId); } catch {}
  return Response.json({ urls, listed });
}

async function waitObjectExists(key: string, attempts = 5, delayMs = 200): Promise<boolean> {
  for (let i = 0; i < attempts; i++) {
    try {
      if (await s3.file(key).exists()) return true;
    } catch {}
    if (i + 1 < attempts) await new Promise((r) => setTimeout(r, delayMs * (i + 1)));
  }
  return false;
}

async function registerUploadedFile(id: string, name: string, type: string, size: number, folder_id: string | null | undefined): Promise<Response | null> {
  if (!(await waitObjectExists(id))) return null;
  const obj = s3.file(id);
  const storedSize = obj.size > 0 ? obj.size : size;
  const folderId = await resolveUploadFolder(folder_id, name);
  await sql`
    INSERT INTO file_meta (id, name, mime, size, folder_id)
    VALUES (${id}, ${name}, ${type || "application/octet-stream"}, ${storedSize}, ${folderId})
    ON CONFLICT (id) DO NOTHING
  `;
  return Response.json({ id, url: `/f/${id}` });
}

async function handleMultipartComplete(req: Request): Promise<Response> {
  const body = (await req.json()) as { id?: string; uploadId?: string; name?: string; type?: string; size?: number; folder_id?: string | null };
  const id = (body.id ?? "").trim();
  const uploadId = (body.uploadId ?? "").trim();
  const name = (body.name ?? "").trim();
  const size = Number(body.size ?? 0);
  if (!isFolderId(id) || !isS3UploadId(uploadId) || !name || !(size > 0)) {
    return Response.json({ error: "缺少文件信息" }, { status: 400 });
  }
  if (size > MAX_FILE_SIZE) return Response.json({ error: "文件超过 1GB 上限" }, { status: 413 });
  const type = body.type || "application/octet-stream";
  // 分片已经合并、但浏览器没收到成功响应时，再点续传会走到这里。
  // 这时 ListParts / Complete 可能报 NoSuchUpload，不能再当成失败。
  const existing = (await sql`SELECT id FROM file_meta WHERE id = ${id}`) as { id: string }[];
  if (existing.length) return Response.json({ id, url: `/f/${id}` });
  const expected = Math.max(1, Math.ceil(size / MULTIPART_PART_SIZE));
  let listed: { part: number; etag: string }[] = [];
  try {
    listed = await listMultipartParts(id, uploadId);
  } catch (e) {
    const err = e as { status?: number; text?: string };
    const registered = await registerUploadedFile(id, name, type, size, body.folder_id);
    if (registered) return registered;
    console.error(e);
    if (err && isAlreadyCompletedUpload(Number(err.status || 0), String(err.text || ""))) {
      return Response.json({ error: "文件还没传完，请稍后再点续传" }, { status: 400 });
    }
    return Response.json({ error: "还不能合并文件，请点续传再试" }, { status: 400 });
  }
  const have = new Set(listed.map((p) => p.part));
  let missing = false;
  for (let i = 1; i <= expected; i++) {
    if (!have.has(i)) { missing = true; break; }
  }
  if (missing) {
    const registered = await registerUploadedFile(id, name, type, size, body.folder_id);
    if (registered) return registered;
    return Response.json({ error: `还缺分片（已传 ${listed.length}/${expected}），请续传` }, { status: 400 });
  }
  try {
    await completeMultipartUpload(id, uploadId, listed.filter((p) => p.part <= expected));
  } catch (e) {
    const err = e as { status?: number; text?: string };
    const registered = await registerUploadedFile(id, name, type, size, body.folder_id);
    if (registered) return registered;
    console.error(e);
    if (err && isAlreadyCompletedUpload(Number(err.status || 0), String(err.text || ""))) {
      return Response.json({ error: "文件还没传完，请稍后再点续传" }, { status: 400 });
    }
    return Response.json({ error: "文件合并失败，请点续传再试" }, { status: 500 });
  }
  const registered = await registerUploadedFile(id, name, type, size, body.folder_id);
  if (registered) return registered;
  return Response.json({ error: "文件还没传完，请稍后再点续传" }, { status: 400 });
}

async function handleMultipartAbort(req: Request): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as { id?: string; uploadId?: string };
  const id = (body.id ?? "").trim();
  const uploadId = (body.uploadId ?? "").trim();
  if (!isFolderId(id) || !isS3UploadId(uploadId)) return Response.json({ error: "缺少文件信息" }, { status: 400 });
  try { await abortMultipartUpload(id, uploadId); } catch (e) { console.error(e); }
  try { await s3.delete(id); } catch {}
  return Response.json({ ok: true });
}


// 网站登录页：设了登录密码后，没登录的人打开首页先看到这个
function renderNoticePage(req: Request, title: string, heading: string, message: string, status = 404): Response {
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${THEME_BOOT_SCRIPT}
<meta name="theme-color" content="#000000">
<title>${esc(title)}</title>
<style>
${THEME_CSS}
${SHELL_CSS}
  .body { text-align: center; }
  .sub { margin-bottom: 22px; }
  a.submit { display: block; text-decoration: none; box-sizing: border-box; }
</style>
</head>
<body>
<div class="page-bar">${THEME_SWITCH_HTML}</div>
<div class="win">
  <div class="body">
    <div class="big">${esc(heading)}</div>
    <p class="sub">${esc(message)}</p>
    <a class="submit" href="/">回到首页</a>
  </div>
</div>
${THEME_SWITCH_SCRIPT}
</body>
</html>`;
  return htmlPage(req, html, status);
}

function renderLoginPage(req: Request, wrong = false): Response {
  const csrf = getCsrfToken(req).token;
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${THEME_BOOT_SCRIPT}
<meta name="theme-color" content="#000000">
<meta name="csrf-token" content="${csrf}">
<title>登录 · 文件分享站</title>
<style>
${THEME_CSS}
${SHELL_CSS}
  .body { text-align: center; }
</style>
</head>
<body>
<div class="page-bar">${THEME_SWITCH_HTML}</div>
<div class="win">
  <div class="body">
    <div class="big">登录文件分享站</div>
    <div class="sub">输入登录密码后才能管理文件</div>
    <form method="post" action="/login">
      <input type="hidden" name="csrf" value="${csrf}">
      <input type="password" name="password" autocomplete="current-password" placeholder="登录密码" aria-label="登录密码" autofocus>
      <button class="submit" type="submit">登录</button>
    </form>
    <div class="err">${wrong ? "密码不对，请再试一次" : ""}</div>
  </div>
</div>
${THEME_SWITCH_SCRIPT}
</body>
</html>`;
  return htmlPage(req, html);
}

async function handleLogin(req: Request): Promise<Response> {
  const form = await req.formData().catch(() => null);
  const pw = String(form?.get("password") ?? "");
  if (!adminPwHash) return redirectTo(req, "/?setup=1");
  const check = await verifySecret(pw, adminPwHash);
  if (!check.ok) return redirectTo(req, "/?loginerr=1");
  // 旧版无盐 SHA256 登录成功后升级为加盐哈希，下次仍用同一密码
  if (check.upgradeTo) {
    adminPwHash = check.upgradeTo;
    await sql`INSERT INTO site_config (key, value) VALUES ('admin_password', ${adminPwHash}) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
  }
  return new Response(null, {
    status: 303,
    headers: { location: "/", "set-cookie": adminCookie(req, adminToken(), 604800) },
  });
}

// 设置/修改网站登录密码：没设过就直接设（部署完先自己打开设好）；设过要先输对旧密码；新密码留空 = 取消
async function handleSetPassword(req: Request): Promise<Response> {
  if (adminPwHash && !isAuthed(req)) return Response.json({ error: "需要先登录" }, { status: 401 });
  const form = await req.formData().catch(() => null);
  const oldPw = String(form?.get("old") ?? "");
  const newPw = String(form?.get("new") ?? "");
  if (adminPwHash) {
    const check = await verifySecret(oldPw, adminPwHash);
    if (!check.ok) return redirectTo(req, "/?pwerr=1");
  }
  if (newPw) {
    adminPwHash = await hashSecret(newPw);
    await sql`INSERT INTO site_config (key, value) VALUES ('admin_password', ${adminPwHash}) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
    return new Response(null, {
      status: 303,
      headers: { location: "/", "set-cookie": adminCookie(req, adminToken(), 604800) },
    });
  }
  adminPwHash = null;
  await sql`DELETE FROM site_config WHERE key = 'admin_password'`;
  return new Response(null, {
    status: 303,
    headers: { location: "/", "set-cookie": adminCookie(req, "", 0) },
  });
}

function handleLogout(req: Request): Response {
  return new Response(null, {
    status: 303,
    headers: { location: "/", "set-cookie": adminCookie(req, "", 0) },
  });
}

// 有密码的文件，打开链接先看到这个输密码的页面
function renderPasswordPage(id: string, name: string, req: Request, wrong = false): Response {
  const csrf = getCsrfToken(req).token;
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${THEME_BOOT_SCRIPT}
<meta name="theme-color" content="#000000">
<meta name="csrf-token" content="${csrf}">
<title>需要密码 · 文件分享站</title>
<style>
${THEME_CSS}
${SHELL_CSS}
${HEADER_CSS}
${SUBPAGE_CHROME_CSS}
  .body { text-align: center; }
  .fname { font-size: 13px; margin-bottom: 20px; }
</style>
</head>
<body class="${isAuthed(req) ? "is-authed" : "is-guest"}">
<div class="wrap">
${siteNavHtml(req, "sub")}
<div class="win">
  <div class="body">
    <div class="big">这个文件有密码</div>
    <div class="fname">${esc(name)}</div>
    <form method="post" action="/unlock/${id}">
      <input type="hidden" name="csrf" value="${csrf}">
      <input type="password" name="password" autocomplete="off" placeholder="输入分享密码" aria-label="分享密码" autofocus>
      <button class="submit" type="submit">解锁</button>
    </form>
    <div class="err">${wrong ? "密码不对，请再试一次" : ""}</div>
  </div>
</div>
</div>
${THEME_SWITCH_SCRIPT}
</body>
</html>`;
  return htmlPage(req, html);
}

async function handleCreateFolder(req: Request): Promise<Response> {
  if (!isAuthed(req)) return denyManage();
  const body = (await req.json().catch(() => ({}))) as { name?: string };
  const name = normalizeFolderName(body.name);
  if (!name) return Response.json({ error: "请填写文件夹名称（40 个字以内）" }, { status: 400 });
  if (name === "全部" || name === "未分类") return Response.json({ error: "这个名称是系统保留的" }, { status: 400 });
  const exists = (await sql`SELECT id FROM folders WHERE name = ${name}`) as { id: string }[];
  if (exists.length) return Response.json({ error: "已有同名文件夹" }, { status: 409 });
  const id = newId();
  await sql`INSERT INTO folders (id, name) VALUES (${id}, ${name})`;
  return Response.json({ id, name });
}

async function handleRenameFolder(id: string, req: Request): Promise<Response> {
  if (!isAuthed(req)) return denyManage();
  if (!isFolderId(id)) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  const body = (await req.json().catch(() => ({}))) as { name?: string };
  const name = normalizeFolderName(body.name);
  if (!name) return Response.json({ error: "请填写文件夹名称（40 个字以内）" }, { status: 400 });
  if (name === "全部" || name === "未分类") return Response.json({ error: "这个名称是系统保留的" }, { status: 400 });
  const dup = (await sql`SELECT id FROM folders WHERE name = ${name} AND id <> ${id}`) as { id: string }[];
  if (dup.length) return Response.json({ error: "已有同名文件夹" }, { status: 409 });
  const rows = (await sql`UPDATE folders SET name = ${name} WHERE id = ${id} RETURNING id, name`) as { id: string; name: string }[];
  if (rows.length === 0) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  return Response.json({ id: rows[0]!.id, name: rows[0]!.name });
}

async function handleDeleteFolder(id: string, req: Request): Promise<Response> {
  if (!isAuthed(req)) return denyManage();
  if (!isFolderId(id)) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  const rows = (await sql`DELETE FROM folders WHERE id = ${id} RETURNING id`) as { id: string }[];
  if (rows.length === 0) return Response.json({ error: "文件夹不存在" }, { status: 404 });
  return Response.json({ ok: true });
}

async function handleMoveFile(id: string, req: Request): Promise<Response> {
  if (!isAuthed(req)) return denyManage();
  if (!isFolderId(id)) return Response.json({ error: "文件不存在" }, { status: 404 });
  const body = (await req.json().catch(() => ({}))) as { folder_id?: string | null };
  const raw = body.folder_id;
  let folderId: string | null = null;
  if (raw != null && raw !== "" && raw !== "uncat") {
    folderId = await existingFolderId(String(raw));
    if (!folderId) return Response.json({ error: "文件夹不存在" }, { status: 400 });
  }
  const rows = (await sql`UPDATE file_meta SET folder_id = ${folderId} WHERE id = ${id} RETURNING id, folder_id`) as { id: string; folder_id: string | null }[];
  if (rows.length === 0) return Response.json({ error: "文件不存在" }, { status: 404 });
  return Response.json({ ok: true, folder_id: rows[0]!.folder_id });
}

// 给某个文件设/改/取消分享密码（在文件卡片上操作；新密码哈希存储，无法再查看原文）
async function handleSetFilePassword(id: string, req: Request): Promise<Response> {
  if (!isAuthed(req)) return denyManage();
  const body = (await req.json().catch(() => ({}))) as { password?: string };
  const pw = (body.password ?? "").trim();
  const stored = pw ? await hashSecret(pw) : null;
  const rows = (await sql`UPDATE file_meta SET password = ${stored} WHERE id = ${id} RETURNING id`) as { id: string }[];
  if (rows.length === 0) return Response.json({ error: "文件不存在" }, { status: 404 });
  return Response.json({ ok: true });
}

// 输对密码后给浏览器发一张通行证（会话 cookie），同一浏览器会话内预览/下载不再拦；新会话或无痕需要重新输入
async function handleUnlock(id: string, req: Request): Promise<Response> {
  const rows = (await sql`SELECT name, password FROM file_meta WHERE id = ${id}`) as { name: string; password: string | null }[];
  if (rows.length === 0) return renderNoticePage(req, "文件不存在", "没有找到这个文件", "链接可能已失效，或文件已被删除。", 404);
  const f = rows[0]!;
  const isJson = (req.headers.get("content-type") ?? "").includes("application/json");
  let pw = "";
  if (isJson) {
    const body = (await req.json().catch(() => ({}))) as { password?: string };
    pw = body.password ?? "";
  } else {
    const form = await req.formData().catch(() => null);
    pw = String(form?.get("password") ?? "");
  }
  if (!f.password) {
    if (isJson) return Response.json({ error: "密码不对" }, { status: 401 });
    return renderPasswordPage(id, f.name, req, true);
  }
  const check = await verifySecret(pw, f.password);
  if (!check.ok) {
    if (isJson) return Response.json({ error: "密码不对" }, { status: 401 });
    return renderPasswordPage(id, f.name, req, true);
  }
  // 旧明文/旧 SHA256 解锁成功后升级为哈希，再签发通行证（避免升级后旧 cookie 失效）
  let stored = f.password;
  if (check.upgradeTo) {
    stored = check.upgradeTo;
    await sql`UPDATE file_meta SET password = ${stored} WHERE id = ${id}`;
  }
  const cookie = unlockCookie(req, id, unlockToken(id, stored));
  if (isJson) return Response.json({ ok: true }, { headers: { "set-cookie": cookie } });
  return new Response(null, { status: 303, headers: { location: `/f/${id}`, "set-cookie": cookie } });
}

// 分享链接打开的页面：先预览，再决定要不要下载（带 ?dl=1 才是直接下载）
function renderSharePage(id: string, f: { name: string; mime: string; size: number; created_at: string }, req: Request): Response {
  const k = fileKind(f.name);
  const canPreview = ["IMG", "VID", "AUD", "PDF"].includes(k.kind) || f.mime.startsWith("text/");
  const view = `/view/${id}`;
  let previewHtml: string;
  if (k.kind === "IMG") previewHtml = `<img src="${view}" alt="${esc(f.name)}">`;
  else if (k.kind === "VID") previewHtml = `<video src="${view}" controls></video>`;
  else if (k.kind === "AUD") previewHtml = `<audio src="${view}" controls></audio>`;
  else if (k.kind === "PDF") previewHtml = `<iframe src="${view}" title="PDF 预览"></iframe>`;
  else if (canPreview) previewHtml = `<pre id="txt">加载中…</pre><script>fetch('${view}').then(r=>r.text()).then(t=>{document.getElementById('txt').textContent=t.slice(0,100000)+(t.length>100000?'\\n…（太长，只显示前 100KB）':'')}).catch(()=>{document.getElementById('txt').textContent='预览加载失败'})</script>`;
  else previewHtml = `<div class="noprev"><div class="tag ${k.cls}">${k.label}</div><div>这个文件不能在线预览，请点击下面的按钮下载</div></div>`;
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${THEME_BOOT_SCRIPT}
<meta name="theme-color" content="#000000">
<title>${esc(f.name)} · 文件分享站</title>
<style>
${THEME_CSS}
${SHELL_CSS}
${HEADER_CSS}
${SUBPAGE_CHROME_CSS}
  .win { --win-w: 880px; }
  .fname { color: var(--text); font-size: 16px; font-weight: 600; word-break: break-all; margin-bottom: 4px; }
  .fsub { font-size: 13px; margin-bottom: 16px; }
  .prev { background: var(--preview-bg); border: 1px solid var(--line); border-radius: var(--card-radius); overflow: hidden; display: flex; align-items: center; justify-content: center; min-height: 160px; }
  .prev img { max-width: 100%; max-height: 70vh; display: block; }
  .prev video { width: 100%; max-height: 70vh; display: block; background: #000; }
  .prev audio { width: 92%; margin: 24px 0; }
  .prev iframe { width: 100%; height: 68vh; border: 0; background: #fff; }
  .prev pre { width: 100%; max-height: 68vh; overflow: auto; padding: 14px 16px; font-size: 13px; line-height: 1.6; white-space: pre-wrap; word-break: break-word; text-align: left; box-sizing: border-box; font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
  .noprev { text-align: center; color: var(--muted); font-size: 13px; padding: 32px 16px; }
  .noprev .tag { display: inline-block; border: 1px solid var(--line); border-radius: 6px; padding: 4px 10px; color: var(--text); margin-bottom: 12px; font-size: 12px; }
  .dl { display: block; margin-top: 16px; background: var(--primary-bg); color: var(--primary-fg); text-align: center; text-decoration: none; border-radius: var(--card-radius); padding: 12px; font-weight: 600; }
  .dl:hover { background: var(--primary-hover); }
  .foot { text-align: center; font-size: 12px; margin-top: 14px; }
</style>
</head>
<body class="${isAuthed(req) ? "is-authed" : "is-guest"}">
<div class="wrap">
${siteNavHtml(req, "sub")}
<div class="win">
  <div class="body">
    <div class="fname">${esc(f.name)}</div>
    <div class="fsub">${fmtSize(Number(f.size))} · ${new Date(f.created_at).toLocaleString("zh-CN", { hour12: false })}</div>
    <div class="prev">${previewHtml}</div>
    <a class="dl" href="/f/${id}?dl=1">下载文件</a>
    <div class="foot">由文件分享站提供 · 知道链接的人都能打开</div>
  </div>
</div>
</div>
${THEME_SWITCH_SCRIPT}
</body>
</html>`;
  return htmlPage(req, html);
}

async function handleDownload(id: string, req: Request, inline: boolean): Promise<Response> {
  const rows = (await sql`SELECT name, mime, size, created_at, password FROM file_meta WHERE id = ${id}`) as {
    name: string;
    mime: string;
    size: number;
    created_at: string;
    password: string | null;
  }[];
  if (rows.length === 0) return renderNoticePage(req, "文件不存在", "没有找到这个文件", "链接可能已失效，或文件已被删除。", 404);
  const f = rows[0]!;
  // 有密码的文件：页面和文件字节都要验本文件的解锁会话 cookie；管理员登录不能代替文件密码
  if (!isFileUnlocked(req, id, f.password)) {
    if (inline) return new Response("需要密码", { status: 401, headers: { "cache-control": "no-store" } });
    return renderPasswordPage(id, f.name, req);
  }
  const obj = s3.file(id);
  if (!(await obj.exists())) return renderNoticePage(req, "文件不存在", "没有找到这个文件", "链接可能已失效，或文件已被删除。", 404);
  // 分享链接（/f/ 不带 dl）打开的是预览页；带 ?dl=1 或 /view/ 才真正传文件
  if (!inline && !new URL(req.url).searchParams.has("dl")) return renderSharePage(id, f, req);
  const total = Number(f.size);
  // /f/ 是下载（attachment），/view/ 是预览（inline，浏览器直接打开）
  const disposition = `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeFilename(f.name)}`;
  // 视频预览要能拖进度条，浏览器会发 Range 请求，只返回请求的那一段
  const range = req.headers.get("range");
  const m = range?.match(/^bytes=(\d*)-(\d*)$/);
  if (m && total > 0) {
    let start = m[1] ? Number(m[1]) : 0;
    let end = m[2] ? Number(m[2]) : total - 1;
    if (m[1] === "" && m[2]) {
      start = Math.max(0, total - Number(m[2]));
      end = total - 1;
    }
    end = Math.min(end, total - 1);
    if (start > end || start >= total) {
      return new Response(null, { status: 416, headers: { "content-range": `bytes */${total}` } });
    }
    const sent = end - start + 1;
    await addDownloadBytes(sent);
    return new Response(obj.slice(start, end + 1).stream(), {
      status: 206,
      headers: {
        "content-type": f.mime,
        "content-length": String(sent),
        "content-range": `bytes ${start}-${end}/${total}`,
        "accept-ranges": "bytes",
        "content-disposition": disposition,
        ...(f.password ? passwordedDownloadHeaders() : {}),
      },
    });
  }
  // 流式下载：边从桶里读边发给浏览器，大文件不占内存
  await addDownloadBytes(total);
  return new Response(obj.stream(), {
    headers: {
      "content-type": f.mime,
      "content-length": String(total),
      "accept-ranges": "bytes",
      "content-disposition": disposition,
      ...(f.password ? passwordedDownloadHeaders() : {}),
    },
  });
}

Bun.serve({
  port: service.port(),
  hostname: "0.0.0.0",
  // 免费档闲置后数据库会休眠，首次查询可能要等十几秒唤醒，
  // 默认 10 秒超时会把请求掐掉（线上 502 的原因），放宽到 120 秒。
  // 大文件经服务器转发时连接会持续几分钟，避免被当成空闲断开
  idleTimeout: 255,
  // Bun 默认只接受 128MB 以内的请求体，放宽到 1GB 上限
  maxRequestBodySize: MAX_FILE_SIZE + 1024 * 1024,
  async fetch(req) {
    const url = new URL(req.url);
    try {
      // 所有 POST 都要过 CSRF（双提交 token + Origin/Referer）；分享链接的 GET 仍公开
      if (req.method === "POST" && !(await csrfOk(req))) {
        const json = (req.headers.get("content-type") ?? "").includes("application/json") || (req.headers.get("accept") ?? "").includes("application/json") || url.pathname === "/upload";
        if (json) return Response.json({ error: "请求已过期，请刷新页面后重试" }, { status: 403 });
        return new Response("请求已过期，请刷新页面后重试", { status: 403 });
      }
      // 登录/退出/设密码（设密码时函数内部会校验旧密码）；分享链接（/f/、/view/、/unlock/）公开
      if (req.method === "POST" && url.pathname === "/login") return await handleLogin(req);
      if (req.method === "POST" && url.pathname === "/logout") return handleLogout(req);
      if (req.method === "POST" && url.pathname === "/set-password") return await handleSetPassword(req);
      // 首页、文件列表公开；上传、删除等管理操作要先登录
      if (req.method === "GET" && url.pathname === "/") return await renderHome(req);
      if (req.method === "POST" && url.pathname === "/upload") return isAuthed(req) ? await handleUpload(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-url") return isAuthed(req) ? await handleUploadUrl(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/complete") return isAuthed(req) ? await handleComplete(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-init") return isAuthed(req) ? await handleUploadInit(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-part") return isAuthed(req) ? await handleUploadPart(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-finish") return isAuthed(req) ? await handleUploadFinish(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-abort") return isAuthed(req) ? await handleUploadAbort(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-multipart-init") return isAuthed(req) ? await handleMultipartInit(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-multipart-urls") return isAuthed(req) ? await handleMultipartUrls(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-multipart-complete") return isAuthed(req) ? await handleMultipartComplete(req) : denyManage();
      if (req.method === "POST" && url.pathname === "/upload-multipart-abort") return isAuthed(req) ? await handleMultipartAbort(req) : denyManage();
      if (req.method === "POST" && url.pathname.startsWith("/set-file-password/")) return await handleSetFilePassword(url.pathname.slice(19), req);
      if (req.method === "POST" && url.pathname.startsWith("/unlock/")) return await handleUnlock(url.pathname.slice(8), req);
      if (req.method === "GET" && url.pathname.startsWith("/f/")) return await handleDownload(url.pathname.slice(3), req, false);
      if (req.method === "GET" && url.pathname.startsWith("/view/")) return await handleDownload(url.pathname.slice(6), req, true);
      if (req.method === "POST" && url.pathname === "/folders") return await handleCreateFolder(req);
      if (req.method === "POST" && url.pathname.startsWith("/rename-folder/")) return await handleRenameFolder(url.pathname.slice(15), req);
      if (req.method === "POST" && url.pathname.startsWith("/delete-folder/")) return await handleDeleteFolder(url.pathname.slice(15), req);
      if (req.method === "POST" && url.pathname.startsWith("/move-file/")) return await handleMoveFile(url.pathname.slice(11), req);
      if (req.method === "POST" && url.pathname.startsWith("/delete/")) {
        if (!isAuthed(req)) return denyManage();
        const id = url.pathname.slice(8);
        if (!isFolderId(id)) return renderNoticePage(req, "没有找到", "没有找到这个页面", "链接可能已失效，或页面不存在。", 404);
        await sql`DELETE FROM file_meta WHERE id = ${id}`;
        await s3.delete(id);
        return redirectTo(req, "/");
      }
      return renderNoticePage(req, "没有找到", "没有找到这个页面", "链接可能已失效，或页面不存在。", 404);
    } catch (e) {
      console.error(e);
      const path = url.pathname;
      const isApi = req.method === "POST" && (
        path === "/upload" || path === "/upload-url" || path === "/complete" ||
        path === "/upload-init" || path === "/upload-part" || path === "/upload-finish" ||
        path === "/upload-abort" ||
        path === "/upload-multipart-init" || path === "/upload-multipart-urls" ||
        path === "/upload-multipart-complete" || path === "/upload-multipart-abort" ||
        path === "/folders" ||
        path.startsWith("/set-file-password/") || path.startsWith("/rename-folder/") ||
        path.startsWith("/delete-folder/") || path.startsWith("/move-file/") ||
        path.startsWith("/delete/")
      );
      if (isApi) return Response.json({ error: "服务器出错了，稍后再试" }, { status: 500 });
      return renderNoticePage(req, "出错了", "服务器出错了", "请稍后再试，或回到首页。", 500);
    }
  },
});

console.log("文件分享站已启动，端口 " + service.port());
