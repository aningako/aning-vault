// Import/export formats: otpauth:// URIs, Google Authenticator export (otpauth-migration://),
// Authenticator-extension JSON backups, plain text lists.
import { cleanSecret, validSecret, b32encode, hexToB32 } from "./otp.js";

const ALGOS = ["SHA1", "SHA256", "SHA512"];

export function makeEntry(p) {
  const type = ["totp", "hotp", "steam"].includes(p.type) ? p.type : "totp";
  const e = {
    id: p.id || crypto.randomUUID(),
    type,
    issuer: String(p.issuer || "").trim(),
    account: String(p.account || "").trim(),
    secret: cleanSecret(p.secret),
    algo: ALGOS.includes(String(p.algo).toUpperCase()) ? String(p.algo).toUpperCase() : "SHA1",
    digits: type === "steam" ? 5 : [6, 7, 8].includes(+p.digits) ? +p.digits : 6,
    period: type === "hotp" ? 0 : +p.period > 0 ? +p.period : 30,
    counter: type === "hotp" ? Math.max(0, +p.counter || 0) : 0,
    pinned: !!p.pinned,
    fill: p.fill === "append" ? "append" : "auto",
    added: p.added || Date.now(),
    used: p.used || 0,
  };
  if (!validSecret(e.secret)) throw new Error("bad secret for " + (e.issuer || e.account || "entry"));
  if (!e.issuer && !e.account) e.issuer = "unnamed";
  return e;
}

export function parseOtpauth(uri) {
  const u = new URL(uri.trim());
  if (u.protocol !== "otpauth:") throw new Error("not an otpauth link");
  const type = u.hostname || u.pathname.replace(/^\/\//, "").split("/")[0];
  let label = decodeURIComponent(u.pathname.replace(/^\/+/, "").replace(/^(totp|hotp)\//i, ""));
  let issuer = u.searchParams.get("issuer") || "", account = label;
  const ci = label.indexOf(":");
  if (ci >= 0) { if (!issuer) issuer = label.slice(0, ci); account = label.slice(ci + 1); }
  const steam = (u.searchParams.get("encoder") || "").toLowerCase() === "steam" || /^steam$/i.test(issuer) && u.searchParams.get("digits") === "5";
  return makeEntry({
    type: steam ? "steam" : type.toLowerCase(),
    issuer: issuer.trim(), account: account.trim(),
    secret: u.searchParams.get("secret"),
    algo: u.searchParams.get("algorithm") || "SHA1",
    digits: u.searchParams.get("digits") || 6,
    period: u.searchParams.get("period") || 30,
    counter: u.searchParams.get("counter") || 0,
  });
}

export function toOtpauth(e) {
  const type = e.type === "hotp" ? "hotp" : "totp";
  const label = encodeURIComponent(e.issuer ? e.issuer + ":" + e.account : e.account).replace(/%3A/g, ":");
  const q = new URLSearchParams({ secret: e.secret });
  if (e.issuer) q.set("issuer", e.issuer);
  if (e.algo !== "SHA1") q.set("algorithm", e.algo);
  if (e.type === "steam") { q.set("digits", "5"); q.set("encoder", "steam"); }
  else if (e.digits !== 6) q.set("digits", String(e.digits));
  if (type === "totp" && e.period !== 30) q.set("period", String(e.period));
  if (type === "hotp") q.set("counter", String(e.counter));
  return `otpauth://${type}/${label}?${q}`;
}

// --- Google Authenticator "Transfer accounts" QR (protobuf) ---
function pb(buf) {
  let i = 0;
  const varint = () => { let r = 0n, s = 0n, b; do { b = buf[i++]; r |= BigInt(b & 127) << s; s += 7n; } while (b & 128); return r; };
  const fields = [];
  while (i < buf.length) {
    const tag = Number(varint()), f = tag >>> 3, w = tag & 7;
    if (w === 0) fields.push([f, varint()]);
    else if (w === 2) { const n = Number(varint()); fields.push([f, buf.slice(i, i + n)]); i += n; }
    else if (w === 1) i += 8; else if (w === 5) i += 4; else throw new Error("bad migration data");
  }
  return fields;
}
export function parseMigration(uri) {
  const data = new URL(uri.trim()).searchParams.get("data");
  if (!data) throw new Error("no data in migration link");
  const raw = Uint8Array.from(atob(data.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const td = new TextDecoder(), out = [];
  for (const [f, v] of pb(raw)) {
    if (f !== 1) continue;
    const p = {};
    for (const [g, x] of pb(v)) {
      if (g === 1) p.secret = b32encode(x);
      else if (g === 2) p.name = td.decode(x);
      else if (g === 3) p.issuer = td.decode(x);
      else if (g === 4) p.algo = ({ 1: "SHA1", 2: "SHA256", 3: "SHA512" })[Number(x)] || "SHA1";
      else if (g === 5) p.digits = Number(x) === 2 ? 8 : 6;
      else if (g === 6) p.type = Number(x) === 1 ? "hotp" : "totp";
      else if (g === 7) p.counter = Number(x);
    }
    let account = p.name || "";
    const ci = account.indexOf(":");
    if (ci >= 0) { if (!p.issuer) p.issuer = account.slice(0, ci); account = account.slice(ci + 1); }
    out.push(makeEntry({ ...p, account: account.trim() }));
  }
  return out;
}

// --- Authenticator extension JSON backup (unencrypted) ---
function fromAuthJson(obj) {
  const out = [], skipped = [];
  for (const [k, v] of Object.entries(obj)) {
    if (!v || typeof v !== "object" || k === "key") continue;
    if (v.encrypted || !v.secret) { skipped.push(v.issuer || v.account || k); continue; }
    let secret = v.secret, type = String(v.type || "totp").toLowerCase();
    if (type === "hex" || type === "hhex") { secret = hexToB32(secret); type = type === "hhex" ? "hotp" : "totp"; }
    if (type === "battle") type = "totp";
    const algo = typeof v.algorithm === "number" ? ["SHA1", "SHA1", "SHA256", "SHA512"][v.algorithm] : v.algorithm;
    try {
      out.push(makeEntry({ type, issuer: v.issuer, account: v.account, secret, algo, digits: v.digits || (v.type === "battle" ? 8 : 6), period: v.period, counter: v.counter, pinned: false }));
    } catch { skipped.push(v.issuer || v.account || k); }
  }
  return { entries: out, skipped };
}

// Anything text-like: JSON backup, list of otpauth / migration links.
export function parseAny(text) {
  text = String(text || "").trim();
  if (!text) return { entries: [], skipped: [] };
  if (text[0] === "{" || text[0] === "[") {
    const j = JSON.parse(text);
    if (j && j.format === "aning-vault-backup") return { backup: j, entries: [], skipped: [] };
    if (Array.isArray(j)) return { entries: j.map(makeEntry), skipped: [] };
    return fromAuthJson(j);
  }
  const entries = [], skipped = [];
  for (const m of text.match(/otpauth(-migration)?:\/\/[^\s"'<>]+/gi) || []) {
    try { if (m.toLowerCase().startsWith("otpauth-migration")) entries.push(...parseMigration(m)); else entries.push(parseOtpauth(m)); }
    catch { skipped.push(m.slice(0, 40) + "…"); }
  }
  return { entries, skipped };
}
