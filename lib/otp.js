// OTP engine: base32/hex secrets, HOTP (RFC 4226), TOTP (RFC 6238), Steam Guard.
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEAM = "23456789BCDFGHJKMNPQRTVWXY";
const HASH = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

export function cleanSecret(s) {
  return String(s || "").toUpperCase().replace(/[\s=\-_]/g, "");
}

export function b32decode(s) {
  s = cleanSecret(s);
  if (!s) throw new Error("empty secret");
  let bits = 0, val = 0;
  const out = [];
  for (const c of s) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error("secret is not valid base32");
    val = ((val << 5) | i) >>> 0;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

export function b32encode(bytes) {
  let bits = 0, val = 0, out = "";
  for (const b of bytes) {
    val = ((val << 8) | b) >>> 0; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

export function hexToB32(hex) {
  hex = hex.replace(/\s/g, "");
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2) throw new Error("secret is not valid hex");
  const b = new Uint8Array(hex.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
  return b32encode(b);
}

export function validSecret(s) {
  try { return b32decode(s).length >= 1; } catch { return false; }
}

const keyCache = new Map();
async function hmacKey(e) {
  const ck = e.algo + ":" + e.secret;
  let k = keyCache.get(ck);
  if (!k) {
    k = await crypto.subtle.importKey("raw", b32decode(e.secret), { name: "HMAC", hash: HASH[e.algo] || "SHA-1" }, false, ["sign"]);
    keyCache.set(ck, k);
  }
  return k;
}

export async function hotp(e, counter) {
  const msg = new Uint8Array(8);
  let c = BigInt(Math.floor(counter));
  for (let i = 7; i >= 0; i--) { msg[i] = Number(c & 255n); c >>= 8n; }
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(e), msg));
  const o = h[h.length - 1] & 15;
  let bin = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  if (e.type === "steam") {
    let s = "";
    for (let i = 0; i < 5; i++) { s += STEAM[bin % STEAM.length]; bin = Math.floor(bin / STEAM.length); }
    return s;
  }
  const d = e.digits || 6;
  return String(bin % 10 ** d).padStart(d, "0");
}

export const period = e => (e.type === "hotp" ? 0 : e.period || 30);
export const counterAt = (e, ms = Date.now()) => Math.floor(ms / 1000 / period(e));
export const remaining = (e, ms = Date.now()) => { const p = period(e); return p - ((ms / 1000) % p); };

// "123456" -> "123 456", "12345678" -> "1234 5678"
export function group(code) {
  if (code.length === 6) return code.slice(0, 3) + " " + code.slice(3);
  if (code.length === 8) return code.slice(0, 4) + " " + code.slice(4);
  if (code.length === 7) return code.slice(0, 3) + " " + code.slice(3);
  return code;
}
