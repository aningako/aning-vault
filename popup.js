// aning vault — popup. made by aning.
import { hotp, counterAt, remaining, period, group, hexToB32 } from "./lib/otp.js";
import { makeEntry, parseAny, toOtpauth } from "./lib/formats.js";
import { ITER, b64, unb64, randomBytes, deriveKey, seal, unseal, strength } from "./lib/crypto.js";
import { drawQR } from "./lib/qr.js";
import { canon, merge, snapshot, stamp as stampEdits, uniqueIds } from "./lib/merge.js";

const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const sleep = ms => new Promise(r => setTimeout(r, ms));
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const hash = s => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return h >>> 0; };
const hueOf = e => `hsl(${hash((e.issuer || e.account).toLowerCase()) % 360} 80% 62%)`;
const initial = n => (String(n).match(/[a-z0-9]/i) || ["?"])[0].toUpperCase();

const DEF = { accent: "green", scramble: true, hide: false, sort: "manual", closeOnCopy: false, fillOnCopy: false, lockMin: 15, lockIdle: false, sync: false };
const ACCENTS = { green: "#00ff5f", amber: "#ffb000", cyan: "#00e5ff", red: "#ff3b5c", violet: "#b388ff" };
const S = { vault: null, entries: [], dels: [], snap: null, keys: new Map(), blocked: false, key: null, exp: 0, settings: { ...DEF }, q: "", sel: -1, tab: null, host: "",
  codes: new Map(), anim: false, fails: 0, pending: null, popout: new URLSearchParams(location.search).has("popout") };
const local = chrome.storage.local, session = chrome.storage.session, sync = chrome.storage.sync;
const byId = id => S.entries.find(e => e.id === id);

// ───────────── storage ─────────────
async function loadSettings() {
  const { settings } = await local.get("settings");
  S.settings = { ...DEF, ...(settings || {}) };
  applyLook();
}
const saveSettings = () => local.set({ settings: S.settings });

// saves and syncs run one after the other, never interleaved
let chain = Promise.resolve();
const queue = fn => { const p = chain.then(fn); chain = p.catch(() => {}); return p; };

// vault contents: entries (iv/ct) + tombstones of deleted keys (dl), both sealed
async function openBox(key, v) {
  const entries = await unseal(key, v);
  return { entries: uniqueIds(entries), dels: v.dl ? await unseal(key, v.dl).catch(() => []) : [] };
}
function setEntries(entries, dels = []) { S.entries = entries; S.dels = dels; S.snap = snapshot(entries); }
function stampChanges() {
  if (!S.snap) return;
  S.dels = stampEdits(S.entries, S.snap, S.dels); S.snap = snapshot(S.entries);
}
async function persist() {
  const old = S.vault, key = S.key, meta = { rev: (old?.rev || 0) + 1, updated: Date.now() };
  let v;
  if (old?.enc) {
    if (!key) throw new Error("vault is locked");
    const entries = S.entries, dels = S.dels;
    v = { v: 1, enc: true, salt: old.salt, iter: old.iter, ka: old.ka || 0, ...meta, ...(await seal(key, entries)), dl: await seal(key, dels) };
  } else v = { v: 1, enc: false, entries: S.entries, ...meta };
  S.vault = v;
  await local.set({ vault: v });
}
async function saveEntries() {
  if (S.vault?.enc && !S.key) throw new Error("vault is locked");
  stampChanges();
  await queue(persist);
  if (S.settings.sync) queue(syncNow).catch(syncErr);
  renderStatus();
}

// session key: memory only (chrome.storage.session), forgotten on timer / screen lock / browser restart
async function rememberKey(raw) {
  const min = +S.settings.lockMin;
  S.exp = min ? Date.now() + min * 60000 : 0;
  await session.set({ k: { k: b64(raw), exp: S.exp } });
  if (min) chrome.alarms.create("autolock", { when: S.exp }); else chrome.alarms.clear("autolock");
}
async function recallKey() {
  const { k } = await session.get("k");
  if (!k) return null;
  if (k.exp && Date.now() > k.exp) { await session.remove("k"); return null; }
  return unb64(k.k);
}
async function lockNow() {
  await session.remove("k"); chrome.alarms.clear("autolock");
  S.key = null; S.snap = null; S.entries = []; S.dels = []; S.keys.clear(); S.blocked = false; S.codes.clear(); S.exp = 0;
  lockScreen();
}

// Chrome sync: only ever the encrypted vault, split in 7 KB chunks
const CH = 7000;
async function pushSync(v) {
  const s = JSON.stringify(v), n = Math.ceil(s.length / CH);
  const o = { vault_meta: { n, rev: v.rev, updated: v.updated } };
  for (let i = 0; i < n; i++) o["vault_" + i] = s.slice(i * CH, (i + 1) * CH);
  const old = (await sync.get("vault_meta")).vault_meta;
  await sync.set(o);
  if (old && old.n > n) await sync.remove(Array.from({ length: old.n - n }, (_, i) => "vault_" + (n + i)));
}
async function pullSync() {
  const m = (await sync.get("vault_meta")).vault_meta;
  if (!m) return null;
  const keys = Array.from({ length: m.n }, (_, i) => "vault_" + i), got = await sync.get(keys);
  try { const v = JSON.parse(keys.map(k => got[k] || "").join("")); return v && v.enc ? v : null; } catch { return null; }
}
const syncErr = e => toast("sync: " + e.message, true);
// Pull the synced vault, merge it with ours, write back whatever side is behind.
async function syncNow() {
  if (!S.settings.sync || !S.vault?.enc || !S.key || !S.snap) return;
  const key = S.key, r = await pullSync();
  if (!r) return pushSync(S.vault);
  const rkey = r.salt === S.vault.salt ? key : S.keys.get(r.salt);
  S.blocked = !rkey;
  if (!rkey) return renderStatus(); // sealed with another passphrase: never overwrite what we can't read
  let rd;
  try { rd = await openBox(rkey, r); } catch { return pushSync(S.vault); } // chunks of two writes got mixed: the other side still has its own copy and merges again
  if (S.key !== key || !S.snap) return; // locked meanwhile
  stampChanges();
  const mine = { entries: S.entries, dels: S.dels }, rNewer = (r.updated || 0) > (S.vault.updated || 0);
  const m = merge(mine, rd, rNewer);
  const swap = r.salt !== S.vault.salt && ((r.ka || 0) === (S.vault.ka || 0) ? rNewer : (r.ka || 0) > (S.vault.ka || 0)); // newest passphrase wins
  const upToDate = canon(m) === canon(mine) && !swap, remoteOk = canon(m) === canon(rd) && (swap || r.salt === S.vault.salt);
  if (upToDate && remoteOk) return;
  if (!upToDate) {
    const had = new Map(S.entries.map(e => [e.id, e])), n0 = had.size;
    // keep the same objects, open dialogs and rows point at them
    const next = m.entries.map(e => { const o = had.get(e.id); if (!o) return e; for (const k of Object.keys(o)) if (!(k in e)) delete o[k]; return Object.assign(o, e); });
    const add = next.filter(e => !had.has(e.id)).length, del = n0 + add - next.length;
    setEntries(next, m.dels);
    if (swap) { S.keys.set(S.vault.salt, key); S.key = rkey; S.vault = { ...S.vault, salt: r.salt, iter: r.iter, ka: r.ka || 0 }; await rememberKey(rkey); }
    if ($("#sMain").classList.contains("on")) render();
    if (add || del) toast("synced" + (add ? ` · +${add}` : "") + (del ? ` · -${del}` : ""));
  }
  if (remoteOk) { S.vault = r; await local.set({ vault: r }); }
  else { await persist(); await pushSync(S.vault); }
}
// sync + ask for the other passphrase when the synced vault uses a different one
async function syncUI() {
  await queue(syncNow);
  if (!S.blocked) return;
  const p = await askPass("merge synced vault", "your other Chrome uses a different passphrase. type that one to merge both vaults:");
  const r = p && S.key && (await pullSync());
  if (r) {
    const k = await deriveKey(p, unb64(r.salt), r.iter || ITER);
    try { await unseal(k, r); S.keys.set(r.salt, k); } catch { return toast("wrong passphrase · sync paused, nothing changed", true); }
    return queue(syncNow);
  }
  toast("sync paused · nothing changed", true);
}
let syncT;
chrome.storage.onChanged.addListener((c, area) => {
  if (area !== "sync" || !Object.keys(c).some(k => k.startsWith("vault_"))) return;
  clearTimeout(syncT); syncT = setTimeout(() => queue(syncNow).catch(syncErr), 600);
});
async function clearSync() {
  const m = (await sync.get("vault_meta")).vault_meta;
  await sync.remove(["vault_meta", ...Array.from({ length: m?.n || 0 }, (_, i) => "vault_" + i)]);
}

// ───────────── screens ─────────────
function show(id) {
  $$(".screen").forEach(s => s.classList.toggle("on", s.id === id));
  $("#status").classList.toggle("locked", id === "sLock" || id === "sSetup");
  $("#bLock").hidden = !S.vault?.enc || id === "sLock" || id === "sSetup";
  $("#bScanTop").hidden = id === "sLock" || id === "sSetup";
  renderStatus();
}

async function boot() {
  if (S.popout) document.body.classList.add("popout");
  await loadSettings();
  $("#ver").textContent = "v" + chrome.runtime.getManifest().version;
  if (!S.popout) {
    try {
      const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (t && /^https?:/.test(t.url || "")) { S.tab = t; S.host = new URL(t.url).hostname; }
    } catch {}
  }
  $("#title").textContent = "vault@aning: ~" + (S.host ? "/" + S.host : "");
  const { vault } = await local.get("vault");
  S.vault = vault || null;
  if (!vault) return setupScreen();
  if (!vault.enc) { setEntries(uniqueIds(vault.entries || [])); return mainScreen(true); }
  const k = await recallKey();
  if (k) {
    const d = await openBox(k, vault).catch(() => null);
    if (d) { setEntries(d.entries, d.dels); S.key = k; await rememberKey(k); mainScreen(true); return syncUI().catch(syncErr); }
    await session.remove("k");
  }
  lockScreen();
}

// ── setup ──
async function setupScreen() {
  show("sSetup");
  const el = $("#setupBoot");
  el.innerHTML = "";
  const lines = ["<b>[ OK ]</b> crypto.subtle online", "<b>[ OK ]</b> PBKDF2-SHA256 · 600,000 rounds",
    "<b>[ OK ]</b> AES-256-GCM · local only · zero network", "<b>[ .. ]</b> no vault found · initialising"];
  for (const l of lines) { el.innerHTML += l + "\n"; await sleep(110); }
  $("#setPass1").focus();
  pullSync().then(r => { $("#lnkSyncFound").hidden = !r; }).catch(() => {});
}
$("#setPass1").addEventListener("input", e => {
  const s = strength(e.target.value), m = $("#meter");
  m.dataset.s = e.target.value ? s : "";
  m.querySelector("span").textContent = e.target.value ? ["weak", "meh", "ok", "strong", "beast"][s] : "";
});
$("#setPass2").addEventListener("keydown", e => { if (e.key === "Enter") $("#bInit").click(); });
$("#bInit").onclick = async () => {
  const p1 = $("#setPass1").value, p2 = $("#setPass2").value, err = $("#setupErr");
  if (p1.length < 8) return (err.textContent = "at least 8 characters, bro");
  if (p1 !== p2) return (err.textContent = "passphrases don't match");
  err.textContent = ""; $("#bInit").disabled = true; $("#bInit").textContent = "[ deriving key… ]";
  await sleep(30);
  const salt = randomBytes(16), key = await deriveKey(p1, salt, ITER);
  S.vault = { v: 1, enc: true, salt: b64(salt), iter: ITER, rev: 0 };
  setEntries([]); S.key = key; S.entries = S.pending || []; S.pending = null;
  await saveEntries(); await rememberKey(key);
  mainScreen(true);
};
$("#lnkNoPass").onclick = async e => {
  e.preventDefault();
  if (!(await confirmBox("no encryption?", "your secrets will sit in Chrome's storage as plain text. anyone with access to this profile can copy every 2FA key. sync won't be available.", null, "I get it, skip"))) return;
  S.vault = { v: 1, enc: false, rev: 0 }; setEntries([]); S.entries = S.pending || []; S.pending = null;
  await saveEntries(); mainScreen(true);
};
$("#lnkSyncFound").onclick = async e => {
  e.preventDefault();
  const r = await pullSync(); if (!r) return;
  S.settings.sync = true; await saveSettings();
  S.vault = r; await local.set({ vault: r });
  lockScreen("synced vault found — unlock with its passphrase");
};
$("#lnkRestore").onclick = e => { e.preventDefault(); pickFile(".json,.txt", restoreText); };
const fromBackup = x => { const e = makeEntry(x); if (x.m) e.m = x.m; if (Array.isArray(x.sites)) e.sites = x.sites; return e; };
async function restoreText(text) {
  let r; try { r = parseAny(text); } catch (err) { return toast("can't read that file", true); }
  if (r.backup) {
    const p = await askPass("restore backup", "passphrase of that backup (it becomes this vault's passphrase):");
    if (p == null) return;
    try {
      const key = await deriveKey(p, unb64(r.backup.salt), r.backup.iter || ITER);
      const ents = uniqueIds((await unseal(key, r.backup)).map(fromBackup));
      S.vault = { v: 1, enc: true, salt: r.backup.salt, iter: r.backup.iter || ITER, rev: 0 };
      S.key = key; setEntries(ents);
      await saveEntries(); await rememberKey(key);
      toast(`restored ${ents.length} keys`); mainScreen(true);
    } catch { toast("wrong passphrase for that backup", true); }
  } else if (r.entries.length) {
    S.pending = r.entries;
    toast(`${r.entries.length} keys ready · set a passphrase to finish`);
  } else toast("nothing to import in that file", true);
}

// ── lock ──
function lockScreen(msg) {
  show("sLock");
  const m = $("#lockMsg"); m.textContent = "VAULT SEALED"; m.className = "lockmsg";
  $("#lockErr").textContent = msg || ""; $("#lockErr").className = msg ? "err ok" : "err";
  $("#unlockPass").value = "";
  setTimeout(() => $("#unlockPass").focus(), 60);
}
$("#unlockForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const p = $("#unlockPass").value, m = $("#lockMsg"), inp = $("#unlockPass");
  if (!p || inp.disabled) return;
  let hint = "";
  inp.disabled = true; m.className = "lockmsg"; m.textContent = "DERIVING KEY…";
  await sleep(30);
  try {
    const key = await deriveKey(p, unb64(S.vault.salt), S.vault.iter || ITER);
    const r = S.settings.sync ? await pullSync().catch(() => null) : null;
    let d;
    try { d = await openBox(key, S.vault); }
    catch (err) {
      if (r && r.salt !== S.vault.salt && (await unseal(await deriveKey(p, unb64(r.salt), r.iter || ITER), r).then(() => 1, () => 0))) hint = "that is your other Chrome's new passphrase · type the old one here once, then they merge";
      throw err;
    }
    if (r && r.salt !== S.vault.salt) S.keys.set(r.salt, await deriveKey(p, unb64(r.salt), r.iter || ITER));
    for (const [salt, k] of S.keys) if (!(await unseal(k, r).then(() => 1, () => 0))) S.keys.delete(salt);
    setEntries(d.entries, d.dels);
    S.key = key; S.fails = 0;
    await rememberKey(key);
    m.textContent = "ACCESS GRANTED"; $("#sLock").classList.add("unlocking");
    await sleep(420);
    $("#sLock").classList.remove("unlocking");
    mainScreen(true);
    syncUI().catch(syncErr);
  } catch {
    S.fails++;
    m.textContent = "ACCESS DENIED"; m.className = "lockmsg denied";
    $("#lockErr").className = "err";
    $("#lockErr").textContent = (hint || `wrong passphrase · attempt ${S.fails}`) + (S.fails >= 5 ? " · cooling down" : "");
    $("#unlockForm").classList.remove("shake"); void $("#unlockForm").offsetWidth; $("#unlockForm").classList.add("shake");
    if (S.fails >= 5) await sleep(Math.min(30000, 2000 * 2 ** (S.fails - 5)));
  } finally {
    inp.disabled = false; inp.select(); inp.focus();
  }
});
$("#lnkForgot").onclick = async e => {
  e.preventDefault();
  if (await confirmBox("wipe vault?", "there is no way to recover the keys without the passphrase. this deletes the vault on this browser (and the synced copy). you'll need to set up 2FA again or restore a backup.", "wipe", "wipe it")) wipe();
};

// ── main ──
let tickT = null;
function mainScreen(anim) {
  S.anim = !!anim && S.settings.scramble;
  show("sMain"); render();
  clearInterval(tickT); tickT = setInterval(tick, 250);
  setTimeout(() => $("#q").focus(), 30);
}

function siteKey(host) {
  const p = host.replace(/^www\./, "").split(".");
  if (/^\d+$/.test(p[p.length - 1])) return host; // IP address
  if (p.length >= 3 && p[p.length - 2].length <= 3 && p[p.length - 1].length <= 2) return p[p.length - 3];
  return p.length >= 2 ? p[p.length - 2] : p[0];
}
function siteMatch(e) {
  if (!S.host) return false;
  if ((e.sites || []).some(h => S.host === h || S.host.endsWith("." + h))) return true;
  const k = siteKey(S.host);
  if (k.length < 3 || k.includes(".")) return false;
  return (e.issuer + " " + e.account).toLowerCase().replace(/\s+/g, "").includes(k);
}

function visible() {
  let list = [...S.entries];
  const name = e => e.issuer || e.account;
  if (S.settings.sort === "az") list.sort((a, b) => name(a).localeCompare(name(b), undefined, { sensitivity: "base" }));
  else if (S.settings.sort === "recent") list.sort((a, b) => (b.used || 0) - (a.used || 0));
  list.sort((a, b) => (siteMatch(b) - siteMatch(a)) || (b.pinned - a.pinned));
  const q = S.q.trim().toLowerCase();
  if (q) list = list.filter(e => (e.issuer + " " + e.account).toLowerCase().includes(q));
  return list;
}

const canFill = () => !!S.tab && !S.popout;
function row(e, i) {
  const d = document.createElement("div");
  d.className = "ent" + (i === S.sel ? " sel" : "");
  d.dataset.id = e.id;
  d.draggable = S.settings.sort === "manual" && !S.q;
  d.style.setProperty("--h", hueOf(e));
  const tags = (e.pinned ? '<span class="pin">★</span>' : "") + (siteMatch(e) ? '<span class="here">@here</span>' : "") +
    (e.fill === "append" ? '<span class="ap" title="fills by appending to your password">pw+</span>' : "") +
    (e.type !== "totp" ? `<span class="ap">${e.type}</span>` : "");
  const otp = e.type === "hotp"
    ? '<div class="code">··· ···</div><button class="hbtn" data-a="next" title="use the next counter code">↻ next</button>'
    : '<div class="code">··· ···</div><div class="fuse">' + "<i></i>".repeat(10) + "<b></b></div>";
  d.innerHTML = `<div class="badge">${esc(initial(e.issuer || e.account))}</div>
    <div class="who"><div class="iss">${esc(e.issuer || e.account)}${tags}</div><div class="acc">${esc(e.issuer ? e.account : "")}&nbsp;</div></div>
    <div class="otp">${otp}</div><div class="next"></div>
    <div class="acts"><button data-a="pin">${e.pinned ? "unpin" : "pin"}</button>${canFill() ? '<button data-a="fill" title="type the code into this page">fill</button>' : ""}<button data-a="qr">qr</button><button data-a="edit">edit</button></div>`;
  return d;
}

function render() {
  const list = visible(), L = $("#list");
  L.textContent = "";
  $("#empty").hidden = S.entries.length > 0;
  if (S.entries.length && !list.length) L.innerHTML = `<div class="dim" style="padding:18px 16px">grep: no match for "${esc(S.q)}"</div>`;
  if (S.sel >= list.length) S.sel = list.length - 1;
  list.forEach((e, i) => L.append(row(e, i)));
  document.body.classList.toggle("hidecodes", !!S.settings.hide);
  renderStatus(); tick();
}

async function ensure(e) {
  const c = e.type === "hotp" ? "h" + e.counter : counterAt(e);
  let r = S.codes.get(e.id);
  if (!r || r.c !== c || r.s !== e.secret) {
    const n = e.type === "hotp" ? e.counter : c;
    try { r = { c, s: e.secret, cur: await hotp(e, n), next: await hotp(e, n + 1) }; }
    catch { r = { c, s: e.secret, cur: "ERR", next: "" }; }
    S.codes.set(e.id, r);
  }
  return r;
}

const GL = "0123456789ABCDEF#$%&@*<>/";
function setCode(el, text, anim) {
  clearInterval(el._t);
  if (!anim) { el.textContent = text; el.classList.remove("scr"); return; }
  const t0 = performance.now(), dur = 420;
  el.classList.add("scr");
  el._t = setInterval(() => {
    const k = (performance.now() - t0) / dur;
    if (k >= 1) { clearInterval(el._t); el.textContent = text; el.classList.remove("scr"); return; }
    const fixed = Math.floor(k * text.length);
    el.textContent = [...text].map((ch, i) => (i < fixed || ch === " " ? ch : GL[(Math.random() * GL.length) | 0])).join("");
  }, 35);
}

let ticking = false;
async function tick() {
  if (ticking || !$("#sMain").classList.contains("on")) return;
  ticking = true;
  try {
    const now = Date.now();
    for (const d of $$("#list .ent")) {
      const e = byId(d.dataset.id); if (!e) continue;
      const r = await ensure(e);
      if (d.dataset.c !== String(r.c)) {
        const first = !d.dataset.c;
        d.dataset.c = r.c;
        setCode(d.querySelector(".code"), r.cur === "ERR" ? "bad key" : group(r.cur), S.settings.scramble && (S.anim || !first));
        d.querySelector(".next").textContent = r.next && e.type !== "hotp" ? "next " + group(r.next) : "";
      }
      if (e.type !== "hotp") {
        const rem = remaining(e, now), on = Math.ceil((rem / period(e)) * 10);
        d.querySelectorAll(".fuse i").forEach((s, i) => s.classList.toggle("off", i >= on));
        d.querySelector(".fuse b").textContent = Math.ceil(rem) + "s";
        d.classList.toggle("hot", rem <= 5);
      }
    }
    S.anim = false;
  } finally { ticking = false; }
}

function stamp(d, text) {
  d.querySelector(".stamp")?.remove();
  const s = document.createElement("div"); s.className = "stamp"; s.textContent = text;
  d.append(s); setTimeout(() => s.remove(), 950);
}

async function use(e, d, fill) {
  const r = await ensure(e);
  if (!r.cur || r.cur === "ERR") return toast("this key is broken · edit it", true);
  try { await navigator.clipboard.writeText(r.cur); } catch { toast("clipboard blocked", true); }
  let filled = false;
  if (fill && canFill()) {
    filled = await fillPage(r.cur, e.fill);
    if (!filled) toast(e.fill === "append" ? "no password box found · code copied" : "no code box found · code copied", true);
    else if (!siteMatch(e)) e.sites = [S.host, ...(e.sites || [])].slice(0, 5); // remember this site for @here
  }
  e.used = Date.now();
  stamp(d, filled ? "[ FILLED ]" : "[ COPIED ]");
  saveEntries().catch(() => {});
  if (S.key) rememberKey(S.key);
  if (S.settings.closeOnCopy && !S.popout) setTimeout(() => window.close(), 600);
}

async function fillPage(code, mode) {
  try {
    const res = await chrome.scripting.executeScript({ target: { tabId: S.tab.id, allFrames: true }, func: injectFill, args: [code, mode] });
    return res.some(r => r.result === true);
  } catch { return false; }
}
// Runs inside the page. Must stay self-contained.
function injectFill(code, mode) {
  const vis = el => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.visibility !== "hidden" && cs.display !== "none"; };
  const usable = el => el && el.tagName === "INPUT" && !el.disabled && !el.readOnly && /^(text|tel|number|password|search|)$/i.test(el.type) && vis(el);
  const setv = (el, v) => {
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true })); el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(usable);
  const act = document.activeElement;
  if (mode === "append") { // VPN portal style: password + code in one box
    const pw = usable(act) && act.type === "password" ? act : inputs.find(i => i.type === "password");
    if (!pw) return false;
    if (!pw.value.endsWith(code)) setv(pw, pw.value + code);
    return true;
  }
  const hint = el => /one.?time|otp|totp|2fa|mfa|two.?factor|verif|security.?code|auth.?code|token|passcode|\bcode\b|pin/i
    .test([el.name, el.id, el.placeholder, el.autocomplete, el.getAttribute("aria-label"), el.className].join(" "));
  let t = usable(act) && act.type !== "password" ? act : null;
  if (!t) t = inputs.find(i => i.autocomplete === "one-time-code") || inputs.find(i => i.type !== "password" && hint(i));
  if (!t) return false;
  if (t.maxLength === 1) { // split digit boxes
    const boxes = inputs.filter(i => i.maxLength === 1 && i.type !== "password" && i.form === t.form);
    if (boxes.length >= code.length) { boxes.slice(0, code.length).forEach((el, i) => setv(el, code[i])); return true; }
  }
  setv(t, code);
  return true;
}

// list events
$("#list").addEventListener("click", async ev => {
  const d = ev.target.closest(".ent"); if (!d) return;
  const e = byId(d.dataset.id); if (!e) return;
  const a = ev.target.closest("[data-a]")?.dataset.a;
  if (a === "pin") { e.pinned = !e.pinned; await saveEntries(); return render(); }
  if (a === "qr") return showQR(e);
  if (a === "edit") return editEntry(e);
  if (a === "next") { e.counter++; await saveEntries(); return render(); }
  use(e, d, a === "fill" || S.settings.fillOnCopy);
});
let dragId = null;
$("#list").addEventListener("dragstart", ev => { const d = ev.target.closest(".ent"); if (!d) return; dragId = d.dataset.id; d.classList.add("drag"); ev.dataTransfer.effectAllowed = "move"; });
$("#list").addEventListener("dragover", ev => {
  if (!dragId) return; ev.preventDefault();
  const d = ev.target.closest(".ent");
  $$(".ent.over").forEach(x => x.classList.remove("over"));
  if (d && d.dataset.id !== dragId) d.classList.add("over");
});
$("#list").addEventListener("drop", async ev => {
  ev.preventDefault();
  const d = ev.target.closest(".ent");
  if (d && dragId && d.dataset.id !== dragId) {
    const [m] = S.entries.splice(S.entries.findIndex(e => e.id === dragId), 1);
    S.entries.splice(S.entries.findIndex(e => e.id === d.dataset.id), 0, m);
    await saveEntries();
  }
  dragId = null; render();
});
$("#list").addEventListener("dragend", () => { dragId = null; $$(".ent.drag,.ent.over").forEach(x => x.classList.remove("drag", "over")); });

$("#q").addEventListener("input", () => { S.q = $("#q").value; S.sel = S.q ? 0 : -1; render(); });
function hl() {
  const rows = $$("#list .ent");
  rows.forEach((d, i) => d.classList.toggle("sel", i === S.sel));
  rows[S.sel]?.scrollIntoView({ block: "nearest" });
}
document.addEventListener("keydown", ev => {
  if (!$("#modal").hidden) { if (ev.key === "Escape") closeModal(); return; }
  if (!$("#sMain").classList.contains("on")) {
    if (ev.key === "Escape" && ($("#sAdd").classList.contains("on") || $("#sSet").classList.contains("on"))) mainScreen();
    return;
  }
  const rows = $$("#list .ent");
  if (ev.key === "ArrowDown") { S.sel = Math.min(rows.length - 1, S.sel + 1); hl(); ev.preventDefault(); }
  else if (ev.key === "ArrowUp") { S.sel = Math.max(0, S.sel - 1); hl(); ev.preventDefault(); }
  else if (ev.key === "Enter") {
    const d = rows[Math.max(0, S.sel)];
    if (d) use(byId(d.dataset.id), d, ev.shiftKey || S.settings.fillOnCopy);
    ev.preventDefault();
  } else if (ev.key === "Escape" && S.q) { $("#q").value = ""; S.q = ""; S.sel = -1; render(); ev.preventDefault(); }
  else if (ev.key.length === 1 && document.activeElement !== $("#q") && !ev.metaKey && !ev.ctrlKey && !ev.altKey) $("#q").focus();
});

// ── QR / edit ──
function showQR(e) {
  modal(`<h3>❯ qr ${esc(e.issuer || e.account)}</h3>
    <p class="dim">scan with your phone to move this account. anyone who sees this can clone your 2FA.</p>
    <canvas class="qr" id="qrc" style="filter:blur(14px);cursor:pointer" title="click to reveal"></canvas>
    <p class="dim" style="text-align:center" id="qrh">click to reveal</p>
    <div class="row2"><button class="btn" data-x>close</button></div>`, (b, close) => {
    const c = b.querySelector("#qrc");
    try { drawQR(c, toOtpauth(e), 6, 4); } catch (err) { b.querySelector("#qrh").textContent = err.message; }
    c.onclick = () => { c.style.filter = ""; b.querySelector("#qrh").textContent = ""; };
    b.querySelector("[data-x]").onclick = close;
  });
}

function editEntry(e) {
  modal(`<h3>❯ edit ${esc(e.issuer || e.account)}</h3>
    <label>issuer<input id="eIss" value="${esc(e.issuer)}" spellcheck="false"></label>
    <label>account<input id="eAcc" value="${esc(e.account)}" spellcheck="false"></label>
    <label class="chk"><input type="checkbox" id="eApp" ${e.fill === "append" ? "checked" : ""}> fill by appending to the password box (VPN portal style)</label>
    ${(e.sites || []).length ? `<p class="dim">@here on: ${esc(e.sites.join(", "))} <a href="#" id="eSites">forget</a></p>` : ""}
    <p class="dim">${e.type} · ${e.algo} · ${e.digits} digits${e.type === "hotp" ? " · counter " + e.counter : " · " + e.period + "s"} · <a href="#" id="eSec">show setup key</a></p>
    <div class="row2"><button class="btn warn" id="eDel">delete</button><span style="flex:1"></span><button class="btn" data-x>cancel</button><button class="btn pri" id="eSave">save</button></div>`, (b, close) => {
    b.querySelector("[data-x]").onclick = close;
    b.querySelector("#eSec").onclick = ev => { ev.preventDefault(); ev.target.replaceWith(Object.assign(document.createElement("span"), { textContent: e.secret.replace(/(.{4})/g, "$1 ").trim(), style: "color:var(--a);user-select:all" })); };
    const fs = b.querySelector("#eSites"); if (fs) fs.onclick = ev => { ev.preventDefault(); e.sites = []; ev.target.parentElement.remove(); };
    b.querySelector("#eSave").onclick = async () => {
      e.issuer = b.querySelector("#eIss").value.trim(); e.account = b.querySelector("#eAcc").value.trim();
      if (!e.issuer && !e.account) e.issuer = "unnamed";
      e.fill = b.querySelector("#eApp").checked ? "append" : "auto";
      await saveEntries(); close(); render();
    };
    b.querySelector("#eDel").onclick = async () => {
      close();
      if (!(await confirmBox("delete key?", `remove <b>${esc(e.issuer || e.account)}</b>${e.issuer ? " (" + esc(e.account) + ")" : ""}. make sure you turned off 2FA there or have a backup, or you lock yourself out.`, "delete", "delete"))) return;
      S.entries = S.entries.filter(x => x !== e); await saveEntries(); render(); toast("deleted");
    };
  });
}

// ── add ──
function addScreen() {
  show("sAdd"); switchTab("scan");
  $("#scanRes").textContent = ""; $("#scanCv").hidden = true; $(".drop-t").hidden = false;
  $$("#drop .ret").forEach(r => r.remove());
  ["#mIssuer", "#mAccount", "#mSecret", "#impText"].forEach(s => ($(s).value = ""));
  ["#mErr", "#impErr"].forEach(s => ($(s).textContent = ""));
  $("#bScanTab").disabled = !S.tab;
  $("#bScanTab").title = S.tab ? "" : "open the vault from the toolbar on the page with the QR";
}
function switchTab(t) {
  $$("#addTabs button[data-t]").forEach(b => b.classList.toggle("on", b.dataset.t === t));
  $$("#sAdd .pane").forEach(p => p.classList.toggle("on", p.dataset.p === t));
  if (t === "manual") setTimeout(() => $("#mIssuer").focus(), 30);
  if (t === "scan") setTimeout(() => $("#drop").focus(), 30);
}
$$("#addTabs button[data-t]").forEach(b => (b.onclick = () => switchTab(b.dataset.t)));
$("#addClose").onclick = () => mainScreen();
$("#bAdd").onclick = () => addScreen();
// one-click scan (title bar ⌖ / status bar): open the scan pane and scan the current tab right away
async function quickScan() {
  if (!S.tab) { addScreen(); return toast("open the vault from the toolbar on the page that shows the QR", true); }
  addScreen(); $("#bScanTab").click();
}
$("#bScanTop").onclick = quickScan;
$("#bScanBot").onclick = quickScan;

const isDup = e => S.entries.some(x => x.secret === e.secret && x.account === e.account && x.type === e.type);
async function addEntries(list) {
  let n = 0;
  for (const e of list) if (!isDup(e)) { if (byId(e.id)) e.id = crypto.randomUUID(); S.entries.push(e); n++; }
  if (n) await saveEntries();
  return n;
}

$("#bScanTab").onclick = async () => {
  try { await scanImage(await chrome.tabs.captureVisibleTab(S.tab.windowId, { format: "png" })); }
  catch (e) { scanMsg("can't capture this tab: " + e.message); }
};
function scanMsg(t, ok) { const p = document.createElement("div"); p.className = ok ? "err ok" : "err"; p.textContent = t; $("#scanRes").append(p); }
async function scanImage(src) {
  const drop = $("#drop"), cv = $("#scanCv");
  drop.classList.add("busy"); $("#scanRes").textContent = ""; $$("#drop .ret").forEach(r => r.remove());
  try {
    const blob = src instanceof Blob ? src : await (await fetch(src)).blob();
    const bmp = await createImageBitmap(blob);
    cv.width = bmp.width; cv.height = bmp.height; cv.getContext("2d").drawImage(bmp, 0, 0);
    cv.hidden = false; $(".drop-t").hidden = true;
    await sleep(350); // let the sweep show
    const codes = await detectQR(bmp);
    const k = cv.clientWidth / cv.width;
    for (const c of codes) {
      const r = document.createElement("div"); r.className = "ret";
      Object.assign(r.style, { left: cv.offsetLeft + c.boundingBox.x * k - 3 + "px", top: cv.offsetTop + c.boundingBox.y * k - 3 + "px", width: c.boundingBox.width * k + 6 + "px", height: c.boundingBox.height * k + 6 + "px" });
      drop.append(r);
    }
    let found = 0;
    for (const t of new Set(codes.map(c => c.rawValue))) {
      if (!/^otpauth/i.test(t)) continue;
      try { for (const e of parseAny(t).entries) { scanResult(e); found++; } } catch {}
    }
    if (!found) scanMsg(codes.length ? "found a QR, but it isn't a 2FA code" : "no QR code found · zoom the page so the code is bigger, then scan again");
    else if (found > 1) scanMsg(`target acquired · ${found} keys`, true);
  } catch (e) { scanMsg("scan failed: " + e.message); }
  finally { drop.classList.remove("busy"); }
}
// Chrome's built-in reader (macOS / ChromeOS) first, then jsQR (Windows / Linux, or when the built-in one misses).
async function detectQR(bmp) {
  if ("BarcodeDetector" in window) {
    try {
      const ok = (await BarcodeDetector.getSupportedFormats()).includes("qr_code");
      if (ok) { const r = await new BarcodeDetector({ formats: ["qr_code"] }).detect(bmp); if (r.length) return r; }
    } catch {}
  }
  if (typeof jsQR !== "function") return [];
  // jsQR is pure JS: work on at most ~1600 px wide, then try the full size if that missed a small code
  const found = [];
  for (const scale of [Math.min(1, 1600 / bmp.width), 1]) {
    const w = Math.round(bmp.width * scale), h = Math.round(bmp.height * scale);
    const c = new OffscreenCanvas(w, h), x = c.getContext("2d", { willReadFrequently: true });
    x.drawImage(bmp, 0, 0, w, h);
    const r = jsQR(x.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: "attemptBoth" });
    if (r) {
      const L = r.location, xs = [L.topLeftCorner.x, L.topRightCorner.x, L.bottomLeftCorner.x, L.bottomRightCorner.x].map(v => v / scale);
      const ys = [L.topLeftCorner.y, L.topRightCorner.y, L.bottomLeftCorner.y, L.bottomRightCorner.y].map(v => v / scale);
      const bx = Math.min(...xs), by = Math.min(...ys);
      found.push({ rawValue: r.data, boundingBox: { x: bx, y: by, width: Math.max(...xs) - bx, height: Math.max(...ys) - by } });
      break;
    }
    if (scale === 1) break;
    await sleep(0);
  }
  return found;
}

function scanResult(e) {
  const dup = isDup(e), box = document.createElement("div");
  box.className = "found";
  box.innerHTML = `<div class="badge" style="--h:${hueOf(e)}">${esc(initial(e.issuer || e.account))}</div><div class="t"><div>${esc(e.issuer || e.account)}</div><div class="dim">${esc(e.issuer ? e.account : "")}&nbsp;</div></div>`;
  const b = document.createElement("button");
  b.className = "btn sm"; b.textContent = dup ? "already in" : "+ add"; b.disabled = dup;
  b.onclick = async () => { await addEntries([e]); b.textContent = "added ✓"; b.disabled = true; };
  box.append(b); $("#scanRes").append(box);
}
const drop = $("#drop");
drop.addEventListener("dragover", e => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", e => { e.preventDefault(); drop.classList.remove("over"); const f = e.dataTransfer.files[0]; if (f) scanImage(f); });
$("#scanFile").addEventListener("change", e => { const f = e.target.files[0]; if (f) scanImage(f); e.target.value = ""; });
document.addEventListener("paste", ev => {
  if (!$("#sAdd").classList.contains("on")) return;
  const item = [...ev.clipboardData.items].find(i => i.type.startsWith("image/"));
  if (item) { ev.preventDefault(); switchTab("scan"); scanImage(item.getAsFile()); }
});

// manual key
$("#mSecret").addEventListener("input", () => {
  const v = $("#mSecret").value.trim();
  if (!/^otpauth:\/\//i.test(v)) return;
  try {
    const { entries } = parseAny(v), e = entries[0]; if (!e) return;
    $("#mIssuer").value = e.issuer; $("#mAccount").value = e.account; $("#mSecret").value = e.secret;
    $("#mType").value = e.type; $("#mAlgo").value = e.algo; $("#mDigits").value = String(e.type === "steam" ? 6 : e.digits);
    $("#mPeriod").value = e.period || 30; $("#mCounter").value = e.counter; $("#mFmt").value = "b32";
    $("#mErr").className = "err ok"; $("#mErr").textContent = "link parsed ✓";
  } catch {}
});
$("#mType").addEventListener("change", () => { if ($("#mType").value === "battle") $("#mDigits").value = "8"; });
$("#bManual").onclick = async () => {
  const err = $("#mErr"); err.className = "err";
  try {
    let secret = $("#mSecret").value.trim(), type = $("#mType").value, digits = +$("#mDigits").value;
    if (!secret) throw new Error("paste the setup key");
    if ($("#mFmt").value === "hex") secret = hexToB32(secret);
    if (type === "battle") { type = "totp"; digits = 8; }
    const e = makeEntry({ type, issuer: $("#mIssuer").value || (type === "steam" ? "Steam" : ""), account: $("#mAccount").value, secret,
      algo: $("#mAlgo").value, digits, period: $("#mPeriod").value, counter: $("#mCounter").value, fill: $("#mAppend").checked ? "append" : "auto" });
    if (!(await addEntries([e]))) throw new Error("that key is already in the vault");
    toast(`added ${e.issuer || e.account}`); mainScreen();
  } catch (e) { err.textContent = e.message.replace(/^bad secret.*/, "that setup key doesn't look right (base32: A-Z and 2-7)"); }
};

// import
$("#impFile").addEventListener("change", async e => { const f = e.target.files[0]; if (f) $("#impText").value = await f.text(); e.target.value = ""; });
$("#bImport").onclick = async () => {
  const err = $("#impErr"); err.className = "err"; err.textContent = "";
  let r;
  try { r = parseAny($("#impText").value); } catch { return (err.textContent = "can't read that (not JSON or otpauth links)"); }
  let list = r.entries;
  if (r.backup) {
    const p = await askPass("import backup", "passphrase of that backup:"); if (p == null) return;
    try { list = (await unseal(await deriveKey(p, unb64(r.backup.salt), r.backup.iter || ITER), r.backup)).map(makeEntry); }
    catch { return (err.textContent = "wrong passphrase for that backup"); }
  }
  if (!list.length) return (err.textContent = "no 2FA keys found" + (r.skipped.length ? ` (${r.skipped.length} skipped: encrypted or broken)` : ""));
  const n = await addEntries(list);
  err.className = "err ok";
  err.textContent = `imported ${n} key${n === 1 ? "" : "s"}` + (list.length - n ? ` · ${list.length - n} already in` : "") + (r.skipped.length ? ` · ${r.skipped.length} skipped (encrypted/broken)` : "");
  $("#impText").value = "";
};

// ── settings ──
function settingsScreen() {
  show("sSet");
  const s = S.settings;
  $("#accents").innerHTML = Object.entries(ACCENTS).map(([k, c]) => `<button data-c="${k}" title="${k}" style="background:${c}" class="${s.accent === k ? "on" : ""}"></button>`).join("");
  $("#oScramble").checked = s.scramble; $("#oHide").checked = s.hide; $("#oSort").value = s.sort;
  $("#oClose").checked = s.closeOnCopy; $("#oFill").checked = s.fillOnCopy; $("#oLock").value = String(s.lockMin);
  $("#oIdle").checked = s.lockIdle; $("#oSync").checked = s.sync && !!S.vault?.enc;
  $("#oLock").disabled = $("#oIdle").disabled = !S.vault?.enc;
  $("#passLbl").textContent = S.vault?.enc ? "passphrase" : "passphrase (none!)";
  $("#bPass").textContent = S.vault?.enc ? "change" : "set one";
}
$("#bSet").onclick = settingsScreen;
$("#setClose").onclick = () => mainScreen();
$("#accents").addEventListener("click", e => { const c = e.target.dataset.c; if (!c) return; S.settings.accent = c; saveSettings(); applyLook(); settingsScreen(); });
const bindOpt = (sel, key, prop = "checked", conv = v => v) => $(sel).addEventListener("change", async () => {
  S.settings[key] = conv($(sel)[prop]); await saveSettings(); applyLook();
  if (key === "lockMin" && S.key) rememberKey(S.key);
});
bindOpt("#oScramble", "scramble"); bindOpt("#oHide", "hide"); bindOpt("#oSort", "sort", "value");
bindOpt("#oClose", "closeOnCopy"); bindOpt("#oFill", "fillOnCopy"); bindOpt("#oLock", "lockMin", "value", Number); bindOpt("#oIdle", "lockIdle");
$("#oSync").addEventListener("change", async () => {
  const on = $("#oSync").checked;
  if (on && !S.vault?.enc) { $("#oSync").checked = false; return toast("set a passphrase first · sync only carries the encrypted vault", true); }
  S.settings.sync = on; await saveSettings();
  try {
    if (on) { await syncUI(); if (!S.blocked) toast("sync on · keys merge with your other Chromes"); renderStatus(); }
    else { await queue(clearSync); S.blocked = false; toast("sync off · synced copy removed"); }
  } catch (e) { toast("sync: " + e.message, true); }
});
$("#bPass").onclick = () => {
  const enc = !!S.vault?.enc;
  modal(`<h3>❯ ${enc ? "change" : "set"} passphrase</h3>
    ${enc ? '<label>current<input type="password" id="pOld"></label>' : '<p class="dim">this encrypts every key with AES-256. forget it and the keys are gone.</p>'}
    <label>new<input type="password" id="pNew1"></label><label>again<input type="password" id="pNew2"></label>
    <div class="err" id="pErr"></div>
    <div class="row2"><button class="btn" data-x>cancel</button><button class="btn pri" id="pOk">save</button></div>`, (b, close) => {
    b.querySelector("[data-x]").onclick = close;
    b.querySelector("input").focus();
    b.querySelector("#pOk").onclick = async () => {
      const err = b.querySelector("#pErr"), n1 = b.querySelector("#pNew1").value, n2 = b.querySelector("#pNew2").value;
      if (n1.length < 8) return (err.textContent = "at least 8 characters");
      if (n1 !== n2) return (err.textContent = "new passphrases don't match");
      b.querySelector("#pOk").disabled = true; err.className = "err ok"; err.textContent = "deriving key…";
      if (enc) {
        try { await unseal(await deriveKey(b.querySelector("#pOld").value, unb64(S.vault.salt), S.vault.iter || ITER), S.vault); }
        catch { err.className = "err"; err.textContent = "current passphrase is wrong"; b.querySelector("#pOk").disabled = false; return; }
      }
      const salt = randomBytes(16), key = await deriveKey(n1, salt, ITER);
      if (S.settings.sync && enc) await queue(syncNow).catch(syncErr);
      await queue(async () => {
        if (S.key) S.keys.set(S.vault.salt, S.key); // the synced copy still uses the old key until the next push
        S.vault = { ...S.vault, enc: true, salt: b64(salt), iter: ITER, ka: Date.now() }; S.key = key;
      });
      await saveEntries(); await rememberKey(key);
      close(); toast("passphrase saved · make a fresh backup"); settingsScreen();
    };
  });
};
$("#bExportEnc").onclick = async () => {
  let v = S.vault;
  if (!v.enc) {
    const p = await askPass("encrypted backup", "pick a passphrase for this backup file (8+ chars):");
    if (!p || p.length < 8) return p != null && toast("too short", true);
    const salt = randomBytes(16);
    v = { salt: b64(salt), iter: ITER, ...(await seal(await deriveKey(p, salt, ITER), S.entries)) };
  }
  const out = { format: "aning-vault-backup", v: 1, created: new Date().toISOString(), keys: S.entries.length, salt: v.salt, iter: v.iter, iv: v.iv, ct: v.ct };
  download(`aning-vault-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(out, null, 1));
  toast("backup saved · same passphrase as the vault");
};
$("#bExportPlain").onclick = async () => {
  if (!(await confirmBox("plain export?", "this writes every 2FA secret as readable otpauth:// links. anyone with the file owns your 2FA. delete it after you use it.", "export", "export plain"))) return;
  download(`aning-vault-plain-${new Date().toISOString().slice(0, 10)}.txt`, S.entries.map(toOtpauth).join("\n") + "\n", "text/plain");
};
$("#bWipe").onclick = async () => {
  if (await confirmBox("wipe vault?", `deletes all ${S.entries.length} keys from this browser${S.settings.sync ? " and the synced copy" : ""}. no undo. export a backup first if you need one.`, "wipe", "wipe")) wipe();
};
async function wipe() {
  await chain; S.snap = null;
  try { if (S.settings.sync || (await sync.get("vault_meta")).vault_meta) await clearSync(); } catch {}
  await local.clear(); await session.clear(); await chrome.alarms.clearAll();
  location.reload();
}

// ── chrome bits ──
$("#bLock").onclick = lockNow;
$("#bPop").onclick = () => {
  chrome.windows.create({ url: chrome.runtime.getURL("popup.html?popout=1"), type: "popup", width: 400, height: 640 });
  if (!S.popout) window.close();
};

function applyLook() {
  document.documentElement.dataset.accent = S.settings.accent === "green" ? "" : S.settings.accent;
  document.body.classList.toggle("hidecodes", !!S.settings.hide);
}
function renderStatus() {
  const n = S.entries.length;
  $("#stKeys").textContent = `${n} key${n === 1 ? "" : "s"}`;
  const st = $("#stEnc");
  st.textContent = S.vault?.enc ? "aes-256" + (S.settings.sync ? (S.blocked ? " · sync paused" : " · sync") : "") : S.vault ? "⚠ plain" : "—";
  st.style.color = S.vault && !S.vault.enc ? "var(--warn)" : "";
}
setInterval(() => {
  const el = $("#stLock");
  if (S.key && S.exp) {
    const s = Math.max(0, Math.round((S.exp - Date.now()) / 1000));
    el.textContent = `⏻ ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
    if (s === 0) lockNow();
  } else el.textContent = "";
}, 1000);

// ── modal / toast / files ──
let modalDismiss = null;
function modal(html, mount, onDismiss) {
  const m = $("#modal"), b = $("#mbox");
  b.innerHTML = html; m.hidden = false; modalDismiss = onDismiss || null;
  const close = () => { m.hidden = true; b.innerHTML = ""; modalDismiss = null; };
  m.onclick = ev => { if (ev.target === m) closeModal(); };
  mount?.(b, close);
  return close;
}
function closeModal() { const d = modalDismiss; $("#modal").hidden = true; $("#mbox").innerHTML = ""; modalDismiss = null; d?.(); }
function confirmBox(title, html, word, okLabel = "confirm") {
  return new Promise(res => modal(`<h3>❯ ${esc(title)}</h3><p>${html}</p>${word ? `<input id="cw" placeholder="type '${word}' to confirm" spellcheck="false">` : ""}
    <div class="row2"><button class="btn" data-x>cancel</button><button class="btn warn" data-ok>${esc(okLabel)}</button></div>`, (b, close) => {
    const ok = b.querySelector("[data-ok]");
    if (word) { ok.disabled = true; const w = b.querySelector("#cw"); w.oninput = () => (ok.disabled = w.value.trim().toLowerCase() !== word); w.focus(); }
    b.querySelector("[data-x]").onclick = () => { close(); res(false); };
    ok.onclick = () => { close(); res(true); };
  }, () => res(false)));
}
function askPass(title, text) {
  return new Promise(res => modal(`<h3>❯ ${esc(title)}</h3><p class="dim">${esc(text)}</p><form><input type="password" id="ap">
    <div class="row2"><button type="button" class="btn" data-x>cancel</button><button class="btn pri">ok</button></div></form>`, (b, close) => {
    b.querySelector("form").onsubmit = e => { e.preventDefault(); const v = b.querySelector("#ap").value; close(); res(v); };
    b.querySelector("[data-x]").onclick = () => { close(); res(null); };
    b.querySelector("#ap").focus();
  }, () => res(null)));
}
let toastT;
function toast(t, bad) {
  const el = $("#toast"); el.textContent = t; el.className = "toast on" + (bad ? " bad" : "");
  clearTimeout(toastT); toastT = setTimeout(() => (el.className = "toast"), 2600);
}
function download(name, text, type = "application/json") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
function pickFile(accept, cb) {
  const i = Object.assign(document.createElement("input"), { type: "file", accept });
  i.onchange = async () => { const f = i.files[0]; if (f) cb(await f.text()); };
  i.click();
}

boot().catch(e => { document.body.insertAdjacentHTML("beforeend", `<pre class="err" style="position:fixed;bottom:30px;left:10px;right:10px">${esc(e.stack || e)}</pre>`); });
