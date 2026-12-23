// Sync merge: combines two copies of the vault key by key instead of replacing one with the other.
// Every entry has m (last real edit). Deletes leave a tombstone { id, at }. A key only goes away
// when a tombstone is newer than its last edit, so "missing on the other side" never deletes anything.
const KEEP = 180 * 864e5; // forget tombstones after 180 days
const same = (a, b) => a.type === b.type && a.secret === b.secret;
const twin = (a, b) => same(a, b) && a.account === b.account;
const sorted = o => Object.fromEntries(Object.keys(o).filter(k => o[k] !== undefined).sort().map(k => [k, o[k]]));

export const canon = v => JSON.stringify([v.entries.map(sorted), [...v.dels].sort((a, b) => (a.id < b.id ? -1 : 1)).map(sorted)]);

// used / counter merge on their own (highest wins), so copying a code is not an "edit"
const face = e => JSON.stringify(sorted({ ...e, m: undefined, used: undefined, counter: undefined }));
export const snapshot = entries => new Map(entries.map(e => [e.id, face(e)]));

// Ids must be unique inside a vault (hand-made or old backups may repeat them).
export function uniqueIds(entries) {
  const seen = new Set();
  for (const e of entries) { if (!e.id || seen.has(e.id)) e.id = crypto.randomUUID(); seen.add(e.id); }
  return entries;
}

// Compare with the last snapshot: time-stamp new / edited entries in place, return the new tombstones.
export function stamp(entries, snap, dels, now = Date.now()) {
  const ids = new Set(entries.map(e => e.id)), at = new Map(dels.map(d => [d.id, d.at]));
  for (const e of entries) if (snap.get(e.id) !== face(e)) e.m = Math.max(now, (e.m || 0) + 1, (at.get(e.id) || 0) + 1);
  for (const id of snap.keys()) if (!ids.has(id)) at.set(id, now);
  return [...at].filter(([id]) => !ids.has(id)).map(([id, at]) => ({ id, at }));
}

function join(a, b, bNewer) {
  const am = a.m || 0, bm = b.m || 0, bWins = bm === am ? bNewer : bm > am;
  const out = bWins ? { ...a, ...b } : { ...b, ...a };
  out.id = a.id < b.id ? a.id : b.id;
  out.used = Math.max(a.used || 0, b.used || 0);
  out.counter = Math.max(a.counter || 0, b.counter || 0);
  if (am || bm) out.m = Math.max(am, bm);
  return out;
}

// a, b: { entries, dels }. bNewer: b was written last (decides order and ties).
export function merge(a, b, bNewer, now = Date.now()) {
  const inB = new Map(b.entries.map(e => [e.id, e])), inA = new Set(a.entries.map(e => e.id)), pair = new Map(), taken = new Set();
  for (const e of a.entries) { const o = inB.get(e.id); if (o && same(e, o)) { pair.set(e, o); taken.add(o); } }
  for (const e of a.entries) if (!pair.has(e)) { // same key added separately on both sides
    const o = b.entries.find(x => !taken.has(x) && !inA.has(x.id) && twin(e, x));
    if (o) { pair.set(e, o); taken.add(o); }
  }
  const back = new Map([...pair].map(([x, y]) => [y, x]));
  const fromA = a.entries.map(e => (pair.has(e) ? join(e, pair.get(e), bNewer) : { ...e }));
  const fromB = b.entries.map(e => (back.has(e) ? join(back.get(e), e, bNewer) : { ...e }));
  const all = bNewer
    ? [...fromB, ...fromA.filter((_, i) => !pair.has(a.entries[i]))]
    : [...fromA, ...fromB.filter((_, i) => !back.has(b.entries[i]))];
  const at = new Map();
  for (const d of [...a.dels, ...b.dels]) at.set(d.id, Math.max(at.get(d.id) || 0, d.at));
  const entries = uniqueIds(all.filter(e => !(at.has(e.id) && at.get(e.id) >= (e.m || 0))));
  const live = new Set(entries.map(e => e.id));
  return { entries, dels: [...at].filter(([id, t]) => !live.has(id) && now - t < KEEP).map(([id, at]) => ({ id, at })) };
}
