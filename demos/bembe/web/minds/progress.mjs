// B7 v1: practiced history, independent of skill/vocabulary/invention caps.
import { hashStr, makeRng } from "./rng.mjs";
import { coinForm, phono } from "./lang.mjs";
import { eraOf } from "./ctx.mjs";

const MAX = BigInt(Number.MAX_SAFE_INTEGER);
function exact(n) {
  if (n < 0n || n > MAX) throw new RangeError("B7 progress serialization horizon");
  return Number(n);
}
function integer(n) {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError("B7 nonnegative exact integer required");
  return BigInt(n);
}
export function threshold(B, D, era) {
  const n = integer(era);
  return exact(n * integer(B) + (integer(D) * n * (n - 1n)) / 2n);
}
function draw(seed, tribe, key, lo, hi) {
  const u = hashStr(`${seed}:B7:v1:${tribe}:${key}`),
    v = hashStr(`${seed}:B7:v1b:${tribe}:${key}`);
  const p = Math.floor((1000 * (u + v)) / 8589934592);
  return lo + Math.floor(((hi - lo) * p) / 1000);
}
export function eraName(seed, tribe, era, previous = "") {
  const rng = makeRng(`${seed}:${tribe}:${era}:B7-name-v1`),
    ph = phono(seed, tribe);
  for (let i = 0; i < 64; i++) {
    const name = coinForm(rng, ph, 2 + rng.int(3), new Set([previous]));
    if (name !== previous) return name;
  }
  throw new Error("B7 name collision retries exhausted");
}
export function initialProgress(seed, tribe, era = 0, born = 0) {
  const B = draw(seed, tribe, "B", 240000, 400000),
    D = draw(seed, tribe, "D", 8000, 16000);
  return {
    ver: 1,
    era,
    B,
    D,
    total: threshold(B, D, era),
    gap: exact(integer(B) + integer(era) * integer(D)),
    next: threshold(B, D, era + 1),
    name: eraName(seed, tribe, era),
    born,
  };
}
export function ensureProgress(C, t) {
  const tribe = C.get("tribes", t);
  if (tribe.progress) return tribe.progress;
  const progress = initialProgress(C.seed, t, eraOf(tribe), C.tick);
  C.mod("tribes", t).progress = progress;
  return progress;
}
export function mergeProgress(a, aid, b, bid) {
  const winner =
    a.era > b.era || (a.era === b.era && (a.total > b.total || (a.total === b.total && aid < bid)))
      ? a
      : b;
  return { ...winner };
}
export function progressStep(C, t, delta) {
  // Reserve the tribe patch; credit survives a deferred event.
  if (!C.room(1) || (C.progressTried ||= new Set()).has(t)) return;
  C.progressTried.add(t);
  const p = { ...ensureProgress(C, t) };
  p.total = exact(integer(p.total) + integer(delta));
  const tribe = C.mod("tribes", t);
  // Event plus retention delete plus the world patch must fit together.
  if (p.total >= p.next && C.room(3) && C.chronN < 100) {
    if (p.era >= 1000000000) throw new RangeError("B7 era serialization horizon");
    const gap = exact(integer(p.gap) + integer(p.D));
    const next = exact(integer(p.next) + integer(gap));
    p.era++;
    p.gap = gap;
    p.next = next;
    p.name = eraName(C.seed, t, p.era, p.name);
    p.born = C.tick;
    C.chron("era", [t], `${tribe.name}: ${p.era} ${p.name}`);
  }
  tribe.progress = p;
  tribe.beliefs.tech_era = p.era;
}
