// The bembe's languages: tribe phonotactics, word coinage, borrowing, grammar, sentences with fidelity noise.
import { hashStr } from "./rng.mjs";
import { CONS, VOWS, MAX_WORDS } from "./data.mjs";

const PH = new Map();
/** Tribe-specific phonology, derived deterministically from seed + tribe id. */
export function phono(seed, tribeId) {
  const key = seed + ":" + tribeId;
  let p = PH.get(key);
  if (p) return p;
  let h = hashStr("ph:" + key);
  const next = () => {
    h = (Math.imul(h, 1664525) + 1013904223) >>> 0;
    return h >>> 16;
  };
  const pool = CONS.split("");
  for (let i = pool.length - 1; i > 0; i--) {
    const j = next() % (i + 1);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  const vp = VOWS.split("");
  for (let i = vp.length - 1; i > 0; i--) {
    const j = next() % (i + 1);
    [vp[i], vp[j]] = [vp[j], vp[i]];
  }
  p = {
    cons: pool.slice(0, 7),
    vows: vp.slice(0, 3 + (next() % 2)),
    coda: ((next() % 100) / 100) * 0.45,
    order: next() % 3,
    codas: pool.filter((c) => "nmsrl".includes(c)).slice(0, 2),
  };
  if (!p.codas.length) p.codas = [p.cons[0]];
  if (PH.size > 32) PH.delete(PH.keys().next().value);
  PH.set(key, p);
  return p;
}
// Composite trees need ASCII identifiers on the engine wire.
export const conceptKey = (c) =>
  c.replaceAll("(", "L-").replaceAll("⊕", "-X-").replaceAll(")", "-R");
export const conceptFromKey = (c) =>
  c.startsWith("L-") ? c.replaceAll("L-", "(").replaceAll("-X-", "⊕").replaceAll("-R", ")") : c;
export const wordId = (tribeId, concept, first) =>
  tribeId === first ? conceptKey(concept) : `${conceptKey(concept)}.${tribeId}`;
export const compositeForm = (a, b, ph) => adapt(a.split("-")[0] + "-" + b.split("-")[0], ph);
export function borrowedForm(rng, form, ph, mutation) {
  const fitted = adapt(form, ph);
  return rng.int(1000) < mutation ? mangle(rng, fitted, 60, ph) : fitted;
}

export function syllable(rng, ph, allowCoda) {
  let s = rng.pick(ph.cons) + rng.pick(ph.vows);
  if (allowCoda && rng.chance(ph.coda)) s += rng.pick(ph.codas);
  return s;
}
export function coinForm(rng, ph, nsyl, taken) {
  for (let t = 0; t < 12; t++) {
    const parts = [];
    for (let i = 0; i < nsyl; i++) parts.push(syllable(rng, ph, i === nsyl - 1 && nsyl > 1));
    const f = parts.join("-");
    if (!taken.has(f)) return f;
  }
  return syllable(rng, ph, false) + "-" + syllable(rng, ph, false);
}
/** Make a borrowed form fit another tribe's sounds (deterministic substitution). */
export function adapt(form, ph) {
  let out = "";
  for (const ch of form) {
    if (ch === "-") out += ch;
    else if (VOWS.includes(ch))
      out += ph.vows.includes(ch) ? ch : ph.vows[ch.charCodeAt(0) % ph.vows.length];
    else
      out +=
        ph.cons.includes(ch) || ph.codas.includes(ch)
          ? ch
          : ph.cons[ch.charCodeAt(0) % ph.cons.length];
  }
  return out;
}
/** Low fidelity blurs the spoken form. */
export function mangle(rng, form, fidelity, ph) {
  const p = (100 - fidelity) / 230;
  if (p < 0.02) return form;
  return form
    .split("-")
    .map((s) => {
      if (!rng.chance(p)) return s;
      const k = rng.int(3);
      if (k === 0) return rng.pick(ph.cons) + s.slice(1);
      if (k === 1) return s[0] + rng.pick(ph.vows) + s.slice(2);
      return s[0] + s.slice(1, 2);
    })
    .join("-");
}
const MAXLEN = [1, 1, 2, 3, 4, 5, 5];
/**
 * Arrange concepts by tribe grammar. parts: {s,v,o,q,x:[...]}; sentence length grows with the tribe's era.
 * Returns concept array in spoken order.
 */
export function arrange(ph, era, parts) {
  const max = MAXLEN[Math.min(6, era)];
  const keep = [];
  const { s, v, o, q, x = [] } = parts;
  if (max === 1) {
    keep.push(o || v || s || x[0]);
  } else if (max === 2) {
    if (v && o) keep.push(v, o);
    else if (s && (o || v)) keep.push(s, o || v);
    else keep.push(...[s, v, o, ...x].filter(Boolean).slice(0, 2));
  } else {
    const core = [s, v, o].filter(Boolean);
    const ex = [...x];
    const room = max - core.length - (q ? 1 : 0);
    keep.push(...core, ...ex.slice(0, Math.max(0, room)));
  }
  const body = keep.filter(Boolean);
  // reorder by grammar: only when we have recognizable s/v/o
  let ordered = body;
  if (body.length >= 3 && s && v && o) {
    const rest = body.filter((c) => c !== s && c !== v && c !== o);
    ordered =
      ph.order === 0
        ? [s, v, o, ...rest]
        : ph.order === 1
          ? [s, o, v, ...rest]
          : [v, s, o, ...rest];
  }
  if (q && max >= 3) ordered = ph.order === 2 ? [q, ...ordered] : [...ordered, q];
  return ordered.slice(0, max);
}
