// Words and speech: coin / borrow words, build sentences in the speaker's tribe language, track use + fidelity.
import { hashStr } from "./rng.mjs";
import { MAX_WORDS } from "./data.mjs";
import { phono, wordId, coinForm, adapt, mangle, arrange } from "./lang.mjs";
import { BORN, atheist } from "./concepts.mjs";

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
export function makeName(rng, ph) {
  return cap(
    coinForm(rng, ph, 1, new Set()).replace("-", "") + rng.pick(ph.cons) + rng.pick(ph.vows),
  );
}
function wordCount(C) {
  return (
    Object.keys(C.docs.words || {}).length +
    [...C.created.keys()].filter((k) => k.startsWith("words/")).length
  );
}
function taken(C, tribe) {
  if (!C._taken) C._taken = new Map();
  let s = C._taken.get(tribe);
  if (!s) {
    s = new Set();
    for (const [id, w] of Object.entries(C.docs.words || {}))
      if ((id.includes(".") ? id.split(".")[1] : C.firstTribe) === tribe) s.add(w.form);
    C._taken.set(tribe, s);
  }
  return s;
}
export function getWord(C, tribe, concept) {
  return C.get("words", wordId(tribe, concept, C.firstTribe));
}
/** Make sure the tribe has a word for the concept (coin or borrow). Returns the word doc or null (dictionary full). */
// Concepts in BORN get a word only through concepts.mjs birth (born=true), never by being spoken.
export function ensureWord(C, tribe, concept, by, born = false) {
  const wid = wordId(tribe, concept, C.firstTribe);
  let w = C.get("words", wid);
  if (w) return w;
  if (!born && BORN.has(concept)) return null;
  if (wordCount(C) >= MAX_WORDS - 1) return null;
  const era = C.tribeEra(tribe),
    ph = C.ph(tribe),
    rng = C.rng;
  let form = null,
    borrowed = false;
  for (const t of C.tIds) {
    // neighbours' words are borrowed (and bent to our sounds)
    if (t === tribe) continue;
    const o = C.get("words", wordId(t, concept, C.firstTribe));
    if (o && rng.chance(0.55)) {
      form = adapt(o.form, ph);
      borrowed = true;
      break;
    }
  }
  const tk = taken(C, tribe);
  if (!form || tk.has(form)) {
    borrowed = false;
    form = coinForm(rng, ph, era < 2 ? 1 : era < 4 ? 1 + rng.int(2) : 2 + rng.int(2), tk);
  }
  tk.add(form);
  const first = wordCount(C) === 0;
  w = C.put("words", wid, {
    form,
    uses: 0,
    born: C.tick,
    by: by || "",
    fidelity: (borrowed ? 40 : 14) + rng.int(12),
  });
  const m = by && C.get("bembe", by);
  C.fxAdd("word", m ? m.x : 0, m ? m.y : 0, { text: concept + "=" + form });
  if (first)
    C.chron("word", by ? [by] : [], `The first word was spoken: "${form}". It means ${concept}.`);
  else if (!borrowed && concept === "god")
    C.chron(
      "word",
      by ? [by] : [],
      `${C.get("tribes", tribe)?.name || tribe} found a word for the one who watches: "${form}".`,
    );
  return w;
}
/** A bemba says something. parts={s,v,o,q,x:[...]}; returns the Speech or null. */
export function speak(C, id, parts, mood, opts = {}) {
  if (C.speechN >= (opts.conv ? 44 : 14)) return null;
  const m = C.get("bembe", id);
  if (!m) return null;
  const tribe = m.tribe,
    era = C.tribeEra(tribe),
    ph = C.ph(tribe);
  // a concept the tribe has not formed yet cannot be said: drop it before arranging (conversation turns fall back to "see")
  const ok = (c) => c && (!BORN.has(c) || getWord(C, tribe, c));
  parts = {
    s: ok(parts.s) ? parts.s : undefined,
    v: ok(parts.v) ? parts.v : undefined,
    o: ok(parts.o) ? parts.o : undefined,
    q: ok(parts.q) ? parts.q : undefined,
    x: (parts.x || []).filter(ok),
  };
  let seq = arrange(ph, era, parts);
  if (!seq.length && opts.conv) seq = ["see"];
  if (!seq.length) return null;
  const forms = [],
    used = [];
  for (const c of seq) {
    const w = ensureWord(C, tribe, c, id);
    if (!w) continue;
    forms.push(mangle(C.rng, w.form, w.fidelity, ph));
    used.push(c);
    const wid = wordId(tribe, c, C.firstTribe);
    C.wordUse.set(wid, (C.wordUse.get(wid) || 0) + 1);
  }
  if (!forms.length) return null;
  const sp = {
    speaker: id,
    concept: used.join(" "),
    form: forms.join(" "),
    mood: mood || m.mood,
    chorus: opts.chorus || [],
    to: opts.to || "all",
  };
  if (sp.to === "god" && atheist(C, tribe)) sp.to = "all"; // atheists address no one above (§8)
  if (opts.petition && sp.to === "god") sp.petition = opts.petition;
  if (opts.kind) sp.kind = opts.kind;
  if (opts.conv) {
    sp.conv = opts.conv;
    sp.turn = opts.turn;
    if (opts.reply_to) sp.reply_to = opts.reply_to;
    sp.at = opts.at;
  }
  if (opts.kind === "ask") sp.form += "?";
  C.speech.push(sp);
  C.speechN++;
  return sp;
}
export function flushWords(C) {
  for (const [wid, n] of C.wordUse) {
    const w = C.mod("words", wid);
    if (!w) continue;
    w.uses += n;
    if (C.rng.chance(Math.min(0.95, 0.3 * n)) && w.fidelity < 100) w.fidelity += 1;
  }
}
export const wordsOfTribe = (C, tribe) =>
  Object.keys(C.docs.words || {}).filter(
    (id) => (id.includes(".") ? id.split(".")[1] : C.firstTribe) === tribe,
  );
