// Concept birth (CIVILIZATION-SPACE §4) and the stance toward God (§8). Counters live in numeric cells
// `n:<cue>:<tribe>` (event count) and `s:<cue>:<tribe>` (salience); tribe faith f_t is `tribes/<t>.beliefs.god`.
// A concept enters the vocabulary only when its cue's salience crosses θ; nothing here inserts a word by tick or era.
import { hashStr } from "./rng.mjs";
import { DAY, clamp } from "./data.mjs";
import { tribeParams, val, mutateTraits } from "./params.mjs";
import { wordId, compositeForm, borrowedForm, coinForm, conceptFromKey } from "./lang.mjs";
import { speak } from "./voice.mjs";
import { need } from "./economy.mjs";

// cue alphabet (table order); the gloss is the concept a human reads, it never enters a rule
export const CUES = [
  "dead_seen",
  "kin_lost",
  "unmet",
  "relieved",
  "sky_act",
  "smitten",
  "horizon",
  "stranger",
  "made",
  "shared",
  "rain",
  "dark",
  "cold",
  "alone",
  "plenty",
  "hurt",
  "exhausted",
  "deep",
  "wet",
  "water_rise",
  "long_dry",
  "ground_shake",
  "crop_fail",
  "mystery",
];
export const GLOSS = { dead_seen: "death", unmet: "why", sky_act: "god", horizon: "out" };
export const BORN = new Set(CUES.map((q) => GLOSS[q] || q)); // concepts that exist only after their cue fired enough

const P = (C, t) => tribeParams(C.seed, t, C.firstTribe);
const pi = (seed, q) => {
  const u = hashStr(seed + ":π:" + q) % 1001,
    u2 = hashStr(seed + ":π2:" + q) % 1001;
  return Math.floor((u * u2) / 1000);
};

const label = (q) => GLOSS[q] || q;
const leaf = (c) => CUES.find((q) => label(q) === c) || c;
export const leaves = (c) => c.replace(/[()]/g, "").split("⊕").map(leaf);
export function depth(c) {
  let level = 0,
    max = 0;
  for (const ch of c) {
    if (ch === "(") max = Math.max(max, ++level);
    else if (ch === ")") level--;
  }
  return c.includes("⊕") ? Math.max(1, max) : 0;
}
// The engine rejects '|'; ordered cue names use ':' on the wire.
const pairKey = (q, r, t) =>
  "co:" + (CUES.indexOf(q) < CUES.indexOf(r) ? q + ":" + r : r + ":" + q) + ":" + t;
function vocabulary(C, t) {
  const ids = new Set([
    ...Object.keys(C.docs.words || {}),
    ...[...C.created.keys()].filter((k) => k.startsWith("words/")).map((k) => k.slice(6)),
  ]);
  return [...ids]
    .filter(
      (id) =>
        C.get("words", id) &&
        (id.includes(".") ? id.slice(id.indexOf(".") + 1) === t : t === C.firstTribe),
    )
    .map((id) => conceptFromKey(id.split(".")[0]))
    .sort();
}
const wordCount = (C) => C.tIds.reduce((n, t) => n + vocabulary(C, t).length, 0);
export const salience = (C, t, c) => Math.min(...leaves(c).map((q) => C.cell("s:" + q + ":" + t)));
const count = (C, t, c) => Math.min(...leaves(c).map((q) => C.cell("n:" + q + ":" + t)));
export function lift(C, t, a, b) {
  const pairs = leaves(a).flatMap((q) =>
    leaves(b)
      .filter((r) => r !== q)
      .map((r) => C.cell(pairKey(q, r, t))),
  );
  const co = pairs.length ? Math.min(...pairs) : 0;
  const n = CUES.reduce((sum, q) => sum + C.cell("n:" + q + ":" + t), 0);
  const denominator = count(C, t, a) * count(C, t, b);
  return { co, association: denominator ? Math.floor((1000 * co * n) / denominator) : 0 };
}
export function coStep(C, t, q, id) {
  if (!C.room(3)) return;
  const previous = C.mem.get("cue:" + id),
    r = previous && CUES[previous.value];
  C.coPairs ||= new Map();
  let pairs = C.coPairs.get(t);
  if (!pairs) {
    pairs = new Set();
    C.coPairs.set(t, pairs);
    for (let i = 0; i < CUES.length; i++)
      for (let j = i + 1; j < CUES.length; j++) {
        const key = pairKey(CUES[i], CUES[j], t);
        if (C.cell(key) > 0) pairs.add(key);
      }
  }
  if (r && q !== r) {
    const key = pairKey(q, r, t);
    C.add(key, 1);
    pairs.add(key);
    if (pairs.size > 32) {
      const smallest = [...pairs].sort((a, b) => C.cell(a) - C.cell(b) || (a < b ? -1 : 1))[0];
      C.add(smallest, -C.cell(smallest));
      pairs.delete(smallest);
    }
  }
  C.remember("cue:" + id, CUES.indexOf(q), 20);
}
export function valence(C, t, c) {
  if (!c.includes("⊕")) {
    const key = "v:" + leaf(c) + ":" + t;
    return Object.hasOwn(C.view.cells || {}, key) || Object.hasOwn(C.cd, key)
      ? C.cell(key) - 100
      : 0;
  }
  let level = 0;
  const body = c.startsWith("(") ? c.slice(1, -1) : c;
  for (let i = 0; i < body.length; i++) {
    if (body[i] === "(") level++;
    else if (body[i] === ")") level--;
    else if (body[i] === "⊕" && level === 0)
      return Math.floor((valence(C, t, body.slice(0, i)) + valence(C, t, body.slice(i + 1))) / 2);
  }
  return 0;
}
export function valenceStep(C) {
  for (const [key, observations] of C.valD || []) {
    if (!C.room(1)) break;
    const i = key.indexOf(":"),
      t = key.slice(0, i),
      q = key.slice(i + 1),
      cell = "v:" + q + ":" + t;
    let sum = 0;
    for (const [id, delta] of observations)
      sum += clamp(
        delta ?? (C.get("bembe", id)?.joy || 0) - (C.docs.bembe?.[id]?.joy || 0),
        -100,
        100,
      );
    const n = observations.size;
    const v = valence(C, t, label(q));
    C.add(
      cell,
      100 + clamp(v + Math.floor((Math.floor(sum / n) - v) / 8), -100, 100) - C.cell(cell),
    );
  }
}
function initBelief(C, t, c) {
  const tb = C.mod("tribes", t);
  if (tb) {
    tb.beliefs ||= {};
    if (tb.beliefs[c] === undefined) tb.beliefs[c] = Math.floor(valence(C, t, c) / 2);
  }
}
export function compositeStep(C, t) {
  const words = vocabulary(C, t),
    Pt = P(C, t);
  if (wordCount(C) >= 124 || !C.room(3)) return null;
  const candidates = [];
  for (let i = 0; i < words.length; i++)
    for (let j = i + 1; j < words.length; j++) {
      const a = words[i],
        b = words[j],
        la = leaves(a),
        lb = leaves(b);
      if (
        Math.max(depth(a), depth(b)) >= 3 ||
        !la.every((q) => CUES.includes(q)) ||
        !lb.every((q) => CUES.includes(q)) ||
        la.some((q) => lb.includes(q))
      )
        continue;
      const c = "(" + a + "⊕" + b + ")";
      if (!known(C, t, c)) candidates.push([c, a, b]);
    }
  candidates.sort((a, b) => (a[0] < b[0] ? -1 : 1));
  for (const [c, a, b] of candidates) {
    const { co, association } = lift(C, t, a, b);
    if (co < val(Pt, "assoc_min") || association < val(Pt, "assoc_lift")) continue;
    const by = C.get("tribes", t)?.elder || "";
    C.put("words", wordId(t, c, C.firstTribe), {
      form: compositeForm(
        C.get("words", wordId(t, a, C.firstTribe)).form,
        C.get("words", wordId(t, b, C.firstTribe)).form,
        C.ph(t),
      ),
      uses: 0,
      born: C.tick,
      by,
      fidelity: clamp(20 + C.tribeEra(t) * 10, 0, 100),
    });
    initBelief(C, t, c);
    C.chron("concept", by ? [by] : [], `${t} joined ${a} and ${b}.`);
    return c;
  }
  return null;
}
/** First contact per ordered tribe pair, at most one adoption per recipient per tick. */
export function borrow(C, t, source, by = "") {
  C.borrowPairs ||= new Set();
  C.borrowed ||= new Set();
  const key = t + ">" + source;
  if (t === source || C.borrowPairs.has(key) || C.borrowed.has(t)) return null;
  C.borrowPairs.add(key);
  const candidates = vocabulary(C, source)
    .filter((c) => !known(C, t, c) && leaves(c).every((q) => CUES.includes(q)))
    .sort((a, b) => salience(C, source, b) - salience(C, source, a) || (a < b ? -1 : 1));
  if (!candidates.length || wordCount(C) >= 124) return null;
  const c = candidates[0],
    qs = [...new Set(leaves(c))],
    Pt = P(C, t);
  if (!C.room(qs.length + 3) || C.rng.int(1000) >= val(Pt, "borrow_rate")) return null;
  const other = C.get("words", wordId(source, c, C.firstTribe));
  C.put("words", wordId(t, c, C.firstTribe), {
    form: borrowedForm(C.rng, other.form, C.ph(t), val(Pt, "sound_change")),
    uses: 0,
    born: C.tick,
    by,
    fidelity: clamp(20 + C.tribeEra(t) * 10, 0, 100),
  });
  const theta = val(Pt, "concept_threshold") * (1 + (vocabulary(C, t).length >> 4));
  for (const q of qs) C.add("s:" + q + ":" + t, Math.max(0, theta - C.cell("s:" + q + ":" + t)));
  C.remember(borrowKey(t, c), C.tIds.indexOf(source) + 1, 1000000);
  initBelief(C, t, c);
  C.borrowed.add(t);
  return c;
}
export const borrowKey = (t, c) => "borrow:" + t + ":" + hashStr(c);
function contacts(C) {
  const groups = new Map();
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    if (!m?.alive) continue;
    let group = groups.get(m.tribe);
    if (!group) groups.set(m.tribe, (group = []));
    group.push([id, m]);
  }
  for (const t of C.tIds)
    for (const source of C.tIds) {
      if (t === source) continue;
      let contact = null;
      outer: for (const [, a] of groups.get(t) || [])
        for (const [id, b] of groups.get(source) || []) {
          if (Math.max(Math.abs(a.x - b.x), Math.abs(a.y - b.y)) <= 6) {
            contact = id;
            break outer;
          }
        }
      if (contact) borrow(C, t, source, contact);
    }
  for (const key of [...C.trades].sort()) {
    const [a, b] = key.split(">");
    borrow(C, a, b, C.get("tribes", b)?.elder);
  }
}
export function petitionRate(C, t) {
  return Math.floor((val(P(C, t), "petition_rate") * Math.max(0, faithOf(C, t) + 40)) / 140);
}
/** Replace the legacy schedule with this daily, unqueued quota. */
export function petitionQuota(C, t) {
  if (C.tick % DAY !== hashStr(t) % DAY) return 0;
  const ids = new Set([
    ...Object.keys(C.docs.petitions || {}),
    ...[...C.created.keys()].filter((k) => k.startsWith("petitions/")).map((k) => k.slice(10)),
  ]);
  const open = [...ids].map((id) => C.get("petitions", id)).filter((p) => p?.status === "open");
  const n = petitionRate(C, t) * (C.members.get(t)?.length || 0);
  const quota = Math.floor(n / 1000) + (C.rng.int(1000) < n % 1000 ? 1 : 0);
  return Math.max(
    0,
    Math.min(quota, 60 - open.length, 16 - open.filter((p) => p.tribe === t).length),
  );
}
/** The durable petition uses exact dictionary forms, with a human gloss; it never coins words. */
export function petitionText(C, t, c) {
  const w = C.get("words", wordId(t, c, C.firstTribe));
  return w ? `${w.form} (${c})` : null;
}
/** Weighted v2 petition scheduler. The caller supplies its existing openPetition builder. */
export function petitionDay(C, t, open) {
  if (C.tick % DAY !== hashStr(t) % DAY) return [];
  const members = (C.members.get(t) || []).filter((id) => C.get("bembe", id)?.alive);
  if (!members.length || !C.room(3)) return [];
  const Pt = P(C, t),
    concepts = vocabulary(C, t).filter((c) => c.length <= 64);
  const born = concepts.filter((c) => leaves(c).every((q) => CUES.includes(q)));
  const questions = concepts.filter(
    (c) =>
      depth(c) >= 1 && leaves(c).some((q) => q === "sky_act" || q === "unmet") && c.length <= 64,
  );
  const grief = ["dead_seen", "kin_lost"].reduce((sum, q) => {
    const key = "petition-n:" + q + ":" + t,
      n = C.cell("n:" + q + ":" + t);
    const delta = Math.max(0, n - (C.mem.get(key)?.value || 0));
    C.remember(key, n, 2 * DAY);
    return sum + delta;
  }, 0);
  if (atheist(C, t)) {
    if (known(C, t, "god") && C.rng.int(1000) < Math.floor(val(Pt, "petition_rate") / 10))
      speak(C, members[0], { o: "god", q: "why" }, "calm", { to: "all", kind: "ask" });
    return [];
  }
  const hunger = Math.floor(
    members.reduce((n, id) => n + C.get("bembe", id).hunger, 0) / members.length,
  );
  const food = C.cell("food:" + t),
    unity = C.get("world", "now").unity || 0,
    era = C.tribeEra(t);
  const candidates = {
    need: concepts.filter((c) => c === "food" || leaves(c).includes("unmet")),
    grief: born.filter((c) => leaves(c).some((q) => q === "dead_seen" || q === "kin_lost")),
    question: questions,
    wish: concepts.filter((c) => c === "more" || leaves(c).includes("plenty")),
    power: born.filter((c) => leaves(c).includes("horizon")),
    wonder: born.filter((c) => leaves(c).includes("sky_act")),
  };
  const kinds = [
    ["need", hunger + (C.get("world", "now").weather === "drought" ? 10 : 0)],
    ["grief", 30 * grief],
    ["question", 20 * questions.length],
    ["wish", food > 4 * members.length ? 10 : 0],
    ["power", unity >= 500 && era >= 2 ? 10 * era : 0],
    ["wonder", unity >= 800 && era >= 4 ? 20 : 0],
  ].map(([kind, weight]) => [kind, candidates[kind].length ? weight : 0]);
  const total = kinds.reduce((n, [, w]) => n + w, 0),
    plans = [];
  if (!total) return plans;
  const quota = petitionQuota(C, t);
  for (let n = 0; n < quota && C.room(8); n++) {
    let draw = C.rng.int(total),
      kind;
    for (const [k, weight] of kinds) {
      draw -= weight;
      if (draw < 0) {
        kind = k;
        break;
      }
    }
    const c = candidates[kind][C.rng.int(candidates[kind].length)];
    // The browser answer builder retains at most 80 characters of the displayed label.
    const options =
      kind === "question"
        ? concepts
            .filter((o) => o !== c && petitionText(C, t, o).length <= 80)
            .sort(
              (a, b) =>
                lift(C, t, c, b).association - lift(C, t, c, a).association || (a < b ? -1 : 1),
            )
            .slice(0, 3)
        : [];
    const plan = {
      kind,
      concept: c,
      text: petitionText(C, t, c) + "?",
      options: options.map((o) => petitionText(C, t, o)),
      due: 2 * DAY,
      cd: kind,
      cdt: DAY,
      parts: { o: c },
    };
    plans.push(plan);
    if (open) open(plan);
  }
  return plans;
}
/** Resolve the displayed option back to its existing concept, then apply its valence. */
export function conceptAnswer(C, t, c, option) {
  option = vocabulary(C, t).find((o) => o === option || petitionText(C, t, o) === option);
  if (!option || !known(C, t, c) || !known(C, t, option) || !C.room(1)) return false;
  const tb = C.mod("tribes", t),
    v = valence(C, t, option);
  tb.beliefs[c] = clamp((tb.beliefs[c] || 0) + v + 30 * Math.sign(v), -100, 100);
  return true;
}
const axes = (C, t) => C.get("tribes", t)?.axes || [];
/** Speech reception stores the speaker's position as an integer TTL memory. */
export function leanHear(C, listener, speaker, concept) {
  const source = C.get("bembe", speaker);
  if (!source || !C.room(1)) return false;
  const k = axes(C, source.tribe).indexOf(concept);
  const position = clamp(
    (C.get("tribes", source.tribe)?.beliefs?.[concept] || 0) + (k < 0 ? 0 : leanOf(C, speaker)[k]),
    -100,
    100,
  );
  C.remember("heard:" + listener + ":" + hashStr(concept), position + 100, 20);
  return true;
}
export function leanOf(C, id) {
  const m = C.get("bembe", id);
  return [0, 1, 2, 3].map((k) => {
    const key = "l" + k + ":" + id;
    return (
      m?.lean?.[k] ??
      (Object.hasOwn(C.view.cells || {}, key) || Object.hasOwn(C.cd, key)
        ? C.cell(key) - 100
        : leaves(axes(C, m?.tribe)[k] || "").includes("sky_act")
          ? (m?.traits?.pious || 0) - 50
          : 0)
    );
  });
}
export function leanInit(C, id, parent) {
  if (!C.room(4)) return false;
  const m = C.get("bembe", id),
    Pt = P(C, m.tribe),
    old = parent ? leanOf(C, parent) : leanOf(C, id);
  for (let k = 0; k < 4; k++) {
    const value = parent
      ? clamp(
          Math.floor(old[k] / 2) +
            Math.floor(
              (val(Pt, "mut_trait") * (2 * C.rng.int(1001) - 1000) * val(Pt, "trait_spread")) /
                100000,
            ),
          -100,
          100,
        )
      : old[k];
    C.add("l" + k + ":" + id, value + 100 - C.cell("l" + k + ":" + id));
  }
  return true;
}
export function godLean(C, id) {
  const m = C.get("bembe", id),
    k = axes(C, m?.tribe).findIndex((c) => leaves(c).includes("sky_act"));
  return k < 0 ? (m?.traits?.pious || 0) - 50 : leanOf(C, id)[k];
}
function birthTraits(C) {
  for (const [key, child] of C.created) {
    if (!key.startsWith("bembe/") || !child.parent) continue;
    const parent = C.get("bembe", child.parent);
    if (parent) {
      const traits = mutateTraits(
        { ...parent.traits, sociable: traitSociable(C, child.parent) },
        C.rng,
        P(C, child.tribe),
      );
      const sociable = traits.sociable;
      delete traits.sociable;
      child.traits = traits;
      if (C.room(1))
        C.add("tr:sociable:" + key.slice(6), sociable - C.cell("tr:sociable:" + key.slice(6)));
      leanInit(C, key.slice(6), child.parent);
    }
  }
}
export function leanStep(C) {
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    if (!m?.alive || !C.room(4)) continue;
    if (!Object.hasOwn(C.view.cells || {}, "l0:" + id) && !m.lean) leanInit(C, id);
    if (((C.tick + hashStr(id)) & 7) !== 0 || !C.room(4)) continue;
    const ls = leanOf(C, id),
      Pt = P(C, m.tribe),
      dj = m.joy - (C.docs.bembe[id]?.joy || 0);
    axes(C, m.tribe)
      .slice(0, 4)
      .forEach((c, k) => {
        const felt = leaves(c).some((q) => C.felt?.get(id)?.has(q));
        const heard = C.mem.get("heard:" + id + ":" + hashStr(c));
        const position = clamp((C.get("tribes", m.tribe)?.beliefs?.[c] || 0) + ls[k], -100, 100);
        const next = clamp(
          ls[k] -
            Math.floor((ls[k] * val(Pt, "conformity")) / 1000) +
            (felt ? 4 * Math.sign(dj) : 0) +
            (heard ? Math.floor((heard.value - 100 - position) / 16) : 0),
          -100,
          100,
        );
        if (m.lean)
          C.mod("bembe", id).lean = [...(C.get("bembe", id).lean || ls)].map((v, i) =>
            i === k ? next : v,
          );
        C.add("l" + k + ":" + id, next + 100 - C.cell("l" + k + ":" + id));
      });
  }
}

/** Record that cue q fired k times for tribe t this tick. */
export function cue(C, t, q, k = 1, id, joyDelta) {
  if (!t || k <= 0 || !CUES.includes(q)) return;
  if (!C.cueD) C.cueD = new Map();
  let m = C.cueD.get(t);
  if (!m) C.cueD.set(t, (m = {}));
  m[q] = (m[q] || 0) + k;
  if (id) {
    if (C.deferCues) {
      C.coQueue ||= [];
      C.coQueue.push({ t, q, id, key: t + ":" + q + ":" + id });
    } else coStep(C, t, q, id);
    C.felt ||= new Map();
    let felt = C.felt.get(id);
    if (!felt) C.felt.set(id, (felt = new Set()));
    felt.add(q);
    C.valD ||= new Map();
    const key = t + ":" + q;
    let observations = C.valD.get(key);
    if (!observations) C.valD.set(key, (observations = new Map()));
    observations.set(id, joyDelta);
  }
}
/** A death at (x, y): every living bemba within 8 tiles feels `dead_seen` (counted for its own tribe). */
export function witnessDeath(C, x, y, dead) {
  for (const id of C.alive) {
    if (id === dead) continue;
    const m = C.get("bembe", id);
    if (m && m.alive && Math.max(Math.abs(m.x - x), Math.abs(m.y - y)) <= 8)
      cue(C, m.tribe, "dead_seen", 1, id);
  }
}
export const known = (C, t, concept) => !!C.get("words", wordId(t, concept, C.firstTribe));

function walkN(C, x, y) {
  let k = 0;
  for (let dy = -1; dy <= 1; dy++)
    for (let dx = -1; dx <= 1; dx++) if ((dx || dy) && C.T.walkable(x + dx, y + dy)) k++;
  return k;
}
// cues the code observes in S on each bemba's need-tick
export function observe(C) {
  for (const id of C.alive) {
    if (((C.tick + hashStr(id)) & 7) !== 0) continue;
    const m = C.get("bembe", id);
    if (!m || !m.alive || m.stage === "egg") continue;
    if (m.hunger >= 85) cue(C, m.tribe, "unmet", 1, id);
    if (m.social < 20) cue(C, m.tribe, "alone", 1, id);
    if (C.get("world", "now").phase === "night") cue(C, m.tribe, "dark", 1, id);
    if (["rain", "storm"].includes(C.get("world", "now").weather)) cue(C, m.tribe, "rain", 1, id);
    if (m.joy - (C.docs.bembe[id]?.joy || 0) >= 30) cue(C, m.tribe, "relieved", 1, id);
    if (m.job === "explore" && walkN(C, m.x, m.y) < 8) cue(C, m.tribe, "horizon", 1, id);
    // plenty (§3 cue table): C_food,t > η_h·|𝒜_t|·4; a tribe-level state, so one observer per tribe per tick
    if (!C.cueD?.get(m.tribe)?.plenty && C.cell("food:" + m.tribe) > 4 * need(C, m.tribe, "food"))
      cue(C, m.tribe, "plenty", 1, id);
  }
}

/** Per tick: counters → salience → at most one birth per tribe. */
export function conceptStep(C) {
  birthTraits(C);
  observe(C);
  contacts(C);
  const queued = C.coQueue || [];
  // Drop the lowest salience, then lowest key, when the remaining room is tight.
  if (!C.room(3 * queued.length))
    queued.sort(
      (a, b) =>
        C.cell("s:" + b.q + ":" + b.t) - C.cell("s:" + a.q + ":" + a.t) ||
        (a.key < b.key ? 1 : a.key > b.key ? -1 : 0),
    );
  for (const { t, q, id } of queued) coStep(C, t, q, id);
  C.coQueue = [];
  valenceStep(C);
  leanStep(C);
  const decayTick = (C.tick & 7) === 0;
  for (const t of C.tIds) {
    if (!C.get("tribes", t)) continue;
    const Pt = P(C, t),
      d = (C.cueD && C.cueD.get(t)) || {};
    const eta = val(Pt, "learn_rate"),
      dm = val(Pt, "memory_decay");
    const nC = vocabulary(C, t).length;
    const theta = val(Pt, "concept_threshold") * (1 + (nC >> 4));
    let born = false;
    const cues = C.room(2 * CUES.length)
      ? CUES
      : [...CUES].sort(
          (a, b) => C.cell("s:" + b + ":" + t) - C.cell("s:" + a + ":" + t) || (a < b ? 1 : -1),
        );
    for (const q of cues) {
      if (!C.room(2)) break;
      const dn = d[q] || 0,
        s0 = C.cell("s:" + q + ":" + t);
      if (dn && C.room(2))
        C.add("n:" + q + ":" + t, Math.min(dn, Math.max(0, 1000000 - C.cell("n:" + q + ":" + t))));
      const ds =
        (decayTick ? -Math.floor((s0 * dm) / 1000) : 0) +
        Math.floor((eta * (1000 + pi(C.seed, q)) * dn) / 1000000);
      if (ds && C.room(1)) C.add("s:" + q + ":" + t, ds);
      const c = GLOSS[q] || q;
      if (!born && s0 + ds >= theta && !known(C, t, c) && wordCount(C) < 124 && C.room(6)) {
        const elder = C.get("tribes", t).elder;
        const total = CUES.reduce((n, q) => n + C.cell("n:" + q + ":" + t), 0);
        const taken = new Set(
          vocabulary(C, t).map((c) => C.get("words", wordId(t, c, C.firstTribe)).form),
        );
        C.put("words", wordId(t, c, C.firstTribe), {
          form: coinForm(
            C.rng,
            C.ph(t),
            1 + (C.cell("n:" + q + ":" + t) < total / 32 ? 1 : 0),
            taken,
          ),
          uses: 0,
          born: C.tick,
          by: elder || "",
          fidelity: clamp(20 + C.tribeEra(t) * 10, 0, 100),
        });
        initBelief(C, t, c);
        born = true;
        C.chron(
          "concept",
          elder ? [elder] : [],
          `${C.get("tribes", t).name} found a word for ${c}.`,
        );
      }
    }
    if (!born) compositeStep(C, t);
  }
}

// ---------- §8 stance toward God ----------
export const regime = (f) => (f > 40 ? "devout" : f < -40 ? "atheist" : "doubting");
export const faithOf = (C, t) => C.get("tribes", t)?.beliefs?.god || 0;
export const atheist = (C, t) => regime(faithOf(C, t)) === "atheist";

/** Event form of the daily faith equation: a answered, g unsolicited good acts, i ignored petitions, c cruel acts. */
export function faithEvent(C, t, { a = 0, g = 0, i = 0, c = 0 }) {
  const tb = C.mod("tribes", t);
  if (!tb) return;
  const Pt = P(C, t),
    f = tb.beliefs.god || 0;
  const df = Math.floor(
    (val(Pt, "faith_answer") * (a + g) * (100 - f) -
      (val(Pt, "faith_ignore") * i + val(Pt, "faith_cruel") * c) * (f + 100)) /
      100,
  );
  tb.beliefs.god = clamp(f + df, -100, 100);
}
/** Once per day: relaxation toward the prior f° = 2(m_p − 50). */
export function faithDay(C) {
  if (C.tick % DAY) return;
  for (const t of C.tIds) {
    const tb = C.get("tribes", t);
    if (!tb) continue;
    const Pt = P(C, t),
      f = tb.beliefs.god || 0,
      d = Math.floor((val(Pt, "faith_relax") * (2 * (val(Pt, "trait_pious") - 50) - f)) / 1000);
    if (d) C.mod("tribes", t).beliefs.god = clamp(f + d, -100, 100);
  }
}
/** An answer after silence S_t (days since the last answer, memory `ans:<t>` holds that tick). */
export function answerShock(C, t, members) {
  const tb = C.mod("tribes", t);
  if (!tb) return;
  const Pt = P(C, t),
    aa = val(Pt, "faith_answer"),
    f = tb.beliefs.god || 0;
  const last = C.mem.get("ans:" + t);
  const S = last ? Math.floor((C.tick - last.value) / DAY) : 20;
  const sig = Math.floor((val(Pt, "surprise_gain") * Math.min(S, 20)) / 20);
  const r = regime(f);
  faithEvent(C, t, { a: 1 });
  if (r === "devout")
    tb.beliefs.god = clamp(
      tb.beliefs.god + Math.floor((aa * (1000 + (sig >> 2))) / 1000),
      -100,
      100,
    );
  else if (r === "doubting")
    tb.beliefs.god = clamp(tb.beliefs.god + 2 * Math.floor((aa * (1000 + sig)) / 1000), -100, 100);
  else {
    // The shock splits by the god-axis lean: conversion or reactance.
    for (const id of members) {
      const w = C.mod("bembe", id);
      if (!w || !w.alive) continue;
      w.faith = clamp(
        w.faith + (godLean(C, id) > 0 ? 3 * Math.floor((aa * (1000 + sig)) / 1000) : -aa),
        -100,
        100,
      );
    }
  }
  C.remember("ans:" + t, C.tick, 20 * DAY);
}

/** Schema-compatible sociable trait until the bembe schema gains the fifth trait. */
export function traitSociable(C, id) {
  const m = C.get("bembe", id),
    key = "tr:sociable:" + id;
  return (
    m?.traits?.sociable ??
    (Object.hasOwn(C.view.cells || {}, key) || Object.hasOwn(C.cd, key)
      ? C.cell(key)
      : val(P(C, m.tribe), "trait_sociable"))
  );
}
