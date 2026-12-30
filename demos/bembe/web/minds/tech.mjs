// Technology DAG generated from practice, parameters and observed concepts (§5 v2).
import { DAY, TECHS } from "./data.mjs";
import { parameter } from "./economy.mjs";
import { leaves, salience } from "./concepts.mjs";
import { conceptFromKey, compositeForm, coinForm } from "./lang.mjs";
import { eraOf } from "./ctx.mjs";
import { progressStep } from "./progress.mjs";

export const SKILLS = [
  "gather",
  "build",
  "farm",
  "think",
  "pray",
  "sing",
  "mourn",
  "play",
  "sleep",
  "explore",
  "sail",
];
export function skillLevel(C, t, j) {
  let l = 0;
  while (
    l < 7 &&
    C.cell(`x:${j}:${t}`) >= 1000 * parameter(C, t, "skill_base") * (2 ** (l + 1) - 1)
  )
    l++;
  return l;
}
// Tech strings are opaque to storage. Ignore malformed legacy entries locally
// without changing ctx's wire contract or manufacturing replacement ancestry.
function inventions(C, t) {
  const doc = C.get("tribes", t),
    direct = Object.getOwnPropertyDescriptor(doc || {}, "inv")?.value;
  const records = Array.isArray(direct)
    ? direct
    : (doc?.tech || [])
        .filter((s) => s.startsWith("inv:"))
        .flatMap((s) => {
          try {
            return [JSON.parse(s.slice(4))];
          } catch {
            return [];
          }
        });
  return records.filter(
    (n) =>
      n &&
      SKILLS.includes(n.j) &&
      typeof n.c === "string" &&
      n.c.length > 0 &&
      Number.isInteger(n.dep) &&
      n.dep >= 1 &&
      (n.par === undefined || (Array.isArray(n.par) && n.par.every((p) => typeof p === "string"))),
  );
}
function vocabulary(C, t) {
  const ids = new Set([
    ...Object.keys(C.docs.words || {}),
    ...[...C.created.keys()].filter((k) => k.startsWith("words/")).map((k) => k.slice(6)),
  ]);
  return [
    ...new Set(
      [...ids]
        .filter(
          (id) =>
            C.get("words", id) &&
            (id.includes(".") ? id.split(".").at(-1) === t : t === C.firstTribe),
        )
        .map((id) => conceptFromKey(id.split(".")[0])),
    ),
  ]
    .sort()
    .slice(0, 124);
}
export function generatedTree(C, t) {
  const inv = inventions(C, t),
    theta = parameter(C, t, "concept_threshold"),
    out = [];
  for (const j of SKILLS)
    for (const c of vocabulary(C, t)) {
      if (inv.some((n) => n.j === j && n.c === c)) continue;
      const ls = leaves(c),
        parents = inv.filter(
          (n) =>
            n.j === j ||
            (leaves(n.c).length < ls.length && leaves(n.c).every((q) => ls.includes(q))),
        );
      const dep = 1 + Math.max(0, ...parents.map((n) => n.dep)),
        level = skillLevel(C, t, j);
      if (level < dep) continue;
      const prior =
        eraOf(C.get("tribes", t)) <= 2
          ? TECHS.find((n) => n.j === j && ls.includes(n.c))?.weight || 1
          : 1;
      out.push({
        id: `${j}:${c}`,
        j,
        c,
        dep,
        par: parents.map((n) => n.id || `${n.j}:${n.c}`),
        weight: level * Math.floor((salience(C, t, c) + theta) / theta) * prior,
      });
    }
  return out;
}
export function inventionRate(C, t) {
  const L = C.cell(`lore:${t}`),
    n = vocabulary(C, t).length,
    U = Math.max(0, Math.min(1000, C.get("world", "now").unity || 0));
  return Math.min(
    1000,
    Math.floor(
      (parameter(C, t, "invent_rate") * L * (1000 + 30 * n) * (2000 + U)) /
        ((L + parameter(C, t, "lore_half")) * 2000000),
    ),
  );
}
export function structureUnlocked(C, t, kind) {
  const known = vocabulary(C, t).map(leaves),
    has = (...qs) => known.some((q) => qs.every((k) => q.includes(k)));
  const level = (j) => skillLevel(C, t, j);
  switch (kind) {
    case "hut":
      return level("build") >= 2;
    case "granary":
      return level("gather") >= 2 && has("plenty");
    // Not in the §5 list: tending ground follows practiced gathering (plenty would need a surplus only farming makes).
    case "garden":
      return level("farm") >= 1 || level("gather") >= 2;
    case "well":
      return level("gather") >= 1 && has("rain");
    case "shrine":
      return has("sky_act") && (level("pray") >= 1 || level("build") >= 2);
    case "library":
    case "workshop":
      return level("think") >= 3 && has("unmet");
    case "bridge":
    case "dock":
      return level("build") >= 4 && has("horizon");
    case "tower":
      return level("build") >= 5 && has("dark", "sky_act");
    case "mirror":
      return level("think") >= 6 && has("horizon", "sky_act");
    default:
      return true;
  }
}
// The schema bounds each tech string to 400 UTF-8 bytes, including "inv:".
// Keep ancestry with the birth record; legacy entries without par remain readable.
function inventionWire(record) {
  const wire = JSON.stringify(record);
  return new TextEncoder().encode(wire).length <= 396 ? "inv:" + wire : null;
}
export function invent(C, t) {
  const doc = C.get("tribes", t);
  if (C.tick % DAY || !doc || inventions(C, t).length >= 32 || !C.room(12) || C.techTried?.has(t))
    return null;
  (C.techTried ||= new Set()).add(t);
  if (C.rng.int(1000) >= inventionRate(C, t)) return null;
  const candidates = generatedTree(C, t),
    total = candidates.reduce((s, n) => s + n.weight, 0);
  if (!total) return null;
  let draw = C.rng.int(total),
    n;
  for (const candidate of candidates) {
    draw -= candidate.weight;
    if (draw < 0) {
      n = candidate;
      break;
    }
  }
  const { weight, ...record } = n,
    ph = C.ph(t);
  record.name = compositeForm(
    coinForm(C.rng, ph, 1, new Set()),
    coinForm(C.rng, ph, 1, new Set()),
    ph,
  );
  record.born = C.tick;
  const wire = inventionWire({
    j: record.j,
    c: record.c,
    dep: record.dep,
    name: record.name,
    born: record.born,
    par: record.par,
  });
  if (!wire) return null;
  const tb = C.mod("tribes", t);
  tb.tech = [...(tb.tech || []), wire];
  const level = skillLevel(C, t, n.j),
    q = leaves(n.c),
    available = [];
  if (n.j === "build" && level >= 2) available.push("huts");
  if (n.j === "farm") available.push("farming");
  if (n.j === "pray" && q.includes("sky_act")) available.push("ritual");
  if (n.j === "think" && level >= 3 && q.includes("unmet")) available.push("lorecraft");
  if (n.j === "build" && level >= 5 && q.includes("dark") && q.includes("sky_act"))
    available.push("stars");
  if (n.j === "think" && level >= 6 && q.includes("horizon") && q.includes("sky_act"))
    available.push("mirrors");
  if (q.includes("shared")) available.push("kin");
  tb.tech = [...new Set([...(tb.tech || []), ...available])];
  let delta = {
    pray: "faith_answer",
    sing: "sociality",
    mourn: "fear_decay",
    play: "joy_step",
    sleep: "sleep_gain",
  }[n.j];
  if (["gather", "farm"].includes(n.j)) {
    const resources = ["food", "wood", "stone", "crystal"];
    const r = resources.reduce(
      (best, r) => (C.cell(`g:${r}:${t}`) > C.cell(`g:${best}:${t}`) ? r : best),
      "food",
    );
    delta = "yield_" + r;
  }
  if (delta)
    C.add(
      `dp:${delta}:${t}`,
      Math.min(
        ["gather", "farm"].includes(n.j) ? 50 : 30,
        Math.max(0, 1000 - C.cell(`dp:${delta}:${t}`)),
      ),
    );
  tb.beliefs.tech_era = eraOf(tb);
  return record;
}
export function techStep(C) {
  for (const t of C.tIds) {
    if (!C.room(SKILLS.length + 10)) break;
    const gains = {};
    const extracted = {};
    let activity = 0,
      living = 0,
      thinkers = 0;
    for (const id of C.members.get(t) || []) {
      const b = C.get("bembe", id);
      if (!b?.alive || b.stage === "egg" || b.stage === "bones") continue;
      living++;
      const j = b.job;
      if (j === "think") thinkers++;
      if (b.carry && b.carry !== C.docs.bembe[id].carry) {
        const [r, q] = b.carry.split(":");
        const base = { ore: "stone", fish: "food" }[r] || r;
        if (["food", "wood", "stone", "crystal"].includes(base))
          extracted[base] = (extracted[base] || 0) + Number(q);
      }
      if (!SKILLS.includes(j)) continue;
      const gain = Math.floor(
        (parameter(C, t, "practice_gain") * (50 + (b.traits?.diligent ?? 50))) / 100,
      );
      gains[j] = (gains[j] || 0) + gain;
      if (j !== "sleep") activity += gain;
    }
    for (const [j, gain] of Object.entries(gains))
      C.add(`x:${j}:${t}`, Math.min(gain, Math.max(0, 1000000000 - C.cell(`x:${j}:${t}`))));
    for (const [r, q] of Object.entries(extracted))
      C.add(`g:${r}:${t}`, Math.min(q, Math.max(0, 1000000000 - C.cell(`g:${r}:${t}`))));
    progressStep(C, t, Math.floor(activity / Math.max(1, living)));
    const tb = C.mod("tribes", t);
    for (const j of SKILLS) tb.beliefs["skill_" + j] = skillLevel(C, t, j);
    tb.beliefs.tech_era = eraOf(tb);
    const boost = Math.max(
      0,
      ...inventions(C, t)
        .filter((n) => n.j === "think")
        .map((n) => n.dep),
    );
    if (thinkers)
      C.add(
        `lore:${t}`,
        Math.floor(
          (thinkers *
            (C.built(t, "library").length ? 3 : 1) *
            (1000 + 250 * skillLevel(C, t, "think")) *
            (1000 + 100 * boost)) /
            1000000,
        ),
      );
    if (C.tick % DAY === 0 && C.built(t, "library").length && inventions(C, t).length < 32) {
      const known = new Set(vocabulary(C, t));
      for (const s of C.tIds) {
        if (!C.trades.has(`${s}>${t}`) || !C.built(s, "library").length) continue;
        const missing = inventions(C, s).find(
          (n) => known.has(n.c) && !inventions(C, t).some((v) => v.j === n.j && v.c === n.c),
        );
        if (missing && C.rng.int(1000) < parameter(C, t, "tech_share")) {
          const wire = inventionWire(missing);
          if (wire) {
            tb.tech = [...tb.tech, wire];
            break;
          }
        }
      }
    }
  }
}
