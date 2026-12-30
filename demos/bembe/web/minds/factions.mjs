// Civilization-space §7 v2. Persistent state uses schema-compatible cells and belief keys.
import { hashStr } from "./rng.mjs";
import { ensureProgress, mergeProgress } from "./progress.mjs";
import {
  MAX_TRIBES,
  MAX_WORDS,
  MAX_STRUCTS,
  TRIBE_NAMES,
  TRIBE_HUES,
  clamp,
  STRUCT_CONCEPT,
} from "./data.mjs";
import { tribeParams, val, mutate, INDEX, PARAMS } from "./params.mjs";
import { leanOf, leaves, leanStep } from "./concepts.mjs";
import { conceptKey, conceptFromKey, wordId, adapt } from "./lang.mjs";
export { leanStep };

const DAY = 200,
  AX = "faction_axis_";
const reserved = (k) => k.startsWith("faction_") || k.startsWith("skill_") || k === "tech_era";
const allIds = (C, col) =>
  [
    ...new Set([
      ...Object.keys(C.docs[col] || {}),
      ...[...C.created.keys()]
        .filter((k) => k.startsWith(col + "/"))
        .map((k) => k.slice(col.length + 1)),
    ]),
  ]
    .sort()
    .filter((id) => C.get(col, id));
const tribes = (C) => allIds(C, "tribes");
const members = (C, t) =>
  allIds(C, "bembe").filter((id) => {
    const m = C.get("bembe", id);
    return m.tribe === t && m.alive && m.stage !== "bones" && m.stage !== "egg";
  });
const slot = (C, t) =>
  C.get("tribes", t)?.beliefs?.faction_slot || Number(/^t(\d+)/.exec(t)?.[1]) || 1;
const rawParams = (C, t) => {
  const P = (C.get("tribes", t)?.p || tribeParams(C.seed, t, C.firstTribe)).slice();
  for (const [name] of PARAMS)
    if (C.cell(`fp:${name}:${t}`)) P[INDEX[name]] = C.cell(`fp:${name}:${t}`) - 1;
  return P;
};
const param = (C, t, name) => {
  const P = rawParams(C, t);
  P[INDEX[name]] = clamp(P[INDEX[name]] + C.cell(`dp:${name}:${t}`), 0, 1000);
  return val(P, name);
};
export function axes(C, t) {
  const d = C.get("tribes", t);
  if (d?.axes) return d.axes.slice(0, 4);
  return Object.entries(d?.beliefs || {})
    .filter(([k, v]) => k.startsWith(AX) && v >= 0)
    .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]))
    .slice(0, 4)
    .map(([k]) => conceptFromKey(k.slice(AX.length)));
}
// Expose decoded axes to concepts.mjs without adding a field to engine documents or mutating the View.
export function prepareFactions(C) {
  // The original language namespace stays stable after its founding tribe is merged away.
  C.firstTribe = "t1";
  for (const t of tribes(C)) {
    const a = axes(C, t),
      P = rawParams(C, t),
      d = C.mod("tribes", t);
    if (!Object.hasOwn(d, "axes"))
      Object.defineProperty(d, "axes", { configurable: true, get: () => a });
    if (!Object.hasOwn(d, "p")) Object.defineProperty(d, "p", { configurable: true, get: () => P });
  }
}
export function position(C, id) {
  const m = C.get("bembe", id),
    b = C.get("tribes", m.tribe)?.beliefs || {},
    l = leanOf(C, id),
    a = axes(C, m.tribe);
  return [0, 1, 2, 3].map((k) => clamp((b[a[k]] || 0) + l[k], -100, 100));
}
export function dist(x, y) {
  return clamp(
    Math.floor(
      (1000 *
        Array.from({ length: Math.max(x.length, y.length) }, (_, k) =>
          Math.abs((x[k] || 0) - (y[k] || 0)),
        ).reduce((a, b) => a + b, 0)) /
        800,
    ),
    0,
    1000,
  );
}
export function tribeDistance(C, a, b) {
  const union = [...new Set([...axes(C, a), ...axes(C, b)])];
  return dist(
    union.map((k) => C.get("tribes", a).beliefs[k] || 0),
    union.map((k) => C.get("tribes", b).beliefs[k] || 0),
  );
}
const mean = (points) =>
  [0, 1, 2, 3].map((k) =>
    points.length ? Math.floor(points.reduce((s, p) => s + p[k], 0) / points.length) : 0,
  );
export function dispersion(C, t) {
  const points = members(C, t).map((id) => position(C, id)),
    centre = mean(points);
  return points.length
    ? Math.floor(points.reduce((s, p) => s + dist(p, centre), 0) / points.length)
    : 0;
}
function cluster(C, t) {
  const ids = members(C, t),
    points = ids.map((id) => position(C, id)),
    centre = mean(points);
  const variance = [0, 1, 2, 3].map((k) => points.reduce((s, p) => s + (p[k] - centre[k]) ** 2, 0));
  const k = variance.indexOf(Math.max(...variance)),
    values = points.map((p) => p[k]).sort((a, b) => a - b);
  const median = values.length
    ? (values[Math.floor((values.length - 1) / 2)] + values[Math.floor(values.length / 2)]) / 2
    : 0;
  const plus = ids.filter((id, i) => points[i][k] > median),
    minus = ids.filter((id, i) => points[i][k] <= median);
  return {
    k,
    plus,
    minus,
    gap: dist(mean(plus.map((id) => position(C, id))), mean(minus.map((id) => position(C, id)))),
  };
}
function attendees(C, t) {
  const shrine = allIds(C, "structures")
    .map((id) => C.get("structures", id))
    .find((s) => s.tribe === t && s.kind === "shrine" && s.progress === 100);
  const hub = shrine || C.hubs.get(t);
  return hub
    ? members(C, t).filter((id) => {
        const m = C.get("bembe", id);
        return Math.abs(m.x - hub.x) <= 3 && Math.abs(m.y - hub.y) <= 3;
      })
    : [];
}
const weight = (C, t, id, k) => {
  const m = C.get("bembe", id);
  return (
    100 +
    Math.floor(m.age / 20) +
    100 * (id === C.get("tribes", t).elder) +
    (leaves(axes(C, t)[k] || "").includes("sky_act") ? Math.floor((m.faith + 100) / 4) : 0)
  );
};
export function vote(C, t, k, motion = 1, att = attendees(C, t)) {
  let V = 0,
    total = 0;
  for (const id of att) {
    const w = weight(C, t, id, k);
    total += w;
    V += w * Math.sign(motion * position(C, id)[k]);
  }
  const q = Math.max(500, param(C, t, "quorum") - Math.floor(C.cell("unity") / 10));
  return {
    passes: total > 0 && V >= Math.floor(((2 * q - 1000) * total) / 1000),
    V,
    total,
    attendees: att,
  };
}
export function projectVote(C, t, kinds, att) {
  const trait = {
    nest: "diligent",
    hut: "diligent",
    garden: "diligent",
    granary: "diligent",
    workshop: "diligent",
    well: "diligent",
    shrine: "pious",
    memorial: "pious",
    library: "curious",
    tower: "curious",
    mirror: "curious",
    bridge: "bold",
  };
  const tally = new Map(kinds.map((k) => [k, 0]));
  for (const id of att) {
    const m = C.get("bembe", id);
    let choice = kinds[0],
      preference = -Infinity;
    for (const kind of kinds) {
      const k = axes(C, t).indexOf(STRUCT_CONCEPT[kind]);
      const score =
        (m.traits[trait[kind]] || 50) +
        C.rng.int(60) +
        (k < 0 ? 0 : Math.floor(position(C, id)[k] / 10));
      if (score > preference) {
        choice = kind;
        preference = score;
      }
    }
    tally.set(
      choice,
      tally.get(choice) + weight(C, t, id, Math.max(0, axes(C, t).indexOf(STRUCT_CONCEPT[choice]))),
    );
  }
  let best = kinds[0],
    score = -Infinity;
  for (const kind of kinds)
    if (tally.get(kind) > score) {
      score = tally.get(kind);
      best = kind;
    }
  return best;
}
function setAxes(C, t, next) {
  const old = axes(C, t),
    ids = members(C, t);
  if (!C.room(ids.length * 4 + 1)) return;
  const snapshots = ids.map((id) => leanOf(C, id));
  const d = C.mod("tribes", t);
  for (const k of Object.keys(d.beliefs)) if (k.startsWith(AX)) d.beliefs[k] = -1;
  next.forEach((c, k) => {
    d.beliefs[AX + conceptKey(c)] = k;
  });
  if (!Object.getOwnPropertyDescriptor(d, "axes")?.enumerable)
    Object.defineProperty(d, "axes", { configurable: true, get: () => next });
  ids.forEach((id, i) =>
    next.forEach((c, k) => {
      const j = old.indexOf(c),
        value =
          j < 0
            ? leaves(c).includes("sky_act")
              ? C.get("bembe", id).traits.pious - 50
              : 0
            : snapshots[i][j];
      C.add(`l${k}:${id}`, value + 100 - C.cell(`l${k}:${id}`));
    }),
  );
}
const pair = (a, b) => [a, b].sort().join(":");
const peaceful = (C, a, b) => C.cell("peace:" + pair(a, b));
const ready = (C, t) => C.tick % DAY === hashStr(t) % DAY;
const busy = (C) =>
  tribes(C).some(
    (t) => C.get("tribes", t).beliefs.faction_merge || C.get("tribes", t).beliefs.faction_split,
  );
const paced = (C) => C.has("faction:change");

function followWords(C, from, to, limit = 8, merging = false) {
  let count = 0;
  const ids = allIds(C, "words"),
    owned = ids.filter((id) => (id.includes(".") ? id.split(".")[1] : C.firstTribe) === from);
  for (const id of owned) {
    const c = conceptFromKey(id.split(".")[0]),
      target = wordId(to, c, C.firstTribe);
    if (merging && (++count > limit || !C.room(3))) return false;
    if (C.get("words", target)) {
      if (!merging) continue;
      const marker = `faction:word:${from}:${to}:${id}`;
      if (!C.has(marker) && C.room(2)) {
        const w = C.mod("words", target),
          source = C.get("words", id);
        w.uses = Math.min(1000000, w.uses + source.uses);
        w.fidelity = Math.max(w.fidelity, source.fidelity);
        C.remember(marker, 1, 1000000);
      }
      C.del("words", id);
      continue;
    }
    if (
      (!merging && ++count > limit) ||
      !C.room(2) ||
      (!merging && allIds(C, "words").length >= MAX_WORDS)
    )
      return false;
    C.put("words", target, {
      ...C.get("words", id),
      form: adapt(C.get("words", id).form, C.ph(to)),
    });
    if (merging) C.del("words", id);
  }
  return true;
}
function reindex(C) {
  C.tIds = tribes(C);
  C.members = new Map();
  for (const t of C.tIds) C.members.set(t, members(C, t));
  C.ti?.clear();
}
function move(C, id, target) {
  const source = C.get("bembe", id).tribe,
    oldAxes = axes(C, source),
    oldPosition = position(C, id);
  const nextAxes = axes(C, target),
    beliefs = C.get("tribes", target).beliefs;
  nextAxes.forEach((c, k) => {
    const j = oldAxes.indexOf(c),
      value = clamp((j < 0 ? beliefs[c] || 0 : oldPosition[j]) - (beliefs[c] || 0), -100, 100);
    C.add(`l${k}:${id}`, value + 100 - C.cell(`l${k}:${id}`));
  });
  C.mod("bembe", id).tribe = target;
  const f = C.follows.get(id);
  if (f && C.get("bembe", f)?.tribe !== target) C.unlink("follows", "bembe/" + id, "bembe/" + f);
}
function continueSplit(C, source) {
  // A physical slot can be reused. Only the generation founded by this split
  // may receive its remaining members or words; missing/replaced targets wait.
  const n = C.get("tribes", source).beliefs.faction_split,
    born = C.cell("born:" + source);
  const target = `t${n}_${born}`;
  if (!C.get("tribes", target) || slot(C, target) !== n || C.cell("born:" + target) !== born)
    return;
  let moved = 0;
  for (const id of allIds(C, "bembe")) {
    const marker = `faction:move:${target}:${id}`;
    if (C.get("bembe", id).tribe !== source || !(C.cell(marker) || C.has(marker))) continue;
    if (moved >= 60 || !C.room(7)) return;
    move(C, id, target);
    const hub = C.hubs.get(target),
      m = C.mod("bembe", id);
    if (hub) {
      m.tx = hub.x;
      m.ty = hub.y;
      m.job = "idle";
    }
    moved++;
  }
  const d = C.mod("tribes", source);
  if (C.get("bembe", d.elder)?.tribe !== source) d.elder = members(C, source)[0] || "";
  // Capacity and the per-call quota are deferrals, not completion. Actual word
  // documents are the cursor, so retries and restored contexts skip prior work.
  if (followWords(C, source, target)) d.beliefs.faction_split = 0;
}
export function splitStep(C, t, result = cluster(C, t)) {
  const threshold = param(C, t, "split_distance");
  if (
    paced(C) ||
    busy(C) ||
    tribes(C).length >= MAX_TRIBES ||
    C.tick - C.cell("born:" + t) < 2 * DAY ||
    dispersion(C, t) < Math.floor(threshold / 2) ||
    result.gap < threshold ||
    Math.min(result.plus.length, result.minus.length) < 10
  )
    return false;
  const going = result.plus.length < result.minus.length ? result.plus : result.minus;
  if (!C.room(going.length + 460)) return false;
  const used = tribes(C).map((t) => slot(C, t)),
    n = [1, 2, 3, 4].find((n) => !used.includes(n));
  // Physical slot is reusable; record ids are generation-specific because tombstones cannot resurrect.
  const target = `t${n}_${C.tick}`,
    parent = C.get("tribes", t),
    P = rawParams(C, t),
    mutated = mutate(P, C.rng, val(P, "mut_param"));
  const beliefs = { ...parent.beliefs, faction_slot: n, faction_split: 0, faction_merge: 0 };
  const centre = mean(going.map((id) => position(C, id)));
  axes(C, t).forEach((c, k) => {
    beliefs[c] = centre[k];
  });
  C.put("tribes", target, {
    name: TRIBE_NAMES[
      (n - 1 + Math.floor((mutated[INDEX.trait_bold] * TRIBE_NAMES.length) / 1001)) %
        TRIBE_NAMES.length
    ],
    hue: (TRIBE_HUES[n - 1] + Math.floor((mutated[INDEX.conformity] * 60) / 1001)) % 360,
    elder: going[0],
    project: "",
    tech: [...parent.tech],
    beliefs,
    progress: { ...ensureProgress(C, t) },
  });
  C.add("born:" + target, C.tick);
  C.add("born:" + t, C.tick - C.cell("born:" + t));
  for (const [name] of PARAMS) C.add(`fp:${name}:${target}`, mutated[INDEX[name]] + 1);
  for (const r of ["food", "wood", "stone", "crystal", "ore", "fish", "salt", "lore"])
    C.transfer(
      `${r}:${t}`,
      `${r}:${target}`,
      Math.floor((C.cell(`${r}:${t}`) * going.length) / members(C, t).length),
    );
  // Membership selection must survive an arbitrarily long capacity/budget
  // pause. Generation-specific cells do not expire like the old memories.
  going.forEach((id) => C.add(`faction:move:${target}:${id}`, 1));
  C.mod("tribes", t).beliefs.faction_split = n;
  let site = C.hubs.get(t),
    best = -Infinity;
  if (allIds(C, "structures").length < MAX_STRUCTS) {
    for (let attempt = 0; attempt < 80; attempt++) {
      const x = C.rng.range(6, 89),
        y = C.rng.range(6, 57),
        key = C.tkey(x, y);
      if (!C.walk(x, y) || C.structAt.has(key) || C.nodeAt.has(key)) continue;
      const distance = Math.min(
        ...[...C.hubs.values()].filter(Boolean).map((h) => Math.abs(h.x - x) + Math.abs(h.y - y)),
      );
      if (distance < 24) continue;
      const score = Math.min(distance, 45) + 4 * C.T.fertile(x, y);
      if (score > best) {
        best = score;
        site = { x, y };
      }
    }
    if (best > -Infinity)
      C.put("structures", C.newId("s"), {
        kind: "nest",
        x: site.x,
        y: site.y,
        tribe: target,
        progress: 100,
        level: 1,
        built: C.tick,
      });
  }
  C.hubs.set(target, site);
  followWords(C, t, target);
  C.remember("faction:change", 1, DAY - (C.tick % DAY));
  C.chron(
    "tribe",
    going.slice(0, 6),
    `${parent.name} divided; ${C.get("tribes", target).name} was founded by a dissenting faction.`,
  );
  continueSplit(C, t);
  reindex(C);
  return true;
}
function continueMerge(C, loser) {
  const n = C.get("tribes", loser).beliefs.faction_merge,
    prefix = `faction:merge:${loser}:`;
  // New admissions bind the survivor id, so a reused slot cannot inherit work.
  // Pre-existing unbound continuations retain their original slot contract.
  const bound = Object.keys({ ...C.view.cells, ...C.cd }).find(
    (k) => k.startsWith(prefix) && k.endsWith(":bound") && C.cell(k),
  );
  const target = bound ? bound.slice(prefix.length, -6) : tribes(C).find((t) => slot(C, t) === n);
  if (!target || !C.get("tribes", target) || slot(C, target) !== n) return;
  let count = 0;
  for (const col of ["bembe", "structures", "petitions"])
    for (const id of allIds(C, col)) {
      if (C.get(col, id).tribe !== loser) continue;
      if (count >= 60 || !C.room(7)) {
        reindex(C);
        return;
      }
      if (col === "bembe") move(C, id, target);
      else C.mod(col, id).tribe = target;
      count++;
    }
  let transfers = 0;
  for (const key of Object.keys({ ...C.view.cells, ...C.cd }).sort()) {
    if (
      !key.endsWith(":" + loser) ||
      !C.cell(key) ||
      key.startsWith("tie:") ||
      key.startsWith("peace:") ||
      key.startsWith("born:") ||
      key.startsWith("fp:")
    )
      continue;
    if (transfers >= 8 || !C.room(2)) {
      reindex(C);
      return;
    }
    C.transfer(key, key.slice(0, -loser.length) + target, C.cell(key));
    transfers++;
  }
  if (!followWords(C, loser, target, 8, true)) {
    reindex(C);
    return;
  }
  // Trade edges are redirected before the losing record is removed.
  for (const link of C.view.links || [])
    if (
      link.rel === "trade" &&
      (link.from === "tribes/" + loser || link.to === "tribes/" + loser)
    ) {
      if (!C.room(3)) {
        reindex(C);
        return;
      }
      C.unlink(link.rel, link.from, link.to);
      const from = link.from === "tribes/" + loser ? "tribes/" + target : link.from,
        to = link.to === "tribes/" + loser ? "tribes/" + target : link.to;
      if (from !== to) C.link("trade", from, to);
    }
  C.del("tribes", loser);
  reindex(C);
}
export function mergeStep(C, a, b) {
  if (
    paced(C) ||
    busy(C) ||
    tribeDistance(C, a, b) >
      Math.min(param(C, a, "merge_distance"), param(C, b, "merge_distance")) ||
    C.cell("tie:" + pair(a, b)) < 3 ||
    peaceful(C, a, b) < 2 * DAY ||
    !C.linkSet.has(`trade|tribes/${a}|tribes/${b}`) ||
    !C.linkSet.has(`trade|tribes/${b}|tribes/${a}`)
  )
    return false;
  const ma = members(C, a),
    mb = members(C, b);
  const axis = (t) => {
    const x = mean(members(C, t).map((id) => position(C, id)));
    return x.findIndex((v) => v !== 0) < 0 ? 0 : x.findIndex((v) => v !== 0);
  };
  if (
    !vote(C, a, axis(a), Math.sign(mean(ma.map((id) => position(C, id)))[axis(a)]) || 1).passes ||
    !vote(C, b, axis(b), Math.sign(mean(mb.map((id) => position(C, id)))[axis(b)]) || 1).passes ||
    !C.room(90)
  )
    return false;
  const target = ma.length >= mb.length ? a : b,
    loser = target === a ? b : a,
    d = C.mod("tribes", target),
    other = C.get("tribes", loser),
    total = ma.length + mb.length;
  for (const k of new Set([...Object.keys(d.beliefs), ...Object.keys(other.beliefs)]))
    if (!reserved(k))
      d.beliefs[k] = clamp(
        Math.floor(
          ((C.get("tribes", a).beliefs[k] || 0) * ma.length +
            (C.get("tribes", b).beliefs[k] || 0) * mb.length) /
            Math.max(1, total),
        ),
        -100,
        100,
      );
  d.tech = [...new Set([...d.tech, ...other.tech])]
    .filter(
      (k, i, all) =>
        !k.startsWith("inv:") || all.slice(0, i).filter((x) => x.startsWith("inv:")).length < 32,
    )
    .slice(0, 64);
  if (!d.project) d.project = other.project;
  for (const k of Object.keys(other.beliefs))
    if (k.startsWith("skill_") || k === "tech_era")
      d.beliefs[k] = Math.max(d.beliefs[k] || 0, other.beliefs[k]);
  d.progress = mergeProgress(ensureProgress(C, a), a, ensureProgress(C, b), b);
  d.beliefs.tech_era = d.progress.era;
  C.mod("tribes", loser).beliefs.faction_merge = slot(C, target);
  C.add(`faction:merge:${loser}:${target}:bound`, 1);
  C.remember("faction:change", 1, DAY - (C.tick % DAY));
  C.chron(
    "tribe",
    [d.elder, other.elder],
    `${other.name} joined ${d.name} after both councils agreed.`,
  );
  continueMerge(C, loser);
  return true;
}
export function council(C, t) {
  const result = cluster(C, t),
    threshold = param(C, t, "split_distance");
  if (dispersion(C, t) >= Math.floor(threshold / 2)) {
    const att = attendees(C, t),
      direction = Math.sign(mean(att.map((id) => position(C, id)))[result.k]) || 1;
    if (vote(C, t, result.k, direction, att).passes) {
      if (C.room(members(C, t).length + 1)) {
        const sorted = att
          .map((id) => ({ x: position(C, id)[result.k], w: weight(C, t, id, result.k) }))
          .sort((a, b) => a.x - b.x);
        const half = sorted.reduce((s, p) => s + p.w, 0) / 2;
        let sum = 0;
        const median = sorted.find((p) => (sum += p.w) >= half)?.x || 0,
          c = axes(C, t)[result.k];
        if (c) C.mod("tribes", t).beliefs[c] = median;
        for (const id of members(C, t))
          C.add(
            `l${result.k}:${id}`,
            Math.floor(leanOf(C, id)[result.k] / 2) + 100 - C.cell(`l${result.k}:${id}`),
          );
      }
    } else if (splitStep(C, t, result)) return;
  }
  const known = allIds(C, "words")
    .filter((id) => (id.includes(".") ? id.split(".")[1] : C.firstTribe) === t)
    .map((id) => conceptFromKey(id.split(".")[0]));
  known.sort(
    (a, b) =>
      C.cell(`s:${conceptKey(b)}:${t}`) - C.cell(`s:${conceptKey(a)}:${t}`) || a.localeCompare(b),
  );
  const next = known.slice(0, 4);
  if (JSON.stringify(next) !== JSON.stringify(axes(C, t))) setAxes(C, t, next);
}
export function factionsStep(C) {
  for (const t of tribes(C)) {
    if (C.get("tribes", t).beliefs.faction_merge) {
      continueMerge(C, t);
      return;
    }
    if (C.get("tribes", t).beliefs.faction_split) {
      continueSplit(C, t);
      reindex(C);
      return;
    }
  }
  const ts = tribes(C);
  alignTrade(C);
  for (let i = 0; i < ts.length; i++)
    for (let j = i + 1; j < ts.length; j++) {
      const a = ts[i],
        b = ts[j];
      if (C.room(1)) C.add("peace:" + pair(a, b), 1);
      if ((ready(C, a) || ready(C, b)) && mergeStep(C, a, b)) return;
    }
  for (const t of ts) if (ready(C, t)) council(C, t);
  raidStep(C);
}

function alignTrade(C) {
  const exchanged = new Set();
  for (const it of C.out)
    if (it.kind === "transfer") {
      const a = it.from.split(":").at(-1),
        b = it.to.split(":").at(-1);
      if (
        a === b ||
        !C.get("tribes", a) ||
        !C.get("tribes", b) ||
        !C.linkSet.has(`trade|tribes/${a}|tribes/${b}`)
      )
        continue;
      exchanged.add(pair(a, b));
    }
  for (const key of exchanged) {
    const [a, b] = key.split(":"),
      da = C.mod("tribes", a),
      db = C.mod("tribes", b);
    if (!C.room(2)) continue;
    for (const c of new Set([...axes(C, a), ...axes(C, b)])) {
      const x = da.beliefs[c] || 0,
        y = db.beliefs[c] || 0;
      da.beliefs[c] = clamp(
        x + Math.floor(((y - x) * param(C, a, "belief_diffusion")) / 1000),
        -100,
        100,
      );
      db.beliefs[c] = clamp(
        y + Math.floor(((x - y) * param(C, b, "belief_diffusion")) / 1000),
        -100,
        100,
      );
    }
  }
}

export function raidStep(C) {
  if (C.tick % DAY || busy(C)) return;
  const ts = tribes(C);
  for (const a of ts)
    for (const b of ts) {
      if (
        a === b ||
        !C.room(4) ||
        tribeDistance(C, a, b) < param(C, a, "war_distance") ||
        C.cell("food:" + a) >= members(C, a).length / 2
      )
        continue;
      const ha = C.hubs.get(a),
        hb = C.hubs.get(b);
      if (!ha || !hb || Math.abs(ha.x - hb.x) + Math.abs(ha.y - hb.y) > param(C, a, "trade_range"))
        continue;
      const hazard = Math.floor(
        (param(C, a, "disaster_rate") * (1000 - clamp(C.cell("unity"), 0, 1000))) / 1000,
      );
      if (C.rng.int(1000) >= hazard) continue;
      const amount = Math.floor(C.cell("food:" + b) / 5);
      if (C.transfer("food:" + b, "food:" + a, amount)) {
        C.add("peace:" + pair(a, b), -peaceful(C, a, b));
        C.add("n:hurt:" + b, Math.min(1, 1000000 - C.cell("n:hurt:" + b)));
        C.chron(
          "raid",
          [],
          `${C.get("tribes", a).name} took food from ${C.get("tribes", b).name}.`,
        );
      }
    }
}

// A rename at the dictionary cap must release the old slot before inserting its replacement.
export function factionItems(items) {
  const deletes = items.filter((it) => it.kind === "delete" && it.col === "words");
  return deletes.length
    ? deletes.concat(items.filter((it) => it.kind !== "delete" || it.col !== "words"))
    : items;
}
