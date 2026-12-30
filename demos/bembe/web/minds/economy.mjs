// Integer resource physics (§6). No state survives outside the view/commit.
import { DAY, NODE_DEF, clamp } from "./data.mjs";
import { params, tribeParams, val, INDEX } from "./params.mjs";
import { hashStr } from "./rng.mjs";
import { cue, leaves } from "./concepts.mjs";

export const RESOURCES = ["food", "wood", "stone", "crystal", "ore", "fish", "salt"];
export const nodeKinds = NODE_DEF;
const TERMS = ["Regrow", "Gamma", "Terra", "Eat", "Build", "Decay", "Salt", "Lost"];
export function tally(C, r, term, q) {
  C.flows ||= Object.fromEntries(
    RESOURCES.map((r) => [r, Object.fromEntries(TERMS.map((t) => [t, 0]))]),
  );
  if (C.flows[r]) C.flows[r][term] += Math.trunc(q);
}
export function parameter(C, t, name) {
  const P = (C.get("tribes", t)?.p || tribeParams(C.seed, t, C.firstTribe)).slice();
  P[INDEX[name]] = clamp(P[INDEX[name]] + C.cell(`dp:${name}:${t}`), 0, 1000);
  return val(P, name);
}
export const medium = (n) => n.medium || NODE_DEF[n.kind]?.medium || "land";
export function depth(C, n, id) {
  if (n.depth !== undefined) return n.depth;
  if (medium(n) === "land" || n.kind === "salt") return 0;
  id ||= C.nIds.find((id) => C.get("nodes", id) === n) || "";
  const h = hashStr(C.seed + ":" + id) % 1000;
  if (n.kind === "ore") return 1 + +(h < 400);
  if (n.kind === "vein") return 2 + +(h < 300);
  if (n.kind === "fish")
    return +!C.T.lists[C.T.K.beach].some(([x, y]) => Math.abs(x - n.x) + Math.abs(y - n.y) <= 3);
  return 0;
}
export function access(C, t, m) {
  if (m === "land") return 0;
  const doc = C.get("tribes", t),
    tech = doc?.tech || [];
  let a =
    m === "sea" && (tech.includes("boat") || tech.includes("net"))
      ? 1
      : m === "under" && tech.includes("mining")
        ? 1
        : 0;
  const jobs = m === "under" ? ["gather", "build"] : ["gather", "explore", "sail", "build"];
  const cues =
    m === "under" ? ["exhausted", "deep", "ground_shake"] : ["horizon", "wet", "water_rise"];
  for (const inv of doc?.inv || [])
    if (
      jobs.includes(inv.j || inv.job) &&
      leaves(inv.c || inv.concept || "").some((q) => cues.includes(q))
    )
      a = Math.max(a, inv.dep || inv.depth || 1);
  return Math.min(m === "under" ? 3 : 2, a);
}
export function gatherable(C, t, n) {
  if (!NODE_DEF[n.kind] || NODE_DEF[n.kind].give === "water") return false;
  const m = medium(n);
  if (m === "land") return depth(C, n) === 0;
  const a = access(C, t, m);
  return (a > 0 || (m === "under" && n.depth === 0)) && depth(C, n) <= a;
}
// A vein's remaining alternating units have a definite resource even before extraction.
export function nodeStock(n) {
  const amount = n.amount ?? n.A ?? 0;
  if (n.kind !== "vein") return { [NODE_DEF[n.kind]?.give]: amount };
  const count = 30 - amount,
    ore = Math.floor(amount / 2) + (amount % 2 && count % 2 === 0 ? 1 : 0);
  return { ore, crystal: amount - ore };
}
// Called at a physical node edit, with its semantic cause. Terra is signed;
// a catastrophe uses the opposite sign (a nonnegative Lost magnitude).
export function tallyNodeChange(C, before, after, term) {
  const a = before ? nodeStock(before) : {},
    b = after ? nodeStock(after) : {};
  for (const r of RESOURCES) {
    const delta = (b[r] || 0) - (a[r] || 0);
    if (delta) tally(C, r, term, term === "Lost" ? -delta : delta);
  }
}
export function gatherYield(C, t, n) {
  const r = n.kind === "vein" && (30 - n.amount) % 2 ? "crystal" : NODE_DEF[n.kind]?.give;
  const base =
    r === "salt" ? 1 : parameter(C, t, "yield_" + ({ ore: "stone", fish: "food" }[r] || r));
  let level = 0;
  while (
    level < 7 &&
    C.cell(`x:gather:${t}`) >= 1000 * parameter(C, t, "skill_base") * (2 ** (level + 1) - 1)
  )
    level++;
  // One alternating vein unit per gather keeps both ores conserved.
  return {
    resource: r,
    amount: Math.min(
      n.amount,
      n.kind === "vein" ? 1 : Math.floor((base * (1000 + 250 * level)) / 1000),
    ),
  };
}
export function gather(C, t, nid, id, bemba) {
  const n = C.get("nodes", nid);
  if (!n || n.amount <= 0 || !gatherable(C, t, n)) return false;
  const progressKey = `gather:${id}:${nid}`;
  const ticks = (C.mem.get(progressKey)?.value || 0) + 1;
  if (ticks < 1 + depth(C, n, nid)) {
    C.remember(progressKey, ticks, 2);
    return null;
  }
  C.remember(progressKey, 0, 1);
  const { resource, amount } = gatherYield(C, t, n);
  if (amount < 1) return false;
  const w = C.mod("nodes", nid);
  w.amount -= amount;
  bemba.carry = `${resource}:${amount}`;
  if (medium(n) === "under" && depth(C, n, nid) > 0) cue(C, t, "deep", 1, id);
  if (medium(n) === "sea") cue(C, t, "wet", 1, id);
  if (w.amount === 0) cue(C, t, "exhausted", 1, id);
  return true;
}
export function deposit(C, t, bemba) {
  const [r, q] = bemba.carry.split(":");
  if (!RESOURCES.includes(r) || !(Number(q) > 0)) return false;
  C.add(`${r}:${t}`, Number(q));
  bemba.carry = "";
  return true;
}
export function consume(C, t, costs, term = "Build") {
  if (Object.entries(costs).some(([r, q]) => q < 0 || C.cell(`${r}:${t}`) < q)) return false;
  for (const [r, q] of Object.entries(costs)) {
    C.add(`${r}:${t}`, -q);
    tally(C, r, term, q);
  }
  return true;
}
export function produce(C, t, r, q, term = "Regrow") {
  C.add(`${r}:${t}`, q);
  tally(C, r, term, q);
}
export function eatStep(C, t, bemba) {
  const r = C.cell(`fish:${t}`) > C.cell(`food:${t}`) ? "fish" : "food";
  if (C.cell(`${r}:${t}`) < 1 || !consume(C, t, { [r]: 1 }, "Eat")) return false;
  bemba.hunger = Math.max(0, bemba.hunger - parameter(C, t, "eat_relief"));
  return true;
}
export function offering(C, t) {
  return (
    C.cell(`food:${t}`) >= Math.max(1, need(C, t, "food")) &&
    C.transfer(`food:${t}`, "offerings", 1)
  );
}
const SINE = [0, 383, 707, 924, 1000, 924, 707, 383, 0, -383, -707, -924, -1000, -924, -707, -383];
export function regrowStep(C) {
  const P = params(C.seed),
    bush = val(P, "regrow_bush"),
    amp = val(P, "season_amp");
  const phase = Math.floor(((C.tick % (8 * DAY)) * 16) / (8 * DAY));
  for (const id of C.nIds) {
    const n = C.get("nodes", id),
      def = n && NODE_DEF[n.kind];
    if (!def || !def.regrow || n.amount >= def.max || !C.room(2)) continue;
    const drought = C.get("world", "now").weather === "drought";
    if (n.kind === "bush" && drought) continue;
    let period = n.kind === "tree" ? val(P, "regrow_tree") : bush;
    if (n.kind === "fish") period = Math.floor((bush * (1000 + Math.floor(amp / 2))) / 1000);
    else if (n.kind === "salt") period = 2 * bush;
    else
      period = Math.max(
        1,
        Math.floor((period * (1000 + Math.floor((amp * SINE[phase]) / 1000))) / 1000),
      );
    const q = Math.min(
      def.max - n.amount,
      +(C.tick % period === 0) + +(n.kind === "salt" && drought && C.tick % DAY === 0),
    );
    if (q) {
      C.mod("nodes", id).amount += q;
      tally(C, def.give, "Regrow", q);
    }
  }
}
export function saltStep(C, t) {
  const total = C.cell(`food:${t}`) + C.cell(`fish:${t}`),
    u = Math.min(C.cell(`salt:${t}`), Math.floor(total / 50));
  consume(C, t, { salt: u }, "Salt");
  return Math.min(1000, Math.floor((50000 * u) / (total + 1)));
}
export function decayStep(C, t, protection = 0) {
  for (const r of ["food", "fish", "wood"]) {
    const stock = C.cell(`${r}:${t}`),
      rate = parameter(C, t, r === "wood" ? "rot_wood" : "spoil_food") * (r === "fish" ? 2 : 1);
    const q = Math.min(
      stock,
      Math.floor(
        (stock * rate * (r === "wood" ? 1000 : 1000 - Math.floor(protection / 2))) / 1000000,
      ),
    );
    consume(C, t, { [r]: q }, "Decay");
  }
}
export const need = (C, t, r) =>
  r === "food" ? parameter(C, t, "hoard") * (C.members.get(t)?.length || 0) : 20;
export const value = (C, t, r) =>
  Math.floor((1000 * (need(C, t, r) + 1)) / (C.cell(`${r}:${t}`) + 1));
export function price(C, a, b, r, s) {
  const d = value(C, a, s) + value(C, b, s);
  return d ? Math.floor((1000 * (value(C, a, r) + value(C, b, r))) / d) : 0;
}
export function tradeStep(C) {
  const ts = C.tIds.slice().sort();
  for (let i = 0; i < ts.length; i++)
    for (let j = i + 1; j < ts.length; j++) {
      const a = ts[i],
        b = ts[j],
        key = `tie:${a}:${b}`,
        w = C.cell(key);
      if (!C.room(9)) return;
      if (w) C.add(key, -Math.ceil(w / 2));
      const ah = C.hubs.get(a),
        bh = C.hubs.get(b);
      if (
        !ah ||
        !bh ||
        Math.abs(ah.x - bh.x) + Math.abs(ah.y - bh.y) >
          Math.min(parameter(C, a, "trade_range"), parameter(C, b, "trade_range"))
      )
        continue;
      // Establish contact at range; actual exchanges require two linked endpoints.
      C.link("trade", `tribes/${a}`, `tribes/${b}`);
      C.link("trade", `tribes/${b}`, `tribes/${a}`);
      const choose = (from, to, skip) => {
        let best,
          gain = -Infinity;
        for (const r of RESOURCES)
          if (r !== skip && C.cell(`${r}:${from}`) > need(C, from, r)) {
            const d = value(C, to, r) - value(C, from, r);
            if (d > gain) {
              gain = d;
              best = r;
            }
          }
        return best;
      };
      const r = choose(a, b),
        s = choose(b, a, r);
      if (!r || !s || value(C, a, s) <= value(C, a, r) || value(C, b, r) <= value(C, b, s))
        continue;
      const qr = Math.min(
        30,
        Math.floor(
          (parameter(C, a, "trade_appetite") * (C.cell(`${r}:${a}`) - need(C, a, r))) / 1000,
        ),
      );
      const qs = Math.floor((qr * price(C, a, b, r, s)) / 1000);
      if (qr < 1 || qs < 1 || C.cell(`${r}:${a}`) < qr || C.cell(`${s}:${b}`) < qs) continue;
      C.transfer(`${r}:${a}`, `${r}:${b}`, qr);
      C.transfer(`${s}:${b}`, `${s}:${a}`, qs);
      C.add(key, 1);
      C.fxAdd("trade", ah.x, ah.y, { text: `${a}>${b}` });
    }
}
export function economyStep(C) {
  if (C.tick % DAY !== 0) return;
  for (const t of C.tIds) if (C.room(5)) decayStep(C, t, saltStep(C, t));
  tradeStep(C);
}
export function stocks(view) {
  const z = Object.fromEntries(RESOURCES.map((r) => [r, 0]));
  for (const [key, q] of Object.entries(view.cells || {})) {
    const r = key === "offerings" ? "food" : key.split(":")[0];
    if (RESOURCES.includes(r)) z[r] += Number(q);
  }
  for (const n of Object.values(view.docs.nodes || {}))
    for (const [r, q] of Object.entries(nodeStock(n))) if (r in z) z[r] += q;
  for (const b of Object.values(view.docs.bembe || {})) {
    const [r, q] = (b.carry || "").split(":");
    if (r in z) z[r] += Number(q);
  }
  for (const ship of Object.values(view.docs.ships || {}))
    for (const r of RESOURCES) z[r] += Number(ship.cargo?.[r] || 0);
  return z;
}
export function conserve(v0, v1, flows = {}) {
  const a = stocks(v0),
    b = stocks(v1);
  return Object.fromEntries(
    RESOURCES.map((r) => {
      const f = flows[r] || {};
      return [
        r,
        b[r] -
          a[r] -
          ((f.Regrow || 0) +
            (f.Gamma || 0) +
            (f.Terra || 0) -
            (f.Eat || 0) -
            (f.Build || 0) -
            (f.Decay || 0) -
            (f.Salt || 0) -
            (f.Lost || 0)),
      ];
    }),
  );
}
