// CIVILIZATION-SPACE §9.1: milli-integers; persistent state only.
import { DAY, clamp } from "./data.mjs";
import { dispersion, tribeDistance } from "./factions.mjs";
import { leaves } from "./concepts.mjs";
import { conceptFromKey } from "./lang.mjs";
import { hashStr } from "./rng.mjs";

export const UNITY_KEY = "world/now.unity";
const ids = (C, col) =>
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
export function unityRewards(U, era = 0, quorum = 500) {
  U = clamp(Math.trunc(U), 0, 1000);
  return {
    joy: Math.floor(U / 50),
    lore: (2000 + U) / 2000,
    birth: (1000 + Math.floor(U / 4)) / 1000,
    quorum: Math.max(500, quorum - Math.floor(U / 10)),
    raid: (1000 - U) / 1000,
    power: U >= 500 && era >= 2,
    wonder: U >= 800 && era >= 4,
  };
}
export function unityRaw(C) {
  const ts = ids(C, "tribes"),
    counts = new Map(ts.map((t) => [t, 0]));
  for (const id of ids(C, "bembe")) {
    const m = C.get("bembe", id);
    if (m.alive && m.stage !== "bones") counts.set(m.tribe, (counts.get(m.tribe) || 0) + 1);
  }
  const N = [...counts.values()].reduce((a, b) => a + b, 0),
    m = ts.length;
  if (!N || !m) return 0;
  const H = ts.reduce((sum, t) => {
    const s = Math.floor((1000 * counts.get(t)) / N);
    return sum + Math.floor((s * s) / 1000);
  }, 0);
  const vocab = new Map(ts.map((t) => [t, new Set()]));
  for (const id of ids(C, "words")) {
    const [key, t = C.firstTribe] = id.split(".");
    vocab.get(t)?.add([...new Set(leaves(conceptFromKey(key)))].sort().join("|"));
  }
  let ties = 0,
    lex = 0,
    distance = 0,
    pairs = 0;
  for (let i = 0; i < m; i++)
    for (let j = i + 1; j < m; j++) {
      const a = ts[i],
        b = ts[j],
        x = vocab.get(a),
        y = vocab.get(b);
      pairs++;
      ties += C.cell(`tie:${a}:${b}`) >= 1;
      lex += Math.floor(
        (1000 * [...x].filter((c) => y.has(c)).length) / Math.max(1, new Set([...x, ...y]).size),
      );
      distance += tribeDistance(C, a, b);
    }
  const T = m === 1 ? 1000 : Math.floor((2000 * ties) / (m * (m - 1)));
  const L = m === 1 ? 1000 : Math.floor(lex / pairs);
  const B = 1000 - (m === 1 ? dispersion(C, ts[0]) : Math.floor(distance / pairs));
  const peace = Math.min(
    1000,
    Math.floor((1000 * Math.max(0, C.tick - C.cell("unity:last_hurt"))) / (5 * DAY)),
  );
  return clamp(Math.floor((H + T + L + B + peace) / 5), 0, 1000);
}
export function unityStep(C) {
  const hurt =
    C.inbox.some((a) => a.kind === "smite") ||
    [...C.created.values()].some((d) => d.kind === "raid" && d.tick === C.tick);
  if (hurt && C.room(1)) C.add("unity:last_hurt", C.tick - C.cell("unity:last_hurt"));
  const raw = unityRaw(C),
    old = clamp(C.cell(UNITY_KEY), 0, 1000);
  const U = C.tick % DAY === 0 ? clamp(old + Math.floor((raw - old) / 4), 0, 1000) : old;
  if (C.room(2)) {
    C.add(UNITY_KEY, U - C.cell(UNITY_KEY));
    C.add("unity", U - C.cell("unity"));
  }
  // Compatibility for existing invention and petition consumers; never emit an unsupported schema field.
  Object.defineProperty(C.mod("world", "now"), "unity", { configurable: true, value: U });
  return U;
}
export function unityLore(C, step) {
  const add = C.add,
    U = clamp(C.cell(UNITY_KEY), 0, 1000);
  C.add = (key, delta) =>
    add(
      key,
      key.startsWith("lore:") && delta > 0 ? Math.floor((delta * (2000 + U)) / 2000) : delta,
    );
  try {
    return step(C);
  } finally {
    C.add = add;
  }
}
// Adapt the legacy life step without changing its guards, caps, or random draws.
export function unityLife(C, step) {
  const U = clamp(C.cell(UNITY_KEY), 0, 1000),
    reward = unityRewards(U),
    restores = [];
  for (const ti of C.ti?.values() || []) {
    const bel = ti.bel;
    ti.bel = (k) => (k === "love" ? (300 + bel(k)) * reward.birth - 300 : bel(k));
    restores.push(() => {
      ti.bel = bel;
    });
  }
  const before = new Map();
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    if (!m || ((C.tick + hashStr(id)) & 7) !== 0) continue;
    const n = C.get("world", "now"),
      target =
        52 +
        (m.social > 55 ? 8 : -8) -
        Math.round(m.hunger / 4) +
        (n.weather === "rain" ? 4 : 0) -
        (C.grieving.has(id) ? 25 : 0) -
        Math.round(m.fear / 5) -
        (n.weather === "storm" ? 6 : 0);
    const joy = (t) =>
      clamp(m.joy + Math.sign(t - m.joy) * Math.min(5, Math.abs(t - m.joy) >> 1), 0, 100);
    before.set(id, joy(target + reward.joy) - joy(target));
  }
  try {
    unityLore(C, step);
  } finally {
    for (const restore of restores) restore();
  }
  for (const [id, delta] of before) {
    const m = C.get("bembe", id);
    if (m?.alive && delta) C.mod("bembe", id).joy = clamp(m.joy + delta, 0, 100);
  }
}
