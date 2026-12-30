// Parameter vector P (CIVILIZATION-SPACE §1–2): 64 milli-values p̂ ∈ [0,1000] drawn from world/now.seed. Pure.
import { hashStr, makeRng } from "./rng.mjs";

// [name, lo, hi, prior shape]; physical value v = lo + ⌊(hi − lo)·p̂/1000⌋
export const PARAMS = [
  ["met_hunger", 1, 4, "T"],
  ["met_energy", 1, 4, "T"],
  ["sleep_gain", 4, 16, "T"],
  ["clean_decay", 0, 3, "T"],
  ["eat_relief", 20, 56, "T"],
  ["starve_hazard", 40, 200, "T"],
  ["lifespan", 1800, 3600, "T"],
  ["adult_age", 150, 450, "T"],
  ["elder_age", 1600, 2800, "T"],
  ["birth_rate", 10, 60, "T"],
  ["learn_rate", 200, 1800, "T"],
  ["memory_decay", 5, 80, "L"],
  ["sociality", 1, 5, "T"],
  ["loneliness", 1, 4, "T"],
  ["fear_gain", 500, 1500, "T"],
  ["fear_decay", 2, 8, "T"],
  ["joy_step", 2, 8, "T"],
  ["trait_curious", 0, 100, "U"],
  ["trait_diligent", 0, 100, "U"],
  ["trait_pious", 0, 100, "U"],
  ["trait_bold", 0, 100, "U"],
  ["trait_sociable", 0, 100, "U"],
  ["trait_spread", 5, 40, "T"],
  ["mut_trait", 0, 200, "L"],
  ["mut_param", 0, 150, "L"],
  ["sound_change", 0, 300, "L"],
  ["word_drift", 0, 20, "L"],
  ["concept_threshold", 20, 200, "T"],
  ["assoc_lift", 1500, 6000, "T"],
  ["assoc_min", 3, 20, "T"],
  ["borrow_rate", 0, 400, "U"],
  ["practice_gain", 500, 2000, "T"],
  ["skill_base", 40, 400, "T"],
  ["invent_rate", 5, 120, "L"],
  ["lore_half", 100, 1500, "T"],
  ["tech_share", 0, 500, "U"],
  ["yield_food", 1, 3, "T"],
  ["yield_wood", 1, 3, "T"],
  ["yield_stone", 1, 3, "T"],
  ["yield_crystal", 1, 3, "T"],
  ["regrow_bush", 20, 80, "T"],
  ["regrow_tree", 40, 140, "T"],
  ["spoil_food", 0, 20, "T"],
  ["rot_wood", 0, 8, "L"],
  ["trade_appetite", 100, 900, "U"],
  ["trade_range", 40, 140, "T"],
  ["hoard", 1, 5, "T"],
  ["rain_freq", 20, 200, "U"],
  ["storm_freq", 0, 80, "L"],
  ["drought_freq", 0, 80, "L"],
  ["season_amp", 0, 1000, "U"],
  ["disaster_rate", 0, 20, "L"],
  ["split_distance", 250, 700, "T"],
  ["merge_distance", 50, 250, "T"],
  ["conformity", 5, 80, "T"],
  ["quorum", 500, 800, "T"],
  ["belief_diffusion", 0, 200, "U"],
  ["war_distance", 500, 950, "H"],
  ["faith_answer", 2, 12, "T"],
  ["faith_ignore", 1, 8, "T"],
  ["faith_cruel", 4, 30, "T"],
  ["faith_relax", 0, 20, "L"],
  ["petition_rate", 5, 60, "T"],
  ["surprise_gain", 0, 2000, "U"],
];
export const INDEX = Object.fromEntries(PARAMS.map((p, i) => [p[0], i]));
export const TRAITS = ["curious", "diligent", "pious", "bold", "sociable"];
/** v2 mutation in trait units, using only the tick PRNG. */
export function mutateTraits(parent, rng, P) {
  const mu = val(P, "mut_trait"),
    spread = val(P, "trait_spread");
  return Object.fromEntries(
    TRAITS.map((k) => [
      k,
      Math.max(
        0,
        Math.min(
          100,
          (parent[k] ?? val(P, "trait_" + k)) +
            Math.floor((mu * (2 * rng.int(1001) - 1000) * spread) / 1000000),
        ),
      ),
    ]),
  );
}

const shape = (s, u, u2) =>
  s === "T"
    ? (u + u2) >> 1
    : s === "L"
      ? Math.floor((u * u2) / 1000)
      : s === "H"
        ? 1000 - Math.floor(((1000 - u) * (1000 - u2)) / 1000)
        : u;
const draw = (key) => Math.floor((hashStr(key) * 1001) / 4294967296);

const CACHE = new Map();
/** World vector P^w as int[64] in 0..1000 (§1 seed draw with prior shapes). */
export function params(seed) {
  seed = String(seed);
  let P = CACHE.get(seed);
  if (P) return P;
  P = PARAMS.map(([name, , , s]) =>
    shape(s, draw(seed + ":P:" + name), draw(seed + ":P2:" + name)),
  );
  if (CACHE.size > 32) CACHE.delete(CACHE.keys().next().value);
  CACHE.set(seed, P);
  return P;
}
/** Mutated copy (§1): p̂' = clamp(p̂ + ⌊μ·(2r − 1000)/1000⌋, 0, 1000), r = rng.int(1001); μ = rate in ‰ of the range. */
export function mutate(P, rng, rate) {
  return P.map((p) => {
    const d = Math.trunc((rate * (2 * rng.int(1001) - 1000)) / 1000);
    return p + d < 0 ? 0 : p + d > 1000 ? 1000 : p + d;
  });
}
/** Physical value of parameter `name` in vector P. */
export function val(P, name) {
  const [, lo, hi] = PARAMS[INDEX[name]];
  return lo + Math.floor(((hi - lo) * P[INDEX[name]]) / 1000);
}
/** P^t: the first tribe uses P^w; a founded tribe carries P^w mutated by μ_P with a PRNG keyed by its id (no stored copy needed). */
export function tribeParams(seed, tid, first) {
  const Pw = params(seed);
  if (tid === first) return Pw;
  const key = seed + ":Pt:" + tid;
  let P = CACHE.get(key);
  if (!P) {
    P = mutate(Pw, makeRng(String(hashStr(key))), val(Pw, "mut_param"));
    CACHE.set(key, P);
  }
  return P;
}
