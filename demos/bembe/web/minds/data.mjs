// Static tables for the bembe's civilization. Nothing here is state; state lives in the database.
export const W = 96,
  H = 64,
  DAY = 200;
export const MAX_ALIVE = 400,
  MAX_STRUCTS = 160,
  MAX_NODES = 300,
  MAX_WORDS = 128,
  MAX_TRIBES = 4,
  MAX_ITEMS = 900;
export const BUD_AT = 60;

export const STRUCTS = {
  nest: { cost: { wood: 4 }, work: 40, cap: 3, tech: "kin" },
  hut: { cost: { wood: 8, stone: 2 }, work: 80, cap: 5, tech: "huts" },
  granary: { cost: { wood: 10, stone: 4 }, work: 100, cap: 8, tech: "huts" },
  shrine: { cost: { stone: 8, crystal: 2 }, work: 160, cap: 0, tech: "ritual" },
  library: { cost: { wood: 12, stone: 8, crystal: 4 }, work: 240, cap: 0, tech: "lorecraft" },
  workshop: { cost: { wood: 10, stone: 10 }, work: 140, cap: 0, tech: "lorecraft" },
  garden: { cost: { wood: 4 }, work: 50, cap: 6, tech: "farming" },
  well: { cost: { stone: 6 }, work: 70, cap: 0, tech: "huts" },
  bridge: { cost: { wood: 14, stone: 8 }, work: 160, cap: 0, tech: "lorecraft" },
  tower: { cost: { wood: 16, stone: 16, crystal: 10 }, work: 360, cap: 0, tech: "stars" },
  mirror: { cost: { stone: 12, crystal: 20 }, work: 480, cap: 0, tech: "mirrors" },
  memorial: { cost: { stone: 3 }, work: 40, cap: 0, tech: "kin" },
};
export const STRUCT_CONCEPT = {
  nest: "home",
  hut: "home",
  granary: "food",
  shrine: "god",
  library: "why",
  workshop: "make",
  garden: "food",
  well: "water",
  bridge: "out",
  tower: "light",
  mirror: "out",
  memorial: "death",
};

// First-era selection priors only; no scheduled discoveries or fixed prerequisite chain.
export const TECHS = [
  { id: "kin", j: "play", c: "shared", weight: 2 },
  { id: "tools", j: "gather", c: "exhausted", weight: 3 },
  { id: "farming", j: "farm", c: "plenty", weight: 2 },
  { id: "huts", j: "build", c: "made", weight: 2 },
  { id: "ritual", j: "pray", c: "sky_act", weight: 2 },
];
export const TRIBE_NAMES = ["Dawnfolk", "Reedkin", "Hollow Choir", "Ashwing", "Pebble Hearth"];
export const TRIBE_HUES = [42, 168, 285, 8];
export const CONS = "ptkmnslrbdgvzhf",
  VOWS = "aiuoe";

export const NODE_DEF = {
  bush: { give: "food", max: 6, regrow: 40 },
  tree: { give: "wood", max: 8, regrow: 70 },
  rock: { give: "stone", max: 30, regrow: 0 },
  crystal: { give: "crystal", max: 20, regrow: 0 },
  spring: { give: "water", max: 999, regrow: 0 },
  ore: { give: "ore", max: 20, regrow: 0, medium: "under", depth: 1 },
  vein: { give: "ore", max: 30, regrow: 0, medium: "under", depth: 2 },
  fish: { give: "fish", max: 10, regrow: 40, medium: "sea", depth: 0 },
  salt: { give: "salt", max: 6, regrow: 80, medium: "sea", depth: 0 },
};
export const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
