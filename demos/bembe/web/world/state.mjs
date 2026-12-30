// Pure committed-view resolver. Cached generator arrays are never exposed for mutation.
import { terrain, K, kinds, W, H } from "./terrain.mjs";

const heights = [-0.1, 0.03, 0.1, 0.3, 0.3, 0.8, 0.9, 0.9, 0.1, 0.1];
const integer = (v) =>
  (typeof v === "number" || (typeof v === "string" && /^-?\d+$/.test(v))) &&
  Number.isSafeInteger(Number(v));
const invalid = (what) => {
  throw new Error("invalid world state: " + what);
};

export function worldFromView(view, identity = {}) {
  const now = view?.docs?.world?.now;
  if (!now || typeof now.seed !== "string" || !integer(now.tick) || Number(now.tick) < 0)
    invalid("seed/tick");
  const cells = view.cells || {};
  const keys = ["map:version", "map:w", "map:h"];
  const present = keys.filter((k) => Object.hasOwn(cells, k)).length;
  if (present && present !== 3) invalid("partial map metadata");
  if (present && !keys.every((k) => integer(cells[k]))) invalid("map metadata");
  const [version, w, h] = present ? keys.map((k) => Number(cells[k])) : [1, W, H];
  if (
    ![1, 2].includes(version) ||
    !Number.isInteger(w) ||
    !Number.isInteger(h) ||
    w < 1 ||
    h < 1 ||
    w > 256 ||
    h > 256 ||
    (version === 1 && (w !== W || h !== H))
  )
    invalid("map geometry/version");
  const base = terrain(now.seed, { version, w, h });
  const baseKinds = base.tiles.slice(),
    tiles = baseKinds.slice(),
    elevation = base.elevation.slice();
  const idx = (x, y) => y * w + x;
  const inside = (x, y) =>
    Number.isInteger(x) && Number.isInteger(y) && x >= 0 && y >= 0 && x < w && y < h;
  for (const key of Object.keys(cells)) {
    if (!key.startsWith("terra:")) continue;
    const value = cells[key];
    const match = /^terra:(0|[1-9]\d*):(0|[1-9]\d*)$/.exec(key);
    if (
      !match ||
      !inside(Number(match[1]), Number(match[2])) ||
      !integer(value) ||
      Number(value) < 0 ||
      Number(value) > 10
    )
      invalid(key);
    const n = Number(value),
      i = idx(Number(match[1]), Number(match[2]));
    // A base-kind replacement is equivalent to removing the override.
    if (n && n - 1 !== baseKinds[i]) {
      tiles[i] = n - 1;
      elevation[i] = heights[n - 1];
    }
  }
  const kindAt = (x, y) => (inside(x, y) ? tiles[idx(x, y)] : K.deep);
  const walkable = (x, y) => inside(x, y) && ![K.deep, K.shallow, K.river].includes(kindAt(x, y));
  const fertile = (x, y) => inside(x, y) && [K.meadow, K.grove].includes(kindAt(x, y));
  const low = (x, y) =>
    inside(x, y) &&
    (elevation[idx(x, y)] <= 0.15 || [K.river, K.beach, K.ford].includes(kindAt(x, y)));
  const floodMask = new Uint8Array(w * h),
    floodRegions = [];
  for (const memory of view.memory || []) {
    if (!memory.key?.startsWith("flood:")) continue;
    const match = /^flood:(0|[1-9]\d*):(0|[1-9]\d*):(0|[1-9]\d*)$/.exec(memory.key);
    if (
      !match ||
      !integer(memory.value) ||
      Number(memory.value) !== 1 ||
      !integer(memory.expires) ||
      Number(memory.expires) < 0
    )
      invalid("flood memory");
    const [x, y, r] = match.slice(1).map(Number);
    if (!inside(x, y) || r < 1 || r > 12) invalid(memory.key);
    if (Number(memory.expires) <= Number(now.tick)) continue;
    floodRegions.push({ x, y, r, expires: Number(memory.expires) });
    for (let yy = Math.max(0, y - r); yy <= Math.min(h - 1, y + r); yy++)
      for (let xx = Math.max(0, x - r); xx <= Math.min(w - 1, x + r); xx++) {
        if ((xx - x) ** 2 + (yy - y) ** 2 <= r * r && low(xx, yy)) floodMask[idx(xx, yy)] = 1;
      }
  }
  const lists = kinds.map(() => []);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) lists[tiles[y * w + x]].push([x, y]);
  const nearest = (kind, x, y) => {
    let best = null,
      distance = Infinity;
    for (const [xx, yy] of lists[typeof kind === "number" ? kind : kinds.indexOf(kind)] || []) {
      const d = Math.abs(xx - x) + Math.abs(yy - y);
      if (d < distance) {
        best = { x: xx, y: yy };
        distance = d;
      }
    }
    return best;
  };
  const points = (k) => lists[k].map(([x, y]) => ({ x, y }));
  const landmarks = [K.crystal, K.hill, K.beach, K.ford].flatMap((k) => {
    const selected = [];
    for (const p of points(k))
      if (
        selected.length < 6 &&
        selected.every((q) => Math.abs(q.x - p.x) + Math.abs(q.y - p.y) > 10)
      )
        selected.push(p);
    return selected;
  });
  const stateIdentity = {
    island: identity.island ?? null,
    epoch: identity.epoch ?? null,
    branch: identity.branch ?? view.branch ?? null,
    pin: identity.pin ?? null,
    head: view.head,
    hash: view.hash,
    tick: Number(now.tick),
  };
  return {
    w,
    h,
    version,
    generatorVersion: version,
    seed: now.seed,
    identity: stateIdentity,
    ...stateIdentity,
    K,
    kinds,
    baseKinds,
    tiles,
    effectiveKinds: tiles,
    elevation,
    floodMask,
    floodRegions,
    idx,
    kindAt,
    walkable,
    fertile,
    low,
    nearest,
    lists,
    landmarks,
    start: { ...base.start },
    river: points(K.river),
    fords: points(K.ford),
    entities: view.docs,
    bembe: view.docs.bembe || {},
    structures: view.docs.structures || {},
    nodes: view.docs.nodes || {},
  };
}
