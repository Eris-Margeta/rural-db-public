// Deterministic island terrain 96x64 from a seed (not stored in the database; every client recomputes it).
import { hashStr, hash3 } from "../minds/rng.mjs";

export const W = 96,
  H = 64;
export const kinds = [
  "deep",
  "shallow",
  "beach",
  "meadow",
  "grove",
  "hill",
  "rock",
  "crystal",
  "river",
  "ford",
];
export const K = Object.freeze({
  deep: 0,
  shallow: 1,
  beach: 2,
  meadow: 3,
  grove: 4,
  hill: 5,
  rock: 6,
  crystal: 7,
  river: 8,
  ford: 9,
});
const WALK = new Uint8Array([0, 0, 1, 1, 1, 1, 1, 1, 0, 1]);

function vnoise(sd, x, y) {
  const xi = Math.floor(x),
    yi = Math.floor(y),
    xf = x - xi,
    yf = y - yi;
  const u = xf * xf * (3 - 2 * xf),
    v = yf * yf * (3 - 2 * yf);
  const h = (a, b) => hash3(sd, a, b) / 4294967296;
  const a = h(xi, yi),
    b = h(xi + 1, yi),
    c = h(xi, yi + 1),
    d = h(xi + 1, yi + 1);
  return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
}
function fbm(sd, x, y, oct = 4) {
  let s = 0,
    a = 0.5,
    f = 1,
    n = 0;
  for (let i = 0; i < oct; i++) {
    s += a * vnoise(sd + i * 101, x * f, y * f);
    n += a;
    a *= 0.5;
    f *= 2;
  }
  return s / n;
}

const cache = new Map();
export function terrain(seed, { version = 1, w = W, h = H } = {}) {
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
    throw new Error("unsupported terrain geometry");
  const key = JSON.stringify([String(seed), version, w, h]);
  if (cache.has(key)) return cache.get(key);
  const base = build(String(seed));
  // v2 scales the existing bounded island; new topology belongs to a later version.
  const t = version === 1 ? base : scaled(base, w, h);
  if (cache.size > 6) cache.delete(cache.keys().next().value);
  cache.set(key, t);
  return t;
}

function scaled(base, w, h) {
  const tiles = new Uint8Array(w * h),
    elevation = new Float32Array(w * h);
  for (let y = 0; y < h; y++)
    for (let x = 0; x < w; x++) {
      const i =
        Math.min(H - 1, Math.floor((y * H) / h)) * W + Math.min(W - 1, Math.floor((x * W) / w));
      tiles[y * w + x] = base.tiles[i];
      elevation[y * w + x] = base.elevation[i];
    }
  const idx = (x, y) => y * w + x;
  const inside = (x, y) =>
    Number.isInteger(x) && Number.isInteger(y) && x >= 0 && y >= 0 && x < w && y < h;
  const kindAt = (x, y) => (inside(x, y) ? tiles[idx(x, y)] : K.deep);
  const walkable = (x, y) => inside(x, y) && WALK[kindAt(x, y)] === 1;
  const fertile = (x, y) => inside(x, y) && [K.meadow, K.grove].includes(kindAt(x, y));
  const lists = kinds.map(() => []);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) lists[kindAt(x, y)].push([x, y]);
  const nearest = (kind, x, y) => {
    let best = null,
      d = Infinity;
    for (const p of lists[typeof kind === "number" ? kind : kinds.indexOf(kind)] || []) {
      const next = Math.abs(p[0] - x) + Math.abs(p[1] - y);
      if (next < d) {
        d = next;
        best = { x: p[0], y: p[1] };
      }
    }
    return best;
  };
  const points = (k) => lists[k].map(([x, y]) => ({ x, y }));
  return {
    w,
    h,
    tiles,
    elevation,
    idx,
    K,
    kinds,
    kindAt,
    walkable,
    fertile,
    nearest,
    lists,
    river: points(K.river),
    fords: points(K.ford),
    landmarks: points(K.crystal),
    start: { x: Math.floor((base.start.x * w) / W), y: Math.floor((base.start.y * h) / H) },
  };
}

function build(seed) {
  const sd = hashStr("terrain:" + seed);
  const tiles = new Uint8Array(W * H);
  const e = new Float32Array(W * H);
  const idx = (x, y) => y * W + x;
  for (let y = 0; y < H; y++)
    for (let x = 0; x < W; x++) {
      const nx = (x - 47.5) / 42,
        ny = (y - 31.5) / 27.5;
      const d = Math.sqrt(nx * nx + ny * ny);
      let v = 1.02 - Math.pow(d, 1.9) + (fbm(sd, x / 13, y / 13, 4) - 0.5) * 0.5;
      if (x < 3 || y < 3 || x > W - 4 || y > H - 4) v = Math.min(v, -0.3);
      e[idx(x, y)] = v;
      let k;
      if (v < 0.0) k = K.deep;
      else if (v < 0.07) k = K.shallow;
      else if (v < 0.15) k = K.beach;
      else {
        const m = fbm(sd + 7, x / 7, y / 7, 3);
        k = m > 0.57 ? K.grove : K.meadow;
        if (v > 0.76) k = fbm(sd + 11, x / 4, y / 4, 2) > 0.56 ? K.rock : K.hill;
      }
      tiles[idx(x, y)] = k;
    }
  const isLand = (x, y) =>
    x >= 0 &&
    y >= 0 &&
    x < W &&
    y < H &&
    tiles[idx(x, y)] >= K.beach &&
    tiles[idx(x, y)] !== K.river;

  // ---- river: from a central land tile north to the sea and south to the sea (splits the island) ----
  let cx = 48,
    cy = 32,
    best = -9;
  for (let y = 26; y <= 38; y++)
    for (let x = 42; x <= 54; x++) {
      const v = e[idx(x, y)] - Math.abs(x - 48) * 0.004;
      if (v > best) {
        best = v;
        cx = x;
        cy = y;
      }
    }
  const walkRiver = (dir) => {
    const path = [];
    let x = cx,
      y = cy,
      steps = 0,
      lastH = false;
    while (steps++ < 120) {
      path.push([x, y]);
      if (tiles[idx(x, y)] <= K.shallow && path.length > 1) break;
      const pull = Math.sin(y / 5.5 + (hashStr(seed) % 7)) * 5 + 48 - x;
      const h = hash3(sd, steps * 7 + dir, y);
      let nx = x,
        ny = y;
      if (!lastH && (h & 255) < 80) {
        nx = x + (pull > 0 ? 1 : -1);
        lastH = true;
      } else {
        ny = y + dir;
        lastH = false;
      }
      if (nx < 24) nx = 24;
      if (nx > 72) nx = 72;
      x = nx;
      y = ny;
      if (y < 1 || y >= H - 1) break;
    }
    return path;
  };
  const up = walkRiver(-1).reverse(),
    down = walkRiver(1).slice(1);
  const river = [...up, ...down];
  const riverSet = new Set();
  for (const [x, y] of river)
    if (tiles[idx(x, y)] >= K.beach) {
      tiles[idx(x, y)] = K.river;
      riverSet.add(idx(x, y));
    }
  // fords: two crossings where both banks are land
  const fords = [];
  const rl = river.filter(([x, y]) => tiles[idx(x, y)] === K.river);
  for (const frac of [0.33, 0.7]) {
    const target = Math.floor(rl.length * frac);
    for (let off = 0; off < rl.length; off++) {
      let ok = false;
      for (const s of [off, -off]) {
        const p = rl[target + s];
        if (!p) continue;
        const [x, y] = p;
        if (
          tiles[idx(x, y)] === K.river &&
          isLand(x - 1, y) &&
          isLand(x + 1, y) &&
          !fords.some(([fx, fy]) => Math.abs(fy - y) < 8)
        ) {
          tiles[idx(x, y)] = K.ford;
          fords.push([x, y]);
          ok = true;
          break;
        }
      }
      if (ok) break;
    }
  }
  // ---- crystal outcrops on rocky ground ----
  const rocky = [];
  for (let y = 0; y < H; y++)
    for (let x = 0; x < W; x++)
      if (tiles[idx(x, y)] === K.rock || tiles[idx(x, y)] === K.hill) rocky.push([x, y]);
  const crystals = [];
  const wantC = 7;
  for (let i = 0, n = 0; i < 600 && n < wantC && rocky.length; i++) {
    const [x, y] = rocky[hash3(sd, i, 99) % rocky.length];
    if (crystals.some(([cx2, cy2]) => Math.abs(cx2 - x) + Math.abs(cy2 - y) < 12)) continue;
    crystals.push([x, y]);
    n++;
    for (const [dx, dy] of [
      [0, 0],
      [1, 0],
      [0, 1],
      [-1, 0],
    ])
      if (
        hash3(sd, x + dx, y + dy) % 3 !== 0 &&
        tiles[idx(x + dx, y + dy)] >= K.beach &&
        tiles[idx(x + dx, y + dy)] < K.river
      )
        tiles[idx(x + dx, y + dy)] = K.crystal;
  }
  // ---- start site: a meadow on the west bank; keep only land reachable from it ----
  const okWalk = (x, y) => x >= 0 && y >= 0 && x < W && y < H && WALK[tiles[idx(x, y)]] === 1;
  let sx = 32,
    sy = 34,
    bd = 1e9;
  for (let y = 10; y < H - 10; y++)
    for (let x = 14; x < 44; x++) {
      if (tiles[idx(x, y)] !== K.meadow) continue;
      let open = 0;
      for (let dy = -3; dy <= 3; dy++)
        for (let dx = -3; dx <= 3; dx++)
          if (tiles[idx(x + dx, y + dy)] === K.meadow || tiles[idx(x + dx, y + dy)] === K.grove)
            open++;
      const dd = Math.abs(x - 33) + Math.abs(y - 34) - open * 0.2;
      if (open > 30 && dd < bd) {
        bd = dd;
        sx = x;
        sy = y;
      }
    }
  const seen = new Uint8Array(W * H),
    q = [idx(sx, sy)];
  seen[q[0]] = 1;
  for (let qi = 0; qi < q.length; qi++) {
    const c = q[qi],
      x = c % W,
      y = (c / W) | 0;
    for (const [dx, dy] of [
      [1, 0],
      [-1, 0],
      [0, 1],
      [0, -1],
    ]) {
      const nx = x + dx,
        ny = y + dy;
      if (okWalk(nx, ny) && !seen[idx(nx, ny)]) {
        seen[idx(nx, ny)] = 1;
        q.push(idx(nx, ny));
      }
    }
  }
  for (let i = 0; i < W * H; i++) if (WALK[tiles[i]] && !seen[i]) tiles[i] = K.shallow;

  const lists = kinds.map(() => []);
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) lists[tiles[idx(x, y)]].push([x, y]);
  const kindIdx = (k) => (typeof k === "number" ? k : kinds.indexOf(k));
  const walkable = (x, y) => x >= 0 && y >= 0 && x < W && y < H && WALK[tiles[y * W + x]] === 1;
  const fertile = (x, y) => {
    if (x < 0 || y < 0 || x >= W || y >= H) return false;
    const k = tiles[y * W + x];
    return k === K.meadow || k === K.grove;
  };
  const kindAt = (x, y) => (x < 0 || y < 0 || x >= W || y >= H ? 0 : tiles[y * W + x]);
  const nearest = (kind, x, y) => {
    const arr = lists[kindIdx(kind)];
    let b = null,
      bdist = 1e9;
    if (!arr) return null;
    for (const p of arr) {
      const dd = Math.abs(p[0] - x) + Math.abs(p[1] - y);
      if (dd < bdist) {
        bdist = dd;
        b = p;
      }
    }
    return b ? { x: b[0], y: b[1] } : null;
  };
  // landmarks for exploring: crystal outcrops, peaks, beach points, fords
  const peaks = [...lists[K.hill]]
    .sort((a, b) => e[idx(b[0], b[1])] - e[idx(a[0], a[1])])
    .filter((p, i, arr) =>
      arr.slice(0, i).every((q2) => Math.abs(q2[0] - p[0]) + Math.abs(q2[1] - p[1]) > 10),
    )
    .slice(0, 4);
  const beaches = lists[K.beach]
    .filter((_, i) => i % Math.max(1, Math.floor(lists[K.beach].length / 6)) === 0)
    .slice(0, 6);
  const landmarks = [
    ...crystals.filter(([x, y]) => walkable(x, y)),
    ...peaks,
    ...beaches,
    ...fords,
  ].map(([x, y]) => ({ x, y }));
  return {
    w: W,
    h: H,
    tiles,
    kinds,
    K,
    walkable,
    fertile,
    kindAt,
    nearest,
    idx,
    lists,
    start: { x: sx, y: sy },
    river: rl.map(([x, y]) => ({ x, y })),
    fords: fords.map(([x, y]) => ({ x, y })),
    landmarks,
    elevation: e,
  };
}
export const nearest = (t, kind, x, y) => t.nearest(kind, x, y);
