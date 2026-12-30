// Movement: cached BFS distance fields for long trips, greedy local steps for wandering. Bounded and deterministic.
import { W, H } from "./data.mjs";
const FIELDS = new Map();
const DIRS = [
  [1, 0],
  [-1, 0],
  [0, 1],
  [0, -1],
  [1, 1],
  [-1, 1],
  [1, -1],
  [-1, -1],
];
const queue = new Int32Array(W * H);

function field(C, tx, ty) {
  const key = tx + "," + ty + "#" + C.seed + ":" + C.nBridges + ":" + C.bridgeTiles.size;
  let f = FIELDS.get(key);
  if (f) return f;
  f = new Int16Array(W * H).fill(-1);
  // start from target (or nearest walkable neighbour if the target tile itself is not walkable)
  let sx = tx,
    sy = ty;
  if (!C.walk(tx, ty)) {
    let found = false;
    for (let r = 1; r < 4 && !found; r++)
      for (let dy = -r; dy <= r && !found; dy++)
        for (let dx = -r; dx <= r; dx++)
          if (C.walk(tx + dx, ty + dy)) {
            sx = tx + dx;
            sy = ty + dy;
            found = true;
            break;
          }
  }
  let qh = 0,
    qt = 0;
  queue[qt++] = sy * W + sx;
  f[sy * W + sx] = 0;
  while (qh < qt) {
    const c = queue[qh++],
      x = c % W,
      y = (c / W) | 0,
      d = f[c] + 1;
    for (let i = 0; i < 8; i++) {
      const nx = x + DIRS[i][0],
        ny = y + DIRS[i][1];
      if (nx < 0 || ny < 0 || nx >= W || ny >= H) continue;
      const n = ny * W + nx;
      if (f[n] >= 0 || !C.walk(nx, ny)) continue;
      if (i >= 4 && (!C.walk(x + DIRS[i][0], y) || !C.walk(x, y + DIRS[i][1]))) continue; // no corner cutting
      f[n] = d;
      queue[qt++] = n;
    }
  }
  if (FIELDS.size > 700) FIELDS.delete(FIELDS.keys().next().value);
  FIELDS.set(key, f);
  return f;
}
/** One step toward (tx,ty). `local` => greedy (no field). Returns [x,y]. */
export function step(C, x, y, tx, ty, salt, local) {
  if (x === tx && y === ty) return [x, y];
  if (!local) {
    const f = field(C, tx, ty);
    const here = f[y * W + x];
    if (here > 0) {
      let bx = x,
        by = y,
        bd = here;
      for (let k = 0; k < 8; k++) {
        const i = (k + salt) & 7;
        const nx = x + DIRS[i][0],
          ny = y + DIRS[i][1];
        if (nx < 0 || ny < 0 || nx >= W || ny >= H) continue;
        const d = f[ny * W + nx];
        if (d >= 0 && d < bd) {
          if (i >= 4 && (!C.walk(x + DIRS[i][0], y) || !C.walk(x, y + DIRS[i][1]))) continue;
          bd = d;
          bx = nx;
          by = ny;
        }
      }
      return [bx, by];
    }
  }
  // greedy
  const sx = Math.sign(tx - x),
    sy = Math.sign(ty - y);
  const tries = [
    [sx, sy],
    [sx, 0],
    [0, sy],
    [sx, -sy || 1],
    [-sy || 1, sy],
    [sx || 1, 0],
    [0, sy || 1],
  ];
  for (const [dx, dy] of tries) {
    if (!dx && !dy) continue;
    const nx = x + dx,
      ny = y + dy;
    if (C.walk(nx, ny) && (dx === 0 || dy === 0 || (C.walk(x + dx, y) && C.walk(x, y + dy))))
      return [nx, ny];
  }
  return [x, y];
}
export function nearestWalkable(C, x, y, r = 6) {
  x = Math.max(0, Math.min(W - 1, x | 0));
  y = Math.max(0, Math.min(H - 1, y | 0));
  if (C.walk(x, y)) return [x, y];
  for (let d = 1; d <= r; d++)
    for (let dy = -d; dy <= d; dy++)
      for (let dx = -d; dx <= d; dx++)
        if (Math.max(Math.abs(dx), Math.abs(dy)) === d && C.walk(x + dx, y + dy))
          return [x + dx, y + dy];
  return [x, y];
}

export function reach(C, ax, ay, bx, by) {
  const f = field(C, bx, by);
  return f[ay * W + ax] >= 0;
}
