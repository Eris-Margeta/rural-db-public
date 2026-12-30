// Disposable, bounded raster cache. Full-view diff is independent of changes keys.
import { TILE, makeCanvas, hash01 } from "./util.mjs";
import { buildTerrainArt, categorize, terrainColor } from "./terrain-art.mjs";
export const CHUNK = 16,
  HALO = 2,
  MAX_CACHE_BYTES = 32 * 1024 * 1024;
export function createChunks() {
  let model = null,
    identity = "",
    overview = null,
    revision = 0;
  const dirty = new Set(),
    cache = new Map(),
    buckets = new Map();
  let entityPositions = new Map();
  const stats = {
    cacheBytes: 0,
    scratchBytes: 0,
    rebuilds: 0,
    dirtyChunkCount: 0,
    overview: false,
  };
  const release = (art) => {
    for (const cv of [art.base, ...art.waves]) cv.width = cv.height = 0;
  };
  const all = () => {
    for (let y = 0; y < model.h; y += CHUNK)
      for (let x = 0; x < model.w; x += CHUNK) dirty.add(`${x / CHUNK},${y / CHUNK}`);
  };
  const mark = (x, y) => {
    for (
      let cy = Math.floor(Math.max(0, y - HALO) / CHUNK);
      cy <= Math.floor(Math.min(model.h - 1, y + HALO) / CHUNK);
      cy++
    )
      for (
        let cx = Math.floor(Math.max(0, x - HALO) / CHUNK);
        cx <= Math.floor(Math.min(model.w - 1, x + HALO) / CHUNK);
        cx++
      )
        dirty.add(`${cx},${cy}`);
  };
  function update(next) {
    const key = JSON.stringify([
      next.seed,
      next.version,
      next.w,
      next.h,
      next.island,
      next.epoch,
      next.branch,
      next.pin,
    ]);
    const reset = identity !== key || (model && Number(next.head) < Number(model.head));
    const previous = model;
    model = next;
    buckets.clear();
    const nextPositions = new Map();
    for (const col of ["nodes", "structures", "bembe"])
      for (const [id, doc] of Object.entries(next[col])) {
        const entityKey = `${col}/${id}`;
        const positions = [doc, entityPositions.get(entityKey)].filter(Boolean);
        nextPositions.set(entityKey, { x: doc.x, y: doc.y });
        const xs = positions.map((p) => Math.floor(p.x / CHUNK)),
          ys = positions.map((p) => Math.floor(p.y / CHUNK));
        for (let y = Math.min(...ys); y <= Math.max(...ys); y++)
          for (let x = Math.min(...xs); x <= Math.max(...xs); x++) {
            const key = `${x},${y}`;
            let bucket = buckets.get(key);
            if (!bucket) buckets.set(key, (bucket = new Set()));
            bucket.add(`${col}/${id}`);
          }
      }
    entityPositions = nextPositions;
    if (reset) {
      for (const a of cache.values()) release(a);
      cache.clear();
      stats.cacheBytes = 0;
      dirty.clear();
      identity = key;
      if (overview) overview.width = overview.height = 0;
      overview = makeCanvas(next.w, next.h);
      all();
    }
    const oc = overview.getContext("2d");
    let changed = reset;
    for (let y = 0; y < next.h; y++)
      for (let x = 0; x < next.w; x++) {
        const i = y * next.w + x;
        if (
          reset ||
          next.tiles[i] !== previous.tiles[i] ||
          next.floodMask[i] !== previous.floodMask[i] ||
          next.elevation[i] !== previous.elevation[i]
        ) {
          mark(x, y);
          const c = terrainColor(next, x, y);
          oc.fillStyle = `rgb(${c.join(",")})`;
          oc.fillRect(x, y, 1, 1);
          changed = true;
        }
      }
    if (changed) revision++;
    stats.dirtyChunkCount = dirty.size;
    return { reset, changed };
  }
  function draw(ctx, rect, phase = 0) {
    if (!model) return;
    const keys = [];
    for (
      let y = Math.max(0, Math.floor(rect.y / TILE / CHUNK));
      y < Math.min(Math.ceil(model.h / CHUNK), Math.ceil((rect.y + rect.h) / TILE / CHUNK));
      y++
    )
      for (
        let x = Math.max(0, Math.floor(rect.x / TILE / CHUNK));
        x < Math.min(Math.ceil(model.w / CHUNK), Math.ceil((rect.x + rect.w) / TILE / CHUNK));
        x++
      )
        keys.push(`${x},${y}`);
    stats.overview =
      keys.length * CHUNK * CHUNK * TILE * TILE * 20 + model.w * model.h * 4 > MAX_CACHE_BYTES;
    if (stats.overview) {
      ctx.drawImage(overview, 0, 0, model.w * TILE, model.h * TILE);
      return;
    }
    const pinned = new Set(keys);
    for (const key of keys) {
      let a = cache.get(key);
      if (!a || dirty.has(key)) {
        if (a) {
          stats.cacheBytes -= a.bytes;
          release(a);
          cache.delete(key);
        }
        const [cx, cy] = key.split(",").map(Number),
          x = cx * CHUNK,
          y = cy * CHUNK,
          w = Math.min(CHUNK, model.w - x),
          h = Math.min(CHUNK, model.h - y),
          bytes = w * h * TILE * TILE * 20;
        while (stats.cacheBytes + bytes + model.w * model.h * 4 > MAX_CACHE_BYTES) {
          const victim = [...cache.keys()].find((k) => !pinned.has(k));
          if (!victim) throw new Error("raster cache bound");
          const v = cache.get(victim);
          release(v);
          stats.cacheBytes -= v.bytes;
          cache.delete(victim);
        }
        a = { ...buildTerrainArt(model, { x, y, w, h }), x: x * TILE, y: y * TILE, bytes };
        cache.set(key, a);
        stats.cacheBytes += bytes;
        stats.scratchBytes = Math.max(stats.scratchBytes, a.scratchBytes);
        stats.rebuilds++;
        dirty.delete(key);
      }
      cache.delete(key);
      cache.set(key, a);
      ctx.drawImage(a.base, a.x, a.y);
      ctx.drawImage(a.waves[phase], a.x, a.y);
    }
    stats.dirtyChunkCount = dirty.size;
  }
  return {
    update,
    draw,
    stats,
    get revision() {
      return revision;
    },
    get model() {
      return model;
    },
    get cacheBytes() {
      return stats.cacheBytes + (model ? model.w * model.h * 4 : 0);
    },
    catAt(x, y) {
      return model ? categorize(model.kinds[model.kindAt(x, y)]) : 0;
    },
    wet(x, y) {
      return model && (model.floodMask[y * model.w + x] || [0, 1, 6].includes(this.catAt(x, y)));
    },
    get flies() {
      return model
        ? model.lists[3]
            .concat(model.lists[4])
            .filter(([x, y]) => hash01(x, y, 101) < 0.5 && !model.floodMask[y * model.w + x])
        : [];
    },
    query(x0, y0, x1, y1) {
      const found = new Set();
      for (let y = Math.floor(y0 / CHUNK); y <= Math.floor(y1 / CHUNK); y++)
        for (let x = Math.floor(x0 / CHUNK); x <= Math.floor(x1 / CHUNK); x++)
          for (const key of buckets.get(`${x},${y}`) || []) found.add(key);
      return found;
    },
    get dirty() {
      return new Set(dirty);
    },
    dispose() {
      for (const a of cache.values()) release(a);
      cache.clear();
      dirty.clear();
      if (overview) overview.width = overview.height = 0;
      stats.cacheBytes = 0;
    },
  };
}
