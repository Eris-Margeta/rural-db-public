// renderer.mjs — BEMBE Canvas 2D renderer. Procedural pixel art only. See bottom of file for the API summary.
import { TILE, clamp, lerp, smooth, hash01, hashStr, makeCanvas } from "./util.mjs";
import { createChunks } from "./chunks.mjs";
import { worldFromView } from "../world/state.mjs";
import {
  drawBemba,
  drawShadow,
  getNodeSprite,
  getStructure,
  drawStructureDynamic,
  drawNodeDynamic,
  hueIdx,
  stageInfo,
} from "./sprites.mjs";
import { createSpeech } from "./speech.mjs";
import { createFx } from "./fx.mjs";
import { createChirps, chirpMod } from "./chirps.mjs";
import { createAmbient, nightness } from "./ambient.mjs";
import { createLayers } from "./layers.mjs";

export const LAYER_NAMES = [
  "records",
  "transactions",
  "receipts",
  "schema",
  "graph",
  "ledger",
  "memory",
  "snapshots",
  "branches",
  "journal",
  "integrity",
  "authority",
  "sql",
  "language",
];
const SPRITE_H = {
  nest: 14,
  hut: 30,
  granary: 32,
  shrine: 34,
  library: 34,
  workshop: 30,
  garden: 22,
  well: 24,
  bridge: 18,
  tower: 56,
  mirror: 46,
  memorial: 20,
  wonder: 48,
};
const keyOf = (col, id) => col + "/" + id;

// Committed documents are the sole source of settlement labels and HUD rows.
export function visibleTribes(view) {
  const docs = view?.docs || {},
    people = Object.values(docs.bembe || {});
  return Object.entries(docs.tribes || {})
    .sort(([a], [b]) => a.localeCompare(b))
    .flatMap(([id, tribe]) => {
      const members = people.filter((m) => m.tribe === id && m.alive && m.stage !== "bones");
      if (!members.length) return [];
      const leader = docs.bembe?.[tribe.elder];
      const nests = Object.entries(docs.structures || {})
        .filter(([, s]) => s.tribe === id && s.kind === "nest" && (s.progress ?? 100) >= 100)
        .sort(([a, x], [b, y]) => (x.built ?? 0) - (y.built ?? 0) || a.localeCompare(b));
      const nest = nests[0];
      return [
        {
          id,
          name: String(tribe.name || id),
          hue: Number.isFinite(+tribe.hue) ? ((+tribe.hue % 360) + 360) % 360 : 40,
          population: members.length,
          leader:
            leader?.alive && leader.stage !== "bones" && leader.tribe === id
              ? String(leader.name || tribe.elder)
              : "",
          settlement: nest ? { id: nest[0], x: nest[1].x, y: nest[1].y } : null,
        },
      ];
    });
}

export function focusSettlement(view, tribeId, camera) {
  const site = visibleTribes(view).find((t) => t.id === tribeId)?.settlement;
  if (!site || !camera?.panTo) return false;
  camera.panTo(site.x, site.y, false);
  return true;
}

export function drawSettlementLabels(ctx, tribes, project, bounds) {
  ctx.save();
  ctx.font = "bold 13px sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "bottom";
  for (const tribe of tribes) {
    if (!tribe.settlement) continue;
    const { x, y } = project(tribe.settlement.x + 0.5, tribe.settlement.y);
    if (x < 0 || x > bounds.width || y < 0 || y > bounds.height) continue;
    const text = `${tribe.name} · ${tribe.population}`,
      w = ctx.measureText(text).width;
    ctx.fillStyle = "rgba(12,24,30,.88)";
    ctx.fillRect(x - w / 2 - 5, y - 22, w + 10, 20);
    ctx.fillStyle = `hsl(${tribe.hue} 65% 75%)`;
    ctx.fillText(text, x, y - 5);
  }
  ctx.restore();
}

export function createRenderer(canvas, opts = {}) {
  let terr = opts.terrain || null;
  const ctx = canvas.getContext("2d", { alpha: false });
  let W_TILES = terr ? terr.w : 96,
    H_TILES = terr ? terr.h : 64;
  let WORLD_W = W_TILES * TILE,
    WORLD_H = H_TILES * TILE;
  const art = createChunks();
  let chirps = createChirps(),
    speech = createSpeech(),
    fx = createFx();
  const amb = createAmbient(),
    layersMod = createLayers();
  const mq =
    typeof matchMedia === "function" ? matchMedia("(prefers-reduced-motion: reduce)") : null;
  const S = {
    tickMs: 600,
    paused: false,
    speed: 1,
    clockSet: false,
    pending: [],
    clock: 0,
    dpr: 1,
    cssW: 800,
    cssH: 600,
    zoomWanted: 2,
    s: 2,
    cx: WORLD_W / 2,
    cy: WORLD_H / 2,
    follow: null,
    panTarget: null,
    view: null,
    viewT: 0,
    tickDur: 0.6,
    viewCount: 0,
    reduced: opts.reducedMotion ?? !!mq?.matches,
    layers: Object.fromEntries(LAYER_NAMES.map((n) => [n, false])),
    layerData: {},
    selected: null,
    hover: null,
    highlights: new Set(),
    cursor: null,
    lookTile: null,
    glitchReq: 0,
    glitchReqT: 0,
    glitchTear: 0,
    glitchSeed: 0,
    lastFrameT: 0,
    camL: 0,
    camT: 0,
  };
  const motionChange = (e) => {
    if (opts.reducedMotion == null) S.reduced = e.matches;
  };
  mq?.addEventListener?.("change", motionChange);
  const M = new Map(),
    STR = new Map(),
    NODES = new Map();
  let strList = [],
    nodeList = [],
    tribeC = {},
    tribeHue = {};
  const draw = []; // reusable draw list
  let stats = { frameMs: 0, drawn: 0, fps: 0, bembe: 0 };
  let scanPat = null,
    settlementLabels = [];

  // ---------------------------------------------------------------------------------------------- geometry
  function computeScale() {
    const z = S.zoomWanted * S.dpr;
    return z >= 1 ? Math.max(1, Math.round(z)) : z;
  }
  function resize() {
    const dpr = opts.dpr || (typeof devicePixelRatio === "number" ? devicePixelRatio : 1);
    const cw = canvas.clientWidth || canvas.width / dpr,
      ch = canvas.clientHeight || canvas.height / dpr;
    const pw = Math.max(1, Math.round(cw * dpr)),
      ph = Math.max(1, Math.round(ch * dpr));
    if (canvas.width !== pw || canvas.height !== ph) {
      canvas.width = pw;
      canvas.height = ph;
    }
    S.dpr = dpr;
    S.cssW = pw / dpr;
    S.cssH = ph / dpr;
    S.s = computeScale();
  }
  const cssPerWorld = () => S.s / S.dpr;
  const toScreenPx = (wx, wy) => ({
    x: ((wx - S.camL) * S.s) / S.dpr,
    y: ((wy - S.camT) * S.s) / S.dpr,
  });
  const toWorldPx = (sx, sy) => ({
    x: (sx * S.dpr) / S.s + S.camL,
    y: (sy * S.dpr) / S.s + S.camT,
  });
  function clampCam() {
    const vw = canvas.width / S.s,
      vh = canvas.height / S.s,
      mx = Math.min(vw / 2, 40),
      my = Math.min(vh / 2, 40);
    S.cx = clamp(S.cx, mx - vw / 2 + 0, WORLD_W - mx + vw / 2 - 0);
    S.cy = clamp(S.cy, my - vh / 2, WORLD_H - my + vh / 2);
    // keep at least ~60% of world on screen axis when zoomed out; allow slight overscroll when zoomed in
    if (vw >= WORLD_W) S.cx = WORLD_W / 2;
    else S.cx = clamp(S.cx, vw / 2 - 40, WORLD_W - vw / 2 + 40);
    if (vh >= WORLD_H) S.cy = WORLD_H / 2;
    else S.cy = clamp(S.cy, vh / 2 - 40, WORLD_H - vh / 2 + 40);
  }

  // ---------------------------------------------------------------------------------------------- positions
  function bembaPos(r, out) {
    // interpolated tile -> feet world px
    const p = r.dur > 0 ? clamp((S.clock - r.t0) / r.dur, 0, 1) : 1,
      e = lerp(p, smooth(p), 0.55);
    const tx = lerp(r.fx, r.x, e),
      ty = lerp(r.fy, r.y, e);
    out.x = (tx + 0.5) * TILE + (r.ph - 0.5) * 8;
    out.y = (ty + 0.5) * TILE + 6 + (((r.ph * 7) % 1) - 0.5) * 4;
    out.p = p;
    return out;
  }
  const _tmp = { x: 0, y: 0, p: 1 };
  function posOfId(id) {
    const r = M.get(id);
    if (!r) return null;
    const o = {};
    bembaPos(r, o);
    return o;
  }
  function structBase(s) {
    return { x: (s.x + 0.5) * TILE, y: (s.y + 1) * TILE - 1, top: (SPRITE_H[s.kind] || 24) * 0.55 };
  }
  function keyPos(key) {
    key = String(key);
    const i = key.indexOf("/");
    const col = i < 0 ? "" : key.slice(0, i),
      id = i < 0 ? key : key.slice(i + 1);
    if (col === "bembe" || !col) {
      const p = posOfId(id);
      if (p) {
        p.top = 14;
        return p;
      }
      if (col) return null;
    }
    if (col === "structures" || !col) {
      const s = STR.get(id);
      if (s) return structBase(s);
    }
    if (col === "nodes" || !col) {
      const n = NODES.get(id);
      if (n) return { x: (n.x + 0.5) * TILE, y: (n.y + 1) * TILE - 2, top: 10 };
    }
    if (col === "tribes") return tribeC[id] ? { ...tribeC[id], top: 0 } : null;
    return null;
  }
  const tribeKeyPos = (k) => {
    k = String(k);
    return keyPos(k.includes("/") ? k : "tribes/" + k);
  };
  function visible(x, y, pad = 24) {
    return (
      x > S.camL - pad &&
      x < S.camL + canvas.width / S.s + pad &&
      y > S.camT - pad &&
      y < S.camT + canvas.height / S.s + pad
    );
  }

  // ---------------------------------------------------------------------------------------------- view ingest
  function setView(view, identity = opts.identity || {}) {
    if (!view || !view.docs) return;
    const resolved = worldFromView(view, identity);
    if (terr?.head !== resolved.head || terr?.hash !== resolved.hash) effectKeys.clear();
    const transition = art.update(resolved);
    terr = resolved;
    W_TILES = terr.w;
    H_TILES = terr.h;
    WORLD_W = terr.w * TILE;
    WORLD_H = terr.h * TILE;
    if (transition.reset) {
      fx.clear();
      chirps.clear();
      speech = createSpeech();
      S.pending = [];
      M.clear();
      effectKeys.clear();
      S.glitchReq = 0;
      S.glitchReqT = 0;
    }
    const now = S.clock,
      first = !S.view;
    if (S.viewCount > 0) {
      const dt = now - S.viewT;
      if (!S.clockSet && dt > 0.2 && dt < 2) S.tickDur = S.tickDur * 0.6 + dt * 0.4;
    }
    S.viewT = now;
    S.viewCount++;
    S.view = view;
    const docs = view.docs,
      ms = docs.bembe || {};
    const seen = new Set();
    settlementLabels = visibleTribes(view);
    for (const id in ms) {
      const d = ms[id];
      seen.add(id);
      let r = M.get(id);
      if (!r) {
        r = {
          id,
          ph: hash01(hashStr(id), 1, 2),
          variant: hashStr(id) % 3,
          fx: d.x,
          fy: d.y,
          x: d.x,
          y: d.y,
          t0: now,
          dur: 0,
          doc: d,
          born: now,
        };
        M.set(id, r);
      } else if (d.x !== r.x || d.y !== r.y) {
        const o = bembaPos(r, {});
        const far = Math.hypot(d.x - r.x, d.y - r.y) > 8;
        r.fx = far ? d.x : (o.x - (r.ph - 0.5) * 8) / TILE - 0.5;
        r.fy = far ? d.y : (o.y - 6 - (((r.ph * 7) % 1) - 0.5) * 4) / TILE - 0.5;
        r.x = d.x;
        r.y = d.y;
        r.t0 = now;
        r.dur = far ? 0 : S.tickDur * 0.92;
      }
      r.doc = d;
      r.hIdx = hueIdx(docs.tribes?.[d.tribe]?.hue ?? hash01(hashStr(String(d.tribe)), 1, 1) * 360);
    }
    for (const id of M.keys()) if (!seen.has(id)) M.delete(id);
    STR.clear();
    for (const id in docs.structures || {}) STR.set(id, { id, ...docs.structures[id] });
    NODES.clear();
    for (const id in docs.nodes || {}) NODES.set(id, { id, ...docs.nodes[id] });
    strList = [...STR.values()];
    nodeList = [...NODES.values()];
    tribeHue = {};
    for (const id in docs.tribes || {}) tribeHue[id] = docs.tribes[id].hue ?? 40;
    tribeC = {};
    const acc = {};
    for (const r of M.values()) {
      const d = r.doc;
      if (!d.alive) continue;
      const a = (acc[d.tribe] ||= { x: 0, y: 0, n: 0 });
      a.x += (d.x + 0.5) * TILE;
      a.y += (d.y + 0.5) * TILE;
      a.n++;
    }
    for (const k in acc)
      tribeC[k] = { x: acc[k].x / acc[k].n, y: acc[k].y / acc[k].n, n: acc[k].n };
    amb.setFromView(docs.world?.now, true);
    speech.prune(now, view);
    if (first && M.size) {
      const c = [...M.values()][0];
      S.cx = (c.x + 0.5) * TILE;
      S.cy = (c.y + 0.5) * TILE;
    }
  }

  const tickSec = () => S.tickMs / 1000 / S.speed;
  function freeRect() {
    const h = S.layerData?.hud || {};
    return {
      x0: h.left ?? 0,
      y0: h.top ?? 0,
      x1: S.cssW - (h.right ?? 0),
      y1: S.cssH - (h.bottom ?? 0),
    };
  }
  // ---------------------------------------------------------------------------------------------- worn paths
  let pathKey = "",
    dabs = [],
    dabCv = null;
  function dabSprites() {
    if (dabCv) return dabCv;
    dabCv = [];
    const B = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
    for (let v = 0; v < 3; v++) {
      const c = makeCanvas(14, 8),
        x = c.getContext("2d");
      for (let yy = 0; yy < 8; yy++)
        for (let xx = 0; xx < 14; xx++) {
          const nx = (xx - 6.5) / 7,
            ny = (yy - 3.5) / 4,
            d = Math.sqrt(nx * nx + ny * ny);
          if (d + (hash01(xx, yy, v) - 0.5) * 0.25 > 0.85) continue;
          const edge = d > 0.55;
          if (edge && B[(xx & 3) + (yy & 3) * 4] / 16 < d - 0.4) continue;
          x.fillStyle = hash01(xx, yy, 7 + v) > 0.8 ? "#a4804e" : edge ? "#c9a672" : "#bb9660";
          x.fillRect(xx, yy, 1, 1);
        }
      dabCv.push(c);
    }
    return dabCv;
  }
  function rebuildPaths() {
    const key = art.revision + ":" + strList.map((s) => s.id + s.kind + s.x + "," + s.y).join("|");
    if (key === pathKey) return;
    pathKey = key;
    dabs = [];
    const real = strList.filter((s) => s.kind !== "bridge" && s.kind !== "garden");
    const wet = (x, y) => art.wet(Math.floor(x / TILE), Math.floor(y / TILE));
    const add = (x, y, v) => {
      if (!wet(x, y)) dabs.push({ x: Math.round(x), y: Math.round(y), v: v % 3 });
    };
    for (const s of real) {
      const bx = (s.x + 0.5) * TILE,
        by = (s.y + 1) * TILE - 1;
      add(bx - 7, by - 2, hashStr(s.id));
      add(bx + 6, by - 1, hashStr(s.id) + 1);
      add(bx, by + 1, hashStr(s.id) + 2);
    }
    const done = new Set();
    for (const a of real) {
      let best = null,
        bd = 1e9;
      for (const b of real) {
        if (a === b) continue;
        const d = Math.hypot(a.x - b.x, a.y - b.y);
        if (d < bd && d < 13) {
          bd = d;
          best = b;
        }
      }
      if (!best) continue;
      const pk = [a.id, best.id].sort().join();
      if (done.has(pk)) continue;
      done.add(pk);
      const x0 = (a.x + 0.5) * TILE,
        y0 = (a.y + 1) * TILE + 1,
        x1 = (best.x + 0.5) * TILE,
        y1 = (best.y + 1) * TILE + 1,
        n = Math.max(2, Math.floor(Math.hypot(x1 - x0, y1 - y0) / 9));
      for (let i = 1; i < n; i++) {
        const t = i / n;
        add(
          x0 + (x1 - x0) * t + (hash01(i, a.x, 3) - 0.5) * 6,
          y0 + (y1 - y0) * t + (hash01(i, a.y, 4) - 0.5) * 4,
          i,
        );
      }
    }
  }
  function drawPaths(c, x0, y0, vw, vh) {
    if (!art) return;
    rebuildPaths();
    const sp = dabSprites();
    for (const d of dabs) {
      if (d.x < x0 - 10 || d.x > x0 + vw + 10 || d.y < y0 - 10 || d.y > y0 + vh + 10) continue;
      c.drawImage(sp[d.v], d.x - 7, d.y - 4);
    }
  }
  const vx0w = () => S.camL,
    vy0w = () => S.camT;

  // ---------------------------------------------------------------------------------------------- pick
  function pick(sx, sy) {
    const w = toWorldPx(sx, sy);
    let best = null,
      bestD = 1e9;
    for (const r of M.values()) {
      const o = bembaPos(r, _tmp),
        st = stageInfo(r.doc.stage);
      const hw = r.doc.stage === "egg" ? 8 : r.doc.stage === "young" ? 9 : 11;
      const dx = w.x - o.x,
        dy = w.y - (o.y - 11);
      if (Math.abs(dx) < hw && dy > -12 && dy < 12) {
        const d = dx * dx + dy * dy;
        if (d < bestD) {
          bestD = d;
          best = { kind: "bemba", id: r.id, key: keyOf("bembe", r.id), x: r.x, y: r.y };
        }
      }
    }
    if (best) return best;
    for (const s of strList) {
      const h = SPRITE_H[s.kind] || 24,
        bx = (s.x + 0.5) * TILE,
        by = (s.y + 1) * TILE;
      const hw =
        { garden: 17, library: 17, workshop: 16, hut: 14, shrine: 13, granary: 13 }[s.kind] || 9;
      if (Math.abs(w.x - bx) < hw && w.y < by + 2 && w.y > by - h) {
        const d = Math.abs(w.y - (by - h / 2));
        if (!best || d < bestD) {
          bestD = d;
          best = { kind: "structure", id: s.id, key: keyOf("structures", s.id), x: s.x, y: s.y };
        }
      }
    }
    if (best) return best;
    for (const n of nodeList) {
      const bx = (n.x + 0.5) * TILE,
        by = (n.y + 1) * TILE;
      if (Math.abs(w.x - bx) < 8 && w.y < by && w.y > by - (n.kind === "tree" ? 22 : 12))
        return { kind: "node", id: n.id, key: keyOf("nodes", n.id), x: n.x, y: n.y };
    }
    const tx = Math.floor(w.x / TILE),
      ty = Math.floor(w.y / TILE);
    return {
      kind: "tile",
      id: tx + "," + ty,
      key: null,
      x: tx,
      y: ty,
      inside: tx >= 0 && ty >= 0 && tx < W_TILES && ty < H_TILES,
      tile:
        terr && tx >= 0 && ty >= 0 && tx < W_TILES && ty < H_TILES
          ? terr.kinds[terr.tiles[ty * W_TILES + tx]]
          : null,
    };
  }
  const normKey = (id) => {
    if (id == null) return null;
    id = String(id);
    if (id.includes("/")) return id;
    if (M.has(id)) return "bembe/" + id;
    if (STR.has(id)) return "structures/" + id;
    if (NODES.has(id)) return "nodes/" + id;
    return "bembe/" + id;
  };

  // ---------------------------------------------------------------------------------------------- frame
  function frame(dtIn) {
    const t00 = performance.now();
    let dt = dtIn == null ? (S.lastFrameT ? t00 - S.lastFrameT : 16) : dtIn;
    S.lastFrameT = t00;
    dt = dt >= 0.5 ? dt / 1000 : dt;
    dt = clamp(dt, 0, 0.1);
    const rdt = dt;
    if (S.paused) dt = 0; // paused: motion, bubbles, fx and weather timers freeze (camera stays live)
    S.clock += dt;
    speech.setLoad(S.speed);
    if (S.pending.length) {
      const keep = [];
      for (const q of S.pending) {
        if (q.due <= S.clock) {
          if (q.k === "s") speech.push([q.v], S.clock, S.view);
          else chirps.push([q.v], S.clock);
        } else keep.push(q);
      }
      S.pending = keep;
    }
    resize();
    amb.update(S.reduced ? 0 : dt);
    amb.state.t = S.clock;
    // camera
    if (S.follow) {
      const r = M.get(S.follow);
      if (r) {
        const o = bembaPos(r, _tmp);
        S.cx += (o.x - S.cx) * Math.min(1, rdt * 5);
        S.cy += (o.y - 8 - S.cy) * Math.min(1, rdt * 5);
      }
    } else if (S.panTarget) {
      S.cx += (S.panTarget.x - S.cx) * Math.min(1, rdt * 6);
      S.cy += (S.panTarget.y - S.cy) * Math.min(1, rdt * 6);
      if (Math.hypot(S.panTarget.x - S.cx, S.panTarget.y - S.cy) < 0.3) S.panTarget = null;
    }
    clampCam();
    const s = S.s;
    const shake = !S.reduced ? fx.shake(S.clock) : 0;
    S.camL =
      Math.round((S.cx - canvas.width / s / 2 + (shake ? (Math.random() - 0.5) * shake : 0)) * s) /
      s;
    S.camT =
      Math.round((S.cy - canvas.height / s / 2 + (shake ? (Math.random() - 0.5) * shake : 0)) * s) /
      s;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = "#1d4a7c";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    const vw = canvas.width / s,
      vh = canvas.height / s;
    ctx.setTransform(s, 0, 0, s, -S.camL * s, -S.camT * s);
    // terrain
    art.draw(
      ctx,
      { x: S.camL, y: S.camT, w: vw, h: vh },
      S.reduced ? 0 : Math.floor(S.clock * 2.2) % 4,
    );
    fx.drawGround(ctx, S.clock);
    drawPaths(ctx, vx0w(), vy0w(), vw, vh);
    // collect entities
    draw.length = 0;
    const nowS = S.clock;
    const stare = speech.staring(nowS),
      night = amb.night();
    const vx0 = S.camL - 40,
      vx1 = S.camL + vw + 40,
      vy0 = S.camT - 40,
      vy1 = S.camT + vh + 90;
    const spatial = art.query(vx0 / TILE - 2, vy0 / TILE - 6, vx1 / TILE + 2, vy1 / TILE + 6);
    for (const key of spatial) {
      if (!key.startsWith("nodes/")) continue;
      const n = NODES.get(key.slice(6));
      if (!n) continue;
      const y = (n.y + 1) * TILE - 2,
        x = (n.x + 0.5) * TILE;
      if (x < vx0 || x > vx1 || y < vy0 || y > vy1) continue;
      draw.push({ y, t: 0, o: n, x });
    }
    for (const key of spatial) {
      if (!key.startsWith("structures/")) continue;
      const st = STR.get(key.slice(11));
      if (!st) continue;
      const y = (st.y + 1) * TILE - 1,
        x = (st.x + 0.5) * TILE;
      if (x < vx0 - 20 || x > vx1 + 20 || y < vy0 || y > vy1 + 60) continue;
      draw.push({ y: st.kind === "garden" || st.kind === "bridge" ? y - 100 : y, t: 1, o: st, x });
    }
    let mc = 0;
    for (const key of spatial) {
      if (!key.startsWith("bembe/")) continue;
      const r = M.get(key.slice(6));
      if (!r) continue;
      bembaPos(r, _tmp);
      if (_tmp.x < vx0 || _tmp.x > vx1 || _tmp.y < vy0 || _tmp.y > vy1) continue;
      draw.push({ y: _tmp.y, t: 2, o: r, x: _tmp.x, p: _tmp.p });
      mc++;
    }
    draw.sort((a, b) => a.y - b.y);
    const lights = night > 0.08 || amb.state.wxK.storm > 0.3 ? [] : null;
    const cpw = cssPerWorld();
    const addLight = (wx, wy, r, col, a) => {
      if (lights) {
        const p = toScreenPx(wx, wy);
        lights.push({ x: p.x, y: p.y, r: r * cpw, col, a });
      }
    };
    // cursor world pos
    const cw = S.lookTile
      ? { x: (S.lookTile.x + 0.5) * TILE, y: (S.lookTile.y + 0.5) * TILE }
      : S.cursor
        ? toWorldPx(S.cursor.x, S.cursor.y)
        : null;
    // hover
    if (S.cursor && S.layers.records) {
      const h = pick(S.cursor.x, S.cursor.y);
      S.hover = h.key;
    } else S.hover = null;
    const selKey = S.selected,
      hovKey = S.hover;
    for (const it of draw) {
      if (it.t === 0) {
        const n = it.o;
        const sp = getNodeSprite(n.kind, n.amount | 0, hashStr(n.id) % 3);
        const bx = Math.round(it.x),
          by = Math.round(it.y + 0);
        if (n.kind === "tree" || n.kind === "rock" || n.kind === "bush")
          drawShadow(ctx, bx, by, n.kind === "tree" ? 8 : 6, 0.2);
        const sway =
          n.kind === "tree" && !S.reduced
            ? Math.round(
                Math.sin(S.clock * 1.2 + n.x * 1.7 + n.y) *
                  0.6 *
                  (1 + amb.state.wxK.storm * 3 + amb.state.wxK.rain),
              )
            : 0;
        ctx.drawImage(sp.cv, bx - sp.ax + sway * 0, by - sp.ay + 1);
        if (sway && n.kind === "tree") {
          /* canopy sway as 1px shear via redraw offset */
        }
        if (n.kind === "crystal" || n.kind === "spring") drawNodeDynamic(ctx, n, bx, by, S.clock);
        if (n.kind === "crystal") addLight(bx, by - 8, 26, [150, 120, 255], 0.7);
        if (selKey === "nodes/" + n.id || hovKey === "nodes/" + n.id)
          ring(ctx, bx, by, 9, selKey === "nodes/" + n.id);
      } else if (it.t === 1) {
        const st = it.o;
        const hi = hueIdx(tribeHue[st.tribe] ?? 40);
        const bx = Math.round(it.x),
          by = Math.round((st.y + 1) * TILE - 1);
        let orient = 0;
        if (st.kind === "bridge" && art)
          orient =
            (art.catAt(st.x - 1, st.y) > 1 && art.catAt(st.x - 1, st.y) !== 6) ||
            (art.catAt(st.x + 1, st.y) > 1 && art.catAt(st.x + 1, st.y) !== 6)
              ? 0
              : 1;
        const sp = getStructure(st.kind, st.level || 1, hi, st.progress ?? 100, orient);
        if (st.kind !== "garden" && st.kind !== "bridge")
          drawShadow(ctx, bx, by - 1, sp.cv.width * 0.36, 0.18);
        ctx.drawImage(sp.cv, Math.round(bx - sp.ax), by - sp.cv.height + 1);
        drawStructureDynamic(ctx, st, bx, by, S.clock, night);
        if (selKey === "structures/" + st.id || hovKey === "structures/" + st.id)
          ring(ctx, bx, by - 2, Math.min(18, sp.cv.width * 0.5), selKey === "structures/" + st.id);
        if (lights && (st.progress ?? 100) >= 100) {
          const k = st.kind;
          if (k === "shrine") addLight(bx, by - 22, 46, [150, 235, 255], 0.9);
          else if (k === "hut" || k === "library")
            addLight(bx - 4, by - 10, 30, [255, 205, 120], 0.8);
          else if (k === "workshop") addLight(bx, by - 10, 32, [255, 150, 70], 0.8);
          else if (k === "tower") {
            addLight(bx, by - 54, 24, [255, 90, 90], 0.6);
            addLight(bx, by - 20, 26, [255, 230, 190], 0.4);
          } else if (k === "memorial") addLight(bx, by - 8, 24, [255, 210, 130], 0.7);
          else if (k === "mirror") addLight(bx, by - 20, 40, [170, 150, 255], 0.55);
          else if (k === "granary" || k === "well") addLight(bx, by - 8, 18, [255, 220, 150], 0.35);
        }
      } else {
        const r = it.o,
          m = r.doc;
        const stage = m.stage || "adult";
        const bx = it.x,
          by = it.y;
        // motion/squash
        const hum0 = speech.humming(r.id, S.clock),
          chA = chirps.active(r.id, S.clock),
          chk = chA && !S.reduced ? chirpMod(chA.kind, chA.p, chA.t) : null;
        let lift = 0,
          sx = 1,
          sy = 1,
          moving = -1;
        const age = S.clock - (r.t0 + r.dur);
        if (stage === "bones") {
          drawShadow(ctx, bx, by, 7, 0.2);
        } else {
          const dist = Math.max(1, Math.hypot(r.x - r.fx, r.y - r.fy));
          if (it.p < 1 && r.dur > 0 && (r.fx !== r.x || r.fy !== r.y)) {
            const hops = Math.max(1, Math.round(dist)),
              q = (it.p * hops) % 1;
            const air = Math.sin(Math.PI * q);
            lift = air * 3.6;
            sx = 1 - 0.07 * air;
            sy = 1 + 0.11 * air;
            const sq = q < 0.14 ? (0.14 - q) / 0.14 : q > 0.9 ? (q - 0.9) / 0.1 : 0;
            sy -= 0.13 * sq;
            sx += 0.12 * sq;
            moving = it.p * hops;
          } else if (age >= 0 && age < 0.35 && r.dur > 0) {
            const a = Math.exp(-age * 12) * Math.cos(age * 28) * 0.15;
            sy = 1 - a;
            sx = 1 + a * 0.8;
          } else if (!S.reduced) {
            const hyper = m.job === "play" ? 1 : 0;
            const bt = S.clock * (hyper ? 7 : 2.1) + r.ph * 6.28;
            if (hyper) {
              const air = Math.max(0, Math.sin(bt));
              lift = air * 2.5;
              sy = 1 + 0.08 * air;
              sx = 1 - 0.05 * air;
            } else if (!stare) {
              sy = 1 + 0.03 * Math.sin(bt);
              sx = 1 - 0.02 * Math.sin(bt);
            } else {
              const sb = Math.sin(S.clock * 3.3);
              sy = 1 + 0.035 * sb;
              sx = 1 - 0.02 * sb;
            }
            if (m.job === "sleep") {
              sy = 1 + 0.04 * Math.sin(S.clock * 1.1 + r.ph * 6);
              sx = 1 - 0.02 * Math.sin(S.clock * 1.1 + r.ph * 6);
            }
            if (m.mood === "grieving" || m.job === "mourn") sy *= 0.93;
          }
          const hum = speech.humming(r.id, S.clock);
          if (hum && !S.reduced && it.p >= 1) {
            const hb = Math.sin(S.clock * 2.6);
            sy = 1 + 0.045 * hb;
            sx = 1 - 0.028 * hb;
            lift = Math.max(0, hb) * 0.8;
          }
          if (chk) {
            sx *= chk.sx;
            sy *= chk.sy;
            lift += chk.lift;
          }
          const pul = speech.pulse(r.id, S.clock);
          if (pul > 0) {
            sy += 0.07 * pul;
            sx -= 0.03 * pul;
            lift += pul * 1.5;
          }
          drawShadow(
            ctx,
            bx,
            by + 0.5,
            (stage === "young" ? 7 : stage === "egg" ? 6 : 9) - lift * 0.5,
            0.26 - lift * 0.02,
          );
        }
        if (selKey === "bembe/" + r.id || hovKey === "bembe/" + r.id)
          ring(ctx, bx, by, 12, selKey === "bembe/" + r.id);
        // look
        let look = null;
        if (stage !== "bones" && stage !== "egg") {
          if (stare) {
            if (cw) {
              const dx = cw.x - bx,
                dy = cw.y - (by - 11),
                d = Math.hypot(dx, dy) || 1;
              look = { dx: (dx / d) * 1.4, dy: (dy / d) * 1.4 };
            } else look = { dx: 0, dy: 0.2 };
          } else if (hum0) look = null;
          else if (
            speech.listeningTo(r.id, S.clock) &&
            posOfId(speech.listeningTo(r.id, S.clock))
          ) {
            const lp = posOfId(speech.listeningTo(r.id, S.clock)),
              dx = lp.x - bx,
              dy = lp.y - by,
              d = Math.hypot(dx, dy) || 1;
            look = { dx: (dx / d) * 1.2, dy: (dy / d) * 0.6 };
          } else if (cw && Math.hypot(cw.x - bx, cw.y - by) < 120) {
            const dx = cw.x - bx,
              dy = cw.y - (by - 11),
              d = Math.hypot(dx, dy) || 1;
            look = { dx: dx / d, dy: dy / d };
          } else if (it.p < 1 && (r.x !== r.fx || r.y !== r.fy)) {
            const dx = r.x - r.fx,
              dy = r.y - r.fy,
              d = Math.hypot(dx, dy) || 1;
            look = { dx: dx / d, dy: (dy / d) * 0.5 };
          } else {
            const g = Math.floor(S.clock * 0.4 + r.ph * 20);
            const a = hash01(g, hashStr(r.id), 3) * 6.28;
            if (hash01(g, hashStr(r.id), 4) > 0.55)
              look = { dx: Math.cos(a), dy: Math.sin(a) * 0.4 };
          }
        }
        drawBemba(ctx, {
          halfClose: !!hum0,
          eyes: chk?.eyes || null,
          wide: !!chk?.wide,
          up: !!chk?.up,
          mouthOpen: !!chk?.mouth,
          x: Math.round((bx + (chk ? chk.dx : 0)) * s) / s,
          y: Math.round(by * s) / s,
          m,
          t: S.clock,
          ph: r.ph,
          variant: r.variant,
          sx,
          sy,
          lift,
          hIdx: r.hIdx ?? 3,
          moving,
          look,
          stare: stare && stage !== "young",
          pulse: speech.pulse(r.id, S.clock),
          carry: m.carry || "",
          talking: speech.talking(r.id, S.clock),
          reduced: S.reduced,
        });
        if (chA) chirps.drawGlyph(ctx, chA.kind, chA.p, bx, by - 31 - lift);
        // open-petition mark
        if (stage !== "bones" && openPet.has(r.id)) {
          const bob = Math.sin(S.clock * 3 + r.ph * 5) * 1.2;
          ctx.fillStyle = "#e8a31a";
          star4px(ctx, Math.round(bx), Math.round(by - 34 + bob));
        }
        if (lights && (m.job === "pray" || m.job === "sing"))
          addLight(bx, by - 10, 18, [255, 235, 160], 0.5);
      }
    }
    stats.drawn = draw.length;
    stats.bembe = mc;
    Object.assign(stats, art.stats, {
      cacheBytes: art.cacheBytes,
      presentedHead: terr?.head,
      presentedTick: terr?.tick,
      presentedIdentity: terr?.identity,
    });
    // fx / speech lines / layers (world)
    const fxEnv = {
      visible,
      pos: posOfId,
      reduced: S.reduced,
      onChorus: (d) => speech.chorusMoment(S.clock, d),
    };
    fx.draw(ctx, S.clock, fxEnv);
    speech.drawWorld(ctx, S.clock, {
      pos: posOfId,
      hueOf: (id) => tribeHue[M.get(id)?.doc?.tribe] ?? 50,
    });
    const env = layerEnv();
    layersMod.drawWorld(ctx, env);
    if (night > 0.08)
      amb.drawWorldOver(ctx, {
        rect: { x0: S.camL, y0: S.camT, x1: S.camL + vw, y1: S.camT + vh },
        flies: art?.flies,
      });
    // screen-space
    ctx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
    ctx.imageSmoothingEnabled = false;
    const ed = { w: S.cssW, h: S.cssH, reduced: S.reduced, px: S.camL * cpw };
    amb.drawLighting(ctx, ed, lights);
    amb.drawStars(ctx, ed);
    amb.drawWeather(ctx, ed);
    // Labels stay legible in CSS pixels, above weather and lighting.
    ctx.save();
    ctx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
    drawSettlementLabels(ctx, settlementLabels, camera.worldToScreen, {
      width: S.cssW,
      height: S.cssH,
    });
    ctx.restore();
    // vignette
    {
      const g = ctx.createRadialGradient(
        S.cssW / 2,
        S.cssH / 2,
        Math.min(S.cssW, S.cssH) * 0.45,
        S.cssW / 2,
        S.cssH / 2,
        Math.max(S.cssW, S.cssH) * 0.8,
      );
      g.addColorStop(0, "rgba(10,20,40,0)");
      g.addColorStop(1, "rgba(10,20,40,.28)");
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, S.cssW, S.cssH);
    }
    const fl = S.reduced ? null : fx.flash(S.clock);
    if (fl) {
      ctx.fillStyle = `rgba(${fl[0]},${fl[1]},${fl[2]},${fl[3]})`;
      ctx.fillRect(0, 0, S.cssW, S.cssH);
    }
    speech.drawScreen(ctx, S.clock, {
      pos: posOfId,
      toScreen: toScreenPx,
      view: { w: S.cssW, h: S.cssH },
      rect: freeRect(),
      center: { x: S.cssW / 2, y: S.cssH / 2 },
    });
    layersMod.drawScreen(ctx, env);
    glitchPass(dt);
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    const ms = performance.now() - t00;
    stats.frameMs = stats.frameMs * 0.9 + ms * 0.1;
    stats.fps = stats.fps * 0.9 + (dt > 0 ? 1 / dt : 60) * 0.1;
    speech.prune(S.clock, S.view);
  }
  let openPet = new Set();
  function refreshPetitions() {
    openPet = new Set();
    for (const p of Object.values(S.view?.docs?.petitions || {}))
      if (p.status === "open") openPet.add(p.from);
  }
  const _setView = setView; // refresh derived sets after each view
  function ring(c, x, y, r, sel) {
    const pu = sel ? 0.5 + 0.5 * Math.sin(S.clock * 5) : 0;
    c.strokeStyle = sel ? `rgba(255,255,255,${0.8 + pu * 0.2})` : "rgba(255,255,255,.55)";
    c.lineWidth = 1;
    c.beginPath();
    c.ellipse(x, y, r + pu * 1.5, (r + pu * 1.5) * 0.42, 0, 0, 6.2832);
    c.stroke();
    if (sel) {
      c.fillStyle = "#fff";
      c.fillRect(Math.round(x) - 1, Math.round(y - 38 - pu * 2), 3, 1);
      c.fillRect(Math.round(x), Math.round(y - 37 - pu * 2), 1, 2);
    }
  }
  function star4px(c, x, y) {
    c.fillRect(x, y - 3, 1, 7);
    c.fillRect(x - 3, y, 7, 1);
    c.fillStyle = "#fff6c0";
    c.fillRect(x - 1, y - 1, 3, 3);
    c.fillStyle = "#e8a31a";
    c.fillRect(x - 2, y - 2, 1, 1);
    c.fillRect(x + 2, y - 2, 1, 1);
    c.fillRect(x - 2, y + 2, 1, 1);
    c.fillRect(x + 2, y + 2, 1, 1);
  }

  // trust glitch / desaturation (post pass on the device-pixel canvas)
  function glitchPass(dt) {
    const trust = S.view?.docs?.world?.now?.trust ?? 100;
    const base = clamp((15 - trust) / 115, 0, 1);
    const boost = S.reduced
      ? 0
      : Math.max(fx.glitch(S.clock), S.glitchReqT > S.clock ? S.glitchReq : 0);
    const I = clamp(Math.max(base, boost), 0, 1);
    if (I <= 0.001) return;
    const W = canvas.width,
      H = canvas.height;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    if (base > 0.01) {
      ctx.save();
      ctx.globalCompositeOperation = "saturation";
      ctx.fillStyle = "rgb(128,128,128)";
      ctx.globalAlpha = 0.65 * base;
      ctx.fillRect(0, 0, W, H);
      ctx.restore();
    }
    if (S.reduced) return;
    if (!scanPat) {
      const p = makeCanvas(1, 4),
        pc = p.getContext("2d");
      pc.fillStyle = "rgba(0,0,0,.35)";
      pc.fillRect(0, 0, 1, 1);
      scanPat = ctx.createPattern(p, "repeat");
    }
    ctx.save();
    ctx.globalAlpha = 0.5 * I;
    ctx.fillStyle = scanPat;
    ctx.fillRect(0, 0, W, H);
    ctx.restore();
    // tear events: probabilistic bursts, hold 110ms
    S.glitchTear -= dt;
    if (S.glitchTear <= 0) {
      if (Math.random() < dt * (0.25 + 5 * I) || boost > 0.05) {
        S.glitchTear = 0.06 + Math.random() * 0.1;
        S.glitchSeed = (Math.random() * 1e6) | 0;
      } else S.glitchTear = 0;
    }
    if (S.glitchTear > 0) {
      const n = 2 + Math.floor(I * 7),
        dpr = S.dpr;
      for (let i = 0; i < n; i++) {
        const sy = Math.floor(hash01(S.glitchSeed, i, 1) * H),
          h = Math.max(2, Math.floor((4 + hash01(S.glitchSeed, i, 2) * 40 * (0.4 + I)) * dpr)),
          dx = Math.round((hash01(S.glitchSeed, i, 3) - 0.5) * (30 + 120 * I) * dpr);
        if (sy + h > H) continue;
        ctx.drawImage(canvas, 0, sy, W, h, dx, sy, W, h);
        ctx.fillStyle = "rgba(255,0,80,.22)";
        ctx.fillRect(Math.max(0, dx), sy, Math.min(W, 6 * dpr), h);
        ctx.fillStyle = "rgba(0,255,220,.2)";
        ctx.fillRect(Math.max(0, W - 6 * dpr + dx), sy, 6 * dpr, h);
      }
      if (I > 0.35) {
        ctx.save();
        ctx.globalAlpha = 0.28 * I;
        ctx.drawImage(canvas, -3 * dpr, 0);
        ctx.globalCompositeOperation = "screen";
        ctx.fillStyle = "rgba(255,0,60,.12)";
        ctx.fillRect(0, 0, W, H);
        ctx.restore();
      }
    }
  }

  // layer env (persistent object)
  const lenv = {
    toScreen: toScreenPx,
    visible,
    keyPos,
    tribeKeyPos,
    pos: (k) => keyPos(k),
    requestGlitch: (i, d) => {
      S.glitchReq = i;
      S.glitchReqT = S.clock + d;
    },
    view_: { w: 0, h: 0 },
  };
  function layerEnv() {
    lenv.layers = S.layers;
    lenv.view = S.view;
    lenv.data = S.layerData;
    lenv.t = S.clock;
    lenv.now = S.clock;
    lenv.hover = S.hover;
    lenv.selected = S.selected;
    lenv.highlights = S.highlights;
    lenv.reduced = S.reduced;
    lenv.view_.w = S.cssW;
    lenv.view_.h = S.cssH;
    lenv.worldCenter = toScreenPx(WORLD_W / 2, WORLD_H / 2);
    lenv.zoom = cssPerWorld();
    return lenv;
  }

  // ---------------------------------------------------------------------------------------------- public API
  const camera = {
    pan(dx, dy) {
      S.follow = null;
      S.panTarget = null;
      S.cx -= (dx * S.dpr) / S.s;
      S.cy -= (dy * S.dpr) / S.s;
      clampCam();
    },
    panTo(tx, ty, smooth = true) {
      S.follow = null;
      const p = { x: (tx + 0.5) * TILE, y: (ty + 0.5) * TILE };
      if (smooth) S.panTarget = p;
      else {
        S.cx = p.x;
        S.cy = p.y;
        S.panTarget = null;
      }
    },
    get zoom() {
      return S.s / S.dpr;
    },
    set zoom(z) {
      S.zoomWanted = clamp(z, 0.25, 8);
      S.s = computeScale();
    },
    zoomBy(f, sx = S.cssW / 2, sy = S.cssH / 2) {
      const before = toWorldPx(sx, sy);
      S.zoomWanted = clamp(S.zoomWanted * f, 0.25, 8);
      const was = S.s;
      S.s = computeScale();
      if (S.s === was && Math.abs(f - 1) > 0.01) {
        S.zoomWanted = clamp(S.zoomWanted * (f > 1 ? 1.2 : 1 / 1.2), 0.25, 8);
        S.s = computeScale();
      }
      S.camL = S.cx - canvas.width / S.s / 2;
      S.camT = S.cy - canvas.height / S.s / 2;
      const after = toWorldPx(sx, sy);
      S.cx += before.x - after.x;
      S.cy += before.y - after.y;
      clampCam();
    },
    follow(id) {
      S.follow = id == null ? null : String(id).replace(/^bembe\//, "");
      S.panTarget = null;
    },
    get following() {
      return S.follow;
    },
    fit() {
      S.zoomWanted = Math.min(S.cssW / WORLD_W, S.cssH / WORLD_H);
      S.s = computeScale();
      S.cx = WORLD_W / 2;
      S.cy = WORLD_H / 2;
      S.follow = null;
    },
    // tile coords (floats, tile centre = +0.5) <-> css px
    worldToScreen(tx, ty) {
      return toScreenPx(tx * TILE, ty * TILE);
    },
    screenToWorld(sx, sy) {
      const w = toWorldPx(sx, sy);
      return { x: w.x / TILE, y: w.y / TILE };
    },
    worldPxToScreen: toScreenPx,
    screenToWorldPx: toWorldPx,
  };
  let inputDisposer = null;
  const effectKeys = new Set();
  function freshEffects(kind, list) {
    return (list || []).filter((e) => {
      const key = JSON.stringify([terr?.identity, kind, e]);
      if (effectKeys.has(key)) return false;
      effectKeys.add(key);
      return true;
    });
  }
  const api = {
    dispose() {
      api.stop?.();
      inputDisposer?.();
      mq?.removeEventListener?.("change", motionChange);
      art.dispose();
      fx.clear();
      chirps.clear();
    },
    setView(v, identity) {
      _setView(v, identity);
      refreshPetitions();
    },
    pushSpeech(list) {
      for (const sp of freshEffects("speech", list)) {
        const d = (+sp.at || 0) * tickSec();
        if (d > 0.001) S.pending.push({ k: "s", v: sp, due: S.clock + d });
        else speech.push([sp], S.clock, S.view);
      }
    },
    pushChirps(list) {
      for (const c of freshEffects("chirps", list)) {
        const d = (+c.at || 0) * tickSec();
        if (d > 0.001) S.pending.push({ k: "c", v: c, due: S.clock + d });
        else chirps.push([c], S.clock);
      }
    },
    // setClock({tickMs, paused, speed}) — SPEC §8.3. paused freezes all sim timers; speed scales interpolation + bubble lifetimes.
    setClock(c = {}) {
      if (c.tickMs != null) S.tickMs = Math.max(30, +c.tickMs);
      if (c.speed != null) S.speed = Math.max(0.1, +c.speed);
      if (c.paused != null) S.paused = !!c.paused;
      S.clockSet = true;
      S.tickDur = tickSec();
    },
    get clockState() {
      return { tickMs: S.tickMs, paused: S.paused, speed: S.speed };
    },
    pushFx(list) {
      list = freshEffects("fx", list);
      fx.push(list, S.clock, { onChorus: (d) => speech.chorusMoment(S.clock, d) });
      for (const f of list || [])
        if (f.kind === "glitch") (S.glitchReq = 0.8), (S.glitchReqT = S.clock + 0.9);
    },
    setLayers(o) {
      for (const k in o) if (k in S.layers) S.layers[k] = !!o[k];
    },
    getLayers() {
      return { ...S.layers };
    },
    setLayerData(d) {
      S.layerData = d || {};
    },
    setSelection(id) {
      S.selected = normKey(id);
    },
    setHighlights(ids) {
      S.highlights = new Set(ids || []);
    },
    setTimeOfDay(t) {
      amb.setTimeOfDay(t);
      if (t == null && S.view) amb.setFromView(S.view.docs.world?.now, false);
    },
    setWeather(w) {
      amb.setWeather(w);
      if (w == null && S.view) amb.setFromView(S.view.docs.world?.now, false);
    },
    setCursor(sx, sy) {
      S.cursor = sx == null ? null : { x: sx, y: sy };
    },
    lookAtTile(tx, ty) {
      S.lookTile = tx == null ? null : { x: tx, y: ty };
    },
    setReducedMotion(b) {
      S.reduced = !!b;
    },
    chorusMoment(sec = 3) {
      speech.chorusMoment(S.clock, sec);
    },
    frame,
    pick,
    camera,
    resize,
    get stats() {
      return stats;
    },
    get reducedMotion() {
      return S.reduced;
    },
    get hover() {
      return S.hover;
    },
    get timeOfDay() {
      return amb.state.tod;
    },
    get world() {
      return { w: W_TILES, h: H_TILES, tile: TILE };
    },
    start() {
      let last = performance.now();
      let on = true;
      const loop = (n) => {
        if (!on) return;
        frame(n - last);
        last = n;
        requestAnimationFrame(loop);
      };
      requestAnimationFrame(loop);
      api.stop = () => {
        on = false;
      };
    },
    bindInput(el = canvas) {
      inputDisposer?.(); // optional convenience: drag to pan, wheel to zoom, cursor tracking
      let drag = null,
        moved = 0;
      const rel = (e) => {
        const r = el.getBoundingClientRect();
        return [e.clientX - r.left, e.clientY - r.top];
      };
      const down = (e) => {
        drag = rel(e);
        moved = 0;
        el.setPointerCapture?.(e.pointerId);
      };
      const move = (e) => {
        const [x, y] = rel(e);
        api.setCursor(x, y);
        if (drag) {
          camera.pan(x - drag[0], y - drag[1]);
          moved += Math.abs(x - drag[0]) + Math.abs(y - drag[1]);
          drag = [x, y];
        }
      };
      const up = (e) => {
        if (drag && moved < 4)
          el.dispatchEvent(new CustomEvent("bembe-pick", { detail: pick(...rel(e)) }));
        drag = null;
      };
      const leave = () => api.setCursor(null);
      const wheel = (e) => {
        e.preventDefault();
        const [x, y] = rel(e);
        camera.zoomBy(e.deltaY < 0 ? 1.18 : 1 / 1.18, x, y);
      };
      el.addEventListener("pointerdown", down);
      el.addEventListener("pointermove", move);
      el.addEventListener("pointerup", up);
      el.addEventListener("pointerleave", leave);
      el.addEventListener("wheel", wheel, { passive: false });
      inputDisposer = () => {
        el.removeEventListener("pointerdown", down);
        el.removeEventListener("pointermove", move);
        el.removeEventListener("pointerup", up);
        el.removeEventListener("pointerleave", leave);
        el.removeEventListener("wheel", wheel);
        inputDisposer = null;
      };
      return inputDisposer;
    },
  };
  resize();
  camera.fit();
  S.zoomWanted = 4;
  S.s = computeScale();
  return api;
}
/* API SUMMARY
createRenderer(canvas, {terrain, reducedMotion?, dpr?}) -> r
 r.setView(view, identity?)  r.pushSpeech(Speech[])  r.pushFx(Fx[])  r.setLayers({name:bool})  r.setLayerData(data)  r.setSelection(id)  r.setHighlights(ids)
 r.setTimeOfDay(0..1|null)  r.setWeather('clear'|'rain'|'storm'|'drought'|null)  (both also follow view.docs.world.now unless overridden)
 r.frame(dt)  r.pick(sx,sy) -> {kind:'bemba'|'structure'|'node'|'tile', id, key, x, y}   r.setCursor(sx,sy|null)  r.lookAtTile(tx,ty|null)
 r.camera: pan(dxCss,dyCss) panTo(tx,ty) zoom (get/set) zoomBy(f,sx,sy) follow(id|null) fit() worldToScreen(tx,ty) screenToWorld(sx,sy)
 r.bindInput(el) r.dispose() r.start() r.chorusMoment(sec) r.stats r.hover
*/
