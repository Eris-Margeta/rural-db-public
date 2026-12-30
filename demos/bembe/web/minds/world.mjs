// World physics, stored in schema-compatible cells and TTL memory. No private simulation state.
import { DAY, clamp } from "./data.mjs";
import { hashStr } from "./rng.mjs";
import { conceptFromKey } from "./lang.mjs";
import { params, val } from "./params.mjs";
import { cue, faithEvent, leaves } from "./concepts.mjs";
import { killNow } from "./life.mjs";
import { depth, medium, tally, nodeStock } from "./economy.mjs";
import { worldFromView } from "../world/state.mjs";

const SINE = [0, 383, 707, 924, 1000, 924, 707, 383, 0, -383, -707, -924, -1000, -924, -707, -383];
const disk = (o, x, y, r) => (o.x - x) ** 2 + (o.y - y) ** 2 <= r * r;
const low = (C, o) => C.T.low(o.x, o.y);
export function terrainStep(C) {
  // Only map metadata and terrain overrides affect the resolver. Most ticks
  // change stock or balances, so the existing cells can be read directly.
  let cells = C.view.cells;
  for (const key of Object.keys(C.cd)) {
    if (!key.startsWith("terra:") && !key.startsWith("map:")) continue;
    if (cells === C.view.cells) cells = { ...cells };
    cells[key] = C.cell(key);
  }
  C.T = worldFromView({
    ...C.view,
    cells,
    memory: [...C.mem.values()],
    docs: {
      ...C.docs,
      world: { ...C.docs.world, now: { ...C.get("world", "now"), tick: C.tick } },
    },
  });
  C.walk = (x, y) => C.T.walkable(x, y) || C.bridgeTiles.has(C.tkey(x, y));
  for (const id of C.nIds)
    if (C.cell("exposed:" + id))
      Object.defineProperty(C.mod("nodes", id), "depth", {
        value: 0,
        enumerable: false,
        configurable: true,
      });
}
function loss(C, t, r, divisor) {
  const n = Math.floor(C.cell(r + ":" + t) / divisor);
  if (n && C.room(3)) {
    C.add(r + ":" + t, -n);
    tally(C, r, "Lost", n);
  }
}
function damage(C, id, n) {
  if (!n || !C.room(3)) return;
  const s = C.get("structures", id),
    key = "damage:" + id;
  const before = C.cell(key),
    after = Math.min(100, before + n);
  C.add(key, after - before);
  C.mod("structures", id).progress = Math.max(0, s.progress - n);
}
export function disaster(C, kind, x, y, r = 8, days = 2) {
  if (!["flood", "drought", "quake", "blight"].includes(kind)) throw new Error("unknown disaster");
  r = clamp(r | 0, 1, 12);
  days = clamp(days | 0, 1, 5);
  if (kind === "flood") {
    if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= C.T.w || y >= C.T.h)
      throw new Error("invalid flood centre");
    // Reserve and enqueue the footprint before any damage or random draws.
    if (!C.room(1)) return false;
    C.remember(`flood:${x}:${y}:${r}`, 1, days * DAY);
  }
  const q = {
    flood: "water_rise",
    drought: "long_dry",
    quake: "ground_shake",
    blight: "crop_fail",
  }[kind];
  if (kind === "drought") {
    C.remember("disaster:drought", 1, days * DAY);
    C.mod("world", "now").weather = "drought";
  }
  for (const id of C.nIds) {
    const n = C.get("nodes", id);
    if (!n || !disk(n, x, y, r) || !C.room(4)) continue;
    if ((kind === "flood" && low(C, n)) || (kind === "blight" && n.kind === "bush")) {
      const amount = kind === "blight" ? 0 : Math.ceil(n.amount / 2),
        before = nodeStock(n);
      const nw = C.mod("nodes", id);
      nw.amount = amount;
      const after = nodeStock(nw);
      for (const resource of Object.keys(before))
        tally(C, resource, "Lost", before[resource] - (after[resource] || 0));
      if (kind === "blight") C.remember("blight:" + id, 1, 2 * DAY);
    }
    if (kind === "quake" && medium(n) === "under" && depth(C, n, id) === 1) {
      if (!C.cell("exposed:" + id)) C.add("exposed:" + id, 1);
      Object.defineProperty(C.mod("nodes", id), "depth", {
        value: 0,
        enumerable: false,
        configurable: true,
      });
    }
  }
  for (const id of C.sIds) {
    const s = C.get("structures", id);
    if (!s || !disk(s, x, y, r)) continue;
    if (kind === "flood" && low(C, s)) damage(C, id, 30);
    if (kind === "quake") damage(C, id, Math.floor((60 * (r - Math.hypot(s.x - x, s.y - y))) / r));
  }
  for (const t of C.tIds) {
    const hub = C.hubs.get(t);
    if (hub && disk(hub, x, y, r)) {
      if (kind === "flood") for (const resource of ["food", "fish"]) loss(C, t, resource, 4);
      if (kind === "blight") loss(C, t, "food", 10);
    }
    const members = (C.members.get(t) || []).filter(
      (id) => kind === "drought" || disk(C.get("bembe", id), x, y, r),
    );
    if (!members.length) continue;
    const knows = Object.keys(C.docs.words || {}).some(
      (k) =>
        (t === C.firstTribe ? !k.includes(".") : k.endsWith("." + t)) &&
        leaves(conceptFromKey(t === C.firstTribe ? k : k.slice(0, -t.length - 1))).includes(
          "sky_act",
        ),
    );
    if (knows && C.rng.int(200) < (C.get("tribes", t).beliefs.god || 0) + 100)
      faithEvent(C, t, { c: 1 });
    else cue(C, t, "unmet", 3);
    for (const id of members) {
      const m = C.get("bembe", id);
      if (kind !== "drought") cue(C, t, q, 1, id);
      if (kind === "flood") C.mod("bembe", id).fear = clamp(m.fear + 20, 0, 100);
      if (
        C.room(25) &&
        ((kind === "flood" && C.rng.int(1000) < 20) ||
          (kind === "quake" && disk(m, x, y, r / 2) && C.rng.int(1000) < 30))
      )
        killNow(C, id, kind);
    }
  }
  if (C.room(2)) C.chron("disaster", [], kind + " touched the island.");
}
export function worldStep(C) {
  terrainStep(C);
  if (C.tick % DAY === 0 && !C.has("god:weather")) {
    const P = params(C.seed),
      amp = val(P, "season_amp"),
      phase = Math.floor(((C.tick % (8 * DAY)) * 16) / (8 * DAY));
    const coeff = [
      500 + Math.floor((5 * val(P, "rain_freq")) / 2),
      500 + 6 * val(P, "drought_freq"),
      1000,
      500 + Math.floor(amp / 2),
    ];
    const seasons = [SINE[phase], -SINE[phase], 0, SINE[(phase + 4) % 16]];
    for (const [i, kind] of ["flood", "drought", "quake", "blight"].entries()) {
      const p = Math.floor(
        (val(P, "disaster_rate") * coeff[i] * (1000 + Math.floor((amp * seasons[i]) / 1000))) /
          1000000,
      );
      if (C.rng.int(1000) >= p) continue;
      const candidates = [];
      for (let y = 0; y < C.T.h; y += 4)
        for (let x = 0; x < C.T.w; x += 4) {
          const k = C.T.kindAt(x, y),
            o = { x, y };
          if (
            kind === "drought" ||
            (kind === "flood" && low(C, o)) ||
            (kind === "quake" && [5, 6, 7].includes(k)) ||
            (kind === "blight" &&
              C.nIds.some((id) => {
                const n = C.get("nodes", id);
                return n?.kind === "bush" && disk(n, x, y, 2);
              }))
          ) {
            candidates.push(o);
            if (kind === "flood" && [2, 8, 9].includes(k)) candidates.push(o);
          }
        }
      if (candidates.length) {
        const o = candidates[C.rng.int(candidates.length)];
        disaster(
          C,
          kind,
          o.x,
          o.y,
          kind === "blight" ? 8 : 4 + C.rng.int(6),
          kind === "drought" ? 2 + C.rng.int(4) : 2,
        );
      }
      break;
    }
  }
  const dry = C.mem.get("disaster:drought");
  if (dry && !C.has("god:weather"))
    C.mod("world", "now").weather = dry.expires > C.tick ? "drought" : "clear";
  if (C.tick % DAY === 0 && C.has("god:drought"))
    for (const t of C.tIds) {
      if (
        Object.values(C.docs.petitions || {}).some(
          (p) => p.tribe === t && p.kind === "need" && p.status === "open",
        )
      )
        faithEvent(C, t, { c: 1 });
    }
  // Cues do not edit structures. Read their current positions once for this pass.
  const wonders = [];
  for (const s of C.sIds) {
    const o = C.get("structures", s);
    if (o?.kind === "wonder") wonders.push(o);
  }
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    if (!m?.alive || (C.tick + hashStr(id)) & 7) continue;
    if (C.get("world", "now").weather === "drought") cue(C, m.tribe, "long_dry", 1, id);
    if (wonders.some((o) => disk(m, o.x, o.y, 8))) cue(C, m.tribe, "mystery", 1, id);
  }
}
