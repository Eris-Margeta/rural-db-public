// Per-tick context: indexes over the View, copy-on-write document edits (diffed into patch items), item/memory/cell helpers.
import { makeRng } from "./rng.mjs";
import { worldFromView } from "../world/state.mjs";
import { MAX_ITEMS } from "./data.mjs";
import { phono } from "./lang.mjs";

const strip = (s) => {
  s = String(s);
  const i = s.indexOf("/");
  return i < 0 ? s : s.slice(i + 1);
};
const ids = (o) => (o ? Object.keys(o).sort() : []);

function clone(d) {
  const o = {};
  for (const k in d) {
    const v = d[k];
    o[k] = Array.isArray(v) ? v.slice() : v && typeof v === "object" ? { ...v } : v;
  }
  return o;
}

export function makeCtx(view, inbox, maxItems) {
  const docs = view.docs || {};
  const now0 = docs.world.now;
  const tick = (now0.tick | 0) + 1;
  const C = {
    view,
    docs,
    now0,
    tick,
    inbox: inbox || [],
    max: Math.min(MAX_ITEMS, maxItems || MAX_ITEMS),
    rng: makeRng(now0.rng || now0.seed || "1"),
    seed: String(now0.seed),
    T: worldFromView(view),
    out: [],
    wk: new Map(),
    created: new Map(),
    deleted: new Set(),
    cd: {},
    speech: [],
    fx: [],
    chronN: 0,
    wordUse: new Map(),
    pendingLinks: new Set(),
    remembered: new Set(),
    shouts: 0,
    speechN: 0,
  };
  const tkey = (x, y) => y * C.T.w + x;
  // The working set owns edits and their iteration order. All living agents
  // are copied before the simulation starts, so keep an ID index of those
  // same objects for hot reads. No reference survives the tick.
  const agents = new Map();
  const cur = (col, id) => {
    if (col === "bembe") {
      const current = agents.get(id);
      if (current) return current;
    }
    const k = col + "/" + id;
    return (
      C.wk.get(k) ||
      C.created.get(k) ||
      (C.deleted.has(k) ? null : col === "world" ? docs.world?.[id] : docs[col]?.[id])
    );
  };
  C.get = (col, id) => {
    const d = cur(col, id);
    if (col === "tribes" && d && !Object.hasOwn(d, "inv"))
      Object.defineProperty(d, "inv", {
        configurable: true,
        get: () =>
          (d.tech || []).filter((k) => k.startsWith("inv:")).map((k) => JSON.parse(k.slice(4))),
      });
    return d;
  };
  C.mod = (col, id) => {
    if (col === "bembe") {
      const current = agents.get(id);
      if (current) return current;
    }
    const k = col + "/" + id;
    let w = C.wk.get(k);
    if (w) return w;
    const c = C.created.get(k);
    if (c) return c;
    if (C.deleted.has(k)) return null;
    const b = col === "world" ? docs.world?.[id] : docs[col]?.[id];
    if (!b) return null;
    w = clone(b);
    C.wk.set(k, w);
    if (col === "bembe") agents.set(String(id), w);
    return w;
  };
  C.put = (col, id, body) => {
    C.created.set(col + "/" + id, body);
    return body;
  };
  C.del = (col, id) => {
    const k = col + "/" + id;
    C.created.delete(k);
    C.wk.delete(k);
    if (col === "bembe") agents.delete(String(id));
    C.deleted.add(k);
  };
  C.load = () => C.out.length + C.wk.size + C.created.size + C.deleted.size;
  C.room = (n = 40) => C.load() + n < C.max;

  // cells
  const cells = view.cells || {};
  C.cell = (n) => (Number(cells[n]) || 0) + (C.cd[n] || 0);
  C.add = (n, d) => {
    d = Math.trunc(d);
    if (!d) return;
    C.out.push({ kind: "add", cell: n, delta: String(d) });
    C.cd[n] = (C.cd[n] || 0) + d;
  };
  C.transfer = (from, to, amt) => {
    amt = Math.trunc(amt);
    if (amt <= 0 || C.cell(from) < amt) return false;
    C.out.push({ kind: "transfer", from, to, amount: String(amt) });
    C.cd[from] = (C.cd[from] || 0) - amt;
    C.cd[to] = (C.cd[to] || 0) + amt;
    return true;
  };

  // memory
  C.mem = new Map();
  for (const m of view.memory || []) if (m.expires > now0.tick) C.mem.set(m.key, m);
  C.remember = (key, value, ttl) => {
    value = typeof value === "number" ? Math.trunc(value) : typeof value === "boolean" ? +value : 1;
    C.out.push({ kind: "remember", key, value, ttl });
    C.mem.set(key, { key, value, expires: tick + ttl });
  };
  C.has = (key) => C.mem.has(key);
  C.fresh = (key, min) => {
    const m = C.mem.get(key);
    return m && m.expires - tick > min;
  };

  // links
  C.linkSet = new Set();
  C.friends = new Map();
  C.follows = new Map();
  C.builtBy = new Map();
  C.kinOut = new Map();
  let tradeSet = new Set();
  for (const l of view.links || []) {
    C.linkSet.add(l.rel + "|" + l.from + "|" + l.to);
    const a = strip(l.from),
      b = strip(l.to);
    if (l.rel === "friend") {
      let s = C.friends.get(a);
      if (!s) C.friends.set(a, (s = new Set()));
      s.add(b);
    } else if (l.rel === "follows") C.follows.set(a, b);
    else if (l.rel === "built") C.builtBy.set(b, (C.builtBy.get(b) || 0) + 1);
    else if (l.rel === "trade") tradeSet.add(a + ">" + b);
  }
  C.trades = tradeSet;
  C.link = (rel, from, to) => {
    const k = rel + "|" + from + "|" + to;
    if (C.linkSet.has(k)) return;
    C.linkSet.add(k);
    C.out.push({ kind: "link", rel, from, to });
  };
  C.unlink = (rel, from, to) => {
    const k = rel + "|" + from + "|" + to;
    if (!C.linkSet.has(k)) return;
    C.linkSet.delete(k);
    C.out.push({ kind: "unlink", rel, from, to });
  };

  // chronicle / fx / unique ids
  C.chron = (kind, actors, text) => {
    const id = String(tick * 100 + Math.min(99, C.chronN++));
    C.put("chronicle", id, { tick, kind, actors: actors || [], text });
  };
  C.fxAdd = (kind, x, y, extra) => {
    if (C.fx.length < 60) C.fx.push({ kind, x, y, ...extra });
  };
  C.chirps = [];
  C.chirped = new Set();
  C.chirp = (id, kind, at) => {
    if (C.chirps.length >= 24 || C.chirped.has(id)) return;
    C.chirped.add(id);
    C.chirps.push({ id, kind, at: at === undefined ? Math.round(C.rng.f() * 150) / 100 : at });
  };
  C.idN = 0;
  C.newId = (p) => `${p}${tick}_${++C.idN}`;

  // ---- indexes ----
  const bemba = docs.bembe || {};
  C.mIds = ids(bemba);
  C.alive = [];
  C.bones = [];
  C.eggIds = [];
  C.tileN = new Uint8Array(C.T.w * C.T.h);
  C.members = new Map();
  C.eggs = new Map();
  for (const id of C.mIds) {
    const m = bemba[id];
    if (!m.alive || m.stage === "bones") {
      if (m.stage === "bones") C.bones.push(id);
      continue;
    }
    if (m.stage === "egg") {
      C.eggs.set(m.tribe, (C.eggs.get(m.tribe) || 0) + 1);
      C.eggIds.push(id);
      continue;
    }
    C.alive.push(id);
    let a = C.members.get(m.tribe);
    if (!a) C.members.set(m.tribe, (a = []));
    a.push(id);
    const k = tkey(m.x, m.y);
    if (C.tileN[k] < 250) C.tileN[k]++;
  }
  C.popAll = C.alive.length + [...C.eggs.values()].reduce((a, b) => a + b, 0);
  C.tIds = ids(docs.tribes);
  C.firstTribe = C.tIds[0] || "t1";
  const str = docs.structures || {};
  C.sIds = ids(str);
  C.structsOf = new Map();
  C.structAt = new Map();
  C.bridgeTiles = new Set();
  C.nBridges = 0;
  for (const id of C.sIds) {
    const s = str[id];
    let o = C.structsOf.get(s.tribe);
    if (!o) C.structsOf.set(s.tribe, (o = {}));
    (o[s.kind] || (o[s.kind] = [])).push(id);
    C.structAt.set(tkey(s.x, s.y), id);
    if (s.kind === "bridge" && s.progress >= 100) {
      C.bridgeTiles.add(tkey(s.x, s.y));
      C.nBridges++;
    }
  }
  C.built = (tribe, kind) => {
    const l = C.structsOf.get(tribe)?.[kind];
    if (!l) return [];
    return l.filter((i) => str[i].progress >= 100 && !C.deleted.has("structures/" + i));
  };
  C.countStruct = (tribe, kind) => (C.structsOf.get(tribe)?.[kind] || []).length;
  C.hubs = new Map();
  for (const tid of C.tIds) {
    let best = null;
    for (const k of ["nest", "hut", "shrine", "granary", "garden"]) {
      for (const i of C.structsOf.get(tid)?.[k] || []) {
        const s = str[i];
        if (
          s.progress >= 100 &&
          (!best || s.built < best.built || (s.built === best.built && i < best.id))
        )
          best = { id: i, built: s.built, x: s.x, y: s.y };
      }
      if (best) break;
    }
    C.hubs.set(tid, best ? { x: best.x, y: best.y } : null);
  }
  C.walk = (x, y) =>
    C.T.walkable(x, y) || (C.bridgeTiles.size > 0 && C.bridgeTiles.has(tkey(x, y)));
  C.nIds = ids(docs.nodes);
  C.nodeAt = new Map();
  C.nodesByKind = {};
  for (const id of C.nIds) {
    const n = docs.nodes[id];
    C.nodeAt.set(tkey(n.x, n.y), id);
    (C.nodesByKind[n.kind] || (C.nodesByKind[n.kind] = [])).push(id);
  }
  C.tkey = tkey;
  // memory-derived
  C.fears = [];
  C.scents = [];
  C.griefs = new Map();
  C.heard = [];
  for (const m of C.mem.values()) {
    const k = m.key;
    if (k.startsWith("fear:")) {
      const [x, y] = k.slice(5).split(",").map(Number);
      C.fears.push({ x, y, exp: m.expires });
    } else if (k.startsWith("scent:")) {
      const [x, y] = k.slice(6).split(",").map(Number);
      C.scents.push({ x, y, exp: m.expires, v: m.value });
    } else if (k.startsWith("grief:")) C.griefs.set(k.slice(6), { exp: m.expires });
  }
  // who grieves (kin, friends, children, parent of the dead)
  C.grieving = new Map();
  if (C.griefs.size) {
    for (const [dead] of C.griefs) {
      const d = bemba[dead];
      if (!d) continue;
      const set = new Set();
      if (d.parent) set.add(d.parent);
      for (const id of C.mIds) if (bemba[id].parent === dead) set.add(id);
      for (const f of C.friends.get(dead) || []) set.add(f);
      for (const id of set)
        if (bemba[id]?.alive && bemba[id].tribe === d.tribe) {
          let l = C.grieving.get(id);
          if (!l) C.grieving.set(id, (l = []));
          l.push(dead);
        }
    }
  }
  C.mandate = (tribe, power) =>
    (view.mandates || []).some(
      (m) =>
        (m.holder === tribe || m.holder === "all" || m.holder === "bembe") &&
        m.power === power &&
        (m.expires == null || m.expires >= now0.tick),
    );
  C.ph = (tribe) => phono(C.seed, tribe);
  C.tribeEra = (tid) => {
    const t = cur("tribes", tid);
    return t ? eraOf(t) : 0;
  };
  return C;
}
export function eraOf(t) {
  if (t.progress) return t.progress.era;
  const sum = Object.values(
    t.skills ||
      Object.fromEntries(Object.entries(t.beliefs || {}).filter(([k]) => k.startsWith("skill_"))),
  ).reduce((n, v) => n + Math.max(0, Math.min(7, v)), 0);
  return Math.max(
    0,
    Math.min(
      6,
      Math.max(
        t.era || t.beliefs?.tech_era || 0,
        Math.floor(
          (sum + (t.inv || (t.tech || []).filter((k) => k.startsWith("inv:"))).length / 2) / 6,
        ),
      ),
    ),
  );
}

const same = (a, b) => a === b || (typeof a === "number" && typeof b === "number" && a === b);
/** Emit puts, patches (changed scalars only), then ordered cell/link/memory items, then deletes. */
export function finish(C) {
  const items = [];
  for (const [k, body] of C.created) {
    const [col, ...r] = k.split("/");
    items.push({ kind: "put", col, id: r.join("/"), body });
  }
  for (const [k, w] of C.wk) {
    const [col, ...r] = k.split("/");
    const id = r.join("/");
    const b = col === "world" ? C.docs.world[id] : C.docs[col][id];
    const set = {};
    let n = 0,
      arr = false;
    for (const key in w) {
      const v = w[key],
        o = b[key];
      if (Array.isArray(v)) {
        if (JSON.stringify(v) !== JSON.stringify(o)) arr = true;
      } else if (v && typeof v === "object" && !o) {
        set[key] = v;
        n++;
      } else if (v && typeof v === "object") {
        for (const s in v)
          if (!same(v[s], o[s])) {
            set[key + "." + s] = v[s];
            n++;
          }
      } else if (!same(v, o)) {
        set[key] = v;
        n++;
      }
    }
    if (arr) items.push({ kind: "put", col, id, body: w });
    else if (n) items.push({ kind: "patch", col, id, set });
  }
  for (const it of C.out) items.push(it);
  for (const k of C.deleted) {
    const [col, ...r] = k.split("/");
    items.push({ kind: "delete", col, id: r.join("/") });
  }
  return items;
}
