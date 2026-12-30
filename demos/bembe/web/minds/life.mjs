import {
  RESOURCES,
  gatherable,
  gather,
  deposit,
  consume,
  produce,
  eatStep,
  offering,
  tally,
  medium,
} from "./economy.mjs";
// Individual minds: needs, utility-AI job choice, movement, work at sites, life and death.
import { hashStr } from "./rng.mjs";
import { STRUCTS, NODE_DEF, MAX_ALIVE, clamp, W } from "./data.mjs";
import { step, nearestWalkable } from "./path.mjs";
import { tinfo, completeStruct } from "./tribe.mjs";
import { speak, makeName } from "./voice.mjs";
import { witnessDeath, faithEvent } from "./concepts.mjs";

const EXIT = {
  farm: 0.02,
  think: 0.03,
  pray: 0.05,
  sing: 0.06,
  play: 0.05,
  mourn: 0.03,
  idle: 0.1,
};
const cheb = (ax, ay, bx, by) => Math.max(Math.abs(ax - bx), Math.abs(ay - by));

export function killNow(C, id, cause) {
  const w = C.mod("bembe", id);
  if (!w || (!w.alive && C.has("grief:" + id))) return;
  const { x, y, tribe, name } = w;
  if (cause !== "smite" && C.has("god:storm") && !C.stormCruel?.has(tribe)) {
    C.stormCruel ||= new Set();
    C.stormCruel.add(tribe);
    faithEvent(C, tribe, { c: 1 });
  }
  if (w.carry) {
    const [r, q] = w.carry.split(":");
    tally(C, r, "Lost", Number(q));
  }
  w.alive = false;
  w.stage = "bones";
  w.job = "idle";
  w.carry = "";
  w.mood = "grieving";
  w.energy = 70;
  w.tx = x;
  w.ty = y;
  const ti = tinfo(C, tribe);
  const ttl = Math.round(80 * clamp(1 - ti.bel("death") / 220, 0.4, 1.4));
  C.remember("grief:" + id, 1, ttl);
  C.remember(`saw:${id}:death`, 1, 20);
  C.fxAdd("death", x, y, { ids: [id], text: cause });
  witnessDeath(C, x, y, id);
  const first = !C.has("firstdeath") && C.bones.length === 0 && !C.docs.chronicle_death;
  const notable =
    id === ti.elder || cause === "smite" || first || (C.friends.get(id)?.size || 0) >= 2;
  if (first) C.remember("firstdeath", 1, 5000);
  if (notable)
    C.chron(
      "death",
      [id],
      cause === "smite"
        ? `${name} was struck down. The sky burned.`
        : cause === "hunger"
          ? `${name} starved.`
          : cause === "age"
            ? `${name} grew still and became bones.`
            : `${name} ended.`,
    );
  const f = C.follows.get(id);
  if (f) C.unlink("follows", "bembe/" + id, "bembe/" + f);
  let k = 0;
  for (const o of C.friends.get(id) || []) {
    if (k++ > 4) break;
    C.unlink("friend", "bembe/" + id, "bembe/" + o);
    C.unlink("friend", "bembe/" + o, "bembe/" + id);
  }
  let spoke = false;
  for (const oid of C.members.get(tribe) || []) {
    if (oid === id) continue;
    const o = C.get("bembe", oid);
    if (!o.alive || cheb(o.x, o.y, x, y) > 6) continue;
    const ow = C.mod("bembe", oid);
    ow.fear = clamp(ow.fear + 10, 0, 100);
    ow.joy = clamp(ow.joy - 8, 0, 100);
    C.chirp(oid, C.grieving.has(oid) || C.rng.chance(0.5) ? "cry" : "gasp");
    if (!spoke) {
      spoke = true;
      speak(C, oid, { s: "we", v: "fear", o: "death" }, "grieving", { to: "all" });
    }
  }
}

function gatherNodes(C, tid) {
  C.gatherNodes ||= new Map();
  let byResource = C.gatherNodes.get(tid);
  if (byResource) return byResource;
  byResource = Object.fromEntries(RESOURCES.map((r) => [r, []]));
  for (const id of C.nIds) {
    const n = C.get("nodes", id);
    if (!n || !gatherable(C, tid, n)) continue;
    if (
      medium(n) === "sea" &&
      ![
        [1, 0],
        [-1, 0],
        [0, 1],
        [0, -1],
      ].some(([dx, dy]) => C.walk(n.x + dx, n.y + dy))
    )
      continue;
    byResource[NODE_DEF[n.kind].give].push(id);
    if (n.kind === "vein") byResource.crystal.push(id);
  }
  C.gatherNodes.set(tid, byResource);
  return byResource;
}
function pickKind(C, ti, m, rng) {
  const hungry = m.hunger >= 60 && ti.food < 1;
  const order = RESOURCES;
  const nodes = gatherNodes(C, ti.id);
  const weights = order.map((r) => {
    const available = nodes[r].some((id) => C.get("nodes", id)?.amount > 0);
    return available
      ? hungry
        ? r === "food" || r === "fish"
          ? 1
          : 0
        : (ti.w[r] || 0.05) + 0.02
      : 0;
  });
  let draw = rng.f() * weights.reduce((a, b) => a + b, 0);
  for (let i = 0; i < order.length; i++) {
    draw -= weights[i];
    if (weights[i] && draw <= 0) return order[i];
  }
  return "food";
}
function pickNode(C, m, ti, kind, h) {
  const list = gatherNodes(C, ti.id)[kind];
  let best = null,
    bs = 1e9;
  const hub = ti.hub || m;
  for (const nid of list) {
    const nd = C.get("nodes", nid);
    if (!nd || nd.amount <= 0) continue;
    if (C.fears.length && C.fears.some((f) => Math.abs(f.x - nd.x) + Math.abs(f.y - nd.y) < 8))
      continue;
    const key = C.tkey(nd.x, nd.y);
    let cost =
      (Math.abs(m.x - nd.x) + Math.abs(m.y - nd.y)) * 0.6 +
      (Math.abs(hub.x - nd.x) + Math.abs(hub.y - nd.y)) * 0.4;
    if (C.scentKeys.has(key)) cost -= 9;
    cost += (C.gatherCount.get(key) || 0) * 4 + ((h ^ hashStr(nid)) % 5) * 0.4;
    if (nd.amount < 3) cost += 4;
    if (cost < bs) {
      bs = cost;
      best = nd;
    }
  }
  return best;
}
function wanderPoint(C, m, id, ax, ay, r) {
  for (let i = 0; i < 4; i++) {
    const x = ax + C.rng.range(-r, r),
      y = ay + C.rng.range(-r, r);
    if (!C.walk(x, y)) continue;
    if (C.fears.length && C.fears.some((f) => Math.abs(f.x - x) + Math.abs(f.y - y) < 8)) continue;
    return [x, y];
  }
  return [m.x, m.y];
}
function nearWater(C, x, y) {
  const T = C.T;
  for (let dy = -1; dy <= 1; dy++)
    for (let dx = -1; dx <= 1; dx++) {
      const k = T.kindAt(x + dx, y + dy);
      if (k === T.K.river || k === T.K.shallow || k === T.K.ford || k === T.K.deep) return true;
    }
  return false;
}
function waterSpot(C, m, ti) {
  const T = C.T;
  let best = null,
    bd = 1e9;
  for (const w of ti.wells) {
    const s = C.get("structures", w);
    const d = Math.abs(s.x - m.x) + Math.abs(s.y - m.y);
    if (d < bd) {
      bd = d;
      best = [s.x, s.y];
    }
  }
  for (const k of ["river", "shallow"]) {
    const p = T.nearest(k, m.x, m.y);
    if (p) {
      const d = Math.abs(p.x - m.x) + Math.abs(p.y - m.y);
      if (d < bd) {
        bd = d;
        best = [p.x, p.y];
      }
    }
  }
  if (!best) return null;
  const q = nearestWalkable(C, best[0], best[1], 3);
  return q;
}

function decide(C, id, m, n, ti, h, ev) {
  const rng = C.rng,
    tr = m.traits,
    hub = ti.hub || { x: m.x, y: m.y };
  // fear dominates: flee from smitten ground
  if (C.fears.length && m.fear > 15) {
    for (const f of C.fears) {
      if (Math.abs(f.x - m.x) + Math.abs(f.y - m.y) < 10) {
        let tx = m.x + Math.sign(m.x - f.x || 1) * 12,
          ty = m.y + Math.sign(m.y - f.y || 1) * 8;
        const away = Math.abs(hub.x - f.x) + Math.abs(hub.y - f.y) > 14;
        if (away) {
          tx = hub.x;
          ty = hub.y;
        }
        const q = nearestWalkable(C, tx, ty, 8);
        n.job = "idle";
        n.tx = q[0];
        n.ty = q[1];
        n.carry = "";
        return;
      }
    }
  }
  const gr = C.grieving.get(id);
  const sc = {};
  const eat = m.hunger >= 45 && ti.food >= 1;
  const mom = m.job;
  if (eat) sc.eat = m.hunger * 1.3;
  if (m.hunger >= 60 && ti.food < 1) sc.gather = m.hunger * 1.4;
  const sleepy = ev.night ? 55 + (100 - m.energy) * 0.6 : m.energy < 22 ? 95 - m.energy : 0;
  if (sleepy) sc.sleep = sleepy - (m.fear > 55 ? 40 : 0);
  if (ev.storm) sc.sleep = (sc.sleep || 0) + 15;
  if (!ev.storm)
    sc.gather = Math.max(
      sc.gather || 0,
      26 + tr.diligent * 0.28 + 24 * Math.max(ti.w.food, ti.w.wood, ti.w.stone, ti.w.crystal),
    );
  const proj = ti.project && !ti.plan ? C.get("structures", ti.project) : null;
  if (proj && proj.progress < 100 && !ev.storm) {
    const bc = C.builders.get(ti.project) || 0;
    if (bc < 10) sc.build = 36 + tr.diligent * 0.4 + (ti.era >= 3 ? 4 : 0);
  }
  if (ti.gardens.length && ev.weather !== "drought" && !ev.storm) {
    const open = ti.gardens.some(
      (g) =>
        (C.siteCount.get("farm@" + C.get("structures", g).x + "," + C.get("structures", g).y) ||
          0) < 4,
    );
    // §6 gathers yield only y_r per trip, so a standing garden must outbid foraging when food runs low.
    if (open) sc.farm = 24 + ti.w.food * 34 + tr.diligent * 0.28;
  }
  if (ti.era >= 2 && !ev.night)
    sc.think = ti.library
      ? 14 + tr.curious * 0.35 + (ti.bel("why") > 0 ? 8 : 0)
      : 4 + tr.curious * 0.1;
  if (ti.shrine)
    sc.pray =
      8 +
      tr.pious * 0.35 +
      (m.fear > 40 ? 15 : 0) +
      (gr ? 12 : 0) +
      (m.faith > 40 ? 8 : 0) +
      ti.bel("kind") * 0.08 -
      (C.get("world", "now").trust < -20 ? 18 : 0);
  if (ti.era >= 1) sc.sing = (ev.dusk ? 34 : 6) + (100 - m.social) * 0.25 + (m.joy > 60 ? 6 : 0);
  if (gr) sc.mourn = 78;
  sc.play = 10 + (100 - m.joy) * 0.35 + tr.bold * 0.08 - (ev.night ? 10 : 0);
  if (m.clean < 35) sc.bathe = 42 + (100 - m.clean) * 0.5;
  if (ti.era >= 1 && !ev.night)
    sc.explore =
      4 +
      tr.curious * 0.26 +
      tr.bold * 0.1 +
      ti.bel("others") * 0.07 -
      (m.stage === "elder" ? 8 : 0);
  if (ev.council && ev.councilPick) sc.council = 130;
  sc.idle = 7;
  let bj = "idle",
    bv = -1;
  for (const k in sc) {
    let v = sc[k] + rng.f() * 10;
    if (k === (mom === "play" && m.clean < 35 ? "bathe" : mom) || (k === "eat" && mom === "idle"))
      v += 18;
    if (v > bv) {
      bv = v;
      bj = k;
    }
  }
  const setT = (x, y) => {
    n.tx = x;
    n.ty = y;
  };
  switch (bj) {
    case "council": {
      const s = C.get("structures", ti.shrine);
      n.job = "pray";
      setT(s.x, s.y);
      break;
    }
    case "eat":
      n.job = "idle";
      setT(hub.x, hub.y);
      break;
    case "sleep": {
      n.job = "sleep";
      if (ti.homes.length) {
        const s = C.get("structures", ti.homes[h % ti.homes.length]);
        setT(s.x, s.y);
      } else setT(hub.x, hub.y);
      break;
    }
    case "gather": {
      const kind = pickKind(C, ti, m, rng);
      let nd = pickNode(C, m, ti, kind, h);
      if (!nd && kind !== "food") nd = pickNode(C, m, ti, "food", h);
      if (!nd) {
        n.job = "idle";
        const p = wanderPoint(C, m, id, hub.x, hub.y, 6);
        setT(p[0], p[1]);
        break;
      }
      n.job = "gather";
      n.carry = "";
      setT(nd.x, nd.y);
      break;
    }
    case "build": {
      n.job = "build";
      setT(proj.x, proj.y);
      C.builders.set(ti.project, (C.builders.get(ti.project) || 0) + 1);
      break;
    }
    case "farm": {
      let g = null;
      for (let i = 0; i < ti.gardens.length; i++) {
        const s = C.get("structures", ti.gardens[(h + i) % ti.gardens.length]);
        if ((C.siteCount.get("farm@" + s.x + "," + s.y) || 0) < 4) {
          g = s;
          break;
        }
      }
      if (!g) {
        n.job = "idle";
        break;
      }
      n.job = "farm";
      setT(g.x, g.y);
      C.siteCount.set(
        "farm@" + g.x + "," + g.y,
        (C.siteCount.get("farm@" + g.x + "," + g.y) || 0) + 1,
      );
      break;
    }
    case "think": {
      n.job = "think";
      if (ti.library) {
        const s = C.get("structures", ti.library);
        setT(s.x, s.y);
      } else setT(hub.x, hub.y);
      break;
    }
    case "pray": {
      n.job = "pray";
      const s = C.get("structures", ti.shrine);
      setT(s.x, s.y);
      break;
    }
    case "sing": {
      n.job = "sing";
      const s = ti.shrine ? C.get("structures", ti.shrine) : hub;
      setT(s.x + (h % 3) - 1, s.y + ((h >> 3) % 3) - 1);
      break;
    }
    case "mourn": {
      n.job = "mourn";
      const mem = ti.memorials[0] && C.get("structures", ti.memorials[0]);
      const bones = C.get("bembe", gr[0]);
      if (bones && bones.stage === "bones") setT(bones.x, bones.y);
      else if (mem) setT(mem.x, mem.y);
      else setT(hub.x, hub.y);
      break;
    }
    case "bathe": {
      const p = waterSpot(C, m, ti);
      n.job = "play";
      if (p) setT(p[0], p[1]);
      else {
        const q = wanderPoint(C, m, id, hub.x, hub.y, 5);
        setT(q[0], q[1]);
      }
      break;
    }
    case "play": {
      n.job = "play";
      const el = ti.elder && ti.elder !== id ? C.get("bembe", ti.elder) : null;
      const anchor = el && el.alive && rng.chance(0.6) ? el : hub;
      const p = wanderPoint(C, m, id, anchor.x, anchor.y, 4);
      setT(p[0], p[1]);
      break;
    }
    case "explore": {
      n.job = "explore";
      const L = C.T.landmarks;
      let p = null;
      for (let i = 0; i < 4; i++) {
        const c = L[rng.int(L.length)];
        if (
          cheb(c.x, c.y, m.x, m.y) > 8 &&
          !C.fears.some((f) => Math.abs(f.x - c.x) + Math.abs(f.y - c.y) < 8)
        ) {
          p = c;
          break;
        }
      }
      if (p) setT(p.x, p.y);
      else n.job = "idle";
      break;
    }
    default: {
      n.job = "idle";
      const el = ti.elder && ti.elder !== id ? C.get("bembe", ti.elder) : null;
      const anchor = el && el.alive && rng.chance(0.5) ? el : hub;
      const p = wanderPoint(C, m, id, anchor.x, anchor.y, 5);
      setT(p[0], p[1]);
    }
  }
  if (bj !== "gather") n.carry = bj === "sleep" ? "" : n.carry;
}

const friendOK = (C, a, b) =>
  a !== b &&
  (C.friends.get(a)?.size || 0) < 3 &&
  (C.friends.get(b)?.size || 0) < 3 &&
  !C.friends.get(a)?.has(b);
function maybeFriend(C, id, m, key) {
  const o = C.siteWho.get(key);
  if (o === undefined) {
    C.siteWho.set(key, id);
    return;
  }
  if (o === id || C.friendsMade >= 2) return;
  const om = C.get("bembe", o);
  if (
    !om ||
    om.tribe !== m.tribe ||
    !friendOK(C, id, o) ||
    !C.rng.chance(0.04 + ti_love(C, m.tribe))
  )
    return;
  C.link("friend", "bembe/" + id, "bembe/" + o);
  C.link("friend", "bembe/" + o, "bembe/" + id);
  for (const [a, b] of [
    [id, o],
    [o, id],
  ]) {
    let s = C.friends.get(a);
    if (!s) C.friends.set(a, (s = new Set()));
    s.add(b);
  }
  C.friendsMade++;
  const ox = C.mod("bembe", o),
    mx = C.mod("bembe", id);
  ox.joy = clamp(ox.joy + 10, 0, 100);
  mx.joy = clamp(mx.joy + 10, 0, 100);
  if (C.friendsMade === 1 && C.rng.chance(0.5))
    speak(C, id, { s: "we", v: "love", o: "friend" }, "glad", { to: o });
}
const ti_love = (C, t) => Math.max(0, tinfo(C, t).bel("love")) / 1500;

function mitosis(C, id, m, n, ti) {
  const rng = C.rng;
  const cid = C.newId("m");
  const ph = C.ph(m.tribe);
  const [cx, cy] = nearestWalkable(C, m.x + rng.range(-1, 1), m.y + rng.range(-1, 1), 3);
  const mut = (v) => clamp(v + rng.range(-12, 12), 3, 97);
  C.put("bembe", cid, {
    name: makeName(rng, ph),
    x: cx,
    y: cy,
    tx: cx,
    ty: cy,
    age: 0,
    gen: m.gen + 1,
    parent: id,
    tribe: m.tribe,
    alive: true,
    stage: "egg",
    hunger: 20,
    energy: 80,
    joy: 60,
    clean: 85,
    social: 50,
    fear: 0,
    faith: Math.round(m.faith * 0.5),
    mood: "calm",
    job: "idle",
    carry: "",
    words: 0,
    traits: {
      curious: mut(m.traits.curious),
      diligent: mut(m.traits.diligent),
      pious: mut(m.traits.pious),
      bold: mut(m.traits.bold),
    },
  });
  C.link("kin", "bembe/" + id, "bembe/" + cid);
  consume(C, m.tribe, { food: 2 }, "Eat");
  ti.food -= 2;
  n.hunger = clamp(n.hunger + 14, 0, 100);
  C.births++;
  C.fxAdd("birth", cx, cy, { ids: [cid, id] });
  C.popAll++;
  const pop = C.popAll;
  if ([10, 20, 30, 50, 75, 100, 150, 200, 300, 400].includes(pop))
    C.chron("birth", [cid], `The colony of bembe is ${pop} strong.`);
  else if (m.gen === 0 && !C.has("firstbirth:" + m.tribe) && C.docs.world.now.era < 1) {
    C.remember("firstbirth:" + m.tribe, 1, 4000);
    C.chron("birth", [id, cid], `${m.name} became two. ${C.get("bembe", cid).name} was born.`);
  }
  if (rng.chance(0.25)) speak(C, id, { s: "we", v: "make", o: "more" }, "glad", { to: "all" });
}

export function lifeStep(C) {
  const now = C.get("world", "now"),
    tick = C.tick,
    rng = C.rng;
  const ev = {
    phase: now.phase,
    night: now.phase === "night",
    dusk: now.phase === "dusk",
    weather: now.weather,
    storm: now.weather === "storm",
    rain: now.weather === "rain",
    trust: now.trust,
  };
  C.gatherCount = new Map();
  C.siteCount = new Map();
  C.builders = new Map();
  C.siteWho = new Map();
  C.friendsMade = 0;
  C.births = 0;
  C.followOps = 0;
  C.scentKeys = new Set(C.scents.map((s) => C.tkey(s.x, s.y)));
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    if (m.job === "gather" && !m.carry) {
      const k = C.tkey(m.tx, m.ty);
      C.gatherCount.set(k, (C.gatherCount.get(k) || 0) + 1);
    } else if (m.job === "farm") {
      const k = "farm@" + m.tx + "," + m.ty;
      C.siteCount.set(k, (C.siteCount.get(k) || 0) + 1);
    } else if (m.job === "build") {
      const s = C.structAt.get(C.tkey(m.tx, m.ty));
      if (s) C.builders.set(s, (C.builders.get(s) || 0) + 1);
    }
  }
  // wordN per tribe
  C.wordN = new Map();
  for (const wid of Object.keys(C.docs.words || {})) {
    const t = wid.includes(".") ? wid.split(".")[1] : C.firstTribe;
    C.wordN.set(t, (C.wordN.get(t) || 0) + 1);
  }
  // council call: attendees
  const calls = new Set();
  for (const t of C.tIds) if (C.has(`council:${t}:call`)) calls.add(t);

  // eggs
  for (const id of C.eggIds) {
    const m = C.get("bembe", id);
    if (((tick + hashStr(id)) & 7) !== 0) continue;
    const age = m.age + 8;
    if (age >= 40) {
      const w = C.mod("bembe", id);
      w.age = age;
      w.stage = "young";
      w.mood = "glad";
      w.joy = 75;
      C.fxAdd("birth", m.x, m.y, { ids: [id], text: "hatch" });
      C.chirp(id, "cheer", 0);
    } else C.mod("bembe", id).age = age;
  }
  // bones fade
  for (const id of C.bones) {
    const m = C.get("bembe", id);
    if (!m || ((tick + hashStr(id)) & 7) !== 0) continue;
    if (m.energy <= 1) {
      C.del("bembe", id);
    } else C.mod("bembe", id).energy = m.energy - 1;
  }

  const N = C.alive.length;
  const off = (tick * 53) % Math.max(1, N);
  for (let k = 0; k < N; k++) {
    if (!C.room(48)) break;
    one(C, C.alive[(off + k) % N], ev, calls);
  }
}

function one(C, id, ev, calls) {
  const tick = C.tick,
    rng = C.rng;
  const m = C.get("bembe", id);
  if (!m || !m.alive) return;
  const h = hashStr(id);
  const ti = tinfo(C, m.tribe);
  const hub = ti.hub || { x: m.x, y: m.y };
  const n = {
    x: m.x,
    y: m.y,
    tx: m.tx,
    ty: m.ty,
    job: m.job,
    carry: m.carry,
    hunger: m.hunger,
    energy: m.energy,
    joy: m.joy,
    clean: m.clean,
    social: m.social,
    fear: m.fear,
    faith: m.faith,
    mood: m.mood,
    age: m.age,
    stage: m.stage,
    words: m.words,
  };
  const needTick = ((tick + h) & 7) === 0;
  if (n.carry) {
    const danger = C.fears.find((f) => Math.abs(f.x - n.x) + Math.abs(f.y - n.y) < 10);
    const unsafeHub = C.fears.some((f) => Math.abs(f.x - hub.x) + Math.abs(f.y - hub.y) < 10);
    if (danger) {
      const away = nearestWalkable(
        C,
        n.x + Math.sign(n.x - danger.x || 1) * 12,
        n.y + Math.sign(n.y - danger.y || 1) * 8,
        8,
      );
      n.job = "idle";
      n.tx = away[0];
      n.ty = away[1];
    } else if (unsafeHub) {
      n.job = "idle";
      n.tx = n.x;
      n.ty = n.y;
    } else {
      n.job = "gather";
      n.tx = hub.x;
      n.ty = hub.y;
    }
  }
  let redo = false;
  const tr = m.traits;
  if (needTick) {
    // ---- ageing and life events ----
    n.age = m.age + 8;
    if (m.stage === "young" && n.age >= 300) n.stage = "adult";
    if (m.stage === "adult" && n.age >= 2200) {
      n.stage = "elder";
      if (id === ti.elder) C.chron("elder", [id], `${m.name} grew into an elder.`);
    }
    if (n.age > 2600 && rng.f() < Math.min(0.06, (n.age - 2600) / 26000)) {
      killNow(C, id, "age");
      return;
    }
    if (m.hunger >= 98 && rng.chance(0.12)) {
      killNow(C, id, "hunger");
      return;
    }
    // ---- needs ----
    const asleep = m.job === "sleep";
    n.hunger = clamp(m.hunger + (ev.weather === "drought" ? 3 : 2) - (asleep ? 1 : 0), 0, 100);
    const home = asleep && cheb(m.x, m.y, m.tx, m.ty) <= 1;
    n.energy = clamp(m.energy + (asleep ? (home ? 10 : 5) : -2), 0, 100);
    n.clean = clamp(m.clean - 1, 0, 100);
    const nb =
      C.tileN[C.tkey(m.x, m.y)] -
      1 +
      (m.x > 0 ? C.tileN[C.tkey(m.x - 1, m.y)] : 0) +
      (m.x < W - 1 ? C.tileN[C.tkey(m.x + 1, m.y)] : 0) +
      C.tileN[C.tkey(m.x, Math.max(0, m.y - 1))] +
      C.tileN[C.tkey(m.x, m.y + 1)];
    n.social = clamp(
      m.social + (nb >= 1 ? 3 : -2) + (nb >= 3 ? 1 : 0) + (C.friends.get(id)?.size ? 1 : 0),
      0,
      100,
    );
    const gr = C.grieving.get(id);
    let jt =
      52 +
      (m.social > 55 ? 8 : -8) -
      Math.round(m.hunger * 0.25) +
      (ev.rain ? 4 : 0) -
      (gr ? 25 : 0) -
      Math.round(m.fear * 0.2) +
      (ev.storm ? -6 : 0);
    n.joy = clamp(m.joy + Math.sign(jt - m.joy) * Math.min(5, Math.abs(jt - m.joy) >> 1), 0, 100);
    let fear = m.fear - 5 + (ev.storm ? 8 : 0) + (ev.trust < -35 ? 2 : 0);
    if (C.fears.length && C.fears.some((f) => Math.abs(f.x - m.x) + Math.abs(f.y - m.y) < 10))
      fear += 22;
    n.fear = clamp(fear, 0, 100);
    const base =
      ev.trust * 0.4 + ti.bel("kind") * 0.2 + (tr.pious - 50) * 0.3 + ti.bel("god") * 0.2;
    n.faith = clamp(
      m.faith + (Math.abs(base - m.faith) < 3 ? 0 : Math.sign(base - m.faith) * 2),
      -100,
      100,
    );
    n.words = Math.min(99, C.wordN.get(m.tribe) || 0);
    n.mood = gr
      ? "grieving"
      : n.fear > 55
        ? "afraid"
        : n.faith > 65 && m.job === "pray"
          ? "devout"
          : n.joy > 88 && n.faith > 50
            ? "awed"
            : n.hunger > 70 || n.joy < 30
              ? "sad"
              : n.joy > 65
                ? "glad"
                : "calm";
    // ---- mitosis ----
    if (
      n.stage === "adult" &&
      n.hunger <= 40 &&
      n.energy >= 35 &&
      n.joy >= 35 &&
      ti.pop < ti.cap &&
      C.cell("food:" + m.tribe) >= 4 + ti.pop * 0.12 &&
      C.popAll < MAX_ALIVE &&
      C.births < 5 &&
      rng.f() < 0.03 * (1 + ti.bel("love") / 300)
    )
      mitosis(C, id, m, n, ti);
    // ---- followers ----
    if (ti.elder && id !== ti.elder && C.followOps < 3 && n.stage !== "young") {
      const f = C.follows.get(id);
      if (f !== ti.elder) {
        if (f) C.unlink("follows", "bembe/" + id, "bembe/" + f);
        C.link("follows", "bembe/" + id, "bembe/" + ti.elder);
        C.follows.set(id, ti.elder);
        C.followOps++;
      }
    }
    if (!(m.job === "gather" && m.carry)) redo = true;
  }
  // storm drives everyone home-ish handled via decide scores. Sleep wake-up:
  if ((n.job === "sleep" && !ev.night && n.energy >= 60) || n.energy >= 98) {
    if (n.job === "sleep") {
      n.job = "idle";
      redo = true;
    }
  }
  // fear trigger between need ticks (smite just happened)
  if (
    !needTick &&
    C.fears.length &&
    n.fear > 25 &&
    ((tick + h) & 3) === 0 &&
    C.fears.some((f) => Math.abs(f.x - n.x) + Math.abs(f.y - n.y) < 9)
  )
    redo = true;
  const jobAtRest = n.job === "idle" && cheb(n.x, n.y, n.tx, n.ty) <= 1;
  if (n.job === "idle" && n.hunger >= 45 && ti.food >= 1 && cheb(n.x, n.y, hub.x, hub.y) <= 1) {
    // eat
    if (!eatStep(C, m.tribe, n)) return;
    ti.food -= 1;
    n.hunger = clamp(n.hunger, 0, 100);
    n.joy = clamp(n.joy + 4, 0, 100);
    C.chirp(id, "munch", 0);
    if (rng.chance(0.08)) speak(C, id, { s: "we", v: "love", o: "food" }, "glad", { to: "all" });
    redo = true;
  } else if (jobAtRest && rng.f() < EXIT.idle) redo = true;
  if (redo || (n.job === "idle" && n.tx === undefined)) {
    // councils pull the pious to the shrine
    const ev2 = ev;
    ev2.council = calls.has(m.tribe);
    ev2.councilPick = ev2.council && (id === ti.elder || h % 3 === 0) && ti.shrine;
    const keepCarry = !!n.carry;
    if (!keepCarry) decide(C, id, { ...m, ...n }, n, ti, h, ev2);
  }

  // ---- act or move ----
  const targetNode = C.get("nodes", C.nodeAt.get(C.tkey(n.tx, n.ty)));
  const tol = n.job === "gather" && !n.carry && medium(targetNode || {}) !== "sea" ? 0 : 1;
  const at = cheb(n.x, n.y, n.tx, n.ty) <= tol;
  if (!at) {
    const slow = n.stage === "elder" && (tick + h) & 1;
    if (!slow && n.stage !== "egg") {
      const local = n.job === "idle" || n.job === "play" ? cheb(n.x, n.y, n.tx, n.ty) < 9 : false;
      const [nx, ny] = step(C, n.x, n.y, n.tx, n.ty, (h + tick) & 7, local);
      n.x = nx;
      n.y = ny;
    }
  } else {
    act(C, id, m, n, ti, h, ev, hub);
  }
  // write back
  let w = null;
  for (const k in n)
    if (n[k] !== m[k]) {
      if (!w) w = C.mod("bembe", id);
      w[k] = n[k];
    }
}

function act(C, id, m, n, ti, h, ev, hub) {
  const rng = C.rng,
    key = C.tkey(n.tx, n.ty);
  switch (n.job) {
    case "gather": {
      if (n.carry) {
        const [kind, amt] = n.carry.split(":");
        deposit(C, m.tribe, n);
        ti.food = C.cell("food:" + m.tribe) + C.cell("fish:" + m.tribe);
        n.carry = "";
        n.joy = clamp(n.joy + 1, 0, 100);
        if (rng.chance(0.1)) ti.loreGain += 1;
        if (kind === "food" && Number(amt) >= 3 && rng.chance(0.06))
          speak(C, id, { s: "we", v: "give", o: "food" }, "glad", { to: "all" });
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
        return;
      }
      const nid = C.nodeAt.get(key);
      const nd = nid && C.get("nodes", nid);
      if (!nd || nd.amount <= 0) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
        return;
      }
      const gathered = gather(C, m.tribe, nid, id, n);
      if (gathered === null) return;
      if (!gathered) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
        return;
      }
      n.tx = hub.x;
      n.ty = hub.y;
      if (
        n.carry.startsWith("food:") &&
        !C.remembered.has(key) &&
        C.get("nodes", nid).amount >= 2
      ) {
        C.remembered.add(key);
        if (!C.fresh(`scent:${nd.x},${nd.y}`, 6))
          C.remember(`scent:${nd.x},${nd.y}`, parseInt(m.tribe.slice(1)) || 1, 12);
      }
      Cmaybe(C, id, m, key);
      return;
    }
    case "build": {
      const sid = C.structAt.get(key);
      const s = sid && C.get("structures", sid);
      if (!s || s.progress >= 100) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
        return;
      }
      const inc = (100 / STRUCTS[s.kind].work) * (ti.tech.has("tools") ? 1.25 : 1);
      const add = Math.floor(inc) + (rng.f() < inc - Math.floor(inc) ? 1 : 0);
      C.siteDone ||= new Map();
      const sw = C.mod("structures", sid);
      if (rng.f() < 0.1) C.chirp(id, "effort");
      const was = sw.progress;
      sw.progress = Math.min(100, sw.progress + add);
      const lst = (C.contrib ||= new Map());
      const l = lst.get(sid) || [];
      if (!l.includes(id)) l.push(id);
      lst.set(sid, l);
      if (was < 100 && sw.progress >= 100) completeStruct(C, sid, l);
      Cmaybe(C, id, m, key);
      return;
    }
    case "farm": {
      if (ev.weather !== "drought" && rng.f() < 0.2 * (ev.rain ? 1.6 : 1))
        produce(C, m.tribe, "food", 1 + (ti.workshop ? 1 : 0));
      if (rng.f() < EXIT.farm) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
      }
      Cmaybe(C, id, m, key);
      return;
    }
    case "think": {
      if (rng.f() < (ti.library ? 0.22 : 0.05)) ti.loreGain += 1;
      if (ti.library && rng.f() < 0.08) {
        const ws = Object.keys(C.docs.words || {}).filter(
          (k) => (k.includes(".") ? k.split(".")[1] : C.firstTribe) === m.tribe,
        );
        if (ws.length) {
          const w = C.mod("words", ws[rng.int(ws.length)]);
          if (w && w.fidelity < 100) w.fidelity += 1;
        }
      }
      n.joy = clamp(n.joy + (rng.f() < 0.1 ? 1 : 0), 0, 100);
      if (rng.f() < EXIT.think || ev.night) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
      }
      Cmaybe(C, id, m, key);
      return;
    }
    case "pray": {
      if (rng.f() < 0.12) n.faith = clamp(n.faith + 1, -100, 100);
      if (rng.f() < 0.1) n.fear = clamp(n.fear - 3, 0, 100);
      if (rng.f() < 0.03) offering(C, m.tribe);
      if (rng.f() < 0.012) {
        speak(C, id, { s: "we", v: "see", o: "god" }, "devout", { to: "god" });
        C.fxAdd("pray", n.x, n.y, { ids: [id] });
      }
      if (rng.f() < EXIT.pray && !C.has(`council:${m.tribe}:call`)) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
      }
      Cmaybe(C, id, m, key);
      return;
    }
    case "sing": {
      if (rng.f() < 0.15) {
        n.joy = clamp(n.joy + 2, 0, 100);
        n.social = clamp(n.social + 2, 0, 100);
      }
      if (rng.f() < EXIT.sing * (ev.dusk ? 0.3 : 1)) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
      }
      return;
    }
    case "mourn": {
      n.joy = clamp(n.joy - (rng.f() < 0.1 ? 1 : 0), 0, 100);
      const gr = C.grieving.get(id);
      if (!gr) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
        return;
      }
      const b = C.get("bembe", gr[0]);
      if (b && b.stage === "bones" && rng.f() < 0.05) {
        C.del("bembe", gr[0]);
        const mem = ti.memorials[0];
        if (mem) {
          const mw = C.mod("structures", mem);
          mw.level += 1;
        }
        C.fxAdd("pray", n.x, n.y, { ids: [id, gr[0]], text: "farewell" });
        C.chron("mourn", [id, gr[0]], `${m.name} laid ${b.name} to rest.`);
        speak(C, id, { s: "we", v: "love", o: "death" }, "grieving", { to: "all" });
        n.tx = hub.x;
        n.ty = hub.y;
      } else if (rng.f() < EXIT.mourn) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
      }
      return;
    }
    case "play": {
      n.joy = clamp(n.joy + (rng.f() < 0.25 ? 2 : 0), 0, 100);
      if (nearWater(C, n.x, n.y)) n.clean = clamp(n.clean + 6, 0, 100);
      if (rng.f() < EXIT.play || (n.clean > 90 && nearWater(C, n.x, n.y))) {
        n.job = "idle";
        n.tx = n.x;
        n.ty = n.y;
      }
      return;
    }
    case "explore": {
      if (rng.f() < 0.5) ti.loreGain += 1;
      n.joy = clamp(n.joy + 2, 0, 100);
      C.remember(`saw:${id}:place`, 1, 20);
      n.job = "idle";
      n.tx = n.x;
      n.ty = n.y;
      return;
    }
    case "sleep":
      return;
    default: {
      if (m.hunger < 45 && rng.f() < 0.15) {
        const p = wanderPoint(C, m, id, hub.x, hub.y, 6);
        n.tx = p[0];
        n.ty = p[1];
      }
    }
  }
}
function Cmaybe(C, id, m, key) {
  maybeFriend(C, id, m, key);
}
