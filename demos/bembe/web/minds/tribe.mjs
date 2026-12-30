import { invent, structureUnlocked } from "./tech.mjs";
import { projectVote } from "./factions.mjs";
import { consume } from "./economy.mjs";
// Tribe-level projects, discoveries, petitions and chorus. Factions owns split/merge and weighted votes.
import { STRUCTS, STRUCT_CONCEPT, MAX_STRUCTS, clamp, W } from "./data.mjs";
import { eraOf } from "./ctx.mjs";
import { speak } from "./voice.mjs";
import { faithEvent, cue, petitionDay } from "./concepts.mjs";

const KL = Object.keys(STRUCTS);
const encKinds = (a) => a.reduce((v, k, i) => v + (KL.indexOf(k) + 1) * 16 ** i, 0);
const decKinds = (v) => {
  const o = [];
  while (v > 0) {
    const i = (v % 16) - 1;
    if (KL[i]) o.push(KL[i]);
    v = Math.floor(v / 16);
  }
  return o;
};

export function tinfo(C, tid) {
  if (!C.ti) C.ti = new Map();
  let t = C.ti.get(tid);
  if (t) return t;
  const doc = C.get("tribes", tid);
  const members = C.members.get(tid) || [];
  const b = doc.beliefs || {};
  let cap = 10;
  for (const k in C.structsOf.get(tid) || {})
    cap += (STRUCTS[k]?.cap || 0) * C.built(tid, k).length;
  let hungry = 0,
    adults = 0,
    fearSum = 0;
  for (const id of members) {
    const m = C.get("bembe", id);
    if (m.hunger >= 60) hungry++;
    if (m.stage !== "young") adults++;
    fearSum += m.fear;
  }
  const pop = members.length;
  const food = C.cell("food:" + tid) + C.cell("fish:" + tid),
    wood = C.cell("wood:" + tid),
    stone = C.cell("stone:" + tid),
    crystal = C.cell("crystal:" + tid),
    lore = C.cell("lore:" + tid);
  const project = doc.project || "";
  const plan = project.startsWith("plan:") ? project.slice(5) : "";
  const lack = { wood: 0, stone: 0, crystal: 0 };
  if (plan && STRUCTS[plan]) {
    const c = STRUCTS[plan].cost;
    lack.wood = Math.max(0, (c.wood || 0) - wood);
    lack.stone = Math.max(0, (c.stone || 0) - stone);
    lack.crystal = Math.max(0, (c.crystal || 0) - crystal);
  }
  const hungryFrac = pop ? hungry / pop : 0;
  const w = {
    food: clamp(1.4 - food / (pop * 4 + 8), 0, 1.4) + hungryFrac * 0.9,
    wood: lack.wood > 0 ? 0.7 + lack.wood / 12 : wood < 25 + pop ? 0.3 : 0.05,
    stone: lack.stone > 0 ? 0.7 + lack.stone / 12 : stone < 12 + pop / 2 ? 0.25 : 0.03,
    crystal: lack.crystal > 0 ? 0.8 + lack.crystal / 8 : crystal < 6 && eraOf(doc) >= 3 ? 0.2 : 0,
  };
  t = {
    id: tid,
    doc,
    members,
    pop,
    adults,
    era: eraOf(doc),
    cap,
    hub: C.hubs.get(tid),
    food,
    wood,
    stone,
    crystal,
    lore,
    loreGain: 0,
    tech: new Set(doc.tech || []),
    project,
    plan,
    w,
    hungryFrac,
    fear: pop ? fearSum / pop : 0,
    shrine: C.built(tid, "shrine")[0] || null,
    library: C.built(tid, "library")[0] || null,
    gardens: C.built(tid, "garden"),
    homes: [...C.built(tid, "nest"), ...C.built(tid, "hut")],
    wells: C.built(tid, "well"),
    memorials: C.built(tid, "memorial"),
    workshop: C.built(tid, "workshop")[0] || null,
    bel: (k) => b[k] || 0,
    elder: doc.elder,
  };
  C.ti.set(tid, t);
  return t;
}
const structXY = (C, sid) => {
  const s = C.get("structures", sid);
  return s ? { x: s.x, y: s.y } : null;
};
export { structXY };

// ---------- sites ----------
export function findSite(C, tid, kind) {
  const ti = tinfo(C, tid),
    hub = ti.hub;
  if (!hub) return null;
  const T = C.T,
    rng = C.rng;
  if (!C.siteTaken) C.siteTaken = new Set();
  if (kind === "bridge") {
    let best = null,
      bd = 1e9;
    for (const r of T.river) {
      if (T.kindAt(r.x, r.y) !== T.K.river) continue;
      if (C.bridgeTiles.has(C.tkey(r.x, r.y)) || C.siteTaken.has(C.tkey(r.x, r.y))) continue;
      if (
        !(
          T.walkable(r.x - 1, r.y) &&
          T.walkable(r.x + 1, r.y) &&
          T.kindAt(r.x - 1, r.y) !== T.K.ford &&
          T.kindAt(r.x + 1, r.y) !== T.K.ford
        )
      )
        continue;
      if (
        [...T.fords, ...[...C.bridgeTiles].map((k) => ({ x: k % W, y: (k / W) | 0 }))].some(
          (f) => Math.abs(f.x - r.x) + Math.abs(f.y - r.y) < 7,
        )
      )
        continue;
      const d = Math.abs(r.x - hub.x) + Math.abs(r.y - hub.y);
      if (d < bd) {
        bd = d;
        best = r;
      }
    }
    return best ? { x: best.x, y: best.y } : null;
  }
  const R =
    {
      nest: 6,
      hut: 8,
      granary: 7,
      shrine: 9,
      library: 9,
      workshop: 9,
      garden: 10,
      well: 11,
      tower: 13,
      mirror: 15,
      memorial: 8,
    }[kind] || 8;
  let best = null,
    bs = -1e9;
  for (let i = 0; i < 80; i++) {
    const dx = rng.range(-R, R),
      dy = rng.range(-R, R),
      x = hub.x + dx,
      y = hub.y + dy;
    const key = C.tkey(x, y);
    if (
      x < 1 ||
      y < 1 ||
      x >= W - 1 ||
      !C.walk(x, y) ||
      C.structAt.has(key) ||
      C.siteTaken.has(key) ||
      C.nodeAt.has(key)
    )
      continue;
    const d = Math.max(Math.abs(dx), Math.abs(dy));
    if (d < 2) continue;
    if (C.fears.some((f) => Math.abs(f.x - x) + Math.abs(f.y - y) < 7)) continue;
    let sc = rng.f() * 2 - d * 0.12;
    for (let oy = -1; oy <= 1; oy++)
      for (let ox = -1; ox <= 1; ox++)
        if (
          (ox || oy) &&
          (C.structAt.has(C.tkey(x + ox, y + oy)) || C.siteTaken.has(C.tkey(x + ox, y + oy)))
        )
          sc -= 3;
    const k = T.kindAt(x, y);
    if (kind === "garden") sc += T.fertile(x, y) ? 3 : -4;
    else if (kind === "tower" || kind === "shrine") sc += k === T.K.hill ? 3 : 0;
    else if (kind === "well") {
      for (let oy = -2; oy <= 2; oy++)
        for (let ox = -2; ox <= 2; ox++) {
          const kk = T.kindAt(x + ox, y + oy);
          if (kk === T.K.river || kk === T.K.shallow) sc += 0.4;
        }
    } else if (kind === "mirror") {
      for (let oy = -3; oy <= 3; oy++)
        for (let ox = -3; ox <= 3; ox++) if (T.kindAt(x + ox, y + oy) === T.K.crystal) sc += 0.5;
    } else if (T.kindAt(x, y) === T.K.beach) sc -= 2;
    if (sc > bs) {
      bs = sc;
      best = { x, y };
    }
  }
  return best;
}

// ---------- projects ----------
function candidates(C, ti) {
  const tid = ti.id,
    t = ti.tech,
    c = [];
  const can = (kind) => structureUnlocked(C, tid, kind);
  const cnt = (k) => C.countStruct(tid, k);
  const r = ti.pop / ti.cap;
  if (C.sIds.length >= MAX_STRUCTS - 6) return c;
  const bones = C.bones.some((b) => C.get("bembe", b)?.tribe === tid);
  if (r > 0.75) {
    if (can("hut") && cnt("hut") < 16) c.push({ kind: "hut", w: 3 + r });
    else if (cnt("nest") < 6) c.push({ kind: "nest", w: 3 });
  }
  if (can("garden") && cnt("garden") < Math.max(1, Math.ceil(ti.pop / 8)) && ti.w.food > 0.3)
    c.push({ kind: "garden", w: 3 + ti.w.food * 2 });
  if (can("granary") && cnt("granary") < 1 + Math.floor(ti.pop / 35) && ti.pop >= 14)
    c.push({ kind: "granary", w: 2.5 });
  if (can("well") && cnt("well") < 1 + (ti.pop > 60 ? 1 : 0)) c.push({ kind: "well", w: 1.5 });
  if (can("shrine") && cnt("shrine") < 1 + (ti.pop > 100 ? 1 : 0)) c.push({ kind: "shrine", w: 5 });
  if (can("library") && cnt("library") < 1 + (ti.pop > 90 ? 1 : 0))
    c.push({ kind: "library", w: 5 });
  if (can("workshop") && ti.library && cnt("workshop") < 1) c.push({ kind: "workshop", w: 2 });
  if (can("bridge") && C.mandate(tid, "river") && cnt("bridge") < 2 && findBridgeCheap(C))
    c.push({ kind: "bridge", w: 3 });
  if (can("tower") && cnt("tower") < 1) c.push({ kind: "tower", w: 5 });
  if (can("mirror") && cnt("mirror") < 1 && C.mandate(tid, "outside"))
    c.push({ kind: "mirror", w: 6 });
  if (bones && cnt("memorial") < 1 && t.has("kin")) c.push({ kind: "memorial", w: 4.5 });
  if (!c.length && ti.pop >= 10 && cnt("nest") + cnt("hut") < ti.pop / 4)
    c.push({ kind: can("hut") ? "hut" : "nest", w: 1 });
  return c;
}
const findBridgeCheap = (C) => C.T.river.length > 0;
function startPlanning(C, ti) {
  const tid = ti.id;
  if (C.has("plan:" + tid + ":rest")) return;
  const cs = candidates(C, ti).sort((a, b) => b.w - a.w);
  if (!cs.length) return;
  const top = cs.slice(0, 3);
  if (ti.shrine && ti.era >= 3 && ti.pop >= 8) {
    if (C.has(`council:${tid}:call`) || C.has(`council:${tid}:rest`)) return;
    C.remember(`council:${tid}:call`, encKinds(top.map((x) => x.kind)), 34);
    return;
  }
  chooseKind(C, ti, top[0].kind);
}
function chooseKind(C, ti, kind) {
  const tb = C.mod("tribes", ti.id);
  tb.project = "plan:" + kind;
  C.remember(`plan:${ti.id}:age`, KL.indexOf(kind), 700);
  ti.plan = kind;
  ti.project = tb.project;
}
function vote(C, ti, call) {
  const kinds = decKinds(call.value);
  if (!kinds.length) return;
  const sh = structXY(C, ti.shrine);
  const att = [];
  for (const id of ti.members) {
    const m = C.get("bembe", id);
    if (sh && Math.abs(m.x - sh.x) <= 3 && Math.abs(m.y - sh.y) <= 3) att.push(id);
  }
  const win = projectVote(C, ti.id, kinds, att);
  chooseKind(C, ti, win);
  C.remember(`council:${ti.id}:rest`, 1, 90);
  C.chron(
    "council",
    att.slice(0, 6),
    `The council of ${ti.doc.name} gathered at the shrine and chose: ${win}.`,
  );
  if (sh) C.fxAdd("council", sh.x, sh.y, { ids: att.slice(0, 12), text: win });
  if (att.length) {
    const sp = speak(C, att[0], { s: "we", v: "make", o: STRUCT_CONCEPT[win] }, "devout", {
      to: "all",
      chorus: att.slice(1, 12),
      kind: "chant",
    });
    if (sp && att.length >= 3) C.fxAdd("chorus", sh.x, sh.y, { ids: att.slice(0, 12) });
  }
}
function createStructure(C, ti, kind) {
  const def = STRUCTS[kind];
  for (const r in def.cost) if (C.cell(r + ":" + ti.id) < def.cost[r]) return false;
  const site = findSite(C, ti.id, kind);
  if (!site) {
    const tb = C.mod("tribes", ti.id);
    tb.project = "";
    return false;
  }
  if (!consume(C, ti.id, def.cost)) return false;
  const sid = C.newId("s");
  C.siteTaken.add(C.tkey(site.x, site.y));
  C.put("structures", sid, {
    kind,
    x: site.x,
    y: site.y,
    tribe: ti.id,
    progress: 0,
    level: 0,
    built: 0,
  });
  const tb = C.mod("tribes", ti.id);
  tb.project = sid;
  ti.project = sid;
  ti.plan = "";
  return true;
}
export function completeStruct(C, sid, builderIds) {
  const s = C.mod("structures", sid);
  s.progress = 100;
  s.level = 1;
  s.built = C.tick;
  const ti = tinfo(C, s.tribe);
  const tb = C.mod("tribes", s.tribe);
  if (tb.project === sid) tb.project = "";
  C.remember(`plan:${s.tribe}:rest`, 1, 20);
  ti.loreGain += 4;
  C.fxAdd("build", s.x, s.y, { text: s.kind, ids: builderIds.slice(0, 6) });
  const big = ["shrine", "library", "tower", "mirror", "bridge", "workshop", "granary"].includes(
    s.kind,
  );
  if (big || C.countStruct(s.tribe, s.kind) <= 1)
    C.chron("build", builderIds.slice(0, 4), `${ti.doc.name} finished a ${s.kind}.`);
  for (const b of builderIds.slice(0, 3))
    if ((C.builtBy.get(sid) || 0) < 3) {
      C.link("built", "bembe/" + b, "structures/" + sid);
      C.builtBy.set(sid, (C.builtBy.get(sid) || 0) + 1);
    }
  if (builderIds[0])
    speak(C, builderIds[0], { s: "we", v: "make", o: STRUCT_CONCEPT[s.kind] }, "glad", {
      to: "all",
      chorus: builderIds.slice(1, 8),
    });
}

// ---------- petitions ----------
function pickFrom(C, ti) {
  const e = ti.elder && C.get("bembe", ti.elder);
  if (e && e.alive && e.tribe === ti.id && C.rng.chance(0.6)) return ti.elder;
  let best = null,
    bp = -1;
  for (let i = 0; i < 5 && ti.members.length; i++) {
    const id = ti.members[C.rng.int(ti.members.length)];
    const p = C.get("bembe", id).traits.pious;
    if (p > bp) {
      bp = p;
      best = id;
    }
  }
  return best;
}
function openPetition(C, ti, o) {
  const from = pickFrom(C, ti);
  if (!from) return;
  const id = C.newId("p");
  C.put("petitions", id, {
    from,
    tribe: ti.id,
    kind: o.kind,
    concept: o.concept,
    text: o.text,
    options: o.options || [],
    status: "open",
    answer: "",
    tick: C.tick,
    due: C.tick + o.due,
  });
  C.remember(`pcd:${ti.id}:${o.cd}`, 1, o.cdt);
  const sp = speak(C, from, o.parts, "afraid", { to: "god", petition: id });
  const m = C.get("bembe", from);
  C.fxAdd("pray", m.x, m.y, { ids: [from], text: o.text });
  if (o.chron) C.chron("petition", [from], o.chron);
  return sp;
}
function petitionUpkeep(C) {
  C.petOpen = new Map();
  C.petTotalOpen = 0;
  for (const id of Object.keys(C.docs.petitions || {}).sort()) {
    const p = C.get("petitions", id);
    if (!p) continue;
    if (p.status === "open" && p.due < C.tick - 1) {
      const m = C.mod("petitions", id);
      m.status = "expired";
    }
    const q = C.get("petitions", id);
    if (q.status === "expired" && !C.has("petx:" + id) && !q.answer) {
      C.remember("petx:" + id, 1, 300);
      const now = C.mod("world", "now");
      if (now.trust > -30) now.trust = clamp(now.trust - 1, -100, 100); // neglect erodes trust, but only cruelty sinks it further
      faithEvent(C, q.tribe, { i: 1 });
      cue(C, q.tribe, "unmet", 3); // ignored: faith falls (§8), the tribe asks why (§4)
      const f = C.mod("bembe", q.from);
      if (f && f.alive) f.faith = clamp(f.faith - 6, -100, 100);
    }
    if (q.status === "open") {
      C.petTotalOpen++;
      const arr = C.petOpen.get(q.tribe) || [];
      arr.push({ id, kind: q.kind, concept: q.concept });
      C.petOpen.set(q.tribe, arr);
      // withdraw needs that resolved themselves (no penalty)
      const ti = tinfo(C, q.tribe),
        wx = C.get("world", "now").weather,
        ph = C.get("world", "now").phase;
      const done =
        (q.concept === "food" && ti.food >= ti.pop * 2.2) ||
        (q.concept === "rain" && wx !== "drought") ||
        (q.concept === "light" && ph !== "night");
      if (done) {
        const m = C.mod("petitions", id);
        m.status = "expired";
        m.answer = "self";
        C.remember("petx:" + id, 1, 300);
      }
    } else if (C.tick > q.due + 80 && q.status !== "open") C.del("petitions", id);
  }
}

// ---------- chorus, elders, discoveries ----------
function elderCheck(C, ti) {
  const e = ti.elder && C.get("bembe", ti.elder);
  if (e && e.alive && e.tribe === ti.id && e.stage !== "bones") return;
  let best = null,
    ba = -1;
  for (const id of ti.members) {
    const m = C.get("bembe", id);
    if (m.stage !== "young" && m.age > ba) {
      ba = m.age;
      best = id;
    }
  }
  if (!best) return;
  const tb = C.mod("tribes", ti.id);
  tb.elder = best;
  ti.elder = best;
  C.chron("elder", [best], `${C.get("bembe", best).name} now leads ${ti.doc.name}.`);
}
function discover(C, ti) {
  const tc = invent(C, ti.id);
  if (!tc) return;
  const tb = C.get("tribes", ti.id);
  ti.tech = new Set(tb.tech);
  ti.era = eraOf(tb);
  const hub = ti.hub || { x: 0, y: 0 };
  C.chron("discovery", ti.elder ? [ti.elder] : [], `${ti.doc.name} invented ${tc.name}.`);
  C.fxAdd("discover", hub.x, hub.y, { text: tc.name });
}

function chorus(C, ti) {
  if (C.has("chorus:" + ti.id) || !ti.hub) return;
  const ph = C.get("world", "now").phase;
  if (ph !== "dusk" && !(ph === "night" && C.rng.chance(0.002))) return;
  const sing = [];
  for (const id of ti.members) {
    const m = C.get("bembe", id);
    if (m.job === "sing" && Math.abs(m.x - ti.hub.x) < 12 && Math.abs(m.y - ti.hub.y) < 12)
      sing.push(id);
  }
  if (sing.length < 3) return;
  C.remember("chorus:" + ti.id, 1, 70);
  const song = C.rng.pick([
    ["love", "home"],
    ["good", "sun"],
    ["friend", "light"],
    ["god", "see"],
    ["more", "food"],
  ]);
  const lead = C.get("bembe", sing[0]);
  speak(
    C,
    sing[0],
    { s: "we", v: ti.era >= 4 ? "want" : "love", o: song[1], x: [song[0]] },
    "glad",
    { to: "all", chorus: sing.slice(1, 14), kind: "chant" },
  );
  C.fxAdd("chorus", lead.x, lead.y, { ids: sing.slice(0, 14) });
}

export function tribeStep(C) {
  petitionUpkeep(C);
  const tick = C.tick;
  for (let ti_ = 0; ti_ < C.tIds.length; ti_++) {
    const tid = C.tIds[ti_];
    const ti = tinfo(C, tid);
    const ph = (tick + ti_ * 3) % 10;
    if (ph === 0) {
      ti.loreGain += Math.max(1, Math.floor(ti.adults / 9));
      elderCheck(C, ti);
    }
    petitionDay(C, tid, (o) => openPetition(C, ti, o));
    if (ph === 2) {
      const cur = ti.project;
      if (cur === "") startPlanning(C, ti);
      else if (ti.plan && !C.has(`plan:${tid}:age`)) {
        const tb = C.mod("tribes", tid);
        tb.project = "";
      } else if (ti.plan) createStructure(C, ti, ti.plan);
      else if (!C.get("structures", cur) || C.get("structures", cur).progress >= 100) {
        const tb = C.mod("tribes", tid);
        tb.project = "";
      }
    }
    discover(C, ti);
    // council vote when the call is about to lapse
    const call = C.mem.get(`council:${tid}:call`);
    if (call && call.expires - tick <= 1 && ti.shrine && !ti.project) vote(C, ti, call);
    chorus(C, ti);
  }
  // flush lore
  for (const tid of C.tIds) {
    const ti = C.ti.get(tid);
    if (ti && ti.loreGain > 0) C.add("lore:" + tid, ti.loreGain);
  }
}
