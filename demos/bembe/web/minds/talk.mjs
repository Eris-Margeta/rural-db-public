// Conversations, chirps and harmony. Everything is derived from the View (+ the tick's RNG): no hidden state.
import { hashStr } from "./rng.mjs";
import { STRUCT_CONCEPT, W } from "./data.mjs";
import { speak, wordsOfTribe } from "./voice.mjs";
import { tinfo } from "./tribe.mjs";
import { axes, position } from "./factions.mjs";
import { leanHear } from "./concepts.mjs";
import { clamp } from "./data.mjs";

const dist = (a, b) => Math.abs(a.x - b.x) + Math.abs(a.y - b.y);
const WORDY = [
  "food",
  "sun",
  "home",
  "friend",
  "light",
  "water",
  "rain",
  "wood",
  "stone",
  "love",
  "god",
];
const WHY = ["night", "death", "rain", "god", "light", "fear"].map((c) =>
  c === "night" ? "dark" : c,
);

function grid(C) {
  const g = new Map();
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    const k = (m.x >> 3) + "," + (m.y >> 3);
    let a = g.get(k);
    if (!a) g.set(k, (a = []));
    a.push(id);
  }
  return g;
}
// A conversation can use at most two other voices. Keep the two highest scores
// while scanning, with the original ascending ID order for ties. Look up each
// candidate against the live view once per conversation, before any RNG draw.
function partners(C, g, id, m, r = 6) {
  const friends = C.friends.get(id);
  const cx = m.x >> 3,
    cy = m.y >> 3;
  let first = null,
    second = null,
    high = -1,
    next = -1;
  for (let dy = -1; dy <= 1; dy++)
    for (let dx = -1; dx <= 1; dx++)
      for (const o of g.get(cx + dx + "," + (cy + dy)) || []) {
        if (o === id || C.talking.has(o)) continue;
        const om = C.get("bembe", o);
        if (om.tribe !== m.tribe || om.job === "sleep") continue;
        const distance = dist(m, om);
        if (!(distance <= r)) continue;
        const score =
          (friends?.has(o) ? 3 : 0) +
          (om.stage === "young" && m.stage !== "young" ? 2 : 0) +
          (distance <= 2 ? 1 : 0);
        if (score > high || (score === high && o < first)) {
          second = first;
          next = high;
          first = o;
          high = score;
        } else if (score > next || (score === next && o < second)) {
          second = o;
          next = score;
        }
      }
  return [first, second];
}
function recentGod(C) {
  if (C._rg !== undefined) return C._rg;
  let best = null;
  for (const c of Object.values(C.docs.chronicle || {}))
    if (c.kind === "god" && c.tick >= C.tick - 40 && (!best || c.tick > best.tick)) best = c;
  return (C._rg = best);
}

/** Choose a topic for A talking with B; returns [turns...] each {who:'a'|'b', parts, kind, mood} */
function topic(C, a, am, b, bm, ti) {
  const rng = C.rng,
    ph = [];
  const grieving = C.grieving.has(a) || am.mood === "grieving";
  const known = wordsOfTribe(C, am.tribe).map((w) => w.split(".")[0]);
  const T = (who, parts, kind = "say", mood) => ({ who, parts, kind, mood });
  // teach: an older one gives the young a word
  if (bm.stage === "young" && am.stage !== "young" && known.length && rng.chance(0.6)) {
    const c = rng.pick(known);
    return {
      name: "teach",
      learn: [b, c],
      turns: [
        T("a", { o: c, x: ["see"] }, "teach", "calm"),
        T("b", { o: c }, "answer", "glad"),
        T("a", { o: "good", x: [c] }, "say", "glad"),
      ],
    };
  }
  if (grieving)
    return {
      name: "console",
      turns: [
        T("a", { s: "we", v: "fear", o: "death" }, "say", "grieving"),
        T("b", { s: "you", v: "love", o: "friend" }, "say", "calm"),
        T("a", { o: "good", x: ["friend"] }, "say", "sad"),
      ],
    };
  if (am.stage === "young" && rng.chance(0.5)) {
    const c = rng.pick(WHY),
      bel = ti.bel(c === "death" ? "death" : c === "god" ? "kind" : "why");
    const ans =
      c === "rain"
        ? { s: "god", v: "give", o: "rain" }
        : c === "dark" || c === "light"
          ? { s: "sun", v: "give", o: "light" }
          : c === "death"
            ? { s: "we", v: "see", o: bel < -20 ? "bad" : "good", x: ["death"] }
            : c === "god"
              ? { s: "god", v: "give", o: "food" }
              : { s: "we", v: "fear", o: "fear" };
    return {
      name: "why",
      turns: [
        T("a", { q: "why", o: c }, "ask", "calm"),
        T("b", ans, "answer", "calm"),
        T("a", { o: "see", x: [c] }, "say", "awed"),
      ],
    };
  }
  if (am.hunger > 60) {
    const has = ti.food >= 1;
    return {
      name: "hungry",
      turns: [
        T("a", { s: "you", v: "give", o: "food" }, "ask", "sad"),
        T(
          "b",
          has ? { s: "we", v: "give", o: "food" } : { o: "bad", x: ["food"] },
          "answer",
          has ? "glad" : "sad",
        ),
        T(
          "a",
          has ? { o: "good", x: ["food"] } : { s: "we", v: "want", o: "food" },
          "say",
          has ? "glad" : "sad",
        ),
      ],
    };
  }
  const factionAxes = axes(C, am.tribe),
    ap = position(C, a),
    bp = position(C, b);
  const fk = ap.findIndex((x, k) => factionAxes[k] && Math.abs(x - bp[k]) >= 40);
  if (fk >= 0) {
    const c = factionAxes[fk];
    return {
      name: "faction",
      turns: [
        T(
          "a",
          { s: "we", v: ap[fk] < 0 ? "fear" : "love", o: c },
          "say",
          ap[fk] < 0 ? "afraid" : "glad",
        ),
        T(
          "b",
          { s: "we", v: bp[fk] < 0 ? "fear" : "love", o: c },
          "answer",
          bp[fk] < 0 ? "sad" : "glad",
        ),
      ],
    };
  }
  const pets = C.petOpen.get(am.tribe) || [];
  if (pets.length && rng.chance(0.4)) {
    const p = pets[rng.int(pets.length)],
      c = ["food", "rain", "light", "death"].includes(p.concept) ? p.concept : "god";
    return {
      name: "petition",
      turns: [
        T("a", { s: "god", v: "give", o: c }, "ask", "afraid"),
        T("b", { s: "we", v: "want", o: c }, "answer", "calm"),
        T("a", { s: "we", v: "see", o: "god" }, "say", "devout"),
      ],
    };
  }
  const rg = recentGod(C);
  if (rg && rng.chance(0.6)) {
    const bad = /burned|struck/.test(rg.text);
    return {
      name: "god",
      turns: [
        T(
          "a",
          { s: "god", v: "see", o: "we", x: [bad ? "fear" : "good"] },
          "gossip",
          bad ? "afraid" : "awed",
        ),
        T("b", { s: "god", v: "give", o: bad ? "bad" : "good" }, "answer", bad ? "afraid" : "glad"),
        T("a", { s: "we", v: bad ? "fear" : "love", o: "god" }, "say", bad ? "afraid" : "devout"),
      ],
    };
  }
  if (
    am.fear > 40 ||
    (C.fears.length && C.fears.some((f) => Math.abs(f.x - am.x) + Math.abs(f.y - am.y) < 16))
  )
    return {
      name: "fear",
      turns: [
        T("a", { s: "we", v: "see", o: "fear" }, "gossip", "afraid"),
        T("b", { s: "we", v: "fear", o: "bad" }, "answer", "afraid"),
        T("a", { o: "home", x: ["want"] }, "say", "afraid"),
      ],
    };
  if (ti.project && !ti.plan) {
    const s = C.get("structures", ti.project);
    if (s && s.progress < 100)
      return {
        name: "build",
        turns: [
          T("a", { s: "we", v: "make", o: STRUCT_CONCEPT[s.kind] }, "say", "calm"),
          T("b", { s: "we", v: "want", o: "make" }, "answer", "glad"),
          T("a", { o: "more", x: ["good"] }, "say", "glad"),
        ],
      };
  }
  if (C.scents.length && rng.chance(0.4))
    return {
      name: "scent",
      turns: [
        T("a", { s: "we", v: "see", o: "food" }, "gossip", "glad"),
        T("b", { q: "why", o: "food" }, "ask", "calm"),
        T("a", { s: "we", v: "give", o: "food" }, "answer", "glad"),
      ],
    };
  const friends = C.friends.get(a)?.has(b);
  const subj = rng.pick(WORDY);
  if (friends)
    return {
      name: "gossip",
      turns: [
        T("a", { s: "friend", v: "see", o: subj }, "gossip", "glad"),
        T("b", { s: "we", v: "love", o: subj }, "say", "glad"),
        T("a", { o: "more", x: [subj] }, "say", "glad"),
      ],
    };
  return {
    name: "small",
    turns: [
      T("a", { s: "we", v: "love", o: subj }, "say", am.mood),
      T("b", { s: "we", v: "see", o: subj }, "say", bm.mood),
    ],
  };
}

const factionConcepts = (C, id, text) =>
  axes(C, C.get("bembe", id).tribe).filter((c) => text.split(" ").includes(c));

export function converse(C) {
  const n = C.alive.length,
    tick = C.tick,
    rng = C.rng;
  C.talking = new Set();
  if (n < 2) return;
  const g = grid(C);
  const budget = Math.min(7, Math.round(n / 20 + rng.f()));
  let starts = 0;
  const off = (tick * 29) % n;
  for (let k = 0; k < n && starts < budget; k++) {
    const a = C.alive[(off + k) % n];
    if (C.talking.has(a)) continue;
    const h = hashStr(a);
    if ((tick + h) % 6 !== 0 || !rng.chance(0.3)) continue; // each bemba may open a conversation at most once per 6 ticks
    const am = C.get("bembe", a);
    if (am.stage === "egg" || am.job === "sleep") continue;
    const [b, alternate] = partners(C, g, a, am);
    if (b === null) continue;
    const bm = C.get("bembe", b);
    const ti = tinfo(C, am.tribe);
    const tp = topic(C, a, am, b, bm, ti);
    const cid = C.newId("c");
    // optional third voice
    const third = alternate !== null && rng.chance(0.25) ? alternate : null;
    C.talking.add(a);
    C.talking.add(b);
    if (third) C.talking.add(third);
    const turns = tp.turns.slice();
    if (turns.length < 6 && rng.chance(0.3))
      turns.push({ who: "b", parts: { o: "good" }, kind: "say", mood: bm.mood });
    if (third)
      turns.splice(Math.min(2, turns.length), 0, {
        who: "c",
        parts: { s: "we", v: "see", o: tp.turns[0].parts.o || "more" },
        kind: "say",
        mood: "calm",
      });
    let at = 0,
      prev = null,
      ti_ = 0;
    const who = { a, b, c: third };
    for (const t of turns) {
      const sp = who[t.who];
      if (!sp) continue;
      if (at > 3) break;
      const to = prev && prev !== sp ? prev : t.who === "a" ? b : a;
      const res = speak(C, sp, t.parts, t.mood, {
        to,
        conv: cid,
        turn: ti_,
        reply_to: prev || undefined,
        at: Math.round(at * 100) / 100,
        kind: t.kind,
      });
      if (!res) continue;
      if (to && C.get("bembe", to))
        for (const c of factionConcepts(C, sp, res.concept)) leanHear(C, to, sp, c);
      ti_++;
      prev = sp;
      at += 0.35 + rng.f() * 0.55;
    }
    if (ti_ < 2) {
      /* conversation collapsed (no words); nothing more to do */
    }
    if (tp.learn && ti_ >= 2) {
      // the young one's knowledge rises
      const lw = C.mod("bembe", tp.learn[0]);
      if (lw.words < 99) lw.words += 1;
      const wid = tp.learn[1] + (am.tribe === C.firstTribe ? "" : "." + am.tribe);
      const wd = C.mod("words", wid);
      if (wd && wd.fidelity < 100 && rng.chance(0.5)) wd.fidelity += 1;
    }
    if (rng.chance(0.2)) {
      C.chirp(a, "giggle");
      C.chirp(b, "giggle");
    }
    starts++;
  }
}

export function chirpStep(C) {
  const n = C.alive.length;
  if (!n) return;
  const night = C.get("world", "now").phase === "night",
    rng = C.rng;
  const rate = 0.08;
  for (let k = 0; k < n && C.chirps.length < 24; k++) {
    if (!rng.chance(rate)) continue;
    const id = C.alive[(k + C.tick * 7) % n];
    if (C.chirped.has(id)) continue;
    const m = C.get("bembe", id);
    let kind;
    if (m.job === "sleep") kind = night && rng.chance(0.2) ? "yawn" : "snore";
    else if (m.mood === "grieving" || m.job === "mourn") kind = rng.pick(["cry", "sniff", "sigh"]);
    else if (m.fear > 50) kind = rng.pick(["squeak", "gasp"]);
    else if (m.hunger > 70) kind = rng.pick(["squeak", "sigh"]);
    else if (m.job === "play") kind = rng.chance(0.6) ? "giggle" : "coo";
    else if (m.job === "build" || m.job === "farm") kind = "effort";
    else if (m.job === "pray" || m.job === "sing") kind = "hum";
    else if (m.mood === "sad") kind = rng.pick(["sigh", "sniff"]);
    else if (m.mood === "awed") kind = "purr";
    else if (m.joy > 70) kind = rng.pick(["giggle", "coo", "cheer"]);
    else if (m.energy < 25 && !night) kind = "yawn";
    else kind = "coo";
    C.chirp(id, kind);
  }
}

/** Calm attunement: periodic per tribe (40..90 ticks), >=3 calm members within 5 tiles. */
export function humStep(C) {
  if (C.tick % 4 !== 0) return;
  for (const tid of C.tIds) {
    if (C.has("hum:" + tid)) continue;
    const mem = C.members.get(tid);
    if (!mem || mem.length < 3) continue;
    const calm = [];
    const firstId = new Map();
    for (const id of mem) {
      const m = C.get("bembe", id);
      if (
        (m.mood === "calm" || m.mood === "glad" || m.mood === "devout") &&
        m.fear < 30 &&
        m.job !== "sleep" &&
        m.job !== "gather" &&
        m.job !== "build"
      ) {
        // Preserve the first ID even if two aliases share the same body.
        if (!firstId.has(m)) firstId.set(m, id);
        calm.push(m);
      }
    }
    if (calm.length < 3) continue;
    let best = null,
      bn = 0;
    for (let i = 0; i < calm.length; i++) {
      let c = 0;
      for (let j = 0; j < calm.length; j++) if (dist(calm[i], calm[j]) <= 5) c++;
      if (c > bn) {
        bn = c;
        best = calm[i];
      }
    }
    if (bn < 3) continue;
    const ids = [];
    for (const m of calm)
      if (dist(m, best) <= 5) {
        const id = firstId.get(m);
        if (id) ids.push(id);
      }
    ids.sort();
    const lead = ids[0];
    const sp = speak(C, lead, { o: "good", x: ["home"] }, "calm", {
      to: "all",
      chorus: ids.slice(1, 10),
      kind: "hum",
      conv: undefined,
    });
    if (!sp) continue;
    for (const id of ids.slice(0, 10)) C.chirp(id, "hum", 0);
    C.fxAdd("chorus", best.x, best.y, { ids: ids.slice(0, 10), text: "hum" });
    C.remember("hum:" + tid, 1, 40 + (hashStr(tid + C.tick) % 51));
  }
}
