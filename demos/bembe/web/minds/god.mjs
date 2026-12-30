import { buildAct } from "../god.mjs";
import { tribeParams, val } from "./params.mjs";
// Reactions to God's acts. The app already applied the physical effect (applied:true); here the Bembe feel it:
// joy, fear, faith, beliefs, memories, chronicle, speech. If an act arrives without applied:true we also apply the effect.
import { clamp, W } from "./data.mjs";
import { tinfo } from "./tribe.mjs";
import { speak } from "./voice.mjs";
import { killNow } from "./life.mjs";
import { eraOf } from "./ctx.mjs";
import { cue, faithEvent, answerShock, conceptAnswer } from "./concepts.mjs";

const GOOD = { food: 1, rain: 1, sun: 1, bless: 1, gift: 1, name: 1 };
// Scent, fear and weather memories signal presence; their values are integer-only.
const MEMORY_PRESENT = 1;

const d2 = (a, x, y) => Math.abs(a.x - x) + Math.abs(a.y - y);
function nearbyTribe(C, x, y) {
  let best = C.firstTribe,
    bd = 1e9;
  for (const t of C.tIds) {
    const h = C.hubs.get(t);
    if (h) {
      const d = d2(h, x, y);
      if (d < bd) {
        bd = d;
        best = t;
      }
    }
  }
  return best;
}
function affect(C, id, ch) {
  const w = C.mod("bembe", id);
  if (!w || !w.alive) return;
  for (const k in ch) {
    if (k === "mood" || k === "job" || k === "tx" || k === "ty") w[k] = ch[k];
    else w[k] = clamp(w[k] + ch[k], k === "faith" ? -100 : 0, k === "faith" ? 100 : 100);
  }
}
function within(C, x, y, r, cap = 60) {
  const out = [];
  for (const id of C.alive) {
    const m = C.get("bembe", id);
    if (m && m.alive && d2(m, x, y) <= r) {
      out.push(id);
      if (out.length >= cap) break;
    }
  }
  return out;
}
const trust = (C, d) => {
  const w = C.mod("world", "now");
  w.trust = clamp(w.trust + d, -100, 100);
};
function closest(C, ids, x, y) {
  let b = null,
    bd = 1e9;
  for (const id of ids) {
    const m = C.get("bembe", id);
    const d = d2(m, x, y);
    if (d < bd) {
      bd = d;
      b = id;
    }
  }
  return b;
}

export function godStep(C) {
  for (const act of C.inbox) {
    try {
      handle(C, act);
    } catch (e) {
      if (
        C.debug ||
        ["terraform", "weather", "place", "bless", "bless_many", "bless_all"].includes(act.kind)
      )
        throw e;
    }
  }
}
function handle(C, a) {
  if (["terraform", "weather", "place", "bless", "bless_many", "bless_all"].includes(a.kind)) {
    let built;
    if (!a.applied) {
      built = buildAct(
        a.kind,
        { ...a, n: C.tick * 100 + ++C.idN },
        { ...C.view, docs: { ...C.docs, world: { now: C.get("world", "now") } } },
      );
      for (const it of built.items) {
        if (it.kind === "patch") Object.assign(C.mod(it.col, it.id), it.set);
        else if (it.kind === "put") C.put(it.col, it.id, it.body);
        else if (it.kind === "delete") C.del(it.col, it.id);
        else if (it.kind === "add") C.add(it.cell, Number(it.delta));
        else if (it.kind === "remember") C.remember(it.key, it.value, it.ttl);
      }
      a = built.inbox;
    }
    const all = [...C.alive, ...C.eggIds].filter((id) => C.get("bembe", id)?.alive);
    const ids =
      a.kind === "bless"
        ? (a.ids || [a.target]).filter((id) => all.includes(id))
        : a.kind === "weather"
          ? all
          : all.filter((id) => {
              const m = C.get("bembe", id);
              return (
                (m.x - a.x) ** 2 + (m.y - a.y) ** 2 <=
                (a.kind === "place"
                  ? val(tribeParams(C.seed, C.get("bembe", id).tribe, C.firstTribe), "trade_range")
                  : 4) **
                  2
              );
            });
    for (const id of ids) cue(C, C.get("bembe", id).tribe, "sky_act", 1, id);
    for (const t of C.tIds) {
      const members = all.filter((id) => C.get("bembe", id).tribe === t),
        touched = ids.filter((id) => members.includes(id));
      if (!touched.length) continue;
      const tb = C.mod("tribes", t),
        f = tb.beliefs.god || 0;
      if (a.kind === "bless") {
        const chi = Math.floor((1000 * touched.length) / Math.max(1, members.length));
        const aa = val(tribeParams(C.seed, t, C.firstTribe), "faith_answer");
        if (f < -40) {
          if (chi >= 500) answerShock(C, t, touched);
        } else
          tb.beliefs.god = clamp(f + Math.floor((aa * chi * (f > 40 ? 1 : 2)) / 1000), -100, 100);
      } else if (a.kind === "weather") {
        const good = ["rain", "clear"].includes(a.weather);
        let answered = false;
        if (good)
          for (const pid of Object.keys(C.docs.petitions || {})) {
            const p = C.get("petitions", pid);
            if (
              p.tribe === t &&
              p.status === "open" &&
              p.kind === "need" &&
              ((a.weather === "rain" && p.concept === "rain") ||
                (a.weather === "clear" && p.concept === "sun"))
            ) {
              C.mod("petitions", pid).status = "granted";
              answerShock(C, t, members);
              answered = true;
            }
          }
        if (good && !answered) faithEvent(C, t, { g: 1 });
        if (a.weather === "drought") C.remember("god:drought", 1, a.ticks || 200);
        if (a.weather === "storm") C.remember("god:storm", 1, 200);
      } else if (a.cruel) faithEvent(C, t, { c: 1 });
      else if (f >= -40) faithEvent(C, t, { g: 1 });
    }
    C.chron("god", ids.slice(0, 3), `${a.kind}: ${ids.length}`);
    return;
  }
  const applied = !!a.applied;
  const x = a.x ?? (a.target && C.get("bembe", a.target)?.x) ?? 48,
    y = a.y ?? (a.target && C.get("bembe", a.target)?.y) ?? 32;
  const now = C.get("world", "now");
  // every act is a sky_act for the tribes it touched (§4); unsolicited good acts and cruelty move faith (§8)
  if (GOOD[a.kind] || a.kind === "smite" || a.kind === "answer") {
    const ts =
      a.kind === "rain" || a.kind === "sun"
        ? C.tIds
        : [a.kind === "answer" ? C.get("petitions", a.petition)?.tribe : nearbyTribe(C, x, y)];
    for (const t of ts) {
      cue(C, t, "sky_act", 3);
      if (a.kind !== "answer") faithEvent(C, t, a.kind === "smite" ? { c: 1 } : { g: 1 });
    }
  }
  switch (a.kind) {
    case "food": {
      const t = nearbyTribe(C, x, y);
      if (!applied) {
        C.add("food:" + t, 12);
        C.remember(`scent:${x},${y}`, MEMORY_PRESENT, 12);
        trust(C, 1);
      }
      const near = within(C, x, y, 16);
      for (const id of near) {
        affect(C, id, { joy: 22, faith: 5, fear: -12, hunger: 0 });
        if (C.chirps.length < 10) C.chirp(id, "cheer");
      }
      for (const id of within(C, x, y, 24, 30)) {
        const m = C.get("bembe", id);
        if (m.hunger > 30) affect(C, id, { tx: x, ty: y, job: "idle" });
      }
      grant(C, t, "food");
      if (near.length) {
        const s = closest(C, near, x, y);
        speak(C, s, { s: "god", v: "give", o: "food", x: ["good"] }, "awed", {
          to: "god",
          chorus: near.slice(0, 10).filter((i) => i !== s),
        });
      }
      C.fxAdd("bless", x, y, { ids: near.slice(0, 8), text: "food" });
      C.chron("god", near.slice(0, 3), `${a.kind}: ${near.length}`);
      break;
    }
    case "rain":
    case "sun": {
      if (!applied) {
        const w = C.mod("world", "now");
        w.weather = a.kind === "rain" ? "rain" : "clear";
      }
      if (a.kind === "rain") {
        C.remember("weather:rain", MEMORY_PRESENT, 140);
        C.remember("wx:rain", MEMORY_PRESENT, 143);
      } else if (now.weather === "drought") {
        /* guard lapses on its own */
      }
      let k = 0;
      for (const id of C.alive) {
        if (k++ % 3 !== 0) continue;
        affect(C, id, {
          joy: a.kind === "rain" ? 8 : 6,
          faith: 2,
          clean: a.kind === "rain" ? 12 : 0,
        });
      }
      for (const t of C.tIds) grant(C, t, a.kind === "rain" ? "rain" : "sun");
      const ids = C.alive.filter((_, i) => i % 7 === 0).slice(0, 10);
      if (ids.length)
        speak(C, ids[0], { s: "god", v: "give", o: a.kind === "rain" ? "rain" : "sun" }, "glad", {
          to: "god",
          chorus: ids.slice(1),
        });
      C.chron("god", [], a.kind);
      if (!applied) trust(C, 0);
      break;
    }
    case "smite": {
      const target = a.target && C.get("bembe", a.target);
      if (!applied && target && target.alive) {
        killNow(C, a.target, "smite");
        trust(C, -12);
        C.remember(`fear:${x},${y}`, MEMORY_PRESENT, 60);
      } else if (applied && target) killNow(C, a.target, "smite"); // app already patched alive:false; this adds grief, memory and witnesses
      if (!C.has(`fear:${x},${y}`)) C.remember(`fear:${x},${y}`, MEMORY_PRESENT, 60);
      C.fears.push({ x, y, exp: C.tick + 60 });
      const near = within(C, x, y, 10, 80);
      for (const id of near) {
        if (id === a.target) continue;
        const m = C.get("bembe", id);
        affect(C, id, {
          fear: d2(m, x, y) <= 4 ? 55 : 35,
          joy: -25,
          faith: -14,
          mood: "afraid",
          job: "idle",
        });
        C.chirp(id, "gasp", C.rng.f() * 0.6);
      }
      let k = 0;
      for (const id of C.alive) {
        if (k++ % 2 === 0 && d2(C.get("bembe", id), x, y) > 10)
          affect(C, id, { faith: -4, fear: 8 });
      }
      for (const id of C.nIds) {
        const n = C.get("nodes", id);
        if (n && d2(n, x, y) <= 3 && (n.kind === "tree" || n.kind === "bush")) {
          const nw = C.mod("nodes", id);
          nw.amount = 0;
        }
      }
      for (const t of C.tIds) {
        const ti = tinfo(C, t);
        if (ti.hub && d2(ti.hub, x, y) < 40) {
          const tb = C.mod("tribes", t);
          if (tb.beliefs.kind !== undefined)
            tb.beliefs.kind = clamp(tb.beliefs.kind - 12, -100, 100);
        }
      }
      C.chron("god", a.target ? [a.target] : [], `${a.kind}: ${a.target || ""}`);
      C.fxAdd("smite", x, y, { ids: near.slice(0, 8) });
      const sv = near.filter((i) => i !== a.target);
      if (sv.length)
        speak(C, sv[0], { s: "we", v: "fear", o: "god" }, "afraid", {
          to: "god",
          chorus: sv.slice(1, 10),
        });
      break;
    }
    case "bless": {
      const id = a.target;
      if (id && C.get("bembe", id)?.alive) {
        affect(C, id, { joy: applied ? 5 : 25, faith: applied ? 3 : 12, fear: -50, mood: "awed" });
        if (!applied) trust(C, 2);
        const m = C.get("bembe", id);
        for (const o of within(C, m.x, m.y, 6, 20))
          if (o !== id) affect(C, o, { joy: 8, faith: 3 });
        speak(C, id, { s: "we", v: "love", o: "god" }, "awed", { to: "god" });
        C.chirp(id, "purr", 0.2);
        C.fxAdd("bless", m.x, m.y, { ids: [id] });
        C.chron("god", [id], `${a.kind}: ${m.name}`);
      }
      break;
    }
    case "gift": {
      const t = nearbyTribe(C, x, y);
      if (!applied) {
        for (const r of ["wood", "stone", "crystal"]) C.add(r + ":" + t, 8);
      }
      trust(C, 2);
      const ids = (C.members.get(t) || []).filter((_, i) => i % 2 === 0).slice(0, 30);
      for (const id of ids) affect(C, id, { joy: 9, faith: 4 });
      if (ids.length)
        speak(C, ids[0], { s: "god", v: "give", o: "more", x: ["good"] }, "glad", {
          to: "god",
          chorus: ids.slice(1, 10),
        });
      C.chron("god", [], a.kind);
      const ti = tinfo(C, t);
      if (ti.hub) C.fxAdd("bless", ti.hub.x, ti.hub.y, { text: "gift" });
      break;
    }
    case "name": {
      const id = a.target,
        m = id && C.get("bembe", id);
      if (m && m.alive) {
        affect(C, id, { faith: 14, joy: 15, mood: "awed" });
        for (const o of within(C, m.x, m.y, 5, 20)) if (o !== id) affect(C, o, { faith: 3 });
        speak(C, id, { s: "you", v: "see", o: "we" }, "awed", { to: "god" });
        C.chron("god", [id], `${a.kind}: ${a.text || m.name}`);
        C.fxAdd("bless", m.x, m.y, { ids: [id], text: "name" });
      }
      break;
    }
    case "answer":
      answer(C, a);
      break;
  }
}
function grant(C, tribe, concept) {
  for (const id of Object.keys(C.docs.petitions || {})) {
    const p = C.get("petitions", id);
    if (
      p &&
      p.tribe === tribe &&
      p.status === "open" &&
      p.concept === concept &&
      (p.kind === "need" || p.kind === "wish")
    ) {
      const m = C.mod("petitions", id);
      m.status = "granted";
      m.answer = "granted";
    }
  }
}
function answer(C, a) {
  const p = a.petition && C.get("petitions", a.petition);
  if (!p) return;
  const tb = C.mod("tribes", p.tribe);
  if (!tb) return;
  const ans = String(a.answer ?? p.answer ?? "");
  let idx = p.options.indexOf(ans);
  if (idx < 0 && /^\d+$/.test(ans)) idx = Number(ans);
  const no = /den|no\b|not\s+yet/i.test(ans) || p.status === "denied";
  const members = (C.members.get(p.tribe) || []).filter((_, i) => i % 2 === 0).slice(0, 30);
  const fromM = C.get("bembe", p.from);
  let good = true;
  if (p.kind === "question") {
    const option = p.options[idx] || ans;
    good = conceptAnswer(C, p.tribe, p.concept, option) && (tb.beliefs[p.concept] || 0) >= 0;
    C.chron("answer", fromM ? [p.from] : [], `${p.text} → ${option}`);
  } else if (p.kind === "power") {
    good = !no;
    tb.beliefs[p.concept] = good ? 100 : -40;
  } else {
    good = !no;
  }
  answerShock(C, p.tribe, members);
  const w = C.mod("world", "now");
  w.trust = clamp(w.trust + (good ? 2 : -1), -100, 100);
  for (const id of members) affect(C, id, { faith: good ? 4 : -3, joy: good ? 3 : -2 });
  if (fromM && fromM.alive) {
    speak(C, p.from, { s: "we", v: good ? "love" : "fear", o: "god" }, good ? "awed" : "sad", {
      to: "god",
      chorus: members.slice(0, 10).filter((i) => i !== p.from),
    });
    C.fxAdd(good ? "chorus" : "glitch", fromM.x, fromM.y, { ids: members.slice(0, 8) });
  }
  eraOf(tb);
}
