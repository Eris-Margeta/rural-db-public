// Bemba minds: pure, deterministic. genesis(seed) -> first commit; think(view, inbox) -> one tick of the whole civilization.
import { makeRng, hashStr, hash3 } from "./rng.mjs";
import { terrain } from "../world/terrain.mjs";
import { DAY, NODE_DEF, TRIBE_NAMES, TRIBE_HUES, clamp, MAX_ITEMS } from "./data.mjs";
import { makeCtx, finish, eraOf } from "./ctx.mjs";
import { phono } from "./lang.mjs";
import { makeName, flushWords, speak } from "./voice.mjs";
import { economyStep, regrowStep, tally, nodeStock } from "./economy.mjs";
import { worldStep } from "./world.mjs";
import { godStep } from "./god.mjs";
import { techStep } from "./tech.mjs";
import { initialProgress } from "./progress.mjs";
import { tribeStep } from "./tribe.mjs";
import { prepareFactions, factionsStep, factionItems } from "./factions.mjs";
import { unityStep, unityLore, unityLife } from "./unity.mjs";
import { lifeStep } from "./life.mjs";
import { converse, chirpStep, humStep } from "./talk.mjs";
import { conceptStep, faithDay } from "./concepts.mjs";

export { terrain };

export function genesis(seed) {
  seed = String(seed);
  const T = terrain(seed);
  const rng = makeRng(seed);
  const items = [];
  items.push(
    ...[
      ["map:version", 1],
      ["map:w", T.w],
      ["map:h", T.h],
    ].map(([cell, value]) => ({ kind: "add", cell, delta: String(value) })),
  );
  const t1 = "t1";
  const ph = phono(seed, t1);
  const sx = T.start.x,
    sy = T.start.y;
  const used = new Set([sy * T.w + sx]);
  const sd = hashStr("nodes:" + seed);
  const nodes = [];
  let ni = 0;
  const place = (kind, x, y, amount) => {
    const k = y * T.w + x;
    const sea = NODE_DEF[kind].medium === "sea";
    if (
      used.has(k) ||
      (sea ? ![T.K.deep, T.K.shallow].includes(T.kindAt(x, y)) : !T.walkable(x, y))
    )
      return false;
    used.add(k);
    const id = "n" + ni++,
      def = NODE_DEF[kind];
    nodes.push({ kind: "put", col: "nodes", id, body: { kind, x, y, amount, regrow: def.regrow } });
    return true;
  };
  const coastDistance = (x, y) => {
    let d = 100;
    for (const [cx, cy] of T.lists[T.K.beach]) d = Math.min(d, Math.abs(cx - x) + Math.abs(cy - y));
    return d;
  };
  const cnt = {
    tree: 0,
    bush: 0,
    rock: 0,
    crystal: 0,
    spring: 0,
    ore: 0,
    vein: 0,
    fish: 0,
    salt: 0,
  };
  const lim = {
    tree: 70,
    bush: 73,
    rock: 40,
    crystal: 16,
    spring: 5,
    ore: 30,
    vein: 18,
    fish: 32,
    salt: 16,
  };
  const add = (kind, x, y) => {
    if (
      cnt[kind] < lim[kind] &&
      place(
        kind,
        x,
        y,
        kind === "spring" ? 999 : kind === "vein" ? 30 : NODE_DEF[kind].max - (hash3(sd, x, y) % 3),
      )
    )
      cnt[kind]++;
  };
  // guaranteed starter patches near the hearth
  for (let i = 0, p = 0; i < 400 && p < 14; i++) {
    const x = sx + (hash3(sd, i, 1) % 25) - 12,
      y = sy + (hash3(sd, i, 2) % 17) - 8;
    if (T.fertile(x, y) && Math.abs(x - sx) + Math.abs(y - sy) > 3) {
      const b = cnt.bush;
      add("bush", x, y);
      if (cnt.bush > b) p++;
    }
  }
  for (let i = 0, p = 0; i < 400 && p < 8; i++) {
    const x = sx + (hash3(sd, i, 3) % 31) - 15,
      y = sy + (hash3(sd, i, 4) % 21) - 10;
    if (T.kindAt(x, y) === T.K.grove && Math.abs(x - sx) + Math.abs(y - sy) > 3) {
      const b = cnt.tree;
      add("tree", x, y);
      if (cnt.tree > b) p++;
    }
  }
  for (let i = 0, p = 0; i < 600 && p < 5; i++) {
    const x = sx + (hash3(sd, i, 5) % 51) - 25,
      y = sy + (hash3(sd, i, 6) % 41) - 20;
    const k = T.kindAt(x, y);
    if (k === T.K.rock || k === T.K.hill) {
      const b = cnt.rock;
      add("rock", x, y);
      if (cnt.rock > b) p++;
    }
  }
  for (let y = 0; y < T.h; y++)
    for (let x = 0; x < T.w; x++) {
      const k = T.kindAt(x, y),
        r = hash3(sd, x, y) / 4294967296;
      if ((k === T.K.hill || k === T.K.rock) && r > 0.7 && r < 0.9) add("ore", x, y);
      else if (k === T.K.rock && r > 0.9) add("vein", x, y);
      else if ((k === T.K.deep || k === T.K.shallow) && r < 0.2) {
        const d = coastDistance(x, y);
        if (d <= 1 && r < 0.06) add("salt", x, y);
        else if (d <= 12) add("fish", x, y);
      }
      if (k === T.K.grove && r < 0.15) add("tree", x, y);
      else if (k === T.K.meadow && r < 0.035) add("bush", x, y);
      else if (k === T.K.meadow && r > 0.985) add("tree", x, y);
      else if ((k === T.K.rock && r < 0.14) || (k === T.K.hill && r < 0.012)) add("rock", x, y);
      else if (k === T.K.crystal && r < 0.7) add("crystal", x, y);
      else if (k === T.K.meadow && r > 0.97 && r < 0.973) {
        for (const [dx, dy] of [
          [1, 0],
          [-1, 0],
          [0, 1],
          [0, -1],
        ])
          if (T.kindAt(x + dx, y + dy) === T.K.river) {
            add("spring", x, y);
            break;
          }
      }
    }
  if (cnt.spring < 2)
    for (const r of T.river.slice(5)) {
      if (cnt.spring >= 3) break;
      for (const [dx, dy] of [
        [1, 0],
        [-1, 0],
      ])
        if (T.kindAt(r.x + dx, r.y + dy) === T.K.meadow) {
          add("spring", r.x + dx, r.y + dy);
          break;
        }
    }

  items.push({
    kind: "put",
    col: "world",
    id: "now",
    body: {
      tick: 0,
      day: 0,
      season: 0,
      phase: "dawn",
      weather: "clear",
      rng: rng.state(),
      era: 0,
      trust: 25,
      seed,
    },
  });
  const ids = ["m0_1", "m0_2", "m0_3", "m0_4", "m0_5", "m0_6"];
  items.push({
    kind: "put",
    col: "tribes",
    id: t1,
    body: {
      name: TRIBE_NAMES[0],
      hue: TRIBE_HUES[0],
      elder: ids[0],
      project: "",
      tech: [],
      beliefs: {},
      progress: initialProgress(seed, t1),
    },
  });
  items.push({
    kind: "put",
    col: "structures",
    id: "s0_1",
    body: { kind: "nest", x: sx, y: sy, tribe: t1, progress: 100, level: 1, built: 0 },
  });
  items.push(...nodes);
  const near = [
    [0, 1],
    [1, 0],
    [-1, 0],
    [0, -1],
    [1, 1],
    [-1, 1],
  ];
  ids.forEach((id, i) => {
    const egg = i >= 4;
    const [dx, dy] = near[i];
    const x = T.walkable(sx + dx, sy + dy) ? sx + dx : sx,
      y = T.walkable(sx + dx, sy + dy) ? sy + dy : sy;
    const t = () => 35 + rng.int(40);
    items.push({
      kind: "put",
      col: "bembe",
      id,
      body: {
        name: makeName(rng, ph),
        x,
        y,
        tx: x,
        ty: y,
        age: egg ? 0 : 320 + rng.int(500),
        gen: 0,
        parent: "",
        tribe: t1,
        alive: true,
        stage: egg ? "egg" : "adult",
        hunger: 15,
        energy: 85,
        joy: 65,
        clean: 80,
        social: 60,
        fear: 0,
        faith: 20,
        mood: "calm",
        job: "idle",
        carry: "",
        words: 0,
        traits: { curious: t(), diligent: t(), pious: t(), bold: t() },
      },
    });
  });
  items.push(
    { kind: "add", cell: "food:t1", delta: "36" },
    { kind: "add", cell: "wood:t1", delta: "8" },
  );
  items.push({
    kind: "put",
    col: "chronicle",
    id: "0",
    body: { tick: 0, kind: "genesis", actors: [ids[0]], text: `${TRIBE_NAMES[0]}: ${ids.length}` },
  });
  return { items };
}

const phaseOf = (t) => {
  const f = (t % DAY) / DAY;
  return f < 0.12 ? "dawn" : f < 0.62 ? "day" : f < 0.78 ? "dusk" : "night";
};
function clockStep(C) {
  const now = C.mod("world", "now"),
    tick = C.tick;
  now.tick = tick;
  now.day = Math.floor(tick / DAY);
  now.season = Math.floor(now.day / 5) % 4;
  now.phase = phaseOf(tick);
  const override = C.mem.get("god:weather");
  if (override && override.expires > tick) {
    now.weather = ["clear", "rain", "storm", "drought"][override.value];
    return;
  }
  if (override) {
    now.weather = "clear";
    return;
  }
  const w = C.now0.weather;
  const setW = (name, ttl) => {
    C.remember("weather:" + name, 1, ttl);
    C.remember("wx:" + name, 1, ttl + 3);
  };
  if (w !== "clear") {
    if (!C.has("weather:" + w)) {
      if (C.has("wx:" + w)) now.weather = "clear";
      else setW(w, { rain: 140, storm: 70, drought: 320 }[w] || 100);
    }
  } else if (tick % 60 === 0) {
    const r = C.rng.f();
    if (now.season === 2 && r < 0.14) {
      now.weather = "drought";
      setW("drought", 320);
    } else if (r < 0.24) {
      now.weather = "rain";
      setW("rain", 120);
    } else if (r < 0.27) {
      now.weather = "storm";
      setW("storm", 60);
    }
  }
}
function uncanny(C) {
  const tr = C.get("world", "now").trust;
  if (tr >= -25 || !C.alive.length) return;
  if (!C.rng.chance(((-tr - 25) / 75) * 0.05)) return;
  const id = C.alive[C.rng.int(C.alive.length)];
  const m = C.get("bembe", id);
  C.fxAdd("glitch", m.x, m.y, { ids: [id] });
  const w = C.mod("bembe", id);
  w.tx = m.x;
  w.ty = m.y;
  w.job = "idle";
  w.mood = "afraid";
}

function whisper(C) {
  const tr = C.get("world", "now").trust;
  if (tr >= -25 || !C.alive.length || !C.rng.chance(((-tr - 25) / 75) * 0.03)) return;
  const id = C.alive[C.rng.int(C.alive.length)];
  speak(C, id, { s: "you", v: "see" }, "afraid", { to: "god" });
}

// Everyday babbling: a few bembe per tick talk about what they do and feel (cute babble that teaches words).
const JOB_TOPIC = {
  gather: { s: "we", v: "give", o: "food" },
  farm: { s: "we", v: "make", o: "food" },
  build: { s: "we", v: "make", o: "home" },
  sleep: { s: "we", v: "love", o: "home" },
  pray: { s: "we", v: "see", o: "god" },
  sing: { s: "we", v: "love", o: "light" },
  mourn: { s: "we", v: "see", o: "death" },
  think: { s: "we", v: "want", o: "why" },
  explore: { s: "we", v: "see", o: "out" },
  play: { s: "we", v: "love", o: "friend" },
  idle: { s: "we", v: "want", o: "more" },
};
function chatter(C) {
  const n = C.alive.length;
  if (!n) return;
  const expected = Math.min(0.6, 0.15 + n * 0.003);
  let k = Math.floor(expected) + (C.rng.f() < expected % 1 ? 1 : 0);
  while (k-- > 0) {
    const id = C.alive[C.rng.int(n)];
    const m = C.get("bembe", id);
    if (!m || m.stage === "egg" || m.stage === "bones") continue;
    let topic = JOB_TOPIC[m.job] || JOB_TOPIC.idle,
      mood = m.mood;
    if (m.hunger > 65) {
      topic = { s: "we", v: "want", o: "food" };
      mood = "sad";
    } else if (m.fear > 45) {
      topic = { s: "we", v: "see", o: "fear" };
      mood = "afraid";
    } else if (m.stage === "young") topic = { s: "we", v: "want", o: "more" };
    speak(C, id, topic, mood, { to: "all" });
  }
}

export function think(view, inbox = [], tickBudget) {
  const C = makeCtx(view, inbox, MAX_ITEMS);
  // Reserve mandatory patches before optional cue/co items consume C.room.
  C.mod("world", "now");
  for (const id of [...C.alive, ...C.eggIds, ...C.bones]) C.mod("bembe", id);
  C.deferCues = true;
  prepareFactions(C);
  clockStep(C);
  const giftStart = C.out.length;
  godStep(C);
  for (const it of C.out.slice(giftStart))
    if (it.kind === "add" && Number(it.delta) > 0)
      tally(C, it.cell.split(":")[0], "Gamma", Number(it.delta));
  for (const id of C.nIds) {
    const before = nodeStock(C.docs.nodes[id]),
      after = nodeStock(C.get("nodes", id) || { amount: 0 });
    for (const r of Object.keys(before))
      if (before[r] > (after[r] || 0)) tally(C, r, "Lost", before[r] - (after[r] || 0));
  }
  worldStep(C);
  const nodeIds = C.nIds;
  C.nIds = nodeIds.filter((id) => !C.has("blight:" + id));
  regrowStep(C);
  C.nIds = nodeIds;
  Object.defineProperty(C.mod("world", "now"), "unity", {
    configurable: true,
    value: Math.max(0, Math.min(1000, C.cell("world/now.unity"))),
  });
  unityLore(C, tribeStep);
  unityLife(C, lifeStep);
  conceptStep(C);
  unityLore(C, techStep);
  economyStep(C);
  factionsStep(C);
  unityStep(C);
  faithDay(C);
  uncanny(C);
  whisper(C);
  chatter(C);
  converse(C);
  humStep(C);
  chirpStep(C);
  flushWords(C);
  // chronicle: keep the last ~200 entries
  const keep = (k) => {
    const c = C.docs.chronicle[k];
    return (
      c &&
      (c.kind === "genesis" || (c.kind === "word" && String(c.text).startsWith("The first word")))
    );
  };
  const cks = Object.keys(C.docs.chronicle || {}).filter(
    (k) => !C.deleted.has("chronicle/" + k) && !keep(k),
  );
  const over =
    cks.length + [...C.created.keys()].filter((k) => k.startsWith("chronicle/")).length - 198;
  if (over > 0)
    cks
      .sort((a, b) => Number(a) - Number(b))
      .slice(0, over)
      .forEach((k) => C.del("chronicle", k));
  const now = C.mod("world", "now");
  let era = 0;
  for (const t of C.tIds) {
    const d = C.get("tribes", t);
    if (d) era = Math.max(era, eraOf(d));
  }
  now.era = Math.max(C.now0.era || 0, era);
  now.rng = C.rng.state();
  let items = factionItems(finish(C));
  if (items.length > C.max) {
    // keep structural items; shed trailing movement-only patches
    const over = items.length - C.max;
    let cut = 0;
    for (let i = items.length - 1; i >= 0 && cut < over; i--) {
      const it = items[i];
      if (
        it.kind === "patch" &&
        it.col === "bembe" &&
        Object.keys(it.set).every((k) => ["x", "y", "tx", "ty"].includes(k))
      ) {
        items.splice(i, 1);
        cut++;
      }
    }
  }
  return { items, speech: C.speech, fx: C.fx, chirps: C.chirps, flows: C.flows || {} };
}
