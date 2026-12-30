import { worldFromView } from "./world/state.mjs";
import { tribeParams, val } from "./minds/params.mjs";
import { eraOf } from "./minds/ctx.mjs";
// God: pure helpers (no DOM, no I/O). Everything the player does is built here as receipted commit items.
export const eraName = (tribe) => tribe?.progress?.name || "";

/** The living people's milestone, distinct from the world's historical record. */
export function eraDisplay(view) {
  const living = new Set(aliveBembe(view).map((m) => m.tribe));
  const leaders = Object.entries(view?.docs?.tribes || {})
    .filter(([id]) => living.has(id))
    .sort(([aid, a], [bid, b]) => eraOf(b) - eraOf(a) || (aid < bid ? -1 : aid > bid ? 1 : 0));
  const historical = Number(view?.docs?.world?.now?.era) || 0;
  if (!leaders.length)
    return { text: "—", title: "No living tribe", historical: `historical maximum ${historical}` };
  const [id, tribe] = leaders[0],
    ordinal = eraOf(tribe),
    p = tribe.progress;
  const text = `${ordinal}${eraName(tribe) ? " " + eraName(tribe) : ""}`;
  let title = `${tribe.name || id} (${id}) · native name pending migration`;
  if (p) {
    const earned = Math.max(0, p.total - (p.next - p.gap));
    const percent = Math.min(100, (100 * earned) / p.gap);
    title = `${tribe.name || id} (${id}) · ${earned}/${p.gap} practice toward era ${ordinal + 1} (${percent.toFixed(1)}%)`;
  }
  return {
    text,
    title,
    historical: historical > ordinal ? `historical maximum ${historical}` : "",
  };
}

export const POWERS = [
  { id: "feed", label: "Feed", key: "1", target: "tile", hint: "Drop food where you click" },
  { id: "rain", label: "Rain", key: "2", target: "none", hint: "Make it rain" },
  { id: "sun", label: "Sun", key: "3", target: "none", hint: "Clear the sky" },
  { id: "bless", label: "Bless", key: "4", target: "bemba", hint: "Lift one bemba's spirit" },
  {
    id: "smite",
    label: "Smite",
    key: "5",
    target: "bemba",
    confirm: true,
    hint: "Lightning. They will remember.",
  },
  { id: "gift", label: "Gift", key: "6", target: "none", hint: "Gift resources to the tribe" },
  {
    id: "name",
    label: "Name",
    key: "7",
    target: "bemba",
    text: true,
    hint: "Give one bemba a name",
  },
  {
    id: "inspect",
    label: "Inspect",
    key: "8",
    target: "bemba",
    readonly: true,
    hint: "Open the record",
  },
  {
    id: "terraform",
    label: "Terraform",
    key: "t",
    target: "bemba",
    hint: "Turn the selected tile into forest",
  },
  { id: "weather", label: "Weather", key: "w", target: "none", hint: "Rain for one day" },
  {
    id: "place",
    label: "Wonder",
    key: "o",
    target: "bemba",
    hint: "Place a mystery at the selected tile",
  },
  {
    id: "bless_many",
    label: "Bless many",
    key: "b",
    target: "bemba",
    hint: "Bless a disk around one bemba",
  },
  { id: "bless_all", label: "Bless all", key: "a", target: "none", hint: "Bless the island" },
];

const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const err = (code, msg) => Object.assign(new Error(msg), { code });
const num = (v, d = 0) => (Number.isFinite(+v) ? +v : d);
const now = (view) => view?.docs?.world?.now || {};
export const aliveBembe = (view) =>
  Object.entries(view?.docs?.bembe || {})
    .filter(([, m]) => m && m.alive && m.stage !== "bones")
    .map(([id, m]) => ({ id, ...m }));

/** Build one God act: {items, authority, inbox, label}. Throws {code:'bad_target'} on invalid targets. */
export function buildAct(kind, p, view) {
  const requestedKind = kind;
  p = { ...p };
  if (kind === "bless_many" || kind === "bless_all") {
    p.scope = kind === "bless_all" ? "all" : "many";
    kind = "bless";
  }
  // Existing covenant grants remain the authority boundary; new acts specialize these powers.
  const authority = {
    holder: "god",
    power: view.mandates?.some(
      (m) => m.holder === "god" && m.power === requestedKind && m.expires >= now(view).tick,
    )
      ? requestedKind
      : { terraform: "gift", place: "gift", weather: "rain" }[kind] || kind,
  };
  const w = now(view);
  const bemba = () => {
    const m = view?.docs?.bembe?.[p.target];
    if (!m || !m.alive) throw err("bad_target", "no such living bemba");
    return m;
  };
  switch (kind) {
    case "feed": {
      if (!Number.isInteger(p.x) || !Number.isInteger(p.y)) throw err("bad_target", "click a tile");
      return {
        authority,
        label: `Feed @${p.x},${p.y}`,
        items: [
          {
            kind: "put",
            col: "nodes",
            id: `gf${p.n | 0}`,
            body: { kind: "bush", x: p.x, y: p.y, amount: 30, regrow: 0 },
          },
          // Memories carry integer presence markers, as in the minds' fallback acts.
          { kind: "remember", key: `scent:${p.x},${p.y}`, value: 1, ttl: 12 },
        ],
        inbox: { kind: "food", x: p.x, y: p.y, applied: true },
      };
    }
    case "rain":
    case "sun":
      return {
        authority,
        label: kind === "rain" ? "Rain" : "Sun",
        items: [
          {
            kind: "patch",
            col: "world",
            id: "now",
            set: { weather: kind === "rain" ? "rain" : "clear" },
          },
        ],
        inbox: { kind, applied: true },
      };
    case "terraform": {
      const T = worldFromView(view),
        m = p.target && bemba();
      const x = p.x ?? m?.x,
        y = p.y ?? m?.y;
      if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= T.w || y >= T.h)
        throw err("bad_target", "click an island tile");
      const mode = p.tile ?? p.mode ?? "forest";
      const tile =
        { land: "meadow", water: "shallow", forest: "grove", raise: "hill", lower: "beach" }[
          mode
        ] || mode;
      if (!Object.hasOwn(T.K, tile)) throw err("bad_target", "unknown tile kind");
      const key = `terra:${x}:${y}`,
        old = num(view.cells?.[key]);
      const items = [{ kind: "add", cell: key, delta: String(T.K[tile] + 1 - old) }];
      const water = ["deep", "shallow", "river"].includes(tile);
      for (const [id, n] of Object.entries(view.docs.nodes || {}))
        if (n.x === x && n.y === y) items.push({ kind: "delete", col: "nodes", id });
      let cruel = false;
      if (water) {
        for (const [id, s] of Object.entries(view.docs.structures || {}))
          if (s.x === x && s.y === y) {
            items.push({ kind: "delete", col: "structures", id });
            cruel = true;
          }
        for (const m of aliveBembe(view).filter((m) => m.x === x && m.y === y)) {
          let nearest;
          for (let yy = 0; yy < T.h; yy++)
            for (let xx = 0; xx < T.w; xx++) {
              if (
                (xx !== x || yy !== y) &&
                T.walkable(xx, yy) &&
                (!nearest || Math.abs(xx - x) + Math.abs(yy - y) < nearest.d)
              )
                nearest = { x: xx, y: yy, d: Math.abs(xx - x) + Math.abs(yy - y) };
            }
          if (!nearest) throw err("bad_target", "no land for displaced bembe");
          items.push({
            kind: "patch",
            col: "bembe",
            id: m.id,
            set: { x: nearest.x, y: nearest.y, tx: nearest.x, ty: nearest.y },
          });
        }
      }
      if (tile === "grove" && Object.keys(view.docs.nodes || {}).length < 300)
        items.push({
          kind: "put",
          col: "nodes",
          id: `gt${p.n | 0}`,
          body: { kind: "tree", x, y, amount: 4, regrow: 70 },
        });
      return {
        authority,
        expected_head: view.head,
        label: `Terraform ${tile}`,
        items,
        inbox: { kind, x, y, cruel, applied: true },
      };
    }
    case "weather": {
      const weather = p.weather === "sun" ? "clear" : p.weather || "rain";
      if (!["rain", "clear", "storm", "drought"].includes(weather))
        throw err("bad_target", "unknown weather");
      const ticks = clamp(p.ticks | 0 || 200, 1, 400);
      return {
        authority,
        label: `Weather ${weather}`,
        items: [
          { kind: "patch", col: "world", id: "now", set: { weather } },
          {
            kind: "remember",
            key: "god:weather",
            value: ["clear", "rain", "storm", "drought"].indexOf(weather),
            ttl: ticks,
          },
        ],
        inbox: { kind, weather, ticks, applied: true },
      };
    }
    case "place": {
      const m = p.target && bemba(),
        T = worldFromView(view),
        x = p.x ?? m?.x,
        y = p.y ?? m?.y;
      if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= T.w || y >= T.h)
        throw err("bad_target", "click an island tile");
      if (Object.keys(view.docs.structures || {}).length >= 160)
        throw err("bad_target", "structure limit");
      return {
        authority,
        label: "Place wonder",
        items: [
          {
            kind: "put",
            col: "structures",
            id: `gw${p.n | 0}`,
            body: {
              kind: "wonder",
              x,
              y,
              tribe: m?.tribe || Object.keys(view.docs.tribes)[0],
              progress: 100,
              level: 1,
              built: w.tick,
            },
          },
        ],
        inbox: { kind, x, y, applied: true },
      };
    }
    case "bless": {
      const scope = p.scope || "one";
      if (!["one", "many", "all"].includes(scope))
        throw err("bad_target", "unknown blessing scope");
      const centre =
        scope === "one" || (scope === "many" && p.target) ? bemba() : { x: p.x, y: p.y };
      if (
        scope === "many" &&
        !p.ids &&
        (!Number.isInteger(centre.x) || !Number.isInteger(centre.y))
      )
        throw err("bad_target", "choose a blessing centre");
      if (
        p.ids &&
        (!Array.isArray(p.ids) ||
          p.ids.length > 24 ||
          p.ids.some((id) => !view.docs.bembe?.[id]?.alive))
      )
        throw err("bad_target", "choose at most 24 living bembe");
      const radius = clamp(p.r | 0 || 6, 1, 12);
      const ids = aliveBembe(view).filter(
        (m) =>
          scope === "all" ||
          (scope === "one"
            ? m.id === p.target
            : p.ids
              ? p.ids.slice(0, 24).includes(m.id)
              : (m.x - centre.x) ** 2 + (m.y - centre.y) ** 2 <= radius ** 2),
      );
      const items = ids.map((m) => ({
        kind: "patch",
        col: "bembe",
        id: m.id,
        set: {
          joy: clamp(
            m.joy +
              3 * val(tribeParams(w.seed, m.tribe, Object.keys(view.docs.tribes)[0]), "joy_step"),
            0,
            100,
          ),
          fear: clamp(num(m.fear) - 20, 0, 100),
          hunger: clamp(num(m.hunger) - 10, 0, 100),
          faith: clamp(num(m.faith) + (p.scope ? 4 : 15), -100, 100),
        },
      }));
      return {
        authority,
        label: `Bless ${scope}`,
        items,
        inbox: {
          kind: "bless",
          scope,
          ids: ids.map((m) => m.id),
          target: p.target,
          x: centre?.x,
          y: centre?.y,
          applied: true,
        },
      };
    }
    case "smite": {
      const m = bemba();
      return {
        authority,
        label: `Smite ${m.name}`,
        items: [
          {
            kind: "patch",
            col: "bembe",
            id: p.target,
            set: { alive: false, stage: "bones", job: "idle", mood: "grieving" },
          },
          { kind: "remember", key: `fear:${m.x},${m.y}`, value: 1, ttl: 60 },
          {
            kind: "patch",
            col: "world",
            id: "now",
            set: { trust: clamp(num(w.trust) - 12, -100, 100) },
          },
        ],
        inbox: { kind: "smite", target: p.target, x: m.x, y: m.y, applied: true },
      };
    }
    case "gift": {
      const tribes = Object.keys(view?.docs?.tribes || {});
      const t = p.tribe || tribes[0];
      if (!t) throw err("bad_target", "no tribe yet");
      const amt = String(clamp(p.amount | 0 || 25, 1, 500));
      return {
        authority,
        label: `Gift ${amt} each to ${t}`,
        items: ["food", "wood", "stone"].map((r) => ({
          kind: "add",
          cell: `${r}:${t}`,
          delta: amt,
        })),
        inbox: { kind: "gift", applied: true },
      };
    }
    case "name": {
      const m = bemba();
      const text = String(p.text || "")
        .replace(/[^\p{L}\p{N} '-]/gu, "")
        .trim()
        .slice(0, 16);
      if (!text) throw err("bad_target", "type a name");
      return {
        authority,
        label: `Name ${m.name} → ${text}`,
        items: [{ kind: "patch", col: "bembe", id: p.target, set: { name: text } }],
        inbox: { kind: "name", target: p.target, text, applied: true },
      };
    }
    default:
      throw err("bad_target", "unknown power " + kind);
  }
}

/** Dream presets applied to a fork. */
export function dreamItems(preset, view) {
  const items = [];
  if (preset === "drought")
    items.push({ kind: "patch", col: "world", id: "now", set: { weather: "drought" } });
  else if (preset === "plenty") {
    items.push({ kind: "patch", col: "world", id: "now", set: { weather: "clear" } });
    for (const t of Object.keys(view?.docs?.tribes || {}))
      for (const r of ["food", "wood", "stone"])
        items.push({ kind: "add", cell: `${r}:${t}`, delta: "300" });
  } else if (preset === "storm")
    items.push({ kind: "patch", col: "world", id: "now", set: { weather: "storm" } });
  return items;
}

// ---- petitions -------------------------------------------------------------------------------
export const isFinalPetition = (p, view) =>
  (now(view).era | 0) >= 6 && /\b(out|free|leave|release|let us)\b/i.test(`${p.concept} ${p.text}`);
export const petitionExpired = (p, tick) =>
  p.status === "expired" || (p.status === "open" && num(p.due, Infinity) < tick);
export function expiryItems(view) {
  const tick = num(now(view).tick);
  return Object.entries(view?.docs?.petitions || {})
    .filter(([, p]) => p.status === "open" && num(p.due, Infinity) < tick)
    .map(([id]) => ({ kind: "patch", col: "petitions", id, set: { status: "expired" } }));
}
/** Items that record God's decision on a petition. */
export function answerItems(pid, p, decision, answer = "") {
  const status = decision === "grant" ? "granted" : decision === "deny" ? "denied" : "answered";
  return [
    {
      kind: "patch",
      col: "petitions",
      id: pid,
      set: { status, answer: String(answer || status).slice(0, 80) },
    },
  ];
}
export const grantArgs = (p, tick, ttl = 300) => ({
  holder: p.tribe || p.from,
  power: p.concept,
  expires_tick: tick + ttl,
});

/** Confidence (0..1) that the player understands a word: fidelity of the word + how often it was seen. */
export function wordConfidence(word, seen = 0) {
  const fid = clamp(num(word?.fidelity, 0), 0, 100) / 100;
  const fam = 1 - Math.exp(-Math.max(0, seen) / 5);
  return clamp(0.45 * fid + 0.55 * fam, 0, 1);
}
function hash01(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return ((h >>> 0) % 1000) / 1000;
}
/** Translation that clears as the player learns: returns {text, confidence}. Deterministic. */
export function petitionWord(petition, words) {
  const c = petition.concept;
  return words?.[`${c}.${petition.tribe}`] || words?.[c] || null;
}
export function translate(petition, pid, words, seen) {
  const w = petitionWord(petition, words);
  const conf = wordConfidence(w, seen?.[petition.concept] || 0);
  const parts = String(petition.text || petition.concept || "").split(/(\s+)/);
  const text =
    conf >= 0.8
      ? parts.join("")
      : parts
          .map((tok, i) =>
            /^\s+$/.test(tok) || hash01(pid + ":" + i) < conf
              ? tok
              : "•".repeat(Math.min(5, tok.length)),
          )
          .join("");
  return {
    text: conf < 0.15 ? "• • •" + (petition.kind === "question" ? " ?" : "") : text,
    confidence: conf,
  };
}

// ---- analytics ---------------------------------------------------------------------------------
export function summarize(view, stats, prev, wallMs) {
  const alive = aliveBembe(view);
  const avg = (k) => (alive.length ? alive.reduce((s, m) => s + num(m[k]), 0) / alive.length : 0);
  const commits = num(stats?.commits),
    items = num(stats?.items);
  const dc = prev ? commits - prev.commits : 0,
    di = prev ? items - prev.items : 0,
    dt = prev ? Math.max(1, wallMs - prev.t) / 1000 : 1;
  return {
    t: wallMs,
    commits,
    items,
    population: alive.length,
    joy: avg("joy"),
    faith: avg("faith"),
    trust: num(now(view).trust),
    words: Object.keys(view?.docs?.words || {}).length,
    cps: prev ? dc / dt : 0,
    ipc: dc > 0 ? di / dc : prev?.ipc || 0,
    latency: num(stats?.last_commit_us) / 1000,
  };
}
export const pushSample = (hist, s, cap = 120) => {
  hist.push(s);
  if (hist.length > cap) hist.shift();
  return hist;
};
/** Normalized polyline points "x,y x,y …" in a w×h box. */
export function sparkPoints(values, w = 120, h = 28) {
  if (!values.length) return "";
  const lo = Math.min(...values),
    hi = Math.max(...values),
    span = hi - lo || 1;
  return values
    .map(
      (v, i) =>
        `${((i / Math.max(1, values.length - 1)) * w).toFixed(1)},${(h - 2 - ((v - lo) / span) * (h - 4)).toFixed(1)}`,
    )
    .join(" ");
}
export function ledgerByTribe(cells) {
  const out = {},
    global = {};
  for (const [k, v] of Object.entries(cells || {})) {
    const i = k.indexOf(":");
    if (i < 0) {
      global[k] = v;
      continue;
    }
    (out[k.slice(i + 1)] ||= {})[k.slice(0, i)] = v;
  }
  return { tribes: out, global };
}
export function dictionary(words, seen) {
  return Object.entries(words || {})
    .map(([concept, w]) => ({
      concept,
      form: w.form,
      uses: num(w.uses),
      fidelity: num(w.fidelity),
      seen: seen?.[concept] || 0,
      confidence: wordConfidence(w, seen?.[concept] || 0),
    }))
    .sort((a, b) => b.uses - a.uses || a.concept.localeCompare(b.concept));
}
/** Branch tree rows with depth, from stats.branches [{id, base, head, label}] (base = parent branch id or head). */
export function branchRows(branches, labels = {}) {
  const list = (branches || []).map((b) => ({
    ...b,
    label: b.label || labels[b.id] || (b.id === 1 ? "Reality" : "Dream " + b.id),
  }));
  return list.map((b) => ({ ...b, depth: b.id === 1 ? 0 : 1 }));
}

// ---- layers ---------------------------------------------------------------------------------
export const LAYERS = [
  { id: "records", n: 1, name: "Records", caps: ["records"], def: true },
  {
    id: "transactions",
    n: 2,
    name: "Transactions",
    caps: ["transactions", "atomic_commit", "commit"],
    def: true,
  },
  {
    id: "receipts",
    n: 3,
    name: "Receipts",
    caps: ["receipts", "idempotency", "replay"],
    def: true,
  },
  { id: "schema", n: 4, name: "Schema", caps: ["schema", "schemas"] },
  { id: "graph", n: 5, name: "Graph", caps: ["graph", "relations", "links"] },
  { id: "ledger", n: 6, name: "Ledger", caps: ["ledger", "numeric", "cells"] },
  { id: "memory", n: 7, name: "Memory / TTL", caps: ["memory", "ttl"] },
  { id: "snapshots", n: 8, name: "Snapshots", caps: ["snapshots", "pins", "pin"] },
  { id: "branches", n: 9, name: "Branches", caps: ["branches", "fork", "branch"] },
  { id: "journal", n: 10, name: "Journal", caps: ["journal", "changes"] },
  { id: "integrity", n: 11, name: "Integrity", caps: ["integrity", "checkpoint", "hash"] },
  { id: "authority", n: 12, name: "Authority", caps: ["authority", "mandates", "permissions"] },
  { id: "sql", n: 13, name: "SQL", caps: ["sql"] },
  { id: "language", n: 14, name: "Language", caps: ["language", "records"] },
  { id: "analytics", n: 15, name: "Analytics", caps: ["analytics", "stats"] },
];
/** → {state:'real'|'service'|'unavailable', reason}. Never lights a layer the engine did not report. */
export function layerAvailability(layer, caps) {
  if (!caps) return { state: "unavailable", reason: "engine not open" };
  for (const c of layer.caps) {
    const v = caps[c];
    if (v === "real" || v === "service") return { state: v, reason: "" };
  }
  const seen = layer.caps.find((c) => caps[c] === "unavailable");
  return {
    state: "unavailable",
    reason: seen ? `engine reports ${seen}: unavailable` : `engine did not report ${layer.caps[0]}`,
  };
}

// ---- integrity demo -------------------------------------------------------------------------------
export function tamperImage(b64) {
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (!bytes.length) throw err("bad_image", "empty image");
  for (const at of [Math.floor(bytes.length / 2), Math.floor(bytes.length / 3), bytes.length - 1])
    bytes[at] ^= 0xff;
  let s = "";
  for (let i = 0; i < bytes.length; i += 8192)
    s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s);
}
export const CHECKPOINT_FORMAT = "rural.bembe.checkpoint/1";
export function packCheckpoint(cp) {
  return JSON.stringify({
    format: CHECKPOINT_FORMAT,
    hash: cp.hash,
    bytes: cp.bytes,
    image: cp.image,
  });
}
export function unpackCheckpoint(text) {
  let o;
  try {
    o = JSON.parse(text);
  } catch {
    throw err("bad_file", "not a checkpoint file");
  }
  if (o?.format !== CHECKPOINT_FORMAT || typeof o.image !== "string")
    throw err("bad_file", "not a bembe checkpoint");
  return o;
}

// ---- sql console ---------------------------------------------------------------------------------
export const SQL_EXAMPLES = [
  "SELECT name, mood, hunger FROM bembe WHERE hunger > 70 ORDER BY hunger DESC LIMIT 10",
  "SELECT name, faith, job FROM bembe WHERE faith > 40 ORDER BY faith DESC LIMIT 10",
  "SELECT name, stage, age FROM bembe WHERE stage = 'elder' LIMIT 10",
  "SELECT kind, x, y, progress FROM structures WHERE progress < 100 LIMIT 10",
  "SELECT concept, form, fidelity FROM words ORDER BY fidelity DESC LIMIT 10",
];
/** Which bemba ids does a SQL result cover? (by id column or by unique name) */
export function sqlMatchIds(result, view) {
  if (!result?.columns || !result.rows) return [];
  const cols = result.columns,
    ids = new Set();
  const iId = cols.indexOf("id"),
    iName = cols.indexOf("name");
  const byName = {};
  for (const [id, m] of Object.entries(view?.docs?.bembe || {})) (byName[m.name] ||= []).push(id);
  for (const row of result.rows) {
    if (iId >= 0 && view?.docs?.bembe?.[String(row[iId])]) ids.add(String(row[iId]));
    else if (iName >= 0) for (const id of byName[row[iName]] || []) ids.add(id);
  }
  return [...ids];
}
export const fmtHead = (h) => (h == null ? "—" : String(h));
export const shortId = (s) => (s ? String(s).slice(0, 8) + "…" : "");
