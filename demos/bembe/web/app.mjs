// BEMBE app: boot -> (genesis) -> loop. The world lives in the RURAL wasm database; this file only orchestrates.
import { createDb, workerTransport, seedToU64, isTransportError } from "./db.mjs";
import { debug } from "./debug.mjs";
import * as god from "./god.mjs";
import { el } from "./ui/dom.mjs";
import { mountHud, mountPowerbar, mountChips, mountDrawer, mountOnboarding } from "./ui/hud.mjs";
import {
  mountPetitions,
  mountDreams,
  mountCrystals,
  mountSave,
  mountConsole,
} from "./ui/panels.mjs";
import { mountLayers, mountInsight } from "./ui/insight.mjs";
import { mountMenu } from "./ui/menu.mjs";
import { mountPlea } from "./ui/plea.mjs";
import {
  displayedView,
  displayedIdentity,
  createWatch,
  commitFreshAct,
} from "./world/projection.mjs";
import { mountLayout, layoutZones, measure as measureLayout } from "./ui/layout.mjs";

const TICK_MS = 600;
const params = new URLSearchParams(location.search);
const SEED = (params.get("seed") || "bembe").slice(0, 40);
const ls = {
  get(k, d) {
    try {
      const v = localStorage.getItem(k);
      return v == null ? d : JSON.parse(v);
    } catch {
      return d;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem(k, JSON.stringify(v));
    } catch {}
  },
};

const S = {
  phase: "probe",
  failure: "",
  notice: "",
  hasSave: false,
  seed: SEED,
  caps: null,
  engine: null,
  branch: 1,
  head: null,
  labels: {},
  live: null,
  view: null,
  pinView: null,
  stats: null,
  speed: 1,
  soundOn: false,
  drawer: false,
  pane: "Petitions",
  layers: ls.get("bembe.layers", {}),
  seen: ls.get("bembe.seen." + SEED, {}),
  selected: null,
  highlight: [],
  activePower: null,
  confirmingSmite: false,
  smiteOk: false,
  inbox: [],
  hist: [],
  changes: [],
  lastChangeHead: 0,
  receipts: [],
  refusals: [],
  lastAct: null,
  sqlResult: null,
  sqlError: null,
  traverseResult: null,
  saveInfo: null,
  mergeState: null,
  latencyMs: 0,
  rendererOk: false,
};
for (const L of god.LAYERS) if (!(L.id in S.layers)) S.layers[L.id] = !!L.def;

let db = null,
  minds = null,
  R = null,
  A = null,
  renderMod = null,
  terrainMod = null,
  rendererSeed = null,
  timer = null,
  mut = Promise.resolve(),
  prevSample = null,
  lastCps = 0;
const logError = (kind, e, extra = {}) =>
  debug.record(kind, e, { tick: S.live?.docs?.world?.now?.tick ?? null, branch: S.branch, extra });
const call = (o, m, ...a) => {
  try {
    return o && typeof o[m] === "function" ? o[m](...a) : undefined;
  } catch (e) {
    logError(m, e);
    console.warn("[bembe] " + m, e);
  }
};
const run = (fn) => {
  const p = mut.then(fn, fn);
  mut = p.catch(() => {});
  return p;
};

// ------------------------------------------------------------------ UI plumbing
let notifyTimer;
function notify(msg, kind = "info", ms = 4200) {
  const n = el("notice");
  n.textContent = msg;
  n.dataset.kind = kind;
  n.hidden = !msg;
  clearTimeout(notifyTimer);
  if (msg && ms)
    notifyTimer = setTimeout(() => {
      n.hidden = true;
    }, ms);
}
const fail = (msg) => {
  S.phase = "failed";
  S.failure = msg;
  clearTimeout(timer);
  renderAll();
};
const errText = (e) => `${e.code}${e.detail ? ": " + e.detail : ""}`;
function noteRefusal(e) {
  if (isTransportError(e)) return;
  S.refusals.unshift({
    code: e.code,
    detail: e.detail || "",
    op: e.op,
    tick: S.live?.docs?.world?.now?.tick | 0,
  });
  S.refusals.length = Math.min(S.refusals.length, 20);
}

let ui = {},
  panes = {},
  rafPending = false,
  layout = null;
function renderAll() {
  if (rafPending) return;
  rafPending = true;
  queueMicrotask(() => {
    rafPending = false;
    S.view = displayedView(S);
    for (const k of ["onboarding", "hud", "powerbar", "chips", "drawer", "plea"])
      try {
        ui[k]?.render();
      } catch (e) {
        logError("ui.render", e, { component: k });
        console.error(k, e);
      }
    renderBanner();
    layout?.schedule();
  });
}
function renderBanner() {
  const b = el("banner");
  if (S.watch) {
    b.hidden = false;
    b.dataset.kind = "crystal";
    b.firstChild.textContent = S.watch.status + " · read-only. ";
  } else if (S.pinView) {
    b.hidden = false;
    b.dataset.kind = "crystal";
    b.firstChild.textContent = `Memory crystal · head ${S.pinView.head} · read-only. `;
  } else if (S.branch !== 1) {
    b.hidden = false;
    b.dataset.kind = "dream";
    b.firstChild.textContent = `Dreaming: ${S.labels[S.branch] || "Dream " + S.branch}. Reality does not feel this. `;
  } else b.hidden = true;
}
const effectiveLayers = () =>
  Object.fromEntries(
    god.LAYERS.map((L) => [
      L.id,
      god.layerAvailability(L, S.caps).state !== "unavailable" && !!S.layers[L.id],
    ]),
  );
// Adapter between the app's render calls and render/renderer.mjs (created once the world's seed is known).
function ensureRenderer() {
  const seed = S.view?.docs?.world?.now?.seed;
  if (
    !renderMod?.createRenderer ||
    !terrainMod?.terrain ||
    seed == null ||
    rendererSeed === String(seed)
  )
    return;
  const canvas = el("world");
  try {
    const r = renderMod.createRenderer(canvas, {
      terrain: terrainMod.terrain(String(seed)),
      reducedMotion: matchMedia("(prefers-reduced-motion: reduce)").matches,
    });
    R?.raw.dispose?.();
    r.bindInput(canvas);
    r.start();
    const ms = god.aliveBembe(S.view);
    if (ms.length) {
      const cx = ms.reduce((a, m) => a + m.x, 0) / ms.length,
        cy = ms.reduce((a, m) => a + m.y, 0) / ms.length;
      r.camera.zoom = 4;
      r.camera.panTo(cx, cy, false);
    }
    rendererSeed = String(seed);
    S.rendererOk = true;
    R = {
      raw: r,
      setView(view, meta) {
        r.setView(view, meta.identity);
        r.setLayerData(layerData(meta));
      },
      setLayers: (l) => r.setLayers(l),
      setSelection: (id) => r.setSelection(id),
      setHighlight: (ids) => r.setHighlights(ids || []),
      speak: (sp) => r.pushSpeech(Array.isArray(sp) ? sp : [sp]),
      fx: (list) => r.pushFx(list),
      pick: (x, y) => r.pick(x, y),
      follow: (id) => r.camera.follow(id),
      resize() {
        r.resize?.();
      },
    };
    applyClock();
  } catch (e) {
    logError("renderer", e);
    console.error(e);
    S.notice = "Renderer failed: " + e.message;
  }
}
function layerData(meta) {
  const caps = Object.fromEntries(
    god.LAYERS.map((L) => [L.id, god.layerAvailability(L, S.caps).state]),
  );
  const st = S.watch ? {} : S.stats || {};
  return {
    layerCaps: caps,
    stats: st,
    commit: {
      head: S.view?.head,
      items: S.watch ? 0 : S.lastItems || 0,
      ms: S.watch ? 0 : S.latencyMs,
    },
    receipts: (S.watch ? [] : S.receipts)
      .slice(0, 8)
      .reverse()
      .map((r) => ({
        request_id: r.request_id,
        head: r.head,
        replayed: !!r.replayed,
        ok: !r.error,
        kind: r.power || r.label,
        x: r.x,
        y: r.y,
        text: r.error ? r.error : r.label,
      })),
    refusals: (S.watch ? [] : S.refusals)
      .slice(0, 6)
      .map((f) => ({ code: f.code, text: f.detail })),
    changes: S.watch ? S.watch.projection?.changes || [] : S.changes.slice(0, 24).reverse(),
    integrity: S.integrity || { ok: true },
    branches: {
      current: S.view?.branch,
      list: (st.branches || []).map((b) => ({
        ...b,
        label: S.labels[b.id] || b.label || (b.id === 1 ? "Reality" : "Dream " + b.id),
      })),
    },
    pins: st.pins || [],
    sql:
      !S.watch && S.sqlResult
        ? { text: S.sqlText, rows: S.sqlResult.rows?.length, scanned: S.sqlResult.plan?.scanned }
        : null,
    hud: layoutZones(),
  };
}
function pushRender() {
  el("world").style.visibility = S.view ? "" : "hidden";
  ensureRenderer();
  if (!R || !S.view) return;
  const meta = {
    identity: displayedIdentity(S),
    branch: S.view.branch,
    readOnly: !!(S.watch || S.pinView),
    tint: S.pinView ? "crystal" : S.branch !== 1 ? "dream" : null,
    layers: effectiveLayers(),
    caps: S.caps,
    stats: S.stats,
    changes: S.changes.slice(0, 24),
    receipts: S.receipts,
    refusals: S.refusals,
    highlight: S.highlight,
    selected: S.selected,
    mandates: S.view.mandates || [],
    latencyMs: S.latencyMs,
    hist: S.hist.slice(-60),
  };
  call(R, "setView", S.view, meta);
  call(R, "setLayers", meta.layers);
  call(R, "setSelection", S.selected);
  call(R, "setHighlight", S.highlight);
}

// ------------------------------------------------------------------ state refresh
async function refresh({ stats = true, changes = true } = {}) {
  S.live = await db.view({ branch: S.branch });
  S.head = S.live.head;
  if (stats) S.stats = await db.stats();
  if (changes && S.caps) {
    try {
      const r = await db.changes({ branch: S.branch, since_head: S.lastChangeHead });
      const ents = (r.entries || []).slice().sort((a, b) => b.head - a.head);
      if (ents.length) {
        S.changes = ents
          .concat(S.changes.filter((c) => c.head < ents[ents.length - 1].head))
          .slice(0, 80);
        S.lastChangeHead = ents[0].head;
      }
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) throw e;
    }
  }
  if (stats) {
    const s = god.summarize(S.live, S.stats, prevSample, performance.now());
    prevSample = s;
    god.pushSample(S.hist, s);
  }
  if (S.highlight.length && !S.sqlResult && !S.traverseResult) S.highlight = [];
  S.view = displayedView(S);
  pushRender();
  renderAll();
}

// ------------------------------------------------------------------ the loop
// SPEC 8.3: tell audio + renderer how fast time runs (boot, speed change, pause, tab hide/show).
function applyClock() {
  const speed = S.speed,
    c = {
      tickMs: TICK_MS / Math.max(1, speed || 1),
      paused: !!S.watch || speed === 0 || document.hidden || S.phase !== "running",
      speed,
    };
  call(A, "setClock", c);
  call(R?.raw, "setClock", c);
}
const interval = () => TICK_MS / Math.max(1, S.speed);
function schedule() {
  clearTimeout(timer);
  applyClock();
  if (S.watch || S.phase !== "running" || S.speed === 0 || document.hidden) return;
  timer = setTimeout(async () => {
    await tick();
    schedule();
  }, interval());
}
async function tick() {
  if (S.watch || S.pinView || S.phase !== "running") return;
  try {
    await run(async () => {
      if (S.watch) return;
      const br = S.branch;
      const view =
        S.live && S.live.branch === br && S.live.head === S.head
          ? S.live
          : await db.view({ branch: br });
      S.live = view;
      const inbox = S.inbox.splice(0);
      let out;
      try {
        out = minds.think(view, inbox, 24);
      } catch (e) {
        logError("think", e);
        S.inbox.unshift(...inbox);
        console.error("[bembe] think failed", e);
        notify("A mind faltered: " + e.message, "warn");
        return;
      }
      const items = out.items.concat(
        god
          .expiryItems(view)
          .filter((x) => !out.items.some((y) => y.col === "petitions" && y.id === x.id)),
      );
      const t0 = performance.now();
      try {
        const res = await db.commit({
          branch: br,
          expected_head: view.head,
          request_id: db.nextId(),
          actor: "minds",
          items,
        });
        S.latencyMs = performance.now() - t0;
        S.lastItems = items.length;
        S.head = res.receipt.head;
      } catch (e) {
        logError("app", e);
        if (isTransportError(e)) throw e;
        S.inbox.unshift(...inbox);
        noteRefusal(e);
        if (e.code !== "head_conflict") notify(`Minds' commit refused: ${errText(e)}`, "warn");
        await refresh();
        return;
      }
      await refresh();
      const positions = Object.fromEntries(
        god.aliveBembe(S.live).map((m) => [m.id, { x: m.x, y: m.y, stage: m.stage, age: m.age }]),
      );
      for (const sp of out.speech || []) {
        if (sp.concept)
          for (const c of String(sp.concept).split(/\s+/)) if (c) S.seen[c] = (S.seen[c] || 0) + 1;
        call(R, "speak", sp);
      }
      const cv = el("world"),
        listener = R?.raw?.camera?.screenToWorld(cv.clientWidth / 2, cv.clientHeight / 2) || null;
      if (out.speech?.length) call(A, "speak", out.speech, { positions, listener });
      if (out.chirps?.length) {
        call(A, "chirp", out.chirps, { positions, listener });
        call(R?.raw, "pushChirps", out.chirps);
      }
      const wn = S.live.docs.world.now;
      call(A, "setWorld", {
        era: wn.era | 0,
        trust: ((wn.trust | 0) + 100) / 200,
        phase: wn.phase,
        weather: wn.weather,
        population: god.aliveBembe(S.live).length,
        lore: Object.keys(S.live.docs.words || {}).length / 40,
      });
      if (out.speech?.length) ls.set("bembe.seen." + SEED, S.seen);
      if (out.fx?.length) {
        call(R, "fx", out.fx);
        for (const f of out.fx) call(A, "cue", f, { listener });
      }
      call(A, "cue", "commit", { items: items.length });
    });
  } catch (e) {
    logError("app", e);
    engineLost(e);
  }
}
function engineLost(e, context = "") {
  console.error(e);
  if (isTransportError(e))
    fail(
      `${context}Engine connection lost (${errText(e)}). Reload to restart; the world is in the database, not here.`,
    );
  else notify(errText(e), "warn");
}

// ------------------------------------------------------------------ God acts
async function sendCommit(args, label, inbox, { replay = false, rebuild = null } = {}) {
  return run(async () => {
    if (S.watch) return null;
    let args2 = replay ? args : { ...args, expected_head: S.head };
    let res;
    try {
      if (!replay && rebuild) {
        if (args.branch !== S.branch || S.pinView) return null;
        const initial = rebuild(S.live);
        args2 = {
          ...args2,
          expected_head: S.live.head,
          items: initial.items,
          authority: initial.authority,
        };
        label = initial.label;
        inbox = initial.inbox;
      }
      const committed = await commitFreshAct(db, args2, replay ? null : rebuild, async () => {
        await refresh({ stats: false, changes: false });
        return S.live;
      });
      res = committed.result;
      args2 = committed.args;
      if (committed.built) {
        label = committed.built.label;
        inbox = committed.built.inbox;
      }
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) throw e;
      noteRefusal(e);
      S.receipts.unshift({
        label,
        request_id: args.request_id,
        error: e.code,
        detail: e.detail || "",
        power: args.authority?.power,
      });
      call(A, "cue", "refuse", { code: e.code });
      call(R, "fx", [{ kind: "glitch", x: 48, y: 32, text: e.code }]);
      S.receipts.length = Math.min(S.receipts.length, 12);
      renderAll();
      return null;
    }
    if (!replay) S.lastAct = { args: args2, label, inbox };
    S.head = res.receipt.head;
    S.receipts.unshift({
      label,
      request_id: res.receipt.request_id,
      head: res.receipt.head,
      replayed: !!res.receipt.replayed,
      applied: res.applied,
      power: args.authority?.power,
      x: inbox?.x ?? S.lastAct?.inbox?.x,
      y: inbox?.y ?? S.lastAct?.inbox?.y,
    });
    S.receipts.length = Math.min(S.receipts.length, 12);
    if (!res.receipt.replayed && inbox) S.inbox.push(inbox);
    call(A, "cue", res.receipt.replayed ? "replay" : "receipt", { power: args.authority?.power });
    await refresh();
    return res;
  }).catch((e) => {
    engineLost(e);
    return null;
  });
}
async function act(kind, p = {}, { replay = false } = {}) {
  if (S.watch || S.pinView) return notify("Displayed island is read-only.", "warn");
  if (replay && S.lastAct)
    return sendCommit(S.lastAct.args, S.lastAct.label + " (replay)", null, { replay: true });
  let built;
  try {
    built = god.buildAct(kind, { ...p, n: db.idCounter() + 1 }, S.live);
  } catch (e) {
    logError("app", e);
    return notify(e.message, "warn");
  }
  const args = {
    branch: S.branch,
    expected_head: S.head,
    request_id: db.nextId(),
    actor: "god",
    authority: built.authority,
    items: built.items,
  };
  const n = db.idCounter();
  const res = await sendCommit(args, built.label, built.inbox, {
    rebuild: (view) => god.buildAct(kind, { ...p, n }, view),
  });
  if (res && built.inbox?.x != null)
    call(R, "fx", [
      {
        kind: kind === "smite" ? "smite" : kind === "bless" ? "bless" : "discover",
        x: built.inbox.x,
        y: built.inbox.y,
      },
    ]);
  return res;
}

// God's powers are mandates too: the engine refuses any God act without a live grant.
const GOD_POWERS = [
  "feed",
  "rain",
  "sun",
  "bless",
  "smite",
  "gift",
  "name",
  "dream",
  "answer",
  "grant",
];
async function ensureCovenant() {
  const tick = S.live?.docs?.world?.now?.tick | 0;
  const live = new Set(
    (S.live?.mandates || [])
      .filter((m) => m.holder === "god" && (m.expires | 0) > tick)
      .map((m) => m.power),
  );
  const missing = GOD_POWERS.filter((p) => !live.has(p));
  for (const power of missing) {
    try {
      await run(() =>
        db.grant({ holder: "god", power, expires_tick: tick + 1000000, request_id: db.nextId() }),
      );
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) throw e;
      noteRefusal(e);
    }
  }
  if (!missing.length) return false;
  S.receipts.unshift({
    label: `Covenant: God holds ${missing.length} powers`,
    request_id: "",
    head: S.head,
    applied: missing.length,
    power: "grant",
  });
  await refresh();
  return true;
}

// ------------------------------------------------------------------ actions
const watch = createWatch({
  update(value) {
    S.watch = value;
    S.view = displayedView(S);
    S.activePower = null;
    S.selected = null;
    pushRender();
    schedule();
    renderAll();
  },
});
const actions = {
  watchIsland(node, island) {
    return run(() => watch.watch(node, island));
  },
  returnLocal() {
    watch.stop();
    S.watch = null;
    S.view = displayedView(S);
    pushRender();
    schedule();
    renderAll();
  },
  refreshUi: () => renderAll(),
  setSpeed(s) {
    S.speed = s;
    ls.set("bembe.speed", s);
    schedule();
    renderAll();
  },
  toggleSound() {
    S.soundOn = !S.soundOn;
    call(A, S.soundOn ? "enable" : "disable");
    renderAll();
  },
  toggleDrawer(open) {
    S.drawer = typeof open === "boolean" ? open : !S.drawer;
    renderAll();
    if (!S.drawer) el("menu-btn")?.focus();
  },
  openPane(n) {
    S.pane = n;
    S.drawer = true;
    renderAll();
  },
  setLayer(id, on) {
    S.layers[id] = on;
    ls.set("bembe.layers", S.layers);
    pushRender();
    renderAll();
  },
  select(id) {
    S.selected = id;
    if (id) call(A, "cue", "select");
    pushRender();
    renderAll();
  },
  usePower(id) {
    const p = god.POWERS.find((x) => x.id === id);
    if (S.watch || S.pinView) return;
    if (p.target === "none") return act(id, {}, { replay: shiftDown });
    if (p.readonly && S.selected) {
      S.activePower = null;
      S.insightSub = "Record";
      return actions.openPane("Insight");
    }
    S.activePower = S.activePower === id ? null : id;
    S.confirmingSmite = false;
    if (S.activePower === "name") ui.powerbar.nameInput?.focus();
    renderAll();
  },
  powerNameSubmit(text) {
    if (!S.selected) return notify("Click a bemba first.", "warn");
    act("name", { target: S.selected, text });
    ui.powerbar.nameInput.value = "";
  },
  confirmSmite(yes) {
    const t = S.confirmingSmite;
    S.confirmingSmite = false;
    if (yes && t) {
      S.smiteOk = true;
      act("smite", { target: t.target });
    }
    renderAll();
  },
  clearHighlight() {
    S.highlight = [];
    S.sqlResult = null;
    S.traverseResult = null;
    pushRender();
    renderAll();
  },
  async begin(useSave) {
    if (S.watch) return notify("Return to the local island before hatching.", "warn");
    call(A, "enable");
    S.soundOn = true;
    ls.set("bembe.sound", true);
    try {
      if (useSave) {
        const ok = await actions.restoreLocal(true);
        if (!ok || S.phase === "failed") return;
      } else {
        const v = await db.view({ branch: S.branch });
        if (!v.docs?.world?.now) {
          if (!minds)
            return fail(
              "Minds module missing (web/minds/index.mjs): the egg cannot be designed. Nothing is faked in its place.",
            );
          const g = minds.genesis(SEED);
          await db.commit({
            branch: S.branch,
            expected_head: v.head,
            request_id: db.nextId(),
            actor: "genesis",
            items: g.items,
          });
          call(A, "cue", "hatch");
        }
      }
      S.phase = "running";
      S.speed = ls.get("bembe.speed", 1);
      if (!useSave) {
        await refresh();
        await ensureCovenant();
      }
      schedule();
      renderAll();
    } catch (e) {
      logError("app", e);
      console.error(e);
      isTransportError(e)
        ? fail("Engine failure: " + errText(e))
        : fail("Genesis refused: " + errText(e));
    }
  },
  async decide(pid, decision, answer) {
    if (S.watch || S.pinView) return;
    const p = S.live?.docs?.petitions?.[pid];
    if (!p) return;
    const tick = S.live.docs.world.now.tick | 0;
    try {
      if (decision === "grant") {
        const g = god.grantArgs(p, tick);
        const m = await run(() => db.grant({ ...g, request_id: db.nextId() }));
        S.receipts.unshift({
          label: `Mandate: ${g.holder} may ${g.power} until t${g.expires_tick}`,
          request_id: m.receipt?.request_id || m.request_id || "",
          head: m.receipt?.head ?? m.head ?? S.head,
          applied: 1,
          power: "grant",
        });
        call(A, "cue", "receipt", {});
      }
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) return engineLost(e);
      noteRefusal(e);
      S.receipts.unshift({
        label: `Grant ${p.concept}`,
        error: e.code,
        detail: e.detail || "",
        request_id: "",
      });
      renderAll();
      return;
    }
    const args = {
      branch: S.branch,
      expected_head: S.head,
      request_id: db.nextId(),
      actor: "god",
      authority: { holder: "god", power: decision === "grant" ? "grant" : "answer" },
      items: god.answerItems(pid, p, decision, answer),
    };
    await sendCommit(
      args,
      `${decision === "deny" ? "Deny" : decision === "grant" ? "Grant" : "Answer"}: ${p.concept}`,
      {
        kind: "answer",
        petition: pid,
        answer: decision === "answer" ? answer : decision === "grant" ? "granted" : "denied",
      },
    );
  },
  // ---- dreams
  async fork(preset) {
    if (S.watch) return;
    try {
      const f = await run(() => db.fork({ from_branch: S.branch, request_id: db.nextId() }));
      S.labels[f.branch] = preset ? `Dream ${f.branch} (${preset})` : `Dream ${f.branch}`;
      if (preset) {
        const v = await db.view({ branch: f.branch });
        await db.commit({
          branch: f.branch,
          expected_head: v.head,
          request_id: db.nextId(),
          actor: "god",
          authority: { holder: "god", power: "dream" },
          items: god.dreamItems(preset, v),
        });
      }
      call(A, "cue", "dream");
      await actions.switchBranch(f.branch);
    } catch (e) {
      logError("app", e);
      isTransportError(e) ? engineLost(e) : notify("Fork refused: " + errText(e), "warn");
    }
  },
  async switchBranch(id, { propagateRefreshError = false } = {}) {
    if (S.watch) return;
    S.branch = id;
    S.pinView = null;
    S.live = null;
    S.head = null;
    S.lastChangeHead = 0;
    S.changes = [];
    S.highlight = [];
    S.selected = null;
    S.activePower = null;
    try {
      await run(() => refresh());
    } catch (e) {
      if (propagateRefreshError) throw e;
      logError("app", e);
      engineLost(e);
    }
  },
  async mergeBranch(source, policy) {
    if (S.watch) return;
    try {
      const r = await run(() => db.merge({ source, target: 1, request_id: db.nextId(), policy }));
      S.mergeState = {
        source,
        label: S.labels[source],
        status: r.conflicts?.length
          ? `applied ${r.applied} with ${r.conflicts.length} conflict(s) resolved by "${policy}"`
          : `clean, applied ${r.applied}`,
        conflicts: r.conflicts || [],
      };
      call(A, "cue", "merge");
      await actions.switchBranch(1);
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) return engineLost(e);
      noteRefusal(e);
      S.mergeState = {
        source,
        label: S.labels[source],
        status: errText(e),
        conflicts: e.reply?.conflicts || [],
        needsPolicy: e.code === "merge_conflict",
      };
      renderAll();
    }
  },
  clearMerge() {
    S.mergeState = null;
    renderAll();
  },
  async dropBranch(id) {
    if (S.watch) return;
    try {
      await run(() => db.drop({ branch: id, request_id: db.nextId() }));
      delete S.labels[id];
      if (S.branch === id) await actions.switchBranch(1);
      else {
        S.stats = await db.stats();
        renderAll();
      }
    } catch (e) {
      logError("app", e);
      isTransportError(e) ? engineLost(e) : notify("Drop refused: " + errText(e), "warn");
    }
  },
  // ---- crystals
  async pinNow() {
    if (S.watch) return;
    try {
      await run(() => db.pin({ branch: S.branch }));
      call(A, "cue", "crystal");
      S.stats = await db.stats();
      renderAll();
    } catch (e) {
      logError("app", e);
      isTransportError(e) ? engineLost(e) : notify("Pin refused: " + errText(e), "warn");
    }
  },
  async viewPin(pin, head) {
    if (S.watch) return;
    try {
      const v = await run(() => db.view({ branch: S.branch, pin }));
      S.pinView = { pin, head, view: v };
      S.view = v;
      pushRender();
      renderAll();
    } catch (e) {
      logError("app", e);
      isTransportError(e) ? engineLost(e) : notify("Cannot open crystal: " + errText(e), "warn");
    }
  },
  leavePin() {
    if (S.watch || !S.pinView) return;
    S.pinView = null;
    S.view = displayedView(S);
    pushRender();
    renderAll();
  },
  async unpin(pin) {
    if (S.watch) return;
    try {
      await run(() => db.unpin({ pin }));
      if (S.pinView?.pin === pin) actions.leavePin();
      S.stats = await db.stats();
      renderAll();
    } catch (e) {
      logError("app", e);
      isTransportError(e) ? engineLost(e) : notify("Unpin refused: " + errText(e), "warn");
    }
  },
  // ---- save / restore / tamper
  async saveCheckpoint() {
    try {
      const cp = await run(() => db.checkpoint());
      await idbPut("checkpoint", cp).catch(() => {});
      S.hasSave = true;
      const blob = new Blob([god.packCheckpoint(cp)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `bembe-${S.live?.docs?.world?.now?.tick ?? 0}-${String(cp.hash).slice(0, 8)}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
      S.saveInfo = { ...S.saveInfo, checkpoint: { bytes: cp.bytes, hash: cp.hash }, error: null };
      renderAll();
    } catch (e) {
      logError("app", e);
      isTransportError(e)
        ? engineLost(e)
        : ((S.saveInfo = { error: "Checkpoint refused: " + errText(e) }), renderAll());
    }
  },
  async restoreImage(image) {
    if (S.watch) return false;
    let restored;
    try {
      restored = await run(() => db.restore({ image }));
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) {
        engineLost(e);
        return false;
      }
      noteRefusal(e);
      S.saveInfo = {
        ...S.saveInfo,
        error:
          e.code === "integrity"
            ? "Refused: integrity check failed. The world was not changed."
            : "Restore refused: " + errText(e),
      };
      renderAll();
      return false;
    }
    S.displayEpoch = (S.displayEpoch || 1) + 1;
    S.saveInfo = { ...S.saveInfo, restored, error: null, tamper: null };
    call(A, "cue", "restore");
    const reportRefreshError = (e) => {
      logError("app", e);
      const detail = e?.code ? errText(e) : e?.message || String(e);
      const error = "Could not refresh the restored world: " + detail;
      S.saveInfo = { ...S.saveInfo, error };
      if (isTransportError(e)) engineLost(e, "World restored. Could not refresh the display. ");
      else notify(error, "warn");
      renderAll();
    };
    let branchRefreshFailed = false;
    try {
      try {
        await actions.switchBranch(1, { propagateRefreshError: true });
      } catch (e) {
        if (isTransportError(e)) throw e;
        reportRefreshError(e);
        branchRefreshFailed = true;
        // Stats can fail after the restored view has already loaded.
        if (!S.live) await run(() => refresh({ stats: false, changes: false }));
      }
      const covenantRefreshed = await ensureCovenant();
      if (branchRefreshFailed && !covenantRefreshed) await run(() => refresh());
    } catch (e) {
      if (branchRefreshFailed && S.live && !isTransportError(e)) {
        S.view = displayedView(S);
        pushRender();
      }
      reportRefreshError(e);
    }
    return true;
  },
  async restoreFile(file) {
    try {
      const o = god.unpackCheckpoint(await file.text());
      return await actions.restoreImage(o.image);
    } catch (e) {
      logError("app", e);
      S.saveInfo = { ...S.saveInfo, error: e.message };
      renderAll();
    }
  },
  async restoreLocal(quiet) {
    const cp = await idbGet("checkpoint").catch(() => null);
    if (!cp) {
      if (!quiet) {
        S.saveInfo = { ...S.saveInfo, error: "No local checkpoint." };
        renderAll();
      }
      return false;
    }
    return actions.restoreImage(cp.image);
  },
  async tamperTest() {
    if (S.watch) return;
    try {
      await run(async () => {
        const cp = await db.checkpoint();
        const v0 = await db.view({ branch: 1 });
        let refused = false,
          code = "",
          detail = "";
        try {
          await db.restore({ image: god.tamperImage(cp.image) });
          detail = "engine accepted a corrupted image";
        } catch (e) {
          logError("app", e);
          if (isTransportError(e)) throw e;
          refused = true;
          code = e.code;
          detail = e.detail || "";
        }
        const v1 = await db.view({ branch: 1 });
        S.saveInfo = {
          ...S.saveInfo,
          error: null,
          tamper: {
            refused,
            code,
            detail,
            before: v0.head,
            after: v1.head,
            hashBefore: v0.hash,
            hashAfter: v1.hash,
            same: v0.hash === v1.hash && v0.head === v1.head,
          },
        };
        call(A, "cue", refused ? "refuse" : "glitch");
        if (refused) call(R, "fx", [{ kind: "glitch", x: 48, y: 32, text: code }]);
        S.integrity = { ok: false };
        setTimeout(() => {
          S.integrity = { ok: true, restored: true };
          pushRender();
        }, 1600);
      });
      await refresh();
      renderAll();
    } catch (e) {
      logError("app", e);
      engineLost(e);
    }
  },
  // ---- console
  async runSql(text) {
    S.sqlError = null;
    try {
      const r = await run(() => db.sql({ branch: S.branch, text }));
      S.sqlResult = r;
      S.sqlText = text;
      S.traverseResult = null;
      S.highlight = god.sqlMatchIds(r, S.live);
      call(A, "cue", "query");
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) return engineLost(e);
      noteRefusal(e);
      S.sqlError = errText(e);
      S.sqlResult = null;
    }
    pushRender();
    renderAll();
  },
  async traverseSelected(rel) {
    if (!S.selected) {
      S.sqlError = "Select a bemba first.";
      renderAll();
      return;
    }
    S.sqlError = null;
    try {
      const from = "bembe/" + S.selected;
      const r = await run(() => db.traverse({ branch: S.branch, from, rel, depth: 3 }));
      S.traverseResult = { ...r, rel, from };
      S.sqlResult = null;
      S.highlight = (r.nodes || []).map((n) =>
        String(typeof n === "string" ? n : n.id || n.key).replace(/^bembe\//, ""),
      );
    } catch (e) {
      logError("app", e);
      if (isTransportError(e)) return engineLost(e);
      S.sqlError = errText(e);
    }
    pushRender();
    renderAll();
  },
};

// ------------------------------------------------------------------ IndexedDB (checkpoint)
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open("bembe", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbPut(k, v) {
  const d = await idb();
  return new Promise((res, rej) => {
    const t = d.transaction("kv", "readwrite");
    t.objectStore("kv").put(v, k);
    t.oncomplete = res;
    t.onerror = () => rej(t.error);
  });
}
async function idbGet(k) {
  const d = await idb();
  return new Promise((res, rej) => {
    const q = d.transaction("kv").objectStore("kv").get(k);
    q.onsuccess = () => res(q.result);
    q.onerror = () => rej(q.error);
  });
}

// ------------------------------------------------------------------ input
let shiftDown = false;
function canvasPoint(e) {
  const c = el("world").getBoundingClientRect();
  return { x: e.clientX - c.left, y: e.clientY - c.top };
}
function nearestBemba(tile) {
  let best = null,
    bd = 9;
  for (const m of god.aliveBembe(S.view)) {
    const d = (m.x - tile.x) ** 2 + (m.y - tile.y) ** 2;
    if (d < bd) {
      bd = d;
      best = m.id;
    }
  }
  return best;
}
function onPick(hit) {
  if (S.phase !== "running") return;
  const e = { shiftKey: shiftDown };
  const tile = hit.x != null ? { x: Math.floor(hit.x), y: Math.floor(hit.y) } : null;
  const mid = hit.kind === "bemba" ? hit.id : tile ? nearestBemba(tile) : null;
  const p = god.POWERS.find((x) => x.id === S.activePower);
  if (!p) return actions.select(mid || null);
  if (p.target === "tile") {
    if (!tile) return notify("The renderer cannot map this click to a tile.", "warn");
    act("feed", { x: tile.x | 0, y: tile.y | 0 }, { replay: e.shiftKey });
  } else if (p.target === "bemba") {
    if (!mid) return notify("No bemba there.", "warn");
    actions.select(mid);
    if (p.readonly) {
      S.insightSub = "Record";
      actions.openPane("Insight");
      return;
    }
    if (p.text) return ui.powerbar.nameInput.focus();
    if (p.id === "smite" && !S.smiteOk) {
      S.confirmingSmite = { target: mid };
      return renderAll();
    }
    act(p.id, { target: mid }, { replay: e.shiftKey });
  }
}
function onKey(e) {
  if (e.target.closest?.("input,textarea,select")) return;
  shiftDown = e.shiftKey;
  if (e.key === "Escape") {
    if (S.confirmingSmite) S.confirmingSmite = false;
    else if (S.activePower) S.activePower = null;
    else if (S.drawer) S.drawer = false;
    else if (S.pinView) actions.leavePin();
    renderAll();
    return;
  }
  if (S.phase !== "running" || e.metaKey || e.ctrlKey || e.altKey) return;
  const p = god.POWERS.find((x) => x.key === e.key);
  if (p) {
    shiftDown = e.shiftKey;
    actions.usePower(p.id);
    return e.preventDefault();
  }
  if (e.key === " " && e.target === document.body) {
    actions.setSpeed(S.speed ? 0 : 1);
    e.preventDefault();
  }
  if (e.key === "Enter" && e.target.id === "world" && S.activePower === "feed") {
    const m = S.view?.docs?.bembe?.[S.selected];
    if (m) act("feed", { x: m.x, y: m.y });
  }
}

// ------------------------------------------------------------------ boot
async function lazy(path, label) {
  try {
    return await import(path);
  } catch (e) {
    logError("module.import", e, { module: label });
    console.warn(`[bembe] ${label} unavailable`, e);
    S.missing = (S.missing || []).concat(label);
    return null;
  }
}
async function boot() {
  window.BEMBE = { debug, version: "rural.bembe/1" };
  console.info(
    "BEMBE debug log: BEMBE.debug.copy() copies all errors; BEMBE.debug.text() prints them",
  );
  const canvas = el("world");
  canvas.addEventListener("bembe-pick", (e) => onPick(e.detail || {}));
  canvas.addEventListener("pointermove", (e) => {
    const pt = canvasPoint(e);
    R?.raw.setCursor?.(pt.x, pt.y);
  });
  panes = {
    Petitions: mountPetitions({ S, actions }),
    Dreams: mountDreams({ S, actions }),
    Crystals: mountCrystals({ S, actions }),
    Save: mountSave({ S, actions }),
    Console: mountConsole({ S, actions }),
    Layers: mountLayers({ S, actions }),
    Insight: mountInsight({ S, actions }),
  };
  const ctx = { S, actions, db: null };
  ui = {
    onboarding: mountOnboarding(ctx),
    hud: mountHud(ctx),
    powerbar: mountPowerbar(ctx),
    chips: mountChips(ctx),
    desktop: params.get("desktop") === "1" ? mountMenu({ ...ctx, panes }) : null,
    drawer: mountDrawer(ctx, panes),
    plea: mountPlea({ ...ctx, onNew: () => call(A, "cue", { kind: "petition" }) }),
  };
  el("banner-return").addEventListener("click", () =>
    S.watch ? actions.returnLocal() : S.pinView ? actions.leavePin() : actions.switchBranch(1),
  );
  document.addEventListener("keydown", onKey);
  document.addEventListener("keyup", (e) => {
    shiftDown = e.shiftKey;
  });
  document.addEventListener("visibilitychange", schedule);
  window.addEventListener("resize", () => call(R, "resize"));
  layout = mountLayout(() => {
    if (R && S.view) call(R.raw, "setLayerData", layerData());
  });
  if (matchMedia("(prefers-reduced-motion: reduce)").matches)
    document.body.classList.add("reduced");
  renderAll();

  // 1. the database: no wasm => no world.
  try {
    const head = await fetch("./bembe.wasm", { method: "HEAD" });
    if (!head.ok) throw new Error("HTTP " + head.status);
  } catch (e) {
    logError("engine.probe", e);
    return fail(
      "Engine unavailable: web/bembe.wasm was not found. The world does not start without the RURAL database (" +
        e.message +
        ").",
    );
  }
  db = createDb({ transport: workerTransport(), idSeed: SEED });
  ctx.db = db;
  window.__bembe = {
    S,
    db,
    actions,
    notify,
    layoutZones,
    measureLayout,
    get R() {
      return R;
    },
    get A() {
      return A;
    },
  };
  db.observe((t) => {
    if (!t.ok && t.code && !String(t.code).startsWith("TRANSPORT_") && t.op !== "commit")
      noteRefusal({ code: t.code, op: t.op });
  });
  try {
    const o = await db.open({ seed: seedToU64(SEED) });
    S.caps = o.capabilities || {};
    S.engine = o.engine;
    S.branch = o.branch || 1;
    S.head = o.head;
  } catch (e) {
    logError("app", e);
    return fail("Engine unavailable: " + errText(e));
  }

  // 2. clients of the database (lazy; the world degrades loudly, never silently)
  const [mm, rm, am] = await Promise.all([
    lazy("./minds/index.mjs", "minds"),
    lazy("./render/renderer.mjs", "renderer"),
    lazy("./audio/index.mjs", "audio"),
  ]);
  minds = mm && typeof mm.think === "function" ? mm : null;
  if (!minds) S.notice = "Minds module (web/minds/index.mjs) is missing: no one can think.";
  terrainMod = await lazy("./world/terrain.mjs", "terrain");
  if (rm?.createRenderer && terrainMod) renderMod = rm;
  else
    S.notice =
      (S.notice ? S.notice + " " : "") +
      "Renderer module (web/render/renderer.mjs) is missing: the world has no picture yet; panels still work.";
  if (am?.createAudio) {
    try {
      A = am.createAudio();
      applyClock();
    } catch (e) {
      logError("audio", e);
      console.error(e);
    }
  }
  S.hasSave = !!(await idbGet("checkpoint").catch(() => null));
  try {
    const v = await db.view({ branch: S.branch });
    S.live = v;
    S.head = v.head;
  } catch (e) {
    logError("app", e);
    return fail("Engine unavailable: " + errText(e));
  }
  S.phase = "ready";
  renderAll();
  if (S.live?.docs?.world?.now && !params.has("fresh")) {
    /* a world already lives in this engine: onboarding still waits for the gesture */
  }
}
boot();
