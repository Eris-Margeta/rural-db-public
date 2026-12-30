// index.mjs - public audio API for BEMBE (v2: chirps, conversations, harmony, clock).
import { createVoices, clamp } from "./voice.mjs";
import { createLanguage } from "./language.mjs";
import { createFidelity } from "./fidelity.mjs";
import { createAmbience } from "./ambience.mjs";
import { createHarmony } from "./harmony.mjs";

const MAX_VOICES = 24,
  QUEUE_MAX = 48,
  STALE = 2.5,
  LOOK = 0.25;
const STAGE = { young: 0.1, child: 0.1, adult: 0.5, elder: 0.9, old: 0.9 };

export function createAudio(options = {}) {
  const Ctor =
    typeof window !== "undefined" ? window.AudioContext || window.webkitAudioContext : null;
  const supported = !!(options.context || Ctor);
  let ctx = null,
    voices = null,
    lang = null,
    fid = null,
    amb = null,
    master = null,
    comp = null,
    bed = null,
    harm = null,
    epoch = null;
  let enabled = false,
    muted = false,
    volume = 0.8,
    timer = null,
    fidTimer = null;
  let listener = { x: 0, y: 0 },
    positions = {};
  const clock = { tickMs: 500, paused: false, speed: 1 };
  const world = { era: 0, trust: 1, phase: "day", weather: "clear", population: 6, lore: 0 };
  const ledger = []; // {start,end,n}
  const queue = []; // {kind:'speech'|'chirp', t, pri, ...}
  const conv = new Map();

  const loreNum = (l) =>
    typeof l === "number"
      ? l
      : Array.isArray(l)
        ? l.length / 40
        : l && typeof l === "object"
          ? (l.fidelity ?? l.level ?? Object.keys(l).length / 40)
          : 0;
  const fidelityTarget = () =>
    clamp((world.era / 6) * 0.8 + clamp(loreNum(world.lore), 0, 1) * 0.2, 0, 1);

  function newEpoch() {
    const now = ctx.currentTime;
    if (epoch) {
      const old = epoch;
      old.gain.cancelScheduledValues(now);
      old.gain.setValueAtTime(old.gain.value, now);
      old.gain.linearRampToValueAtTime(0, now + 0.02);
      setTimeout(() => {
        try {
          old.disconnect();
        } catch (e) {}
      }, 70);
    }
    epoch = ctx.createGain();
    epoch.connect(fid.input);
    voices.setDest(epoch);
  }
  function build() {
    ctx = options.context || new Ctor({ latencyHint: "interactive" });
    fid = createFidelity(ctx);
    comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -14;
    comp.ratio.value = 4;
    master = ctx.createGain();
    master.gain.value = muted ? 0 : volume;
    voices = createVoices(ctx, ctx.destination);
    epoch = ctx.createGain();
    epoch.connect(fid.input);
    voices.setDest(epoch);
    fid.output.connect(comp);
    lang = createLanguage(ctx, voices);
    harm = createHarmony(ctx, voices, fid);
    bed = ctx.createGain();
    bed.gain.value = 0.9;
    bed.connect(comp); // ambience bypasses the crusher
    amb = createAmbience(ctx, epoch, voices, { bed, getBus: () => epoch });
    comp.connect(master);
    master.connect(ctx.destination);
    fid.setFidelity(fidelityTarget());
  }
  const usedAt = (t) => {
    const now = ctx.currentTime;
    let u = 0;
    for (let i = ledger.length - 1; i >= 0; i--) {
      if (ledger[i].end <= now) ledger.splice(i, 1);
      else if (ledger[i].start <= t) u += ledger[i].n;
    }
    return u;
  };
  const stageOf = (p) => {
    if (!p) return undefined;
    const a = p.age ?? p.stage;
    if (typeof a === "string") return STAGE[a];
    if (typeof a === "number") return a <= 1 ? a : clamp(a / 120, 0, 1);
    return undefined;
  };
  const dist = (p) => (p ? Math.hypot(p.x - listener.x, p.y - listener.y) : 0);
  function spatialFor(speech, mul = 1) {
    const fb = positions[speech.speaker];
    return (id) => {
      const p = positions[id] || fb,
        age = stageOf(positions[id]);
      if (!p) return { pan: 0, gain: mul, age };
      return {
        pan: clamp((p.x - listener.x) / 24, -1, 1) * 0.85,
        gain: mul / (1 + Math.pow(dist(p) / 14, 2)),
        age,
      };
    };
  }
  function keep(pri) {
    // density thinning above 4x
    const s = clock.speed;
    if (s <= 4 || pri >= 3) return true;
    const f = 4 / s;
    const p = pri === 2 ? Math.min(1, 2 * f) : pri === 1 ? f : f * 0.5;
    return Math.random() < p;
  }
  const secs = (ticks) => (Math.max(0, +ticks || 0) * clock.tickMs) / 1000;

  function playSpeech(job) {
    const s = job.speech,
      now = ctx.currentTime,
      t0 = Math.max(job.t, now + 0.03);
    const free = MAX_VOICES - usedAt(t0);
    if (free < 1) return;
    let r;
    const cap = Math.min(12, free);
    if (s.kind === "hum" || s.kind === "chant") {
      r = harm.play(s, {
        t0,
        spatial: job.pri >= 3 ? spatialFor(s) : spatialFor(s),
        speed: clock.speed,
        cap,
      });
      if (s.kind === "chant" && s.form) {
        const r2 = lang.speak(s, {
          t0: t0 + 0.4 * r.duration * 0.7,
          era: world.era,
          speed: clock.speed,
          gain: 0.7,
          spatial: spatialFor(s),
          maxVoices: Math.max(1, cap - r.voices),
        });
        r.duration = Math.max(r.duration, 0.28 * r.duration + r2.duration);
        r.voices += r2.voices;
      }
    } else {
      const addressed = s.to && s.to !== "god" && s.to !== "all";
      const mul = (job.pri === 4 ? 1 : 0.9) * (addressed ? 0.85 : 1);
      r = lang.speak(s, {
        t0,
        era: world.era,
        speed: clock.speed,
        gain: mul,
        spatial: job.pri === 4 ? () => ({ pan: 0, gain: 1 }) : spatialFor(s),
        maxVoices: cap,
      });
    }
    ledger.push({ start: t0, end: t0 + r.duration + 0.3, n: r.voices });
  }
  function playChirp(job) {
    const t0 = Math.max(job.t, ctx.currentTime + 0.02);
    if (MAX_VOICES - usedAt(t0) < 2) return;
    voices.emote(job.id, job.kind2, t0, { pan: job.pan, gain: job.gain, age: job.age });
    ledger.push({ start: t0, end: t0 + 0.8, n: 1 });
  }
  function drain() {
    if (!enabled || clock.paused) return;
    const now = ctx.currentTime;
    for (let i = queue.length - 1; i >= 0; i--) if (now - queue[i].t > STALE) queue.splice(i, 1);
    queue.sort((a, b) => b.pri - a.pri || a.t - b.t);
    for (let i = 0; i < queue.length; ) {
      const j = queue[i];
      if (j.t - now > LOOK) {
        i++;
        continue;
      }
      queue.splice(i, 1);
      if (j.kind === "chirp") playChirp(j);
      else playSpeech(j);
    }
  }

  const api = {
    get supported() {
      return supported;
    },
    get enabled() {
      return enabled;
    },
    get paused() {
      return clock.paused;
    },
    get fidelityMode() {
      return fid ? fid.mode : null;
    },
    get context() {
      return ctx;
    },
    get clock() {
      return { ...clock };
    },
    async enable() {
      if (!supported) return false;
      try {
        if (!ctx) build();
        if (!clock.paused) await ctx.resume();
        enabled = true;
        amb.setWorld(world);
        if (!clock.paused) amb.start();
        if (!timer) timer = setInterval(drain, 100);
        return true;
      } catch (e) {
        enabled = false;
        return false;
      }
    },
    disable() {
      if (!ctx) return;
      enabled = false;
      queue.length = 0;
      ledger.length = 0;
      conv.clear();
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      try {
        amb.stop();
        ctx.suspend();
      } catch (e) {}
    },
    setVolume(v) {
      volume = clamp(+v || 0, 0, 1);
      if (master) master.gain.setTargetAtTime(muted ? 0 : volume, ctx.currentTime, 0.03);
    },
    setMuted(m) {
      muted = !!m;
      if (master) master.gain.setTargetAtTime(muted ? 0 : volume, ctx.currentTime, 0.03);
    },
    // {tickMs, paused, speed}. paused => silent within ~20 ms, queues cleared, nothing stale replays on resume.
    setClock(c = {}) {
      const was = clock.paused;
      if (c.tickMs > 0) clock.tickMs = +c.tickMs;
      if (c.speed > 0) clock.speed = +c.speed;
      if (c.paused !== undefined) clock.paused = !!c.paused;
      if (!ctx || !enabled) return;
      if (clock.paused && !was) {
        queue.length = 0;
        ledger.length = 0;
        conv.clear();
        if (fidTimer) {
          clearTimeout(fidTimer);
          fidTimer = null;
        }
        newEpoch();
        fid.boost(0, 0.02);
        const now = ctx.currentTime;
        bed.gain.cancelScheduledValues(now);
        bed.gain.setTargetAtTime(0, now, 0.006);
        amb.stop();
        setTimeout(() => {
          if (clock.paused && ctx) ctx.suspend();
        }, 150);
      } else if (!clock.paused && was) {
        queue.length = 0;
        ctx.resume().then(() => {
          const now = ctx.currentTime;
          bed.gain.cancelScheduledValues(now);
          bed.gain.setTargetAtTime(0.9, now, 0.15);
          amb.start();
        });
      }
    },
    // speeches: Speech[] (v2 fields: at, conv, turn, kind...). opts: {listener, positions}
    speak(speeches, opts = {}) {
      if (opts.listener) listener = opts.listener;
      if (opts.positions) positions = opts.positions;
      if (!enabled || muted || clock.paused) return 0;
      const now = ctx.currentTime;
      const list = []
        .concat(speeches || [])
        .filter(Boolean)
        .sort((a, b) => (a.at || 0) - (b.at || 0));
      let queued = 0;
      for (const s of list) {
        const near = dist(positions[s.speaker]) < 12;
        const pri =
          s.to === "god" || s.petition
            ? 4
            : s.kind === "hum" || s.kind === "chant" || (s.chorus && s.chorus.length >= 3)
              ? 3
              : s.conv && near
                ? 2
                : 1;
        const sp = spatialFor(s)(s.speaker);
        if (pri < 3 && sp.gain < 0.08) continue;
        if (!keep(pri)) continue;
        let t = now + 0.05 + secs(s.at);
        if (s.conv) {
          // turn-taking: wait for the previous turn to (almost) finish, tiny natural gap or overlap
          const st = conv.get(s.conv);
          if (st && st.speaker !== s.speaker) {
            const gap = (-0.06 + Math.random() * 0.26) / Math.min(clock.speed, 4);
            t = Math.max(t, st.end + gap);
          }
          const dur = lang.plan(s, { era: world.era, rate: clamp(clock.speed, 1, 2.5) }).total;
          conv.set(s.conv, { end: t + dur, speaker: s.speaker });
        }
        if (queue.length >= QUEUE_MAX) {
          let low = 0;
          queue.forEach((q, i) => {
            if (q.pri < queue[low].pri) low = i;
          });
          if (queue[low].pri < pri) queue.splice(low, 1);
          else continue;
        }
        queue.push({ kind: "speech", speech: s, pri, t });
        queued++;
      }
      if (conv.size > 40) for (const [k, v] of conv) if (v.end < now - 5) conv.delete(k);
      drain();
      return queued;
    },
    // chirps: [{id, kind, at}] -> small vocal emotes
    chirp(chirps, opts = {}) {
      if (opts.listener) listener = opts.listener;
      if (opts.positions) positions = opts.positions;
      if (!enabled || muted || clock.paused) return 0;
      const now = ctx.currentTime;
      let n = 0;
      for (const c of [].concat(chirps || []).slice(0, 24)) {
        if (!c || !voices.EMOTES.includes(c.kind) || !keep(0)) continue;
        const p = positions[c.id];
        if (!p) continue;
        const gain = 0.8 / (1 + Math.pow(dist(p) / 10, 2));
        if (gain < 0.1) continue;
        if (queue.length >= QUEUE_MAX) break;
        queue.push({
          kind: "chirp",
          pri: 0,
          t: now + 0.03 + secs(c.at),
          id: c.id,
          kind2: c.kind,
          pan: clamp((p.x - listener.x) / 24, -1, 1) * 0.85,
          gain,
          age: stageOf(p),
        });
        n++;
      }
      drain();
      return n;
    },
    cue(fx, opts = {}) {
      if (!enabled || muted || !fx || clock.paused) return false;
      if (opts.listener) listener = opts.listener;
      const kind = fx.kind || fx;
      const now = ctx.currentTime;
      if (usedAt(now + 1) > MAX_VOICES - 3 && kind !== "smite" && kind !== "death") return false;
      let pan = 0,
        gain = 1;
      if (typeof fx.x === "number") {
        const d = Math.hypot(fx.x - listener.x, (fx.y ?? 0) - listener.y);
        pan = clamp((fx.x - listener.x) / 24, -1, 1) * 0.85;
        gain = 1 / (1 + Math.pow(d / 18, 2));
      }
      if (kind === "petition" || kind === "smite") gain = Math.max(gain, 0.8);
      if (gain < 0.06) return false;
      const id = fx.ids && fx.ids[0] !== undefined ? fx.ids[0] : "cue:" + kind;
      const ok = amb.cue(kind, { pan, gain, id, tribe: fx.tribe, age: stageOf(positions[id]) });
      if (ok)
        ledger.push({
          start: now,
          end: now + 2.5,
          n: kind === "council" || kind === "chorus" ? 5 : 2,
        });
      if (kind === "glitch" || kind === "death" || kind === "smite") {
        fid.setFidelity(Math.min(fid.value, 0.15));
        if (fidTimer) clearTimeout(fidTimer);
        fidTimer = setTimeout(
          () => {
            fidTimer = null;
            fid && fid.setFidelity(fidelityTarget());
          },
          kind === "death" ? 2500 : 450,
        );
      }
      return ok;
    },
    setWorld(w = {}) {
      Object.assign(world, w);
      if (fid) fid.setFidelity(fidelityTarget());
      if (amb)
        amb.setWorld({
          era: world.era,
          trust: world.trust,
          phase: world.phase,
          weather: world.weather,
          population: world.population,
        });
    },
    setFidelity(f) {
      if (fid) fid.setFidelity(f);
    },
    get fidelity() {
      return fid ? fid.value : fidelityTarget();
    },
    stats() {
      return ctx
        ? { voices: usedAt(ctx.currentTime + 0.01), queued: queue.length, live: voices.live }
        : { voices: 0, queued: 0, live: 0 };
    },
  };
  return api;
}
export { createVoices, createLanguage, createFidelity, createAmbience, createHarmony };
