// voice.mjs - per-individual formant voices + phoneme engine (WebAudio only, no samples).
export function hash32(str) {
  let h = 2166136261 >>> 0;
  str = String(str);
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  h ^= h >>> 13;
  h = Math.imul(h, 0x5bd1e995);
  h ^= h >>> 15;
  return h >>> 0;
}
export const r01 = (h) => (h >>> 0) / 4294967296;
export const clamp = (v, a, b) => Math.min(b, Math.max(a, v));

export const VOWELS = {
  a: [800, 1250, 2700],
  e: [550, 1850, 2600],
  i: [320, 2300, 3100],
  o: [500, 950, 2500],
  u: [350, 800, 2300],
};
export const SCALES = [
  [0, 2, 4, 7, 9],
  [0, 3, 5, 7, 10],
  [0, 2, 3, 7, 8],
  [0, 2, 5, 7, 9],
];
export function keyFor(tribe) {
  const h = hash32("key:" + (tribe ?? "0"));
  return { root: h % 12, scale: SCALES[(h >>> 4) % 4] };
}
export function degToSemis(key, deg) {
  const n = key.scale.length,
    o = Math.floor(deg / n),
    i = ((deg % n) + n) % n;
  return key.root + key.scale[i] + 12 * o;
}
export const semisToHz = (s, base = 523.25) => base * Math.pow(2, s / 12);

const CONS = {
  p: ["plo", 1000],
  t: ["plo", 4500],
  k: ["plo", 2200],
  b: ["plo", 800, 1],
  d: ["plo", 3000, 1],
  g: ["plo", 1600, 1],
  c: ["plo", 2500],
  m: ["nas"],
  n: ["nas"],
  l: ["tri"],
  r: ["tri"],
  s: ["fri", 7000],
  z: ["fri", 6000],
  f: ["fri", 5000],
  v: ["fri", 4500],
  h: ["fri", 3000],
  x: ["fri", 6500],
  w: ["sq"],
  y: ["sq"],
  j: ["sq"],
  q: ["sq"],
};
export function classify(ch) {
  ch = String(ch || "")[0];
  if (!ch) return null;
  return CONS[ch] || null;
}

export function profileOf(id) {
  const h = hash32("voice:" + id);
  return {
    f0: 0.8 + r01(h) * 0.6,
    formant: 0.88 + r01(Math.imul(h, 2654435761) >>> 0) * 0.3,
    vibRate: 5 + r01(Math.imul(h ^ 0x9e37, 40503) >>> 0) * 3.5,
    timbre: r01(Math.imul(h ^ 0x51ed, 69069) >>> 0),
    pan: (r01(Math.imul(h ^ 0xabcd, 1103515245) >>> 0) - 0.5) * 0.6,
    age: Math.pow(r01(Math.imul(h ^ 0x7f4a, 22695477) >>> 0), 1.4),
  };
}

export function createVoices(ctx, dest, opts = {}) {
  let out0 = dest;
  const MAXLIVE = opts.maxLive || 96;
  let live = 0;
  const sr = ctx.sampleRate;
  const nb = ctx.createBuffer(1, sr, sr);
  {
    const d = nb.getChannelData(0);
    let s = 12345;
    for (let i = 0; i < d.length; i++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      d[i] = s / 2147483648 - 1;
    }
  }
  const profiles = new Map();
  const profile = (id) => {
    let p = profiles.get(id);
    if (!p) {
      p = profileOf(id);
      profiles.set(id, p);
    }
    return p;
  };
  const noiseSrc = (t, loop) => {
    const s = ctx.createBufferSource();
    s.buffer = nb;
    s.loop = !!loop;
    s.start(t, Math.random() * 0.8);
    return s;
  };

  // One syllable-ish note. p: {f(Hz, neutral voice), dur, vowel, cons, glide(frac), from(frac), vib(frac), vibRate, gain, pan,
  //   bright, breath, cents, fshift, squeak, to (dest override)}
  function note(id, t, p = {}) {
    if (live >= MAXLIVE) return 0;
    const pr = profile(id);
    const cons = p.squeak ? ["sq"] : classify(p.cons);
    const kind = cons ? cons[0] : null;
    const lead = kind === "plo" ? 0.014 : kind === "nas" || kind === "fri" ? 0.035 : 0;
    const dur = Math.max(p.dur || 0.1, lead + 0.05);
    const rel = Math.min(0.06, dur * 0.4);
    const tS = t + lead,
      tE = t + dur;
    const age = p.age ?? pr.age;
    const f = clamp((p.f || 600) * pr.f0 * (1.22 - 0.45 * age), 80, 3600);
    if (age > 0.6)
      p = { ...p, breath: (p.breath || 0) + (age - 0.6) * 0.3, vib: Math.max(p.vib || 0, 0.012) };
    const g = (p.gain ?? 1) * 0.5;
    const nodes = [],
      srcs = [];
    const mk = (n) => {
      nodes.push(n);
      return n;
    };
    const src = (n) => {
      srcs.push(n);
      nodes.push(n);
      return n;
    };
    const env = mk(ctx.createGain());
    const pan = mk(ctx.createStereoPanner());
    pan.pan.value = clamp((p.pan || 0) + pr.pan * 0.3, -1, 1);
    env.gain.setValueAtTime(0.0001, t);
    env.gain.setValueAtTime(0.0001, tS);
    env.gain.linearRampToValueAtTime(g, tS + 0.006);
    env.gain.setValueAtTime(g, Math.max(tS + 0.007, tE - rel));
    env.gain.setTargetAtTime(0.0001, Math.max(tS + 0.007, tE - rel), rel / 3);
    env.connect(pan);
    pan.connect(p.to || out0);

    const osc = src(ctx.createOscillator());
    const sq = kind === "sq";
    osc.type = sq ? "sine" : pr.timbre < 0.5 ? "sawtooth" : "square";
    const glide = p.glide ?? (sq ? 0.3 : 0);
    const from = p.from ?? (sq ? 0.8 : 1);
    osc.frequency.setValueAtTime(f * from, t);
    osc.frequency.exponentialRampToValueAtTime(
      clamp(f * (1 + glide), 60, 4000),
      Math.max(t + 0.01, tE - rel * 0.5),
    );
    if (p.cents) osc.detune.value = p.cents;
    if (p.vib > 0 && dur > 0.09) {
      const l = src(ctx.createOscillator());
      l.frequency.value = pr.vibRate * (p.vibRate || 1);
      const vg = mk(ctx.createGain());
      vg.gain.setValueAtTime(0, t);
      vg.gain.linearRampToValueAtTime(1200 * Math.log2(1 + p.vib), t + dur * 0.6);
      l.connect(vg);
      vg.connect(osc.detune);
      l.start(t);
    }
    let head = env;
    if (kind === "tri") {
      // trill: AM 28-38 Hz on the onset
      const tg = mk(ctx.createGain());
      tg.gain.setValueAtTime(0.55, t);
      const tt = Math.min(t + 0.08, tE - rel);
      if (!p.trillAll) tg.gain.linearRampToValueAtTime(1, tt);
      const l = src(ctx.createOscillator());
      l.frequency.value = 28 + pr.timbre * 10;
      const lg = mk(ctx.createGain());
      lg.gain.setValueAtTime(0.45, t);
      if (!p.trillAll) lg.gain.linearRampToValueAtTime(0, tt);
      l.connect(lg);
      lg.connect(tg.gain);
      l.start(t);
      tg.connect(env);
      head = tg;
    }
    if (sq) {
      const idx = 2 + pr.timbre * 4;
      const m = src(ctx.createOscillator());
      m.frequency.value = f * 2;
      const mg = mk(ctx.createGain());
      mg.gain.setValueAtTime(f * idx, t);
      mg.gain.exponentialRampToValueAtTime(Math.max(1, f * 0.3), tE);
      m.connect(mg);
      mg.connect(osc.frequency);
      m.start(t);
      osc.connect(head);
    } else {
      const v = VOWELS[p.vowel] || VOWELS.a;
      const Q = 6 + pr.timbre * 4 + (p.bright || 0) * 3;
      const gains = [1, 0.8, 0.45];
      for (let k = 0; k < 3; k++) {
        const bp = mk(ctx.createBiquadFilter());
        bp.type = "bandpass";
        bp.frequency.value = clamp(v[k] * pr.formant * (p.fshift || 1), 100, sr * 0.42);
        bp.Q.value = Q;
        const fg = mk(ctx.createGain());
        if (kind === "nas") {
          fg.gain.setValueAtTime(gains[k] * 0.15 * 2.4, t);
          fg.gain.linearRampToValueAtTime(gains[k] * 2.4, tS + 0.01);
        } else fg.gain.value = gains[k] * 2.4;
        osc.connect(bp);
        bp.connect(fg);
        fg.connect(head);
      }
      if (kind === "nas") {
        const nbp = mk(ctx.createBiquadFilter());
        nbp.type = "bandpass";
        nbp.frequency.value = 280;
        nbp.Q.value = 5;
        const ng = mk(ctx.createGain());
        ng.gain.setValueAtTime(2.2, t);
        ng.gain.linearRampToValueAtTime(0, tS + 0.02);
        osc.connect(nbp);
        nbp.connect(ng);
        ng.connect(head);
      }
      if (p.breath > 0) {
        const n = src(noiseSrc(t, true));
        const bp = mk(ctx.createBiquadFilter());
        bp.type = "bandpass";
        bp.frequency.value = v[1] * pr.formant;
        bp.Q.value = 2;
        const bg = mk(ctx.createGain());
        bg.gain.value = p.breath * 1.6;
        n.connect(bp);
        bp.connect(bg);
        bg.connect(head);
      }
    }
    if (kind === "plo" || kind === "fri") {
      const n = src(noiseSrc(t, false));
      const bp = mk(ctx.createBiquadFilter());
      bp.type = "bandpass";
      bp.frequency.value = cons[1];
      bp.Q.value = kind === "plo" ? 1.2 : 1.5;
      const bg = mk(ctx.createGain());
      if (kind === "plo") {
        bg.gain.setValueAtTime(g * (cons[2] ? 0.7 : 1.4), t);
        bg.gain.exponentialRampToValueAtTime(0.001, t + 0.014);
      } else {
        bg.gain.setValueAtTime(0.0001, t);
        bg.gain.linearRampToValueAtTime(g * 0.7, t + 0.01);
        bg.gain.setTargetAtTime(0.0001, t + lead, 0.012);
      }
      n.connect(bp);
      bp.connect(bg);
      bg.connect(pan);
    }
    const stopAt = tE + 0.05;
    live++;
    osc.onended = () => {
      live--;
      for (const n of nodes) {
        try {
          n.disconnect();
        } catch (e) {}
      }
    };
    osc.start(t);
    for (const s of srcs) {
      try {
        s.stop(stopAt);
      } catch (e) {}
    }
    return stopAt;
  }

  // ---- vocal emotes (chirps): small characterful sounds. o: {pan,gain,age,f(Hz neutral base)}
  function emote(id, kind, t, o = {}) {
    const B = o.f || 560,
      g = o.gain ?? 1,
      base = { pan: o.pan, age: o.age };
    const n = (dt, p) =>
      note(id, t + dt, {
        ...base,
        gain: g * (p.gain ?? 1),
        ...p,
        gain2: undefined,
        gain: g * (p.gain ?? 1),
      });
    const R = (a) => B * Math.pow(2, a / 12);
    switch (kind) {
      case "coo":
        n(0, {
          f: R(0),
          dur: 0.3,
          vowel: "u",
          from: 0.88,
          glide: 0.1,
          breath: 0.1,
          vib: 0.01,
          gain: 0.8,
        });
        n(0.28, { f: R(4), dur: 0.26, vowel: "o", glide: -0.15, vib: 0.02, gain: 0.7 });
        return 0.6;
      case "giggle":
        for (let i = 0; i < 5; i++)
          n(i * 0.085, {
            f: R(7 + (i % 2) * 3 + i * 0.3),
            dur: 0.055,
            vowel: i % 2 ? "e" : "i",
            cons: "h",
            glide: 0.12,
            bright: 1,
            gain: 0.75 - i * 0.05,
          });
        return 0.5;
      case "munch":
        for (let i = 0; i < 3; i++)
          n(i * 0.12, {
            f: R(-2 + i),
            dur: 0.08,
            vowel: "a",
            cons: i % 2 ? "m" : "b",
            glide: -0.1,
            gain: 0.7,
          });
        n(0.4, { f: R(9), dur: 0.08, squeak: true, gain: 0.5 });
        return 0.5;
      case "effort":
        n(0, {
          f: R(-5),
          dur: 0.24,
          vowel: "e",
          cons: "h",
          from: 0.85,
          glide: 0.2,
          breath: 0.35,
          bright: 1,
          gain: 0.85,
        });
        return 0.26;
      case "yawn":
        n(0, {
          f: R(5),
          dur: 0.9,
          vowel: "a",
          from: 0.9,
          glide: -0.45,
          breath: 0.55,
          vib: 0.02,
          gain: 0.55,
        });
        n(0.5, { f: R(2), dur: 0.7, vowel: "o", glide: -0.3, breath: 0.4, gain: 0.45 });
        return 1.2;
      case "snore":
        for (let i = 0; i < 2; i++) {
          const d = i * 1.1;
          grain(t + d, 420, 0.38, 0.1 * g, o.pan, 2.5);
          n(d + 0.35, {
            f: R(-14),
            dur: 0.36,
            vowel: "o",
            cons: "r",
            trillAll: true,
            glide: -0.15,
            breath: 0.4,
            gain: 0.5,
          });
        }
        return 2.2;
      case "squeak":
        n(0, { f: R(7), dur: 0.09, squeak: true, glide: 0.4, gain: 0.8 });
        return 0.1;
      case "sniff":
        grain(t, 3600, 0.07, 0.12 * g, o.pan, 3);
        grain(t + 0.11, 4200, 0.09, 0.13 * g, o.pan, 3);
        return 0.2;
      case "sigh":
        n(0, {
          f: R(3),
          dur: 0.7,
          vowel: "a",
          from: 1.05,
          glide: -0.25,
          breath: 0.7,
          vib: 0.015,
          gain: 0.5,
        });
        return 0.7;
      case "gasp":
        grain(t, 2600, 0.16, 0.18 * g, o.pan, 2);
        n(0.12, { f: R(12), dur: 0.1, squeak: true, glide: 0.2, gain: 0.55 });
        return 0.25;
      case "purr":
        n(0, {
          f: R(-17),
          dur: 0.9,
          vowel: "o",
          cons: "r",
          trillAll: true,
          vib: 0.01,
          breath: 0.15,
          gain: 0.7,
        });
        return 0.9;
      case "hum":
        n(0, { f: R(-3), dur: 0.9, vowel: "o", cons: "m", vib: 0.02, breath: 0.1, gain: 0.55 });
        return 0.9;
      case "cry":
        n(0, {
          f: R(8),
          dur: 0.35,
          vowel: "a",
          glide: -0.2,
          vib: 0.06,
          vibRate: 1.4,
          bright: 1,
          gain: 0.8,
        });
        n(0.4, { f: R(7), dur: 0.4, vowel: "e", glide: -0.3, vib: 0.07, vibRate: 1.4, gain: 0.7 });
        n(0.85, { f: R(12), dur: 0.07, squeak: true, gain: 0.5 });
        return 1.0;
      case "cheer":
        [0, 4, 7].forEach((a, i) =>
          n(i * 0.1, {
            f: R(a + 3),
            dur: 0.1,
            vowel: i % 2 ? "i" : "a",
            cons: i ? "" : "y",
            glide: 0.1,
            bright: 1,
            gain: 0.8,
          }),
        );
        n(0.32, { f: R(14), dur: 0.35, vowel: "a", glide: 0.05, vib: 0.03, bright: 1, gain: 0.8 });
        return 0.7;
      default:
        return 0;
    }
  }
  const EMOTES = [
    "coo",
    "giggle",
    "munch",
    "effort",
    "yawn",
    "snore",
    "squeak",
    "sniff",
    "sigh",
    "gasp",
    "purr",
    "hum",
    "cry",
    "cheer",
  ];

  // ---- sustained choir voice with pitch/vowel timelines (for hum/chant harmony)
  // o: {dur, pts:[[dt,hz]...], vowels:[[dt,'u']...], peak, attack, release, lock, breath, pan, cents}
  function pad(id, t, o) {
    if (live >= MAXLIVE) return 0;
    const pr = profile(id),
      D = o.dur,
      nodes = [],
      srcs = [];
    const mk = (x) => {
        nodes.push(x);
        return x;
      },
      src = (x) => {
        srcs.push(x);
        nodes.push(x);
        return x;
      };
    const A = o.attack ?? D * 0.25,
      Rl = o.release ?? D * 0.25,
      pk = o.peak ?? 0.3;
    const env = mk(ctx.createGain()),
      pan = mk(ctx.createStereoPanner());
    pan.pan.value = clamp((o.pan || 0) + pr.pan * 0.3, -1, 1);
    env.gain.setValueAtTime(0.0001, t);
    env.gain.linearRampToValueAtTime(pk * 0.55, t + A);
    if (o.lock) env.gain.linearRampToValueAtTime(pk, t + Math.max(A + 0.01, o.lock));
    env.gain.setValueAtTime(pk, Math.max(t + A + 0.02, t + D - Rl));
    env.gain.linearRampToValueAtTime(0.0001, t + D);
    env.connect(pan);
    pan.connect(out0);
    const pts = o.pts.map(([dt, hz]) => [Math.min(dt, D), clamp(hz, 70, 2200)]);
    const type = pr.timbre < 0.5 ? "sawtooth" : "square";
    const oscs = [0, 1].map((k) => {
      const x = src(ctx.createOscillator());
      x.type = type;
      x.detune.value = (k ? 7 : -7) + (o.cents || 0);
      x.frequency.setValueAtTime(pts[0][1], t);
      for (let i = 1; i < pts.length; i++)
        x.frequency.exponentialRampToValueAtTime(pts[i][1], t + Math.max(pts[i][0], 0.02 * i));
      return x;
    });
    const vl = src(ctx.createOscillator());
    vl.frequency.value = pr.vibRate * 0.85;
    const vg = mk(ctx.createGain());
    vg.gain.setValueAtTime(0, t);
    vg.gain.linearRampToValueAtTime(14, t + D * 0.5);
    vl.connect(vg);
    for (const x of oscs) vg.connect(x.detune);
    const mixIn = mk(ctx.createGain());
    mixIn.gain.value = 0.5;
    for (const x of oscs) x.connect(mixIn);
    const vows = o.vowels && o.vowels.length ? o.vowels : [[0, "u"]];
    const gains = [1, 0.7, 0.35];
    for (let k = 0; k < 3; k++) {
      const bp = mk(ctx.createBiquadFilter());
      bp.type = "bandpass";
      bp.Q.value = 7 + pr.timbre * 3;
      bp.frequency.setValueAtTime(VOWELS[vows[0][1]][k] * pr.formant, t);
      for (let i = 1; i < vows.length; i++)
        bp.frequency.linearRampToValueAtTime(
          VOWELS[vows[i][1]][k] * pr.formant,
          t + Math.min(vows[i][0], D),
        );
      const fg = mk(ctx.createGain());
      fg.gain.value = gains[k] * 2.6;
      mixIn.connect(bp);
      bp.connect(fg);
      fg.connect(env);
    }
    if (o.breath > 0) {
      const nz = src(noiseSrc(t, true)),
        bp = mk(ctx.createBiquadFilter());
      bp.type = "bandpass";
      bp.frequency.value = 1600;
      bp.Q.value = 0.8;
      const bg = mk(ctx.createGain());
      bg.gain.setValueAtTime(o.breath * 1.6, t);
      bg.gain.linearRampToValueAtTime(o.breath * 0.3, t + A * 1.5);
      nz.connect(bp);
      bp.connect(bg);
      bg.connect(env);
    }
    live++;
    oscs[0].onended = () => {
      live--;
      for (const x of nodes) {
        try {
          x.disconnect();
        } catch (e) {}
      }
    };
    for (const x of oscs) x.start(t);
    vl.start(t);
    for (const s of srcs) {
      try {
        s.stop(t + D + 0.05);
      } catch (e) {}
    }
    return t + D;
  }

  // short band-limited noise grain (used for granular wash / thunder bits)
  function grain(t, hz, dur, gain, pan = 0, Q = 14) {
    if (live >= MAXLIVE) return 0;
    const n = noiseSrc(t, false);
    const bp = ctx.createBiquadFilter();
    bp.type = "bandpass";
    bp.frequency.value = hz;
    bp.Q.value = Q;
    const g = ctx.createGain();
    const pn = ctx.createStereoPanner();
    pn.pan.value = clamp(pan, -1, 1);
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(gain * 3, t + dur * 0.35);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    n.connect(bp);
    bp.connect(g);
    g.connect(pn);
    pn.connect(out0);
    live++;
    n.onended = () => {
      live--;
      for (const x of [n, bp, g, pn]) {
        try {
          x.disconnect();
        } catch (e) {}
      }
    };
    n.stop(t + dur + 0.02);
    return t + dur;
  }
  // tiny click used for the "snap into phase" moment
  function click(t, gain = 0.5, pan = 0) {
    return grain(t, 3200, 0.012, gain, pan, 2);
  }

  return {
    note,
    grain,
    click,
    emote,
    pad,
    EMOTES,
    setDest(n) {
      out0 = n;
    },
    get dest() {
      return out0;
    },
    profile,
    noiseSrc,
    noiseBuffer: nb,
    get live() {
      return live;
    },
  };
}
