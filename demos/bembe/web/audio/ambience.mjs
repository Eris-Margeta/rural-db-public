// ambience.mjs - generative bed + reaction cues. Everything synthesised.
import { hash32, r01, clamp, keyFor, degToSemis, semisToHz } from "./voice.mjs";

export function createAmbience(ctx, bus, voices, o = {}) {
  const out = ctx.createGain();
  out.gain.value = 0;
  out.connect(o.bed || bus);
  const nb = voices.noiseBuffer;
  const nodes = [];
  const loopNoise = () => {
    const s = ctx.createBufferSource();
    s.buffer = nb;
    s.loop = true;
    s.start(0, Math.random() * 0.5);
    nodes.push(s);
    return s;
  };
  const osc = (type, f) => {
    const s = ctx.createOscillator();
    s.type = type;
    s.frequency.value = f;
    s.start();
    nodes.push(s);
    return s;
  };
  const gain = (v = 0) => {
    const g = ctx.createGain();
    g.gain.value = v;
    return g;
  };
  const filt = (type, f, Q = 1) => {
    const b = ctx.createBiquadFilter();
    b.type = type;
    b.frequency.value = f;
    b.Q.value = Q;
    return b;
  };
  const B = () => (o.getBus ? o.getBus() : bus);
  let built = false,
    timer = null,
    shepT = 0,
    lastT = 0;
  const w = { era: 0, trust: 1, phase: "day", weather: "clear", population: 6 };
  let windG,
    waterG,
    rainG,
    eerieG,
    subG,
    shepG,
    shepOsc = [];

  function build() {
    if (built) return;
    built = true;
    // wind
    const wn = loopNoise(),
      wb = filt("bandpass", 420, 0.7);
    windG = gain(0.04);
    const wl = osc("sine", 0.07),
      wlg = gain(260);
    wl.connect(wlg);
    wlg.connect(wb.frequency);
    const wl2 = osc("sine", 0.11),
      wlg2 = gain(0.02);
    wl2.connect(wlg2);
    wlg2.connect(windG.gain);
    wn.connect(wb);
    wb.connect(windG);
    windG.connect(out);
    // water
    const rn = loopNoise(),
      rl = filt("lowpass", 900, 0.5);
    waterG = gain(0.035);
    const rl3 = osc("sine", 0.4),
      rlg = gain(0.012);
    rl3.connect(rlg);
    rlg.connect(waterG.gain);
    rn.connect(rl);
    rl.connect(waterG);
    waterG.connect(out);
    // rain
    const an = loopNoise(),
      ah = filt("highpass", 1500),
      al = filt("lowpass", 9000);
    rainG = gain(0);
    an.connect(ah);
    ah.connect(al);
    al.connect(rainG);
    rainG.connect(out);
    // eerie: high interference pairs beating slowly + sub tone a tritone off
    eerieG = gain(0);
    for (const [f, b] of [
      [9000, 0.31],
      [10300, 0.73],
      [11700, 0.19],
    ]) {
      const a = osc("sine", f),
        c = osc("sine", f + b);
      a.connect(eerieG);
      c.connect(eerieG);
    }
    eerieG.connect(out);
    subG = gain(0);
    const s1 = osc("sine", 55),
      s2 = osc("sine", 55 * Math.SQRT2);
    const tr = osc("sine", 0.13),
      trg = gain(0.4);
    tr.connect(trg);
    trg.connect(s2.detune);
    s1.connect(subG);
    s2.connect(subG);
    subG.connect(out);
    // shepherd tone: 6 octave-spaced sines under a bell envelope
    shepG = gain(0);
    for (let k = 0; k < 6; k++) {
      const s = osc("sine", 40 * Math.pow(2, k)),
        g = gain(0);
      s.connect(g);
      g.connect(shepG);
      shepOsc.push({ s, g });
    }
    shepG.connect(out);
  }

  function chirp(t, f, n, pan = 0, vol = 0.05) {
    const o2 = ctx.createOscillator(),
      g = ctx.createGain(),
      p = ctx.createStereoPanner();
    p.pan.value = pan;
    o2.type = "sine";
    const d = 0.05 + 0.03 * n;
    o2.frequency.setValueAtTime(f, t);
    o2.frequency.exponentialRampToValueAtTime(f * (1.2 + r01(hash32("c" + f)) * 0.5), t + d * 0.6);
    o2.frequency.exponentialRampToValueAtTime(f * 0.85, t + d);
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(vol, t + 0.01);
    g.gain.exponentialRampToValueAtTime(0.0001, t + d);
    o2.connect(g);
    g.connect(p);
    p.connect(out);
    o2.onended = () => {
      for (const x of [o2, g, p])
        try {
          x.disconnect();
        } catch (e) {}
    };
    o2.start(t);
    o2.stop(t + d + 0.02);
  }
  function cricket(t, pan) {
    for (let i = 0; i < 3; i++) {
      const tt = t + i * 0.09,
        o2 = ctx.createOscillator(),
        g = ctx.createGain(),
        p = ctx.createStereoPanner();
      p.pan.value = pan;
      o2.type = "sine";
      o2.frequency.value = 4600 + pan * 200;
      g.gain.setValueAtTime(0.0001, tt);
      g.gain.linearRampToValueAtTime(0.012, tt + 0.008);
      g.gain.exponentialRampToValueAtTime(0.0001, tt + 0.07);
      o2.connect(g);
      g.connect(p);
      p.connect(out);
      o2.onended = () => {
        for (const x of [o2, g, p])
          try {
            x.disconnect();
          } catch (e) {}
      };
      o2.start(tt);
      o2.stop(tt + 0.09);
    }
  }
  function tick() {
    const now = ctx.currentTime,
      dt = Math.min(1, now - lastT || 0.25);
    lastT = now;
    // shepherd tone creeps up (one octave / 45 s); fades in for Signal (5) and Mirror (6)
    shepT = (shepT + dt / 45) % 1;
    for (let k = 0; k < shepOsc.length; k++) {
      const pos = k + shepT,
        f = 40 * Math.pow(2, pos),
        a = Math.pow(Math.sin((Math.PI * pos) / 6), 2);
      shepOsc[k].s.frequency.setTargetAtTime(f, now, 0.1);
      shepOsc[k].g.gain.setTargetAtTime(a, now, 0.1);
    }
    const day = w.phase === "day" || w.phase === "dawn" || w.phase === "dusk",
      night = w.phase === "night";
    const wet = w.weather === "rain" || w.weather === "storm";
    if (day && !wet && Math.random() < 0.35)
      chirp(
        now + 0.05 + Math.random() * 0.2,
        2200 + Math.random() * 2200,
        1 + ((Math.random() * 3) | 0),
        Math.random() * 1.6 - 0.8,
        0.04,
      );
    if (night && !wet && Math.random() < 0.5)
      cricket(now + 0.05 + Math.random() * 0.2, Math.random() * 1.6 - 0.8);
  }
  function apply() {
    if (!built) return;
    const t = ctx.currentTime,
      wet = w.weather === "rain" ? 0.1 : w.weather === "storm" ? 0.2 : 0;
    windG.gain.setTargetAtTime(
      0.04 + (w.weather === "storm" ? 0.08 : w.weather === "windy" ? 0.06 : 0),
      t,
      0.8,
    );
    rainG.gain.setTargetAtTime(wet, t, 0.8);
    const dark = Math.pow(1 - clamp(w.trust, 0, 1), 1.5),
      pop = (w.population / (w.population + 20)) * 0.5 + 0.5;
    eerieG.gain.setTargetAtTime(dark * 0.016 * pop, t, 1.5);
    subG.gain.setTargetAtTime(dark * 0.07, t, 1.5);
    shepG.gain.setTargetAtTime(w.era >= 5 ? (w.era - 4) * 0.025 : 0, t, 2);
  }

  const api = {
    start() {
      build();
      out.gain.setTargetAtTime(1, ctx.currentTime, 0.4);
      apply();
      if (!timer) {
        lastT = ctx.currentTime;
        timer = setInterval(tick, 250);
      }
    },
    stop() {
      out.gain.setTargetAtTime(0, ctx.currentTime, 0.1);
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
    setWorld(x) {
      Object.assign(w, x || {});
      apply();
    },
    // reaction cue. s = {pan, gain, t}
    cue(kind, s = {}) {
      const t = s.t ?? ctx.currentTime + 0.03,
        pan = s.pan ?? 0,
        G = s.gain ?? 1;
      const key = keyFor(s.tribe ?? "k"),
        id = s.id ?? "cue:" + kind;
      const n = (id2, tt, deg, dur, p = {}) =>
        voices.note(id2, tt, { f: semisToHz(degToSemis(key, deg)), dur, pan, gain: G, ...p });
      switch (kind) {
        case "birth":
          [0, 2, 4].forEach((d, i) =>
            n(id, t + i * 0.1, d, 0.09, { squeak: true, glide: 0.3, gain: G * 0.8 }),
          );
          break;
        case "death": {
          n(id, t, 1, 2.4, { vowel: "u", glide: -0.5, from: 1, vib: 0.04, gain: G * 0.7 });
          [3, 5, 7].forEach((d, i) =>
            n(id + ":" + i, t + 0.1 + i * 0.1, d - 3, 1.8 - i * 0.5, {
              vowel: i % 2 ? "o" : "u",
              glide: -0.3,
              vib: 0.03,
              gain: G * 0.4,
            }),
          );
          break;
        }
        case "smite": {
          const nz = voices.noiseSrc(t, true),
            lp = filt("lowpass", 900, 0.8),
            g = gain(0);
          lp.frequency.setValueAtTime(900, t);
          lp.frequency.exponentialRampToValueAtTime(70, t + 1.8);
          g.gain.setValueAtTime(0.0001, t);
          g.gain.linearRampToValueAtTime(0.55 * G, t + 0.03);
          g.gain.exponentialRampToValueAtTime(0.0001, t + 2.2);
          const th = ctx.createOscillator();
          th.frequency.setValueAtTime(70, t);
          th.frequency.exponentialRampToValueAtTime(28, t + 1.2);
          const tg = gain(0);
          tg.gain.setValueAtTime(0.0001, t);
          tg.gain.linearRampToValueAtTime(0.5 * G, t + 0.02);
          tg.gain.exponentialRampToValueAtTime(0.0001, t + 1.4);
          const pn = ctx.createStereoPanner();
          pn.pan.value = pan;
          nz.connect(lp);
          lp.connect(g);
          g.connect(pn);
          th.connect(tg);
          tg.connect(pn);
          pn.connect(B());
          th.start(t);
          th.stop(t + 1.5);
          nz.stop(t + 2.3);
          th.onended = () => {
            for (const x of [nz, lp, g, th, tg, pn])
              try {
                x.disconnect();
              } catch (e) {}
          };
          for (let i = 0; i < 5; i++)
            voices.grain(t + 0.15 + i * 0.015, 1800 + i * 500, 0.25, 0.1 * G, (i - 2) * 0.4, 3); // collective gasp
          for (let i = 0; i < 3; i++)
            n(id + ":" + i, t + 0.45 + i * 0.07, 6 + i, 0.06, {
              squeak: true,
              gain: G * 0.5,
              cents: i * 15,
            });
          break;
        }
        case "bless": {
          for (let i = 0; i < 7; i++) {
            const tt = t + i * 0.06,
              f = semisToHz(degToSemis(key, 5 + i), 523.25) * 2;
            for (const dc of [-6, 6]) {
              const o2 = ctx.createOscillator(),
                g = gain(0),
                pn = ctx.createStereoPanner();
              pn.pan.value = clamp(pan + (i % 2 ? 0.3 : -0.3), -1, 1);
              o2.type = "sine";
              o2.frequency.value = f;
              o2.detune.value = dc;
              g.gain.setValueAtTime(0.0001, tt);
              g.gain.linearRampToValueAtTime(0.05 * G, tt + 0.02);
              g.gain.exponentialRampToValueAtTime(0.0001, tt + 1.2);
              o2.connect(g);
              g.connect(pn);
              pn.connect(B());
              o2.start(tt);
              o2.stop(tt + 1.3);
              o2.onended = () => {
                for (const x of [o2, g, pn])
                  try {
                    x.disconnect();
                  } catch (e) {}
              };
            }
          }
          break;
        }
        case "discover":
        case "build_done":
        case "trade": {
          const f = kind === "trade" ? 1320 : 880,
            parts = [
              [1, 0.2, 1.4],
              [2.76, 0.1, 0.8],
              [5.4, 0.04, 0.4],
            ];
          const pn = ctx.createStereoPanner();
          pn.pan.value = pan;
          pn.connect(B());
          let last = null;
          for (const [r, a, d] of parts) {
            const c = ctx.createOscillator(),
              m = ctx.createOscillator(),
              mg = gain(0),
              g = gain(0);
            c.frequency.value = f * r;
            m.frequency.value = f * r * 1.4;
            mg.gain.setValueAtTime(f * r * 2, t);
            mg.gain.exponentialRampToValueAtTime(1, t + d);
            g.gain.setValueAtTime(0.0001, t);
            g.gain.linearRampToValueAtTime(a * G, t + 0.005);
            g.gain.exponentialRampToValueAtTime(0.0001, t + d);
            m.connect(mg);
            mg.connect(c.frequency);
            c.connect(g);
            g.connect(pn);
            c.start(t);
            m.start(t);
            c.stop(t + d + 0.05);
            m.stop(t + d + 0.05);
            last = c;
            c.onended = () => {
              for (const x of [c, m, mg, g])
                try {
                  x.disconnect();
                } catch (e) {}
            };
          }
          last.addEventListener("ended", () => {
            try {
              pn.disconnect();
            } catch (e) {}
          });
          break;
        }
        case "petition": // questioning chirp toward the listener
          n(id, t, 2, 0.1, { vowel: "i", cons: "p", glide: 0.05 });
          n(id, t + 0.14, 4, 0.2, { vowel: "i", glide: 0.45, pan: pan * 0.3 });
          break;
        case "council":
        case "chorus": {
          [0, 2, 4, 5, 7].forEach((d, i) =>
            n(id + ":" + i, t + i * 0.04, d - 2, 1.4, {
              vowel: ["o", "u", "a", "o", "u"][i],
              vib: 0.015,
              gain: G * 0.45,
              cents: (i - 2) * 8,
              pan: pan + (i - 2) * 0.25,
            }),
          );
          if (kind === "chorus") voices.click(t + 1.0, 0.4 * G, pan);
          break;
        }
        case "pray":
          n(id, t, 0, 0.9, { vowel: "u", vib: 0.02, breath: 0.2, gain: G * 0.5 });
          n(id, t + 0.5, 4, 0.9, { vowel: "o", vib: 0.02, gain: G * 0.5 });
          break;
        case "build":
          for (let i = 0; i < 2; i++) voices.grain(t + i * 0.16, 320, 0.09, 0.2 * G, pan, 4);
          break;
        case "glitch":
          for (let i = 0; i < 6; i++)
            voices.grain(
              t + Math.random() * 0.3,
              1000 + Math.random() * 5000,
              0.02,
              0.15 * G,
              Math.random() * 2 - 1,
              3,
            );
          break;
        case "word":
          n(id, t, 3, 0.08, { squeak: true, gain: G * 0.6 });
          break;
        default:
          return false;
      }
      return true;
    },
  };
  return api;
}
