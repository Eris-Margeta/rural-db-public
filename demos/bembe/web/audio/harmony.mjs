// harmony.mjs - hum/chant: voices enter individually, wander, drift into a shared key, lock into a chord, swell, release.
import { hash32, r01, clamp, keyFor, degToSemis } from "./voice.mjs";

export function createHarmony(ctx, voices, fid) {
  const rootHz = (key) => 261.63 * Math.pow(2, key.root / 12);
  // opts: {t0, ids, spatial(id), kind, tribe, speed, gain, cap}
  function play(speech, o) {
    const kind = speech.kind === "chant" ? "chant" : "hum";
    const key = keyFor(speech.tribe ?? o.tribe ?? "k");
    const speed = clamp(o.speed ?? 1, 1, 2.5);
    const D = (kind === "chant" ? 6 : 8.5) / Math.sqrt(speed);
    const ids = [...new Set([speech.speaker, ...(speech.chorus || [])].filter((x) => x != null))];
    if (!ids.length) ids.push("x");
    const cap = Math.min(12, o.cap ?? 12),
      rend = ids.slice(0, cap),
      rest = ids.length - rend.length;
    const t0 = o.t0,
      n = rend.length,
      R = rootHz(key);
    const sc = key.scale,
      tones = [0, sc[3], sc[2], 12]; // root, 5th, 3rd, octave (pentatonic-aware)
    const hz = (semis) => R * Math.pow(2, semis / 12);
    // natural range per voice -> sort low to high -> voice-leading assignment
    const info = rend.map((id) => {
      const p = voices.profile(id);
      const age = o.spatial?.(id)?.age ?? p.age;
      return { id, c: 330 * p.f0 * (1.22 - 0.45 * age) };
    });
    info.sort((a, b) => a.c - b.c);
    const order = [0, 1, 2, 3, 1, 0, 2, 3, 0, 1, 2, 3];
    const g = ((o.gain ?? 1) * 0.4) / Math.sqrt(n + (rest ? 1 : 0));
    let lockT = 0;
    info.forEach((v, rank) => {
      const h = hash32("hm:" + v.id + (speech.form || kind));
      const role = tones[order[rank % 12]] + (rank === 0 ? -12 : 0);
      // pick octave of the chord tone nearest the voice's natural pitch
      let best = role,
        bd = 9;
      for (let k = -2; k <= 2; k++) {
        const s = role + 12 * k,
          d = Math.abs(Math.log2(hz(s) / v.c));
        if (d < bd) {
          bd = d;
          best = s;
        }
      }
      const target = hz(best);
      const start = r01(h) * 1.4 * (D / 8); // humanised entry
      const dur = D - start;
      const wander = (i) =>
        hz(degToSemis(key, ((h >>> (4 + i * 3)) % 7) - 1 + (best > 12 ? 5 : 0)));
      const lock = D * (0.5 + r01(h >>> 9) * 0.08) - start;
      const scoop = -35 + r01(h >>> 5) * -15; // arrives from below
      const pts = [
        [0, wander(0) * Math.pow(2, -60 / 1200)], // slightly flat entry scoop
        [0.06, wander(0)],
        [lock * 0.4, wander(1)],
        [lock * 0.8, target * Math.pow(2, (scoop * 0.5) / 1200)],
        [lock, target],
        [dur * 0.8, target * Math.pow(2, (r01(h >>> 12) * 6 - 3) / 1200)],
        [dur, target * Math.pow(2, -20 / 1200)],
      ];
      const sp = o.spatial ? o.spatial(v.id) : { pan: 0, gain: 1 };
      voices.pad(v.id, t0 + start, {
        dur,
        pts,
        peak: g * (sp.gain ?? 1) * (rank === 0 ? 1.1 : 1),
        attack: Math.min(dur * 0.4, 1 + r01(h >>> 3) * 1.2),
        release: dur * 0.3,
        lock,
        breath: 0.12,
        pan: clamp((sp.pan ?? 0) + (r01(h >>> 15) - 0.5) * 0.9, -1, 1),
        cents: (r01(h >>> 17) - 0.5) * 8,
        vowels:
          kind === "chant"
            ? [
                [0, "o"],
                [lock, "a"],
                [dur * 0.85, "o"],
              ]
            : [
                [0, "u"],
                [lock, "o"],
                [dur * 0.8, "a"],
                [dur, "u"],
              ],
      });
      lockT = Math.max(lockT, start + lock);
    });
    // eerie ghost: quiet high partial pair beating slowly, blooming at the lock
    const gh = [hz(24), hz(24) + 0.37].map((f) => {
      const x = ctx.createOscillator(),
        e = ctx.createGain(),
        p = ctx.createStereoPanner();
      x.frequency.value = f;
      p.pan.value = Math.random() * 1.2 - 0.6;
      e.gain.setValueAtTime(0.0001, t0);
      e.gain.linearRampToValueAtTime(0.012 * (o.gain ?? 1), t0 + lockT + 0.3);
      e.gain.linearRampToValueAtTime(0.0001, t0 + D + 1);
      x.connect(e);
      e.connect(p);
      p.connect(voices.dest);
      x.start(t0);
      x.stop(t0 + D + 1.1);
      x.onended = () => {
        for (const y of [x, e, p])
          try {
            y.disconnect();
          } catch (er) {}
      };
      return x;
    });
    if (rest > 0) {
      const gr = Math.min(30, 6 + rest * 2);
      for (let i = 0; i < gr; i++) {
        const h = hash32("hw" + i + speech.speaker);
        voices.grain(
          t0 + lockT * 0.5 + r01(h) * D * 0.5,
          clamp(hz(tones[(h >>> 3) % 4] + 12), 200, 3000),
          0.3 + r01(h >>> 8) * 0.4,
          0.06 * (o.gain ?? 1),
          (r01(h >>> 11) - 0.5) * 1.6,
          10,
        );
      }
    }
    if (fid && fid.boost) {
      fid.boost(0.55, 1.2);
      setTimeout(() => fid.boost(0, 2), (D + 0.5) * 1000);
    }
    return { duration: D + 0.6, voices: n + (rest ? 1 : 0), lockAt: lockT, kind, chord: tones };
  }
  return { play };
}
