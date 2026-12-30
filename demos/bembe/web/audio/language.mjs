// language.mjs - speech -> syllables -> notes; moods, chorus with phase snap.
import { hash32, r01, clamp, keyFor, degToSemis, semisToHz } from "./voice.mjs";

export const MOODS = {
  neutral: { tempo: 1.0, shift: 0, vib: 0.006, stac: 0.8, glide: 0.03, bright: 0.3, breath: 0 },
  glad: {
    tempo: 1.25,
    shift: 3,
    vib: 0.008,
    stac: 0.65,
    glide: 0.07,
    bright: 1,
    breath: 0,
    arp: true,
  },
  sad: { tempo: 0.7, shift: -4, vib: 0.035, stac: 1.1, glide: -0.08, bright: 0, breath: 0.05 },
  afraid: {
    tempo: 1.45,
    shift: 5,
    vib: 0,
    stac: 0.4,
    glide: 0.05,
    bright: 1,
    breath: 0.05,
    jitter: 1,
  },
  awed: {
    tempo: 0.8,
    shift: 0,
    vib: 0.015,
    stac: 1.2,
    glide: 0.03,
    bright: 0.4,
    breath: 0.6,
    rise: true,
  },
  devout: {
    tempo: 0.85,
    shift: -2,
    vib: 0.01,
    stac: 1.15,
    glide: 0,
    bright: 0.2,
    breath: 0.1,
    chant: true,
  },
  grieving: {
    tempo: 0.55,
    shift: -7,
    vib: 0.05,
    stac: 1.3,
    glide: -0.12,
    bright: 0,
    breath: 0.15,
    fall: true,
    held: true,
  },
  curious: {
    tempo: 1.05,
    shift: 1,
    vib: 0.006,
    stac: 0.8,
    glide: 0.04,
    bright: 0.5,
    breath: 0,
    question: true,
  },
};
const ALIAS = {
  happy: "glad",
  joy: "glad",
  joyful: "glad",
  sorrow: "sad",
  fear: "afraid",
  scared: "afraid",
  awe: "awed",
  prayer: "devout",
  grief: "grieving",
  mourning: "grieving",
  asking: "curious",
  question: "curious",
  pleading: "sad",
  plea: "sad",
};

const SYL_C = "ptkmnlrsfhbdgw",
  SYL_V = "aeiou";
export function wordFor(concept) {
  // deterministic fallback word for a concept
  const h = hash32("word:" + concept),
    n = 1 + (h % 3);
  let out = [];
  for (let i = 0; i < n; i++) {
    const x = hash32(concept + ":" + i);
    out.push(SYL_C[x % SYL_C.length] + SYL_V[(x >>> 8) % 5]);
  }
  return out.join("-");
}
function parseSyl(raw) {
  const m = /^([^aeiouy]*)([aeiouy])/.exec(raw);
  if (m) return { raw, c: m[1][0] || "", v: m[2] === "y" ? "i" : m[2] };
  return { raw, c: raw[0] || "", v: SYL_V[hash32(raw) % 5] };
}
export function parseForm(form) {
  return String(form || "")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .map((w) =>
      w
        .split(/[-_.']/)
        .filter(Boolean)
        .map(parseSyl),
    )
    .filter((w) => w.length);
}

// Build the nominal (voice-independent) syllable plan for a speech.
export function planSpeech(speech, { era = 3, tribe, base = 523.25, rate = 1 } = {}) {
  let mood = MOODS[ALIAS[speech.mood] || speech.mood] || MOODS.neutral;
  const kind = speech.kind;
  if (kind === "teach")
    mood = { ...mood, tempo: mood.tempo * 0.85, bright: 0.8, stac: 1.0, teach: true };
  else if (kind === "gossip")
    mood = { ...mood, tempo: mood.tempo * 1.15, breath: Math.max(mood.breath, 0.3), gossip: true };
  else if (kind === "answer") mood = { ...mood, answer: true };
  mood = { ...mood, tempo: mood.tempo * rate };
  const key = keyFor(speech.tribe ?? tribe ?? "k");
  let form = speech.form;
  if (!form) {
    const cs = [].concat(speech.concepts || speech.concept || "hm");
    form = cs.map(wordFor).join(" ");
  }
  let words = parseForm(form);
  if (!words.length) words = parseForm("mi");
  if (era <= 1) words = words.slice(0, 2);
  else if (era <= 3) words = words.slice(0, 4);
  const pet = speech.petition;
  const isQuestion =
    mood.question ||
    kind === "ask" ||
    /\?\s*$/.test(String(speech.form || "")) ||
    !!(pet && (pet.kind === "question" || pet.options));
  const isPlea = !isQuestion && !!pet && speech.to === "god";
  const speakerSeed = hash32("sp:" + speech.speaker);
  const events = [];
  let T = 0,
    k = 0;
  const K = words.reduce((a, w) => a + w.length, 0);
  const lastWordStart = K - words[words.length - 1].length;
  words.forEach((w, wi) => {
    w.forEach((s0, j) => {
      const s = era <= 0 ? words[0][0] : s0; // era 0: one repeated syllable
      const h = hash32("syl:" + s.raw + s.c + s.v);
      let deg = (h % 8) - 2;
      if (era <= 0) deg = hash32(speech.speaker + ":" + k) % 5;
      const q = K > 1 ? k / (K - 1) : 0;
      if (mood.chant) deg = h & 1 ? 4 : 0;
      if (mood.arp) deg = deg + 2 * (j % 3);
      if (mood.rise) deg += Math.round(q * 2);
      if (mood.fall) deg -= Math.round(q * 4);
      if (isQuestion && wi === words.length - 1)
        deg += Math.round(((j + 1) / words[wi].length) * 4);
      if (isPlea) deg -= Math.round(q * 3);
      if (mood.answer && !isQuestion) deg -= Math.round(q * 2) + (wi === words.length - 1 ? 1 : 0);
      if (mood.jitter) deg += (hash32("j" + speakerSeed + k) % 3) - 1;
      let dur = (0.06 + ((h >>> 8) % 81) / 1000) / mood.tempo;
      if (mood.chant) dur *= 1.5;
      let glide = mood.glide + (((h >>> 16) % 3) - 1) * 0.05;
      if (isQuestion && wi === words.length - 1 && j === w.length - 1) glide = 0.35;
      if (isPlea || mood.fall || (mood.answer && wi === words.length - 1))
        glide = Math.min(glide, -0.08);
      let hold = mood.stac;
      if (mood.held && k === K - 1) hold *= 2.2;
      events.push({
        k,
        wi,
        j,
        c: s.c,
        v: s.v,
        deg,
        dur,
        glide,
        hold,
        T,
        last: wi === words.length - 1 && j === w.length - 1,
      });
      T +=
        dur * 1.05 +
        (j === w.length - 1
          ? (0.08 + (hash32("g" + wi + speech.form) % 120) / 1000) / mood.tempo
          : 0.0);
      k++;
    });
  });
  const total = T + (mood.held ? 0.5 : 0.15);
  return { events, K, lastWordStart, total, mood, key, base };
}

export function createLanguage(ctx, voices, o = {}) {
  const base = o.base || 523.25;
  // opts: {t0, era, gain, spatial(id)->{pan,gain}, maxVoices, tribe}
  function speak(speech, opts = {}) {
    const t0 = opts.t0 ?? ctx.currentTime + 0.05;
    const rate = clamp(opts.speed ?? 1, 1, 2.5);
    const plan = planSpeech(speech, { era: opts.era ?? 3, tribe: opts.tribe, base, rate });
    const { mood, key } = plan;
    const ids = [
      ...new Set(
        [speech.speaker, ...(speech.chorus || [])].filter((x) => x !== undefined && x !== null),
      ),
    ];
    const N = ids.length || 1;
    if (!ids.length) ids.push(speech.speaker ?? "x");
    const cap = Math.max(1, Math.min(12, opts.maxVoices ?? 12));
    const rendered = ids.slice(0, cap),
      rest = N - rendered.length;
    const chorus = N > 1;
    let ev = plan.events;
    if (chorus && ev.length < 3) {
      // too short to converge: stutter the syllables
      const out = [];
      let T = 0;
      for (let i = 0; i < 3; i++)
        for (const e of ev) {
          out.push({ ...e, k: out.length, T, last: i === 2 && e.last, wi: out.length });
          T += e.dur * 1.1;
        }
      ev = out;
      plan.lastWordStart = ev.length - 1;
      plan.total = T + 0.2;
    }
    const conv = chorus ? (plan.lastWordStart > 0 ? plan.lastWordStart : ev.length - 1) : 0;
    const baseGain =
      (opts.gain ?? 1) * (chorus ? (1 / Math.sqrt(rendered.length + (rest ? 1 : 0))) * 1.3 : 1);
    const shiftSemis = mood.shift + (rate - 1) * 1.2 + (mood.gossip ? -1 : 0);
    rendered.forEach((id, vi) => {
      const h = hash32("ch:" + id + ":" + (speech.form || ""));
      const off = chorus ? r01(h) * 0.06 : 0;
      const tempoV = chorus ? 0.9 + r01(Math.imul(h, 7919) >>> 0) * 0.2 : 1;
      const cents = chorus ? (5 + r01(Math.imul(h, 104729) >>> 0) * 25) * (h & 1 ? 1 : -1) : 0;
      const harm = chorus && N >= 5 && !mood.jitter ? [0, 0, 4, 2][vi % 4] : 0;
      const sp = opts.spatial ? opts.spatial(id) : { pan: 0, gain: 1 };
      const spread = chorus ? (r01(Math.imul(h, 15485863) >>> 0) - 0.5) * 0.9 : 0;
      for (const e of ev) {
        const m =
          chorus && e.k < conv
            ? (() => {
                const x = 1 - e.k / conv;
                return x * x * (3 - 2 * x);
              })()
            : 0;
        const warp = 1 + (tempoV - 1) * m;
        const t = t0 + e.T * warp + off * m;
        const final = chorus && e.k >= conv;
        const semis = degToSemis(key, e.deg + harm) + shiftSemis;
        voices.note(id, t, {
          f: clamp(semisToHz(semis, base), 150, 2600),
          dur: Math.max(0.05, ((e.dur * e.hold) / warp) * (final && e.last ? 1.35 : 1)),
          vowel: e.v,
          cons: e.c,
          glide: e.glide,
          vib: mood.vib,
          bright: mood.bright,
          breath: mood.breath,
          cents: cents * m,
          gain: baseGain * (sp.gain ?? 1) * (final && e.last ? 1.25 : 1) * (mood.gossip ? 0.7 : 1),
          age: sp.age,
          pan: clamp((sp.pan ?? 0) + spread, -1, 1),
        });
      }
    });
    if (chorus) voices.click(t0 + ev[conv].T, 0.18 * baseGain, 0);
    if (rest > 0) {
      // granular wash standing for the voices that are not rendered individually
      const grains = Math.min(40, 6 + rest * 2);
      const W = (Math.sqrt(rest) / Math.sqrt(N)) * (opts.gain ?? 1) * 0.35;
      for (let i = 0; i < grains; i++) {
        const h = hash32("wash" + speech.form + i);
        const tt = t0 + r01(h) * plan.total * (i < grains * 0.7 ? 0.85 : 1);
        const deg = ((h >>> 3) % 8) - 1;
        voices.grain(
          tt,
          clamp(
            semisToHz(degToSemis(key, deg) + shiftSemis, base) * (1 + r01(h >>> 5) * 0.2),
            200,
            3500,
          ),
          0.05 + r01(h >>> 9) * 0.1,
          W / 4,
          (r01(h >>> 11) - 0.5) * 1.6,
        );
      }
    }
    return {
      duration: plan.total,
      voices: rendered.length + (rest > 0 ? 1 : 0),
      chorus: N,
      wash: rest,
    };
  }
  return { speak, plan: (s, o2) => planSpeech(s, o2) };
}
