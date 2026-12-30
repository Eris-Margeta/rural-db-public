// chirps.mjs — ephemeral vocal emotes (SPEC §8.2): drawn glyph pops above the bemba + matching micro-animation.
import { makeCanvas, ctx2d, clamp } from "./util.mjs";

const KINDS = [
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
const DUR = {
  coo: 1.6,
  giggle: 1.3,
  munch: 1.5,
  effort: 1.3,
  yawn: 1.9,
  snore: 2.4,
  squeak: 0.9,
  sniff: 1.0,
  sigh: 1.7,
  gasp: 1.0,
  purr: 1.9,
  hum: 1.9,
  cry: 1.9,
  cheer: 1.4,
};
const GLYPH = {
  coo: "heart",
  giggle: "sparkle",
  munch: "crumbs",
  effort: "sweat",
  yawn: "puff",
  snore: "z",
  squeak: "bang",
  sniff: "dots",
  sigh: "puff",
  gasp: "bang",
  purr: "wave",
  hum: "note",
  cry: "tear",
  cheer: "burst",
};
const cache = new Map();
const R = (c, col, x, y, w = 1, h = 1) => {
  c.fillStyle = col;
  c.fillRect(x, y, w, h);
};
function glyph(name) {
  let g = cache.get(name);
  if (g) return g;
  const cv = makeCanvas(9, 9),
    c = ctx2d(cv),
    O = "#3a2a40";
  const px = (rows, pal) =>
    rows.forEach((row, y) =>
      [...row].forEach((ch, x) => {
        if (pal[ch]) R(c, pal[ch], x, y);
      }),
    );
  if (name === "heart")
    px(
      [
        ".........",
        ".oo.oo...",
        "oppopppo.",
        "opwpppppo",
        "oppppppo.",
        ".opppppo.",
        "..oppo...",
        "...oo....",
        ".........",
      ],
      { o: "#a02050", p: "#ff6f9f", w: "#ffd0e0" },
    );
  else if (name === "sparkle")
    px(
      [
        "....y....",
        "....y....",
        "...yyy...",
        "yyyywyyyy",
        "...yyy...",
        "....y....",
        "....y....",
        ".........",
        ".........",
      ],
      { y: "#ffe36a", w: "#fff" },
    );
  else if (name === "crumbs") {
    R(c, "#c8935a", 1, 6, 2, 2);
    R(c, "#e0ae74", 4, 3, 2, 2);
    R(c, "#c8935a", 6, 6, 2, 2);
    R(c, "#97683a", 2, 7, 1, 1);
    R(c, "#97683a", 5, 4, 1, 1);
    R(c, "#e0ae74", 7, 1, 1, 1);
  } else if (name === "sweat")
    px(
      [
        "....o....",
        "...obo...",
        "...obo...",
        "..obbbo..",
        "..obwbo..",
        "..obbbo..",
        "...ooo...",
        ".........",
        ".........",
      ],
      { o: "#2a5a90", b: "#7fc8ff", w: "#e8f8ff" },
    );
  else if (name === "puff") {
    for (const [x, y, r] of [
      [3, 5, 2],
      [5, 4, 2],
      [6, 6, 1],
    ])
      for (let j = -r; j <= r; j++)
        for (let i = -r; i <= r; i++) if (i * i + j * j <= r * r + 1) R(c, "#eaf2ff", x + i, y + j);
    R(c, "#b8c8e8", 2, 7, 5, 1);
  } else if (name === "z") {
    R(c, "#3a4a90", 1, 1, 5, 1);
    R(c, "#3a4a90", 4, 2, 1, 1);
    R(c, "#3a4a90", 3, 3, 1, 1);
    R(c, "#3a4a90", 2, 4, 1, 1);
    R(c, "#3a4a90", 1, 5, 5, 1);
    R(c, "#bcd0ff", 2, 2, 3, 1);
    R(c, "#bcd0ff", 2, 4, 3, 1);
    R(c, "#8aa0e8", 5, 4, 3, 1);
    R(c, "#8aa0e8", 7, 5, 1, 1);
    R(c, "#8aa0e8", 6, 6, 2, 1);
  } else if (name === "bang") {
    R(c, O, 3, 0, 3, 6);
    R(c, "#ffd23a", 4, 1, 1, 4);
    R(c, "#ffd23a", 4, 0, 1, 0);
    R(c, O, 3, 7, 3, 2);
    R(c, "#ffd23a", 4, 7, 1, 1);
    R(c, "#fff3a0", 4, 1, 1, 2);
  } else if (name === "dots") {
    R(c, "#dfe8ff", 1, 5, 2, 2);
    R(c, "#dfe8ff", 4, 3, 2, 2);
    R(c, "#dfe8ff", 7, 1, 1, 1);
    R(c, "#9fb4e0", 1, 6, 2, 1);
  } else if (name === "wave") {
    for (let i = 0; i < 3; i++)
      for (let x = 0; x < 9; x++)
        R(
          c,
          i === 1 ? "#ffc0e0" : "#ff8fc0",
          x,
          1 + i * 3 + Math.round(Math.sin(x * 0.9 + i)),
          1,
          1,
        );
  } else if (name === "note")
    px(
      [
        "....oo...",
        "....obo..",
        "....ob.o.",
        "....ob...",
        "....ob...",
        ".oo.ob...",
        "obbooob..",
        "obbbo....",
        ".ooo.....",
      ],
      { o: "#3a1a70", b: "#a070ff" },
    );
  else if (name === "tear")
    px(
      [
        "....o....",
        "...obo...",
        "..obwbo..",
        "..obbbo..",
        "..obbbo..",
        "...ooo...",
        ".........",
        ".........",
        ".........",
      ],
      { o: "#2a6aa0", b: "#6fc4ff", w: "#fff" },
    );
  else if (name === "burst") {
    const pts = [
      [4, 0],
      [4, 1],
      [4, 7],
      [4, 8],
      [0, 4],
      [1, 4],
      [7, 4],
      [8, 4],
      [1, 1],
      [7, 1],
      [1, 7],
      [7, 7],
      [4, 4],
      [3, 4],
      [5, 4],
      [4, 3],
      [4, 5],
    ];
    for (const [x, y] of pts) R(c, "#ffd23a", x, y);
    R(c, "#fff", 4, 4);
  }
  cache.set(name, cv);
  return cv;
}

// micro animation: returns modifiers for the bemba while a chirp plays (p = 0..1, t = seconds)
export function chirpMod(kind, p, t) {
  const m = { sx: 1, sy: 1, lift: 0, dx: 0, mouth: false, eyes: null, wide: false, up: false };
  const s = Math.sin(p * Math.PI);
  switch (kind) {
    case "munch":
      m.sy = 1 + 0.05 * Math.sin(p * 25);
      m.sx = 1 - 0.03 * Math.sin(p * 25);
      m.mouth = Math.sin(p * 25) > 0;
      break;
    case "yawn":
      m.sy = 1 + 0.13 * s;
      m.sx = 1 - 0.07 * s;
      m.mouth = p > 0.15 && p < 0.85;
      m.eyes = p > 0.2 && p < 0.85 ? "flat" : null;
      break;
    case "giggle":
      m.dx = Math.sin(t * 42) * 0.9;
      m.lift = Math.abs(Math.sin(t * 15)) * 1.6;
      m.mouth = true;
      m.eyes = "happy";
      break;
    case "snore":
      m.eyes = "flat";
      m.sy = 1 + 0.05 * Math.sin(p * 9);
      m.sx = 1 - 0.03 * Math.sin(p * 9);
      break;
    case "squeak":
      m.lift = s * 5;
      m.sy = 1 + 0.12 * s;
      m.sx = 1 - 0.07 * s;
      m.mouth = true;
      m.wide = true;
      break;
    case "effort":
      m.sy = 0.9 + 0.04 * Math.sin(p * 18);
      m.sx = 1.08;
      m.eyes = "sad";
      break;
    case "sniff":
      m.sy = 1 + 0.035 * Math.sin(p * 30);
      m.dx = Math.sin(p * 30) * 0.3;
      break;
    case "sigh":
      m.sy = 1 - 0.08 * s;
      m.sx = 1 + 0.04 * s;
      m.eyes = "flat";
      break;
    case "gasp":
      m.lift = (p < 0.5 ? Math.sin(p * 2 * Math.PI) : 0) * 4.5;
      m.sy = 1 + 0.1 * (p < 0.4 ? 1 : 0);
      m.wide = true;
      m.mouth = true;
      break;
    case "purr":
    case "coo":
    case "hum":
      m.dx = Math.sin(t * 3.2) * 0.7;
      m.eyes = "happy";
      m.sy = 1 + 0.02 * Math.sin(t * 6);
      break;
    case "cry":
      m.dx = Math.sin(t * 30) * 0.45;
      m.eyes = "sad";
      m.mouth = true;
      m.sy = 0.96;
      break;
    case "cheer":
      m.lift = Math.abs(Math.sin(p * Math.PI * 2.5)) * 5;
      m.up = true;
      m.eyes = "happy";
      m.mouth = true;
      break;
  }
  return m;
}

export function createChirps() {
  const act = new Map(); // id -> {kind, t0}
  return {
    kinds: KINDS,
    push(list, now) {
      for (const c of list || []) {
        if (!c || !c.id) continue;
        const kind = KINDS.includes(c.kind) ? c.kind : "coo";
        act.set(c.id, { kind, t0: now, dur: DUR[kind] });
      }
      if (act.size > 64) act.delete(act.keys().next().value);
    },
    active(id, now) {
      const a = act.get(id);
      if (!a) return null;
      const p = (now - a.t0) / a.dur;
      if (p >= 1) {
        act.delete(id);
        return null;
      }
      return { kind: a.kind, p, t: now - a.t0 };
    },
    // world-space glyph drawn at (x,y) = head-top position of the bemba
    drawGlyph(ctx, kind, p, x, y) {
      const pop = p < 0.12 ? 0.4 + 0.9 * (p / 0.12) : p < 0.2 ? 1.3 - 0.3 * ((p - 0.12) / 0.08) : 1,
        a = clamp((1 - p) / 0.25, 0, 1);
      const g = glyph(GLYPH[kind]),
        s = Math.max(0.5, pop),
        rise = p * 7,
        w = 9 * s;
      ctx.globalAlpha = a;
      ctx.drawImage(
        g,
        Math.round(x - w / 2 + (kind === "snore" ? Math.sin(p * 8) * 2 : 0)),
        Math.round(y - rise - w),
        w,
        w,
      );
      ctx.globalAlpha = 1;
    },
    clear() {
      act.clear();
    },
  };
}
