// util.mjs — shared helpers: hashing, colour, tiny 3x5 pixel font. Pure, no DOM at import time.
export const TILE = 16; // world pixels per tile

export function hash32(a, b = 0, c = 0) {
  let h = (a | 0) * 374761393 + (b | 0) * 668265263 + (c | 0) * 2147483647;
  h = (h ^ (h >>> 13)) * 1274126177;
  h = h ^ (h >>> 16);
  return h >>> 0;
}
export const hash01 = (a, b = 0, c = 0) => hash32(a, b, c) / 4294967296;
export function hashStr(s) {
  let h = 2166136261;
  s = String(s);
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}
export const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
export const lerp = (a, b, t) => a + (b - a) * t;
export const smooth = (t) => t * t * (3 - 2 * t);
export function mulberry(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
export function hsl(h, s, l, a = 1) {
  return a >= 1 ? `hsl(${h | 0} ${s | 0}% ${l | 0}%)` : `hsl(${h | 0} ${s | 0}% ${l | 0}% / ${a})`;
}
export function hex2rgb(hx) {
  const n = parseInt(hx.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}
export function rgb(r, g, b) {
  return `rgb(${r | 0},${g | 0},${b | 0})`;
}
export function mixRgb(a, b, t) {
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
}
export function hslToRgb(h, s, l) {
  h = (((h % 360) + 360) % 360) / 360;
  s /= 100;
  l /= 100;
  const f = (n) => {
    const k = (n + h * 12) % 12;
    return l - s * Math.min(l, 1 - l) * Math.max(-1, Math.min(k - 3, 9 - k, 1));
  };
  return [f(0) * 255, f(8) * 255, f(4) * 255];
}
export function makeCanvas(w, h) {
  if (typeof OffscreenCanvas !== "undefined") return new OffscreenCanvas(w, h);
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  return c;
}
export function ctx2d(c) {
  const x = c.getContext("2d");
  x.imageSmoothingEnabled = false;
  return x;
}

// ---- 3x5 pixel font ---------------------------------------------------------------------------------------------
const F = {
  A: "010101111101101",
  B: "110101110101110",
  C: "011100100100011",
  D: "110101101101110",
  E: "111100110100111",
  F: "111100110100100",
  G: "011100101101011",
  H: "101101111101101",
  I: "111010010010111",
  J: "001001001101010",
  K: "101101110101101",
  L: "100100100100111",
  M: "101111111101101",
  N: "110101101101101",
  O: "010101101101010",
  P: "110101110100100",
  Q: "010101101110011",
  R: "110101110101101",
  S: "011100010001110",
  T: "111010010010010",
  U: "101101101101111",
  V: "101101101101010",
  W: "101101111111101",
  X: "101101010101101",
  Y: "101101010010010",
  Z: "111001010100111",
  0: "111101101101111",
  1: "010110010010111",
  2: "110001010100111",
  3: "110001010001110",
  4: "101101111001001",
  5: "111100110001110",
  6: "011100111101111",
  7: "111001010010010",
  8: "111101111101111",
  9: "111101111001110",
  ":": "000010000010000",
  ".": "000000000000010",
  ",": "000000000010100",
  "-": "000000111000000",
  _: "000000000000111",
  "/": "001001010100100",
  "#": "101111101111101",
  "%": "101001010100101",
  "+": "000010111010000",
  "=": "000111000111000",
  "(": "010100100100010",
  ")": "010001001001010",
  ">": "100010001010100",
  "<": "001010100010001",
  "[": "110100100100110",
  "]": "011001001001011",
  "'": "010010000000000",
  "!": "010010010000010",
  "?": "110001010000010",
  "*": "000101010101000",
  "@": "010101111100011",
  "~": "000011110000000",
  "^": "010101000000000",
  "|": "010010010010010",
};
const FONT = {};
for (const k of Object.keys(F)) FONT[k] = F[k];
export function textWidth(s, scale = 1) {
  return s.length * 4 * scale - scale;
}
// Draw text with fillRect batching. (x,y) top-left, `scale` px per font pixel. Returns width.
export function drawText(ctx, s, x, y, color, scale = 1, shadow = null) {
  s = String(s).toUpperCase();
  const pass = (ox, oy, col) => {
    ctx.fillStyle = col;
    ctx.beginPath();
    let cx = x + ox;
    for (let i = 0; i < s.length; i++) {
      const g = FONT[s[i]];
      if (g)
        for (let r = 0; r < 5; r++)
          for (let c = 0; c < 3; c++)
            if (g.charCodeAt(r * 3 + c) === 49)
              ctx.rect(cx + c * scale, y + oy + r * scale, scale, scale);
      cx += 4 * scale;
    }
    ctx.fill();
  };
  if (shadow) pass(scale, scale, shadow);
  pass(0, 0, color);
  return textWidth(s, scale);
}
export function trunc(s, n) {
  s = String(s);
  return s.length > n ? s.slice(0, n - 1) + "~" : s;
}
