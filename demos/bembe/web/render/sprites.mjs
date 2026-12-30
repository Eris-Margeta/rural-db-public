// sprites.mjs — procedural pixel art: bembe, props, nodes, structures. All frames cached; nothing loaded from disk.
import { makeCanvas, ctx2d, hsl, hash01, hash32, hashStr, clamp } from "./util.mjs";

const OUT = "#4a2f1a";
const CREAM = {
  base: [255, 229, 138],
  hi: [255, 245, 190],
  sh: [236, 192, 88],
  dsh: [214, 160, 72],
};
const ELDER = {
  base: [242, 226, 176],
  hi: [252, 244, 214],
  sh: [220, 198, 140],
  dsh: [196, 172, 118],
};
const rgbs = (c, k = 0) =>
  `rgb(${clamp(c[0] + k, 0, 255) | 0},${clamp(c[1] + k, 0, 255) | 0},${clamp(c[2] + k, 0, 255) | 0})`;
const R = (c, col, x, y, w = 1, h = 1) => {
  c.fillStyle = col;
  c.fillRect(x, y, w, h);
};
const HUE_N = 12;
export const hueIdx = (hue) => Math.round((((hue % 360) + 360) % 360) / (360 / HUE_N)) % HUE_N;
const hueOf = (idx) => idx * (360 / HUE_N);

// ------------------------------------------------------------------------------------------------------ bodies
// 24x24 canvas, feet at (12,23). Plump near-circular mochi bodies, wider at the bottom.
const STAGE = {
  adult: { cx: 12, cy: 13.4, rx: 9.4, ry: 8.8, ew: 5, eh: 6, ey: -5.4 },
  elder: { cx: 12, cy: 13.6, rx: 9.2, ry: 8.5, ew: 5, eh: 6, ey: -5.2 },
  young: { cx: 12, cy: 15.6, rx: 7.4, ry: 7, ew: 4, eh: 5, ey: -4.6 },
  egg: { cx: 12, cy: 14.4, rx: 6.6, ry: 8.4 },
  bones: { cx: 12, cy: 17, rx: 4, ry: 3.5 },
};
export const SPR = 24,
  FEET_Y = 23;
export const stageInfo = (s) => STAGE[s] || STAGE.adult;
const bodyCache = new Map();
export function getBody(stage, hIdx, variant = 0) {
  const key = stage + "|" + hIdx + "|" + variant;
  let c = bodyCache.get(key);
  if (!c) {
    c = makeBody(stage, hIdx, variant);
    bodyCache.set(key, c);
  }
  return c;
}
function makeBody(stage, hIdx, variant) {
  const cv = makeCanvas(SPR, SPR),
    c = ctx2d(cv);
  const S = STAGE[stage] || STAGE.adult;
  if (stage === "bones") return makeBones(cv, c);
  const pal = stage === "elder" ? ELDER : CREAM;
  const tone = (variant - 1) * 5;
  const inside = (x, y) => {
    const ny = (y + 0.5 - S.cy) / S.ry;
    const nx = (x + 0.5 - S.cx) / (S.rx * (1 + 0.07 * ny));
    return nx * nx + ny * ny <= 1;
  };
  const tribeCol = hsl(hueOf(hIdx), 70, 54),
    tribeHi = hsl(hueOf(hIdx), 75, 70),
    tribeLo = hsl(hueOf(hIdx), 62, 36);
  for (let y = 0; y < SPR; y++)
    for (let x = 0; x < SPR; x++) {
      if (!inside(x, y)) continue;
      const edge = !inside(x - 1, y) || !inside(x + 1, y) || !inside(x, y - 1) || !inside(x, y + 1);
      if (edge) {
        R(c, OUT, x, y);
        continue;
      }
      const ny = (y + 0.5 - S.cy) / S.ry,
        nx = (x + 0.5 - S.cx) / (S.rx * (1 + 0.07 * ny));
      const light = -0.5 * nx - 0.8 * ny;
      let col;
      if (stage === "egg") {
        col = light > 0.5 ? "#fffbea" : light < -0.45 ? "#dcd3c0" : "#f4eedb";
        const sp = Math.sin(x * 1.9 + y * 2.7) > 0.8 && Math.sin(x * 0.7 - y * 1.3) > 0.2;
        if (sp) col = hsl(hueOf(hIdx), 55, light < -0.3 ? 58 : 70);
      } else {
        col =
          light > 0.7
            ? rgbs(pal.hi, tone)
            : light < -0.66
              ? rgbs(pal.dsh, tone)
              : light < -0.28
                ? rgbs(pal.sh, tone)
                : rgbs(pal.base, tone);
        // soft dither on the shade boundary
        if ((x + y) & 1 && Math.abs(light + 0.28) < 0.08) col = rgbs(pal.sh, tone);
        if ((x + y) & 1 && Math.abs(light - 0.7) < 0.07) col = rgbs(pal.hi, tone);
      }
      R(c, col, x, y);
    }
  if (stage !== "egg") {
    // top highlight glint
    R(c, rgbs(pal.hi, 6), Math.round(S.cx - S.rx * 0.5), Math.round(S.cy - S.ry * 0.82), 3, 1);
    R(c, "#ffffff", Math.round(S.cx - S.rx * 0.62), Math.round(S.cy - S.ry * 0.7), 1, 1);
    // tribe neckerchief: band with a little triangle knot in front
    const y0 = Math.round(S.cy + S.ry * 0.55),
      y1 = Math.round(S.cy + S.ry * 0.8);
    for (let y = y0; y <= y1; y++)
      for (let x = 0; x < SPR; x++) {
        if (!inside(x, y) || !inside(x - 1, y) || !inside(x + 1, y)) continue;
        R(c, y === y0 ? tribeHi : y === y1 ? tribeLo : tribeCol, x, y);
      }
    const kx = Math.round(S.cx);
    R(c, OUT, kx - 2, y1 + 1, 5, 1);
    R(c, tribeCol, kx - 1, y1, 3, 1);
    R(c, tribeLo, kx - 1, y1 + 0, 3, 0);
    R(c, tribeCol, kx, y1 + 1, 1, 1);
    R(c, OUT, kx - 1, y1 + 2, 3, 1);
  }
  if (stage === "elder") {
    // sprout on the head + soft wrinkles
    const top = Math.round(S.cy - S.ry);
    R(c, OUT, 11, top - 4, 3, 5);
    R(c, "#4f9a44", 12, top - 3, 1, 4);
    R(c, OUT, 8, top - 6, 4, 3);
    R(c, "#7fd066", 9, top - 5, 2, 1);
    R(c, "#9ae27a", 9, top - 5, 1, 1);
    R(c, "#5aa84a", 10, top - 4, 2, 1);
    R(c, OUT, 13, top - 7, 4, 3);
    R(c, "#7fd066", 13, top - 6, 3, 1);
    R(c, "#5aa84a", 13, top - 5, 2, 1);
    c.globalAlpha = 0.5;
    R(c, OUT, 7, Math.round(S.cy - 7), 3, 1);
    R(c, OUT, 14, Math.round(S.cy - 7), 3, 1);
    R(c, OUT, 4, Math.round(S.cy + 1), 1, 2);
    R(c, OUT, 19, Math.round(S.cy + 1), 1, 2);
    c.globalAlpha = 1;
  }
  return cv;
}
function makeBones(cv, c) {
  const t = makeCanvas(16, 16),
    q = ctx2d(t);
  drawBones16(q);
  c.drawImage(t, 4, 8);
  return cv;
}
function drawBones16(c) {
  R(c, OUT, 3, 13, 10, 1);
  R(c, "#e4d8bd", 3, 12, 10, 1);
  R(c, "#f4ecd8", 2, 11, 3, 1);
  R(c, "#f4ecd8", 11, 11, 3, 1);
  R(c, OUT, 1, 11, 1, 2);
  R(c, OUT, 14, 11, 1, 2);
  R(c, OUT, 2, 10, 1, 1);
  R(c, OUT, 13, 10, 1, 1);
  R(c, OUT, 5, 5, 6, 1);
  R(c, OUT, 4, 6, 1, 4);
  R(c, OUT, 11, 6, 1, 4);
  R(c, OUT, 5, 10, 6, 1);
  R(c, "#fbf6e8", 5, 6, 6, 4);
  R(c, "#e4d8bd", 5, 9, 6, 1);
  R(c, "#fff", 5, 6, 2, 1);
  R(c, OUT, 5, 7, 2, 2);
  R(c, OUT, 9, 7, 2, 2);
  R(c, OUT, 7, 9, 1, 1);
  R(c, OUT, 9, 9, 1, 1);
  R(c, "#fff", 5, 7, 1, 1);
  R(c, "#fff", 9, 7, 1, 1);
  R(c, "#5aa04a", 12, 7, 1, 3);
  R(c, "#7ccf62", 13, 7, 1, 1);
  R(c, "#7ccf62", 11, 8, 1, 1);
  R(c, "#ff8fb0", 12, 5, 1, 2);
  R(c, "#ffd95a", 12, 6, 1, 1);
}

// ------------------------------------------------------------------------------------------------------ props
const propCache = new Map();
export function getProp(name) {
  const k = propKind(name);
  let c = propCache.get(k);
  if (!c) {
    c = makeProp(k);
    propCache.set(k, c);
  }
  return c;
}
export function propKind(s) {
  s = String(s || "").toLowerCase();
  if (/berr|food|fruit|apple|seed/.test(s)) return "berry";
  if (/log|wood|stick|plank/.test(s)) return "log";
  if (/stone|rock|brick/.test(s)) return "stone";
  if (/crystal|gem/.test(s)) return "crystal";
  if (/book|lore|scroll/.test(s)) return "book";
  if (/hammer/.test(s)) return "hammer";
  if (/sprout|hoe/.test(s)) return "sprout";
  return "sack";
}
function makeProp(k) {
  const cv = makeCanvas(8, 8),
    c = ctx2d(cv);
  if (k === "berry") {
    R(c, OUT, 2, 2, 4, 4);
    R(c, OUT, 3, 1, 2, 1);
    R(c, "#e8344f", 3, 2, 2, 3);
    R(c, "#e8344f", 2, 3, 4, 1);
    R(c, "#ff7a8a", 3, 2, 1, 1);
    R(c, "#3c9a45", 4, 0, 2, 1);
    R(c, OUT, 3, 6, 2, 1);
  } else if (k === "log") {
    R(c, OUT, 0, 2, 8, 4);
    R(c, "#9a6a3a", 1, 3, 6, 2);
    R(c, "#b98250", 1, 3, 6, 1);
    R(c, "#d9a76a", 6, 3, 1, 2);
    R(c, "#6d4524", 2, 5, 4, 1);
  } else if (k === "stone") {
    R(c, OUT, 1, 2, 6, 5);
    R(c, OUT, 2, 1, 4, 1);
    R(c, "#b9b8bd", 2, 2, 4, 4);
    R(c, "#dcdbe0", 2, 2, 2, 1);
    R(c, "#8d8c94", 3, 5, 3, 1);
  } else if (k === "crystal") {
    R(c, OUT, 2, 0, 3, 1);
    R(c, OUT, 1, 1, 5, 5);
    R(c, OUT, 2, 6, 3, 1);
    R(c, "#7be8ff", 2, 1, 3, 5);
    R(c, "#d8fbff", 2, 1, 1, 3);
    R(c, "#3bb7e0", 4, 3, 1, 3);
    R(c, "#fff", 3, 2, 1, 1);
  } else if (k === "book") {
    R(c, OUT, 0, 1, 7, 6);
    R(c, "#7a4fb0", 1, 2, 5, 4);
    R(c, "#f7efd8", 2, 2, 3, 3);
    R(c, "#9b73d0", 1, 2, 1, 4);
    R(c, "#cbb8a0", 3, 3, 1, 1);
    R(c, "#cbb8a0", 2, 4, 2, 1);
  } else if (k === "hammer") {
    R(c, OUT, 3, 3, 2, 5);
    R(c, "#9a6a3a", 3, 4, 1, 4);
    R(c, OUT, 0, 0, 7, 3);
    R(c, "#a5a8b5", 1, 1, 5, 1);
    R(c, "#d6d9e6", 1, 1, 2, 1);
  } else if (k === "sprout") {
    R(c, "#8a5a30", 2, 5, 4, 2);
    R(c, OUT, 2, 7, 4, 1);
    R(c, "#4aa34e", 3, 2, 1, 3);
    R(c, "#78d070", 1, 1, 2, 2);
    R(c, "#78d070", 4, 2, 2, 1);
  } else {
    R(c, OUT, 1, 2, 6, 5);
    R(c, "#c6a06a", 2, 3, 4, 3);
    R(c, "#e0c08a", 2, 3, 2, 1);
    R(c, OUT, 3, 1, 2, 1);
    R(c, "#8f6b3a", 2, 5, 4, 1);
  }
  return cv;
}

// ------------------------------------------------------------------------------------------------------ bemba draw
// o: {x,y feet world px, m doc, t sec, ph phase, sx, sy squash, lift, look:{dx,dy}|null, stare, pulse, hIdx, moving, carry, talking}
const EYE = "#120e18";
function eye(c, x, y, w, h, hl, big) {
  // very large glossy eye: rounded corners, big 2x2 highlight + small bounce light
  R(c, EYE, x + 1, y, w - 2, 1);
  R(c, EYE, x, y + 1, w, h - 2);
  R(c, EYE, x + 1, y + h - 1, w - 2, 1);
  if (hl) {
    R(c, "#ffffff", x + 1, y + 1, 2, 2);
    if (big) R(c, "#ffffff", x + w - 2, y + 2, 1, 1);
    R(c, "rgba(170,205,255,.9)", x + w - 2, y + h - 2, 1, 1);
    if (w >= 5) R(c, "rgba(120,150,220,.45)", x + 1, y + h - 2, w - 3, 1);
  }
}
function closedEye(c, x, y, w, kind) {
  if (kind === "happy") {
    R(c, EYE, x, y + 2, 1, 1);
    R(c, EYE, x + 1, y + 1, 1, 1);
    R(c, EYE, x + 2, y, w - 4 > 0 ? w - 4 : 1, 1);
    R(c, EYE, x + w - 2, y + 1, 1, 1);
    R(c, EYE, x + w - 1, y + 2, 1, 1);
  } else if (kind === "sad") {
    R(c, EYE, x, y, 1, 1);
    R(c, EYE, x + 1, y + 1, 1, 1);
    R(c, EYE, x + 2, y + 2, w - 4 > 0 ? w - 4 : 1, 1);
    R(c, EYE, x + w - 2, y + 1, 1, 1);
    R(c, EYE, x + w - 1, y, 1, 1);
  } else {
    R(c, EYE, x, y + 1, w, 1);
    R(c, EYE, x + 1, y + 2, w - 2, 1);
  }
}
function star(c, x, y, a) {
  c.globalAlpha = a;
  R(c, "#fff8c8", x, y, 1, 1);
  R(c, "#fff", x - 1, y, 1, 1);
  R(c, "#fff", x + 1, y, 1, 1);
  R(c, "#fff", x, y - 1, 1, 1);
  R(c, "#fff", x, y + 1, 1, 1);
  c.globalAlpha = 1;
}

export function drawBemba(ctx, o) {
  const m = o.m,
    stage = m.stage || "adult",
    S = STAGE[stage] || STAGE.adult;
  const t = o.t,
    hIdx = o.hIdx,
    mood = m.mood || "calm",
    job = m.job || "idle";
  ctx.save();
  let shx = 0;
  if (mood === "afraid" && stage !== "egg" && stage !== "bones" && !o.reduced)
    shx = Math.floor(t * 30 + o.ph * 7) % 2 ? 0.6 : -0.6;
  ctx.translate(o.x + shx, o.y - o.lift);
  let sx = o.sx,
    sy = o.sy;
  if (stage === "egg") {
    const w = Math.sin(t * 2.2 + o.ph * 6) * 0.04;
    sx += w;
    sy -= w;
  }
  ctx.scale(sx, sy);
  ctx.translate(-12, -FEET_Y);
  const body = getBody(stage, hIdx, o.variant);
  if (stage === "bones") {
    ctx.drawImage(body, 0, 0);
    ctx.restore();
    return;
  }
  if (job === "pray" || mood === "devout" || o.pulse > 0) {
    const a =
      (job === "pray" || mood === "devout" ? 0.28 + 0.1 * Math.sin(t * 3 + o.ph * 5) : 0) +
      o.pulse * 0.4;
    const g = ctx.createRadialGradient(12, 12, 1, 12, 12, 19);
    g.addColorStop(0, `rgba(255,240,170,${a})`);
    g.addColorStop(1, "rgba(255,240,170,0)");
    ctx.fillStyle = g;
    ctx.fillRect(-8, -8, 40, 40);
  }
  // stubby feet: patter (alternate lift) while walking
  const walk = o.moving >= 0,
    ph = walk ? Math.floor(o.moving * 5) % 2 : 0;
  if (stage !== "egg")
    for (let i = 0; i < 2; i++) {
      const lifted = walk && i === ph ? 1 : 0;
      const fx = i ? 14 : 7;
      R(ctx, OUT, fx - 1, FEET_Y - 1 - lifted, 5, 2);
      R(ctx, "#f0a04a", fx, FEET_Y - 1 - lifted, 3, 1);
      R(ctx, "#ffd08a", fx, FEET_Y - 1 - lifted, 1, 1);
    }
  ctx.drawImage(body, 0, 0);
  if (stage === "egg") {
    ctx.restore();
    return;
  }
  const up = mood === "devout" || job === "pray" || !!o.up;
  const ay = Math.round(S.cy + 1);
  const bodyHW = S.rx;
  const lx0 = Math.round(S.cx - bodyHW) - 1,
    rx0 = Math.round(S.cx + bodyHW) - 1;
  const cream = rgbs(CREAM.base);
  if (up) {
    const wv = Math.round(Math.sin(t * 4 + o.ph * 5));
    R(ctx, OUT, lx0, ay - 8 + wv, 3, 8);
    R(ctx, OUT, rx0, ay - 8 + wv, 3, 8);
    R(ctx, cream, lx0 + 1, ay - 7 + wv, 1, 6);
    R(ctx, cream, rx0 + 1, ay - 7 + wv, 1, 6);
  } else if (job === "gather" || job === "build" || o.carry) {
    R(ctx, OUT, lx0, ay - 3, 3, 4);
    R(ctx, OUT, rx0, ay - 3, 3, 4);
    R(ctx, cream, lx0 + 1, ay - 2, 1, 2);
    R(ctx, cream, rx0 + 1, ay - 2, 1, 2);
  } else {
    R(ctx, OUT, lx0, ay + 1, 3, 3);
    R(ctx, OUT, rx0, ay + 1, 3, 3);
    R(ctx, rgbs(CREAM.sh), lx0 + 1, ay + 1, 1, 1);
    R(ctx, rgbs(CREAM.sh), rx0 + 1, ay + 1, 1, 1);
  }
  // face
  const lookMax = o.stare ? 1.3 : 1;
  let lx = 0,
    ly = 0;
  if (o.look) {
    lx = clamp(Math.round(o.look.dx * lookMax), -1, 1);
    ly = clamp(Math.round(o.look.dy * lookMax), -1, 1);
  }
  const blink = !o.stare && (t + o.ph * 9) % 4.3 > 4.18;
  const asleep = job === "sleep";
  const closedKind = asleep
    ? "flat"
    : o.eyes
      ? o.eyes
      : up
        ? "happy"
        : mood === "grieving" || job === "mourn"
          ? "sad"
          : blink
            ? "flat"
            : null;
  const ew = S.ew,
    eh0 = S.eh,
    ey = Math.round(S.cy + S.ey),
    exL = Math.round(S.cx - 1 - ew),
    exR = Math.round(S.cx + 1);
  const wide = (mood === "afraid" || mood === "awed" || o.stare || o.wide) && !o.halfClose ? 1 : 0;
  if (closedKind) {
    closedEye(ctx, exL, ey + 2, ew, closedKind);
    closedEye(ctx, exR, ey + 2, ew, closedKind);
  } else {
    const eh = eh0 + wide,
      ey2 = ey + ly - wide;
    eye(ctx, exL + lx, ey2, ew, eh, true, mood === "sad" || mood === "awed");
    eye(ctx, exR + lx, ey2, ew, eh, true, mood === "sad" || mood === "awed");
    if (mood === "awed") {
      const a = 0.55 + 0.45 * Math.sin(t * 8 + o.ph * 9);
      star(ctx, exL + 2 + lx, ey2 + 2, a);
      star(ctx, exR + 2 + lx, ey2 + 2, 1 - a * 0.7);
    }
    if (mood === "sad") {
      R(ctx, OUT, exL - 1 + lx, ey2 - 2, 3, 1);
      R(ctx, OUT, exL - 2 + lx, ey2 - 1, 1, 1);
      R(ctx, OUT, exR + ew - 2 + lx, ey2 - 2, 3, 1);
      R(ctx, OUT, exR + ew + 1 + lx, ey2 - 1, 1, 1);
    }
    if (stage === "elder") {
      R(ctx, rgbs(ELDER.dsh), exL, ey2 - 1, ew, 1);
      R(ctx, rgbs(ELDER.dsh), exR, ey2 - 1, ew, 1);
    }
  }
  if (o.halfClose && !closedKind) {
    // humming: lids droop over the top half of the eyes
    const lid = Math.ceil(eh0 / 2) + 1,
      ly0 = ey + ly - 0,
      bc = rgbs(stage === "elder" ? ELDER.base : CREAM.base);
    for (const ex of [exL + lx, exR + lx]) {
      R(ctx, bc, ex, ly0, ew, lid);
      R(ctx, OUT, ex, ly0 + lid, ew, 1);
    }
  }
  const by = ey + eh0 + 1;
  ctx.globalAlpha = mood === "glad" ? 0.95 : mood === "afraid" ? 0.3 : 0.75;
  R(ctx, "#ff8fa8", exL - 1, by, 2, 2);
  R(ctx, "#ff8fa8", exR + ew - 1, by, 2, 2);
  R(ctx, "#ffc0cf", exL - 1, by, 1, 1);
  R(ctx, "#ffc0cf", exR + ew - 1, by, 1, 1);
  ctx.globalAlpha = 1;
  const mx = Math.round(S.cx) - 1,
    my = by; // 2px wide mouth in the gap between the eyes
  const MC = "#6b2d2d";
  const talk = (o.talking && Math.sin(t * 22 + o.ph * 9) > 0) || o.mouthOpen;
  if (job === "sing" || talk || mood === "awed") {
    R(ctx, MC, mx, my, 2, 1);
    R(ctx, "#d9566a", mx, my + 1, 2, 1);
    R(ctx, MC, mx, my + 2, 2, 1);
  } else if (mood === "glad" || mood === "devout") {
    R(ctx, MC, mx - 1, my, 1, 1);
    R(ctx, MC, mx + 2, my, 1, 1);
    R(ctx, MC, mx, my + 1, 2, 1);
  } else if (mood === "sad" || mood === "grieving") {
    R(ctx, MC, mx, my, 2, 1);
    R(ctx, MC, mx - 1, my + 1, 1, 1);
    R(ctx, MC, mx + 2, my + 1, 1, 1);
  } else if (mood === "afraid") {
    const w = Math.floor(t * 12 + o.ph * 5) % 2;
    R(ctx, MC, mx - 1, my + w, 1, 1);
    R(ctx, MC, mx, my + 1 - w, 1, 1);
    R(ctx, MC, mx + 1, my + w, 1, 1);
    R(ctx, MC, mx + 2, my + 1 - w, 1, 1);
  } else {
    R(ctx, MC, mx, my + 1, 2, 1);
  }
  // mood extras
  if (mood === "sad")
    for (let i = 0; i < 2; i++) {
      const p = (t * 2.2 + i * 0.5 + o.ph) % 1;
      R(ctx, "rgba(120,200,255,.95)", i ? exR + ew - 1 : exL, ey + eh0 + Math.floor(p * 5), 1, 2);
    }
  if (mood === "grieving" || job === "mourn") {
    const p = (t * 1.3 + o.ph) % 1;
    R(ctx, "#3a4a7a", exL + 1, ey + eh0 + 1 + Math.floor(p * 5), 1, 2);
    R(ctx, "rgba(60,70,110,.5)", 5, FEET_Y, 14, 1);
  }
  if (mood === "afraid") {
    R(ctx, "#9fe0ff", Math.round(S.cx + S.rx * 0.8), ey - 2 + Math.floor((t * 4) % 3), 1, 2);
  }
  if (mood === "awed") {
    const p = (t * 1.4 + o.ph) % 1;
    star(ctx, 3 + Math.floor(p * 3), 5 - Math.floor(p * 2), 1 - p);
    star(ctx, 20, 3 + Math.floor(p * 2), p);
  }
  // job props
  const car = o.carry,
    top = Math.round(S.cy - S.ry);
  if (car && !up) {
    ctx.drawImage(getProp(car), 8, top - 9 + Math.round(Math.sin(t * 6 + o.ph) * 0.5));
  }
  if (job === "build") {
    const a = Math.sin(t * 9 + o.ph * 7) * 0.9;
    ctx.save();
    ctx.translate(rx0 + 2, ay - 2);
    ctx.rotate(-0.6 + a);
    ctx.drawImage(getProp("hammer"), -3, -8);
    ctx.restore();
  } else if (job === "think") {
    ctx.drawImage(getProp("book"), 8, ay + 3 + Math.round(Math.sin(t * 2 + o.ph) * 0.5));
  } else if (job === "farm") {
    ctx.drawImage(getProp("sprout"), rx0 - 1, ay + 1);
  } else if (job === "gather" && !car) {
    ctx.drawImage(getProp("sack"), 8, top - 9);
  }
  if (asleep)
    for (let i = 0; i < 2; i++) {
      const p = (t * 0.5 + i * 0.5 + o.ph) % 1;
      ctx.globalAlpha = 1 - p;
      const zx = 19 + Math.floor(p * 3),
        zy = 4 - Math.floor(p * 7);
      R(ctx, "#e8f0ff", zx, zy, 3, 1);
      R(ctx, "#e8f0ff", zx + 1, zy + 1, 1, 1);
      R(ctx, "#e8f0ff", zx, zy + 2, 3, 1);
      ctx.globalAlpha = 1;
    }
  if (job === "sing")
    for (let i = 0; i < 2; i++) {
      const p = (t * 0.9 + i * 0.5 + o.ph) % 1;
      ctx.globalAlpha = 1 - p;
      const nx = 21 + Math.floor(Math.sin(p * 6) * 2) - i * 16,
        ny = 5 - Math.floor(p * 10);
      R(ctx, "#7b4fd0", nx, ny, 1, 4);
      R(ctx, "#7b4fd0", nx + 1, ny, 2, 1);
      R(ctx, "#7b4fd0", nx - 1, ny + 3, 2, 2);
      ctx.globalAlpha = 1;
    }
  ctx.restore();
}

export function drawShadow(ctx, x, y, w, a = 0.22) {
  ctx.fillStyle = `rgba(30,40,60,${a})`;
  ctx.beginPath();
  ctx.ellipse(x, y, w, w * 0.38, 0, 0, 6.2832);
  ctx.fill();
}

// ------------------------------------------------------------------------------------------------------ nodes
const nodeCache = new Map();
export function getNodeSprite(kind, amount, seed) {
  const ab =
    kind === "tree"
      ? amount < 3
        ? 0
        : amount < 7
          ? 1
          : 2
      : kind === "bush"
        ? Math.min(6, amount | 0)
        : kind === "rock"
          ? amount < 4
            ? 0
            : 1
          : 0;
  const v = seed % 3;
  const key = kind + ab + "|" + v;
  let e = nodeCache.get(key);
  if (!e) {
    e = makeNode(kind, ab, v);
    nodeCache.set(key, e);
  }
  return e;
}
function makeNode(kind, ab, v) {
  const cv = makeCanvas(24, 28),
    c = ctx2d(cv); // anchor (12, 25)
  const dots = (cx, cy, r, cols) => {
    // layered canopy ellipse
    for (let y = -r; y <= r; y++)
      for (let x = -r - 1; x <= r + 1; x++) {
        const nx = x / (r + 1),
          ny = y / r;
        if (nx * nx + ny * ny > 1) continue;
        const edge =
          ((x - 1) / (r + 1)) ** 2 + (y / r) ** 2 > 1 ||
          ((x + 1) / (r + 1)) ** 2 + (y / r) ** 2 > 1 ||
          (x / (r + 1)) ** 2 + ((y - 1) / r) ** 2 > 1 ||
          (x / (r + 1)) ** 2 + ((y + 1) / r) ** 2 > 1;
        const l = -0.5 * nx - 0.8 * ny;
        R(c, edge ? "#24442a" : l > 0.5 ? cols[0] : l < -0.35 ? cols[2] : cols[1], cx + x, cy + y);
      }
  };
  if (kind === "tree") {
    const r = [4, 6, 8][ab],
      trunkH = [3, 5, 6][ab];
    const greens =
      v === 0
        ? ["#9ad66a", "#5fb050", "#3c8a46"]
        : v === 1
          ? ["#a8dc70", "#6cbb55", "#3f9248"]
          : ["#8fd080", "#58b068", "#37895a"];
    R(c, OUT, 11 - (ab ? 1 : 0), 25 - trunkH, 2 + (ab ? 2 : 0), trunkH);
    R(c, "#8a5a30", 12 - (ab ? 1 : 0), 25 - trunkH, 1 + (ab ? 2 : 0), trunkH - 1);
    R(c, "#a8723c", 12 - (ab ? 1 : 0), 25 - trunkH, 1, trunkH - 1);
    dots(12, 25 - trunkH - r + 2, r, greens);
    if (ab > 0)
      for (let i = 0; i < 3; i++) {
        const px = 12 + Math.round((hash01(v, i, 3) - 0.5) * r * 1.4),
          py = 25 - trunkH - r + 2 + Math.round((hash01(v, i, 4) - 0.2) * r);
        R(c, "#ffd54a", px, py, 1, 1);
        R(c, "#ff7a59", px + 1, py + 1, 1, 1);
      }
    R(c, "#c9f0a0", 9, 25 - trunkH - r, 2, 1);
  } else if (kind === "bush") {
    dots(12, 22, 3, ["#8fd06a", "#58a850", "#3a8040"]);
    dots(9, 23, 2, ["#8fd06a", "#58a850", "#3a8040"]);
    dots(15, 23, 2, ["#8fd06a", "#58a850", "#3a8040"]);
    for (let i = 0; i < ab; i++) {
      const bx = 8 + Math.round(hash01(i, v, 8) * 8),
        by = 20 + Math.round(hash01(i, v, 9) * 4);
      R(c, "#e8344f", bx, by, 2, 2);
      R(c, "#ff9aa8", bx, by, 1, 1);
    }
  } else if (kind === "rock") {
    const rr = ab ? 6 : 4;
    for (let y = -rr + 1; y <= 2; y++)
      for (let x = -rr - 2; x <= rr + 2; x++) {
        const nx = x / (rr + 2),
          ny = (y + rr * 0.35) / (rr * 0.85);
        if (nx * nx + ny * ny > 1) continue;
        const e =
          ((x - 1) / (rr + 2)) ** 2 + ((y + rr * 0.35) / (rr * 0.85)) ** 2 > 1 ||
          ((x + 1) / (rr + 2)) ** 2 + ((y + rr * 0.35) / (rr * 0.85)) ** 2 > 1 ||
          ((y + rr * 0.35 - 1) / (rr * 0.85)) ** 2 + nx * nx > 1 ||
          ((y + rr * 0.35 + 1) / (rr * 0.85)) ** 2 + nx * nx > 1;
        const l = -0.5 * nx - 0.8 * ny;
        R(
          c,
          e ? "#3b3a44" : l > 0.45 ? "#c8c7cf" : l < -0.3 ? "#7d7c88" : "#a3a2ac",
          12 + x,
          23 + y,
        );
      }
    R(c, "#6aa84e", 10, 23 - rr + 1, 4, 1);
    R(c, "#86c864", 11, 23 - rr + 1, 2, 1);
  } else if (kind === "crystal") {
    const pr = (x, y, w, h, c1, c2, c3) => {
      R(c, "#2a2050", x - 1, y - 1, w + 2, h + 2);
      R(c, c2, x, y, w, h);
      R(c, c1, x, y, 1, h - 1);
      R(c, c3, x + w - 1, y + 1, 1, h - 1);
      R(c, "#fff", x, y, 1, 1);
      R(c, c2, x + 1, y - 2, w - 2, 2);
      R(c, "#2a2050", x + 1, y - 3, w - 2, 1);
    };
    pr(7, 14, 4, 10, "#b8f4ff", "#58d0f0", "#2a8ec0");
    pr(12, 11, 4, 13, "#f0c8ff", "#c070f0", "#8040c0");
    pr(16, 18, 3, 6, "#b8f4ff", "#58d0f0", "#2a8ec0");
  } else if (kind === "spring") {
    for (let y = -3; y <= 3; y++)
      for (let x = -7; x <= 7; x++) {
        const nx = x / 7,
          ny = y / 3;
        const d = nx * nx + ny * ny;
        if (d > 1) continue;
        R(c, d > 0.78 ? "#e9f4ff" : d > 0.5 ? "#5fc4f0" : "#8fe2ff", 12 + x, 22 + y);
      }
    R(c, "#bfd0d8", 4, 22, 1, 1);
    R(c, "#bfd0d8", 20, 22, 1, 1);
    R(c, "#fff", 10, 21, 2, 1);
  }
  if (!["tree", "bush", "rock", "crystal", "spring"].includes(kind)) {
    R(c, OUT, 4, 8, 16, 16);
    R(c, "#c58bff", 6, 10, 12, 12);
    R(c, "#fff1a8", 11, 12, 2, 7);
  }
  if (!["tree", "bush", "rock", "crystal", "spring"].includes(kind)) {
    R(c, OUT, 4, 8, 16, 16);
    R(c, "#c58bff", 6, 10, 12, 12);
    R(c, "#fff1a8", 11, 12, 2, 7);
  }
  return { cv, ax: 12, ay: 25 };
}

// ------------------------------------------------------------------------------------------------------ structures
const structCache = new Map();
export function getStructure(kind, level, hIdx, progress, orient = 0) {
  const pb = progress >= 100 ? 10 : clamp(Math.floor(progress / 10), 0, 9);
  const key = kind + "|" + (level | 0) + "|" + hIdx + "|" + pb + "|" + orient;
  let e = structCache.get(key);
  if (!e) {
    e = makeStructure(kind, level | 0, hIdx, pb, orient);
    structCache.set(key, e);
  }
  return e;
}
const SIZE = {
  nest: [20, 14],
  hut: [30, 30],
  granary: [28, 32],
  shrine: [28, 34],
  library: [36, 34],
  workshop: [34, 30],
  garden: [36, 22],
  well: [20, 24],
  bridge: [18, 18],
  tower: [24, 56],
  mirror: [20, 46],
  memorial: [16, 20],
  wonder: [32, 48],
};
function makeStructure(kind, level, hIdx, pb, orient) {
  const [W, H] = SIZE[kind] || [24, 24];
  const full = makeCanvas(W, H),
    f = ctx2d(full);
  const hue = hueOf(hIdx);
  const T = { c: hsl(hue, 62, 55), hi: hsl(hue, 70, 70), lo: hsl(hue, 55, 36) };
  DRAW[kind] ? DRAW[kind](f, W, H, T, level, orient) : DRAW.unknown(f, W, H, T, level, orient);
  // level pips (little gold studs on a plaque) for level >= 2
  if (level >= 2 && kind !== "bridge" && kind !== "garden")
    for (let i = 0; i < Math.min(level, 5) - 1; i++) {
      R(f, OUT, 2 + i * 3, H - 3, 3, 3);
      R(f, "#ffd95a", 3 + i * 3, H - 2, 1, 1);
    }
  if (pb >= 10) return { cv: full, ax: W / 2, ay: H - 1 };
  const cv = makeCanvas(W, H),
    c = ctx2d(cv);
  c.globalAlpha = 0.2;
  c.drawImage(full, 0, 0);
  c.globalAlpha = 1;
  const rev = Math.max(1, Math.floor(H * (pb / 10)));
  c.drawImage(full, 0, H - rev, W, rev, 0, H - rev, W, rev);
  // scaffolding
  const sc = "#c89a5a",
    sd = "#7a5428";
  const sw = Math.min(W - 2, 30),
    sx0 = Math.round((W - sw) / 2);
  const top = Math.max(2, H - Math.max(rev + 6, Math.round(H * 0.5)));
  R(c, sd, sx0, top, 1, H - top);
  R(c, sc, sx0 + 1, top, 1, H - top);
  R(c, sd, sx0 + sw - 2, top, 1, H - top);
  R(c, sc, sx0 + sw - 1, top, 1, H - top);
  for (let y = H - 6; y > top; y -= 7) {
    R(c, sd, sx0, y, sw, 1);
    R(c, sc, sx0, y - 1, sw, 1);
  }
  for (let y = H - 6; y - 7 > top; y -= 7)
    for (let x = 0; x < 6; x++) R(c, sd, sx0 + 1 + x, y - 1 - x, 1, 1);
  return { cv, ax: W / 2, ay: H - 1 };
}
// helpers
const shadowBase = (c, W, H) => {
  c.fillStyle = "rgba(30,40,40,.25)";
  c.beginPath();
  c.ellipse(W / 2, H - 2, W * 0.42, 3, 0, 0, 6.3);
  c.fill();
};
const box = (c, x, y, w, h, base, hi, lo) => {
  R(c, OUT, x - 1, y - 1, w + 2, h + 2);
  R(c, base, x, y, w, h);
  R(c, hi, x, y, w, 1);
  R(c, hi, x, y, 1, h);
  R(c, lo, x + w - 1, y, 1, h);
  R(c, lo, x, y + h - 1, w, 1);
};
const roof = (c, cx, y, hw, hh, base, hi, lo) => {
  for (let i = 0; i < hh; i++) {
    const w = Math.round((hw * (i + 1)) / hh);
    R(c, OUT, cx - w - 1, y + i, 2 * w + 2, 1);
  }
  for (let i = 0; i < hh; i++) {
    const w = Math.round((hw * (i + 1)) / hh);
    R(c, i % 3 === 2 ? lo : base, cx - w, y + i, 2 * w, 1);
    R(c, hi, cx - w, y + i, Math.min(2, w), 1);
  }
  R(c, OUT, cx - hw - 1, y + hh, 2 * hw + 2, 1);
};
const door = (c, x, y, w, h) => {
  R(c, OUT, x - 1, y - 1, w + 2, h + 1);
  R(c, "#5a3a22", x, y, w, h);
  R(c, "#7a5232", x, y, 1, h);
  R(c, "#ffd070", x + w - 2, y + (h >> 1), 1, 1);
};
const win = (c, x, y, w, h) => {
  R(c, OUT, x - 1, y - 1, w + 2, h + 2);
  R(c, "#ffe9a6", x, y, w, h);
  R(c, "#fff8d8", x, y, 1, 1);
  R(c, "#e0b860", x + (w >> 1), y, 1, h);
};
const WOOD = ["#c8935a", "#e0ae74", "#97683a"],
  STONE = ["#b9b6bd", "#dcd9e0", "#8b8794"],
  THATCH = ["#e6c15a", "#f6dc86", "#c39a38"],
  PLASTER = ["#f2e2c4", "#fff4dc", "#d2bd98"];
const DRAW = {
  unknown(c, W, H) {
    R(c, OUT, 3, 3, W - 6, H - 6);
    R(c, "#c58bff", 5, 5, W - 10, H - 10);
    R(c, "#fff1a8", W / 2 - 2, 7, 4, 6);
    R(c, OUT, W / 2 - 1, 15, 2, 2);
  },
  wonder(c, W, H) {
    shadowBase(c, W, H);
    box(c, 2, 42, 28, 4, "#3a364c", "#8d86b0", "#14131c");
    box(c, 6, 37, 20, 5, "#5d577e", "#aaa6dc", "#14131c");
    for (let y = 0; y < 32; y++) {
      const half = Math.max(1, Math.floor(Math.min(y / 2 + 1, (34 - y) / 2)));
      R(c, OUT, 16 - half - 1, y + 3, half * 2 + 2, 1);
      R(c, "#8a66bd", 16 - half, y + 3, half * 2, 1);
      R(c, "#bfaaff", 16 - half, y + 3, half, 1);
    }
    R(c, "#e8ffff", 14, 11, 2, 17);
    R(c, "#fff", 14, 10, 2, 3);
    R(c, "#14131c", 7, 31, 3, 7);
    R(c, "#14131c", 22, 31, 3, 7);
  },
  nest(c, W, H, T) {
    for (let y = 0; y < 8; y++)
      for (let x = 0; x < 18; x++) {
        const nx = (x - 9) / 9,
          ny = (y - 3) / 4;
        if (nx * nx + ny * ny > 1) continue;
        R(
          c,
          (x + y) % 3 === 0 ? "#9a7038" : (x * 2 + y) % 4 === 0 ? "#e0b668" : "#c49a50",
          x + 1,
          y + 5,
        );
      }
    R(c, OUT, 1, 8, 1, 3);
    R(c, OUT, 18, 8, 1, 3);
    R(c, OUT, 3, 12, 14, 1);
    R(c, "#f8f3dc", 8, 4, 4, 5);
    R(c, "#fff", 8, 4, 2, 2);
    R(c, T.c, 9, 7, 2, 1);
    R(c, "#8a6a30", 4, 4, 5, 1);
    R(c, "#8a6a30", 12, 5, 4, 1);
  },
  hut(c, W, H, T, lv) {
    shadowBase(c, W, H);
    box(c, 6, 16, 18, 12, PLASTER[0], PLASTER[1], PLASTER[2]);
    roof(c, 15, 4, lv >= 3 ? 14 : 12, 12, THATCH[0], THATCH[1], THATCH[2]);
    door(c, 13, 21, 4, 7);
    win(c, 8, 19, 3, 3);
    if (lv >= 2) win(c, 19, 19, 3, 3);
    R(c, OUT, 14, 1, 1, 4);
    R(c, T.c, 15, 1, 5, 3);
    R(c, T.lo, 15, 3, 5, 1);
    if (lv >= 3) {
      R(c, OUT, 22, 5, 4, 7);
      R(c, "#9a8a8a", 23, 6, 2, 6);
    }
  },
  granary(c, W, H, T) {
    shadowBase(c, W, H);
    for (const x of [5, 12, 19]) {
      R(c, OUT, x, 26, 3, 5);
      R(c, "#97683a", x + 1, 26, 1, 4);
    }
    box(c, 4, 12, 20, 14, WOOD[0], WOOD[1], WOOD[2]);
    for (let x = 7; x < 24; x += 4) R(c, WOOD[2], x, 13, 1, 12);
    roof(c, 14, 1, 13, 11, THATCH[0], THATCH[1], THATCH[2]);
    door(c, 11, 18, 6, 8);
    R(c, T.c, 4, 14, 20, 2);
    R(c, T.lo, 4, 15, 20, 1);
    R(c, "#e8a43a", 20, 21, 3, 3);
    R(c, OUT, 20, 24, 3, 1);
  },
  shrine(c, W, H, T, lv) {
    shadowBase(c, W, H);
    box(c, 3, 26, 22, 4, STONE[0], STONE[1], STONE[2]);
    box(c, 6, 22, 16, 4, STONE[0], STONE[1], STONE[2]);
    for (const x of [7, 19]) {
      box(c, x, 8, 3, 14, STONE[1], "#fff", STONE[2]);
    }
    box(c, 5, 5, 18, 4, STONE[0], STONE[1], STONE[2]);
    R(c, T.c, 6, 9, 3, 6);
    R(c, T.c, 19, 9, 3, 6);
    R(c, T.lo, 6, 14, 3, 1);
    R(c, T.lo, 19, 14, 3, 1);
    R(c, OUT, 11, 15, 6, 7);
    R(c, "#e8e0f4", 12, 16, 4, 6);
    // orb socket (orb glows dynamically)
    R(c, OUT, 12, 10, 4, 4);
    R(c, "#bfefff", 13, 11, 2, 2);
    R(c, "#fff", 13, 11, 1, 1);
    if (lv >= 2) {
      R(c, "#ffd95a", 13, 2, 2, 3);
      R(c, OUT, 12, 1, 4, 1);
    }
    if (lv >= 3) {
      R(c, "#ffd95a", 4, 3, 2, 2);
      R(c, "#ffd95a", 22, 3, 2, 2);
    }
  },
  library(c, W, H, T, lv) {
    shadowBase(c, W, H);
    box(c, 3, 14, 30, 16, PLASTER[0], PLASTER[1], PLASTER[2]);
    roof(c, 18, 3, 17, 11, "#8a6ac0", "#a888dc", "#6a4ca0");
    // arched window with books
    R(c, OUT, 7, 17, 8, 11);
    R(c, "#4a3320", 8, 18, 6, 10);
    const bc = ["#e8506a", "#4aa0e0", "#ffd95a", "#56c070", "#a070e0"];
    for (let r = 0; r < 3; r++) {
      R(c, "#8a5a30", 8, 21 + r * 3, 6, 1);
      for (let i = 0; i < 5; i++)
        R(c, bc[(i + r) % 5], 8 + i + ((i > 2 ? 1 : 0) % 2), 18 + r * 3, 1, 3);
    }
    door(c, 22, 21, 5, 9);
    win(c, 17, 18, 3, 4);
    R(c, OUT, 15, 1, 6, 1);
    R(c, T.c, 16, 2, 4, 1); // sign: open book icon
    R(c, "#f7efd8", 15, 9, 6, 3);
    R(c, OUT, 15, 8, 6, 1);
    R(c, OUT, 18, 9, 1, 3);
    if (lv >= 2) {
      R(c, OUT, 4, 8, 4, 8);
      R(c, "#9a9aa4", 5, 8, 2, 7);
    }
  },
  workshop(c, W, H, T, lv) {
    shadowBase(c, W, H);
    box(c, 4, 14, 26, 14, WOOD[0], WOOD[1], WOOD[2]);
    for (let x = 8; x < 30; x += 4) R(c, WOOD[2], x, 15, 1, 12);
    roof(c, 17, 5, 16, 9, "#b8645a", "#d88a7c", "#8a4440");
    R(c, OUT, 24, 2, 5, 9);
    R(c, "#8a8490", 25, 3, 3, 8);
    R(c, "#aaa4b0", 25, 3, 1, 8);
    door(c, 8, 20, 5, 8);
    R(c, OUT, 18, 22, 9, 6);
    R(c, "#4a4a58", 19, 23, 7, 4);
    R(c, "#8a8a9a", 19, 23, 7, 1);
    R(c, OUT, 21, 20, 4, 2);
    R(c, T.c, 4, 14, 26, 2);
    if (lv >= 2) {
      R(c, OUT, 14, 17, 1, 4);
      R(c, "#c0c4d4", 12, 17, 5, 2);
    }
  },
  garden(c, W, H, T) {
    R(c, "#5a3c22", 1, 8, 34, 13);
    R(c, OUT, 0, 9, 1, 11);
    R(c, OUT, 35, 9, 1, 11);
    R(c, OUT, 1, 21, 34, 1);
    R(c, OUT, 1, 7, 34, 1);
    R(c, "#7a5230", 1, 8, 34, 2);
    for (let r = 0; r < 3; r++)
      for (let i = 0; i < 6; i++) {
        const x = (4 + i * 5.4) | 0,
          y = (11 + r * 3.4) | 0;
        R(c, "#4a2f18", x - 1, y + 2, 4, 1);
        const k = (i + r * 2) % 4;
        R(c, "#3e9a48", x + 1, y, 1, 2);
        if (k === 0) {
          R(c, "#ff6f61", x, y - 1, 3, 2);
          R(c, "#ffb0a0", x, y - 1, 1, 1);
        } else if (k === 1) {
          R(c, "#ffe05a", x, y - 1, 3, 1);
          R(c, "#ff9a3a", x + 1, y - 1, 1, 1);
        } else if (k === 2) {
          R(c, "#6cd06a", x, y - 1, 3, 2);
        } else {
          R(c, "#c58bff", x, y - 1, 3, 1);
          R(c, "#fff", x + 1, y - 2, 1, 1);
        }
      }
  },
  well(c, W, H, T) {
    shadowBase(c, W, H);
    for (let y = 0; y < 8; y++)
      for (let x = 0; x < 16; x++) {
        const nx = (x - 7.5) / 8,
          ny = (y - 3.5) / 4.2;
        const d = nx * nx + ny * ny;
        if (d > 1) continue;
        R(c, d > 0.8 ? OUT : (x + y) % 3 === 0 ? "#9a96a6" : "#bcb8c6", x + 2, y + 14);
      }
    R(c, "#3aa0d8", 6, 16, 8, 3);
    R(c, "#9be6ff", 7, 16, 3, 1);
    R(c, OUT, 2, 4, 2, 15);
    R(c, "#97683a", 3, 4, 1, 14);
    R(c, OUT, 16, 4, 2, 15);
    R(c, "#97683a", 16, 4, 1, 14);
    roof(c, 10, 0, 8, 5, T.c, T.hi, T.lo);
    R(c, "#d8c8a0", 9, 6, 1, 6);
    R(c, OUT, 8, 11, 3, 3);
    R(c, "#9a6a3a", 9, 11, 1, 2);
  },
  bridge(c, W, H, T, lv, o) {
    const vert = o === 1;
    if (!vert) {
      R(c, OUT, 0, 3, 18, 12);
      for (let x = 0; x < 18; x += 3) {
        R(c, x % 6 ? "#c8935a" : "#d9a56c", x, 4, 3, 10);
        R(c, OUT, x + 2, 4, 1, 10);
      }
      R(c, OUT, 0, 2, 18, 1);
      R(c, "#97683a", 0, 3, 18, 1);
      R(c, OUT, 0, 14, 18, 1);
      R(c, "#97683a", 0, 13, 18, 1);
      R(c, T.c, 1, 3, 2, 1);
      R(c, T.c, 15, 3, 2, 1);
    } else {
      R(c, OUT, 3, 0, 12, 18);
      for (let y = 0; y < 18; y += 3) {
        R(c, y % 6 ? "#c8935a" : "#d9a56c", 4, y, 10, 3);
        R(c, OUT, 4, y + 2, 10, 1);
      }
      R(c, OUT, 2, 0, 1, 18);
      R(c, "#97683a", 3, 0, 1, 18);
      R(c, OUT, 15, 0, 1, 18);
      R(c, "#97683a", 14, 0, 1, 18);
      R(c, T.c, 3, 1, 1, 2);
      R(c, T.c, 14, 15, 1, 2);
    }
  },
  tower(c, W, H, T, lv) {
    shadowBase(c, W, H);
    box(c, 5, 22, 14, 32, STONE[0], STONE[1], STONE[2]);
    for (let y = 26; y < 52; y += 6) R(c, STONE[2], 5, y, 14, 1);
    for (let y = 24; y < 52; y += 6)
      for (let x = 8 + ((y / 6) & 1) * 3; x < 19; x += 6) R(c, STONE[2], x, y, 1, 6);
    box(c, 3, 18, 18, 5, "#8a86c0", "#aaa6dc", "#6a66a0");
    R(c, OUT, 9, 40, 6, 14);
    R(c, "#4a3320", 10, 41, 4, 13);
    win(c, 10, 30, 4, 4);
    R(c, T.c, 5, 22, 14, 2);
    // antenna mast (light blinks dynamically)
    R(c, OUT, 11, 3, 2, 16);
    R(c, "#c0c4d4", 11, 4, 1, 14);
    R(c, OUT, 7, 8, 10, 1);
    R(c, "#c0c4d4", 8, 7, 8, 1);
    R(c, OUT, 9, 12, 6, 1);
    R(c, "#c0c4d4", 9, 11, 6, 1);
    R(c, OUT, 10, 1, 4, 3);
    R(c, "#601818", 11, 2, 2, 1);
    if (lv >= 2) {
      R(c, OUT, 4, 8, 3, 3);
      R(c, OUT, 17, 8, 3, 3);
      R(c, "#c0c4d4", 4, 9, 2, 1);
      R(c, "#c0c4d4", 18, 9, 2, 1);
    }
  },
  mirror(c, W, H, T, lv) {
    shadowBase(c, W, H);
    // uncanny monolith: tall obsidian slab with a mirrored face and a hair-thin frame
    R(c, OUT, 3, 2, 14, 42);
    R(c, "#14131c", 4, 3, 12, 40);
    for (let y = 0; y < 38; y++) {
      const t = y / 38;
      const r = 90 + 80 * (1 - t),
        g = 110 + 80 * (1 - t),
        b = 150 + 90 * (1 - t);
      c.fillStyle = `rgb(${r | 0},${g | 0},${b | 0})`;
      c.fillRect(5, 4 + y, 10, 1);
    }
    R(c, "rgba(255,255,255,.55)", 5, 4, 2, 36);
    R(c, "rgba(255,255,255,.3)", 8, 4, 1, 22);
    R(c, "rgba(20,10,40,.45)", 12, 4, 3, 38);
    for (let y = 0; y < 36; y += 2) R(c, "rgba(255,255,255,.08)", 5, 4 + y, 10, 1);
    R(c, "#8d86b0", 3, 2, 14, 1);
    R(c, "#5d577e", 3, 43, 14, 1);
    R(c, OUT, 1, 43, 18, 2);
    R(c, "#3a364c", 2, 43, 16, 1);
  },
  memorial(c, W, H, T) {
    shadowBase(c, W, H);
    R(c, OUT, 3, 4, 10, 15);
    R(c, OUT, 4, 3, 8, 1);
    R(c, "#bdbac6", 4, 4, 8, 14);
    R(c, "#dedbe6", 4, 4, 2, 13);
    R(c, "#8f8c9c", 10, 5, 2, 13);
    R(c, "#5a5668", 7, 7, 2, 5);
    R(c, "#5a5668", 6, 9, 4, 1); // carved sign
    R(c, T.c, 4, 14, 8, 1);
    R(c, OUT, 1, 17, 14, 2);
    R(c, "#9c98aa", 2, 17, 12, 1);
    R(c, "#ff8fb0", 2, 15, 2, 2);
    R(c, "#ffd95a", 12, 15, 2, 2);
    R(c, "#fff", 3, 14, 1, 1);
  },
};

// dynamic glow/animation drawn over structures in the renderer: (ctx, s, x, y(bottom center world px), t, nightness)
export function drawStructureDynamic(ctx, s, x, y, t, night) {
  const k = s.kind,
    built = s.progress >= 100;
  if (!built) return;
  const glow = (cx, cy, r, col, a) => {
    const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, r);
    g.addColorStop(0, col.replace("A", a));
    g.addColorStop(1, col.replace("A", 0));
    ctx.fillStyle = g;
    ctx.fillRect(cx - r, cy - r, r * 2, r * 2);
  };
  if (k === "shrine") {
    const p = 0.5 + 0.5 * Math.sin(t * 2.2);
    glow(x, y - 24, 14 + p * 4, "rgba(160,240,255,A)", 0.45 + p * 0.25 + night * 0.2);
    R(ctx, "#e8ffff", x - 1, y - 24, 2, 2);
    if (hash01(Math.floor(t * 3), hashStr(s.id || ""), 1) > 0.5)
      R(ctx, "#fff", (x + Math.sin(t * 2) * 6) | 0, (y - 30 - ((t * 8) % 8)) | 0, 1, 1);
  } else if (k === "tower") {
    const on = Math.floor(t * 1.6) % 2 === 0;
    const a = on ? 1 : 0.2;
    glow(x - 1, y - 54, 8, "rgba(255,60,60,A)", a * 0.8);
    R(ctx, on ? "#ff5a5a" : "#701818", x - 1, y - 54, 2, 1);
    if (on) {
      ctx.strokeStyle = "rgba(255,255,255,.35)";
      ctx.lineWidth = 0.5;
      ctx.beginPath();
      ctx.arc(x, y - 52, 5 + ((t * 6) % 6), -2.5, -0.6);
      ctx.stroke();
    }
  } else if (k === "mirror") {
    const sheen = (t * 0.35 + hash01(s.x | 0, s.y | 0, 2)) % 1;
    ctx.save();
    ctx.beginPath();
    ctx.rect(x - 5, y - 41, 10, 38);
    ctx.clip();
    ctx.fillStyle = "rgba(255,255,255,.35)";
    ctx.fillRect(x - 5 - 6 + sheen * 22, y - 41, 3, 38);
    // the reflection looks back: two tiny eyes appear now and then
    const ph = (t * 0.13) % 1;
    if (ph > 0.82 && ph < 0.9) {
      R(ctx, "#0a0810", x - 3, y - 24, 2, 3);
      R(ctx, "#0a0810", x + 1, y - 24, 2, 3);
      R(ctx, "#fff", x - 3, y - 24, 1, 1);
      R(ctx, "#fff", x + 1, y - 24, 1, 1);
    }
    ctx.restore();
    glow(x, y - 20, 22, "rgba(180,170,255,A)", 0.1 + night * 0.15);
  } else if (k === "workshop") {
    for (let i = 0; i < 3; i++) {
      const p = (t * 0.5 + i / 3) % 1;
      ctx.fillStyle = `rgba(200,200,205,${0.5 * (1 - p)})`;
      const r = 1 + p * 3;
      ctx.fillRect(x + 8 + Math.sin(p * 5 + i) * 2 - r / 2, y - 28 - p * 14, r, r);
    }
  } else if (k === "memorial") {
    const f = 0.7 + 0.3 * Math.sin(t * 9 + 1);
    glow(x, y - 8, 9, "rgba(255,220,140,A)", 0.2 * f + night * 0.25);
    R(ctx, "#ffe9a0", x + 4, y - 16, 1, 1);
    R(ctx, "#ffb347", x + 4, y - 15, 1, 1);
  } else if (k === "well") {
    if (Math.sin(t * 3) > 0.7) R(ctx, "#fff", (x - 3 + ((t * 5) % 4)) | 0, y - 10, 1, 1);
  } else if (k === "library" && night > 0.2) {
    glow(x - 7, y - 11, 8, "rgba(255,225,140,A)", 0.35 * night);
  } else if (k === "hut" && night > 0.2) {
    glow(x - 5, y - 9, 7, "rgba(255,215,120,A)", 0.4 * night);
  }
}

// crystals / node dynamic
export function drawNodeDynamic(ctx, n, x, y, t) {
  if (n.kind === "crystal") {
    const p = 0.5 + 0.5 * Math.sin(t * 2 + (n.x * 3 + n.y));
    const g = ctx.createRadialGradient(x, y - 8, 0, x, y - 8, 14);
    g.addColorStop(0, `rgba(190,170,255,${0.25 + p * 0.2})`);
    g.addColorStop(1, "rgba(190,170,255,0)");
    ctx.fillStyle = g;
    ctx.fillRect(x - 14, y - 22, 28, 28);
    if (Math.sin(t * 5 + n.x * 7) > 0.9)
      star(ctx, x - 4 + ((n.x * 5) % 8), y - 16 + ((n.y * 3) % 6), 0.9);
  } else if (n.kind === "spring") {
    const p = (t * 1.5 + n.x) % 1;
    ctx.fillStyle = `rgba(255,255,255,${1 - p})`;
    ctx.fillRect((x - 2 + Math.sin(t * 3 + n.y) * 3) | 0, (y - 5 - p * 6) | 0, 1, 1);
  }
}
export { star };
