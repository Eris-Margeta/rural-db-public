// speech.mjs — alien rune alphabet, speech/petition bubbles, chorus lines. Runes are generated from the phoneme form.
import { makeCanvas, ctx2d, hashStr, hash01, clamp } from "./util.mjs";

// Rune: 5x7 grid. Consonant cluster picks 2-4 strokes from 8 segments (same consonant -> same shape);
// vowel adds diacritic dots (a: top, e: below, i: two on top, o: two below, u: corners; other: hashed).
const SEG = [
  [
    [0, 1],
    [0, 2],
    [0, 3],
    [0, 4],
    [0, 5],
  ],
  [
    [4, 1],
    [4, 2],
    [4, 3],
    [4, 4],
    [4, 5],
  ],
  [
    [0, 1],
    [1, 1],
    [2, 1],
    [3, 1],
    [4, 1],
  ],
  [
    [0, 3],
    [1, 3],
    [2, 3],
    [3, 3],
    [4, 3],
  ],
  [
    [0, 5],
    [1, 5],
    [2, 5],
    [3, 5],
    [4, 5],
  ],
  [
    [0, 1],
    [1, 2],
    [2, 3],
    [3, 4],
    [4, 5],
  ],
  [
    [4, 1],
    [3, 2],
    [2, 3],
    [1, 4],
    [0, 5],
  ],
  [
    [2, 1],
    [2, 2],
    [2, 3],
    [2, 4],
    [2, 5],
  ],
];
const VOW = {
  a: [[2, 0]],
  e: [[2, 6]],
  i: [
    [1, 0],
    [3, 0],
  ],
  o: [
    [1, 6],
    [3, 6],
  ],
  u: [
    [0, 0],
    [4, 0],
  ],
};
const runeCache = new Map();
export function getRune(syl, color) {
  const key = syl + "|" + color;
  let c = runeCache.get(key);
  if (c) return c;
  c = makeCanvas(5, 7);
  const x = ctx2d(c);
  x.fillStyle = color;
  if (syl === "?") {
    for (const [px, py] of [
      [1, 1],
      [2, 0],
      [3, 0],
      [4, 1],
      [4, 2],
      [3, 3],
      [2, 3],
      [2, 4],
      [2, 6],
    ])
      x.fillRect(px, py, 1, 1);
    runeCache.set(key, c);
    return c;
  }
  const m = /^([^aeiouy]*)([aeiouy]*)/.exec(syl.toLowerCase()) || [0, syl, ""];
  const cons = m[1] || "#",
    vow = m[2] || "";
  const h = hashStr(cons);
  let mask = 0,
    n = 0;
  for (let i = 0; i < 8; i++)
    if (hash01(h, i, 7) < 0.42) {
      mask |= 1 << i;
      n++;
    }
  if (n < 2)
    mask |= (1 << (h % 8)) | (1 << ((h >> 3) % 8 === h % 8 ? ((h % 8) + 3) % 8 : (h >> 3) % 8));
  for (let i = 0; i < 8; i++)
    if (mask & (1 << i)) for (const [px, py] of SEG[i]) x.fillRect(px, py, 1, 1);
  if (cons.length > 1) x.fillRect(hash01(h, 1, 1) < 0.5 ? 0 : 4, 6, 1, 1); // clusters get a foot
  const vs = vow ? VOW[vow[0]] || [[(hashStr(vow) % 3) + 1, 0]] : [];
  for (const [px, py] of vs) x.fillRect(px, py, 1, 1);
  if (vow.length > 1) x.fillRect(2, 6, 1, 1);
  runeCache.set(key, c);
  return c;
}

const MOOD = {
  glad: ["#ffd95a", "#7a4a10"],
  calm: ["#cfe9ff", "#2d4a6e"],
  sad: ["#9ec4ff", "#27407a"],
  afraid: ["#d6b8ff", "#4a2a7a"],
  awed: ["#ffc0e0", "#7a2a5a"],
  grieving: ["#b8b8c8", "#33333f"],
  devout: ["#ffe9a0", "#6a4a10"],
};

export function drawStar4(ctx, x, y, r, col) {
  // concave 4-point star, drawn (no emoji)
  ctx.fillStyle = col;
  ctx.beginPath();
  ctx.moveTo(x, y - r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.quadraticCurveTo(x, y, x, y + r);
  ctx.quadraticCurveTo(x, y, x - r, y);
  ctx.quadraticCurveTo(x, y, x, y - r);
  ctx.fill();
}

export function createSpeech() {
  const bubbles = new Map(); // speaker -> bubble
  const convs = new Map(),
    listen = new Map(),
    teach = [];
  const choruses = [];
  let stareUntil = 0,
    lastSpeech = new Map();
  const API = {
    lifeF: 1,
    maxVisible: 6,
    setLoad(speed) {
      API.lifeF = speed <= 1 ? 1 : Math.max(0.4, 1 / Math.sqrt(speed));
      API.maxVisible = speed >= 8 ? 3 : speed >= 4 ? 4 : 6;
    },
    push(list, now, view) {
      const trust = view?.docs?.world?.now?.trust ?? 100;
      for (const s of list || []) {
        if (!s || !s.speaker) continue;
        let form = String(s.form || "").trim();
        const ask = s.kind === "ask" || /\?\s*$/.test(form);
        form = form.replace(/\?+\s*$/, "").trim();
        const syl = form
          .split(/[\s]+/)
          .filter(Boolean)
          .map((w) => w.split("-").filter(Boolean));
        if (ask) syl.push(["?"]);
        const isPet = !!s.petition,
          kind = s.kind || (isPet ? "petition" : s.chorus && s.chorus.length > 1 ? "chant" : "say");
        const dur =
          (isPet ? 11 : 3.8 + Math.min(2, syl.flat().length * 0.25)) *
          (isPet ? Math.max(0.6, API.lifeF) : API.lifeF);
        bubbles.set(s.speaker, {
          s,
          words: syl,
          t0: now,
          dur,
          mood: s.mood || "calm",
          pet: isPet,
          kind,
          conv: s.conv,
          replyTo: s.reply_to,
          petId: typeof s.petition === "object" ? s.petition?.id : s.petition,
        });
        lastSpeech.set(s.speaker, now + Math.min(dur, 2.4));
        // listeners turn their eyes to the speaker
        const lis = new Set();
        if (s.to && s.to !== "god" && s.to !== "all") lis.add(s.to);
        if (s.reply_to) lis.add(s.reply_to);
        if (s.conv) {
          let c = convs.get(s.conv);
          if (!c) {
            c = new Set();
            convs.set(s.conv, c);
            if (convs.size > 40) convs.delete(convs.keys().next().value);
          }
          c.add(s.speaker);
          for (const i of c) lis.add(i);
        }
        lis.delete(s.speaker);
        for (const id of lis) listen.set(id, { from: s.speaker, until: now + Math.min(dur, 3) });
        if (kind === "teach") {
          const l = [...lis][0];
          if (l) teach.push({ id: l, form, t0: now, dur: 2.6 * API.lifeF + 0.4 });
        }
        if (s.chorus && s.chorus.length > 1) {
          const ids = [...new Set([s.speaker, ...s.chorus])],
            harm = kind === "hum" || kind === "chant";
          choruses.push({
            ids,
            t0: now,
            dur: harm ? 4.4 * API.lifeF + 0.6 : 3.4,
            kind,
            spk: s.speaker,
          });
          if (!(kind === "hum" && trust >= 20)) stareUntil = Math.max(stareUntil, now + 3.4);
        }
      }
    },
    listeningTo(id, now) {
      const l = listen.get(id);
      return l && l.until > now ? l.from : null;
    },
    humming(id, now) {
      for (const c of choruses)
        if ((c.kind === "hum" || c.kind === "chant") && now - c.t0 < c.dur && c.ids.includes(id))
          return c;
      return null;
    },
    chorusMoment(now, dur = 3) {
      stareUntil = Math.max(stareUntil, now + dur);
    },
    staring(now) {
      return now < stareUntil;
    },
    stareLeft(now) {
      return Math.max(0, stareUntil - now);
    },
    talking(id, now) {
      return (lastSpeech.get(id) || 0) > now;
    },
    pulse(id, now) {
      // 0..1 synchronized pulse for choristers
      for (const c of choruses)
        if (now - c.t0 < c.dur && c.ids.includes(id)) {
          const p = (now - c.t0) / 0.6;
          const k = 0.5 + 0.5 * Math.cos(p * 6.2832);
          return k * clamp((c.dur - (now - c.t0)) / 0.6, 0, 1) * clamp((now - c.t0) / 0.25, 0, 1);
        }
      return 0;
    },
    prune(now, view) {
      for (const [k, b] of bubbles) {
        let end = b.t0 + b.dur;
        if (
          b.pet &&
          b.petId &&
          view?.docs?.petitions?.[b.petId] &&
          view.docs.petitions[b.petId].status !== "open"
        )
          end = Math.min(end, now + 0.5);
        if (now > end + 0.1) bubbles.delete(k);
      }
      for (let i = teach.length - 1; i >= 0; i--)
        if (now - teach[i].t0 > teach[i].dur) teach.splice(i, 1);
      for (const [k, v] of listen) if (v.until < now) listen.delete(k);
      for (let i = choruses.length - 1; i >= 0; i--)
        if (now - choruses[i].t0 > choruses[i].dur + 0.2) choruses.splice(i, 1);
    },
    // world-space: chorus linking lines and rings. env.pos(id) -> {x,y} world px feet or null
    drawWorld(ctx, now, env) {
      // reply linkage: faint dotted arc from the previous speaker to this one
      for (const b of bubbles.values()) {
        if (!b.replyTo) continue;
        const age = now - b.t0;
        const a = clamp(Math.min(age / 0.3, (b.dur - age) / 0.6), 0, 1) * 0.5;
        if (a <= 0) continue;
        const p0 = env.pos(b.replyTo),
          p1 = env.pos(b.s.speaker);
        if (!p0 || !p1) continue;
        const x0 = p0.x,
          y0 = p0.y - 22,
          x1 = p1.x,
          y1 = p1.y - 22,
          mx = (x0 + x1) / 2,
          my = Math.min(y0, y1) - 8 - Math.abs(x1 - x0) * 0.2;
        ctx.strokeStyle = `rgba(255,255,255,${a})`;
        ctx.lineWidth = 1;
        ctx.setLineDash([1, 3]);
        ctx.lineDashOffset = -now * 8;
        ctx.beginPath();
        ctx.moveTo(x0, y0);
        ctx.quadraticCurveTo(mx, my, x1, y1);
        ctx.stroke();
        ctx.setLineDash([]);
        const q = (now * 0.8) % 1,
          u = 1 - q;
        ctx.fillStyle = `rgba(255,255,255,${a * 1.6})`;
        ctx.fillRect(
          Math.round(u * u * x0 + 2 * u * q * mx + q * q * x1),
          Math.round(u * u * y0 + 2 * u * q * my + q * q * y1),
          2,
          2,
        );
      }
      // taught word grows on the listener
      for (const t of teach) {
        const p = env.pos(t.id);
        if (!p) continue;
        const age = now - t.t0,
          k = clamp(age / t.dur, 0, 1),
          e = 1 - Math.pow(1 - clamp(age / 0.9, 0, 1), 3),
          sc = 0.6 + 1.6 * e;
        const syl = t.form
          .split(/[\s-]+/)
          .filter(Boolean)
          .slice(0, 3);
        const a = clamp(Math.min(age / 0.2, (1 - k) / 0.25), 0, 1);
        ctx.globalAlpha = a;
        const w = syl.length * 6 * sc,
          x = p.x - w / 2,
          y = p.y - 36 - e * 8;
        ctx.fillStyle = "rgba(255,240,170,.25)";
        ctx.beginPath();
        ctx.ellipse(p.x, y + 3.5 * sc, w / 2 + 4, 6 * sc, 0, 0, 6.2832);
        ctx.fill();
        syl.forEach((sy, i) =>
          ctx.drawImage(
            getRune(sy, "#fff1a8"),
            Math.round(x + i * 6 * sc),
            Math.round(y),
            5 * sc,
            7 * sc,
          ),
        );
        ctx.globalAlpha = 1;
      }
      // harmonic rings from the group centroid, tinted by tribe hue
      for (const c of choruses) {
        if (c.kind !== "hum" && c.kind !== "chant") continue;
        const age = now - c.t0;
        if (age > c.dur) continue;
        const pts = c.ids.map((id) => env.pos(id)).filter(Boolean);
        if (pts.length < 2) continue;
        let cx = 0,
          cy = 0;
        for (const q of pts) {
          cx += q.x;
          cy += q.y;
        }
        cx /= pts.length;
        cy /= pts.length;
        const hue = env.hueOf ? env.hueOf(c.spk) : 50,
          fade = clamp(Math.min(age / 0.5, (c.dur - age) / 0.8), 0, 1);
        let rmax = 0;
        for (const q of pts) rmax = Math.max(rmax, Math.hypot(q.x - cx, (q.y - cy) * 2));
        rmax += 16;
        for (let k = 0; k < 3; k++) {
          const q = (age * 0.45 + k / 3) % 1;
          ctx.strokeStyle = `hsl(${hue} 80% 75% / ${0.55 * (1 - q) * fade})`;
          ctx.lineWidth = 1.5 - q;
          ctx.beginPath();
          ctx.ellipse(cx, cy, 6 + q * rmax, (6 + q * rmax) * 0.45, 0, 0, 6.2832);
          ctx.stroke();
        }
        const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, rmax * 0.8);
        g.addColorStop(0, `hsl(${hue} 90% 80% / ${0.18 * fade})`);
        g.addColorStop(1, `hsl(${hue} 90% 80% / 0)`);
        ctx.fillStyle = g;
        ctx.fillRect(cx - rmax, cy - rmax, rmax * 2, rmax * 2);
      }
      for (const c of choruses) {
        if (c.kind === "hum") continue;
        const age = now - c.t0;
        if (age > c.dur) continue;
        const fade = clamp(1 - (age - (c.dur - 0.6)) / 0.6, 0, 1) * clamp(age / 0.2, 0, 1);
        const pts = c.ids.map((id) => env.pos(id)).filter(Boolean);
        if (pts.length < 2) continue;
        let cx = 0,
          cy = 0;
        for (const p of pts) {
          cx += p.x;
          cy += p.y - 8;
        }
        cx /= pts.length;
        cy /= pts.length;
        const beat = 0.5 + 0.5 * Math.cos((age / 0.6) * 6.2832);
        ctx.lineWidth = 1;
        ctx.setLineDash([2, 2]);
        ctx.lineDashOffset = -age * 12;
        ctx.strokeStyle = `rgba(255,240,170,${(0.35 + 0.4 * beat) * fade})`;
        ctx.beginPath();
        for (const p of pts) {
          ctx.moveTo(p.x, p.y - 8);
          ctx.lineTo(cx, cy);
        }
        ctx.stroke();
        ctx.setLineDash([]);
        for (const p of pts) {
          ctx.strokeStyle = `rgba(255,248,200,${0.55 * beat * fade})`;
          ctx.beginPath();
          ctx.ellipse(p.x, p.y, 6 + beat * 4, 2.5 + beat * 1.5, 0, 0, 6.2832);
          ctx.stroke();
        }
        ctx.fillStyle = `rgba(255,250,210,${0.8 * fade})`;
        ctx.beginPath();
        ctx.arc(cx, cy, 1.5 + beat * 2.5, 0, 6.2832);
        ctx.fill();
        for (const p of pts) {
          const tt = (age * 1.4 + p.x * 0.013) % 1;
          ctx.fillStyle = `rgba(255,255,255,${fade})`;
          ctx.fillRect(
            Math.round(p.x + (cx - p.x) * tt),
            Math.round(p.y - 8 + (cy - p.y + 8) * tt),
            1.5,
            1.5,
          );
        }
      }
    },
    // screen-space bubbles. env.pos(id) world feet; env.toScreen(wx,wy)->{x,y} css px; env.view {w,h}
    // At most MAX bubbles; petitions first, then newest. Overlaps are resolved by stacking upward with a connector line.
    drawScreen(ctx, now, env) {
      const MAX = API.maxVisible,
        U = 2,
        placed = [],
        cand = [];
      for (const b of bubbles.values()) {
        const age = now - b.t0,
          a = clamp(Math.min(age / 0.15, (b.dur - age) / 0.5), 0, 1);
        if (a <= 0) continue;
        const p = env.pos(b.s.speaker);
        if (!p) continue;
        const sp = env.toScreen(p.x, p.y - 27);
        if (sp.x < -80 || sp.y < -80 || sp.x > env.view.w + 80 || sp.y > env.view.h + 80) continue;
        const cdist = env.center ? Math.hypot(sp.x - env.center.x, sp.y - env.center.y) : 0;
        const pri = b.pet
          ? 1000 + b.t0
          : b.kind === "hum" || b.kind === "chant" || (b.s.chorus && b.s.chorus.length > 1)
            ? 500 + b.t0
            : b.conv
              ? 300 - cdist / 6 + b.t0 * 0.01
              : 100 - cdist / 6 + b.t0 * 0.01;
        cand.push({ b, age, a, sp, pri });
      }
      cand.sort((x, y) => y.pri - x.pri);
      const shown = cand.slice(0, MAX).sort((x, y) => y.sp.y - x.sp.y); // lowest on screen placed first
      for (const c of shown) {
        const { b, age, a, sp } = c;
        const pop =
          age < 0.18
            ? 0.6 + 0.4 * (1 - Math.pow(1 - age / 0.18, 3)) + 0.1 * Math.sin((age / 0.18) * 3.14)
            : 1;
        const [bg, ink] = MOOD[b.mood] || MOOD.calm;
        const words = b.words.length ? b.words : [["?"]];
        const rows = [[]];
        let n = 0;
        for (let wi = 0; wi < words.length; wi++)
          for (let si = 0; si < words[wi].length; si++) {
            if (n >= 5) {
              rows.push([]);
              n = 0;
            }
            rows[rows.length - 1].push({ s: words[wi][si], gap: si === 0 && wi > 0 });
            n++;
          }
        const rowW = (r) => r.reduce((w, g) => w + 6 * U + (g.gap ? 3 * U : 0), 0) - U;
        const maxW = Math.max(...rows.map(rowW)),
          iconW = b.pet ? 9 * U : 0,
          pad = 3 * U;
        const bw = maxW + pad * 2 + iconW,
          bh = rows.length * 8 * U - U + pad * 2;
        let x0 = Math.round(sp.x - bw / 2),
          y0 = Math.round(sp.y - bh - 5 * U - age * 1.2);
        const R0 = env.rect || { x0: 0, y0: 0, x1: env.view.w, y1: env.view.h };
        x0 = clamp(x0, R0.x0 + 4, Math.max(R0.x0 + 4, R0.x1 - bw - 4));
        for (let k = 0; k < 8; k++) {
          // push up until clear
          const hit = placed.find(
            (r) =>
              x0 < r.x + r.w + 4 && x0 + bw + 4 > r.x && y0 < r.y + r.h + 4 && y0 + bh + 4 > r.y,
          );
          if (!hit) break;
          y0 = hit.y - bh - 6;
        }
        y0 = Math.max(y0, R0.y0 + 4);
        placed.push({ x: x0, y: y0, w: bw, h: bh });
        const shifted = y0 + bh + 5 * U < sp.y - 6;
        ctx.save();
        ctx.globalAlpha = a;
        ctx.translate(sp.x, y0 + bh);
        ctx.scale(pop, pop);
        ctx.translate(-sp.x, -(y0 + bh));
        if (b.pet) {
          const g = ctx.createRadialGradient(
            x0 + bw / 2,
            y0 + bh / 2,
            2,
            x0 + bw / 2,
            y0 + bh / 2,
            bw * 0.8,
          );
          const pa = 0.25 + 0.15 * Math.sin(now * 4);
          g.addColorStop(0, `rgba(255,220,100,${pa})`);
          g.addColorStop(1, "rgba(255,220,100,0)");
          ctx.fillStyle = g;
          ctx.fillRect(x0 - bw / 2, y0 - bh / 2, bw * 2, bh * 2);
        }
        const border = b.pet ? "#e8a31a" : "#3a2a40";
        const tx = clamp(Math.round(sp.x), x0 + 3 * U, x0 + bw - 3 * U);
        if (shifted) {
          ctx.fillStyle = border;
          ctx.globalAlpha = a * 0.7;
          for (let yy = y0 + bh + 2 * U; yy < sp.y - 4; yy += 6)
            ctx.fillRect(
              Math.round(sp.x + (tx - sp.x) * (1 - (yy - y0 - bh) / Math.max(1, sp.y - y0 - bh))) -
                1,
              yy,
              2,
              3,
            );
          ctx.globalAlpha = a;
        }
        ctx.fillStyle = border;
        ctx.fillRect(x0 + U, y0 - U, bw - 2 * U, bh + 2 * U);
        ctx.fillRect(x0 - U, y0 + U, bw + 2 * U, bh - 2 * U);
        ctx.fillStyle = bg;
        ctx.fillRect(x0, y0, bw, bh);
        ctx.fillStyle = "rgba(255,255,255,.55)";
        ctx.fillRect(x0 + U, y0 + 1, bw - 2 * U, U);
        ctx.fillStyle = border;
        ctx.fillRect(tx - 2 * U, y0 + bh + U - 1, 4 * U, U + 1);
        ctx.fillRect(tx - U, y0 + bh + 2 * U - 1, 2 * U, U + 1);
        ctx.fillStyle = bg;
        ctx.fillRect(tx - U, y0 + bh - 1, 2 * U, 2 * U);
        let ox = x0 + pad;
        if (b.pet) {
          const pr = 0.8 + 0.2 * Math.sin(now * 6);
          drawStar4(ctx, ox + 4 * U, y0 + bh / 2, 5 * U * pr, "#e8a31a");
          drawStar4(ctx, ox + 4 * U, y0 + bh / 2, 2.6 * U * pr, "#fff6c0");
          ox += iconW;
        }
        rows.forEach((r, ri) => {
          let rx = ox + (maxW - rowW(r)) / 2;
          const ry = y0 + pad + ri * 8 * U;
          for (const g of r) {
            if (g.gap) rx += 3 * U;
            ctx.drawImage(getRune(g.s, ink), Math.round(rx), ry, 5 * U, 7 * U);
            rx += 6 * U;
          }
        });
        ctx.restore();
      }
    },
  };
  return API;
}
