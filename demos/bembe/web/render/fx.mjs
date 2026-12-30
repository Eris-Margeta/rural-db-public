// fx.mjs — one-shot effects (SPEC §4 Fx). World-space, drawn after sprites. `reduced` disables flashes and shake.
import { TILE, hash01, clamp, hashStr } from "./util.mjs";
import { drawStar4, getRune } from "./speech.mjs";

const DUR = {
  birth: 1.5,
  death: 2.6,
  pray: 2.2,
  build: 1.3,
  discover: 2.4,
  chorus: 3,
  glitch: 0.9,
  smite: 1.6,
  bless: 2.4,
  council: 3.6,
  trade: 2.2,
  word: 2.4,
};
const TAU = Math.PI * 2;
const ease = (t) => 1 - Math.pow(1 - clamp(t, 0, 1), 3);

export function createFx() {
  const list = [];
  const scorches = [];
  return {
    get count() {
      return list.length;
    },
    push(arr, now, env) {
      for (const f of arr || []) {
        if (!f || !f.kind) continue;
        const e = {
          ...f,
          t0: now,
          dur: DUR[f.kind] || 1.5,
          seed: hashStr(f.kind + (f.x | 0) + "," + (f.y | 0) + now.toFixed(2)),
        };
        list.push(e);
        if (f.kind === "smite")
          scorches.push({ x: (f.x + 0.5) * TILE, y: (f.y + 0.5) * TILE, t0: now, seed: e.seed });
        if (f.kind === "chorus" && env?.onChorus) env.onChorus(e.dur);
        if (list.length > 160) list.shift();
      }
      if (scorches.length > 40) scorches.shift();
    },
    flash(now) {
      // [r,g,b,a] screen flash or null
      let best = null;
      for (const f of list) {
        const a = now - f.t0;
        if (f.kind === "smite" && a < 0.35) {
          const v = (1 - a / 0.35) * (a < 0.08 ? 0.6 : a < 0.14 ? 0.15 : 0.45);
          if (!best || v > best[3]) best = [255, 255, 255, v];
        }
        if (f.kind === "discover" && a < 0.6) {
          const v = (1 - a / 0.6) * 0.18;
          if (!best || v > best[3]) best = [255, 240, 180, v];
        }
      }
      return best;
    },
    glitch(now) {
      let g = 0;
      for (const f of list)
        if (f.kind === "glitch") {
          const a = (now - f.t0) / f.dur;
          if (a < 1) g = Math.max(g, 1 - a);
        }
      return g;
    },
    shake(now) {
      let s = 0;
      for (const f of list)
        if (f.kind === "smite") {
          const a = now - f.t0;
          if (a < 0.5) s = Math.max(s, (1 - a / 0.5) * 2.2);
        }
      return s;
    },
    drawGround(ctx, now) {
      // persistent scorch marks
      for (let i = scorches.length - 1; i >= 0; i--) {
        const s = scorches[i],
          age = now - s.t0;
        if (age > 70) {
          scorches.splice(i, 1);
          continue;
        }
        const a = 0.55 * (age > 50 ? 1 - (age - 50) / 20 : 1);
        ctx.fillStyle = `rgba(20,16,14,${a})`;
        for (let k = 0; k < 14; k++) {
          const ang = hash01(s.seed, k, 1) * TAU,
            r = 2 + hash01(s.seed, k, 2) * 9;
          ctx.fillRect(
            Math.round(s.x + Math.cos(ang) * r),
            Math.round(s.y + Math.sin(ang) * r * 0.6),
            2,
            2,
          );
        }
        ctx.fillStyle = `rgba(0,0,0,${a})`;
        ctx.fillRect(s.x - 2, s.y - 1, 4, 2);
        ctx.fillStyle = `rgba(255,120,40,${a * Math.max(0, 1 - age / 4)})`;
        ctx.fillRect(s.x - 1, s.y - 1, 2, 1);
      }
    },
    draw(ctx, now, env) {
      for (let i = list.length - 1; i >= 0; i--) {
        const f = list[i],
          a = now - f.t0,
          p = a / f.dur;
        if (p >= 1) {
          list.splice(i, 1);
          continue;
        }
        const x = (f.x + 0.5) * TILE,
          y = (f.y + 0.5) * TILE;
        if (!env.visible(x, y, 80)) continue;
        draws[f.kind]?.(ctx, f, p, a, x, y, env);
      }
    },
    clear() {
      list.length = 0;
      scorches.length = 0;
    },
  };
}

const spark = (ctx, x, y, s, col) => {
  ctx.fillStyle = col;
  ctx.fillRect(Math.round(x), Math.round(y - s), 1, 1 + 2 * s);
  ctx.fillRect(Math.round(x - s), Math.round(y), 1 + 2 * s, 1);
};
const draws = {
  birth(ctx, f, p, a, x, y) {
    const r = ease(p) * 16;
    ctx.globalAlpha = 1 - p;
    ctx.strokeStyle = "#fff7b0";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.ellipse(x, y, r, r * 0.45, 0, 0, TAU);
    ctx.stroke();
    for (let k = 0; k < 14; k++) {
      const ang = hash01(f.seed, k, 1) * TAU,
        sp = 6 + hash01(f.seed, k, 2) * 14;
      const px = x + Math.cos(ang) * sp * ease(p),
        py = y - 4 - p * 10 + Math.sin(ang) * sp * 0.5 * ease(p) - Math.sin(p * 3.14) * 6;
      spark(ctx, px, py, k % 3 === 0 ? 2 : 1, ["#fff7b0", "#ffc0e0", "#ffffff", "#ffd95a"][k % 4]);
    }
    ctx.globalAlpha = 1;
  },
  death(ctx, f, p, a, x, y) {
    ctx.globalAlpha = (1 - p) * 0.8;
    const wy = y - 6 - p * 26,
      wx = x + Math.sin(p * 9) * 2.5;
    ctx.fillStyle = "#eaf0ff";
    ctx.beginPath();
    ctx.ellipse(wx, wy, 3.2, 4, 0, 0, TAU);
    ctx.fill();
    ctx.fillRect(Math.round(wx - 2), Math.round(wy + 3), 1, 3);
    ctx.fillRect(Math.round(wx), Math.round(wy + 3), 1, 4);
    ctx.fillRect(Math.round(wx + 2), Math.round(wy + 3), 1, 3);
    ctx.fillStyle = "#14101a";
    ctx.fillRect(Math.round(wx - 2), Math.round(wy - 1), 1, 2);
    ctx.fillRect(Math.round(wx + 1), Math.round(wy - 1), 1, 2);
    ctx.globalAlpha = (1 - p) * 0.35;
    ctx.fillStyle = "#9fb4ff";
    ctx.beginPath();
    ctx.ellipse(x, y, 8 * ease(p) + 3, 3 * ease(p) + 1, 0, 0, TAU);
    ctx.fill();
    ctx.globalAlpha = 1;
  },
  pray(ctx, f, p, a, x, y) {
    for (let k = 0; k < 8; k++) {
      const q = (p * 1.3 + k / 8) % 1;
      ctx.globalAlpha = Math.sin(q * 3.14);
      spark(ctx, x + Math.sin(k * 2.3 + a * 2) * 6, y - 4 - q * 22, 1, "#fff2b0");
    }
    ctx.globalAlpha = (1 - p) * 0.4;
    const g = ctx.createRadialGradient(x, y - 8, 0, x, y - 8, 18);
    g.addColorStop(0, "rgba(255,240,170,.8)");
    g.addColorStop(1, "rgba(255,240,170,0)");
    ctx.fillStyle = g;
    ctx.fillRect(x - 18, y - 26, 36, 36);
    ctx.globalAlpha = 1;
  },
  build(ctx, f, p, a, x, y) {
    for (let k = 0; k < 7; k++) {
      const q = clamp(p * 1.2 - k * 0.05, 0, 1),
        ang = (k / 7) * TAU + hash01(f.seed, k, 3);
      const r = 4 + ease(q) * 9;
      ctx.globalAlpha = (1 - q) * 0.7;
      ctx.fillStyle = k % 2 ? "#d9c7a0" : "#b8a488";
      const s = 2 + q * 3;
      ctx.fillRect(
        Math.round(x + Math.cos(ang) * r - s / 2),
        Math.round(y - 2 + Math.sin(ang) * r * 0.45 - q * 6),
        s,
        s,
      );
    }
    ctx.globalAlpha = 1;
    if (p < 0.5 && Math.floor(a * 14) % 2 === 0)
      spark(ctx, x + (hash01(f.seed, Math.floor(a * 14), 5) - 0.5) * 12, y - 8, 1, "#ffe08a");
  },
  discover(ctx, f, p, a, x, y, env) {
    const w = 14 * (p < 0.2 ? p / 0.2 : 1 - ((p - 0.2) / 0.8) * 0.4),
      top = y - 260;
    const g = ctx.createLinearGradient(0, top, 0, y);
    g.addColorStop(0, "rgba(255,248,200,0)");
    g.addColorStop(0.7, `rgba(255,248,200,${0.55 * (1 - p)})`);
    g.addColorStop(1, `rgba(255,255,255,${0.9 * (1 - p)})`);
    ctx.fillStyle = g;
    ctx.fillRect(x - w / 2, top, w, y - top);
    ctx.fillStyle = `rgba(255,255,255,${1 - p})`;
    ctx.fillRect(x - 1, top, 2, y - top);
    for (let k = 0; k < 10; k++) {
      const q = (p * 1.5 + k / 10) % 1;
      ctx.globalAlpha = Math.sin(q * 3.14) * (1 - p);
      spark(ctx, x + Math.sin(k * 1.9) * 9, y - q * 40, 1 + (k % 3 === 0 ? 1 : 0), "#fffbd0");
    }
    ctx.globalAlpha = (1 - p) * 0.6;
    ctx.strokeStyle = "#fff6b0";
    ctx.beginPath();
    ctx.ellipse(x, y, 4 + ease(p) * 22, 1.5 + ease(p) * 8, 0, 0, TAU);
    ctx.stroke();
    ctx.globalAlpha = 1;
    if (f.text) {
      /* label reserved for UI */
    }
  },
  smite(ctx, f, p, a, x, y) {
    if (a < 0.45) {
      const seed = Math.floor(a * 18);
      let cx = x + (hash01(f.seed, seed, 1) - 0.5) * 30,
        cy = y - 280;
      const pts = [[cx, cy]];
      const steps = 14;
      for (let i = 1; i <= steps; i++) {
        cx += (hash01(f.seed, seed, i + 10) - 0.5) * 22 + (x - cx) * 0.18;
        cy = y - 280 + (280 * i) / steps;
        pts.push([i === steps ? x : cx, cy]);
      }
      for (const [lw, col] of [
        [7, "rgba(160,190,255,.25)"],
        [3.5, "rgba(200,220,255,.6)"],
        [1.5, "#ffffff"],
      ]) {
        ctx.strokeStyle = col;
        ctx.lineWidth = lw;
        ctx.lineJoin = "miter";
        ctx.beginPath();
        pts.forEach(([px, py], i) =>
          i
            ? ctx.lineTo(Math.round(px), Math.round(py))
            : ctx.moveTo(Math.round(px), Math.round(py)),
        );
        ctx.stroke();
      }
      const bi = 5 + (seed % 4);
      ctx.strokeStyle = "rgba(220,235,255,.8)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pts[bi][0], pts[bi][1]);
      ctx.lineTo(pts[bi][0] + 18, pts[bi][1] + 22);
      ctx.lineTo(pts[bi][0] + 14, pts[bi][1] + 40);
      ctx.stroke();
      const g = ctx.createRadialGradient(x, y, 0, x, y, 26);
      g.addColorStop(0, "rgba(255,255,255,.9)");
      g.addColorStop(1, "rgba(180,200,255,0)");
      ctx.fillStyle = g;
      ctx.fillRect(x - 26, y - 26, 52, 52);
    }
    for (let k = 0; k < 6; k++) {
      const q = clamp((a - 0.15) / 1.4, 0, 1);
      ctx.globalAlpha = (1 - q) * 0.5;
      ctx.fillStyle = "#585058";
      const s = 3 + q * 4;
      ctx.fillRect(
        Math.round(x + (hash01(f.seed, k, 4) - 0.5) * 10),
        Math.round(y - 4 - q * 22 - k * 2),
        s,
        s,
      );
    }
    ctx.globalAlpha = 1;
  },
  bless(ctx, f, p, a, x, y) {
    const fade = Math.sin(p * 3.14);
    ctx.save();
    ctx.beginPath();
    ctx.rect(x - 60, y - 140, 120, 150);
    ctx.clip();
    for (let k = -3; k <= 3; k++) {
      const g = ctx.createLinearGradient(x + k * 9 - 10, y - 130, x + k * 9 + 10, y);
      g.addColorStop(0, "rgba(255,240,170,0)");
      g.addColorStop(1, `rgba(255,236,150,${0.35 * fade})`);
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.moveTo(x + k * 3 - 2, y - 130);
      ctx.lineTo(x + k * 3 + 3, y - 130);
      ctx.lineTo(x + k * 12 + 4, y);
      ctx.lineTo(x + k * 12 - 4, y);
      ctx.fill();
    }
    ctx.restore();
    for (let k = 0; k < 14; k++) {
      const q = (p * 1.2 + hash01(f.seed, k, 1)) % 1;
      ctx.globalAlpha = Math.sin(q * 3.14) * fade;
      spark(
        ctx,
        x + (hash01(f.seed, k, 2) - 0.5) * 40,
        y - 40 + q * 40,
        k % 4 === 0 ? 2 : 1,
        "#fff2a0",
      );
    }
    ctx.globalAlpha = fade * 0.5;
    ctx.strokeStyle = "#ffe88a";
    ctx.beginPath();
    ctx.ellipse(x, y, 12 + p * 8, 5 + p * 3, 0, 0, TAU);
    ctx.stroke();
    ctx.globalAlpha = 1;
  },
  council(ctx, f, p, a, x, y) {
    const fade = clamp(Math.min(p / 0.1, (1 - p) / 0.15), 0, 1),
      R = 24;
    ctx.globalAlpha = fade;
    for (let k = 0; k < 16; k++) {
      const ang = (k / 16) * TAU + a * 0.5;
      const px = x + Math.cos(ang) * R,
        py = y + Math.sin(ang) * R * 0.45;
      const on = Math.sin(a * 3 + k * 0.9) > 0;
      ctx.fillStyle = on ? "#fff0b0" : "#a89cd8";
      ctx.fillRect(Math.round(px) - 1, Math.round(py) - 1, 3, 2);
      if (on) {
        ctx.fillStyle = "rgba(255,240,170,.35)";
        ctx.fillRect(Math.round(px) - 2, Math.round(py) - 2, 5, 4);
      }
    }
    ctx.strokeStyle = "rgba(255,240,180,.35)";
    ctx.setLineDash([3, 3]);
    ctx.lineDashOffset = -a * 8;
    ctx.beginPath();
    ctx.ellipse(x, y, R, R * 0.45, 0, 0, TAU);
    ctx.stroke();
    ctx.setLineDash([]);
    const g = ctx.createRadialGradient(x, y, 0, x, y, R);
    g.addColorStop(0, "rgba(255,235,160,.28)");
    g.addColorStop(1, "rgba(255,235,160,0)");
    ctx.fillStyle = g;
    ctx.fillRect(x - R, y - R, 2 * R, 2 * R);
    ctx.globalAlpha = 1;
  },
  trade(ctx, f, p, a, x, y, env) {
    let pts = (f.ids || []).map((id) => env.pos(id)).filter(Boolean);
    let ax = x,
      ay = y - 6,
      bx,
      by;
    if (pts.length >= 2) {
      ax = pts[0].x;
      ay = pts[0].y - 8;
      bx = pts[1].x;
      by = pts[1].y - 8;
    } else if (f.x2 != null) {
      bx = (f.x2 + 0.5) * TILE;
      by = (f.y2 + 0.5) * TILE;
    } else {
      bx = x + 40;
      by = y + 6;
    }
    const mx = (ax + bx) / 2,
      my = Math.min(ay, by) - 24 - Math.abs(bx - ax) * 0.15;
    const fade = clamp(Math.min(p / 0.1, (1 - p) / 0.2), 0, 1);
    ctx.globalAlpha = fade * 0.6;
    ctx.strokeStyle = "#ffd95a";
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 2]);
    ctx.beginPath();
    ctx.moveTo(ax, ay);
    ctx.quadraticCurveTo(mx, my, bx, by);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.globalAlpha = fade;
    for (let k = 0; k < 4; k++) {
      const t = (p * 1.6 + k * 0.25) % 1,
        u = 1 - t;
      const px = u * u * ax + 2 * u * t * mx + t * t * bx,
        py = u * u * ay + 2 * u * t * my + t * t * by;
      ctx.fillStyle = "#7a5410";
      ctx.fillRect(Math.round(px) - 2, Math.round(py) - 2, 4, 4);
      ctx.fillStyle = "#ffd95a";
      ctx.fillRect(Math.round(px) - 1, Math.round(py) - 1, 2, 2);
      ctx.fillStyle = "#fff";
      ctx.fillRect(Math.round(px) - 1, Math.round(py) - 1, 1, 1);
    }
    ctx.globalAlpha = 1;
  },
  chorus(ctx, f, p, a, x, y) {
    for (let k = 0; k < 3; k++) {
      const q = (a * 1.1 + k * 0.33) % 1;
      ctx.globalAlpha = (1 - q) * (1 - p);
      ctx.strokeStyle = "#fff2b0";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.ellipse(x, y, 6 + q * 34, 2.5 + q * 15, 0, 0, TAU);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
  },
  glitch(ctx, f, p, a, x, y, env) {
    if (env.reduced) return;
    const k = 1 - p;
    for (let i = 0; i < 4; i++) {
      const w = 10 + hash01(f.seed, i, Math.floor(a * 20)) * 30,
        h = 1 + Math.floor(hash01(f.seed, i, 7) * 3);
      ctx.globalAlpha = 0.6 * k;
      ctx.fillStyle = i % 2 ? "#00ffe0" : "#ff2a7a";
      ctx.fillRect(
        Math.round(x - w / 2 + (hash01(f.seed, i, Math.floor(a * 20) + 3) - 0.5) * 20),
        Math.round(y - 14 + i * 5),
        w,
        h,
      );
    }
    ctx.globalAlpha = 1;
  },
  word(ctx, f, p, a, x, y) {
    const syl = String(f.text || "")
      .split(/[\s-]+/)
      .filter(Boolean)
      .slice(0, 4);
    const q = ease(p);
    ctx.globalAlpha = Math.sin(clamp(p, 0, 1) * 3.14) ** 0.5;
    const w = syl.length * 6;
    syl.forEach((s, i) =>
      ctx.drawImage(
        getRune(s, "#fff1a8"),
        Math.round(x - w / 2 + i * 6),
        Math.round(y - 20 - q * 18),
      ),
    );
    spark(ctx, x, y - 12 - q * 18, 1, "#ffffff");
    ctx.globalAlpha = 1;
  },
};
