// ambient.mjs — day/night lighting, stars, fireflies, weather. Time of day tod: 0=midnight .25=dawn .5=noon .75=dusk.
import { makeCanvas, ctx2d, hash01, clamp, lerp, mixRgb } from "./util.mjs";

const PHASE_TOD = { dawn: 0.27, day: 0.5, dusk: 0.76, night: 1.0 };
const KEYS = [
  [0.0, [66, 78, 140]],
  [0.18, [92, 92, 150]],
  [0.25, [255, 176, 150]],
  [0.33, [255, 232, 212]],
  [0.42, [255, 255, 250]],
  [0.6, [255, 255, 250]],
  [0.68, [255, 238, 205]],
  [0.75, [255, 156, 124]],
  [0.83, [150, 118, 168]],
  [0.92, [78, 86, 150]],
  [1.0, [66, 78, 140]],
];
const WX = {
  clear: [255, 255, 255],
  rain: [200, 212, 236],
  storm: [128, 140, 182],
  drought: [255, 222, 168],
};
export function todColor(t) {
  t = ((t % 1) + 1) % 1;
  for (let i = 1; i < KEYS.length; i++)
    if (t <= KEYS[i][0]) {
      const a = KEYS[i - 1],
        b = KEYS[i];
      return mixRgb(a[1], b[1], (t - a[0]) / (b[0] - a[0] || 1));
    }
  return KEYS[0][1];
}
export function nightness(t) {
  // 0 day .. 1 deep night
  t = ((t % 1) + 1) % 1;
  const d = Math.min(t, 1 - t); // distance to midnight 0..0.5
  return clamp(1 - (d - 0.12) / 0.14, 0, 1);
}

export function createAmbient() {
  const S = {
    tod: 0.5,
    target: 0.5,
    manualTod: null,
    wx: "clear",
    wxK: { clear: 1, rain: 0, storm: 0, drought: 0 },
    manualWx: null,
    lightning: 0,
    nextBolt: 5,
    t: 0,
  };
  let lightCv = null,
    lightCtx = null;
  const drops = 520;
  return {
    state: S,
    setFromView(now, snap) {
      if (!now) return;
      if (S.manualTod == null && now.phase in PHASE_TOD) {
        S.target = PHASE_TOD[now.phase];
        if (snap) S.tod = S.target % 1;
      }
      if (S.manualWx == null && now.weather) {
        S.wx = now.weather;
        if (snap) for (const k of Object.keys(S.wxK)) S.wxK[k] = k === S.wx ? 1 : 0;
      }
    },
    setTimeOfDay(t) {
      S.manualTod = t == null ? null : ((t % 1) + 1) % 1;
      if (t != null) {
        S.tod = S.target = S.manualTod;
      }
    },
    setWeather(w) {
      S.manualWx = w || null;
      if (w) S.wx = w;
    },
    update(dt) {
      // dt seconds
      S.t += dt;
      if (S.manualTod == null) {
        let d = (((S.target - S.tod) % 1) + 1) % 1;
        if (d > 0.97 || d < 0.001) {
          S.tod = S.target % 1;
        } else {
          S.tod = (S.tod + Math.min(d, 0.22 * dt)) % 1;
        }
      }
      for (const k of Object.keys(S.wxK)) {
        const goal = k === S.wx ? 1 : 0;
        S.wxK[k] += clamp(goal - S.wxK[k], -0.5 * dt, 0.5 * dt);
      }
      if (S.lightning > 0) S.lightning = Math.max(0, S.lightning - dt * 5);
      S.nextBolt -= dt * (0.3 + S.wxK.storm);
      if (S.nextBolt <= 0) {
        S.nextBolt = 4 + Math.random() * 8;
        if (S.wxK.storm > 0.6) S.lightning = 1;
      }
    },
    night() {
      return nightness(S.tod);
    },
    mulColor() {
      let c = todColor(S.tod);
      for (const k of Object.keys(WX)) {
        const w = S.wxK[k];
        if (w > 0.001)
          c = mixRgb(
            c,
            [(c[0] * WX[k][0]) / 255, (c[1] * WX[k][1]) / 255, (c[2] * WX[k][2]) / 255],
            w,
          );
      }
      return c;
    },
    // world-space (called with world transform): stars drift + fireflies
    drawWorldOver(ctx, env) {
      const n = nightness(S.tod);
      if (n < 0.08) return;
      const { x0, y0, x1, y1 } = env.rect;
      const t = S.t;
      // fireflies
      const fl = env.flies || [];
      const step = Math.max(1, Math.floor(fl.length / 90));
      for (let i = 0; i < fl.length; i += step) {
        const [tx, ty] = fl[i];
        const px0 = (tx + 0.5) * 16,
          py0 = (ty + 0.5) * 16;
        if (px0 < x0 - 30 || px0 > x1 + 30 || py0 < y0 - 30 || py0 > y1 + 30) continue;
        const ph = hash01(i, 3, 1) * 6.28;
        const px = px0 + Math.sin(t * 0.5 + ph) * 10 + Math.sin(t * 1.3 + ph * 2) * 4,
          py = py0 + Math.cos(t * 0.4 + ph) * 6 - 4;
        const b = 0.5 + 0.5 * Math.sin(t * 2.6 + ph * 3);
        if (b < 0.15) continue;
        const a = n * b;
        ctx.fillStyle = `rgba(220,255,120,${0.28 * a})`;
        ctx.fillRect(Math.round(px) - 2, Math.round(py) - 2, 5, 5);
        ctx.fillStyle = `rgba(250,255,190,${a})`;
        ctx.fillRect(Math.round(px), Math.round(py), 1, 1);
      }
    },
    // screen-space; lights = [{x,y,r,col:[r,g,b],a}] in css px
    drawLighting(ctx, env, lights) {
      const c = this.mulColor();
      if (c[0] > 252 && c[1] > 252 && c[2] > 252) return;
      const w = env.w,
        h = env.h,
        lw = Math.ceil(w / 2),
        lh = Math.ceil(h / 2);
      if (!lightCv || lightCv.width !== lw || lightCv.height !== lh) {
        lightCv = makeCanvas(lw, lh);
        lightCtx = lightCv.getContext("2d");
      }
      const L = lightCtx;
      L.globalCompositeOperation = "source-over";
      L.fillStyle = `rgb(${c[0] | 0},${c[1] | 0},${c[2] | 0})`;
      L.fillRect(0, 0, lw, lh);
      const n = nightness(S.tod),
        dim = clamp(1 - (c[0] + c[1] + c[2]) / 720, 0, 1);
      if (lights && dim > 0.1) {
        L.globalCompositeOperation = "lighter";
        for (const l of lights) {
          const x = l.x / 2,
            y = l.y / 2,
            r = l.r / 2;
          if (x < -r || y < -r || x > lw + r || y > lh + r) continue;
          const g = L.createRadialGradient(x, y, 0, x, y, r);
          const a = Math.min(1, l.a * dim * 1.6);
          const [R, G, B] = l.col;
          g.addColorStop(0, `rgba(${R},${G},${B},${a})`);
          g.addColorStop(1, `rgba(${R},${G},${B},0)`);
          L.fillStyle = g;
          L.fillRect(x - r, y - r, r * 2, r * 2);
        }
      }
      ctx.save();
      ctx.globalCompositeOperation = "multiply";
      ctx.imageSmoothingEnabled = true;
      ctx.drawImage(lightCv, 0, 0, w, h);
      ctx.restore();
      // starlit sheen: faint cool lift at night so it never goes muddy
      if (n > 0.1) {
        ctx.save();
        ctx.globalCompositeOperation = "screen";
        ctx.fillStyle = `rgba(40,60,140,${0.08 * n})`;
        ctx.fillRect(0, 0, w, h);
        ctx.restore();
      }
      ctx.imageSmoothingEnabled = false;
    },
    drawStars(ctx, env) {
      const n = nightness(S.tod) * (1 - 0.8 * (S.wxK.rain + S.wxK.storm));
      if (n < 0.06) return;
      const t = S.t,
        w = env.w,
        h = env.h;
      for (let i = 0; i < 150; i++) {
        const x = (hash01(i, 1, 5) * w * 1.2 - env.px * 0.15) % w,
          y = hash01(i, 2, 5) * h;
        const xx = x < 0 ? x + w : x;
        const tw = env.reduced ? 0.8 : 0.5 + 0.5 * Math.sin(t * (1 + hash01(i, 3, 5) * 3) + i);
        ctx.fillStyle = `rgba(255,252,225,${n * tw * 0.7})`;
        const s = hash01(i, 4, 5) > 0.93 ? 2 : 1;
        ctx.fillRect(Math.round(xx), Math.round(y), s, s);
        if (s === 2 && tw > 0.8) {
          ctx.fillRect(Math.round(xx) - 1, Math.round(y), 1, 1);
          ctx.fillRect(Math.round(xx) + 2, Math.round(y), 1, 1);
        }
      }
    },
    drawWeather(ctx, env) {
      const { w, h, reduced } = env;
      const t = S.t;
      const rain = Math.max(S.wxK.rain, S.wxK.storm),
        storm = S.wxK.storm,
        dr = S.wxK.drought;
      if (rain > 0.02) {
        const n = Math.floor(drops * (0.4 + 0.6 * storm) * rain),
          speed = 520 + 380 * storm,
          wind = 90 + 160 * storm;
        ctx.strokeStyle = `rgba(200,225,255,${0.45 * rain})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        for (let i = 0; i < n; i++) {
          const rx = hash01(i, 1, 9),
            ry = hash01(i, 2, 9),
            len = 5 + hash01(i, 3, 9) * 6;
          const k = reduced ? 0 : t;
          const y = ((ry * (h + 40) + k * speed * (0.8 + 0.4 * hash01(i, 4, 9))) % (h + 40)) - 20;
          const x = ((rx * (w + 200) + k * wind * 0 - y * (wind / speed)) % (w + 200)) - 100;
          ctx.moveTo(Math.round(x), Math.round(y));
          ctx.lineTo(Math.round(x - (wind / speed) * len), Math.round(y + len));
        }
        ctx.stroke();
        if (!reduced) {
          // splashes
          ctx.strokeStyle = `rgba(220,240,255,${0.5 * rain})`;
          for (let i = 0; i < 26 * rain; i++) {
            const ph = (t * 3 + hash01(i, 5, 9) * 5) % 1,
              sx = hash01(i, 6, 9) * w,
              sy = hash01(i, 7, 9) * h;
            ctx.beginPath();
            ctx.ellipse(sx, sy, 1 + ph * 4, 0.5 + ph * 1.6, 0, 0, 6.3);
            ctx.globalAlpha = 1 - ph;
            ctx.stroke();
          }
          ctx.globalAlpha = 1;
        }
      }
      if (S.lightning > 0 && !reduced) {
        ctx.fillStyle = `rgba(235,240,255,${0.5 * S.lightning * S.lightning})`;
        ctx.fillRect(0, 0, w, h);
      }
      if (dr > 0.02) {
        ctx.save();
        ctx.globalCompositeOperation = "soft-light";
        ctx.fillStyle = `rgba(255,180,70,${0.35 * dr})`;
        ctx.fillRect(0, 0, w, h);
        ctx.restore();
        const g = ctx.createRadialGradient(w * 0.15, -20, 0, w * 0.15, -20, w * 0.9);
        g.addColorStop(0, `rgba(255,240,180,${0.35 * dr})`);
        g.addColorStop(1, "rgba(255,240,180,0)");
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, w, h);
        ctx.fillStyle = `rgba(230,190,120,${0.5 * dr})`;
        for (let i = 0; i < 50; i++) {
          const x = (hash01(i, 1, 4) * w + (reduced ? 0 : t * (20 + hash01(i, 2, 4) * 30))) % w,
            y = hash01(i, 3, 4) * h + (reduced ? 0 : Math.sin(t + i) * 6);
          ctx.fillRect(Math.round(x), Math.round(y), 1, 1);
        }
        if (!reduced) {
          ctx.fillStyle = `rgba(255,230,170,${0.05 * dr})`;
          for (let y = 0; y < h; y += 16) {
            const o = Math.sin(t * 2 + y * 0.1) * 6;
            ctx.fillRect(o, y, w, 3);
          }
        }
      }
    },
  };
}
