// terrain-art.mjs — procedural pixel-art island prerender. Absolute-coordinate sampling with a two-tile halo; only chunk interiors are retained.
import { TILE, hash01, hash32, hashStr, makeCanvas, ctx2d } from "./util.mjs";

export const CAT = {
  DEEP: 0,
  SHALLOW: 1,
  SAND: 2,
  MEADOW: 3,
  GROVE: 4,
  ROCK: 5,
  RIVER: 6,
  CRYSTAL: 7,
  HILL: 8,
};
export function categorize(name) {
  const n = String(name).toLowerCase();
  if (/shallow|shore|lagoon|ford/.test(n)) return CAT.SHALLOW;
  if (/hill|slope|heath/.test(n)) return CAT.HILL;
  if (/river|stream|creek/.test(n)) return CAT.RIVER;
  if (/deep|ocean|sea|water|lake/.test(n)) return CAT.DEEP;
  if (/sand|beach|dune/.test(n)) return CAT.SAND;
  if (/crystal|gem/.test(n)) return CAT.CRYSTAL;
  if (/rock|stone|mount|cliff|hill|boulder/.test(n)) return CAT.ROCK;
  if (/grove|forest|wood|tree|jungle/.test(n)) return CAT.GROVE;
  return CAT.MEADOW;
}
const isWaterCat = (c) => c === 0 || c === 1 || c === 6;

const PAL = {
  [CAT.DEEP]: [
    [34, 84, 138],
    [38, 92, 148],
    [30, 76, 128],
  ],
  [CAT.SHALLOW]: [
    [72, 168, 186],
    [82, 178, 192],
    [64, 156, 178],
  ],
  [CAT.RIVER]: [
    [84, 184, 196],
    [96, 194, 202],
    [72, 172, 190],
  ],
  [CAT.SAND]: [
    [238, 214, 152],
    [246, 224, 164],
    [228, 202, 138],
  ],
  [CAT.MEADOW]: [
    [128, 192, 88],
    [140, 202, 96],
    [114, 178, 80],
  ],
  [CAT.GROVE]: [
    [84, 152, 74],
    [94, 164, 80],
    [70, 136, 66],
  ],
  [CAT.ROCK]: [
    [156, 152, 150],
    [172, 168, 164],
    [136, 132, 134],
  ],
  [CAT.HILL]: [
    [156, 176, 98],
    [170, 188, 108],
    [138, 158, 88],
  ],
  [CAT.CRYSTAL]: [
    [146, 130, 168],
    [164, 146, 186],
    [124, 110, 148],
  ],
};

function noiseGrid(gw, gh, seed, cell) {
  return (x, y) => {
    // bilinear, x,y in pixels
    const fx = x / cell,
      fy = y / cell,
      xi = Math.floor(fx),
      yi = Math.floor(fy),
      u = fx - xi,
      v = fy - yi;
    const x0 = Math.max(0, Math.min(gw - 1, xi)),
      x1 = Math.max(0, Math.min(gw - 1, xi + 1)),
      y0 = Math.max(0, Math.min(gh - 1, yi)),
      y1 = Math.max(0, Math.min(gh - 1, yi + 1));
    const a = hash01(x0, y0, seed),
      b = hash01(x1, y0, seed),
      c = hash01(x0, y1, seed),
      d = hash01(x1, y1, seed);
    return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
  };
}

export function buildTerrainArt(terr, region = { x: 0, y: 0, w: terr.w, h: terr.h }) {
  const { w, h, tiles } = terr;
  const W = w * TILE,
    H = h * TILE;
  const catOfTile = Array.from(terr.kinds || []).map(categorize);
  const tileCat = new Uint8Array(w * h);
  for (let i = 0; i < tiles.length; i++) tileCat[i] = catOfTile[tiles[i]] ?? CAT.MEADOW;
  const gw = Math.ceil(W / 6) + 2,
    gh = Math.ceil(H / 6) + 2;
  const nwx = noiseGrid(gw, gh, 11, 6),
    nwy = noiseGrid(gw, gh, 22, 6);
  const gw2 = Math.ceil(W / 9) + 2,
    gh2 = Math.ceil(H / 9) + 2;
  const npatch = noiseGrid(gw2, gh2, 33, 9);
  const gw3 = Math.ceil(W / 5) + 2,
    gh3 = Math.ceil(H / 5) + 2;
  const nfine = noiseGrid(gw3, gh3, 44, 5);
  const x0 = Math.max(0, region.x - 2) * TILE,
    y0 = Math.max(0, region.y - 2) * TILE;
  const x1 = Math.min(w, region.x + region.w + 2) * TILE,
    y1 = Math.min(h, region.y + region.h + 2) * TILE;
  const RW = x1 - x0,
    RH = y1 - y0;
  const kind = new Uint8Array(RW * RH);
  const BAY = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
  const nf3 = noiseGrid(Math.ceil(W / 3) + 2, Math.ceil(H / 3) + 2, 55, 3);
  const tcat = (sx, sy) => {
    let tx = Math.floor(sx / TILE),
      ty = Math.floor(sy / TILE);
    tx = tx < 0 ? 0 : tx >= w ? w - 1 : tx;
    ty = ty < 0 ? 0 : ty >= h ? h - 1 : ty;
    return tileCat[ty * w + tx];
  };
  for (let py = y0; py < y1; py++) {
    for (let px = x0; px < x1; px++) {
      const sx = px + (nwx(px, py) - 0.5) * 7,
        sy = py + (nwy(px, py) - 0.5) * 7;
      let tx = Math.floor(sx / TILE),
        ty = Math.floor(sy / TILE);
      tx = tx < 0 ? 0 : tx >= w ? w - 1 : tx;
      ty = ty < 0 ? 0 : ty >= h ? h - 1 : ty;
      let kA = tileCat[ty * w + tx];
      // dithered biome transitions between land kinds (coasts stay crisp)
      if (kA >= 2 && kA !== 6) {
        const o = hash32(px >> 2, py >> 2, 3) & 3,
          ox = o & 1 ? 6 : -6,
          oy = o & 2 ? 6 : -6;
        const kB = tcat(sx + ox, sy + oy);
        if (kB !== kA && kB >= 2 && kB !== 6 && BAY[(px & 3) + (py & 3) * 4] < 8) kA = kB;
      }
      kind[(py - y0) * RW + px - x0] = kA;
    }
  }
  const at = (x, y) =>
    x < x0 || y < y0 || x >= x1 || y >= y1 ? CAT.DEEP : kind[(y - y0) * RW + x - x0];
  const base = makeCanvas(RW, RH),
    bctx = ctx2d(base);
  const img = bctx.createImageData(RW, RH),
    d = img.data;
  const wave = [0, 1, 2, 3].map(() => {
    const c = makeCanvas(RW, RH);
    const x = ctx2d(c);
    return { c, x, img: x.createImageData(RW, RH) };
  });
  for (let py = y0; py < y1; py++) {
    for (let px = x0; px < x1; px++) {
      const k = kind[(py - y0) * RW + px - x0],
        i = ((py - y0) * RW + px - x0) * 4;
      const pal = PAL[k];
      const patch = npatch(px, py),
        wn = hash01(px, py, 5);
      const water = isWaterCat(k);
      let r, g, b;
      if (water) {
        let idx = patch < 0.3 ? 2 : patch > 0.7 ? 1 : 0;
        if (wn > 0.96) idx = 1;
        else if (wn < 0.03) idx = 2;
        const col = pal[idx];
        r = col[0];
        g = col[1];
        b = col[2];
      } else {
        // continuous multi-octave value, ordered-dithered into 5 pixel-art levels
        const v = 0.4 * patch + 0.3 * nfine(px, py) + 0.2 * nf3(px, py) + 0.1 * wn;
        let lv = Math.floor((v - 0.5) * 7 + 2.5 + (BAY[(px & 3) + (py & 3) * 4] / 16 - 0.5) * 1.1);
        lv = lv < 0 ? 0 : lv > 4 ? 4 : lv;
        const lo = pal[2],
          mid = pal[0],
          hi = pal[1],
          tt = lv < 2 ? lv / 2 : (lv - 2) / 2,
          A = lv < 2 ? lo : mid,
          B = lv < 2 ? mid : hi;
        r = A[0] + (B[0] - A[0]) * tt;
        g = A[1] + (B[1] - A[1]) * tt;
        b = A[2] + (B[2] - A[2]) * tt;
      }
      if (water) {
        // near-shore lightening
        let sd = 9;
        for (const dd of [1, 2, 3, 4]) {
          if (
            !isWaterCat(at(px + dd, py)) ||
            !isWaterCat(at(px - dd, py)) ||
            !isWaterCat(at(px, py + dd)) ||
            !isWaterCat(at(px, py - dd))
          ) {
            sd = dd;
            break;
          }
        }
        if (sd <= 4 && k !== CAT.RIVER) {
          const t = (5 - sd) / 5;
          r += (150 - r) * t * 0.5;
          g += (220 - g) * t * 0.5;
          b += (216 - b) * t * 0.45;
        }
        // wave overlays
        for (let f = 0; f < 4; f++) {
          const o = wave[f].img.data;
          const cx = Math.floor((px - f * 2 + 800) / 8),
            cy = Math.floor(py / 4),
            m = (px - f * 2 + 800) % 8;
          if (
            py % 4 === 1 &&
            m >= 1 &&
            m <= 5 &&
            hash01(cx, cy, 9) < (k === CAT.DEEP ? 0.2 : 0.14)
          ) {
            o[i] = 235;
            o[i + 1] = 250;
            o[i + 2] = 255;
            o[i + 3] = k === CAT.DEEP ? 70 : 90;
          }
          if (sd <= 3 && k !== CAT.RIVER) {
            // foam breathing
            const phase = (f + sd * 0.7 + hash01(px >> 2, py >> 2, 3) * 0.8) % 4;
            if (phase < 1.5 && hash01(px, py, 77) < 0.6) {
              o[i] = 255;
              o[i + 1] = 255;
              o[i + 2] = 250;
              o[i + 3] = 105 - sd * 20;
            }
          }
        }
      } else {
        // dark rim where land meets water (1px outline)
        const edge =
          isWaterCat(at(px + 1, py)) ||
          isWaterCat(at(px - 1, py)) ||
          isWaterCat(at(px, py + 1)) ||
          isWaterCat(at(px, py - 1));
        if (k === CAT.SAND) {
          if (wn > 0.97) {
            r -= 28;
            g -= 30;
            b -= 26;
          }
        } else if (k === CAT.MEADOW) {
          if (hash01(px >> 1, py >> 1, 21) > 0.9) {
            r += 14;
            g += 12;
          }
          if (wn > 0.985) {
            r -= 40;
            g -= 28;
            b -= 40;
          }
        } else if (k === CAT.HILL) {
          if (npatch(px + 40, py) > 0.62 && hash01(px >> 1, py >> 1, 8) > 0.55) {
            r -= 16;
            g -= 12;
            b -= 14;
          }
          if (wn > 0.985) {
            r += 50;
            g += 40;
            b += 30;
          }
        } else if (k === CAT.GROVE) {
          const lf = (px + py * 2) % 7 === 0 && hash01(px >> 2, py >> 2, 4) > 0.55;
          if (lf) {
            r -= 22;
            g -= 16;
            b -= 20;
          }
          if (wn > 0.97) {
            r += 20;
            g += 28;
          }
        } else if (k === CAT.ROCK || k === CAT.CRYSTAL) {
          // organic stone: soft plates + thin meandering cracks
          const n1 = npatch(px, py),
            n2 = nfine(px, py);
          const sh = (n1 - 0.5) * 34 + (n2 - 0.5) * 14;
          r += sh;
          g += sh * 0.95;
          b += sh * 0.95;
          if (Math.abs(n2 - 0.5) < 0.028) {
            r -= 30;
            g -= 30;
            b -= 26;
          } else if (Math.abs(n2 - 0.5) < 0.05 && n1 > 0.5) {
            r += 10;
            g += 10;
            b += 10;
          }
          if (k === CAT.CRYSTAL && hash01(px, py, 12) > 0.985) {
            r = 210;
            g = 190;
            b = 255;
          }
        }
        if (edge) {
          const wet = k === CAT.SAND;
          r *= wet ? 0.86 : 0.7;
          g *= wet ? 0.84 : 0.72;
          b *= wet ? 0.78 : 0.7;
        }
      }
      d[i] = r;
      d[i + 1] = g;
      d[i + 2] = b;
      d[i + 3] = 255;
    }
  }
  bctx.putImageData(img, 0, 0);
  wave.forEach((wv) => wv.x.putImageData(wv.img, 0, 0));
  bctx.translate(-x0, -y0);
  // decor: flowers, mushrooms, pebbles, reeds
  const fl = [
    ["#ff6f91", "#fff1a8"],
    ["#fff6c8", "#ffb347"],
    ["#c58bff", "#fff1a8"],
    ["#ff9f6b", "#fff6c8"],
    ["#7fd3ff", "#fff6c8"],
  ];
  const flies = []; // firefly anchor tiles
  for (let ty = y0 / TILE; ty < y1 / TILE; ty++)
    for (let tx = x0 / TILE; tx < x1 / TILE; tx++) {
      const c = tileCat[ty * w + tx];
      const r0 = hash01(tx, ty, 101);
      const pick = (salt) => {
        const ox = Math.floor(hash01(tx, ty, salt) * 12) + 2,
          oy = Math.floor(hash01(tx, ty, salt + 1) * 12) + 2;
        return [tx * TILE + ox, ty * TILE + oy];
      };
      if (c === CAT.MEADOW || c === CAT.GROVE) {
        if (r0 < 0.5) flies.push([tx, ty]);
        const n = r0 < 0.42 ? 1 + (r0 < 0.18 ? 1 : 0) + (r0 < 0.07 ? 1 : 0) : 0;
        for (let q = 0; q < n && c === CAT.MEADOW; q++) {
          const [x, y] = pick(110 + q * 3);
          if (at(x, y) !== CAT.MEADOW || at(x + 2, y + 2) !== CAT.MEADOW) continue;
          const pal = fl[hash32(tx, ty, q) % fl.length];
          bctx.fillStyle = "#3f8a46";
          bctx.fillRect(x + 1, y + 1, 1, 2);
          bctx.fillStyle = pal[0];
          bctx.fillRect(x, y, 1, 1);
          bctx.fillRect(x + 2, y, 1, 1);
          bctx.fillRect(x + 1, y - 1, 1, 1);
          bctx.fillRect(x + 1, y + 1 - 1 + 0, 1, 1);
          bctx.fillStyle = pal[1];
          bctx.fillRect(x + 1, y, 1, 1);
        }
        if (c !== CAT.GROVE)
          for (let q = 0; q < 3; q++) {
            // grass tufts
            if (hash01(tx, ty, 200 + q) > 0.3) continue;
            const [x, y] = pick(210 + q * 2);
            if (at(x, y) !== c) continue;
            const v = hash32(tx, ty, q) % 3,
              dk = c === CAT.HILL ? "#7f9a50" : "#3f8a46",
              lt = c === CAT.HILL ? "#a8c070" : "#7fcc62";
            bctx.fillStyle = dk;
            if (v === 0) {
              bctx.fillRect(x, y, 1, 3);
              bctx.fillRect(x + 2, y + 1, 1, 2);
              bctx.fillStyle = lt;
              bctx.fillRect(x + 1, y, 1, 3);
            } else if (v === 1) {
              bctx.fillRect(x, y + 1, 1, 2);
              bctx.fillRect(x + 1, y, 1, 3);
              bctx.fillRect(x + 3, y + 1, 1, 2);
              bctx.fillStyle = lt;
              bctx.fillRect(x + 2, y, 1, 3);
            } else {
              bctx.fillRect(x, y + 2, 4, 1);
              bctx.fillStyle = lt;
              bctx.fillRect(x + 1, y, 1, 2);
              bctx.fillRect(x + 3, y + 1, 1, 1);
            }
          }
        if (c === CAT.MEADOW && r0 > 0.8 && r0 < 0.92) {
          // grass tuft
          const [x, y] = pick(130);
          if (at(x, y) === CAT.MEADOW) {
            bctx.fillStyle = "#4f9a50";
            bctx.fillRect(x, y, 1, 2);
            bctx.fillRect(x + 2, y - 1, 1, 3);
            bctx.fillRect(x + 4, y, 1, 2);
          }
        }
        if (c === CAT.GROVE && r0 > 0.9) {
          // mushroom
          const [x, y] = pick(140);
          if (at(x, y) === CAT.GROVE) {
            bctx.fillStyle = "#f7ecd5";
            bctx.fillRect(x + 1, y + 1, 1, 2);
            bctx.fillStyle = "#e0524f";
            bctx.fillRect(x, y, 3, 1);
            bctx.fillStyle = "#fff";
            bctx.fillRect(x + 1, y, 1, 1);
          }
        }
      } else if (c === CAT.SAND && r0 < 0.12) {
        const [x, y] = pick(150);
        if (at(x, y) === CAT.SAND) {
          bctx.fillStyle = r0 < 0.05 ? "#f4a3a8" : "#bda46e";
          bctx.fillRect(x, y, 2, 1);
          bctx.fillStyle = "#fff6df";
          bctx.fillRect(x, y - 1, 1, 1);
        }
      } else if (c === CAT.RIVER && r0 < 0.3) {
        // reeds on the bank is cosmetic; just lily pads
        const [x, y] = pick(160);
        if (at(x, y) === CAT.RIVER) {
          bctx.fillStyle = "#4faa5a";
          bctx.fillRect(x, y, 3, 2);
          bctx.fillStyle = "#ff9fb5";
          bctx.fillRect(x + 1, y - 1, 1, 1);
        }
      }
    }
  // Flood is a hazard over the land palette, never a permanent sea replacement.
  for (let ty = y0 / TILE; ty < y1 / TILE; ty++)
    for (let tx = x0 / TILE; tx < x1 / TILE; tx++)
      if (terr.floodMask?.[ty * w + tx]) {
        bctx.fillStyle = "rgba(64,156,178,.55)";
        bctx.fillRect(tx * TILE, ty * TILE, TILE, TILE);
        bctx.fillStyle = "#bfefff";
        bctx.fillRect(tx * TILE + 3, ty * TILE + 7, 7, 1);
      }
  const crop = (source) => {
    const cv = makeCanvas(region.w * TILE, region.h * TILE);
    ctx2d(cv).drawImage(
      source,
      region.x * TILE - x0,
      region.y * TILE - y0,
      cv.width,
      cv.height,
      0,
      0,
      cv.width,
      cv.height,
    );
    source.width = source.height = 0;
    return cv;
  };
  return {
    base: crop(base),
    waves: wave.map((v) => crop(v.c)),
    flies,
    scratchBytes: RW * RH * 41 + w * h,
  };
}

export function terrainColor(model, x, y) {
  const cat = categorize(model.kinds[model.kindAt(x, y)]);
  return model.floodMask[y * model.w + x] ? [64, 156, 178] : PAL[cat][0];
}
