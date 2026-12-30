// layers.mjs — in-world database overlays (SPEC §6). Everything drawn here is derived from data the engine returned.
//
// LAYER NAMES (keys for renderer.setLayers): records transactions receipts schema graph ledger memory snapshots
//   branches journal integrity authority sql language   (analytics = UI only, skipped here)
//
// renderer.setLayerData(data) shape — every field optional, absent => layer shows nothing (never invented):
//   {
//     layerCaps: {<layer>: 'real'|'service'|'unavailable'}   // from open().capabilities mapping; unavailable => not drawn, service => tiny "SVC" tag
//     stats:     Stats (SPEC §5)                            // snapshots/branches/hud counters fall back to it
//     commit:    {head, items, ms?, tick?}                   // last commit (per mind tick). A new `head` triggers the pulse ring
//     receipts:  [{request_id, head, replayed, ok, kind, x, y, text?}]   // God acts, newest last; x,y = tile of the act
//     refusals:  [{code, x?, y?, item?, key?, text?}]       // schema/permission/etc refusals; flashes red (lock icon for 'permission')
//     changes:   [{head, request_id, actor, tick, keys:["col/id"], count}]  // `changes` feed, newest last (journal ticker)
//     transfers: [{from, to, cell?, amount}]                 // ledger arcs; from/to: "tribes/t1"|"bembe/m1"|"structures/s1"|{x,y} (tiles)
//     integrity: {ok:true|false, restored?:bool}             // ok:false => tamper glitch, restored => green heal flash
//     branches:  {current, list:[{id,base,head,label}], diff?:{added:[],changed:[],removed:[],conflicts:[]}}  // current!==1 => dream tint
//     pins:      [{pin, head}]                               // retained snapshots => crystals on a timeline
//     sql:       {text?, rows?, scanned?}                    // highlights themselves come from renderer.setHighlights(ids)
//     hud:       {left,right,top,bottom}                     // css-px margins so the UI chrome can reserve space (default 10)
//   }
// Inputs taken directly from the View: links (graph), cells (ledger), memory (memory/TTL), mandates (authority),
// docs.words/tribes (language), docs.* (records), view.hash (integrity).
import { TILE, drawText, textWidth, trunc, hash01, hashStr, clamp } from "./util.mjs";
import { getRune, drawStar4 } from "./speech.mjs";

const TAU = Math.PI * 2;
const SC = 2; // css px per font pixel
const FONT_W = 4 * SC,
  FONT_H = 5 * SC;
const REL = {
  kin: { col: "#ff7aa8", dash: [], w: 1.6, arrow: false },
  friend: { col: "#7fe0a0", dash: [1, 3], w: 1.6, arrow: false },
  trade: { col: "#ffd95a", dash: [6, 3], w: 1.8, arrow: true },
  follows: { col: "#7fb4ff", dash: [3, 2], w: 1.2, arrow: true },
  built: { col: "#ffa05a", dash: [], w: 1, arrow: true },
};
const TTL0 = { scent: 12, saw: 20, fear: 60, grief: 80, heard: 16 };
const PANEL = "rgba(20,18,40,.88)";
const CELLCOL = {
  food: "#ff9a6a",
  wood: "#c8935a",
  stone: "#c0c0cc",
  crystal: "#9ae8ff",
  lore: "#c9a0ff",
  offerings: "#ffe08a",
};

function panel(ctx, x, y, w, h, border = "#5fd0c8") {
  ctx.fillStyle = "#0c0a18";
  ctx.fillRect(x - 2, y - 2, w + 4, h + 4);
  ctx.fillStyle = border;
  ctx.fillRect(x - 1, y - 1, w + 2, h + 2);
  ctx.fillStyle = PANEL;
  ctx.fillRect(x, y, w, h);
}
function chip(ctx, x, y, str, fg, bg, bd) {
  const w = textWidth(str, SC) + 8,
    h = FONT_H + 6;
  ctx.fillStyle = "#0c0a18";
  ctx.fillRect(x - 1, y - 1, w + 2, h + 2);
  ctx.fillStyle = bd || fg;
  ctx.fillRect(x, y, w, h);
  ctx.fillStyle = bg || PANEL;
  ctx.fillRect(x + 1, y + 1, w - 2, h - 2);
  drawText(ctx, str, x + 4, y + 3, fg, SC);
  return w;
}
function lock(ctx, x, y, col) {
  ctx.fillStyle = col;
  ctx.fillRect(x + 2, y + 6, 10, 8);
  ctx.fillRect(x + 4, y + 1, 2, 6);
  ctx.fillRect(x + 8, y + 1, 2, 6);
  ctx.fillRect(x + 4, y, 6, 2);
  ctx.fillStyle = "#0c0a18";
  ctx.fillRect(x + 6, y + 8, 2, 4);
}
function ident(ctx, x, y, hex, cell, col) {
  // 5x5 symmetric identicon of the world hash
  const h = hashStr(hex);
  for (let r = 0; r < 5; r++)
    for (let c = 0; c < 3; c++)
      if (hash01(h, r, c) > 0.45) {
        ctx.fillStyle = col;
        ctx.fillRect(x + c * cell, y + r * cell, cell, cell);
        if (c < 2) ctx.fillRect(x + (4 - c) * cell, y + r * cell, cell, cell);
      }
}

export function createLayers() {
  const L = {
    lastHead: null,
    pulseT: -9,
    seen: new Map(),
    tickerShift: 0,
    lastChangeHead: -1,
    journalFlash: [],
    intOk: true,
    intT: -9,
    intRestoreT: -9,
    glitchAsked: 0,
  };
  const cap = (env, name) => {
    const c = env.data?.layerCaps?.[name];
    return c === "unavailable" ? null : c || "real";
  };
  const svcTag = (ctx, env, name, x, y) => {
    if (env.data?.layerCaps?.[name] === "service") drawText(ctx, "SVC", x, y, "#ffb86b", SC);
  };
  const first = (k, now) => {
    let t = L.seen.get(k);
    if (t == null) {
      t = now;
      L.seen.set(k, t);
      if (L.seen.size > 400) {
        const it = L.seen.keys().next().value;
        L.seen.delete(it);
      }
    }
    return t;
  };

  function docFor(env, key) {
    const [col, id] = String(key).split("/");
    if (id == null) {
      for (const c of ["bembe", "structures", "nodes", "tribes"])
        if (env.view?.docs?.[c]?.[col]) return [c, col, env.view.docs[c][col]];
      return null;
    }
    const d = env.view?.docs?.[col]?.[id];
    return d ? [col, id, d] : null;
  }

  // ----------------------------------------------------------------------------------------------- world-space pass
  function drawWorld(ctx, env) {
    const { layers, view, t, now } = env;
    if (!view) return;
    const tick = view.docs?.world?.now?.tick ?? 0;
    // 7 memory / TTL
    if (layers.memory && cap(env, "memory")) {
      for (const m of view.memory || []) {
        const key = String(m.key);
        const kind = key.split(":")[0];
        const ttl0 = TTL0[kind] || 30;
        const rem = Number(m.expires) - tick;
        if (rem <= 0) continue;
        const a = clamp(rem / ttl0, 0, 1);
        const mm = /^(\w+):(-?\d+),(-?\d+)$/.exec(key);
        if (mm) {
          const x = (+mm[2] + 0.5) * TILE,
            y = (+mm[3] + 0.5) * TILE;
          if (!env.visible(x, y, 60)) continue;
          if (kind === "fear") {
            const r = TILE * (1.4 + 1.6 * a) + Math.sin(t * 2 + x) * 1.5;
            const g = ctx.createRadialGradient(x, y, 0, x, y, r);
            g.addColorStop(0, `rgba(190,40,90,${0.42 * a})`);
            g.addColorStop(0.7, `rgba(120,30,120,${0.22 * a})`);
            g.addColorStop(1, "rgba(120,30,120,0)");
            ctx.fillStyle = g;
            ctx.fillRect(x - r, y - r, 2 * r, 2 * r);
            ctx.strokeStyle = `rgba(255,120,160,${0.6 * a})`;
            ctx.setLineDash([2, 3]);
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.ellipse(x, y, r * 0.9, r * 0.6, 0, 0, TAU);
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.fillStyle = `rgba(255,170,200,${0.9 * a})`;
            for (let k = 0; k < 3; k++) {
              const ph = (t * 0.6 + k / 3) % 1;
              ctx.fillRect(Math.round(x - 5 + k * 5), Math.round(y - ph * 14), 1, 2);
            }
          } else if (kind === "scent") {
            ctx.fillStyle = `rgba(255,230,120,${0.55 * a})`;
            ctx.beginPath();
            ctx.ellipse(x, y, 5 + (1 - a) * 3, 3, 0, 0, TAU);
            ctx.fill();
            ctx.fillStyle = `rgba(150,230,90,${0.8 * a})`;
            ctx.fillRect(x - 3, y - 1, 2, 2);
            ctx.fillRect(x + 1, y + 1, 2, 2);
            ctx.fillRect(x - 1, y - 3, 1, 1);
          } else {
            ctx.fillStyle = `rgba(255,255,255,${0.5 * a})`;
            ctx.fillRect(x - 1, y - 1, 2, 2);
          }
        } else {
          const parts = key.split(":");
          const p = env.pos("bembe/" + parts[1]);
          if (!p) continue;
          if (!env.visible(p.x, p.y, 40)) continue;
          if (kind === "grief") {
            ctx.strokeStyle = `rgba(120,140,220,${0.7 * a})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.ellipse(p.x, p.y, 8 + (1 - a) * 4, 3.5, 0, 0, TAU);
            ctx.stroke();
            ctx.fillStyle = `rgba(100,120,200,${0.8 * a})`;
            ctx.fillRect(
              Math.round(p.x + Math.sin(t * 2) * 4),
              Math.round(p.y - 18 + ((t * 8) % 8)),
              1,
              3,
            );
          } else {
            // saw/heard: thought-dot trail above the head, fading with ttl
            for (let k = 0; k < 3; k++) {
              ctx.fillStyle = `rgba(255,255,255,${0.75 * a * (0.5 + k * 0.25)})`;
              ctx.beginPath();
              ctx.arc(p.x + 6 + k * 3, p.y - 20 - k * 3, 1 + k * 0.7, 0, TAU);
              ctx.fill();
            }
            ctx.strokeStyle = `rgba(255,255,255,${a * 0.7})`;
            ctx.beginPath();
            ctx.arc(p.x + 15, p.y - 27, 3.5, 0, TAU);
            ctx.stroke();
          }
        }
      }
    }
    // 5 graph
    if (layers.graph && cap(env, "graph")) {
      const seenPair = new Set();
      let n = 0;
      for (const l of view.links || []) {
        if (n > 500) break;
        const rs = REL[l.rel];
        if (!rs) continue;
        const pk =
          l.rel + (l.rel === "friend" ? [l.from, l.to].sort().join("|") : l.from + ">" + l.to);
        if (seenPair.has(pk)) continue;
        seenPair.add(pk);
        const a = env.keyPos(l.from),
          b = env.keyPos(l.to);
        if (!a || !b) continue;
        if (!env.visible(a.x, a.y, 400) && !env.visible(b.x, b.y, 400)) continue;
        n++;
        const ay = a.y - (a.top ?? 6),
          by = b.y - (b.top ?? 6);
        ctx.strokeStyle = rs.col;
        ctx.lineWidth = rs.w;
        ctx.setLineDash(rs.dash);
        ctx.lineDashOffset = l.rel === "trade" || l.rel === "follows" ? -t * 14 : 0;
        const mx = (a.x + b.x) / 2,
          my = (ay + by) / 2 - (l.rel === "trade" ? 30 : l.rel === "kin" ? 6 : 10);
        ctx.globalAlpha = 0.85;
        ctx.beginPath();
        ctx.moveTo(a.x, ay);
        ctx.quadraticCurveTo(mx, my, b.x, by);
        ctx.stroke();
        ctx.setLineDash([]);
        if (rs.arrow) {
          const ang = Math.atan2(by - my, b.x - mx),
            s = 4;
          ctx.fillStyle = rs.col;
          ctx.beginPath();
          ctx.moveTo(b.x, by);
          ctx.lineTo(b.x - Math.cos(ang - 0.5) * s, by - Math.sin(ang - 0.5) * s);
          ctx.lineTo(b.x - Math.cos(ang + 0.5) * s, by - Math.sin(ang + 0.5) * s);
          ctx.fill();
        }
        ctx.fillStyle = "#fff";
        ctx.fillRect(Math.round(a.x), Math.round(ay) - 1, 2, 2);
        ctx.globalAlpha = 1;
      }
    }
    // 6 ledger transfer arcs
    if (layers.ledger && cap(env, "ledger")) {
      (env.data?.transfers || []).forEach((tr, i) => {
        const t0 = first("tr" + i + JSON.stringify(tr), now),
          age = now - t0;
        if (age > 2.6) return;
        const a = ptOf(env, tr.from),
          b = ptOf(env, tr.to);
        if (!a || !b) return;
        const mx = (a.x + b.x) / 2,
          my = Math.min(a.y, b.y) - 26 - Math.abs(a.x - b.x) * 0.12,
          f = clamp(Math.min(age / 0.15, (2.6 - age) / 0.6), 0, 1);
        ctx.globalAlpha = f * 0.8;
        ctx.strokeStyle = "#ffe08a";
        ctx.lineWidth = 1.2;
        ctx.setLineDash([3, 2]);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.quadraticCurveTo(mx, my, b.x, b.y);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.globalAlpha = f;
        for (let k = 0; k < 3; k++) {
          const q = (age * 0.9 + k / 3) % 1,
            u = 1 - q;
          const px = u * u * a.x + 2 * u * q * mx + q * q * b.x,
            py = u * u * a.y + 2 * u * q * my + q * q * b.y;
          ctx.fillStyle = "#6b4a08";
          ctx.fillRect(Math.round(px) - 2, Math.round(py) - 2, 4, 4);
          ctx.fillStyle = "#ffd95a";
          ctx.fillRect(Math.round(px) - 1, Math.round(py) - 1, 2, 2);
        }
        ctx.globalAlpha = 1;
      });
    }
    // 12 authority: mandate auras
    if (layers.authority && cap(env, "authority")) {
      for (const m of view.mandates || []) {
        const p =
          env.keyPos(String(m.holder).includes("/") ? m.holder : "bembe/" + m.holder) ||
          env.tribeKeyPos(m.holder);
        if (!p || !env.visible(p.x, p.y, 40)) continue;
        const rem = Number(m.expires) - tick;
        if (rem <= 0) continue;
        const k = clamp(rem / 120, 0.15, 1);
        ctx.save();
        ctx.translate(p.x, p.y - 7);
        ctx.strokeStyle = `rgba(255,217,90,${0.5 + 0.3 * Math.sin(t * 3)})`;
        ctx.lineWidth = 1;
        for (let r = 0; r < 2; r++) {
          ctx.beginPath();
          for (let i = 0; i < 6; i++) {
            const a = (i / 6) * TAU + t * (r ? -0.6 : 0.6);
            const rr = 12 + r * 4;
            i
              ? ctx.lineTo(Math.cos(a) * rr, Math.sin(a) * rr * 0.75)
              : ctx.moveTo(Math.cos(a) * rr, Math.sin(a) * rr * 0.75);
          }
          ctx.closePath();
          ctx.stroke();
        }
        const g = ctx.createRadialGradient(0, 0, 2, 0, 0, 16);
        g.addColorStop(0, `rgba(255,230,120,${0.3 * k})`);
        g.addColorStop(1, "rgba(255,230,120,0)");
        ctx.fillStyle = g;
        ctx.fillRect(-16, -16, 32, 32);
        drawStar4(ctx, 0, -16, 3, "#ffd95a");
        ctx.restore();
      }
    }
    // 13 SQL highlight rings
    if (layers.sql && cap(env, "sql") && env.highlights?.size) {
      let n = 0;
      for (const id of env.highlights) {
        if (n++ > 400) break;
        const p =
          env.keyPos(id.includes("/") ? id : "bembe/" + id) ||
          env.keyPos("structures/" + id) ||
          env.keyPos("nodes/" + id);
        if (!p || !env.visible(p.x, p.y, 40)) continue;
        const pu = 0.5 + 0.5 * Math.sin(t * 5 + p.x);
        ctx.strokeStyle = `rgba(90,230,255,${0.6 + 0.4 * pu})`;
        ctx.lineWidth = 1.5;
        ctx.setLineDash([3, 2]);
        ctx.lineDashOffset = -t * 10;
        ctx.beginPath();
        ctx.ellipse(p.x, p.y - 4, 10 + pu * 2, 12 + pu * 2, 0, 0, TAU);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = "#5ae6ff";
        ctx.beginPath();
        ctx.moveTo(p.x, p.y - 22 - pu * 2);
        ctx.lineTo(p.x - 3, p.y - 27 - pu * 2);
        ctx.lineTo(p.x + 3, p.y - 27 - pu * 2);
        ctx.fill();
      }
    }
    // 9 branches: merge diff rings
    const br = env.data?.branches;
    if (layers.branches && cap(env, "branches") && br?.diff) {
      const rings = [
        ["added", "#7fe08a"],
        ["changed", "#ffd95a"],
        ["removed", "#ff6a6a"],
        ["conflicts", "#ff40d0"],
      ];
      for (const [k, col] of rings)
        for (const key of (br.diff[k] || []).slice(0, 200)) {
          const kk = typeof key === "object" ? key.key : key;
          const p = env.keyPos(kk);
          if (!p || !env.visible(p.x, p.y, 30)) continue;
          ctx.strokeStyle = col;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.ellipse(p.x, p.y - 4, 9 + Math.sin(t * 4) * 1, 11, 0, 0, TAU);
          ctx.stroke();
          if (k === "conflicts") {
            ctx.fillStyle = col;
            ctx.fillRect(p.x - 1, p.y - 22, 2, 5);
            ctx.fillRect(p.x - 1, p.y - 15, 2, 2);
          }
        }
    }
    // 10 journal: sparks at keys of freshly seen changes
    if (layers.journal && cap(env, "journal")) {
      L.journalFlash = L.journalFlash.filter((f) => now - f.t < 1.2);
      for (const f of L.journalFlash) {
        const p = env.keyPos(f.key);
        if (!p || !env.visible(p.x, p.y, 20)) continue;
        const a = 1 - (now - f.t) / 1.2;
        ctx.strokeStyle = `rgba(190,230,255,${a})`;
        ctx.lineWidth = 1;
        ctx.strokeRect(
          Math.round(p.x) - 6 - (1 - a) * 4,
          Math.round(p.y) - 14 - (1 - a) * 4,
          12 + (1 - a) * 8,
          14 + (1 - a) * 8,
        );
      }
    }
    // 3 receipts + 4 refusals anchors in world: scorched ring under the act
    // 14 language is drawn in screen pass
  }

  function ptOf(env, v) {
    if (v == null) return null;
    if (typeof v === "object") return { x: (v.x + 0.5) * TILE, y: (v.y + 0.5) * TILE - 6 };
    const p = env.keyPos(String(v)) || env.tribeKeyPos(String(v));
    return p ? { x: p.x, y: p.y - (p.top ?? 6) } : null;
  }

  // ----------------------------------------------------------------------------------------------- screen-space pass
  function drawScreen(ctx, env) {
    const { layers, view, t, now } = env;
    const W = env.view_.w,
      H = env.view_.h;
    if (!view) return;
    const hud = Object.assign({ left: 10, right: 10, top: 10, bottom: 10 }, env.data?.hud || {});
    const data = env.data || {};
    const tick = view.docs?.world?.now?.tick ?? 0;
    const F = { x0: hud.left, y0: hud.top, x1: W - hud.right, y1: H - hud.bottom },
      Fw = F.x1 - F.x0,
      Fh = F.y1 - F.y0;
    const compact = Fw < 600 || Fh < 400; // narrow/short free rect: widgets collapse into one strip
    const col1 = F.y0 + 4 + (layers.integrity && cap(env, "integrity") ? 46 : 0),
      legH = 8 + Object.keys(REL).length * 12;
    const brY = col1 + (layers.graph && cap(env, "graph") ? legH + 6 : 0);
    const tickTop = layers.journal && cap(env, "journal") ? F.y1 - 20 : F.y1;
    ctx.save();
    ctx.beginPath();
    ctx.rect(F.x0, F.y0, Fw, Fh);
    ctx.clip(); // nothing is ever drawn under DOM chrome
    // 9 branches: dream tint + watermark + tree
    const br = data.branches;
    if (layers.branches && cap(env, "branches") && br) {
      const dream = (br.current != null && br.current !== (br.list?.[0]?.id ?? 1)) || br.dream;
      if (dream) {
        ctx.save();
        ctx.globalCompositeOperation = "soft-light";
        ctx.fillStyle = "rgba(140,90,255,.5)";
        ctx.fillRect(0, 0, W, H);
        ctx.restore();
        const g = ctx.createRadialGradient(
          W / 2,
          H / 2,
          Math.min(W, H) * 0.3,
          W / 2,
          H / 2,
          Math.max(W, H) * 0.75,
        );
        g.addColorStop(0, "rgba(120,80,220,0)");
        g.addColorStop(1, "rgba(60,20,120,.55)");
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, W, H);
        const cur = (br.list || []).find((b) => b.id === br.current);
        const label =
          "DREAM " +
          (cur?.label ? String(cur.label) : "BRANCH " + br.current) +
          (cur ? " FROM HEAD " + cur.base : "");
        ctx.globalAlpha = 0.16;
        for (let y = 40; y < H; y += 120)
          for (let x = -((y / 120) % 2) * 140; x < W; x += 340)
            drawText(ctx, label.toUpperCase(), x, y, "#fff", 3);
        ctx.globalAlpha = 1;
        if (!env.reduced) {
          ctx.fillStyle = "rgba(255,255,255,.04)";
          for (let y = (t * 20) % 8; y < H; y += 8) ctx.fillRect(0, y, W, 1);
        }
      }
      const list = br.list || [];
      if (
        (list.length > 1 || dream) &&
        !compact &&
        brY + 14 + Math.min(8, list.length) * 14 < F.y1 - 70
      ) {
        // branch tree widget (top-right column)
        const bw = 150,
          bh = 14 + Math.min(8, list.length) * 14;
        const x = F.x1 - bw - 4,
          y = brY;
        panel(ctx, x, y, bw, bh, "#a78bfa");
        drawText(ctx, "BRANCHES", x + 6, y + 4, "#d9ccff", SC);
        svcTag(ctx, env, "branches", x + bw - 30, y + 4);
        list.slice(0, 8).forEach((b, i) => {
          const yy = y + 18 + i * 14;
          ctx.fillStyle = b.id === br.current ? "#ffd95a" : "#8a7fc0";
          ctx.fillRect(x + 8, yy + 3, 6, 6);
          if (i) {
            ctx.fillRect(x + 10, yy - 8, 2, 8);
          }
          drawText(
            ctx,
            trunc(`#${b.id} H${b.head}${b.label ? " " + b.label : ""}`, 17),
            x + 20,
            yy,
            b.id === br.current ? "#fff" : "#b9b0e0",
            SC,
          );
        });
      }
    }
    // 1 records
    if (layers.records && cap(env, "records")) {
      const keys = [];
      if (env.selected) keys.push(env.selected);
      if (env.hover && env.hover !== env.selected) keys.push(env.hover);
      for (const key of keys) recordCard(ctx, env, key, key === env.selected, F);
    }
    // 2 transactions: head counter + pulse ring
    if (layers.transactions && cap(env, "transactions")) {
      const head = data.commit?.head ?? view.head;
      if (head != null && head !== L.lastHead) {
        if (L.lastHead != null) L.pulseT = now;
        L.lastHead = head;
      }
      const cx = compact ? F.x0 + 14 : F.x0 + 26,
        cy = compact ? F.y0 + 13 : tickTop - 30;
      const age = now - L.pulseT;
      if (!env.reduced || age < 0.5) {
        if (age < 1.4) {
          ctx.strokeStyle = `rgba(110,230,200,${0.7 * (1 - age / 1.4)})`;
          ctx.lineWidth = 2;
          ctx.beginPath();
          ctx.arc(cx, cy, 8 + age * 30, 0, TAU);
          ctx.stroke();
        }
        if (age < 1.8 && env.worldCenter) {
          const q = age / 1.8;
          ctx.strokeStyle = `rgba(110,230,200,${0.22 * (1 - q)})`;
          ctx.lineWidth = 3;
          ctx.beginPath();
          ctx.ellipse(
            env.worldCenter.x,
            env.worldCenter.y,
            40 + q * Math.max(W, H) * 0.7,
            (40 + q * Math.max(W, H) * 0.7) * 0.6,
            0,
            0,
            TAU,
          );
          ctx.stroke();
        }
      }
      ctx.save();
      if (compact) ctx.globalAlpha = 0;
      ctx.fillStyle = "#0c0a18";
      ctx.fillRect(cx - 12, cy - 12, 24, 24);
      ctx.fillStyle = age < 0.3 ? "#fff" : "#3fbfa8";
      ctx.fillRect(cx - 10, cy - 10, 20, 20);
      ctx.fillStyle = "#0c2a28";
      ctx.fillRect(cx - 8, cy - 8, 16, 16);
      ctx.fillStyle = age < 0.4 ? "#fff" : "#6ee6c8";
      ctx.fillRect(cx - 4, cy - 4, 8, 8);
      const items = data.commit?.items ?? data.stats?.items;
      drawText(ctx, "HEAD " + head, cx + 18, cy - 11, "#bff6e8", SC, "#08201c");
      drawText(
        ctx,
        (items != null ? items + " ITEMS" : "") +
          (data.commit?.ms != null ? " " + Number(data.commit.ms).toFixed(1) + "MS" : ""),
        cx + 18,
        cy + 2,
        "#6ee6c8",
        SC,
        "#08201c",
      );
      svcTag(ctx, env, "transactions", cx + 18, cy + 14);
      ctx.restore();
    }
    // 3 receipts
    if (layers.receipts && cap(env, "receipts")) {
      const arr = data.receipts || [];
      let slot = 0;
      for (let i = arr.length - 1; i >= 0 && slot < 6; i--) {
        const r = arr[i];
        const t0 = first("rc" + (r.request_id || i) + r.head + (r.replayed ? "r" : ""), now),
          age = now - t0;
        if (age > 7) continue;
        const p =
          r.x != null
            ? env.toScreen((r.x + 0.5) * TILE, (r.y + 0.5) * TILE)
            : { x: W / 2, y: H / 2 };
        const f = clamp(Math.min(age / 0.2, (7 - age) / 1.2), 0, 1);
        ctx.globalAlpha = f;
        const col = r.replayed ? "#ffc65a" : r.ok === false ? "#ff7a7a" : "#7fe0a0";
        const str1 =
          (r.kind ? String(r.kind) : "ACT").toUpperCase() + (r.replayed ? " REPLAY" : "");
        const str2 = "R" + String(r.request_id || "").slice(0, 6) + " H" + (r.head ?? "");
        const w = Math.max(textWidth(str1, SC), textWidth(str2, SC)) + 12,
          x = clamp(Math.round(p.x - w / 2), F.x0 + 2, Math.max(F.x0 + 2, F.x1 - w - 14)),
          y = clamp(
            Math.round(p.y - 54 - slot * 36 - age * 3),
            F.y0 + 2,
            Math.max(F.y0 + 2, F.y1 - 70),
          );
        panel(ctx, x, y, w, 28, col);
        drawText(ctx, str1, x + 6, y + 4, col, SC);
        drawText(ctx, str2, x + 6, y + 15, "#d9e6ff", SC);
        ctx.fillStyle = col;
        ctx.fillRect(Math.round(p.x) - 1, y + 28 + 2, 2, 8);
        if (r.replayed) {
          ctx.strokeStyle = col;
          ctx.lineWidth = 2;
          ctx.beginPath();
          ctx.arc(x + w + 8, y + 14, 5, 0.5, 5.2);
          ctx.stroke();
          ctx.fillStyle = col;
          ctx.fillRect(x + w + 6, y + 6, 6, 2);
        }
        ctx.globalAlpha = 1;
        slot++;
      }
      svcTag(ctx, env, "receipts", F.x0 + 2, F.y0 + 2);
    }
    // 4 schema / permission refusals
    if (layers.schema && cap(env, "schema")) {
      const arr = data.refusals || [];
      let flash = 0;
      arr.forEach((r, i) => {
        const t0 = first("rf" + i + JSON.stringify(r), now),
          age = now - t0;
        if (age > 4.5) return;
        const f = clamp(Math.min(age / 0.1, (4.5 - age) / 1), 0, 1);
        flash = Math.max(flash, clamp(1 - age / 0.5, 0, 1));
        const perm = r.code === "permission";
        const p =
          r.x != null
            ? env.toScreen((r.x + 0.5) * TILE, (r.y + 0.5) * TILE)
            : { x: W / 2, y: 90 + i * 40 };
        const col = perm ? "#ffb347" : "#ff5a5a";
        const shake = env.reduced ? 0 : Math.sin(age * 60) * (age < 0.4 ? 3 : 0);
        ctx.globalAlpha = f;
        const label =
          String(r.code || "refused").toUpperCase() + (r.item != null ? " ITEM " + r.item : "");
        const w = textWidth(label, SC) + 34,
          x = clamp(Math.round(p.x - w / 2 + shake), F.x0 + 2, Math.max(F.x0 + 2, F.x1 - w - 2)),
          y = clamp(Math.round(p.y - 40), F.y0 + 2, Math.max(F.y0 + 2, F.y1 - 30));
        panel(ctx, x, y, w, 24, col);
        ctx.fillStyle = col;
        ctx.fillRect(x + 2, y + 2, 22, 20);
        if (perm) lock(ctx, x + 5, y + 4, "#2a1a05");
        else {
          ctx.strokeStyle = "#2a0808";
          ctx.lineWidth = 3;
          ctx.beginPath();
          ctx.moveTo(x + 7, y + 7);
          ctx.lineTo(x + 19, y + 17);
          ctx.moveTo(x + 19, y + 7);
          ctx.lineTo(x + 7, y + 17);
          ctx.stroke();
        }
        drawText(ctx, label, x + 30, y + 3, col, SC);
        if (r.text) drawText(ctx, trunc(String(r.text), 28), x + 30, y + 13, "#ffd6d6", 1);
        ctx.globalAlpha = 1;
      });
      if (flash > 0) {
        const g = ctx.createRadialGradient(
          W / 2,
          H / 2,
          Math.min(W, H) * 0.35,
          W / 2,
          H / 2,
          Math.max(W, H) * 0.7,
        );
        g.addColorStop(0, "rgba(255,40,40,0)");
        g.addColorStop(1, `rgba(255,40,40,${0.5 * flash})`);
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, W, H);
      }
    }
    // 6 ledger numbers
    if (layers.ledger && cap(env, "ledger")) {
      const per = {};
      for (const [k, v] of Object.entries(view.cells || {})) {
        const [kind, tr] = k.split(":");
        (per[tr || "_"] ||= []).push([kind, v]);
      }
      for (const [tr, rows] of Object.entries(per)) {
        let anchor = null;
        if (tr === "_") {
          const sh = Object.entries(view.docs?.structures || {}).find(
            ([, s]) => s.kind === "shrine",
          );
          if (sh) anchor = env.keyPos("structures/" + sh[0]);
        } else {
          const g = Object.entries(view.docs?.structures || {}).find(
            ([, s]) => s.kind === "granary" && s.tribe === tr,
          );
          anchor = g ? env.keyPos("structures/" + g[0]) : env.tribeKeyPos("tribes/" + tr);
        }
        if (!anchor) continue;
        const sp = env.toScreen(anchor.x, anchor.y);
        if (sp.x < -100 || sp.y < -100 || sp.x > W + 100 || sp.y > H + 100) continue;
        const w = 104,
          h = 8 + rows.length * 12;
        const x = clamp(Math.round(sp.x - w / 2), F.x0 + 2, Math.max(F.x0 + 2, F.x1 - w - 2)),
          y = clamp(Math.round(sp.y + 6), F.y0 + 2, Math.max(F.y0 + 2, F.y1 - h - 2));
        ctx.globalAlpha = 0.95;
        panel(ctx, x, y, w, h, "#e0b84a");
        if (tr !== "_")
          drawText(
            ctx,
            trunc(view.docs?.tribes?.[tr]?.name || tr, 6),
            x + w - 4 - textWidth(trunc(view.docs?.tribes?.[tr]?.name || tr, 6), 1),
            y + 2,
            "#aa9050",
            1,
          );
        rows.forEach(([kind, v], i) => {
          const yy = y + 5 + i * 12;
          ctx.fillStyle = CELLCOL[kind] || "#ddd";
          ctx.fillRect(x + 5, yy + 1, 6, 6);
          drawText(ctx, kind, x + 15, yy, "#cfc6a8", SC);
          const s = String(v);
          drawText(ctx, s, x + w - 5 - textWidth(s, SC), yy, "#fff", SC);
        });
        ctx.globalAlpha = 1;
      }
      svcTag(ctx, env, "ledger", F.x0 + 2, F.y0 + 2);
    }
    // 14 language: word glyph clouds over tribe centres
    if (layers.language && cap(env, "language")) {
      const words = Object.entries(view.docs?.words || {});
      const byTribe = {};
      for (const [c, w] of words) {
        const m = view.docs?.bembe?.[w.by];
        const tr = m?.tribe || "_";
        (byTribe[tr] ||= []).push([c, w]);
      }
      for (const [tr, ws] of Object.entries(byTribe)) {
        const cen = tr === "_" ? null : env.tribeKeyPos("tribes/" + tr);
        if (!cen) continue;
        const sp = env.toScreen(cen.x, cen.y - 30);
        if (sp.x < -150 || sp.y < -150 || sp.x > W + 150 || sp.y > H + 150) continue;
        ws.sort((a, b) => b[1].uses - a[1].uses);
        const top = ws.slice(0, 7);
        top.forEach(([concept, w], i) => {
          const ang = t * 0.25 + (i / top.length) * TAU,
            rx = 70 + (i % 2) * 18,
            ry = 26 + (i % 3) * 6;
          const x = sp.x + Math.cos(ang) * rx,
            y = sp.y + Math.sin(ang) * ry - Math.abs(Math.sin(ang)) * 4;
          const fid = (w.fidelity ?? 50) / 100,
            sz = 1 + Math.min(1.5, (w.uses || 0) / 14),
            syl = String(w.form || "")
              .split(/[-\s]+/)
              .filter(Boolean);
          const col = fid > 0.6 ? "#ffe9a0" : fid > 0.3 ? "#cfd8ff" : "#9aa0c0";
          const jit = env.reduced ? 0 : (1 - fid) * (Math.sin(t * 40 + i * 9) > 0.8 ? 2 : 0);
          ctx.globalAlpha = 0.55 + 0.4 * fid;
          const gw = syl.length * 6 * 2;
          const bx = Math.round(x - gw / 2 + jit);
          ctx.fillStyle = "rgba(20,16,40,.55)";
          ctx.fillRect(bx - 3, Math.round(y) - 3, gw + 5, 22);
          syl.forEach((s, k) => ctx.drawImage(getRune(s, col), bx + k * 12, Math.round(y), 10, 14));
          drawText(ctx, trunc(concept, 8), bx, Math.round(y) + 16, "#8a86a8", 1);
          ctx.globalAlpha = 1;
        });
        drawText(
          ctx,
          "WORDS " + ws.length,
          Math.round(sp.x - 20),
          Math.round(sp.y + 34),
          "#ffe9a0",
          SC,
          "#1a1230",
        );
      }
    }
    // 8 snapshots timeline (pins)
    const pins = data.pins || data.stats?.pins || [];
    if (layers.snapshots && cap(env, "snapshots") && pins.length && !compact) {
      const tw = Math.max(100, Math.min(520, Fw - 480)),
        x0 = Math.round(F.x0 + Fw / 2 - tw / 2),
        y0 = tickTop - 22;
      const heads = pins.map((p) => Number(p.head)),
        head = Number(view.head ?? Math.max(...heads)),
        lo = Math.min(...heads, head - 1),
        hi = Math.max(...heads, head);
      ctx.fillStyle = "rgba(12,10,24,.7)";
      ctx.fillRect(x0 - 10, y0 - 26, tw + 20, 44);
      ctx.fillStyle = "#6a6aa0";
      ctx.fillRect(x0, y0 + 8, tw, 2);
      const hx = x0 + (tw * (head - lo)) / (hi - lo || 1);
      ctx.fillStyle = "#fff";
      ctx.fillRect(Math.round(hx) - 1, y0 + 3, 3, 12);
      pins.slice(-14).forEach((p, i) => {
        const px = Math.round(x0 + (tw * (Number(p.head) - lo)) / (hi - lo || 1));
        const bob = env.reduced ? 0 : Math.sin(t * 2 + i) * 1.5;
        const gy = y0 - 6 + bob;
        ctx.fillStyle = "#2a2050";
        ctx.fillRect(px - 5, gy - 8, 10, 14);
        ctx.fillStyle = "#7be8ff";
        ctx.fillRect(px - 4, gy - 7, 8, 12);
        ctx.fillStyle = "#d8fbff";
        ctx.fillRect(px - 4, gy - 7, 3, 7);
        ctx.fillStyle = "#3bb7e0";
        ctx.fillRect(px + 1, gy - 3, 3, 8);
        if (Math.sin(t * 4 + i * 3) > 0.9) {
          ctx.fillStyle = "#fff";
          ctx.fillRect(px + 3, gy - 9, 2, 2);
        }
        drawText(ctx, "H" + p.head, px - 8, y0 + 12, "#bfefff", 1);
      });
      drawText(ctx, "SNAPSHOTS " + pins.length, x0, y0 - 24, "#9ae8ff", SC);
      svcTag(ctx, env, "snapshots", x0 + 150, y0 - 24);
    }
    // 11 integrity
    if (layers.integrity && cap(env, "integrity")) {
      const ok = data.integrity ? data.integrity.ok !== false : true;
      const hash = String(view.hash ?? data.stats?.hash ?? "");
      if (!ok && L.intOk) {
        L.intT = now;
        env.requestGlitch?.(1, 1.6);
      }
      if (ok && !L.intOk) {
        L.intRestoreT = now;
      }
      L.intOk = ok;
      if (data.integrity?.restored && L.intRestoreT < 0) L.intRestoreT = now;
      const bx = F.x1 - 122,
        by = F.y0 + 4,
        shake = !ok && !env.reduced ? (Math.sin(t * 50) > 0 ? 2 : -2) : 0;
      const restoreAge = now - L.intRestoreT,
        healed = restoreAge < 1.4 && ok;
      ctx.save();
      if (compact) ctx.globalAlpha = 0;
      panel(ctx, bx + shake, by, 118, 40, ok ? (healed ? "#7fffa0" : "#6ac0ff") : "#ff5a5a");
      drawText(
        ctx,
        ok ? (healed ? "RESTORED" : "INTEGRITY") : "TAMPERED",
        bx + 6 + shake,
        by + 4,
        ok ? "#cfeaff" : "#ff9a9a",
        SC,
      );
      const scr =
        !ok && !env.reduced
          ? hash
              .split("")
              .sort(() => Math.sin(t * 9) - 0.5)
              .join("")
          : hash;
      ident(
        ctx,
        bx + 6 + shake,
        by + 16,
        scr || "0",
        4,
        ok ? (healed ? "#9fffb0" : "#8fd0ff") : "#ff6a6a",
      );
      drawText(ctx, trunc(scr, 9), bx + 32 + shake, by + 20, ok ? "#8fb0d0" : "#ff8a8a", SC);
      svcTag(ctx, env, "integrity", bx + 64 + shake, by + 30 - 0);
      ctx.restore();
      if (!ok) {
        ctx.fillStyle = "rgba(255,40,70,.12)";
        ctx.fillRect(0, 0, W, H);
        if (!env.reduced)
          for (let i = 0; i < 7; i++) {
            const y = hash01(i, Math.floor(now * 14), 3) * H;
            ctx.fillStyle = i % 2 ? "rgba(0,255,220,.25)" : "rgba(255,40,100,.25)";
            ctx.fillRect(0, y, W, 2 + hash01(i, 2, 2) * 8);
          }
        drawText(
          ctx,
          compact ? "TAMPERED" : "TAMPERED IMAGE REFUSED",
          Math.round(
            F.x0 + Fw / 2 - textWidth(compact ? "TAMPERED" : "TAMPERED IMAGE REFUSED", SC) / 2,
          ),
          F.y0 + (compact ? 32 : 52),
          "#ff6a6a",
          SC,
          "#200",
        );
      }
      if (healed) {
        ctx.fillStyle = `rgba(120,255,160,${0.18 * (1 - restoreAge / 1.4)})`;
        ctx.fillRect(0, 0, W, H);
      }
    }
    // 10 journal ticker
    if (layers.journal && cap(env, "journal")) {
      const ch = data.changes || [];
      for (const c of ch.slice(-6)) {
        if (c.head > L.lastChangeHead) {
          for (const k of (c.keys || []).slice(0, 12)) L.journalFlash.push({ key: k, t: now });
          L.lastChangeHead = c.head;
        }
      }
      ctx.save();
      if (compact) ctx.globalAlpha = 0;
      const th = 20,
        ty = F.y1 - th;
      ctx.fillStyle = "rgba(12,10,24,.82)";
      ctx.fillRect(F.x0, ty, Fw, th);
      ctx.save();
      ctx.beginPath();
      ctx.rect(F.x0 + 70, ty, Fw - 70, th);
      ctx.clip();
      let x = F.x1 - 8;
      for (let i = ch.length - 1; i >= 0 && x > F.x0 + 78; i--) {
        const c = ch[i];
        const col = c.actor === "god" ? "#ffd95a" : c.actor === "genesis" ? "#c9a0ff" : "#7fe0d0";
        const s = `H${c.head} ${c.actor} ${c.count ?? (c.keys || []).length}K`;
        const w = textWidth(s, SC);
        x -= w + 18;
        ctx.fillStyle = col;
        ctx.fillRect(x - 8, ty + 6, 5, 8);
        drawText(ctx, s, x, ty + 5, i === ch.length - 1 ? "#fff" : col, SC);
      }
      ctx.restore();
      drawText(ctx, "JOURNAL", F.x0 + 4, ty + 5, "#7fe0d0", SC);
      svcTag(ctx, env, "journal", F.x0 + 4, ty - 8);
      ctx.restore();
    }
    // 13 SQL readout
    if (layers.sql && cap(env, "sql") && (data.sql?.text || env.highlights?.size) && !compact) {
      const q = data.sql || {};
      const s1 = trunc(q.text || "SELECT", Math.max(12, Math.min(40, Math.floor((Fw - 340) / 8))));
      const s2 =
        `${env.highlights?.size ?? q.rows ?? 0} ROWS` +
        (q.scanned != null ? ` SCANNED ${q.scanned}` : "");
      const w = Math.max(textWidth(s1, SC), textWidth(s2, SC)) + 12,
        x = Math.round(F.x0 + Fw / 2 - w / 2),
        y = F.y0 + 4;
      panel(ctx, x, y, w, 28, "#5ae6ff");
      drawText(ctx, s1, x + 6, y + 4, "#cdf8ff", SC);
      drawText(ctx, s2, x + 6, y + 15, "#5ae6ff", SC);
    }
    // 5 graph legend
    if (layers.graph && cap(env, "graph") && !compact) {
      const lx = F.x1 - 94,
        ly = col1;
      panel(ctx, lx, ly, 90, 8 + Object.keys(REL).length * 12, "#8a86c0");
      Object.entries(REL).forEach(([k, r], i) => {
        const y = ly + 8 + i * 12;
        ctx.strokeStyle = r.col;
        ctx.lineWidth = 2;
        ctx.setLineDash(r.dash.map((d) => d * 1.5));
        ctx.beginPath();
        ctx.moveTo(lx + 6, y + 4);
        ctx.lineTo(lx + 30, y + 4);
        ctx.stroke();
        ctx.setLineDash([]);
        drawText(ctx, k, lx + 36, y, "#d9d6f0", SC);
      });
    }
    // 12 authority legend
    if (layers.authority && cap(env, "authority") && (view.mandates || []).length && !compact) {
      const ms = view.mandates.slice(0, 5);
      const ax = F.x0 + 4,
        ay = F.y0 + 4;
      panel(ctx, ax, ay, 150, 18 + ms.length * 12, "#ffd95a");
      drawText(ctx, "MANDATES", ax + 6, ay + 4, "#ffd95a", SC);
      ms.forEach((m, i) => {
        const rem = Number(m.expires) - tick;
        drawText(
          ctx,
          trunc(`${m.holder} ${m.power}`, 14) + " " + Math.max(0, rem),
          ax + 6,
          ay + 18 + i * 12,
          rem < 20 ? "#ff9a6a" : "#fff1c0",
          SC,
        );
      });
    }
    if (compact) strip(ctx, env, F, Fw, data, view, tick, layers);
    ctx.restore();
  }

  // one compact line for narrow/short free rects: only enabled layers with real data, dropped from the right when out of room
  function strip(ctx, env, F, Fw, data, view, tick, layers) {
    const items = [];
    const on = (n) => layers[n] && cap(env, n);
    if (on("transactions")) {
      const h = data.commit?.head ?? view.head;
      if (h != null)
        items.push([
          "H" + h + (data.commit?.items != null ? " " + data.commit.items + "I" : ""),
          "#bff6e8",
        ]);
    }
    if (on("integrity")) {
      const ok = data.integrity ? data.integrity.ok !== false : true;
      items.push([
        ok ? "HASH " + trunc(String(view.hash ?? ""), 6) : "TAMPER",
        ok ? "#8fd0ff" : "#ff6a6a",
      ]);
    }
    if (on("branches") && data.branches) {
      const d =
        data.branches.dream ||
        (data.branches.current != null &&
          data.branches.current !== (data.branches.list?.[0]?.id ?? 1));
      items.push([
        "B" + (data.branches.current ?? 1) + (d ? " DREAM" : ""),
        d ? "#d9ccff" : "#a78bfa",
      ]);
    }
    if (on("journal") && (data.changes || []).length) {
      const c = data.changes[data.changes.length - 1];
      items.push(["J " + c.actor + " H" + c.head, "#7fe0d0"]);
    }
    if (on("authority") && (view.mandates || []).length)
      items.push(["M" + view.mandates.length, "#ffd95a"]);
    if (on("snapshots") && (data.pins || []).length)
      items.push(["S" + data.pins.length, "#9ae8ff"]);
    if (on("sql") && env.highlights?.size) items.push(["SQL " + env.highlights.size, "#5ae6ff"]);
    if (!items.length) return;
    const y = F.y0 + 4,
      h = FONT_H + 8;
    ctx.fillStyle = "rgba(12,10,24,.86)";
    ctx.fillRect(F.x0 + 2, y, Fw - 4, h);
    let x = F.x0 + 28;
    const lim = F.x0 + Fw - 6;
    for (const [txt, col] of items) {
      const w = textWidth(txt, SC);
      if (x + w > lim) break;
      ctx.fillStyle = col;
      ctx.fillRect(x - 6, y + 5, 3, FONT_H - 2);
      drawText(ctx, txt, x, y + 4, col, SC);
      x += w + 14;
    }
    if (on("graph")) {
      let gx = F.x0 + Fw - 4 - Object.keys(REL).length * 8;
      if (gx > x)
        for (const r of Object.values(REL)) {
          ctx.fillStyle = r.col;
          ctx.fillRect(gx, y + 7, 6, 2);
          gx += 8;
        }
    }
  }

  function recordCard(ctx, env, key, pinned, F) {
    const hit = docFor(env, key);
    if (!hit) return;
    const [col, id, doc] = hit;
    const rows = [];
    const add = (k, v, path) => {
      if (v && typeof v === "object" && !Array.isArray(v)) {
        for (const [kk, vv] of Object.entries(v).slice(0, 6)) add(kk, vv, path + "." + k);
        return;
      }
      rows.push([
        path ? path.slice(1).slice(0, 3) + "." + k : k,
        Array.isArray(v) ? v.slice(0, 3).join(",") : v,
      ]);
    };
    for (const [k, v] of Object.entries(doc)) add(k, v, "");
    const shown = rows.slice(0, Math.max(4, Math.min(20, Math.floor((F.y1 - F.y0 - 40) / 12))));
    const lineH = 12,
      w = 188,
      h = 24 + shown.length * lineH;
    const a = env.keyPos(key);
    if (!a) return;
    const sp = env.toScreen(a.x, a.y - (a.top ?? 8));
    let x = Math.round(sp.x + 22),
      y = Math.round(sp.y - h / 2);
    if (x + w > F.x1 - 8) x = Math.round(sp.x - 22 - w);
    x = clamp(x, F.x0 + 4, Math.max(F.x0 + 4, F.x1 - w - 4));
    y = clamp(y, F.y0 + 4, Math.max(F.y0 + 4, F.y1 - h - 4));
    const accent =
      col === "bembe"
        ? "#ffe58a"
        : col === "structures"
          ? "#ffa05a"
          : col === "tribes"
            ? "#8fd0ff"
            : "#9ae8a0";
    ctx.globalAlpha = pinned ? 1 : 0.94;
    panel(ctx, x, y, w, h, accent);
    ctx.fillStyle = accent;
    ctx.fillRect(x, y, w, 15);
    drawText(ctx, trunc(`${col}/${id}`, 22), x + 5, y + 3, "#241a08", SC);
    if (env.view?.head != null)
      drawText(
        ctx,
        "H" + env.view.head,
        x + w - 5 - textWidth("H" + env.view.head, 1),
        y + 5,
        "#5a4a20",
        1,
      );
    shown.forEach(([k, v], i) => {
      const yy = y + 19 + i * lineH;
      const num = typeof v === "number";
      if (num && /^(hunger|energy|joy|clean|social|fear|fidelity|progress)$/.test(k)) {
        ctx.fillStyle = "rgba(255,255,255,.1)";
        ctx.fillRect(x + 62, yy - 1, 70, 8);
        ctx.fillStyle = k === "fear" || k === "hunger" ? "#ff7a6a" : "#7fe0a0";
        ctx.fillRect(x + 62, yy - 1, Math.round(70 * clamp(v / 100, 0, 1)), 8);
      } else if (num && k === "faith") {
        ctx.fillStyle = "rgba(255,255,255,.1)";
        ctx.fillRect(x + 62, yy - 1, 70, 8);
        ctx.fillStyle = v >= 0 ? "#ffe08a" : "#a090ff";
        const wv = Math.round(35 * clamp(Math.abs(v) / 100, 0, 1));
        ctx.fillRect(v >= 0 ? x + 97 : x + 97 - wv, yy - 1, wv, 8);
      }
      drawText(ctx, trunc(k, 6), x + 5, yy, "#9a96c0", SC);
      const s = trunc(String(v), 11);
      drawText(
        ctx,
        s,
        x + w - 5 - textWidth(s, SC),
        yy,
        typeof v === "boolean" ? (v ? "#7fe0a0" : "#ff8a8a") : "#fff",
        SC,
      );
    });
    ctx.globalAlpha = 1;
    ctx.strokeStyle = accent;
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 2]);
    ctx.beginPath();
    ctx.moveTo(sp.x, sp.y);
    ctx.lineTo(x < sp.x ? x + w : x, clamp(sp.y, y + 4, y + h - 4));
    ctx.stroke();
    ctx.setLineDash([]);
  }
  return { drawWorld, drawScreen, state: L };
}
