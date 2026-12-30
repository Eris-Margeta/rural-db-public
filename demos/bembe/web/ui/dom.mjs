// Tiny DOM helpers (no framework). Text is always set via textContent => no HTML injection from world data.
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  add(el, kids);
  return el;
}
function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}
export function fill(el, ...kids) {
  el.replaceChildren();
  add(el, kids);
  return el;
}
/** Re-render `el` only when `sig` changed (keeps focus/scroll stable between ticks). */
export function renderIf(el, sig, fn) {
  if (el._sig === sig) return false;
  el._sig = sig;
  fn(el);
  return true;
}
export function table(cols, rows, cls = "") {
  return h(
    "table",
    { class: "tbl " + cls },
    h(
      "thead",
      null,
      h(
        "tr",
        null,
        cols.map((c) => h("th", null, c)),
      ),
    ),
    h(
      "tbody",
      null,
      rows.map((r) =>
        h(
          "tr",
          null,
          r.map((c) => h("td", null, c)),
        ),
      ),
    ),
  );
}
export function badge(state) {
  return h(
    "span",
    {
      class: "badge b-" + state,
      title:
        state === "real"
          ? "performed by the RURAL engine"
          : state === "service"
            ? "implemented by the demo's Zig service on top of RURAL"
            : "not available",
    },
    state,
  );
}
export function spark(points, color = "var(--leaf)") {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 120 28");
  svg.setAttribute("class", "spark");
  svg.setAttribute("aria-hidden", "true");
  const pl = document.createElementNS(NS, "polyline");
  pl.setAttribute("fill", "none");
  pl.setAttribute("stroke", color);
  pl.setAttribute("stroke-width", "1.6");
  pl.setAttribute("stroke-linejoin", "round");
  pl.setAttribute("points", points || "");
  svg.append(pl);
  return svg;
}
export const fmt = (n, d = 0) => (Number.isFinite(+n) ? (+n).toFixed(d) : "—");
export const el = (id) => document.getElementById(id);
