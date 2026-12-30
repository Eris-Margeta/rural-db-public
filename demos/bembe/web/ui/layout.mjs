// Layout zones (SPEC 8.4). Measures the DOM chrome, publishes CSS vars (--zt/--zr/--zb) that position the centre stack,
// dock and drawer, and exposes layoutZones() -> {top,bottom,left,right} css-px insets occupied by chrome (for the canvas HUD).
const box = (id) => {
  const e = document.getElementById(id);
  if (!e || e.hidden) return null;
  const b = e.getBoundingClientRect();
  return b.width > 0 && b.height > 0 ? b : null;
};
let last = { top: 0, bottom: 0, left: 0, right: 0 };
export const sheetMode = () => window.innerWidth <= 900;
export function layoutZones() {
  return { ...last };
}

export function measure() {
  const W = window.innerWidth,
    H = window.innerHeight,
    root = document.documentElement.style;
  const hud = box("hud"),
    drawer = box("drawer");
  const sheet = sheetMode(),
    pad = 12;
  const zt = hud ? Math.ceil(hud.bottom) + 8 : 76;
  const zr = drawer && !sheet ? Math.ceil(W - drawer.left) + 8 : pad;
  const dock = box("dock");
  let dockTop = H;
  if (dock)
    for (const c of document.getElementById("dock").children) {
      const b = c.getBoundingClientRect();
      if (b.width && b.height) dockTop = Math.min(dockTop, b.top);
    }
  let bottomEdge = dockTop < H ? dockTop : H - pad;
  if (drawer && sheet) bottomEdge = Math.min(bottomEdge, drawer.top);
  const zb = Math.ceil(H - bottomEdge) + 8;
  const set = (k, v) => {
    const s = v + "px";
    if (root.getPropertyValue(k) !== s) root.setProperty(k, s);
  };
  set("--zt", zt);
  set("--zr", zr);
  set("--zb", zb);
  // zones the renderer must keep clear: HUD + whatever the centre stack currently shows; dock/sheet; side drawer
  let top = hud ? hud.bottom : 0;
  const st = document.getElementById("stack");
  if (st)
    for (const c of st.children) {
      const b = c.hidden ? null : c.getBoundingClientRect();
      if (b && b.width && b.height) top = Math.max(top, Math.min(b.bottom, H));
    }
  const z = {
    top: Math.ceil(top),
    bottom: Math.ceil(H - bottomEdge),
    left: 0,
    right: drawer && !sheet ? Math.ceil(W - drawer.left) : 0,
  };
  const changed = z.top !== last.top || z.bottom !== last.bottom || z.right !== last.right;
  last = z;
  return changed;
}

export function mountLayout(onChange) {
  let raf = 0;
  const go = () => {
    raf = 0;
    if (measure()) onChange?.(layoutZones());
  };
  const sched = () => {
    if (!raf) raf = requestAnimationFrame(go);
  };
  window.addEventListener("resize", sched);
  window.addEventListener("orientationchange", sched);
  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(sched);
    for (const id of ["hud", "stack", "dock", "drawer", "chips", "powerbar"]) {
      const e = document.getElementById(id);
      if (e) ro.observe(e);
    }
  }
  measure();
  return { schedule: sched };
}
