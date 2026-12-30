// Home: draw sun rays for the hero illustration.
(() => {
  const g = document.getElementById("h-rays");
  if (!g) return;
  const cx = 400,
    cy = 210,
    ns = "http://www.w3.org/2000/svg";
  for (let i = 0; i < 36; i++) {
    const a = (i / 36) * Math.PI * 2,
      r1 = 110,
      r2 = i % 3 === 0 ? 130 : 120;
    const l = document.createElementNS(ns, "line");
    l.setAttribute("x1", cx + Math.cos(a) * r1);
    l.setAttribute("y1", cy + Math.sin(a) * r1);
    l.setAttribute("x2", cx + Math.cos(a) * r2);
    l.setAttribute("y2", cy + Math.sin(a) * r2);
    g.appendChild(l);
  }
})();
