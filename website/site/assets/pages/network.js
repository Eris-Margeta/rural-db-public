// Network page: illustrative path-finding simulation on a toy graph. Not RURAL, not a protocol.
(() => {
  const svg = document.getElementById("sim-svg");
  if (!svg) return;
  const NS = "http://www.w3.org/2000/svg";
  const nodes = {
    phone: {
      x: 70,
      y: 100,
      label: "Phone",
      g: "M-7 -14h14a3 3 0 0 1 3 3v22a3 3 0 0 1-3 3h-14a3 3 0 0 1-3-3v-22a3 3 0 0 1 3-3zM-3 10h6",
    },
    laptop: { x: 140, y: 300, label: "Laptop", g: "M-14 -10h28v18h-28zM-19 12h38" },
    cellA: {
      x: 290,
      y: 160,
      label: "Cell A",
      g: "M0 -14a14 14 0 1 0 .01 0zM0 -7a7 7 0 1 0 .01 0z",
    },
    server: { x: 460, y: 290, label: "Server node", g: "M-9 -15h18v30h-18zM-5 -8h10M-5 -2h10" },
    solar: { x: 500, y: 90, label: "Solar node", g: "M-15 0l9 -12h18l-9 12zM0 0v12M-8 12h16" },
    cellB: {
      x: 650,
      y: 200,
      label: "Cell B",
      g: "M0 -14a14 14 0 1 0 .01 0zM0 -7a7 7 0 1 0 .01 0z",
    },
    peer: { x: 300, y: 335, label: "Offline-first peer", g: "M-14 -10h28v18h-28zM-19 12h38" },
  };
  const links = [
    ["phone", "laptop"],
    ["phone", "cellA"],
    ["laptop", "cellA"],
    ["laptop", "peer"],
    ["cellA", "server"],
    ["cellA", "solar"],
    ["solar", "server"],
    ["solar", "cellB"],
    ["server", "cellB"],
    ["server", "peer"],
  ].map(([a, b]) => ({
    a,
    b,
    key: a + "-" + b,
    name: nodes[a].label + " to " + nodes[b].label,
    cut: false,
  }));
  const off = new Set();
  const targets = ["server", "cellB", "peer", "solar"];

  const el = (n, attrs, parent) => {
    const e = document.createElementNS(NS, n);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    parent && parent.appendChild(e);
    return e;
  };
  const gLinks = el("g", {}, svg),
    gNodes = el("g", {}, svg);
  links.forEach((l) => {
    const A = nodes[l.a],
      B = nodes[l.b];
    const d = `M${A.x} ${A.y}L${B.x} ${B.y}`;
    l.vis = el("path", { d, class: "lk" }, gLinks);
    const hit = el("path", { d, class: "lk-hit" }, gLinks);
    hit.addEventListener("click", () => toggleLink(l));
  });
  for (const id in nodes) {
    const n = nodes[id];
    const g = el("g", { class: "nd", transform: `translate(${n.x} ${n.y})` }, gNodes);
    el("circle", { class: "bg", r: 34 }, g);
    el("path", { class: "gl", d: n.g }, g);
    const t = el("text", { y: 52 }, g);
    t.textContent = n.label;
    g.addEventListener("click", () => toggleNode(id));
    n.g_el = g;
  }

  // controls
  const sel = document.getElementById("sim-target");
  targets.forEach((t) => {
    const o = document.createElement("option");
    o.value = t;
    o.textContent = nodes[t].label;
    sel.appendChild(o);
  });
  sel.value = "cellB";
  const tn = document.getElementById("sim-nodes"),
    tl = document.getElementById("sim-links");
  const nodeBtns = {};
  Object.keys(nodes).forEach((id) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = nodes[id].label;
    b.setAttribute("aria-pressed", "false");
    b.setAttribute("aria-label", nodes[id].label + ", take offline");
    b.addEventListener("click", () => toggleNode(id));
    tn.appendChild(b);
    nodeBtns[id] = b;
  });
  links.forEach((l) => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = nodes[l.a].label + " – " + nodes[l.b].label;
    b.setAttribute("aria-pressed", "false");
    b.setAttribute("aria-label", l.name + ", cut link");
    b.addEventListener("click", () => toggleLink(l));
    tl.appendChild(b);
    l.btn = b;
  });

  function toggleNode(id) {
    off.has(id) ? off.delete(id) : off.add(id);
    render();
  }
  function toggleLink(l) {
    l.cut = !l.cut;
    render();
  }
  document.getElementById("sim-reset").addEventListener("click", () => {
    off.clear();
    links.forEach((l) => (l.cut = false));
    render();
  });
  document.getElementById("sim-rand").addEventListener("click", () => {
    const live = links.filter((l) => !l.cut);
    if (!live.length) return;
    toggleLink(live[Math.floor(Math.random() * live.length)]);
  });
  sel.addEventListener("change", render);

  const alive = (l) => !l.cut && !off.has(l.a) && !off.has(l.b);
  function bfs(from) {
    const prev = { [from]: null },
      q = [from];
    while (q.length) {
      const u = q.shift();
      links.filter(alive).forEach((l) => {
        const v = l.a === u ? l.b : l.b === u ? l.a : null;
        if (v && !(v in prev)) {
          prev[v] = u;
          q.push(v);
        }
      });
    }
    return prev;
  }

  function render() {
    const prev = off.has("phone") ? { phone: null } : bfs("phone");
    const to = sel.value;
    const status = document.getElementById("sim-status");
    links.forEach((l) => {
      l.vis.classList.toggle("cut", !alive(l));
      l.vis.classList.remove("route");
      l.btn.setAttribute("aria-pressed", String(l.cut));
    });
    let route = null;
    if (!off.has(to) && to in prev) {
      route = [to];
      while (prev[route[0]]) route.unshift(prev[route[0]]);
      for (let i = 0; i < route.length - 1; i++) {
        const l = links.find(
          (l) =>
            (l.a === route[i] && l.b === route[i + 1]) ||
            (l.b === route[i] && l.a === route[i + 1]),
        );
        l.vis.classList.add("route");
      }
    }
    for (const id in nodes) {
      const g = nodes[id].g_el,
        isOff = off.has(id);
      g.classList.toggle("off", isOff);
      g.classList.toggle("reach", !isOff && id in prev);
      g.classList.toggle("cut-side", !isOff && !(id in prev));
      g.classList.toggle("src", id === "phone");
      nodeBtns[id].setAttribute("aria-pressed", String(isOff));
    }
    const names = (r) => r.map((i) => nodes[i].label).join(" > ");
    const cuts = links.filter((l) => l.cut).length + off.size;
    if (off.has("phone")) {
      status.className = "sim-status bad";
      status.textContent =
        "The phone is offline. It keeps its own cell and can still be written to locally. Nothing is reachable until it rejoins.";
    } else if (off.has(to)) {
      status.className = "sim-status bad";
      status.textContent =
        nodes[to].label +
        " is offline. No route. Its cell keeps its own authority and catches up when it returns.";
    } else if (route) {
      status.className = "sim-status";
      status.textContent =
        (cuts
          ? "Route found in " + (route.length - 1) + " hop" + (route.length === 2 ? "" : "s") + ": "
          : "Healthy route: ") +
        names(route) +
        ".";
    } else {
      status.className = "sim-status bad";
      status.textContent =
        "The network is partitioned. No route to " +
        nodes[to].label +
        ". Each side keeps working on its own cells and cross-cell work waits, or is reported as unknown. Shaded nodes cannot be reached from the phone.";
    }
  }
  render();
})();
