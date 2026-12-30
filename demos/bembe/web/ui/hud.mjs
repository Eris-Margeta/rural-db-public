// HUD, power bar, receipt chips, drawer chrome, onboarding.
import { h, fill, renderIf, el, fmt } from "./dom.mjs";
import { POWERS, eraDisplay, aliveBembe, shortId } from "../god.mjs";
import { visibleTribes, focusSettlement } from "../render/renderer.mjs";

export function mountHud(ctx) {
  const root = el("hud");
  root.style.flexWrap = "wrap";
  const pop = h("b", null, "0"),
    era = h("b", null, "—"),
    day = h("b", null, "—"),
    branch = h("b", null, "Reality"),
    head = h("b", null, "—"),
    hash = h("span", { class: "dim" }, "");
  const unity = h("b", null, "0.000");
  const peoples = h("div", { role: "group", "aria-label": "Peoples" });
  peoples.style.cssText =
    "display:flex;flex:0 0 100%;grid-column:1/-1;flex-wrap:wrap;gap:6px;min-width:0;max-width:100%;max-height:25vh;overflow:auto";
  const historicalEra = h("span", { class: "dim", hidden: true });
  const trustFill = h("i"),
    trustVal = h("span", { class: "dim" }, "0");
  const trust = h(
    "div",
    {
      class: "trust",
      role: "meter",
      "aria-label": "Trust",
      "aria-valuemin": "-100",
      "aria-valuemax": "100",
    },
    trustFill,
  );
  const speeds = [0, 1, 2, 4, 8, 16].map((s) =>
    h(
      "button",
      {
        class: "spd",
        "aria-label": s ? `${s}x speed` : "Pause",
        "aria-pressed": "false",
        dataset: { s },
        onclick: () => ctx.actions.setSpeed(s),
      },
      s ? s + "×" : "❚❚",
    ),
  );
  const sound = h(
    "button",
    {
      class: "btn-ico",
      "aria-pressed": "false",
      "aria-label": "Sound",
      onclick: () => ctx.actions.toggleSound(),
    },
    "♪",
  );
  const menu = h(
    "button",
    {
      class: "btn-ico",
      "aria-label": "Open panels",
      "aria-expanded": "false",
      onclick: () => ctx.actions.toggleDrawer(),
    },
    "☰",
  );
  menu.id = "menu-btn";
  fill(
    root,
    h("div", { class: "brand" }, "BEMBE", h("small", null, "a little world in RURAL")),
    h(
      "div",
      { class: "stats" },
      h("span", null, "pop ", pop),
      h("span", { title: "Unity index" }, "U ", unity),
      h("span", null, "era ", era, " ", historicalEra),
      h("span", null, day),
      h("span", null, "trust ", trust, trustVal),
      h("span", null, "world ", branch),
      h("span", null, "head ", head, h("span", { class: "opt" }, " ", hash)),
    ),
    h(
      "div",
      { class: "ctrls" },
      h("div", { class: "seg", role: "group", "aria-label": "Tick speed" }, speeds),
      sound,
      menu,
    ),
    peoples,
  );
  function render() {
    const { view, branch: b, labels, speed, soundOn, drawer, pinView } = ctx.S;
    const n = view?.docs?.world?.now || {};
    unity.textContent = (
      Math.max(0, Math.min(1000, Number(view?.cells?.["world/now.unity"]) || 0)) / 1000
    ).toFixed(3);
    pop.textContent = String(aliveBembe(view).length);
    const tribes = visibleTribes(view);
    renderIf(peoples, JSON.stringify(tribes), () =>
      fill(
        peoples,
        tribes.map((t) => {
          const button = h(
            "button",
            {
              type: "button",
              dataset: { tribe: t.id },
              disabled: !t.settlement,
              "aria-label": `${t.name}, population ${t.population}, leader ${t.leader || "—"}; focus settlement`,
              onclick: () =>
                focusSettlement(
                  ctx.S.view,
                  t.id,
                  ctx.camera || globalThis.window?.__bembe?.R?.raw?.camera,
                ),
            },
            h("b", null, t.name),
            ` · ${t.population} · leader ${t.leader || "—"}`,
          );
          button.style.cssText = `max-width:100%;overflow-wrap:anywhere;border-bottom:3px solid hsl(${t.hue} 65% 65%)`;
          return button;
        }),
      ),
    );
    const milestone = eraDisplay(view);
    era.textContent = milestone.text;
    era.setAttribute("title", milestone.title);
    historicalEra.textContent = milestone.historical;
    historicalEra.hidden = !milestone.historical;
    day.textContent =
      n.tick == null ? "" : `day ${n.day | 0} · ${n.phase || ""} · ${n.weather || ""}`;
    branch.textContent = pinView
      ? "Memory crystal"
      : b === 1
        ? "Reality"
        : labels[b] || "Dream " + b;
    head.textContent = String(pinView ? pinView.head : (view?.head ?? "—"));
    hash.textContent = view?.hash ? "#" + shortId(view.hash) : "";
    const t = n.trust | 0;
    trustFill.style.cssText = `left:${t < 0 ? 50 + t / 2 : 50}%;width:${Math.abs(t) / 2}%;background:${t < 0 ? "var(--rose)" : "var(--leaf)"}`;
    trust.setAttribute("aria-valuenow", String(t));
    trustVal.textContent = String(t);
    speeds.forEach((s) => s.setAttribute("aria-pressed", String(+s.dataset.s === speed)));
    sound.setAttribute("aria-pressed", String(!!soundOn));
    menu.setAttribute("aria-expanded", String(!!drawer));
  }
  return { render };
}

export function mountPowerbar(ctx) {
  const root = el("powerbar");
  // Keep the expanded toolbar in a viewport-bounded scroller on short screens.
  root.style.maxHeight = "40dvh";
  root.style.overflowY = "auto";
  root.style.maxWidth = "100%";
  const name = h("input", {
    type: "text",
    maxlength: "16",
    placeholder: "new name",
    "aria-label": "New name",
    hidden: true,
  });
  name.addEventListener("keydown", (e) => {
    e.stopPropagation();
    if (e.key === "Enter") ctx.actions.powerNameSubmit(name.value);
  });
  const hint = h("div", { class: "pw-hint", role: "status" });
  const btns = POWERS.map((p) =>
    h(
      "button",
      {
        class: "power",
        dataset: { power: p.id },
        "aria-pressed": "false",
        title: `${p.hint} (${p.key})`,
        onclick: () => ctx.actions.usePower(p.id),
      },
      h("span", { class: "k" }, p.key),
      p.label,
    ),
  );
  const confirm = h(
    "div",
    { class: "confirm", role: "alertdialog", "aria-label": "Confirm smite", hidden: true },
    h("p", null, "Smite a bemba? The others will see, remember, and trust you less."),
    h("button", { class: "btn warn", onclick: () => ctx.actions.confirmSmite(true) }, "Smite"),
    h(
      "button",
      { class: "btn ghost", onclick: () => ctx.actions.confirmSmite(false) },
      "Spare them",
    ),
  );
  fill(
    root,
    hint,
    h("div", { class: "pw-row", role: "toolbar", "aria-label": "God powers" }, btns, name),
    confirm,
  );
  function render() {
    const { activePower, pinView, confirmingSmite, branch } = ctx.S;
    btns.forEach((b) => {
      b.setAttribute("aria-pressed", String(b.dataset.power === activePower));
      b.disabled = !!pinView;
    });
    const p = POWERS.find((x) => x.id === activePower);
    name.hidden = !(p && p.text);
    hint.textContent = pinView
      ? "Memory crystals are read-only."
      : p
        ? (p.target === "tile"
            ? "Click the world to place. "
            : p.target === "bemba"
              ? "Click a bemba. "
              : "") + "Hold Shift to re-send the last request id."
        : "Choose a power (1–8, T/W/O/B/A). Every act is a receipted transaction.";
    confirm.hidden = !confirmingSmite;
    if (confirmingSmite) confirm.querySelector("button")?.focus({ preventScroll: true });
  }
  return { render, nameInput: name };
}

export function mountChips(ctx) {
  const root = el("chips");
  function render() {
    const list = ctx.S.receipts.slice(0, 4);
    renderIf(root, JSON.stringify(list), () =>
      fill(
        root,
        list.map((r) =>
          h(
            "div",
            { class: "rchip " + (r.error ? "err" : r.replayed ? "replay" : "ok") },
            h("b", null, r.label),
            r.error
              ? h("span", null, `refused: ${r.error}${r.detail ? " — " + r.detail : ""}`)
              : r.replayed
                ? h("span", null, `replayed: original receipt · head ${r.head}`)
                : h("span", null, `receipt head ${r.head} · ${r.applied ?? "?"} items`),
            h("code", null, shortId(r.request_id)),
          ),
        ),
      ),
    );
  }
  return { render };
}

export function mountDrawer(ctx, panes) {
  const root = el("drawer");
  const tabs = h("div", { class: "tabs", role: "tablist" });
  const body = h("div", { class: "panes" });
  const names = Object.keys(panes);
  const tabBtns = names.map((n) =>
    h("button", { role: "tab", id: "tab-" + n, onclick: () => ctx.actions.openPane(n) }, n),
  );
  tabs.append(
    ...tabBtns,
    h(
      "button",
      {
        class: "close",
        "aria-label": "Close panels",
        onclick: () => ctx.actions.toggleDrawer(false),
      },
      "×",
    ),
  );
  for (const n of names) {
    panes[n].el.hidden = true;
    panes[n].el.setAttribute("role", "tabpanel");
    body.append(panes[n].el);
  }
  fill(root, tabs, body);
  function render() {
    const { drawer, pane } = ctx.S;
    root.hidden = !drawer;
    document.body.classList.toggle("drawer-open", !!drawer);
    tabBtns.forEach((b) => b.setAttribute("aria-selected", String(b.textContent === pane)));
    for (const n of names) panes[n].el.hidden = n !== pane;
    if (drawer) panes[pane]?.render();
  }
  return { render };
}

export function mountOnboarding(ctx) {
  const root = el("onboard");
  function render() {
    const { phase, notice } = ctx.S;
    root.hidden = !(phase === "probe" || phase === "ready" || phase === "failed");
    if (root.hidden) return;
    renderIf(root, JSON.stringify([phase, notice, ctx.S.hasSave]), () =>
      fill(
        root,
        h(
          "div",
          { class: "ob-card" },
          h("h1", null, "A little world."),
          phase === "failed"
            ? [
                h("p", { class: "err", role: "alert" }, ctx.S.failure || "Engine unavailable."),
                h(
                  "p",
                  { class: "dim" },
                  "The world lives in the RURAL database engine (WebAssembly). Without it, there is no world — nothing is simulated in its place.",
                ),
              ]
            : phase === "probe"
              ? h("p", { class: "dim" }, "Waking the engine…")
              : [
                  h("p", null, "Tap to hatch the first egg. Sound starts with your tap."),
                  h(
                    "button",
                    { class: "btn big", autofocus: true, onclick: () => ctx.actions.begin(false) },
                    "Hatch",
                  ),
                  ctx.S.hasSave
                    ? h(
                        "button",
                        { class: "btn ghost", onclick: () => ctx.actions.begin(true) },
                        "Continue saved world",
                      )
                    : null,
                ],
          notice ? h("p", { class: "dim" }, notice) : null,
        ),
      ),
    );
    root.querySelector(".big")?.focus({ preventScroll: true });
  }
  return { render };
}
