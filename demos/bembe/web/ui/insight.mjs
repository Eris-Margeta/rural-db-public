// Drawer panes: layers, insight (analytics / journal / ledger / language / chronicle / record / stats).
import { h, fill, renderIf, table, badge, spark, fmt } from "./dom.mjs";
import {
  LAYERS,
  layerAvailability,
  sparkPoints,
  ledgerByTribe,
  dictionary,
  shortId,
} from "../god.mjs";

export function mountLayers(ctx) {
  const root = h("div", { class: "pane-body" });
  const list = h("div", { class: "layers" });
  root.append(
    h(
      "p",
      { class: "hint" },
      "Each layer draws a real database mechanism. A layer lights only if the engine reported it; badges tell you whether RURAL itself (real) or the demo's service on top of it performs it.",
    ),
    list,
  );
  function render() {
    const caps = ctx.S.caps;
    renderIf(list, JSON.stringify([caps, ctx.S.layers, ctx.S.rendererOk]), () =>
      fill(
        list,
        LAYERS.map((L) => {
          const a = layerAvailability(L, caps);
          const on = a.state !== "unavailable" && !!ctx.S.layers[L.id];
          return h(
            "label",
            { class: "layer" + (a.state === "unavailable" ? " off" : ""), title: a.reason },
            h("input", {
              type: "checkbox",
              checked: on || null,
              disabled: a.state === "unavailable" || null,
              onchange: (e) => ctx.actions.setLayer(L.id, e.target.checked),
            }),
            h("span", { class: "n" }, String(L.n)),
            h("span", { class: "nm" }, L.name),
            badge(a.state),
            a.reason ? h("small", { class: "dim" }, a.reason) : null,
          );
        }),
      ),
    );
  }
  return { el: root, render };
}

const SPARKS = [
  ["population", "Population", "var(--leaf)"],
  ["joy", "Joy", "var(--sun)"],
  ["faith", "Faith", "var(--violet)"],
  ["trust", "Trust", "var(--sky)"],
  ["words", "Words", "var(--rose)"],
  ["cps", "Commits/s", "var(--leaf)"],
  ["ipc", "Items/commit", "var(--sun)"],
  ["latency", "Latency ms", "var(--sky)"],
];
const SUBS = ["Analytics", "Journal", "Ledger", "Language", "Chronicle", "Record", "Stats"];

export function mountInsight(ctx) {
  const subOf = () => ctx.S.insightSub || "Analytics";
  const root = h("div", { class: "pane-body" });
  const bar = h(
    "div",
    { class: "subtabs", role: "tablist" },
    SUBS.map((s) =>
      h(
        "button",
        {
          role: "tab",
          class: "sub",
          onclick: () => {
            ctx.S.insightSub = s;
            ctx.actions.refreshUi();
          },
        },
        s,
      ),
    ),
  );
  const body = h("div", { class: "insight-body" });
  root.append(bar, body);
  function render() {
    const sub = subOf();
    [...bar.children].forEach((b) =>
      b.setAttribute("aria-selected", String(b.textContent === sub)),
    );
    const { view, stats, hist, changes, seen, selected, caps } = ctx.S;
    if (sub === "Analytics")
      renderIf(body, "A" + hist.length + (hist.at(-1)?.t || 0) + "|" + sub, () =>
        fill(
          body,
          h(
            "div",
            { class: "sparks" },
            SPARKS.map(([k, label, col]) => {
              const vals = hist.map((s) => s[k]);
              return h(
                "div",
                { class: "spk" },
                h("span", { class: "dim" }, label),
                h(
                  "b",
                  null,
                  fmt(vals.at(-1), k === "cps" || k === "ipc" || k === "latency" ? 1 : 0),
                ),
                spark(sparkPoints(vals), col),
              );
            }),
          ),
        ),
      );
    else if (sub === "Journal")
      renderIf(body, "J" + (changes[0]?.head || 0) + changes.length + sub, () =>
        fill(
          body,
          h(
            "p",
            { class: "hint" },
            "Every committed head, newest first (from the engine's changes feed).",
          ),
          changes.length
            ? table(
                ["head", "actor", "tick", "items", "keys"],
                changes
                  .slice(0, 40)
                  .map((c) => [
                    c.head,
                    c.actor,
                    c.tick,
                    c.count,
                    (c.keys || []).slice(0, 3).join(", ") + ((c.keys || []).length > 3 ? " …" : ""),
                  ]),
              )
            : h("p", { class: "empty" }, "No entries yet."),
        ),
      );
    else if (sub === "Ledger")
      renderIf(body, "L" + JSON.stringify(view?.cells || {}) + sub, () => {
        const L = ledgerByTribe(view?.cells),
          res = ["food", "wood", "stone", "crystal", "lore"];
        fill(
          body,
          h(
            "p",
            { class: "hint" },
            "Exact i64 cells. Transfers are atomic; overflow and insufficient funds are refused.",
          ),
          Object.keys(L.tribes).length
            ? table(
                ["tribe", ...res],
                Object.entries(L.tribes).map(([t, c]) => [
                  view.docs.tribes?.[t]?.name || t,
                  ...res.map((r) => c[r] ?? "0"),
                ]),
              )
            : h("p", { class: "empty" }, "No cells yet."),
          Object.keys(L.global).length ? table(["cell", "value"], Object.entries(L.global)) : null,
        );
      });
    else if (sub === "Language")
      renderIf(
        body,
        "W" + JSON.stringify(view?.docs?.words || {}) + JSON.stringify(seen) + sub,
        () => {
          const d = dictionary(view?.docs?.words, seen);
          fill(
            body,
            h(
              "p",
              { class: "hint" },
              "Concept ↔ form. Fidelity rises as lore grows; your understanding rises as you hear a word.",
            ),
            d.length
              ? table(
                  ["concept", "form", "uses", "fidelity", "heard", "you know"],
                  d.map((w) => [
                    w.concept,
                    h("span", { class: "alien" }, w.form),
                    w.uses,
                    w.fidelity,
                    w.seen,
                    Math.round(w.confidence * 100) + "%",
                  ]),
                )
              : h("p", { class: "empty" }, "No words yet."),
          );
        },
      );
    else if (sub === "Chronicle")
      renderIf(
        body,
        "C" + Object.keys(view?.docs?.chronicle || {}).length + view?.head + sub,
        () => {
          const ents = Object.entries(view?.docs?.chronicle || {})
            .sort(
              (a, b) =>
                (b[1].tick | 0) - (a[1].tick | 0) ||
                b[0].localeCompare(a[0], undefined, { numeric: true }),
            )
            .slice(0, 60);
          fill(
            body,
            ents.length
              ? h(
                  "ol",
                  { class: "chron" },
                  ents.map(([k, e]) =>
                    h("li", null, h("span", { class: "dim" }, `t${e.tick} ${e.kind}`), " ", e.text),
                  ),
                )
              : h("p", { class: "empty" }, "The chronicle is blank."),
          );
        },
      );
    else if (sub === "Record")
      renderIf(body, "R" + selected + view?.head + sub, () => {
        const m = view?.docs?.bembe?.[selected];
        if (!m)
          return fill(
            body,
            h("p", { class: "empty" }, "Select a bemba (click it, or use Inspect)."),
          );
        const key = "bembe/" + selected;
        const links = (view.links || []).filter((l) => l.from === key || l.to === key);
        const mem = (view.memory || []).filter((x) => x.key.includes(":" + selected));
        fill(
          body,
          h("h4", null, `${key} — ${m.name}`),
          table(
            ["field", "value"],
            Object.entries(m).map(([k, v]) => [
              k,
              typeof v === "object" ? JSON.stringify(v) : String(v),
            ]),
          ),
          h("h4", null, `Links (${links.length})`),
          links.length
            ? table(
                ["rel", "from", "to"],
                links.map((l) => [l.rel, l.from, l.to]),
              )
            : h("p", { class: "dim" }, "none"),
          h("h4", null, `Memories (${mem.length})`),
          mem.length
            ? table(
                ["key", "value", "expires"],
                mem.map((x) => [x.key, x.value, x.expires]),
              )
            : h("p", { class: "dim" }, "none"),
        );
      });
    else if (sub === "Stats")
      renderIf(body, "S" + JSON.stringify([stats, caps]) + sub, () =>
        fill(
          body,
          h("h4", null, "Capabilities"),
          caps
            ? table(
                ["feature", "state"],
                Object.entries(caps).map(([k, v]) => [k, badge(v)]),
              )
            : null,
          stats
            ? [
                h("h4", null, "Engine stats"),
                table(
                  ["stat", "value"],
                  Object.entries(stats).map(([k, v]) => [
                    k,
                    typeof v === "object" ? JSON.stringify(v) : String(v),
                  ]),
                ),
              ]
            : null,
          h(
            "p",
            { class: "dim" },
            `world hash ${shortId(view?.hash)} · measured commit latency ${fmt(ctx.S.latencyMs, 1)} ms (browser round trip, not animation time)`,
          ),
        ),
      );
  }
  return { el: root, render };
}
