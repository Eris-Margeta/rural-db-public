// Plea: when a bemba petitions God, its words come to the front of the screen (not hidden in a drawer).
import { h, fill } from "./dom.mjs";
import { translate, petitionWord, isFinalPetition, petitionExpired } from "../god.mjs";

export function mountPlea(ctx) {
  const root = h("aside", { id: "plea", class: "plea", "aria-live": "polite", hidden: true });
  const stack = document.getElementById("stack");
  stack.insertBefore(root, document.getElementById("notice"));
  let current = null,
    shownAt = 0,
    sig = "";
  const dismissed = new Set();

  function pick() {
    const { S } = ctx,
      v = S.live;
    if (!v) return null;
    const tick = v.docs.world.now.tick | 0;
    const open = Object.entries(v.docs.petitions || {}).filter(
      ([id, p]) => p.status === "open" && !petitionExpired(p, tick) && !dismissed.has(id),
    );
    if (!open.length) return null;
    const rank = (p) =>
      isFinalPetition(p, v)
        ? 0
        : p.kind === "power"
          ? 1
          : p.kind === "question"
            ? 2
            : p.kind === "grief"
              ? 3
              : 4;
    open.sort((a, b) => rank(a[1]) - rank(b[1]) || (b[1].tick | 0) - (a[1].tick | 0));
    return open[0];
  }

  function render() {
    const { S, actions } = ctx;
    if (S.phase !== "running" || S.pinView || (S.drawer && S.pane === "Petitions")) {
      root.hidden = true;
      return;
    }
    const next = pick();
    if (!next) {
      root.hidden = true;
      current = null;
      return;
    }
    const [id, p] = next;
    if (current !== id) {
      current = id;
      shownAt = performance.now();
      ctx.onNew?.(id, p);
    }
    const v = S.live,
      words = v.docs.words || {};
    const tr = translate(p, id, words, S.seen);
    const w = petitionWord(p, words);
    const who = v.docs.bembe?.[p.from]?.name || p.from;
    const waiting = Object.values(v.docs.petitions || {}).filter((x) => x.status === "open").length;
    const s = JSON.stringify([id, tr.text, Math.round(tr.confidence * 20), waiting]);
    if (s === sig && !root.hidden) return;
    sig = s;
    root.hidden = false;
    root.dataset.kind = isFinalPetition(p, v) ? "final" : p.kind;
    const opts = p.options?.length ? p.options : p.kind === "power" ? [] : ["Grant"];
    fill(
      root,
      h(
        "div",
        { class: "plea-head" },
        h(
          "span",
          { class: "plea-kind" },
          isFinalPetition(p, v)
            ? "The last petition"
            : p.kind === "power"
              ? "They ask for a power"
              : p.kind === "question"
                ? "They ask you a question"
                : p.kind === "grief"
                  ? "They grieve"
                  : "They ask you",
        ),
        h(
          "span",
          { class: "dim" },
          `${who} · tribe ${p.tribe}` + (waiting > 1 ? ` · ${waiting - 1} more waiting` : ""),
        ),
      ),
      h(
        "p",
        { class: "plea-alien", lang: "x-bembe" },
        w?.form ? w.form + (p.kind === "question" ? " ?" : "") : "~ ~ ~",
      ),
      h(
        "p",
        { class: "plea-tr" },
        tr.text,
        h("span", { class: "dim" }, `  ${Math.round(tr.confidence * 100)}% understood`),
      ),
      h(
        "div",
        { class: "answers" },
        opts.map((o) =>
          h(
            "button",
            {
              class: "chip-btn",
              onclick: () => {
                dismissed.add(id);
                actions.decide(id, "answer", o === "Grant" ? "granted" : o);
              },
            },
            o,
          ),
        ),
        p.kind === "power"
          ? h(
              "button",
              {
                class: "chip-btn good",
                onclick: () => {
                  dismissed.add(id);
                  actions.decide(id, "grant");
                },
              },
              `Grant “${p.concept}”`,
            )
          : null,
        h(
          "button",
          {
            class: "chip-btn",
            onclick: () => {
              dismissed.add(id);
              actions.decide(id, "deny");
            },
          },
          "Deny",
        ),
        h(
          "button",
          {
            class: "chip-btn ghost",
            onclick: () => {
              dismissed.add(id);
              render();
            },
          },
          "Later",
        ),
      ),
    );
  }
  return { render, el: root };
}
