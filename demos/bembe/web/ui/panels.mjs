// Drawer panes: petitions, dreams, crystals, save/restore, console.
import { debug } from "../debug.mjs";
import { h, fill, renderIf, table, badge } from "./dom.mjs";
import {
  translate,
  petitionWord,
  isFinalPetition,
  petitionExpired,
  branchRows,
  SQL_EXAMPLES,
  shortId,
} from "../god.mjs";

const REL = ["kin", "friend", "trade", "follows", "built"];

// ---------------------------------------------------------------- petitions
export function mountPetitions(ctx) {
  const root = h("div", { class: "pane-body" });
  const list = h("div", { class: "cards" });
  root.append(
    h(
      "p",
      { class: "hint" },
      "Bembe speak in their own words. Their petitions grow clearer as you hear the words again and again.",
    ),
    list,
  );
  function render() {
    const { view, seen } = ctx.S;
    const tick = view?.docs?.world?.now?.tick | 0;
    const words = view?.docs?.words || {};
    const pets = Object.entries(view?.docs?.petitions || {})
      .sort(
        (a, b) =>
          (a[1].status === "open" ? 0 : 1) - (b[1].status === "open" ? 0 : 1) ||
          (b[1].tick | 0) - (a[1].tick | 0),
      )
      .slice(0, 40);
    const sig = JSON.stringify([
      pets.map(([id, p]) => [id, p.status, petitionExpired(p, tick)]),
      Math.floor(tick / 20),
      Object.keys(words).length,
      Object.values(seen).reduce((a, b) => a + b, 0),
    ]);
    renderIf(list, sig, () => {
      if (!pets.length)
        return fill(
          list,
          h("p", { class: "empty" }, "No petitions yet. They are still learning to ask."),
        );
      fill(
        list,
        pets.map(([id, p]) => card(id, p)),
      );
    });
    function card(id, p) {
      const tr = translate(p, id, words, seen);
      const expired = petitionExpired(p, tick),
        open = p.status === "open" && !expired;
      const final = isFinalPetition(p, view);
      const word = petitionWord(p, words);
      const conf = Math.round(tr.confidence * 100);
      return h(
        "article",
        {
          class: "card petition" + (final ? " final" : "") + (open ? "" : " closed"),
          dataset: { kind: p.kind },
        },
        h(
          "header",
          null,
          h("b", null, p.kind),
          h(
            "span",
            { class: "dim" },
            `${view.docs.bembe?.[p.from]?.name || p.from} · ${p.tribe || ""}`,
          ),
          h(
            "span",
            { class: "status s-" + (expired ? "expired" : p.status) },
            expired ? "expired" : p.status,
          ),
        ),
        h(
          "p",
          { class: "alien", lang: "x-bembe" },
          word?.form
            ? word.form + (p.kind === "question" ? "?" : "")
            : "~ ~ ~ (no word yet: they hum it)",
        ),
        h(
          "p",
          {
            class: "translation",
            title:
              "translation confidence from word fidelity and how often you have heard the word",
          },
          tr.text,
        ),
        h(
          "div",
          { class: "conf" },
          h("span", { class: "dim" }, `translation ${conf}%`),
          h("i", { style: `--w:${conf}%` }),
        ),
        final ? h("p", { class: "final-note" }, "They are asking to be let out.") : null,
        open
          ? h(
              "div",
              { class: "answers" },
              (p.options?.length ? p.options : []).map((o) =>
                h(
                  "button",
                  { class: "chip-btn", onclick: () => ctx.actions.decide(id, "answer", o) },
                  o,
                ),
              ),
              p.kind === "power"
                ? h(
                    "button",
                    { class: "chip-btn good", onclick: () => ctx.actions.decide(id, "grant") },
                    `Grant ${p.concept} (300 ticks)`,
                  )
                : null,
              h(
                "button",
                { class: "chip-btn", onclick: () => ctx.actions.decide(id, "deny") },
                "Deny",
              ),
              !p.options?.length && p.kind !== "power"
                ? h(
                    "button",
                    {
                      class: "chip-btn good",
                      onclick: () => ctx.actions.decide(id, "answer", "granted"),
                    },
                    "Grant",
                  )
                : null,
            )
          : h("p", { class: "dim" }, p.answer ? `You: ${p.answer}` : ""),
      );
    }
  }
  return { el: root, render };
}

// ---------------------------------------------------------------- dreams (branches)
export function mountDreams(ctx) {
  const root = h("div", { class: "pane-body" });
  const tree = h("div", { class: "tree" });
  const merge = h("div", { class: "merge" });
  root.append(
    h(
      "p",
      { class: "hint" },
      "A dream is a fork of the database. Change it freely; Reality never notices until you wake and keep it.",
    ),
    h(
      "div",
      { class: "row" },
      h("button", { class: "btn", onclick: () => ctx.actions.fork("") }, "Dream a world"),
      h("button", { class: "btn", onclick: () => ctx.actions.fork("drought") }, "Drought dream"),
      h("button", { class: "btn", onclick: () => ctx.actions.fork("plenty") }, "Plenty dream"),
    ),
    tree,
    merge,
  );
  function render() {
    const { stats, branch, labels, mergeState } = ctx.S;
    const rows = branchRows(stats?.branches || [{ id: 1, base: 0, head: ctx.S.head }], labels);
    renderIf(tree, JSON.stringify([rows, branch]), () =>
      fill(
        tree,
        rows.map((b) =>
          h(
            "div",
            { class: "branch" + (b.id === branch ? " current" : ""), style: `--d:${b.depth}` },
            h("span", { class: "node-dot" }),
            h(
              "button",
              {
                class: "link",
                onclick: () => ctx.actions.switchBranch(b.id),
                "aria-current": b.id === branch ? "true" : null,
              },
              b.label,
            ),
            h("span", { class: "dim" }, `head ${b.head} · base ${b.base}`),
            b.id !== 1
              ? h(
                  "span",
                  { class: "row-actions" },
                  h(
                    "button",
                    { class: "mini", onclick: () => ctx.actions.mergeBranch(b.id, "refuse") },
                    "Wake & keep",
                  ),
                  h(
                    "button",
                    { class: "mini warn", onclick: () => ctx.actions.dropBranch(b.id) },
                    "Forget",
                  ),
                )
              : null,
          ),
        ),
      ),
    );
    renderIf(merge, JSON.stringify(mergeState || null), () => {
      if (!mergeState) return fill(merge);
      fill(
        merge,
        h("h4", { class: "merge-status" }, `Merge ${mergeState.label || ""}: ${mergeState.status}`),
        mergeState.conflicts?.length
          ? table(
              ["key", "base", "dream", "reality", "resolved"],
              mergeState.conflicts.map((c) => [
                c.key,
                JSON.stringify(c.base),
                JSON.stringify(c.source),
                JSON.stringify(c.target),
                String(c.resolved),
              ]),
            )
          : null,
        mergeState.needsPolicy
          ? h(
              "div",
              { class: "row" },
              h(
                "button",
                {
                  class: "btn",
                  onclick: () => ctx.actions.mergeBranch(mergeState.source, "source"),
                },
                "Keep the dream",
              ),
              h(
                "button",
                {
                  class: "btn",
                  onclick: () => ctx.actions.mergeBranch(mergeState.source, "target"),
                },
                "Keep reality",
              ),
              h(
                "button",
                { class: "btn ghost", onclick: () => ctx.actions.clearMerge() },
                "Cancel",
              ),
            )
          : null,
      );
    });
  }
  return { el: root, render };
}

// ---------------------------------------------------------------- crystals (pins)
export function mountCrystals(ctx) {
  const root = h("div", { class: "pane-body" });
  const strip = h("div", { class: "strip" });
  root.append(
    h(
      "p",
      { class: "hint" },
      "A memory crystal is a retained snapshot of the database. Open one to walk through the past, read-only.",
    ),
    h(
      "div",
      { class: "row" },
      h("button", { class: "btn", onclick: () => ctx.actions.pinNow() }, "Pin this moment"),
      h("button", { class: "btn ghost", onclick: () => ctx.actions.leavePin() }, "Return to now"),
    ),
    strip,
  );
  function render() {
    const pins = ctx.S.stats?.pins || [];
    renderIf(strip, JSON.stringify([pins, ctx.S.pinView?.pin]), () =>
      fill(
        strip,
        pins.length
          ? pins.map((p) =>
              h(
                "div",
                { class: "crystal" + (ctx.S.pinView?.pin === p.pin ? " current" : "") },
                h(
                  "button",
                  {
                    class: "gem",
                    title: `view pin ${p.pin} (head ${p.head})`,
                    onclick: () => ctx.actions.viewPin(p.pin, p.head),
                  },
                  "◆",
                ),
                h("span", { class: "dim" }, `head ${p.head}`),
                h(
                  "button",
                  { class: "mini warn", onclick: () => ctx.actions.unpin(p.pin) },
                  "unpin",
                ),
              ),
            )
          : h("p", { class: "empty" }, "No crystals yet."),
      ),
    );
  }
  return { el: root, render };
}

// ---------------------------------------------------------------- save / restore / tamper
export function mountSave(ctx) {
  const root = h("div", { class: "pane-body" });
  const info = h("div", { class: "result" });
  const file = h("input", {
    type: "file",
    accept: ".json,application/json",
    hidden: true,
    onchange: (e) => {
      const f = e.target.files[0];
      e.target.value = "";
      if (f) ctx.actions.restoreFile(f);
    },
  });
  root.append(
    h(
      "p",
      { class: "hint" },
      "The checkpoint is an integrity-checked image of the whole database. A tampered image is refused and never replaces the world.",
    ),
    h(
      "div",
      { class: "row" },
      h(
        "button",
        { class: "btn", onclick: () => ctx.actions.saveCheckpoint() },
        "Checkpoint & download",
      ),
      h("button", { class: "btn", onclick: () => file.click() }, "Restore from file"),
      h("button", { class: "btn", onclick: () => ctx.actions.restoreLocal() }, "Restore local"),
      h("button", { class: "btn warn", onclick: () => ctx.actions.tamperTest() }, "Tamper"),
    ),
    file,
    info,
  );
  function render() {
    const s = ctx.S.saveInfo;
    renderIf(info, JSON.stringify(s || null), () =>
      fill(
        info,
        !s
          ? h("p", { class: "empty" }, "Nothing saved this session.")
          : [
              s.checkpoint
                ? h(
                    "p",
                    null,
                    `Checkpoint ${s.checkpoint.bytes} bytes · hash ${shortId(s.checkpoint.hash)} · saved to IndexedDB + file`,
                  )
                : null,
              s.tamper
                ? h(
                    "div",
                    { class: "verdict " + (s.tamper.refused ? "ok" : "bad") },
                    h("b", null, s.tamper.refused ? `Refused: ${s.tamper.code}` : "NOT refused"),
                    h(
                      "p",
                      null,
                      s.tamper.refused
                        ? `World unchanged: head ${s.tamper.before} → ${s.tamper.after}, hash ${shortId(s.tamper.hashBefore)} = ${shortId(s.tamper.hashAfter)} (${s.tamper.same ? "identical" : "CHANGED"})`
                        : s.tamper.detail || "",
                    ),
                  )
                : null,
              s.restored
                ? h(
                    "p",
                    null,
                    `Restored: head ${s.restored.head} · hash ${shortId(s.restored.hash)}`,
                  )
                : null,
              s.error ? h("p", { class: "err" }, s.error) : null,
            ],
      ),
    );
  }
  return { el: root, render };
}

// ---------------------------------------------------------------- god console (SQL + traverse)
export function mountConsole(ctx) {
  const root = h("div", { class: "pane-body" });
  const ta = h(
    "textarea",
    { rows: 3, spellcheck: "false", "aria-label": "SQL query", class: "sql" },
    SQL_EXAMPLES[0],
  );
  const ex = h(
    "select",
    {
      "aria-label": "Example queries",
      onchange: (e) => {
        if (e.target.value) ta.value = e.target.value;
        e.target.selectedIndex = 0;
      },
    },
    h("option", { value: "" }, "Examples…"),
    SQL_EXAMPLES.map((q) => h("option", { value: q }, q.slice(0, 60))),
  );
  const rel = h(
    "select",
    { "aria-label": "Relation" },
    REL.map((r) => h("option", { value: r }, r)),
  );
  const out = h("div", { class: "result" });
  ta.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") ctx.actions.runSql(ta.value);
    e.stopPropagation();
  });
  root.append(
    h("p", { class: "hint" }, "Bounded SELECT only. Matching bembe glow in the world."),
    h("button", { class: "btn ghost", onclick: () => debug.copy() }, "Copy debug log"),
    ta,
    h(
      "div",
      { class: "row" },
      ex,
      h("button", { class: "btn", onclick: () => ctx.actions.runSql(ta.value) }, "Run"),
      h(
        "button",
        { class: "btn ghost", onclick: () => ctx.actions.clearHighlight() },
        "Clear glow",
      ),
    ),
    h(
      "div",
      { class: "row" },
      h("span", { class: "dim" }, "Lineage of selected:"),
      rel,
      h(
        "button",
        { class: "btn", onclick: () => ctx.actions.traverseSelected(rel.value) },
        "Traverse",
      ),
    ),
    out,
  );
  function render() {
    const { sqlResult: r, sqlError: e, traverseResult: t } = ctx.S;
    renderIf(out, JSON.stringify([r, e, t]), () =>
      fill(
        out,
        e ? h("p", { class: "err" }, e) : null,
        r
          ? [
              h(
                "p",
                { class: "dim" },
                r.refused
                  ? `refused: ${r.refused}`
                  : `plan: scan ${r.plan?.collection} · filter ${r.plan?.filter || "—"} · order ${r.plan?.order || "—"} · limit ${r.plan?.limit ?? "—"} · scanned ${r.plan?.scanned ?? "?"} · ${r.rows?.length ?? 0} rows`,
              ),
              r.columns
                ? table(
                    r.columns,
                    (r.rows || []).map((row) => row.map((c) => String(c))),
                  )
                : null,
            ]
          : null,
        t
          ? [
              h("h4", null, `Traverse ${t.rel} from ${t.from}: ${t.nodes.length} nodes`),
              t.edges.length
                ? table(
                    ["rel", "from", "to"],
                    t.edges.map((e2) => [e2.rel, e2.from, e2.to]),
                  )
                : h("p", { class: "dim" }, "no edges"),
            ]
          : null,
      ),
    );
  }
  return { el: root, render };
}
