// Desktop menus share the existing measured HUD and drawer zones.
import { h, fill, el, table } from "./dom.mjs";
export const desktopEnabled = (search = globalThis.location?.search || "") =>
  new URLSearchParams(search).get("desktop") === "1";
export const filterLogs = (logs, filters) =>
  logs.filter((row) =>
    ["node", "island", "code"].every(
      (key) => !filters[key] || String(row[key] ?? "") === filters[key],
    ),
  );
const list = (data, key) =>
  Array.isArray(data) ? data : Array.isArray(data?.[key]) ? data[key] : [];
const text = (data) => (typeof data === "object" ? JSON.stringify(data) : String(data ?? "—"));

export function mountMenu(
  ctx,
  {
    search = globalThis.location?.search || "",
    request = globalThis.fetch,
    clipboard = globalThis.navigator?.clipboard,
  } = {},
) {
  if (!desktopEnabled(search)) return null;
  const nav = h("nav", { class: "desktop-menu", "aria-label": "Desktop menus" });
  el("hud").append(nav);
  async function api(path, body) {
    const response = await request(
      path,
      body === undefined
        ? {}
        : {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          },
    );
    const value = await response.json();
    if (!response.ok)
      throw new Error(typeof value.error === "string" ? value.error : `HTTP ${response.status}`);
    return value;
  }
  function pane(name, load) {
    const body = h("div", { class: "pane-body" }),
      status = h("p", { class: "hint", role: "status" });
    const root = h("section", { class: "pane-body desktop-pane" }, status, body);
    ctx.panes[name] = { el: root, render() {} };
    nav.append(
      h(
        "button",
        {
          class: "mini",
          onclick: async () => {
            ctx.actions.openPane(name);
            status.textContent = "Loading…";
            try {
              await load(body);
              status.textContent = "";
            } catch (error) {
              status.textContent = `${name} unavailable: ${error.message}`;
            }
          },
        },
        name,
      ),
    );
    return { body, status };
  }
  let generation = 0,
    timer = null,
    active = false;
  function closeNodes() {
    active = false;
    if (timer !== null) clearInterval(timer);
    timer = null;
  }
  const openPane = ctx.actions.openPane,
    toggleDrawer = ctx.actions.toggleDrawer;
  ctx.actions.openPane = (...args) => {
    closeNodes();
    return openPane(...args);
  };
  ctx.actions.toggleDrawer = (...args) => {
    closeNodes();
    return toggleDrawer(...args);
  };
  const nodeTable = h("div", { class: "desktop-nodes" });
  async function refreshNodes() {
    if (!active) return;
    try {
      const records = list(await api("/api/nodes"), "nodes");
      if (!active) return;
      const rows = records.flatMap((node) => [
        [
          node.name,
          node.kind,
          node.version,
          node.up ? "up" : "down",
          node.doctor?.status,
          "",
          "",
          "",
          "",
        ],
        ...(node.islands || []).map((island) => [
          island.id,
          "island",
          "",
          "",
          "",
          island.alive,
          island.era,
          island.tick,
          island.head,
        ]),
        ...(!node.up && node.error
          ? [[node.name, "error", node.error, "", "", "", "", "", ""]]
          : []),
      ]);
      fill(
        nodeTable,
        h("p", { role: "status" }, ctx.S?.watch?.status || ""),
        h("button", { class: "btn", onclick: () => ctx.actions.returnLocal?.() }, "Return"),
        records.flatMap((node) =>
          (node.islands || []).map((island) =>
            h(
              "button",
              { class: "btn", onclick: () => ctx.actions.watchIsland?.(node.name, island.id) },
              `Watch ${island.id}`,
            ),
          ),
        ),
        table(
          [
            "Node / island",
            "Kind",
            "Version / error",
            "Status",
            "Doctor",
            "Alive",
            "Era",
            "Tick",
            "Head",
          ],
          rows.map((row) => row.map(text)),
        ),
      );
    } catch (error) {
      if (active) nodes.status.textContent = `Nodes unavailable: ${error.message}`;
    }
  }
  function addNodeForm() {
    const fields = {},
      form = h("form", { class: "pane-body", "aria-label": "Add connected node" });
    for (const [key, value] of [
      ["name", ""],
      ["url", "http://127.0.0.1:8826"],
      ["kind", "micro"],
    ]) {
      const input =
        key === "kind"
          ? h(
              "select",
              { name: key },
              ["server", "small", "micro"].map((kind) => h("option", { value: kind }, kind)),
            )
          : h("input", { name: key, required: true, type: key === "url" ? "url" : "text" });
      input.value = value;
      fields[key] = input;
      form.append(h("label", null, key, input));
    }
    const submit = h("button", { class: "btn", type: "submit" }, "Add node");
    form.append(submit);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      submit.disabled = true;
      try {
        await api(
          "/api/nodes",
          Object.fromEntries(
            Object.entries(fields).map(([key, input]) => [key, input.value.trim()]),
          ),
        );
        await refreshNodes();
      } catch (error) {
        nodes.status.textContent = `Add node failed: ${error.message}`;
      } finally {
        submit.disabled = false;
      }
    });
    return form;
  }
  async function showNodes(body) {
    if (active) return;
    active = true;
    fill(
      body,
      nodeTable,
      addNodeForm(),
      h("button", { class: "btn", onclick: installer }, "Add node…"),
    );
    timer = setInterval(refreshNodes, 5000);
    timer.unref?.();
    await refreshNodes();
  }
  const nodes = pane("Nodes", showNodes);
  ctx.panes.Nodes.close = closeNodes;
  ctx.panes.Nodes.render = () => {
    if (ctx.S?.drawer && ctx.S.pane === "Nodes" && !active) void showNodes(nodes.body);
  };
  function installer() {
    closeNodes();
    const version = ++generation,
      fields = {};
    const form = h("form", { class: "pane-body", "aria-label": "Add node" }),
      plan = h("div", { class: "pane-body" });
    for (const [key, label, value] of [
      ["host", "Host", ""],
      ["ssh_user", "SSH user", ""],
      ["kind", "Kind", "small"],
      ["cap_pct", "Cap percent (≤80)", "80"],
      ["ram_cap", "RAM cap (MiB)", "4096"],
      ["disk_cap", "Disk cap (MiB)", "16384"],
      ["islands", "Islands", "1"],
    ]) {
      const numeric = ["cap_pct", "ram_cap", "disk_cap", "islands"].includes(key);
      const input =
        key === "kind"
          ? h(
              "select",
              { name: key },
              ["small", "micro", "LAN"].map((kind) => h("option", { value: kind }, kind)),
            )
          : h("input", {
              name: key,
              type: numeric ? "number" : "text",
              required: true,
              min: numeric ? (key === "islands" ? "0" : "1") : null,
              max: key === "cap_pct" ? "80" : null,
            });
      input.value = value;
      fields[key] = input;
      form.append(h("label", null, label, input));
    }
    const draft = h("button", { class: "btn", type: "submit" }, "Draft plan");
    form.append(draft);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (draft.disabled) return;
      const body = Object.fromEntries(
        Object.entries(fields).map(([key, input]) => [
          key,
          ["cap_pct", "ram_cap", "disk_cap", "islands"].includes(key)
            ? Number(input.value)
            : input.value.trim(),
        ]),
      );
      if (
        !body.host ||
        !body.ssh_user ||
        !["small", "micro", "LAN"].includes(body.kind) ||
        !["cap_pct", "ram_cap", "disk_cap", "islands"].every(
          (key) => Number.isFinite(body[key]) && body[key] >= (key === "islands" ? 0 : 1),
        ) ||
        body.cap_pct > 80 ||
        !Number.isInteger(body.islands)
      ) {
        nodes.status.textContent = "Complete the form; cap percent must be at most 80.";
        return;
      }
      draft.disabled = true;
      fill(plan);
      nodes.status.textContent = "Drafting…";
      try {
        const commands = list(await api("/api/install/draft", body), "plan");
        if (version !== generation) return;
        nodes.status.textContent = "Review each command. Each Run click grants only that step.";
        for (const command of commands) {
          const result = h("p", { role: "status" });
          const run = h(
            "button",
            {
              class: "btn",
              type: "button",
              onclick: async () => {
                if (run.disabled || version !== generation) return;
                run.disabled = true;
                try {
                  result.textContent = text(
                    await api("/api/install/run", { grant: true, step: command.step }),
                  );
                } catch (error) {
                  result.textContent = error.message;
                } finally {
                  run.disabled = false;
                }
              },
            },
            "Run",
          );
          plan.append(
            h(
              "article",
              { class: "card" },
              h("b", null, `Step ${text(command.step)} · ${text(command.effect)}`),
              h("p", null, text(command.why)),
              h("pre", null, text(command.command)),
              h("p", null, `Undo: ${text(command.undo)}`),
              run,
              result,
            ),
          );
        }
      } catch (error) {
        nodes.status.textContent = `Installer unavailable: ${error.message}`;
      } finally {
        draft.disabled = false;
      }
    });
    fill(nodes.body, form, plan);
    nodes.status.textContent = "Nothing runs until you click Run on a reviewed command.";
  }
  pane("World", async (body) => {
    fill(
      body,
      h(
        "article",
        { class: "card" },
        h("b", null, "Local sanctum"),
        h("p", null, "Your local world on this page."),
      ),
    );
    const islands = list(await api("/api/islands"), "islands");
    body.append(
      ...islands.map((island) =>
        h(
          "article",
          { class: "card" },
          h("b", null, text(island.island || island.id)),
          h(
            "p",
            null,
            `Projection / island · owner ${text(island.owner)} · head ${text(island.head)}`,
          ),
        ),
      ),
    );
    if (!islands.length) body.append(h("p", null, "No projections available."));
  });
  pane("God", async (body) => {
    fill(
      body,
      h("p", null, "Use the existing God power bar for the local sanctum."),
      h(
        "button",
        {
          class: "btn",
          onclick: () => {
            ctx.actions.toggleDrawer(false);
            el("powerbar").querySelector("button")?.focus();
          },
        },
        "Show local powers",
      ),
    );
    let islands = [];
    try {
      islands = list(await api("/api/islands"), "islands");
    } catch {
      /* Optional projection API. */
    }
    const reason = islands.some((island) => island.projection || island.local === false)
      ? "Remote act transport is not available in this desktop edition."
      : "Remote acts need a projection. No projections exist yet.";
    body.append(
      h(
        "span",
        { title: reason },
        h("button", { class: "btn", disabled: true, title: reason }, "Remote acts"),
      ),
      h("p", { class: "hint" }, reason),
    );
  });
  pane("Logs", async (body) => {
    let logs = list(await api("/api/logs"), "entries");
    const filters = {},
      output = h("div", { class: "desktop-log" }),
      controls = h("div", { class: "row" });
    const render = () =>
      fill(
        output,
        filterLogs(
          logs,
          Object.fromEntries(Object.entries(filters).map(([key, input]) => [key, input.value])),
        ).map((row) => h("pre", null, JSON.stringify(row))),
      );
    for (const key of ["node", "island", "code"]) {
      const input = h(
        "select",
        { "aria-label": `Filter by ${key}`, onchange: render },
        h("option", { value: "" }, `All ${key}s`),
        [...new Set(logs.map((row) => row[key]).filter((value) => value != null))]
          .sort()
          .map((value) => h("option", { value }, text(value))),
      );
      input.value = "";
      filters[key] = input;
      controls.append(input);
    }
    const paste = h("textarea", {
        rows: "6",
        "aria-label": "Browser log JSON",
        placeholder: "Paste BEMBE.debug.json() here",
        hidden: true,
      }),
      status = h("p", { role: "status" });
    const submit = h(
      "button",
      {
        class: "btn",
        hidden: true,
        onclick: async () => {
          if (submit.disabled) return;
          submit.disabled = true;
          try {
            await api("/api/logs/import", JSON.parse(paste.value));
            logs = list(await api("/api/logs"), "entries");
            render();
            status.textContent = "Imported. Reopen Logs to refresh filter choices.";
          } catch (error) {
            status.textContent = `Import failed: ${error.message}`;
          } finally {
            submit.disabled = false;
          }
        },
      },
      "Import",
    );
    controls.append(
      h(
        "button",
        {
          class: "btn",
          onclick: () => {
            paste.hidden = false;
            submit.hidden = false;
            paste.focus();
          },
        },
        "Import browser log",
      ),
      h(
        "button",
        {
          class: "btn",
          onclick: async () => {
            try {
              if (!clipboard?.writeText) throw new Error("Clipboard unavailable");
              await clipboard.writeText(logs.map((row) => JSON.stringify(row)).join("\n"));
              status.textContent = "All logs copied.";
            } catch (error) {
              status.textContent = error.message;
            }
          },
        },
        "Copy all",
      ),
    );
    fill(body, controls, paste, submit, status, output);
    render();
  });
  return { el: nav };
}
