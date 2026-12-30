(function () {
  "use strict";

  const limits = Object.freeze({
    requestBytes: 12288,
    documentBytes: 2048,
    depth: 8,
    mutations: 8,
    documents: 16,
    branches: 4,
    events: 32,
    receipts: 64,
  });
  const clone = (value) => JSON.parse(JSON.stringify(value));
  const bytes = (value) => new TextEncoder().encode(value).length;
  const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
  function fail(code, message, hint) {
    const error = new Error(message);
    error.code = code;
    error.hint = hint;
    throw error;
  }
  function fields(value, allowed, required = allowed) {
    if (!object(value))
      fail(
        "INVALID_PARAMS",
        "Expected a JSON object.",
        "Use one of the editable examples as a starting point.",
      );
    for (const key of Object.keys(value))
      if (!allowed.includes(key))
        fail("UNKNOWN_FIELD", "Unknown field: " + key, "Allowed fields: " + allowed.join(", "));
    for (const key of required)
      if (!own(value, key))
        fail(
          "MISSING_FIELD",
          "Missing field: " + key,
          "Keep the explicit identity and context fields in the example.",
        );
  }
  function identifier(value, name, pattern = /^[a-zA-Z0-9][a-zA-Z0-9:/_.-]{0,95}$/) {
    if (typeof value !== "string" || !pattern.test(value))
      fail(
        "INVALID_ID",
        name + " is not a valid bounded identifier.",
        "Use a short string of letters, digits, colons, slashes, dots, underscores or hyphens.",
      );
    return value;
  }
  function decimal(value, name) {
    if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,8})$/.test(value))
      fail(
        "INVALID_COUNTER",
        name + " must be a decimal string.",
        "Counters are strings so an API need not round large integers through JSON numbers.",
      );
    return Number(value);
  }
  function validateValue(value, depth = 0) {
    if (depth > limits.depth)
      fail(
        "DEPTH_LIMIT",
        "JSON nesting exceeds the demo limit.",
        "Use at most " + limits.depth + " nested levels.",
      );
    if (
      typeof value === "number" &&
      (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))
    )
      fail(
        "NUMBER_RANGE",
        "A number cannot be represented exactly in this browser demo.",
        "Use a decimal string for large integers; monetary examples use checked minor units.",
      );
    if (value && typeof value === "object")
      for (const [key, child] of Object.entries(value)) {
        if (["__proto__", "prototype", "constructor"].includes(key))
          fail(
            "UNSAFE_KEY",
            "This demonstration rejects the object key " + key + ".",
            "Use ordinary document fields.",
          );
        validateValue(child, depth + 1);
      }
  }
  function parseRequest(text) {
    if (typeof text !== "string" || bytes(text) > limits.requestBytes)
      fail(
        "REQUEST_LIMIT",
        "The request exceeds 12 KiB.",
        "Keep this browser fixture small; no oversized request is applied.",
      );
    // The browser model deliberately accepts only canonical safe integer
    // literals. Check their spelling before JSON.parse can round an intent.
    const tokens = text.match(/"(?:\\.|[^"\\])*"|[{}\[\],:]|[^{}\[\],:\s]+/g) || [];
    for (const token of tokens) {
      if (/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/.test(token)) {
        if (!/^(?:0|-?[1-9][0-9]*)$/.test(token))
          fail(
            "NUMBER_LITERAL",
            "This demo accepts only safe integer JSON number literals.",
            "Use strings for decimal values, exponents and signed zero so intent cannot be silently rounded.",
          );
        if (!Number.isSafeInteger(Number(token)))
          fail(
            "NUMBER_RANGE",
            "The integer exceeds the exact browser range.",
            "Use a decimal string for large integers.",
          );
      }
    }
    let value;
    try {
      value = JSON.parse(text);
    } catch (_) {
      fail(
        "INVALID_JSON",
        "The request is not valid JSON.",
        "Check quotes, commas and closing braces. JavaScript expressions and comments are not JSON.",
      );
    }
    // Native JSON.parse accepts duplicate keys. Reject those explicitly before
    // interpreting the envelope, including equivalent escaped key spellings.
    const stack = [];
    for (const token of tokens) {
      if (token === "{" || token === "[")
        stack.push({ object: token === "{", key: token === "{", seen: new Set() });
      else if (token === "}" || token === "]") stack.pop();
      else if (stack.length) {
        const current = stack[stack.length - 1];
        if (current.object && token === ",") current.key = true;
        else if (current.object && token === ":") current.key = false;
        else if (current.object && current.key && token[0] === '"') {
          const key = JSON.parse(token);
          if (current.seen.has(key))
            fail(
              "DUPLICATE_FIELD",
              "Duplicate JSON field: " + key,
              "Every object key must occur once.",
            );
          current.seen.add(key);
        }
      }
    }
    validateValue(value);
    fields(value, ["jsonrpc", "id", "method", "params"]);
    if (
      value.jsonrpc !== "2.0" ||
      typeof value.method !== "string" ||
      !object(value.params) ||
      !(
        (typeof value.id === "string" && value.id.length <= 64) ||
        (typeof value.id === "number" && Number.isSafeInteger(value.id))
      )
    )
      fail(
        "INVALID_ENVELOPE",
        "Use a JSON-RPC-style request envelope.",
        "Include jsonrpc: 2.0, an id, a method and a params object.",
      );
    return value;
  }
  function canonical(value) {
    if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
    if (object(value))
      return (
        "{" +
        Object.keys(value)
          .sort()
          .map((key) => JSON.stringify(key) + ":" + canonical(value[key]))
          .join(",") +
        "}"
      );
    return JSON.stringify(value);
  }
  function context(params) {
    if (params.authorization_epoch !== "1" || params.catalog_version !== "1")
      fail(
        "STALE_CONTEXT",
        "This fixture uses authorization epoch 1 and catalog version 1.",
        "These counters do not authenticate anyone. The demo uses one fixed, synthetic application context.",
      );
  }
  const seedEvents = [
    { event_id: "E041", scope: "atlas", release: "r17", kind: "signup" },
    { event_id: "E042", scope: "atlas", release: "r17", kind: "signup" },
    { event_id: "E043", scope: "atlas", release: "r17", kind: "signup" },
    { event_id: "E044", scope: "atlas", release: "r17", kind: "purchase" },
    { event_id: "E045", scope: "atlas", release: "r16", kind: "signup" },
    { event_id: "E046", scope: "boreal", release: "r17", kind: "signup" },
  ];

  class Simulation {
    constructor() {
      this.sequence = 0;
      this.branches = new Map([
        [
          "1",
          {
            id: "1",
            parent: null,
            head: 0,
            documents: new Map([
              [
                "products/notebook",
                { title: "Field notebook", price_minor: 1900, currency: "EUR", stock: 24 },
              ],
              ["projects/atlas", { name: "Atlas", stage: "preview" }],
            ]),
          },
        ],
      ]);
      this.receipts = new Map();
      this.events = new Map(
        seedEvents.map((event) => {
          const value = { source_id: "fixture", ...clone(event) };
          const receipt = {
            sequence: "0",
            source_id: "fixture",
            event_id: event.event_id,
            durability: "memory-only simulation",
            origin: "seeded fixture",
          };
          return [
            JSON.stringify(["fixture", event.event_id]),
            { event: value, signature: canonical(value), receipt },
          ];
        }),
      );
    }
    branch(id) {
      decimal(id, "branch_id");
      const branch = this.branches.get(id);
      if (!branch)
        fail(
          "BRANCH_NOT_FOUND",
          "Branch " + id + " does not exist.",
          "Fork an existing branch, or choose main (1).",
        );
      return branch;
    }
    admitReceipt() {
      if (this.receipts.size >= limits.receipts)
        fail(
          "RECEIPT_LIMIT",
          "This fixture has reached its receipt limit.",
          "Reset the demonstration; real receipt retention needs an explicit policy.",
        );
    }
    identity(params, scope, method) {
      identifier(params.request_id, "request_id", /^[0-9a-f]{32}$/);
      const key = scope + ":" + params.request_id;
      const signature = canonical({ method, params });
      const prior = this.receipts.get(key);
      if (prior && prior.signature !== signature)
        fail(
          "IDEMPOTENCY_CONFLICT",
          "That scoped request identity already names different intent.",
          "Retry the original request unchanged, or use a new request_id for a new operation.",
        );
      return { key, signature, prior };
    }
    commit(identity, branch, extra = {}) {
      const receipt = {
        sequence: String(this.sequence),
        branch_id: branch.id,
        head: String(branch.head),
        durability: "memory-only simulation",
      };
      const result = { ...extra, receipt, replayed: false };
      this.receipts.set(identity.key, { signature: identity.signature, result: clone(result) });
      return result;
    }
    execute(request) {
      const p = request.params;
      const common = ["authorization_epoch", "catalog_version"];
      if (["get", "transact", "fork"].includes(request.method)) context(p);
      if (request.method === "get") {
        fields(p, [...common, "branch_id", "key"]);
        const branch = this.branch(p.branch_id);
        identifier(p.key, "key");
        if (!branch.documents.has(p.key))
          fail(
            "NOT_FOUND",
            "No record exists at " + p.key + ".",
            "Create the record first, or inspect the visible state for an existing key.",
          );
        return {
          branch_id: branch.id,
          head: String(branch.head),
          key: p.key,
          value: clone(branch.documents.get(p.key)),
        };
      }
      if (request.method === "transact") {
        fields(p, [...common, "request_id", "branch_id", "expected_head", "mutations"]);
        const branch = this.branch(p.branch_id);
        const identity = this.identity(p, "branch:" + branch.id, request.method);
        if (identity.prior) return { ...clone(identity.prior.result), replayed: true };
        if (decimal(p.expected_head, "expected_head") !== branch.head)
          fail(
            "HEAD_CONFLICT",
            "The branch head has changed to " + branch.head + ".",
            "Read current state and load a fresh example before submitting new intent.",
          );
        if (
          !Array.isArray(p.mutations) ||
          p.mutations.length < 1 ||
          p.mutations.length > limits.mutations
        )
          fail(
            "MUTATION_LIMIT",
            "Use between 1 and 8 mutations.",
            "A batch is atomic: if any item fails, none are applied.",
          );
        this.admitReceipt();
        const next = new Map(branch.documents);
        for (const mutation of p.mutations) {
          if (!object(mutation) || Object.keys(mutation).length !== 1)
            fail(
              "INVALID_MUTATION",
              "Each mutation needs exactly one create, put or delete operation.",
              "Put replaces the complete value; it is not a patch operation.",
            );
          const kind = Object.keys(mutation)[0];
          if (!["create", "put", "delete"].includes(kind))
            fail("INVALID_MUTATION", "Unknown mutation: " + kind, "Use create, put or delete.");
          const item = mutation[kind];
          fields(item, kind === "delete" ? ["key"] : ["key", "value"]);
          identifier(item.key, "key");
          if (kind === "create" && next.has(item.key))
            fail(
              "ALREADY_EXISTS",
              "The record already exists: " + item.key,
              "Use put to replace it, or choose a different key.",
            );
          if (kind === "delete" && !next.has(item.key))
            fail(
              "NOT_FOUND",
              "Cannot delete a missing record: " + item.key,
              "Inspect the selected branch first.",
            );
          if (kind === "delete") next.delete(item.key);
          else {
            if (!object(item.value) || bytes(JSON.stringify(item.value)) > limits.documentBytes)
              fail(
                "DOCUMENT_LIMIT",
                "A demo document must be an object of at most 2 KiB.",
                "Nested JSON is supported within the request depth limit.",
              );
            next.set(item.key, clone(item.value));
          }
          if (next.size > limits.documents)
            fail(
              "RECORD_LIMIT",
              "This branch exceeds 16 documents.",
              "Delete a record or reset this bounded demonstration.",
            );
        }
        this.sequence++;
        branch.documents = next;
        branch.head = this.sequence;
        return this.commit(identity, branch, { applied: p.mutations.length });
      }
      if (request.method === "fork") {
        fields(p, [
          ...common,
          "request_id",
          "source_branch_id",
          "target_branch_id",
          "expected_source_head",
        ]);
        const source = this.branch(p.source_branch_id);
        const identity = this.identity(p, "fork:" + source.id, request.method);
        if (identity.prior) return { ...clone(identity.prior.result), replayed: true };
        if (decimal(p.expected_source_head, "expected_source_head") !== source.head)
          fail(
            "HEAD_CONFLICT",
            "The source branch has moved.",
            "Fork from the head you actually inspected.",
          );
        if (
          decimal(p.target_branch_id, "target_branch_id") === 0 ||
          this.branches.has(p.target_branch_id)
        )
          fail(
            "BRANCH_EXISTS",
            "Choose an unused positive branch ID.",
            "The next example selects the next available ID.",
          );
        if (this.branches.size >= limits.branches)
          fail(
            "BRANCH_LIMIT",
            "This fixture allows four branches.",
            "Reset to explore a different lineage.",
          );
        this.admitReceipt();
        this.sequence++;
        const branch = {
          id: p.target_branch_id,
          parent: source.id,
          head: this.sequence,
          documents: new Map(source.documents),
        };
        this.branches.set(branch.id, branch);
        return this.commit(identity, branch, { source_branch_id: source.id, isolated: true });
      }
      if (request.method === "ingest") {
        fields(p, ["source_id", "event_id", "scope", "release", "kind"]);
        for (const key of ["source_id", "event_id", "release"]) identifier(p[key], key);
        if (p.scope !== "atlas")
          fail(
            "SCOPE_DENIED",
            "The fixed demo context can submit only Atlas events.",
            "Changing a JSON scope does not grant authority.",
          );
        if (!["signup", "purchase"].includes(p.kind))
          fail(
            "INVALID_EVENT",
            "The demo permits signup or purchase events.",
            "This is a synthetic source contract, not a production ingestion schema.",
          );
        const key = JSON.stringify([p.source_id, p.event_id]);
        const signature = canonical(p);
        const prior = this.events.get(key);
        if (prior) {
          if (prior.signature !== signature)
            fail(
              "IDEMPOTENCY_CONFLICT",
              "This source/event identity already names a different event.",
              "Keep identity stable for a retry; changed content needs an explicit correction policy.",
            );
          return { accepted: false, duplicate: true, receipt: clone(prior.receipt) };
        }
        if (this.events.size >= limits.events)
          fail(
            "EVENT_LIMIT",
            "This fixture is limited to 32 events.",
            "Capacity must reject new work explicitly; reset the demo to continue.",
          );
        this.sequence++;
        const receipt = {
          sequence: String(this.sequence),
          source_id: p.source_id,
          event_id: p.event_id,
          durability: "memory-only simulation",
        };
        this.events.set(key, { event: clone(p), signature, receipt });
        return { accepted: true, duplicate: false, receipt: clone(receipt) };
      }
      if (request.method === "oracle.query") {
        fields(p, ["scope", "where", "max_records"]);
        fields(p.where, ["kind", "release"]);
        if (p.scope !== "atlas")
          fail(
            "SCOPE_DENIED",
            "The fixed demo context can query only Atlas.",
            "In a real service, host-granted authority is checked independently of model output.",
          );
        if (!["signup", "purchase"].includes(p.where.kind))
          fail(
            "INVALID_FILTER",
            "The kind filter must be signup or purchase.",
            "This demonstration executes a typed count, not arbitrary query text.",
          );
        identifier(p.where.release, "release");
        if (!Number.isInteger(p.max_records) || p.max_records < 1 || p.max_records > limits.events)
          fail(
            "WORK_LIMIT",
            "max_records must be between 1 and 32.",
            "Input work is bounded separately from the small output count.",
          );
        const scope = Array.from(this.events.values())
          .map((entry) => entry.event)
          .filter((event) => event.scope === p.scope);
        if (scope.length > p.max_records)
          fail(
            "WORK_LIMIT",
            "The scoped input exceeds this request's work budget.",
            "Increase max_records within the demo limit; a partial scan must not pretend to be an exact total.",
          );
        const matching = scope.filter(
          (event) => event.kind === p.where.kind && event.release === p.where.release,
        );
        return {
          count: matching.length,
          unit: "synthetic " + p.where.kind + " events",
          context: {
            scope: p.scope,
            snapshot_sequence: String(this.sequence),
            definition: "demo-count/v1",
            coverage: "fixed synthetic fixture only",
            scanned: scope.length,
            max_records: p.max_records,
          },
          evidence: matching.map((event) => ({
            source_id: event.source_id,
            event_id: event.event_id,
          })),
        };
      }
      fail(
        "METHOD_NOT_FOUND",
        "This demo does not implement " + request.method + ".",
        "Available methods: get, transact, fork, ingest and oracle.query.",
      );
    }
    run(text) {
      let request;
      try {
        request = parseRequest(text);
        return { jsonrpc: "2.0", id: request.id, simulation: true, result: this.execute(request) };
      } catch (error) {
        return {
          jsonrpc: "2.0",
          id: request ? request.id : null,
          simulation: true,
          error: {
            code: error.code || "INVALID_REQUEST",
            message: error.code ? error.message : "The request could not be interpreted.",
            hint: error.hint || "Reset the fixture and start from an example.",
          },
        };
      }
    }
    state(branchID = "1") {
      const branch = this.branch(branchID);
      return {
        sequence: String(this.sequence),
        selected_branch: { id: branch.id, parent: branch.parent, head: String(branch.head) },
        documents: Array.from(branch.documents, ([key, value]) => ({ key, value: clone(value) })),
        branches: Array.from(this.branches.values(), (item) => ({
          id: item.id,
          parent: item.parent,
          head: String(item.head),
          records: item.documents.size,
        })),
        analytics: {
          fixture_events: this.events.size,
          atlas_events: Array.from(this.events.values()).filter(
            (entry) => entry.event.scope === "atlas",
          ).length,
        },
        replay_receipts: this.receipts.size,
      };
    }
  }

  function example(model, kind, branchID, serial = 1) {
    const branch = model.branch(branchID);
    const key = branch.documents.has("tasks/review") ? "tasks/review" : "products/notebook";
    const envelope = { jsonrpc: "2.0", id: serial, method: "get", params: {} };
    const ctx = { authorization_epoch: "1", catalog_version: "1" };
    const transaction = {
      request_id: serial.toString(16).padStart(32, "0"),
      ...ctx,
      branch_id: branchID,
      expected_head: String(branch.head),
    };
    if (kind === "read") envelope.params = { ...ctx, branch_id: branchID, key };
    else if (["create", "update", "delete"].includes(kind)) {
      envelope.method = "transact";
      let mutation;
      if (kind === "create")
        mutation = {
          create: {
            key: "tasks/review",
            value: { title: "Review the launch", status: "open", owner: "Atlas" },
          },
        };
      else if (kind === "delete") mutation = { delete: { key } };
      else
        mutation = {
          put: {
            key,
            value: {
              ...(branch.documents.get(key) || {}),
              ...(key === "products/notebook" ? { price_minor: 2450 } : { status: "reviewed" }),
            },
          },
        };
      envelope.params = { ...transaction, mutations: [mutation] };
    } else if (kind === "fork") {
      envelope.method = "fork";
      envelope.params = {
        request_id: transaction.request_id,
        ...ctx,
        source_branch_id: branchID,
        target_branch_id: String(Math.max(...Array.from(model.branches.keys(), Number)) + 1),
        expected_source_head: String(branch.head),
      };
    } else if (kind === "ingest") {
      envelope.method = "ingest";
      envelope.params = {
        source_id: "website",
        event_id: "signup-100",
        scope: "atlas",
        release: "r17",
        kind: "signup",
      };
    } else if (kind === "oracle") {
      envelope.method = "oracle.query";
      envelope.params = {
        scope: "atlas",
        where: { kind: "signup", release: "r17" },
        max_records: 16,
      };
    }
    return envelope;
  }

  const exported = Object.freeze({ Simulation, example, parseRequest, limits });
  if (typeof module !== "undefined" && module.exports) module.exports = exported;
  if (typeof document === "undefined") return;

  const controllers = new Map();
  const descriptions = {
    create: ["Create a record", "Create requires an absent key. A failed batch changes nothing."],
    read: ["Read the selected world", "A read names its branch and reports the head it observed."],
    update: [
      "Replace a value",
      "Put replaces the whole document. An expected head protects new writes from stale context.",
    ],
    delete: [
      "Delete a record",
      "Deletion requires an existing key in this branch; sibling worlds keep their own view.",
    ],
    fork: [
      "Fork, then change the child",
      "Run this request, then try an update. Switch to main to compare the isolated values.",
    ],
    ingest: [
      "Accept one synthetic event",
      "Source + event identity gives the retry meaning. This response is memory-only, never a durable receipt.",
    ],
    retry: [
      "Retry the same event",
      "The original event identity returns its original receipt; the count does not increase.",
    ],
    oracle: [
      "Compute a bounded answer",
      "A fixed Atlas scope filters the fixture. The result includes its snapshot, work and contributing event IDs.",
    ],
  };

  function attach(root) {
    let model = new Simulation();
    let selected = "1";
    let serial = 1;
    let current = "create";
    let lastIngest = null;
    const editor = root.querySelector("[data-pg-request]");
    const response = root.querySelector("[data-pg-response]");
    const state = root.querySelector("[data-pg-state]");
    const branchSelect = root.querySelector("[data-pg-branch]");
    const status = root.querySelector("[data-pg-status]");
    const note = root.querySelector("[data-pg-note]");
    root.classList.add("playground-ready");
    root.querySelectorAll("[data-pg-hidden-until-js]").forEach((n) => {
      n.hidden = false;
    });
    root.querySelectorAll("button,select,textarea").forEach((control) => {
      control.disabled = false;
    });
    function message(text, error = false) {
      status.textContent = text;
      status.dataset.tone = error ? "error" : "ok";
    }
    function resetResponse() {
      response.textContent =
        '{\n  "simulation": true,\n  "status": "Ready. No request has run."\n}';
      response.parentElement.dataset.tone = "idle";
    }
    function updateState() {
      const snapshot = model.state(selected);
      state.textContent = JSON.stringify(snapshot, null, 2);
      branchSelect.replaceChildren();
      for (const branch of snapshot.branches) {
        const option = document.createElement("option");
        option.value = branch.id;
        option.textContent =
          (branch.id === "1" ? "Main" : "Branch " + branch.id) + " · head " + branch.head;
        branchSelect.append(option);
      }
      branchSelect.value = selected;
      root.querySelector("[data-pg-sequence]").textContent = snapshot.sequence;
      root.querySelector("[data-pg-records]").textContent = snapshot.documents.length;
      root.querySelector("[data-pg-events]").textContent = snapshot.analytics.fixture_events;
      root.querySelector('[data-pg-example="retry"]').disabled = !lastIngest;
    }
    function load(kind) {
      if (kind === "retry" && !lastIngest) return;
      current = kind;
      const value =
        kind === "retry"
          ? { ...clone(lastIngest), id: serial++ }
          : example(model, kind, selected, serial++);
      editor.value = JSON.stringify(value, null, 2);
      root.querySelector("[data-pg-method]").textContent = value.method;
      root.querySelector("[data-pg-example-title]").textContent = descriptions[kind][0];
      note.textContent = descriptions[kind][1];
      root
        .querySelectorAll("[data-pg-example]")
        .forEach((button) =>
          button.setAttribute("aria-pressed", String(button.dataset.pgExample === kind)),
        );
      message("Example loaded. Edit the JSON, then run the simulation.");
    }
    function run() {
      const result = model.run(editor.value);
      response.textContent = JSON.stringify(result, null, 2);
      response.parentElement.dataset.tone = result.error ? "error" : "ok";
      if (!result.error) {
        const request = parseRequest(editor.value);
        if (request.method === "fork") selected = request.params.target_branch_id;
        else if (["get", "transact"].includes(request.method)) selected = request.params.branch_id;
        if (request.method === "ingest") lastIngest = clone(request);
      }
      updateState();
      message(
        result.error
          ? result.error.code + ": " + result.error.message
          : "Simulation complete. " +
              (result.result.duplicate || result.result.replayed
                ? "Original outcome replayed; no second write."
                : "Inspect the response and current state."),
        !!result.error,
      );
    }
    async function click(event) {
      const button = event.target.closest("button");
      if (!button || !root.contains(button) || button.disabled) return;
      if (button.dataset.pgExample) {
        load(button.dataset.pgExample);
        return;
      }
      const action = button.dataset.pgAction;
      if (action === "run") run();
      else if (action === "format") {
        try {
          editor.value = JSON.stringify(parseRequest(editor.value), null, 2);
          message("JSON formatted. No operation was executed.");
        } catch (error) {
          message(error.message, true);
        }
      } else if (action === "reset") {
        model = new Simulation();
        selected = "1";
        serial = 1;
        lastIngest = null;
        resetResponse();
        updateState();
        load("create");
        message("Fixture reset. No data was persisted.");
      } else if (action === "copy") {
        try {
          await navigator.clipboard.writeText(response.textContent);
          if (root.isConnected) message("Response copied.");
        } catch (_) {
          if (root.isConnected)
            message("Clipboard unavailable. Select and copy the response text instead.", true);
        }
      }
    }
    function keydown(event) {
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        run();
      }
    }
    function change() {
      selected = branchSelect.value;
      updateState();
      load(current === "retry" ? "read" : current);
    }
    root.addEventListener("click", click);
    editor.addEventListener("keydown", keydown);
    branchSelect.addEventListener("change", change);
    resetResponse();
    updateState();
    load("create");
    return {
      destroy() {
        root.removeEventListener("click", click);
        editor.removeEventListener("keydown", keydown);
        branchSelect.removeEventListener("change", change);
      },
    };
  }
  function initialize() {
    document.querySelectorAll("[data-playground]").forEach((root) => {
      if (!controllers.has(root)) controllers.set(root, attach(root));
    });
  }
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", initialize, { once: true });
  else initialize();
})();
