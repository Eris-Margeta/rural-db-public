// Async client for the rural.bembe/1 protocol. Transport-agnostic so the queue logic is unit-testable.
// Safe pattern (copied from the aquarium bridge): one in-flight request, queue <= 8, a timeout POISONS the
// client (the outcome of the request is unknown), u64 request ids as BigInt.
export const PROTOCOL = "rural.bembe/1";
export const MAX_QUEUE = 8;
export const MAX_REQUEST_BYTES = 1048576;
const U64 = 18446744073709551615n;
const HEX32 = /^[0-9a-f]{32}$/;

function parseConflictDetail(detail) {
  const match = /^(\d+) conflicting record\(s\):(.*)$/.exec(String(detail));
  if (!match) return { keys: [], omitted: 0 };
  const suffix = / \.\.\. and (\d+) more$/.exec(match[2]);
  const listed = suffix ? match[2].slice(0, suffix.index) : match[2];
  return { keys: listed.split(" ").filter(Boolean), omitted: suffix ? Number(suffix[1]) : 0 };
}

export function parseConflictKeys(detail) {
  return parseConflictDetail(detail).keys;
}

export function failure(code, detail = "", extra = {}) {
  return Object.assign(new Error(detail ? `${code}: ${detail}` : code), {
    code,
    detail,
    ...parseConflictDetail(detail),
    ...extra,
  });
}
export const isTransportError = (e) => String(e?.code || "").startsWith("TRANSPORT_");

function mix(x) {
  x = Math.imul(x ^ (x >>> 16), 0x85ebca6b);
  x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35);
  return (x ^ (x >>> 16)) >>> 0;
}
function strHash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return h >>> 0;
}
/** Deterministic 32-hex request id from (seed, counter). Same inputs => same id. */
export function deriveRequestId(seed, counter) {
  const c = BigInt(counter),
    lo = Number(c & 0xffffffffn),
    hi = Number((c >> 32n) & 0xffffffffn);
  const s = strHash(String(seed));
  let out = "";
  for (let i = 0; i < 4; i++) {
    const w = mix(mix(s + i * 0x9e3779b9) ^ mix(lo + 0x7f4a7c15 * (i + 1)) ^ mix(hi + 0x632be5ab));
    out += w.toString(16).padStart(8, "0");
  }
  return out;
}
export const isRequestId = (s) => typeof s === "string" && HEX32.test(s);
/** u64 decimal seed from any string. */
export function seedToU64(text) {
  let h = 0xcbf29ce484222325n;
  for (const ch of String(text)) {
    h ^= BigInt(ch.codePointAt(0));
    h = (h * 0x100000001b3n) & U64;
  }
  return h.toString();
}

/** Browser transport: a module Worker running worker.mjs. */
export function workerTransport(url = new URL("./worker.mjs", import.meta.url)) {
  const worker = new Worker(url, { type: "module" });
  let waiting = null;
  worker.onmessage = ({ data }) => {
    if (!waiting || data.id !== waiting.id) return;
    const w = waiting;
    waiting = null;
    data.transportError
      ? w.reject(failure("TRANSPORT_WASM", data.transportError))
      : w.resolve(data.text);
  };
  worker.onerror = (ev) => {
    if (waiting) {
      const w = waiting;
      waiting = null;
      w.reject(failure("TRANSPORT_WORKER", ev?.message || "worker error"));
    }
  };
  let n = 0;
  return {
    send: (text) =>
      new Promise((resolve, reject) => {
        const id = ++n;
        waiting = { id, resolve, reject };
        worker.postMessage({ id, text });
      }),
    dispose() {
      worker.terminate();
      if (waiting) {
        waiting.reject(failure("TRANSPORT_DISPOSED"));
        waiting = null;
      }
    },
  };
}

export function createDb({ transport, timeoutMs = 8000, idSeed = "bembe" } = {}) {
  if (!transport || typeof transport.send !== "function")
    throw failure("TRANSPORT_CONFIG", "transport required");
  let disposed = false,
    poison = null,
    seq = 0n,
    pending = 0,
    chain = Promise.resolve(),
    idCounter = 0;
  const observers = new Set();
  let capabilities = Object.freeze({});
  const trace = (t) => {
    for (const f of observers)
      try {
        f(t);
      } catch {}
  };

  function dispose(reason) {
    if (disposed) return;
    disposed = true;
    poison = reason || failure("TRANSPORT_DISPOSED");
    try {
      transport.dispose?.();
    } catch {}
  }
  async function exec(op, args) {
    if (disposed) throw poison || failure("TRANSPORT_DISPOSED");
    if (seq >= U64) throw failure("TRANSPORT_ID_LIMIT");
    const id = String(++seq);
    const text = JSON.stringify({ protocol: PROTOCOL, id, op, args });
    const size = new TextEncoder().encode(text).length;
    if (size > MAX_REQUEST_BYTES) throw failure("TRANSPORT_SIZE", `${size} bytes`);
    let timer;
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    let raw;
    try {
      raw = await Promise.race([
        transport.send(text),
        new Promise((_, rej) => {
          timer = setTimeout(
            () => rej(failure("TRANSPORT_TIMEOUT_UNKNOWN", `${op} timed out`)),
            timeoutMs,
          );
        }),
      ]);
    } catch (e) {
      const err = isTransportError(e) ? e : failure("TRANSPORT_WORKER", String(e?.message || e));
      dispose(err); // outcome unknown => never continue on this client
      trace({ op, ok: false, code: err.code, ms: 0 });
      throw err;
    } finally {
      clearTimeout(timer);
    }
    const ms = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
    let reply;
    try {
      reply = JSON.parse(raw);
    } catch {
      const err = failure("TRANSPORT_REPLY", "bad JSON");
      dispose(err);
      throw err;
    }
    if (reply?.id !== id || typeof reply.ok !== "boolean") {
      const err = failure("TRANSPORT_REPLY", "id mismatch");
      dispose(err);
      throw err;
    }
    if (!reply.ok) {
      const e = reply.error || {};
      trace({ op, ok: false, code: e.code, ms, args });
      throw failure(String(e.code || "invalid_request"), e.detail || "", { op, reply: e });
    }
    // The engine's open query owns the capability names and their implementation levels.
    if (op === "open") capabilities = Object.freeze({ ...reply.result.capabilities });
    trace({ op, ok: true, ms, args, result: reply.result });
    return reply.result;
  }
  function request(op, args = {}) {
    if (disposed) return Promise.reject(poison || failure("TRANSPORT_DISPOSED"));
    if (pending >= MAX_QUEUE) return Promise.reject(failure("TRANSPORT_QUEUE", "queue full"));
    pending++;
    const r = chain
      .then(() => exec(op, args))
      .catch((e) => {
        Object.assign(e, {
          op,
          request_id: args.request_id ?? null,
          branch: args.branch ?? args.target ?? args.from_branch ?? null,
        });
        throw e;
      });
    chain = r.catch(() => {});
    return r.finally(() => {
      pending--;
    });
  }
  const need = (cond, msg) => {
    if (!cond) throw failure("invalid_request", msg);
  };
  const rid = (a) => {
    need(isRequestId(a.request_id), "request_id must be 32 hex");
    return a;
  };
  return {
    request,
    get capabilities() {
      return capabilities;
    },
    get disposed() {
      return disposed;
    },
    get pending() {
      return pending;
    },
    get poison() {
      return poison;
    },
    dispose,
    observe(f) {
      observers.add(f);
      return () => observers.delete(f);
    },
    /** Fresh deterministic 32-hex id (counter + seed). */
    nextId() {
      return deriveRequestId(idSeed, ++idCounter);
    },
    idCounter: () => idCounter,
    open: (a) => request("open", { seed: String(a.seed) }),
    commit: (a) => {
      rid(a);
      need(Array.isArray(a.items) && a.items.length <= 1000, "items");
      return request("commit", a);
    },
    view: (a) => request("view", a),
    changes: (a) => request("changes", { limit: 64, ...a }),
    sql: (a) => request("sql", a),
    traverse: (a) => request("traverse", { depth: 3, ...a }),
    fork: (a) => request("fork", rid(a)),
    drop: (a) => request("drop", rid(a)),
    merge: (a) => request("merge", rid(a)),
    pin: (a) => request("pin", a),
    unpin: (a) => request("unpin", a),
    checkpoint: () => request("checkpoint", {}),
    restore: (a) => request("restore", a),
    grant: (a) => request("grant", rid(a)),
    revoke: (a) => request("revoke", rid(a)),
    stats: () => request("stats", {}),
  };
}
