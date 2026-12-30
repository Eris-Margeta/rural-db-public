// Session diagnostics retain exactly the keys supplied by the engine.
export function createDebug({
  console: output = globalThis.console,
  navigator: browser = globalThis.navigator,
  now = () => new Date(),
} = {}) {
  const entries = [];
  const clone = (value) =>
    JSON.parse(JSON.stringify(value, (_, v) => (typeof v === "bigint" ? String(v) : v)));
  const line = (r) =>
    `${r.t} tick=${r.tick} branch=${r.branch} request_id=${r.request_id} [bembe] ${r.op} ${r.code}: ${JSON.stringify(r.detail)} keys=${r.omitted > 0 ? `<${r.keys.join(" ")}> (+${r.omitted} omitted)` : JSON.stringify(r.keys)} extra=${JSON.stringify(r.extra)}`;
  function record(kind, error, ctx = {}) {
    const r = clone({
      t: now().toISOString(),
      tick: ctx.tick ?? null,
      branch: error?.branch ?? ctx.branch ?? null,
      request_id: error?.request_id ?? ctx.request_id ?? null,
      op: error?.op || ctx.op || kind,
      code: error?.code || error?.name || "error",
      detail: String(error?.detail ?? error?.message ?? error ?? ""),
      keys: error?.keys || [],
      ...(error?.omitted > 0 ? { omitted: error.omitted } : {}),
      extra: { kind, ...ctx.extra },
    });
    entries.push(r);
    if (entries.length > 500) entries.shift();
    output?.error?.(`[bembe] ${r.op} ${r.code}: ${r.detail} keys=${JSON.stringify(r.keys)}`);
    return clone(r);
  }
  const list = () => clone(entries);
  const text = () => entries.map(line).join("\n");
  const json = () => JSON.stringify(entries, null, 2);
  async function copy() {
    const value = text();
    try {
      if (!browser?.clipboard?.writeText) throw new Error("Clipboard unavailable");
      await browser.clipboard.writeText(value);
    } catch {
      output?.group?.("BEMBE debug log");
      try {
        output?.log?.(value);
      } finally {
        output?.groupEnd?.();
      }
    }
    return value;
  }
  return {
    record,
    list,
    text,
    json,
    copy,
    clear() {
      entries.length = 0;
    },
  };
}
export const debug = createDebug();
