// WASM worker: one request at a time. Messages: {id, text} -> {id, text} | {id, transportError}.
// ABI (same shape as the aquarium): bembe_input_ptr/bembe_input_capacity/bembe_handle(len)/bembe_output_ptr/bembe_output_len.
const LIMIT = 1048576,
  MEM_LIMIT = 268435456;
let instance,
  busy = false;
const enc = new TextEncoder(),
  dec = new TextDecoder("utf-8", { fatal: true });
async function load() {
  if (instance) return instance.exports;
  const response = await fetch("./bembe.wasm");
  if (!response.ok) throw new Error("WASM unavailable (" + response.status + ")");
  let result;
  try {
    result = await WebAssembly.instantiateStreaming(response.clone(), {});
  } catch {
    result = await WebAssembly.instantiate(await response.arrayBuffer(), {});
  }
  const e = result.instance.exports;
  for (const n of [
    "memory",
    "bembe_input_ptr",
    "bembe_input_capacity",
    "bembe_handle",
    "bembe_output_ptr",
    "bembe_output_len",
  ])
    if (!(n in e)) throw new Error("WASM ABI missing export " + n);
  if (!(e.memory instanceof WebAssembly.Memory) || e.memory.buffer.byteLength > MEM_LIMIT)
    throw new Error("WASM memory limit");
  instance = result.instance;
  return e;
}
function range(mem, p, n) {
  if (!Number.isInteger(p) || !Number.isInteger(n) || p < 0 || n < 0 || p + n > mem.byteLength)
    throw new Error("WASM range");
}
self.onmessage = async ({ data }) => {
  if (busy) {
    self.postMessage({ id: data?.id, transportError: "worker busy" });
    return;
  }
  busy = true;
  try {
    const e = await load();
    const bytes = enc.encode(String(data.text));
    if (bytes.length > e.bembe_input_capacity() || bytes.length > LIMIT)
      throw new Error("WASM input limit");
    const ptr = e.bembe_input_ptr();
    range(e.memory.buffer, ptr, bytes.length);
    new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
    e.bembe_handle(bytes.length);
    const out = e.bembe_output_ptr(),
      len = e.bembe_output_len();
    if (len > LIMIT || e.memory.buffer.byteLength > MEM_LIMIT) throw new Error("WASM output limit");
    range(e.memory.buffer, out, len);
    self.postMessage({ id: data.id, text: dec.decode(new Uint8Array(e.memory.buffer, out, len)) });
  } catch (error) {
    self.postMessage({ id: data?.id, transportError: String((error && error.message) || error) });
  } finally {
    busy = false;
  }
};
