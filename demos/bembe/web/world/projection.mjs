import { worldFromView } from "./state.mjs";

const fail = (message) => {
  throw new Error("Projection unavailable: " + message);
};
export function projectionFromEnvelope(p, island, previous = null) {
  if (p?.proto !== "rural.bembe.sync/1" || p.island !== island || !/^[\w.-]+\/\d+$/.test(p.island))
    fail("identity/protocol");
  if (
    !Number.isSafeInteger(p.epoch) ||
    p.epoch < 1 ||
    !Number.isSafeInteger(p.head) ||
    p.head < 0 ||
    !/^[a-f0-9]{64}$/.test(p.hash)
  )
    fail("epoch/head/hash");
  if (
    p.view?.head !== p.head ||
    p.view?.hash !== p.hash ||
    Number(p.view?.docs?.world?.now?.tick) !== p.tick ||
    !Number.isSafeInteger(p.tick) ||
    p.tick < 0
  )
    fail("envelope/view disagreement");
  if (
    previous &&
    (p.epoch < previous.epoch ||
      (p.epoch === previous.epoch &&
        (p.head < previous.head ||
          p.tick < previous.tick ||
          (p.head === previous.head && p.hash !== previous.hash))))
  )
    fail("stale or conflicting head");
  const validateNumbers = (value) => {
    if (typeof value === "number" && !Number.isFinite(value)) fail("numeric value");
    if (value && typeof value === "object")
      for (const nested of Object.values(value)) validateNumbers(nested);
  };
  validateNumbers(p.view);
  for (const value of Object.values(p.view.cells || {}))
    if (
      !(typeof value === "string" && /^-?\d+$/.test(value)) &&
      !(typeof value === "number" && Number.isSafeInteger(value))
    )
      fail("cell value");
  const identity = { island: p.island, epoch: p.epoch, branch: p.view.branch, pin: null };
  const model = worldFromView(p.view, identity);
  for (const col of ["bembe", "structures", "nodes"])
    for (const record of Object.values(p.view.docs[col] || {})) {
      if (
        !Number.isInteger(record.x) ||
        !Number.isInteger(record.y) ||
        !model.idx ||
        record.x < 0 ||
        record.y < 0 ||
        record.x >= model.w ||
        record.y >= model.h
      )
        fail("entity coordinates");
      for (const value of Object.values(record))
        if (typeof value === "number" && !Number.isFinite(value)) fail("numeric value");
    }
  return { ...p, identity, model };
}
export const displayedView = (S) =>
  S.watch ? (S.watch.projection?.view ?? null) : S.pinView?.view || S.live;
export const displayedIdentity = (S) =>
  S.watch?.projection?.identity || {
    island: "local",
    epoch: S.displayEpoch || 1,
    branch: S.branch,
    pin: S.pinView?.pin ?? null,
  };

export function createWatch({ request = globalThis.fetch, update, interval = 5000 }) {
  let timer,
    controller,
    generation = 0,
    current = null;
  const stop = () => {
    generation++;
    clearTimeout(timer);
    controller?.abort();
    current = null;
  };
  async function poll(token) {
    if (token !== generation || !current) return;
    const abort = new AbortController();
    controller = abort;
    const deadline = setTimeout(() => abort.abort(), 4000);
    try {
      const response = await request(
        `/api/nodes/${encodeURIComponent(current.node)}/proj/${encodeURIComponent(current.island)}`,
        { signal: abort.signal },
      );
      if (!response.ok) throw new Error(`proxy HTTP ${response.status}`);
      const envelope = await response.json();
      if (token !== generation) return;
      current.projection = projectionFromEnvelope(envelope, current.island, current.projection);
      current.status = `Watching ${current.island} · owner tick ${current.projection.tick}`;
    } catch (error) {
      if (token !== generation) return;
      current.status = `${current.projection ? "Stale / disconnected" : "Watch unavailable"}: ${error.message}`;
    } finally {
      clearTimeout(deadline);
    }
    if (token !== generation) return;
    update({ ...current });
    timer = setTimeout(() => void poll(token), interval);
  }
  return {
    async watch(node, island) {
      stop();
      current = { node, island, projection: null, status: "Connecting…" };
      update({ ...current });
      await poll(generation);
    },
    stop,
  };
}

export async function commitFreshAct(db, args, rebuild, freshView) {
  try {
    return { result: await db.commit(args), args };
  } catch (error) {
    if (error.code !== "head_conflict" || !rebuild) throw error;
    const view = await freshView(),
      built = rebuild(view);
    const fresh = {
      ...args,
      expected_head: view.head,
      authority: built.authority,
      items: built.items,
    };
    return { result: await db.commit(fresh), args: fresh, built };
  }
}
