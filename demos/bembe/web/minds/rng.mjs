// Deterministic PRNG for the minds. State travels as a u64 decimal string in world/now.rng.
// One BigInt conversion per tick (splitmix64 -> sfc32 seeds); inside the tick everything is u32 math.
const M64 = (1n << 64n) - 1n;

export function hashStr(s) {
  s = String(s);
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  h ^= h >>> 13;
  h = Math.imul(h, 0x5bd1e995) >>> 0;
  h ^= h >>> 15;
  return h >>> 0;
}
export function hash3(a, b, c) {
  let h = Math.imul((a | 0) ^ 0x9e3779b9, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h ^ (b | 0), 0xc2b2ae35);
  h ^= h >>> 16;
  h = Math.imul(h ^ (c | 0), 0x27d4eb2f);
  h ^= h >>> 15;
  return h >>> 0;
}
function splitmix(v) {
  v = (v + 0x9e3779b97f4a7c15n) & M64;
  let z = v;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & M64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & M64;
  return [v, (z ^ (z >> 31n)) & M64];
}
export function toU64(s) {
  try {
    return BigInt(String(s)) & M64;
  } catch {
    return BigInt(hashStr(s)) | 1n;
  }
}
export function makeRng(u64) {
  let v = toU64(u64),
    z;
  const st = [];
  for (let i = 0; i < 2; i++) {
    [v, z] = splitmix(v);
    st.push(Number(z & 0xffffffffn) >>> 0, Number(z >> 32n) >>> 0);
  }
  let [a, b, c, d] = st;
  const u32 = () => {
    const t = (((a + b) >>> 0) + d) >>> 0;
    d = (d + 1) >>> 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) >>> 0;
    c = ((c << 21) | (c >>> 11)) >>> 0;
    c = (c + t) >>> 0;
    return t >>> 0;
  };
  for (let i = 0; i < 12; i++) u32();
  const r = {
    u32,
    f: () => u32() / 4294967296,
    int: (n) => (n <= 1 ? 0 : Math.floor((u32() / 4294967296) * n)),
    range: (lo, hi) => lo + Math.floor((u32() / 4294967296) * (hi - lo + 1)),
    chance: (p) => u32() / 4294967296 < p,
    pick: (arr) => arr[Math.floor((u32() / 4294967296) * arr.length)],
    state: () => ((BigInt(u32()) << 32n) | BigInt(u32())).toString(),
  };
  return r;
}
