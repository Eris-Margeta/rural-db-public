//! Chunk-parallel BLAKE3 (default mode, 32-byte digest) for the storage layer.
//! Compresses N 1 KiB chunks at once with `@Vector` lanes (one chunk per lane) and merges the
//! chaining values in the exact BLAKE3 tree order. std.crypto.hash.Blake3 is the scalar reference:
//! the digest is byte-identical for every input length, so every stored blob keeps its name
//! (DATASAFE P1). Below `wide_threshold` bytes callers use std; `hash` itself is correct at any length.
const std = @import("std");
const builtin = @import("builtin");

const chunk_len = 1024;
const block_len = 64;
const chunk_start: u32 = 1;
const chunk_end: u32 = 2;
const parent: u32 = 4;
const root: u32 = 8;

/// Widest lane count the target suggests (4 on baseline x86_64 and NEON, 8 with AVX2; the transposes support 4 and 8).
pub const lanes: usize = blk: {
    const s = std.simd.suggestVectorLength(u32) orelse 4;
    break :blk std.math.clamp(s, 4, 8);
};

/// Lengths at or above this go through the wide path in callers.
/// 4096 B is the first full 4-lane vector width.
pub const wide_threshold: usize = 4096;

/// Lengths at or above this spread aligned 64-chunk subtrees across `std.Thread` workers
/// (zero heap allocation; any failed thread spawn runs its slice on the caller, DATASAFE P2).
pub const parallel_threshold: usize = 256 * 1024;

/// Maximum worker threads used by `hash` for large buffers (bounded stack storage, no allocator).
pub const max_hash_threads: usize = 8;

/// Default thread cap for `hash` at or above `parallel_threshold`.
pub const default_hash_threads: usize = 8;

const iv = [8]u32{ 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };

const schedule = [7][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 },
    .{ 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1 },
    .{ 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6 },
    .{ 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4 },
    .{ 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7 },
    .{ 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13 },
};

const has_byte_shuffle = switch (builtin.cpu.arch) {
    .x86_64, .x86 => std.Target.x86.featureSetHas(builtin.cpu.features, .ssse3),
    .aarch64, .aarch64_be => true,
    else => false,
};

inline fn rotr(comptime T: type, x: T, comptime n: u5) T {
    @setRuntimeSafety(false);
    if (T == u32) return std.math.rotr(u32, x, n);
    const l = @typeInfo(T).vector.len;
    if (n == 16) {
        // 16-bit word swap within each 32-bit lane (pshuflw+pshufhw on SSE2, pshufb on SSSE3+, rev32 on NEON)
        const H = @Vector(l * 2, u16);
        const halves: H = @bitCast(x);
        const mask = comptime blk: {
            var mk: [l * 2]i32 = undefined;
            for (0..l) |w| {
                mk[w * 2] = @intCast(w * 2 + 1);
                mk[w * 2 + 1] = @intCast(w * 2);
            }
            break :blk mk;
        };
        return @bitCast(@shuffle(u16, halves, undefined, @as(@Vector(l * 2, i32), mask)));
    }
    if (n == 8 and comptime has_byte_shuffle) {
        // whole-byte rotation via pshufb / tbl when hardware byte shuffle is available
        const B = @Vector(l * 4, u8);
        const bytes: B = @bitCast(x);
        const mask = comptime blk: {
            @setEvalBranchQuota(100000);
            var mk: [l * 4]i32 = undefined;
            for (0..l) |w| for (0..4) |i| {
                mk[w * 4 + i] = @intCast(w * 4 + (i + 1) % 4);
            };
            break :blk mk;
        };
        return @bitCast(@shuffle(u8, bytes, undefined, @as(@Vector(l * 4, i32), mask)));
    }
    const r: @Vector(l, u5) = @splat(n);
    const s: @Vector(l, u5) = @splat(@intCast(32 - @as(u6, n)));
    return (x >> r) | (x << s);
}

inline fn roundHalf(comptime T: type, v: *[16]T, comptime idx: [16]usize, m: *const [16]T, comptime s: [8]u8) void {
    @setRuntimeSafety(false);
    inline for (0..4) |i| v[idx[i]] = v[idx[i]] +% m[s[i * 2]];
    inline for (0..4) |i| v[idx[i]] = v[idx[i]] +% v[idx[i + 4]];
    inline for (0..4) |i| v[idx[i + 12]] ^= v[idx[i]];
    inline for (0..4) |i| v[idx[i + 12]] = rotr(T, v[idx[i + 12]], 16);
    inline for (0..4) |i| v[idx[i + 8]] = v[idx[i + 8]] +% v[idx[i + 12]];
    inline for (0..4) |i| v[idx[i + 4]] ^= v[idx[i + 8]];
    inline for (0..4) |i| v[idx[i + 4]] = rotr(T, v[idx[i + 4]], 12);

    inline for (0..4) |i| v[idx[i]] = v[idx[i]] +% m[s[i * 2 + 1]];
    inline for (0..4) |i| v[idx[i]] = v[idx[i]] +% v[idx[i + 4]];
    inline for (0..4) |i| v[idx[i + 12]] ^= v[idx[i]];
    inline for (0..4) |i| v[idx[i + 12]] = rotr(T, v[idx[i + 12]], 8);
    inline for (0..4) |i| v[idx[i + 8]] = v[idx[i + 8]] +% v[idx[i + 12]];
    inline for (0..4) |i| v[idx[i + 4]] ^= v[idx[i + 8]];
    inline for (0..4) |i| v[idx[i + 4]] = rotr(T, v[idx[i + 4]], 7);
}

/// Seven rounds over the 16-word state `v` with message words `m` (scalar T = u32 or a lane vector).
inline fn rounds(comptime T: type, v: *[16]T, m: *const [16]T) void {
    @setRuntimeSafety(false);
    @setEvalBranchQuota(10000);
    const col = [16]usize{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const diag = [16]usize{ 0, 1, 2, 3, 5, 6, 7, 4, 10, 11, 8, 9, 15, 12, 13, 14 };
    inline for (schedule) |s| {
        roundHalf(T, v, col, m, s[0..8].*);
        roundHalf(T, v, diag, m, s[8..16].*);
    }
}

fn compressCv(cv: [8]u32, m: [16]u32, counter: u64, len: u32, flags: u32) [8]u32 {
    @setRuntimeSafety(false);
    var v: [16]u32 = undefined;
    v[0..8].* = cv;
    v[8..12].* = iv[0..4].*;
    v[12] = @truncate(counter);
    v[13] = @truncate(counter >> 32);
    v[14] = len;
    v[15] = flags;
    rounds(u32, &v, &m);
    var out: [8]u32 = undefined;
    inline for (0..8) |i| out[i] = v[i] ^ v[i + 8];
    return out;
}

fn blockWords(bytes: []const u8) [16]u32 {
    var buf: [block_len]u8 = @splat(0);
    @memcpy(buf[0..bytes.len], bytes);
    var m: [16]u32 = undefined;
    for (&m, 0..) |*w, i| w.* = std.mem.readInt(u32, buf[i * 4 ..][0..4], .little);
    return m;
}

/// Scalar chaining value of one chunk (1..1024 bytes, or 0 bytes for the empty message);
/// `is_root` applies the ROOT flag to the last block (single-chunk messages).
fn chunkCv(bytes: []const u8, counter: u64, is_root: bool) [8]u32 {
    var cv = iv;
    var off: usize = 0;
    var first = true;
    while (true) {
        const n = @min(block_len, bytes.len - off);
        const last = off + n >= bytes.len;
        var flags: u32 = 0;
        if (first) flags |= chunk_start;
        if (last) {
            flags |= chunk_end;
            if (is_root) flags |= root;
        }
        cv = compressCv(cv, blockWords(bytes[off..][0..n]), counter, @intCast(n), flags);
        if (last) return cv;
        off += n;
        first = false;
    }
}

fn parentCv(left: [8]u32, right: [8]u32, is_root: bool) [8]u32 {
    var m: [16]u32 = undefined;
    m[0..8].* = left;
    m[8..16].* = right;
    return compressCv(iv, m, 0, block_len, parent | (if (is_root) root else 0));
}

inline fn transpose4(r: [4]@Vector(4, u32)) [4]@Vector(4, u32) {
    @setRuntimeSafety(false);
    const a = @shuffle(u32, r[0], r[1], @Vector(4, i32){ 0, -1, 1, -2 }); // r0[0] r1[0] r0[1] r1[1]
    const b = @shuffle(u32, r[2], r[3], @Vector(4, i32){ 0, -1, 1, -2 });
    const c = @shuffle(u32, r[0], r[1], @Vector(4, i32){ 2, -3, 3, -4 });
    const d = @shuffle(u32, r[2], r[3], @Vector(4, i32){ 2, -3, 3, -4 });
    return .{
        @shuffle(u32, a, b, @Vector(4, i32){ 0, 1, -1, -2 }),
        @shuffle(u32, a, b, @Vector(4, i32){ 2, 3, -3, -4 }),
        @shuffle(u32, c, d, @Vector(4, i32){ 0, 1, -1, -2 }),
        @shuffle(u32, c, d, @Vector(4, i32){ 2, 3, -3, -4 }),
    };
}

/// Chaining values of `L` consecutive full chunks (`data.len == L * 1024`), chunk counters
/// counter0 .. counter0 + L - 1, one chunk per vector lane. No ROOT flag.
fn chunksWide(comptime L: usize, data: []const u8, counter0: u64, out: *[L][8]u32) void {
    @setRuntimeSafety(false);
    const V = @Vector(L, u32);
    const ptr: [*]const u8 = data.ptr;
    var cv: [8]V = undefined;
    inline for (0..8) |i| cv[i] = @splat(iv[i]);
    var lo: [L]u32 = undefined;
    var hi: [L]u32 = undefined;
    inline for (0..L) |l| {
        const c = counter0 +% l;
        lo[l] = @truncate(c);
        hi[l] = @truncate(c >> 32);
    }
    const ctr_lo: V = lo;
    const ctr_hi: V = hi;
    for (0..chunk_len / block_len) |b| {
        var m: [16]V = undefined;
        const b_off = b * block_len;
        inline for (0..4) |q| {
            // 4x4 transposes: lane l contributes words 4q..4q+3 of its block
            var t: [L / 4][4]@Vector(4, u32) = undefined;
            inline for (0..L / 4) |grp| {
                var r: [4]@Vector(4, u32) = undefined;
                inline for (0..4) |l| {
                    const base = ptr[(grp * 4 + l) * chunk_len + b_off + q * 16 ..][0..16];
                    r[l] = @bitCast(base.*);
                }
                t[grp] = transpose4(r);
            }
            inline for (0..4) |j| {
                if (L == 4) {
                    m[q * 4 + j] = t[0][j];
                } else {
                    m[q * 4 + j] = @shuffle(u32, t[0][j], t[1][j], @Vector(8, i32){ 0, 1, 2, 3, -1, -2, -3, -4 });
                }
            }
        }
        const flags: u32 = (if (b == 0) chunk_start else 0) | (if (b == chunk_len / block_len - 1) chunk_end else 0);
        var v: [16]V = undefined;
        inline for (0..8) |i| v[i] = cv[i];
        inline for (0..4) |i| v[8 + i] = @splat(iv[i]);
        v[12] = ctr_lo;
        v[13] = ctr_hi;
        v[14] = @splat(block_len);
        v[15] = @splat(flags);
        rounds(V, &v, &m);
        inline for (0..8) |i| cv[i] = v[i] ^ v[i + 8];
    }
    if (L == 4) {
        const lo4 = transpose4(.{ cv[0], cv[1], cv[2], cv[3] });
        const hi4 = transpose4(.{ cv[4], cv[5], cv[6], cv[7] });
        inline for (0..4) |l| {
            out[l][0..4].* = lo4[l];
            out[l][4..8].* = hi4[l];
        }
    } else {
        const arrs: [8][L]u32 = .{ cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7] };
        inline for (0..L) |l| inline for (0..8) |i| {
            out[l][i] = arrs[i][l];
        };
    }
}

const Stack = struct {
    items: [64][8]u32 = undefined,
    depth: usize = 0,
    pushed: u64 = 0,

    /// Adds the root CV of the next aligned power-of-two subtree of `unit_groups * group_chunks` chunks.
    fn pushSubtree(self: *Stack, cv: [8]u32, unit_groups: u64) void {
        const unit_chunks = unit_groups * group_chunks;
        std.debug.assert(self.pushed % unit_chunks == 0);
        self.pushed += unit_chunks;
        var t = self.pushed / unit_chunks;
        var cur = cv;
        while (t & 1 == 0) {
            self.depth -= 1;
            cur = parentCv(self.items[self.depth], cur, false);
            t >>= 1;
        }
        self.items[self.depth] = cur;
        self.depth += 1;
    }

    /// Adds the root CV of the next aligned group of `group_chunks` non-final chunks.
    fn pushGroup(self: *Stack, cv: [8]u32) void {
        self.pushSubtree(cv, 1);
    }

    /// Adds the CV of the next non-final chunk and merges every completed subtree.
    fn push(self: *Stack, cv: [8]u32) void {
        self.pushed += 1;
        var t = self.pushed;
        var cur = cv;
        while (t & 1 == 0) {
            self.depth -= 1;
            cur = parentCv(self.items[self.depth], cur, false);
            t >>= 1;
        }
        self.items[self.depth] = cur;
        self.depth += 1;
    }
};

const group_chunks = 64; // aligned groups of chunks reduced to one subtree CV with vector parent compressions

/// Parent chaining values of `L` adjacent pairs at once: out[l] = parent(nodes[2l], nodes[2l+1]).
fn parentsWide(comptime L: usize, nodes: *const [2 * L][8]u32, out: *[L][8]u32) void {
    @setRuntimeSafety(false);
    const V = @Vector(L, u32);
    var m: [16]V = undefined;
    if (L == 4) {
        const l0 = transpose4(.{ nodes[0][0..4].*, nodes[2][0..4].*, nodes[4][0..4].*, nodes[6][0..4].* });
        const l1 = transpose4(.{ nodes[0][4..8].*, nodes[2][4..8].*, nodes[4][4..8].*, nodes[6][4..8].* });
        const r0 = transpose4(.{ nodes[1][0..4].*, nodes[3][0..4].*, nodes[5][0..4].*, nodes[7][0..4].* });
        const r1 = transpose4(.{ nodes[1][4..8].*, nodes[3][4..8].*, nodes[5][4..8].*, nodes[7][4..8].* });
        inline for (0..4) |w| {
            m[w] = l0[w];
            m[4 + w] = l1[w];
            m[8 + w] = r0[w];
            m[12 + w] = r1[w];
        }
    } else {
        var tmp: [16][L]u32 = undefined;
        inline for (0..L) |l| inline for (0..8) |w| {
            tmp[w][l] = nodes[2 * l][w];
            tmp[8 + w][l] = nodes[2 * l + 1][w];
        };
        inline for (0..16) |w| m[w] = tmp[w];
    }
    var v: [16]V = undefined;
    inline for (0..8) |i| v[i] = @splat(iv[i]);
    inline for (0..4) |i| v[8 + i] = @splat(iv[i]);
    v[12] = @splat(0);
    v[13] = @splat(0);
    v[14] = @splat(block_len);
    v[15] = @splat(parent);
    rounds(V, &v, &m);
    if (L == 4) {
        const lo4 = transpose4(.{ v[0] ^ v[8], v[1] ^ v[9], v[2] ^ v[10], v[3] ^ v[11] });
        const hi4 = transpose4(.{ v[4] ^ v[12], v[5] ^ v[13], v[6] ^ v[14], v[7] ^ v[15] });
        inline for (0..4) |l| {
            out[l][0..4].* = lo4[l];
            out[l][4..8].* = hi4[l];
        }
    } else {
        var res: [8][L]u32 = undefined;
        inline for (0..8) |i| res[i] = v[i] ^ v[i + 8];
        inline for (0..L) |l| inline for (0..8) |i| {
            out[l][i] = res[i][l];
        };
    }
}

/// Reduces `n` (a power of two) chaining values to the root of their perfect subtree, in place.
fn reduceGroup(nodes: *[group_chunks][8]u32) [8]u32 {
    @setRuntimeSafety(false);
    var n: usize = group_chunks;
    while (n > 1) {
        var i: usize = 0; // pair index
        const pairs = n / 2;
        while (i + lanes <= pairs) : (i += lanes) {
            var o: [lanes][8]u32 = undefined;
            parentsWide(lanes, nodes[2 * i ..][0 .. 2 * lanes], &o);
            nodes[i..][0..lanes].* = o;
        }
        while (i < pairs) : (i += 1) nodes[i] = parentCv(nodes[2 * i], nodes[2 * i + 1], false);
        n = pairs;
    }
    return nodes[0];
}

/// Root CV of the aligned group of `group_chunks` full chunks starting at chunk `first`.
fn groupCv(bytes: []const u8, first: usize) [8]u32 {
    var cvs: [group_chunks][8]u32 = undefined;
    var j: usize = 0;
    while (j < group_chunks) : (j += lanes) {
        chunksWide(lanes, bytes[(first + j) * chunk_len ..][0 .. lanes * chunk_len], first + j, cvs[j..][0..lanes]);
    }
    return reduceGroup(&cvs);
}

fn floorPow2(x: usize) usize {
    std.debug.assert(x >= 1);
    return @as(usize, 1) << @intCast(@bitSizeOf(usize) - 1 - @clz(x));
}

/// Root CV of an aligned power-of-two subtree of `unit_groups` full groups starting at `first`.
fn subtreeCv(bytes: []const u8, first: usize, unit_groups: usize) [8]u32 {
    if (unit_groups == 1) return groupCv(bytes, first);
    var st: Stack = .{};
    var g: usize = 0;
    while (g < unit_groups) : (g += 1) {
        st.pushGroup(groupCv(bytes, first + g * group_chunks));
    }
    std.debug.assert(st.depth == 1);
    return st.items[0];
}

const max_parallel_units: usize = 32;
const target_parallel_units: usize = 16;

const WorkerSlot = struct {
    epoch: std.atomic.Value(u32) = .init(0),
    _pad: [60]u8 = undefined,
};

const WorkerPool = struct {
    const max_workers = max_hash_threads - 1;

    busy: std.atomic.Value(u32) = .init(0),
    spawned: usize = 0,
    cpu_cap: usize = 0,
    slots: [max_workers]WorkerSlot = [_]WorkerSlot{.{}} ** max_workers,

    bytes_ptr: [*]const u8 = undefined,
    bytes_len: usize = 0,
    unit_groups: usize = 1,
    n_units: usize = 0,
    next_unit: std.atomic.Value(usize) = .init(0),
    remaining: std.atomic.Value(u32) = .init(0),
    unit_cvs: [max_parallel_units][8]u32 = undefined,

    fn stealWork(self: *WorkerPool) void {
        const bytes = self.bytes_ptr[0..self.bytes_len];
        const ug = self.unit_groups;
        const nu = self.n_units;
        while (true) {
            const u = self.next_unit.fetchAdd(1, .monotonic);
            if (u >= nu) break;
            const first = u * ug * group_chunks;
            self.unit_cvs[u] = subtreeCv(bytes, first, ug);
        }
    }

    fn workerMain(wid: usize) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        var my_epoch: u32 = 0;
        while (true) {
            var cur = pool.slots[wid].epoch.load(.acquire);
            if (cur == my_epoch) {
                var spins: usize = 0;
                while (spins < 2048) : (spins += 1) {
                    std.atomic.spinLoopHint();
                    cur = pool.slots[wid].epoch.load(.acquire);
                    if (cur != my_epoch) break;
                }
            }
            while (cur == my_epoch) {
                io.futexWaitUncancelable(u32, &pool.slots[wid].epoch.raw, my_epoch);
                cur = pool.slots[wid].epoch.load(.acquire);
            }
            my_epoch = cur;
            pool.stealWork();
            if (pool.remaining.fetchSub(1, .release) == 1) {
                io.futexWake(u32, &pool.remaining.raw, 1);
            }
        }
    }

    fn ensureWorkers(self: *WorkerPool, want_workers: usize) usize {
        if (self.cpu_cap == 0) {
            const cpus = std.Thread.getCpuCount() catch 1;
            self.cpu_cap = @max(cpus, 1);
        }
        const limit = @min(want_workers, self.cpu_cap -| 1);
        while (self.spawned < limit) {
            const wid = self.spawned;
            const t = std.Thread.spawn(.{}, workerMain, .{wid}) catch break;
            t.detach();
            self.spawned += 1;
        }
        return @min(limit, self.spawned);
    }

    /// Runs `n_units` aligned subtrees across up to `want_threads` threads (including caller),
    /// copying results into `out[0..n_units]`. Returns false if the pool is already busy (caller
    /// falls back to single-threaded SIMD without blocking).
    fn run(
        self: *WorkerPool,
        bytes: []const u8,
        unit_groups: usize,
        n_units: usize,
        want_threads: usize,
        out: *[max_parallel_units][8]u32,
    ) bool {
        if (self.busy.cmpxchgStrong(0, 1, .acquire, .monotonic) != null) return false;
        defer self.busy.store(0, .release);

        const active = self.ensureWorkers(want_threads - 1);
        self.bytes_ptr = bytes.ptr;
        self.bytes_len = bytes.len;
        self.unit_groups = unit_groups;
        self.n_units = n_units;
        self.next_unit.store(0, .monotonic);
        self.remaining.store(@intCast(active), .monotonic);

        if (active > 0) {
            const io = std.Io.Threaded.global_single_threaded.io();
            for (0..active) |wid| {
                const next_ep = self.slots[wid].epoch.load(.monotonic) +% 1;
                self.slots[wid].epoch.store(next_ep, .release);
                io.futexWake(u32, &self.slots[wid].epoch.raw, 1);
            }
            self.stealWork();
            var spins: usize = 0;
            while (spins < 512) : (spins += 1) {
                if (self.remaining.load(.acquire) == 0) break;
                std.atomic.spinLoopHint();
            }
            while (true) {
                const rem = self.remaining.load(.acquire);
                if (rem == 0) break;
                io.futexWaitUncancelable(u32, &self.remaining.raw, rem);
            }
        } else {
            self.stealWork();
        }
        @memcpy(out[0..n_units], self.unit_cvs[0..n_units]);
        return true;
    }
};

var pool: WorkerPool = .{};

fn storeDigest(cv: [8]u32, out: *[32]u8) void {
    for (cv, 0..) |w, i| std.mem.writeInt(u32, out[i * 4 ..][0..4], w, .little);
}

/// Number of threads `hashWithThreads` uses for a buffer of `len` bytes given cap `max_threads`.
pub fn effectiveThreads(len: usize, max_threads: usize) usize {
    if (builtin.single_threaded or len < parallel_threshold) return 1;
    const full_groups: u64 = (len / chunk_len) / group_chunks;
    if (full_groups < 4) return 1;
    const cap = @min(@max(max_threads, 1), max_hash_threads);
    return @min(cap, @as(usize, @intCast(@min(full_groups, max_hash_threads))));
}

fn chunkCount(length: usize) usize {
    return length / chunk_len + @intFromBool(length % chunk_len != 0);
}

/// BLAKE3 (default mode) digest of `bytes` using up to `max_threads` threads for large buffers;
/// equal to std.crypto.hash.Blake3.hash for every length and thread count.
pub fn hashWithThreads(bytes: []const u8, out: *[32]u8, max_threads: usize) void {
    if (builtin.cpu.arch.endian() != .little or bytes.len <= chunk_len) {
        if (bytes.len <= chunk_len) return storeDigest(chunkCv(bytes, 0, true), out);
        return std.crypto.hash.Blake3.hash(bytes, out, .{});
    }
    const n_chunks = chunkCount(bytes.len);
    const full = bytes.len / chunk_len; // chunks that are exactly 1024 bytes
    var stack: Stack = .{};
    var last: [8]u32 = undefined;
    var idx: usize = 0;

    const want = effectiveThreads(bytes.len, max_threads);
    if (want > 1) {
        const full_groups = full / group_chunks;
        const unit_groups = if (full_groups <= target_parallel_units) 1 else floorPow2(full_groups / target_parallel_units);
        const n_units = full_groups / unit_groups;
        std.debug.assert(n_units >= 2 and n_units < max_parallel_units);

        var unit_cvs: [max_parallel_units][8]u32 = undefined;
        if (pool.run(bytes, unit_groups, n_units, want, &unit_cvs)) {
            const covered_chunks = n_units * unit_groups * group_chunks;
            if (covered_chunks == n_chunks) {
                for (0..n_units - 1) |u| stack.pushSubtree(unit_cvs[u], unit_groups);
                last = unit_cvs[n_units - 1];
                idx = n_chunks;
            } else {
                for (0..n_units) |u| stack.pushSubtree(unit_cvs[u], unit_groups);
                idx = covered_chunks;
            }
        }
    }

    while (idx + group_chunks <= n_chunks - 1) : (idx += group_chunks) stack.pushGroup(groupCv(bytes, idx));
    inline for (.{ lanes, 4 }) |L| {
        while (idx + L <= full) : (idx += L) {
            var cvs: [L][8]u32 = undefined;
            chunksWide(L, bytes[idx * chunk_len ..][0 .. L * chunk_len], idx, &cvs);
            for (cvs, 0..) |cv, l| {
                if (idx + l == n_chunks - 1) last = cv else stack.push(cv);
            }
        }
    }
    while (idx < n_chunks) : (idx += 1) {
        const remaining = bytes[idx * chunk_len ..];
        const cv = chunkCv(remaining[0..@min(chunk_len, remaining.len)], idx, false);
        if (idx == n_chunks - 1) last = cv else stack.push(cv);
    }
    var cur = last;
    while (stack.depth > 0) {
        stack.depth -= 1;
        cur = parentCv(stack.items[stack.depth], cur, stack.depth == 0);
    }
    storeDigest(cur, out);
}

/// BLAKE3 (default mode) digest of `bytes`; equal to std.crypto.hash.Blake3.hash for every length.
pub fn hash(bytes: []const u8, out: *[32]u8) void {
    hashWithThreads(bytes, out, default_hash_threads);
}

// ---- inline tests: std.crypto.hash.Blake3 is the reference ----

test "RU-19 wide hash chunk count handles maximum native lengths without rounding overflow" {
    const testing = std.testing;
    try testing.expectEqual(@as(usize, 0), chunkCount(0));
    try testing.expectEqual(@as(usize, 1), chunkCount(chunk_len));
    try testing.expectEqual(@as(usize, 2), chunkCount(chunk_len + 1));
    const max32 = std.math.maxInt(u32);
    try testing.expectEqual(@as(usize, 1 << 22), chunkCount(max32));
    const native_max = std.math.maxInt(usize);
    const last = chunkCount(native_max) - 1;
    const offset = last * chunk_len;
    try testing.expectEqual(@as(usize, chunk_len - 1), native_max - offset);
}

fn refHash(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(bytes, &out, .{});
    return out;
}

fn seeded(buf: []u8, seed: u64) void {
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(buf);
}

fn expectSame(buf: []const u8, n: usize) !void {
    var got: [32]u8 = undefined;
    hash(buf[0..n], &got);
    if (!std.mem.eql(u8, &got, &refHash(buf[0..n]))) {
        std.debug.print("blake3_wide mismatch at length {d}\n", .{n});
        return error.TestExpectedEqual;
    }
}

// Exhaustive over 0..2^20+1 would hash about 5.5e11 bytes twice, so the lengths are: every length
// 0..4300 (every tree shape up to 5 chunks, every block/chunk tail), then for chunk counts
// c = 2^k-1, 2^k, 2^k+1, 3*2^k (k = 3..10) the lengths 1024c + {-65,-64,-2,-1,0,1,2,63,64,65},
// then 2^20+1.
test "blake3_wide: digest equals std (dense small, chunk/2^k boundaries, 2^20+1)" {
    const max = (1 << 20) + 1;
    const buf = try std.testing.allocator.alloc(u8, max);
    defer std.testing.allocator.free(buf);
    seeded(buf, 0xB1A4E3);
    var n: usize = 0;
    while (n <= 4300) : (n += 1) try expectSame(buf, n);
    var k: u6 = 3;
    while (k <= 10) : (k += 1) {
        const p: usize = @as(usize, 1) << @intCast(k);
        for ([_]usize{ p - 1, p, p + 1, 3 * p }) |c| {
            for ([_]isize{ -65, -64, -2, -1, 0, 1, 2, 63, 64, 65 }) |d| {
                const len: usize = @intCast(@as(isize, @intCast(c * 1024)) + d);
                if (len <= max) try expectSame(buf, len);
            }
        }
    }
    try expectSame(buf, max);
}

test "blake3_wide: boundaries, offsets and structured data" {
    const alloc = std.testing.allocator;
    const buf = try alloc.alloc(u8, (1 << 20) + 4097);
    defer alloc.free(buf);
    seeded(buf, 7);
    var k: u6 = 0;
    while (k <= 20) : (k += 1) {
        const p: usize = @as(usize, 1) << @intCast(k);
        for ([_]usize{ p -| 1, p, p + 1, p * 3, p * 3 + 1023, p * 3 + 1025 }) |n| {
            if (n > buf.len) continue;
            var got: [32]u8 = undefined;
            hash(buf[0..n], &got);
            try std.testing.expectEqualSlices(u8, &refHash(buf[0..n]), &got);
        }
    }
    // unaligned start, zeros and 0xff fill
    for ([_]usize{ 1, 3, 7 }) |off| {
        var got: [32]u8 = undefined;
        hash(buf[off..][0..70001], &got);
        try std.testing.expectEqualSlices(u8, &refHash(buf[off..][0..70001]), &got);
    }
    for ([_]u8{ 0x00, 0xff }) |fill| {
        @memset(buf[0 .. 1 << 20], fill);
        var got: [32]u8 = undefined;
        hash(buf[0 .. 1 << 20], &got);
        try std.testing.expectEqualSlices(u8, &refHash(buf[0 .. 1 << 20]), &got);
    }
}

test "blake3_wide: threaded subtrees match std across group counts and thread caps 1..8" {
    const alloc = std.testing.allocator;
    const max_len: usize = 24 * group_chunks * chunk_len + 1025; // 1.5 MiB + 1025 B
    const buf = try alloc.alloc(u8, max_len);
    defer alloc.free(buf);
    seeded(buf, 0xC0FFEE);
    const group_bytes: usize = group_chunks * chunk_len;
    for ([_]usize{ 4, 5, 6, 7, 8, 9, 15, 16, 17, 23, 24 }) |g| {
        for ([_]isize{ -1025, -1, 0, 1, 64, 1024, 1025 }) |delta| {
            const len: usize = @intCast(@as(isize, @intCast(g * group_bytes)) + delta);
            if (len > max_len) continue;
            const want = refHash(buf[0..len]);
            for ([_]usize{ 1, 2, 3, 4, 5, 7, 8 }) |t| {
                var got: [32]u8 = undefined;
                hashWithThreads(buf[0..len], &got, t);
                try std.testing.expectEqualSlices(u8, &want, &got);
            }
        }
    }
}

test "blake3_wide: concurrent callers match std (pool + busy fallback)" {
    const alloc = std.testing.allocator;
    const len: usize = (1 << 20) + 13;
    const buf = try alloc.alloc(u8, len);
    defer alloc.free(buf);
    seeded(buf, 0x51A7E);
    const want = refHash(buf);
    const Ctx = struct {
        data: []const u8,
        want: [32]u8,
        ok: bool = false,
        fn run(self: *@This()) void {
            for (0..8) |_| {
                var got: [32]u8 = undefined;
                hash(self.data, &got);
                if (!std.mem.eql(u8, &self.want, &got)) return;
            }
            self.ok = true;
        }
    };
    var ctxs = [_]Ctx{.{ .data = buf, .want = want }} ** 4;
    var hs: [4]?std.Thread = @splat(null);
    for (0..4) |i| hs[i] = std.Thread.spawn(.{}, Ctx.run, .{&ctxs[i]}) catch null;
    for (0..4) |i| {
        if (hs[i]) |h| h.join() else ctxs[i].run();
        try std.testing.expect(ctxs[i].ok);
    }
}
