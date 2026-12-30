//! Canopy CV-10 tests: seeded Haar rotation and the C-ROT codec `rural.canopy.vector-rotation/1`
//! (rotation.zig; VEC-1 sections 4.4 item 2, 4.6 items 3, 5, 6, 5.4, 11.2 items 3, 4).
//!   1. frozen bytes (dims 4) and digests from an independent Python reference of the section 4.6
//!      operation lists (IEEE binary64, same order; directed rounding by exact fractions);
//!   2. frozen digests for (1, 4, mixed), (0x5EED, 1024, mixed), (7, 8192, nested equal blocks) and
//!      the (7, 8192) permutation; the same bytes at 1 and 8 threads and from the per-block
//!      scalar reference;
//!   3. orthogonality: the stored orth_defect_up bounds ||Q^T Q - I||_F recomputed here, exactly
//!      (big integers) for n <= 64 and by outward interval arithmetic above, for every fixture
//!      block and 10^3 seeded (seed, n), n in 1..256;
//!   4. CANOPY-B F2: det(Q) = +-1 with both signs over 10^3 seeded n = 2 blocks; n = 1 blocks are
//!      +-1 (no division, no NaN); a zero column gives s_j = +1;
//!   5. apply (f64, f32) in the canonical order; 6. typed refusals; 7. seeded decoder fuzz
//!      (>= 10^5 inputs); 8. registry row accepted and cross-checked.
//! The library is reached as @import("rural").
const std = @import("std");
const rural = @import("rural");
const rot = rural.canopy_vector_rotation;
const prng = rural.canopy_vector_prng;
const d2 = rural.canopy_vector_definition2;
const vf = rural.vector_formats;
const Sha256 = std.crypto.hash.sha2.Sha256;
const own_source = @embedFile("rotation.zig");
const alloc = std.testing.allocator;

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(2_000_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

const Built = struct {
    bytes: []u8,
    fn deinit(self: Built) void {
        alloc.free(self.bytes);
    }
};

fn buildAlloc(spec: rot.Spec, threads: usize) !Built {
    const len = try rot.encodedLen(spec);
    const out = try alloc.alloc(u8, len);
    errdefer alloc.free(out);
    const scratch = try alloc.alloc(f64, try rot.scratchLen(spec, threads));
    defer alloc.free(scratch);
    const got = try rot.buildParallel(spec, out, scratch, threads);
    try std.testing.expectEqual(len, got.len);
    return .{ .bytes = out };
}

fn digestHex(bytes: []const u8) [64]u8 {
    return std.fmt.bytesToHex(bytes[bytes.len - 32 ..][0..32].*, .lower);
}

// ---- 1. frozen bytes from the independent reference ---------------------------------------

/// (seed 1, dims 4, mixed): 236 bytes, frozen from the independent Python reference
/// (written outside the tree: hashlib, IEEE floats, fractions for the directed steps).
const frozen_1_4 = "1e727572616c2e63616e6f70792e766563746f722d726f746174696f6e2f310101000000000000000104000000010004000000000000000100000002000000030000007284a3b6ec23e3bf1805873c341ce0bfe7c7ab7736addf3f6156c9551e45d83f95d604eeff3ad83f75a3579d8ff9df3f82243380b4c2e03f0078c5834f75e23fe46718c4fcccafbf66ac015ab67ec73f672729db2644e53f25b2e23bdd17e7bf3ad5d344cd83e63f820df322a7c7e5bf5616b104ae4ac93f6cbfb225f179aabf316cc0dd3de6eb3c01e8e588f2be4cc5d142361d46cccf30994a7719662cd28b724edbbbeb93175d5e";

test "C-ROT (1, 4, mixed): full frozen bytes, decode, fields" {
    const b = try buildAlloc(.{ .seed = 1, .dims = 4, .layout = .mixed }, 1);
    defer b.deinit();
    const want = hexBytes(frozen_1_4);
    try std.testing.expectEqualSlices(u8, &want, b.bytes);
    const r = try rot.decode(b.bytes);
    try std.testing.expectEqual(@as(u64, 1), r.seed);
    try std.testing.expect(r.layout == .mixed);
    try std.testing.expectEqual(@as(u32, 4), r.dims);
    try std.testing.expectEqual(@as(u16, 1), r.block_count);
    try std.testing.expectEqual(@as(u32, 4), r.blockSize(0));
    for (0..4) |i| try std.testing.expectEqual(@as(u32, @intCast(i)), r.perm(i));
    const dfc = r.defect(0);
    try std.testing.expect(dfc > 0 and dfc < 1e-14);
}

test "C-ROT small layouts: digests equal the independent reference" {
    const Case = struct { spec: rot.Spec, len: usize, digest: []const u8 };
    const cases = [_]Case{
        .{ .spec = .{ .seed = 3, .dims = 10, .layout = .nested, .declared = &.{ 1, 2, 3, 4 } }, .len = 408, .digest = "a11440110460598c23025528fb12a1bba08c8ae52084e8c0111c0eb7a02c8352" },
        .{ .spec = .{ .seed = 11, .dims = 2, .layout = .mixed }, .len = 132, .digest = "64da88180d079d519123cac65dd7d584833419ef59e488190472246cdc3709fa" },
        .{ .spec = .{ .seed = 12, .dims = 1, .layout = .mixed }, .len = 104, .digest = "2af90a7fbafe8372ea97e7837dd65032f085e26143091ba966d6d1b2d997d80f" },
        .{ .spec = .{ .seed = 13, .dims = 40, .layout = .nested, .declared = &.{ 17, 23 } }, .len = 6808, .digest = "fa185bda644cb6d2fe68655a42ea0fad675dc0857fc7d7492651cef96d1e5c5c" },
    };
    for (cases) |c| {
        const b = try buildAlloc(c.spec, 1);
        defer b.deinit();
        try std.testing.expectEqual(c.len, b.bytes.len);
        try std.testing.expectEqualStrings(c.digest, &digestHex(b.bytes));
        _ = try rot.decode(b.bytes);
    }
}

// ---- 2. digest fixtures, permutation, determinism ------------------------------------------

/// Frozen from this build on x86-64 without AVX2; equality on other hosts and aarch64 is not shown here.
const digest_1_4 = "e8e588f2be4cc5d142361d46cccf30994a7719662cd28b724edbbbeb93175d5e";
const digest_5eed_1024 = "efd9cfd50d22a74f71322912d3e61b00842df025c89ce7de09eea6b5e2fc1aa6";
const digest_7_8192 = "07e4ea65fd84bfe6569b520dc29a5ddf82cffcda1adb373137ae0460d1926bcc";

/// (7, 8192) permutation, from the independent reference: first 16 entries and SHA-256 of the
/// dims le32 words.
const perm_7_8192_first = [16]u32{ 8006, 6524, 2481, 4804, 762, 2088, 4813, 7865, 4425, 6011, 5077, 7902, 6698, 7915, 3977, 5640 };
const perm_7_8192_sha = "75f34673c41c49f376fe21afd048c69a43729c5768fdae5705913e5735808e22";

test "C-ROT digest fixture (1, 4, mixed)" {
    const b = try buildAlloc(.{ .seed = 1, .dims = 4, .layout = .mixed }, 1);
    defer b.deinit();
    try std.testing.expectEqualStrings(digest_1_4, &digestHex(b.bytes));
}

test "permutation fixture (7, 8192): seeded Fisher-Yates from stream purpose 2; identity otherwise" {
    const p = try rot.plan(.{ .seed = 7, .dims = 8192, .layout = .nested });
    try std.testing.expect(p.permuted and p.block_count == 8);
    for (p.sizes[0..8]) |s| try std.testing.expectEqual(@as(u32, 1024), s);
    const perm = try alloc.alloc(u32, 8192);
    defer alloc.free(perm);
    rot.permutation(7, &p, perm);
    try std.testing.expectEqualSlices(u32, &perm_7_8192_first, perm[0..16]);
    var h = Sha256.init(.{});
    for (perm) |x| {
        var w: [4]u8 = undefined;
        std.mem.writeInt(u32, &w, x, .little);
        h.update(&w);
    }
    var dg: [32]u8 = undefined;
    h.final(&dg);
    try std.testing.expectEqualStrings(perm_7_8192_sha, &std.fmt.bytesToHex(dg, .lower));
    // identity for mixed and declared boundaries; remainder block for non-multiples
    const pm = try rot.plan(.{ .seed = 7, .dims = 8192, .layout = .mixed });
    try std.testing.expect(!pm.permuted and pm.block_count == 1 and pm.sizes[0] == 8192);
    const pd = try rot.plan(.{ .seed = 7, .dims = 8192, .layout = .nested, .declared = &.{ 4096, 4096 } });
    try std.testing.expect(!pd.permuted and pd.block_count == 2);
    rot.permutation(7, &pd, perm);
    for (perm, 0..) |x, i| try std.testing.expectEqual(@as(u32, @intCast(i)), x);
    const pr = try rot.plan(.{ .seed = 7, .dims = 5000, .layout = .nested });
    try std.testing.expect(pr.permuted and pr.block_count == 5 and pr.sizes[4] == 5000 - 4096);
}

test "C-ROT digest fixture (0x5EED, 1024, mixed); per-block reference equals the blob" {
    const spec: rot.Spec = .{ .seed = 0x5EED, .dims = 1024, .layout = .mixed };
    const b = try buildAlloc(spec, 1);
    defer b.deinit();
    try std.testing.expectEqualStrings(digest_5eed_1024, &digestHex(b.bytes));
    try expectBlocksEqualReference(b.bytes);
    try expectFixtureDefects(b.bytes);
}

test "C-ROT digest fixture (7, 8192, nested): same bytes at 1 and 8 threads and from the reference" {
    const spec: rot.Spec = .{ .seed = 7, .dims = 8192, .layout = .nested };
    const b8 = try buildAlloc(spec, 8);
    defer b8.deinit();
    try std.testing.expectEqualStrings(digest_7_8192, &digestHex(b8.bytes));
    const b1 = try buildAlloc(spec, 1);
    defer b1.deinit();
    try std.testing.expectEqualSlices(u8, b1.bytes, b8.bytes);
    const r = try rot.decode(b8.bytes);
    for (0..16) |i| try std.testing.expectEqual(perm_7_8192_first[i], r.perm(i));
    // b1 is the sequential per-block scalar path (buildBlock in block order); the per-block
    // reference comparison itself runs on the 1024 fixture and the small layouts.
    try expectFixtureDefects(b8.bytes);
}

test "C-ROT many small declared blocks: same bytes at 1, 3, 8 and 64 threads" {
    var sizes: [200]u32 = undefined;
    var rnd = std.Random.DefaultPrng.init(0xB10C);
    var dims: u32 = 0;
    for (&sizes) |*s| {
        s.* = rnd.random().intRangeAtMost(u32, 1, 40);
        dims += s.*;
    }
    const spec: rot.Spec = .{ .seed = 99, .dims = dims, .layout = .nested, .declared = &sizes };
    const b1 = try buildAlloc(spec, 1);
    defer b1.deinit();
    for ([_]usize{ 3, 8, 64 }) |t| {
        const bt = try buildAlloc(spec, t);
        defer bt.deinit();
        try std.testing.expectEqualSlices(u8, b1.bytes, bt.bytes);
    }
    try expectBlocksEqualReference(b1.bytes);
}

/// Every block of the blob equals rot.buildBlock (the per-block scalar reference) bit for bit,
/// and the stored defect equals orthDefectUp recomputed from the stored entries.
fn expectBlocksEqualReference(bytes: []const u8) !void {
    const r = try rot.decode(bytes);
    var nmax: usize = 0;
    for (0..r.block_count) |b| nmax = @max(nmax, r.blockSize(b));
    const scratch = try alloc.alloc(f64, rot.blockScratchLen(nmax));
    defer alloc.free(scratch);
    for (0..r.block_count) |b| {
        const n: usize = r.blockSize(b);
        const dfc = try rot.buildBlock(r.seed, @intCast(b), n, scratch);
        try std.testing.expectEqual(@as(u64, @bitCast(r.defect(b))), @as(u64, @bitCast(dfc)));
        const m = r.blockMatrixBytes(b);
        for (0..n) |i| {
            for (0..n) |j| {
                const want: u64 = @bitCast(scratch[j * n + i]);
                try std.testing.expectEqual(want, std.mem.readInt(u64, m[8 * (i * n + j) ..][0..8], .little));
            }
        }
    }
}

// ---- 3. orthogonality defect against an independent recomputation --------------------------

/// Column-major copy of block b.
fn columns(r: *const rot.Rotation, b: usize, out: []f64) void {
    const n: usize = r.blockSize(b);
    for (0..n) |i| {
        for (0..n) |j| out[j * n + i] = r.entry(b, i, j);
    }
}

const Split = struct { m: i128, e: i32 }; // value = m * 2^e, m odd or zero

fn splitF64(x: f64) Split {
    const bits: u64 = @bitCast(x);
    const be: i32 = @intCast((bits >> 52) & 0x7FF);
    var m: i128 = @intCast(bits & ((@as(u64, 1) << 52) - 1));
    var e: i32 = undefined;
    if (be == 0) {
        e = -1074;
    } else {
        m |= @as(i128, 1) << 52;
        e = be - 1075;
    }
    if (m == 0) return .{ .m = 0, .e = 0 };
    const tz: i32 = @intCast(@ctz(m));
    m >>= @intCast(tz);
    e += tz;
    if ((bits >> 63) != 0) m = -m;
    return .{ .m = m, .e = e };
}

const Verdict = enum { holds, violated, out_of_range };

/// Exact: ||Q^T Q - I||_F^2 <= delta^2 with every stored entry an exact rational
/// (integers scaled by 2^-s, s = -min exponent; products and sums in i256 / i1024).
fn exactCheck(n: usize, cols: []const f64, delta: f64) Verdict {
    var emin: i32 = std.math.maxInt(i32);
    var emax: i32 = std.math.minInt(i32);
    for (cols[0 .. n * n]) |x| {
        if (x == 0) continue;
        const s = splitF64(x);
        emin = @min(emin, s.e);
        emax = @max(emax, s.e + 53);
    }
    // ints < 2^(emax - emin) <= 2^120, products < 2^240, n <= 64 sums < 2^246; 2^(-2 emin) < 2^246
    if (emax - emin > 120 or -2 * emin > 240 or n > 64) return .out_of_range;
    const ints = std.heap.page_allocator.alloc(i128, n * n) catch return .out_of_range;
    defer std.heap.page_allocator.free(ints);
    for (cols[0 .. n * n], 0..) |x, idx| {
        const s = splitF64(x);
        ints[idx] = if (x == 0) 0 else s.m << @intCast(s.e - emin);
    }
    const one: i256 = @as(i256, 1) << @intCast(-2 * emin);
    var f2: u1024 = 0;
    for (0..n) |i| {
        for (0..n) |j| {
            var d: i256 = 0;
            for (0..n) |k| d += @as(i256, ints[i * n + k]) * @as(i256, ints[j * n + k]);
            if (i == j) d -= one;
            const ad: u1024 = @intCast(if (d < 0) -d else d);
            f2 += ad * ad;
        }
    }
    // F^2 = f2 * 2^(4 emin); delta^2 = md^2 * 2^(2 ed)
    const sd = splitF64(delta);
    if (sd.m <= 0) return if (f2 == 0) .holds else .violated;
    const md2: u1024 = @intCast(sd.m * sd.m);
    const t: i64 = 2 * @as(i64, sd.e) - 4 * @as(i64, emin);
    if (t >= 0) {
        if (t > 700) return .holds; // f2 < 2^504
        return if ((md2 << @intCast(t)) >= f2) .holds else .violated;
    }
    if (f2 == 0) return .holds;
    if (-t > 500) return .violated; // md2 < 2^106 cannot reach f2 * 2^500
    return if (md2 >= (f2 << @intCast(-t))) .holds else .violated;
}

fn up(x: f64) f64 {
    if (x == 0) return @bitCast(@as(u64, 1));
    const b: u64 = @bitCast(x);
    return if (x > 0) @bitCast(b + 1) else @bitCast(b - 1);
}

fn down(x: f64) f64 {
    return -up(-x);
}

/// Outward interval arithmetic: hi >= exact >= lo for every dot (each RN result moved one step
/// outward), |e_ij| <= max(|hi - [i=j]|, |lo - [i=j]|), F^2 summed upward, compared with RD(delta^2).
fn intervalCheck(n: usize, cols: []const f64, delta: f64) Verdict {
    @setRuntimeSafety(false);
    var f2: f64 = 0;
    for (0..n) |i| {
        const ci = cols[i * n ..][0..n];
        for (i..n) |j| {
            const cj = cols[j * n ..][0..n];
            var hi: f64 = 0;
            var lo: f64 = 0;
            for (ci, cj) |a, b| {
                const p = a * b;
                hi = up(hi + up(p));
                lo = down(lo + down(p));
            }
            if (i == j) {
                hi = up(hi - 1.0);
                lo = down(lo - 1.0);
            }
            const e = @max(@abs(hi), @abs(lo));
            var t = up(e * e);
            if (i != j) t = up(2.0 * t);
            f2 = up(f2 + t);
        }
    }
    if (!std.math.isFinite(f2)) return .out_of_range;
    return if (f2 <= down(delta * delta)) .holds else .violated;
}

fn defectCheck(n: usize, cols: []const f64, delta: f64) Verdict {
    if (n == 1) return if (delta == 0 and @abs(cols[0]) == 1.0) .holds else .violated;
    if (n <= 64) return exactCheck(n, cols, delta);
    return intervalCheck(n, cols, delta);
}

const Job = struct { seed: u64, n: usize };

const Pool = struct {
    jobs: []const Job,
    next: std.atomic.Value(usize) = .init(0),
    violations: std.atomic.Value(usize) = .init(0),
    out_of_range: std.atomic.Value(usize) = .init(0),
    errors: std.atomic.Value(usize) = .init(0),
    checked: std.atomic.Value(usize) = .init(0),
    det_pos: std.atomic.Value(usize) = .init(0),
    det_neg: std.atomic.Value(usize) = .init(0),

    fn run(pool: *Pool) void {
        const scratch = std.heap.page_allocator.alloc(f64, rot.blockScratchLen(256)) catch {
            _ = pool.errors.fetchAdd(1, .monotonic);
            return;
        };
        defer std.heap.page_allocator.free(scratch);
        while (true) {
            const idx = pool.next.fetchAdd(1, .monotonic);
            if (idx >= pool.jobs.len) return;
            const job = pool.jobs[idx];
            const n = job.n;
            const dfc = rot.buildBlock(job.seed, @intCast(idx % 7), n, scratch) catch {
                _ = pool.errors.fetchAdd(1, .monotonic);
                continue;
            };
            const cols = scratch[0 .. n * n];
            for (cols) |x| {
                if (!std.math.isFinite(x)) _ = pool.errors.fetchAdd(1, .monotonic);
            }
            switch (defectCheck(n, cols, dfc)) {
                .holds => {},
                .violated => _ = pool.violations.fetchAdd(1, .monotonic),
                .out_of_range => _ = pool.out_of_range.fetchAdd(1, .monotonic),
            }
            if (n == 2) {
                const det = cols[0] * cols[3] - cols[2] * cols[1];
                if (@abs(det - 1.0) < 1e-12) _ = pool.det_pos.fetchAdd(1, .monotonic) else if (@abs(det + 1.0) < 1e-12) _ = pool.det_neg.fetchAdd(1, .monotonic) else _ = pool.errors.fetchAdd(1, .monotonic);
            }
            _ = pool.checked.fetchAdd(1, .monotonic);
        }
    }

    fn runAll(pool: *Pool, threads: usize) !void {
        var ts: [64]std.Thread = undefined;
        var spawned: usize = 0;
        while (spawned < threads - 1) : (spawned += 1) ts[spawned] = try std.Thread.spawn(.{}, run, .{pool});
        run(pool);
        for (ts[0..spawned]) |t| t.join();
    }
};

fn testThreads() usize {
    const cpus = std.Thread.getCpuCount() catch 1;
    return @max(1, @min(cpus, 32));
}

test "orthogonality (b): orth_defect_up bounds ||Q^T Q - I||_F on 10^3 seeded (seed, n), n in 1..256" {
    var jobs: [1024]Job = undefined;
    var rnd = std.Random.DefaultPrng.init(0x0127_0001);
    const r = rnd.random();
    for (&jobs, 0..) |*j, i| {
        // every n in 1..256 at least twice, the rest uniform; seeds random non-zero
        const n: usize = if (i < 512) 1 + i % 256 else r.intRangeAtMost(usize, 1, 256);
        j.* = .{ .seed = r.int(u64) | 1, .n = n };
    }
    var pool: Pool = .{ .jobs = &jobs };
    try pool.runAll(testThreads());
    try std.testing.expectEqual(@as(usize, 0), pool.errors.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), pool.out_of_range.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), pool.violations.load(.monotonic));
    try std.testing.expectEqual(jobs.len, pool.checked.load(.monotonic));
}

/// orthogonality (b) on every block of a fixture blob: exact for n <= 64, interval above (threads).
fn expectFixtureDefects(bytes: []const u8) !void {
    const r = try rot.decode(bytes);
    const Ctx = struct {
        r: *const rot.Rotation,
        next: std.atomic.Value(usize) = .init(0),
        bad: std.atomic.Value(usize) = .init(0),
        fn run(ctx: *@This()) void {
            while (true) {
                const blk = ctx.next.fetchAdd(1, .monotonic);
                if (blk >= ctx.r.block_count) return;
                const n: usize = ctx.r.blockSize(blk);
                const cols = std.heap.page_allocator.alloc(f64, n * n) catch {
                    _ = ctx.bad.fetchAdd(1, .monotonic);
                    return;
                };
                defer std.heap.page_allocator.free(cols);
                columns(ctx.r, blk, cols);
                if (defectCheck(n, cols, ctx.r.defect(blk)) != .holds) _ = ctx.bad.fetchAdd(1, .monotonic);
            }
        }
    };
    var ctx: Ctx = .{ .r = &r };
    var ts: [8]std.Thread = undefined;
    for (&ts) |*t| t.* = try std.Thread.spawn(.{}, Ctx.run, .{&ctx});
    for (ts) |t| t.join();
    try std.testing.expectEqual(@as(usize, 0), ctx.bad.load(.monotonic));
}

test "orthogonality (b): every block of the small fixtures" {
    const specs = [_]rot.Spec{
        .{ .seed = 1, .dims = 4, .layout = .mixed },
        .{ .seed = 3, .dims = 10, .layout = .nested, .declared = &.{ 1, 2, 3, 4 } },
        .{ .seed = 13, .dims = 40, .layout = .nested, .declared = &.{ 17, 23 } },
    };
    for (specs) |spec| {
        const b = try buildAlloc(spec, 1);
        defer b.deinit();
        try expectFixtureDefects(b.bytes);
    }
}

// ---- 4. CANOPY-B F2: full O(n), n = 1, zero column --------------------------------------------

test "F2: det(Q) = +-1 on 10^3 seeded n = 2 blocks, both signs observed" {
    var jobs: [1000]Job = undefined;
    for (&jobs, 0..) |*j, i| j.* = .{ .seed = 0xF2_0000 + i, .n = 2 };
    var pool: Pool = .{ .jobs = &jobs };
    try pool.runAll(testThreads());
    try std.testing.expectEqual(@as(usize, 0), pool.errors.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), pool.violations.load(.monotonic));
    const pos = pool.det_pos.load(.monotonic);
    const neg = pool.det_neg.load(.monotonic);
    try std.testing.expectEqual(@as(usize, 1000), pos + neg);
    try std.testing.expect(pos > 400 and neg > 400); // Haar on O(2): each sign has probability 1/2
}

test "F2: n_b = 1 blocks are +1 or -1 from the stream, defect +0, no NaN, both signs" {
    var scratch: [4]f64 = undefined;
    var pos: usize = 0;
    var neg: usize = 0;
    for (0..2000) |i| {
        const seed: u64 = 1 + i;
        const dfc = try rot.buildBlock(seed, @intCast(i % 3), 1, &scratch);
        try std.testing.expectEqual(@as(u64, 0), @as(u64, @bitCast(dfc)));
        const q = scratch[0];
        try std.testing.expect(q == 1.0 or q == -1.0);
        // the sign is the sign of the stream's first Gaussian (the 1x1 R)
        var s = prng.Stream.init(.rotation, seed, &prng.rotationContext(@intCast(i % 3)));
        const g = prng.gaussianPair(&s)[0];
        try std.testing.expectEqual(if (g < 0) @as(f64, -1.0) else 1.0, q);
        if (q > 0) pos += 1 else neg += 1;
    }
    try std.testing.expect(pos > 800 and neg > 800);
    // a declared layout of 1-dim blocks: a signed permutation-free diagonal, decodes strictly
    const b = try buildAlloc(.{ .seed = 5, .dims = 6, .layout = .nested, .declared = &.{ 1, 1, 1, 1, 1, 1 } }, 3);
    defer b.deinit();
    const r = try rot.decode(b.bytes);
    for (0..6) |blk| {
        try std.testing.expect(@abs(r.entry(blk, 0, 0)) == 1.0);
        try std.testing.expectEqual(@as(f64, 0), r.defect(blk));
    }
}

test "QR: a zero column gives R_jj = 0 and s_j = +1 (step skipped), no NaN, Q orthogonal" {
    const n = 4;
    var rnd = std.Random.DefaultPrng.init(0x2E80);
    for (0..n) |zero_col| {
        var a: [n * n]f64 = undefined; // column-major
        for (&a) |*x| x.* = rnd.random().floatNorm(f64);
        for (0..n) |i| a[zero_col * n + i] = 0;
        var q: [n * n]f64 = undefined;
        var rd: [n]f64 = undefined;
        var vvs: [n]f64 = undefined;
        rot.householderQ(n, &a, &q, &rd, &vvs);
        for (q) |x| try std.testing.expect(std.math.isFinite(x));
        if (zero_col == 0) {
            try std.testing.expectEqual(@as(f64, 0), rd[0]);
            try std.testing.expectEqual(@as(f64, 0), vvs[0]); // skipped
            // column 0 of Q is +e_0 (no reflector touches it, sign +1)
            try std.testing.expectEqual(@as(f64, 1.0), q[0]);
        }
        var c: [n]f64 = undefined;
        const dfc = try rot.orthDefectUp(n, &q, &c);
        try std.testing.expect(dfc < 1e-14);
        try std.testing.expectEqual(Verdict.holds, defectCheck(n, &q, dfc));
    }
    // all-zero matrix: every step skipped, Q = I
    var z = [_]f64{0} ** 9;
    var q3: [9]f64 = undefined;
    var rd3: [3]f64 = undefined;
    var vv3: [3]f64 = undefined;
    rot.householderQ(3, &z, &q3, &rd3, &vv3);
    for (0..3) |i| {
        for (0..3) |j| try std.testing.expectEqual(@as(f64, if (i == j) 1.0 else 0.0), q3[j * 3 + i]);
    }
}

// ---- 5. apply ------------------------------------------------------------------------------

test "apply: y = Q x[perm] per block in the canonical order; f32 rows widened exactly" {
    const spec: rot.Spec = .{ .seed = 21, .dims = 1100, .layout = .nested };
    const b = try buildAlloc(spec, 2);
    defer b.deinit();
    const r = try rot.decode(b.bytes);
    try std.testing.expectEqual(@as(u16, 2), r.block_count);
    var rnd = std.Random.DefaultPrng.init(0xA991);
    const x = try alloc.alloc(f64, 1100);
    defer alloc.free(x);
    const xf = try alloc.alloc(f32, 1100);
    defer alloc.free(xf);
    const y = try alloc.alloc(f64, 1100);
    defer alloc.free(y);
    const y2 = try alloc.alloc(f64, 1100);
    defer alloc.free(y2);
    for (x, xf) |*v, *vf32| {
        vf32.* = rnd.random().floatNorm(f32);
        v.* = vf32.*;
    }
    try rot.apply(&r, x, y);
    try rot.applyF32(&r, xf, y2);
    for (y, y2) |p, q| try std.testing.expectEqual(@as(u64, @bitCast(p)), @as(u64, @bitCast(q)));
    // independent loop in the stated order
    var start: usize = 0;
    var nx: f64 = 0;
    var ny: f64 = 0;
    for (0..r.block_count) |blk| {
        const n: usize = r.blockSize(blk);
        for (0..n) |i| {
            var acc: f64 = 0;
            for (0..n) |j| acc = acc + r.entry(blk, i, j) * x[r.perm(start + j)];
            try std.testing.expectEqual(@as(u64, @bitCast(acc)), @as(u64, @bitCast(y[start + i])));
        }
        start += n;
    }
    for (x, y) |p, q| {
        nx += p * p;
        ny += q * q;
    }
    try std.testing.expect(@abs(ny - nx) <= 1e-9 * nx); // ||Rx|| = ||x|| up to the defect and apply error
    try std.testing.expectError(error.InvalidField, rot.apply(&r, x[0..10], y));
    try std.testing.expectError(error.InvalidField, rot.applyF32(&r, xf, y[0..10]));
}

test "apply (1, 4, mixed): frozen output from the independent reference" {
    const want = hexBytes(frozen_1_4);
    const r = try rot.decode(&want);
    const x = [4]f64{ 1.0, -2.0, 0.5, 3.0 };
    var y: [4]f64 = undefined;
    try rot.apply(&r, &x, &y);
    for (0..4) |i| {
        var acc: f64 = 0;
        for (0..4) |j| acc = acc + r.entry(0, i, j) * x[j];
        try std.testing.expectEqual(acc, y[i]);
    }
    for (frozen_apply_1_4, y) |w, g| try std.testing.expectEqual(w, @as(u64, @bitCast(g)));
}

/// R x for x = (1, -2, 0.5, 3), from the independent reference.
const frozen_apply_1_4 = [4]u64{ 0x3FFCB3BB7081BCA5, 0x3FF5F29C928A610C, 0xC002186BCFD577DB, 0x40001165050FA3CA };

// ---- 6. refusals ---------------------------------------------------------------------------

fn redigest(bytes: []u8) void {
    const body = bytes.len - rot.digest_bytes;
    bytes[body] = rot.alg_sha256;
    Sha256.hash(bytes[0..body], bytes[body + 1 ..][0..32], .{});
}

fn mutated(base: []const u8, at: usize, v: u8, fix: bool) ![]u8 {
    const m = try alloc.dupe(u8, base);
    m[at] = v;
    if (fix) redigest(m);
    return m;
}

fn expectRefused(err: rot.Error, base: []const u8, at: usize, v: u8, fix: bool) !void {
    const m = try mutated(base, at, v, fix);
    defer alloc.free(m);
    try std.testing.expectError(err, rot.decode(m));
}

test "build refusals: zero seed, dims, layouts, sizes, buffers" {
    try std.testing.expectError(error.ZeroSeed, rot.encodedLen(.{ .seed = 0, .dims = 4, .layout = .mixed }));
    try std.testing.expectError(error.InvalidField, rot.encodedLen(.{ .seed = 1, .dims = 0, .layout = .mixed }));
    try std.testing.expectError(error.InvalidField, rot.encodedLen(.{ .seed = 1, .dims = 65537, .layout = .nested }));
    try std.testing.expectError(error.NonCanonical, rot.encodedLen(.{ .seed = 1, .dims = 4, .layout = .mixed, .declared = &.{4} }));
    try std.testing.expectError(error.SizeMismatch, rot.encodedLen(.{ .seed = 1, .dims = 4, .layout = .nested, .declared = &.{ 1, 2 } }));
    try std.testing.expectError(error.InvalidField, rot.encodedLen(.{ .seed = 1, .dims = 4, .layout = .nested, .declared = &.{ 0, 4 } }));
    const many = [_]u32{1} ** 257;
    try std.testing.expectError(error.InvalidField, rot.encodedLen(.{ .seed = 1, .dims = 257, .layout = .nested, .declared = &many }));
    const spec: rot.Spec = .{ .seed = 1, .dims = 4, .layout = .mixed };
    var out: [236]u8 = undefined;
    var scratch: [40]f64 = undefined;
    try std.testing.expectEqual(@as(usize, 40), try rot.scratchLen(spec, 1));
    try std.testing.expectError(error.Truncated, rot.build(spec, out[0..235], &scratch));
    try std.testing.expectError(error.ScratchTooSmall, rot.build(spec, &out, scratch[0..39]));
    try std.testing.expectError(error.ScratchTooSmall, rot.buildBlock(1, 0, 4, scratch[0..39]));
    _ = try rot.build(spec, &out, &scratch);
    try std.testing.expectEqualSlices(u8, &hexBytes(frozen_1_4), &out);
}

test "decode refusals: every typed error, never a partial result" {
    const base = hexBytes(frozen_1_4);
    _ = try rot.decode(&base);
    // framing
    try std.testing.expectError(error.Truncated, rot.decode(base[0 .. rot.header_bytes - 1]));
    try std.testing.expectError(error.Truncated, rot.decode(base[0 .. base.len - 1]));
    try std.testing.expectError(error.Truncated, rot.decode(&[_]u8{}));
    var longer: [237]u8 = undefined;
    @memcpy(longer[0..236], &base);
    longer[236] = 0;
    try std.testing.expectError(error.TrailingByte, rot.decode(&longer));
    try expectRefused(error.WrongDomain, &base, 0, 29, true);
    try expectRefused(error.WrongDomain, &base, 5, 'X', true);
    try expectRefused(error.WrongAlg, &base, 31, 2, true);
    // header
    {
        const m = try alloc.dupe(u8, &base);
        defer alloc.free(m);
        @memset(m[32..40], 0);
        redigest(m);
        try std.testing.expectError(error.ZeroSeed, rot.decode(m));
    }
    try expectRefused(error.UnknownCode, &base, 40, 0, true);
    try expectRefused(error.UnknownCode, &base, 40, 3, true);
    try expectRefused(error.InvalidField, &base, 41, 0, true); // dims 0
    try expectRefused(error.InvalidField, &base, 45, 0, true); // block_count 0
    try expectRefused(error.InvalidField, &base, 47, 0, true); // block size 0
    try expectRefused(error.SizeMismatch, &base, 41, 5, true); // dims 5, sizes 4
    try expectRefused(error.InvalidField, &base, 45, 2, true); // two blocks announced: the second size reads perm[0] = 0
    {
        // mixed is canonical: exactly one block
        const nb = try buildAlloc(.{ .seed = 1, .dims = 4, .layout = .nested, .declared = &.{ 1, 3 } }, 1);
        defer nb.deinit();
        _ = try rot.decode(nb.bytes);
        try expectRefused(error.NonCanonical, nb.bytes, 40, 1, true);
    }
    {
        const m = try alloc.dupe(u8, &base);
        defer alloc.free(m);
        std.mem.writeInt(u32, m[51..55], 1, .little); // perm[0] = 1, perm[1] = 1
        redigest(m);
        try std.testing.expectError(error.NotPermutation, rot.decode(m));
        std.mem.writeInt(u32, m[51..55], 4, .little); // out of range
        redigest(m);
        try std.testing.expectError(error.NotPermutation, rot.decode(m));
        std.mem.writeInt(u32, m[51..55], 1, .little);
        std.mem.writeInt(u32, m[55..59], 0, .little); // a swap: a bijection, but mixed must be identity
        redigest(m);
        try std.testing.expectError(error.NonCanonical, rot.decode(m));
        m[40] = 2; // the same permutation under nested is accepted
        redigest(m);
        _ = try rot.decode(m);
    }
    // entries and defect
    const q0 = 67; // first matrix entry
    const def = q0 + 16 * 8;
    {
        const m = try alloc.dupe(u8, &base);
        defer alloc.free(m);
        std.mem.writeInt(u64, m[q0..][0..8], 0x7FF8000000000000, .little); // NaN
        redigest(m);
        try std.testing.expectError(error.NonFinite, rot.decode(m));
        std.mem.writeInt(u64, m[q0..][0..8], 0xFFF0000000000000, .little); // -Inf
        redigest(m);
        try std.testing.expectError(error.NonFinite, rot.decode(m));
        @memcpy(m, &base);
        std.mem.writeInt(u64, m[def..][0..8], @bitCast(@as(f64, -1e-15)), .little);
        redigest(m);
        try std.testing.expectError(error.NonFinite, rot.decode(m));
        std.mem.writeInt(u64, m[def..][0..8], 0x8000000000000000, .little); // -0
        redigest(m);
        try std.testing.expectError(error.NonFinite, rot.decode(m));
        std.mem.writeInt(u64, m[def..][0..8], 0x7FF0000000000000, .little); // +Inf
        redigest(m);
        try std.testing.expectError(error.NonFinite, rot.decode(m));
    }
    // digest
    try expectRefused(error.BadDigest, &base, 100, base[100] ^ 1, false);
    try expectRefused(error.BadDigest, &base, base.len - 1, base[base.len - 1] ^ 1, false);
    try expectRefused(error.WrongAlg, &base, base.len - 33, 2, false);
    // a 1x1 block must be +-1 with defect +0
    const one = try buildAlloc(.{ .seed = 12, .dims = 1, .layout = .mixed }, 1);
    defer one.deinit();
    {
        const m = try alloc.dupe(u8, one.bytes);
        defer alloc.free(m);
        const at = rot.header_bytes + 4 + 4;
        std.mem.writeInt(u64, m[at..][0..8], @bitCast(@as(f64, 0.5)), .little);
        redigest(m);
        try std.testing.expectError(error.NonCanonical, rot.decode(m));
        @memcpy(m, one.bytes);
        std.mem.writeInt(u64, m[at + 8 ..][0..8], @bitCast(@as(f64, 1e-300)), .little);
        redigest(m);
        try std.testing.expectError(error.NonCanonical, rot.decode(m));
    }
}

// ---- 7. seeded decoder fuzz ----------------------------------------------------------------

test "decoder fuzz: >= 10^5 seeded inputs, every outcome typed, accepted inputs consistent" {
    const bases = [_]rot.Spec{
        .{ .seed = 1, .dims = 4, .layout = .mixed },
        .{ .seed = 3, .dims = 10, .layout = .nested, .declared = &.{ 1, 2, 3, 4 } },
        .{ .seed = 12, .dims = 1, .layout = .mixed },
        .{ .seed = 9, .dims = 6, .layout = .nested, .declared = &.{ 2, 1, 3 } },
    };
    var blobs: [bases.len]Built = undefined;
    for (bases, 0..) |s, i| blobs[i] = try buildAlloc(s, 1);
    defer for (blobs) |b| b.deinit();
    var rnd = std.Random.DefaultPrng.init(0xF022);
    const r = rnd.random();
    var buf: [600]u8 = undefined;
    var accepted: usize = 0;
    var total: usize = 0;
    while (total < 120_000) : (total += 1) {
        const base = blobs[total % blobs.len].bytes;
        var len = base.len;
        @memcpy(buf[0..len], base);
        const mode = r.uintLessThan(u8, 6);
        switch (mode) {
            0 => len = r.uintLessThan(usize, base.len), // truncation
            1 => { // extension
                const extra = r.intRangeAtMost(usize, 1, 16);
                for (buf[len..][0..extra]) |*c| c.* = r.int(u8);
                len += extra;
            },
            else => { // 1..4 byte changes, digest recomputed in modes 3..5
                const k = r.intRangeAtMost(usize, 1, 4);
                for (0..k) |_| {
                    const at = if (r.boolean()) r.uintLessThan(usize, @min(len, 80)) else r.uintLessThan(usize, len);
                    buf[at] = if (r.boolean()) r.int(u8) else buf[at] ^ (@as(u8, 1) << r.int(u3));
                }
                if (mode >= 3 and len > rot.digest_bytes) redigest(buf[0..len]);
            },
        }
        if (rot.decode(buf[0..len])) |dec| {
            accepted += 1;
            // accepted means: framing, sizes summing to dims, a bijection, finite entries, digest
            var sum: usize = 0;
            for (0..dec.block_count) |b| sum += dec.blockSize(b);
            try std.testing.expectEqual(@as(usize, dec.dims), sum);
            for (0..dec.block_count) |b| try std.testing.expect(std.math.isFinite(dec.defect(b)) and dec.defect(b) >= 0);
            var dg: [32]u8 = undefined;
            Sha256.hash(buf[0 .. len - 33], &dg, .{});
            try std.testing.expectEqualSlices(u8, &dg, buf[len - 32 .. len]);
        } else |e| switch (e) {
            error.Truncated, error.TrailingByte, error.WrongDomain, error.WrongAlg, error.UnknownCode, error.ZeroSeed, error.InvalidField, error.SizeMismatch, error.NotPermutation, error.NonCanonical, error.NonFinite, error.BadDigest => {},
            else => return e,
        }
    }
    try std.testing.expect(total >= 100_000);
    try std.testing.expect(accepted > 0);
}

// ---- 8. registry ---------------------------------------------------------------------------

test "registry: canopy.vector-rotation accepted, defined in rotation.zig, declarations verified" {
    const row = vf.find("canopy.vector-rotation") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(rot.domain, row.domain.?);
    try std.testing.expectEqual(rot.alg_sha256, row.alg_id.?);
    try std.testing.expectEqual(@as(u32, 1), row.version);
    try std.testing.expect(row.status == .accepted and row.area == .canopy and row.kind == .digest);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/rotation.zig", row.file);
    try std.testing.expect(std.mem.startsWith(u8, row.source, row.file));
    try std.testing.expectEqualStrings("canopy.vector-rotation", vf.byDomain(rot.domain).?.key);
    var needle: [96]u8 = undefined;
    const text = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{row.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, text) != null);
    const alg = try std.fmt.bufPrint(&needle, "pub const alg_sha256: u8 = {d};", .{row.alg_id.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, alg) != null);
    // layout codes are the definition's (definition2.zig Layout)
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(d2.Layout.mixed));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(d2.Layout.nested));
}
