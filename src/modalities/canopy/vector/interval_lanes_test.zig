//! Canopy CV-06 tests: interval_lanes.zig is bit-equal (lo and hi bit patterns, the
//! needs_exact tag and the error) to the frozen scalar leaf src/query/vector_certified.zig for
//! dotInterval, squaredL2Interval and cosineKey on 10^6 seeded pairs (dims 1..1,024, every dims
//! mod 4, -0, denormals, max-magnitude values, non-finite lanes, zero rows, length mismatches).
const std = @import("std");
const rural = @import("rural");
const il = rural.canopy_vector_interval_lanes;
const vc = il.certified;

const seed: u64 = 0x5eed_c0de_0006;

fn sameResult(a: il.LaneResult, b: il.LaneResult) bool {
    const sa = a catch |ea| {
        _ = b catch |eb| return ea == eb;
        return false;
    };
    const sb = b catch return false;
    return switch (sa) {
        .needs_exact => sb == .needs_exact,
        .interval => |x| switch (sb) {
            .needs_exact => false,
            .interval => |y| @as(u64, @bitCast(x.lo)) == @as(u64, @bitCast(y.lo)) and
                @as(u64, @bitCast(x.hi)) == @as(u64, @bitCast(y.hi)),
        },
    };
}

fn randF32(r: std.Random) f32 {
    const sign: u32 = if (r.boolean()) 0x8000_0000 else 0;
    const kind = r.uintLessThan(u32, 100);
    const bits: u32 = switch (kind) {
        0...7 => 0, // +-0
        8...15 => r.intRangeAtMost(u32, 1, 0x7f_ffff), // denormal
        16...19 => (@as(u32, r.intRangeAtMost(u32, 250, 254)) << 23) | r.uintLessThan(u32, 1 << 23), // max magnitude
        20...23 => (@as(u32, r.intRangeAtMost(u32, 1, 6)) << 23) | r.uintLessThan(u32, 1 << 23), // tiny normal
        24...35 => @as(u32, @bitCast(@as(f32, @floatFromInt(r.intRangeAtMost(i32, -4, 4))))) & 0x7fff_ffff, // small ints (ties)
        else => (@as(u32, r.intRangeAtMost(u32, 97, 157)) << 23) | r.uintLessThan(u32, 1 << 23),
    };
    return @bitCast(bits | sign);
}

fn randDims(r: std.Random) usize {
    if (r.uintLessThan(u32, 32) == 0) return r.intRangeAtMost(usize, 1, 1024);
    return r.intRangeAtMost(usize, 1, 48);
}

fn fill(r: std.Random, out: []f32, scale_kind: u32) void {
    for (out) |*x| x.* = switch (scale_kind) {
        0 => randF32(r),
        else => @as(f32, @floatFromInt(r.intRangeAtMost(i32, -1000, 1000))) * 0.001,
    };
}

const Checked = struct { pairs: usize = 0 };

fn checkBatch(q: []const f32, v: [4][]const f32, c: *Checked) !void {
    const d4 = il.dotInterval4(q, v);
    const l4 = il.squaredL2Interval4(q, v);
    const qn = il.qNorm2(q);
    const k4 = il.cosineKey4(q, v, qn);
    for (0..4) |j| {
        if (!sameResult(d4[j], vc.dotInterval(q, v[j]))) return error.DotMismatch;
        if (!sameResult(l4[j], vc.squaredL2Interval(q, v[j]))) return error.L2Mismatch;
        if (!sameResult(k4[j], vc.cosineKey(q, v[j]))) return error.CosineMismatch;
    }
    c.pairs += 4;
}

test "frozen literal: small rows equal the leaf and pin the exact zero case" {
    const q = [_]f32{ 1, 2, -0.0 };
    const a = [_]f32{ 3, 4, 0 };
    const z = [_]f32{ 0, -0.0, 0 };
    const v: [4][]const f32 = .{ &a, &z, &q, &a };
    var c: Checked = .{};
    try checkBatch(&q, v, &c);
    const d = il.dotInterval4(&q, v);
    // abs_sum == 0 gives exactly [0, 0] (vector_certified AD-3).
    const zi = (try d[1]).interval;
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @bitCast(zi.lo)));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @bitCast(zi.hi)));
    // dot = 11: s = 11, E = nextUp((3 * 2^-52) * 11), lo = nextDown(11 - E), hi = nextUp(11 + E).
    const iv = (try d[0]).interval;
    try std.testing.expectEqual(@as(u64, 0x4025fffffffffffb), @as(u64, @bitCast(iv.lo)));
    try std.testing.expectEqual(@as(u64, 0x4026000000000005), @as(u64, @bitCast(iv.hi)));
    // cosine of a zero row is ZeroNorm, as the leaf.
    const k = il.cosineKey4(&q, v, il.qNorm2(&q));
    try std.testing.expectError(error.ZeroNorm, k[1]);
}

test "refusal lanes: length mismatch, empty, non-finite lane, zero query" {
    const q = [_]f32{ 1, 2, 3, 4 };
    const short = [_]f32{ 1, 2 };
    const nan = [_]f32{ 1, std.math.nan(f32), 3, 4 };
    const inf_row = [_]f32{ 1, 2, std.math.inf(f32), 4 };
    const ok = [_]f32{ 0.5, -1, 2, 3 };
    var c: Checked = .{};
    try checkBatch(&q, .{ &short, &nan, &inf_row, &ok }, &c);
    const d = il.dotInterval4(&q, .{ &short, &nan, &inf_row, &ok });
    try std.testing.expectError(error.InvalidInput, d[0]);
    try std.testing.expect((try d[1]) == .needs_exact);
    try std.testing.expect((try d[2]) == .needs_exact);
    const empty = [_]f32{};
    try checkBatch(&empty, .{ &empty, &empty, &empty, &empty }, &c);
    const zq = [_]f32{ 0, -0.0, 0, 0 };
    try checkBatch(&zq, .{ &ok, &ok, &nan, &short }, &c);
    try std.testing.expectError(error.ZeroNorm, il.cosineKey4(&zq, .{ &ok, &ok, &ok, &ok }, il.qNorm2(&zq))[0]);
    const nq = [_]f32{ 1, std.math.nan(f32), 0, 0 };
    try checkBatch(&nq, .{ &ok, &ok, &nan, &short }, &c);
}

test "seeded: 10^6 pairs bit-equal to vector_certified, all three kernels" {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    var qbuf: [1024]f32 = undefined;
    var vbuf: [4][1024]f32 = undefined;
    var c: Checked = .{};
    var dims_mod_seen = [_]bool{false} ** 4;
    var specials: usize = 0;
    while (c.pairs < 1_000_000) {
        const dims = randDims(r);
        dims_mod_seen[dims % 4] = true;
        const kind = r.uintLessThan(u32, 4);
        fill(r, qbuf[0..dims], if (kind == 0) 1 else 0);
        var v: [4][]const f32 = undefined;
        for (0..4) |j| {
            fill(r, vbuf[j][0..dims], if (kind == 0) 1 else 0);
            v[j] = vbuf[j][0..dims];
        }
        // Rare special lanes: a copy of q (ties), a zero row, a non-finite value, a short row.
        if (r.uintLessThan(u32, 64) == 0) {
            const j = r.uintLessThan(usize, 4);
            specials += 1;
            switch (r.uintLessThan(u32, 4)) {
                0 => @memcpy(vbuf[j][0..dims], qbuf[0..dims]),
                1 => @memset(vbuf[j][0..dims], 0),
                2 => vbuf[j][r.uintLessThan(usize, dims)] = if (r.boolean()) std.math.nan(f32) else -std.math.inf(f32),
                else => v[j] = vbuf[j][0 .. dims - 1],
            }
        }
        try checkBatch(qbuf[0..dims], v, &c);
    }
    for (dims_mod_seen) |seen| try std.testing.expect(seen);
    try std.testing.expect(specials > 1000);
    try std.testing.expect(c.pairs >= 1_000_000);
}
