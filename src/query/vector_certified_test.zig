//! V-CERT-F64 tests (VECTOR-DECISIONS D2.2, D2.5, D2.6, D2.7).
//! Every expected value is PROVISIONAL: computed by a separate Python model
//! (bit-exact binary64 replica + exact fractions soundness proof).
//! Tables are *_PROVISIONAL and every
//! test that embeds them says (PROVISIONAL). assumed_defaults AD-1..AD-9: see vector_certified.zig.
const std = @import("std");
const vc = @import("vector_certified.zig");

const inf = std.math.inf(f64);
const nan = std.math.nan(f64);

const KernelCase = struct { name: []const u8, metric: vc.Metric, q: []const u32, v: []const u32, lo: u64, hi: u64, label: ?u64 };
const FallbackCase = struct { name: []const u8, metric: vc.Metric, q: []const u32, v: []const u32 };
const CosineCase = struct { name: []const u8, q: []const u32, v: []const u32, lo: u64, hi: u64 };
const ZeroCase = struct { name: []const u8, q: []const u32, v: []const u32 };
const AcceptCase = struct { name: []const u8, metric: vc.Metric, k: usize, rows: []const vc.Interval, accepted: bool, rescore: []const bool };

const KERNELS_PROVISIONAL = [_]KernelCase{
    .{ .name = "D1_small", .metric = .dot, .q = &[_]u32{ 0x3f800000, 0x40000000, 0x40400000 }, .v = &[_]u32{ 0x40800000, 0x40a00000, 0x40c00000 }, .lo = 0x403ffffffffffff9, .hi = 0x4040000000000004, .label = null },
    .{ .name = "D2_cancel", .metric = .dot, .q = &[_]u32{ 0x7149f2ca, 0x3f800000, 0xf149f2ca }, .v = &[_]u32{ 0x3f800000, 0x3f800000, 0x3f800000 }, .lo = 0xc312eec2f0000002, .hi = 0x4312eec2f0000002, .label = null },
    .{ .name = "D3_underflow", .metric = .dot, .q = &[_]u32{ 0x00000001, 0x00000001 }, .v = &[_]u32{ 0x00000001, 0x00000001 }, .lo = 0x2d5ffffffffffffb, .hi = 0x2d60000000000003, .label = null },
    .{ .name = "D4_zero", .metric = .dot, .q = &[_]u32{ 0x00000000, 0x00000000 }, .v = &[_]u32{ 0x3f800000, 0x40000000 }, .lo = 0x0000000000000000, .hi = 0x0000000000000000, .label = 0x0000000000000000 },
    .{ .name = "D5_negative", .metric = .dot, .q = &[_]u32{ 0xbfc00000, 0x3dcccccd, 0x40500000 }, .v = &[_]u32{ 0x40000000, 0xc0e00000, 0x3e99999a }, .lo = 0xc005ccccc9000008, .hi = 0xc005ccccc8fffff8, .label = null },
    .{ .name = "D6_fmax", .metric = .dot, .q = &[_]u32{ 0x7f7fffff, 0x7f7fffff, 0xff7fffff }, .v = &[_]u32{ 0x7f7fffff, 0x3f800000, 0x7f7fffff }, .lo = 0xccd7ffffd000001a, .hi = 0x4cd7ffffd000001a, .label = null },
    .{ .name = "D7_tenth", .metric = .dot, .q = &[_]u32{ 0x3dcccccd, 0x3dcccccd, 0x3dcccccd, 0x3dcccccd, 0x3dcccccd, 0x3dcccccd, 0x3dcccccd, 0x3dcccccd }, .v = &[_]u32{ 0x3e99999a, 0x3e99999a, 0x3e99999a, 0x3e99999a, 0x3e99999a, 0x3e99999a, 0x3e99999a, 0x3e99999a }, .lo = 0x3fceb85207ae1470, .hi = 0x3fceb85207ae1490, .label = null },
    .{ .name = "D8_neg_zero", .metric = .dot, .q = &[_]u32{0x80000000}, .v = &[_]u32{0x40a00000}, .lo = 0x0000000000000000, .hi = 0x0000000000000000, .label = 0x0000000000000000 },
    .{ .name = "L1_identical", .metric = .squared_l2, .q = &[_]u32{ 0x3f800000, 0x40000000 }, .v = &[_]u32{ 0x3f800000, 0x40000000 }, .lo = 0x0000000000000000, .hi = 0x0000000000000000, .label = 0x0000000000000000 },
    .{ .name = "L2_345", .metric = .squared_l2, .q = &[_]u32{ 0x00000000, 0x00000000 }, .v = &[_]u32{ 0x40400000, 0x40800000 }, .lo = 0x4038fffffffffff9, .hi = 0x4039000000000007, .label = null },
    .{ .name = "L3_subnormal", .metric = .squared_l2, .q = &[_]u32{0x00000001}, .v = &[_]u32{0x80000001}, .lo = 0x2d6ffffffffffff9, .hi = 0x2d70000000000004, .label = null },
    .{ .name = "L4_exp_gap", .metric = .squared_l2, .q = &[_]u32{0x7e967699}, .v = &[_]u32{0x006ce3ee}, .lo = 0x4fb61bcc8f59dc3b, .hi = 0x4fb61bcc8f59dc45, .label = null },
    .{ .name = "L5_mixed", .metric = .squared_l2, .q = &[_]u32{ 0x3dcccccd, 0xbe4ccccd, 0x3e99999a }, .v = &[_]u32{ 0x3e99999a, 0x3e4ccccd, 0xbdcccccd }, .lo = 0x3fd70a3d85c28f5a, .hi = 0x3fd70a3d85c28f6a, .label = null },
};
const FALLBACK_PROVISIONAL = [_]FallbackCase{
    .{ .name = "N1_inf_dot", .metric = .dot, .q = &[_]u32{ 0x3f800000, 0x7f800000 }, .v = &[_]u32{ 0x3f800000, 0x3f800000 } },
    .{ .name = "N1_inf_squared_l2", .metric = .squared_l2, .q = &[_]u32{ 0x3f800000, 0x7f800000 }, .v = &[_]u32{ 0x3f800000, 0x3f800000 } },
    .{ .name = "N2_nan_dot", .metric = .dot, .q = &[_]u32{0x7fc00000}, .v = &[_]u32{0x3f800000} },
    .{ .name = "N2_nan_squared_l2", .metric = .squared_l2, .q = &[_]u32{0x7fc00000}, .v = &[_]u32{0x3f800000} },
};
const COSINE_PROVISIONAL = [_]CosineCase{
    .{ .name = "C1_positive", .q = &[_]u32{ 0x3f800000, 0x40000000, 0x40400000 }, .v = &[_]u32{ 0x40800000, 0x40a00000, 0x40c00000 }, .lo = 0x402a98ef606a63a9, .hi = 0x402a98ef606a63d4 },
    .{ .name = "C2_negative", .q = &[_]u32{ 0x3f800000, 0x40000000, 0x40400000 }, .v = &[_]u32{ 0xc0800000, 0xc0a00000, 0xc0c00000 }, .lo = 0xc02a98ef606a63d4, .hi = 0xc02a98ef606a63a9 },
    .{ .name = "C3_straddle", .q = &[_]u32{ 0x7149f2ca, 0x3f800000, 0xf149f2ca }, .v = &[_]u32{ 0x3f800000, 0x3f800000, 0x3f800000 }, .lo = 0xc61dded7663962d0, .hi = 0x461dded7663962d0 },
    .{ .name = "C4_orthogonal", .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0x00000000, 0x3f800000 }, .lo = 0x8000000000000002, .hi = 0x0000000000000002 },
    .{ .name = "C5_tiny", .q = &[_]u32{ 0x00000001, 0x00000001 }, .v = &[_]u32{ 0x00000001, 0x00000002 }, .lo = 0x2d5cccccccccccbb, .hi = 0x2d5cccccccccccdf },
};
const ZERO_NORM_PROVISIONAL = [_]ZeroCase{
    .{ .name = "Z1_zero_v", .q = &[_]u32{ 0x3f800000, 0x40000000 }, .v = &[_]u32{ 0x00000000, 0x00000000 } },
    .{ .name = "Z2_zero_q", .q = &[_]u32{ 0x00000000, 0x00000000 }, .v = &[_]u32{ 0x3f800000, 0x40000000 } },
};
const ACCEPT_PROVISIONAL = [_]AcceptCase{
    .{ .name = "A1_accept", .metric = .dot, .k = 2, .rows = &[_]vc.Interval{ .{ .lo = 9.0, .hi = 10.0 }, .{ .lo = 5.0, .hi = 6.0 }, .{ .lo = 1.0, .hi = 2.0 }, .{ .lo = -3.0, .hi = 0.0 } }, .accepted = true, .rescore = &[_]bool{ false, false, false, false } },
    .{ .name = "A2_overlap_a", .metric = .dot, .k = 3, .rows = &[_]vc.Interval{ .{ .lo = 9.0, .hi = 10.0 }, .{ .lo = 5.0, .hi = 9.0 }, .{ .lo = 4.0, .hi = 6.0 }, .{ .lo = 1.0, .hi = 2.0 } }, .accepted = false, .rescore = &[_]bool{ true, true, true, false } },
    .{ .name = "A3_tie_at_k", .metric = .dot, .k = 2, .rows = &[_]vc.Interval{ .{ .lo = 9.0, .hi = 10.0 }, .{ .lo = 5.0, .hi = 6.0 }, .{ .lo = 5.0, .hi = 6.0 }, .{ .lo = 1.0, .hi = 2.0 } }, .accepted = false, .rescore = &[_]bool{ false, true, true, false } },
    .{ .name = "A4_k_gt_n", .metric = .dot, .k = 5, .rows = &[_]vc.Interval{ .{ .lo = 9.0, .hi = 10.0 }, .{ .lo = 5.0, .hi = 6.0 }, .{ .lo = 1.0, .hi = 2.0 } }, .accepted = true, .rescore = &[_]bool{ false, false, false } },
    .{ .name = "A5_l2_accept", .metric = .squared_l2, .k = 2, .rows = &[_]vc.Interval{ .{ .lo = 0.0, .hi = 1.0 }, .{ .lo = 2.0, .hi = 3.0 }, .{ .lo = 4.0, .hi = 5.0 }, .{ .lo = 7.0, .hi = 8.0 } }, .accepted = true, .rescore = &[_]bool{ false, false, false, false } },
    .{ .name = "A6_strict_equal", .metric = .dot, .k = 2, .rows = &[_]vc.Interval{ .{ .lo = 6.0, .hi = 10.0 }, .{ .lo = 5.0, .hi = 6.0 }, .{ .lo = 1.0, .hi = 2.0 } }, .accepted = false, .rescore = &[_]bool{ true, true, false } },
    .{ .name = "A7_nan", .metric = .dot, .k = 1, .rows = &[_]vc.Interval{ .{ .lo = 9.0, .hi = 10.0 }, .{ .lo = nan, .hi = 1.0 }, .{ .lo = 1.0, .hi = 2.0 } }, .accepted = false, .rescore = &[_]bool{ true, true, true } },
    .{ .name = "A8_neg_cosine_k", .metric = .cosine, .k = 1, .rows = &[_]vc.Interval{ .{ .lo = -0.25, .hi = -0.2 }, .{ .lo = -0.5, .hi = -0.3 }, .{ .lo = -0.9, .hi = -0.6 } }, .accepted = true, .rescore = &[_]bool{ false, false, false } },
    .{ .name = "A9_chain", .metric = .dot, .k = 1, .rows = &[_]vc.Interval{ .{ .lo = 5.0, .hi = 7.0 }, .{ .lo = 4.0, .hi = 6.0 }, .{ .lo = 3.0, .hi = 5.0 }, .{ .lo = 0.0, .hi = 1.0 } }, .accepted = false, .rescore = &[_]bool{ true, true, true, false } },
    .{ .name = "A10_l2_fail_b", .metric = .squared_l2, .k = 1, .rows = &[_]vc.Interval{ .{ .lo = 1.0, .hi = 3.0 }, .{ .lo = 2.0, .hi = 4.0 }, .{ .lo = 9.0, .hi = 9.0 } }, .accepted = false, .rescore = &[_]bool{ true, true, false } },
    .{ .name = "A11_single", .metric = .dot, .k = 1, .rows = &[_]vc.Interval{.{ .lo = 1.0, .hi = 1.0 }}, .accepted = true, .rescore = &[_]bool{false} },
    .{ .name = "A12_inf_ok", .metric = .dot, .k = 1, .rows = &[_]vc.Interval{ .{ .lo = 10.0, .hi = inf }, .{ .lo = -inf, .hi = 9.0 } }, .accepted = true, .rescore = &[_]bool{ false, false } },
};

fn floats(comptime raw: []const u32) [raw.len]f32 {
    var out: [raw.len]f32 = undefined;
    for (raw, 0..) |b, i| out[i] = @bitCast(b);
    return out;
}
fn kernel(metric: vc.Metric, q: []const f32, v: []const f32) vc.Error!vc.Score {
    return switch (metric) {
        .dot => vc.dotInterval(q, v),
        .squared_l2 => vc.squaredL2Interval(q, v),
        .cosine => unreachable,
    };
}
fn bits(x: f64) u64 {
    return @bitCast(x);
}

test "D2.2 dot and squared_l2 intervals, bit-exact endpoints and labels (PROVISIONAL)" {
    inline for (KERNELS_PROVISIONAL) |c| {
        const q = floats(c.q);
        const v = floats(c.v);
        const score = try kernel(c.metric, &q, &v);
        errdefer std.debug.print("case {s}\n", .{c.name});
        try std.testing.expect(score == .interval);
        try std.testing.expectEqual(c.lo, bits(score.interval.lo));
        try std.testing.expectEqual(c.hi, bits(score.interval.hi));
        try std.testing.expect(score.interval.lo <= score.interval.hi);
        switch (vc.label(score)) {
            .value => |x| {
                try std.testing.expect(c.label != null);
                try std.testing.expectEqual(c.label orelse 0, bits(x));
            },
            .needs_exact => try std.testing.expect(c.label == null),
        }
    }
}

test "D2.2 underflow range: subnormal f32 inputs give normal f64 products and a tight interval (PROVISIONAL)" {
    const c = KERNELS_PROVISIONAL[2];
    comptime std.debug.assert(std.mem.eql(u8, c.name, "D3_underflow"));
    const q = floats(c.q);
    const score = try vc.dotInterval(&q, &q);
    try std.testing.expect(score.interval.lo > 0); // exact 2^-297 is bracketed, not flushed to 0
    try std.testing.expect(std.math.isNormal(score.interval.lo));
    try std.testing.expectEqual(c.lo, bits(score.interval.lo));
    const l3 = KERNELS_PROVISIONAL[10];
    comptime std.debug.assert(std.mem.eql(u8, l3.name, "L3_subnormal"));
    const a = floats(l3.q);
    const b = floats(l3.v);
    try std.testing.expectEqual(l3.hi, bits((try vc.squaredL2Interval(&a, &b)).interval.hi));
}

test "non-finite input forces needs_exact (PROVISIONAL)" {
    inline for (FALLBACK_PROVISIONAL) |c| {
        const q = floats(c.q);
        const v = floats(c.v);
        try std.testing.expect((try kernel(c.metric, &q, &v)) == .needs_exact);
        try std.testing.expect(vc.label(try kernel(c.metric, &q, &v)) == .needs_exact);
    }
}

test "exact zero scores are certified exactly and labelled +0 (PROVISIONAL)" {
    const neg = [_]f32{-0.0};
    const five = [_]f32{5};
    const s = try vc.dotInterval(&neg, &five);
    try std.testing.expectEqual(@as(u64, 0), bits(vc.label(s).value));
    const v = [_]f32{ 1, 2 };
    try std.testing.expectEqual(@as(u64, 0), bits(vc.label(try vc.squaredL2Interval(&v, &v)).value));
}

test "invalid kernel input is refused" {
    const one = [_]f32{1};
    const two = [_]f32{ 1, 2 };
    const none = [_]f32{};
    try std.testing.expectError(error.InvalidInput, vc.dotInterval(&one, &two));
    try std.testing.expectError(error.InvalidInput, vc.squaredL2Interval(&none, &none));
    const big = [_]f32{0} ** (vc.max_dims + 1);
    try std.testing.expectError(error.InvalidInput, vc.dotInterval(&big, &big));
}

test "D2.6 cosine K intervals incl. negative cosine and straddling dot (PROVISIONAL)" {
    inline for (COSINE_PROVISIONAL) |c| {
        const q = floats(c.q);
        const v = floats(c.v);
        const k = try vc.cosineKey(&q, &v);
        errdefer std.debug.print("case {s}\n", .{c.name});
        try std.testing.expectEqual(c.lo, bits(k.interval.lo));
        try std.testing.expectEqual(c.hi, bits(k.interval.hi));
    }
    const neg = COSINE_PROVISIONAL[1];
    comptime std.debug.assert(std.mem.eql(u8, neg.name, "C2_negative"));
    const nq = floats(neg.q);
    const nv = floats(neg.v);
    const k = try vc.cosineKey(&nq, &nv);
    try std.testing.expect(k.interval.hi < 0);
}

test "D1.3 zero norm is refused for q and for v (PROVISIONAL)" {
    inline for (ZERO_NORM_PROVISIONAL) |c| {
        const q = floats(c.q);
        const v = floats(c.v);
        try std.testing.expectError(error.ZeroNorm, vc.cosineKey(&q, &v));
    }
    const dot: vc.Score = .{ .interval = .{ .lo = 1, .hi = 2 } };
    const unknown: vc.Score = .{ .interval = .{ .lo = 0, .hi = 1 } };
    const good: vc.Score = .{ .interval = .{ .lo = 1, .hi = 1 } };
    try std.testing.expect((try vc.cosineKeyInterval(dot, unknown, good)) == .needs_exact); // AD-8
    try std.testing.expect((try vc.cosineKeyInterval(.needs_exact, good, good)) == .needs_exact);
    try std.testing.expectError(error.InvalidInput, vc.cosineKeyInterval(.{ .interval = .{ .lo = 2, .hi = 1 } }, good, good));
}

test "D2.5 acceptance table: strictness, ties at k, k > n, squared_l2 direction, NaN (PROVISIONAL)" {
    inline for (ACCEPT_PROVISIONAL) |c| {
        var flags: [c.rows.len]bool = undefined;
        const got = try vc.acceptTopK(c.metric, c.k, c.rows, &flags);
        errdefer std.debug.print("case {s}\n", .{c.name});
        try std.testing.expectEqual(c.accepted, got.accepted);
        try std.testing.expectEqualSlices(bool, c.rescore, &flags);
        var count: usize = 0;
        for (c.rescore) |f| count += @intFromBool(f);
        try std.testing.expectEqual(count, got.rescore_count);
    }
}

test "D2.5 ties at the k boundary always reach the exact path (PROVISIONAL)" {
    const c = ACCEPT_PROVISIONAL[2];
    comptime std.debug.assert(std.mem.eql(u8, c.name, "A3_tie_at_k"));
    var flags: [c.rows.len]bool = undefined;
    const got = try vc.acceptTopK(c.metric, c.k, c.rows, &flags);
    try std.testing.expect(!got.accepted);
    try std.testing.expect(flags[1] and flags[2]);
}

test "D2.5 k > n uses k' = n and has no outside rows (PROVISIONAL)" {
    const c = ACCEPT_PROVISIONAL[3];
    comptime std.debug.assert(std.mem.eql(u8, c.name, "A4_k_gt_n"));
    try std.testing.expect(c.k > c.rows.len);
    var flags: [c.rows.len]bool = undefined;
    try std.testing.expect((try vc.acceptTopK(c.metric, c.k, c.rows, &flags)).accepted);
    var empty: [0]bool = .{};
    try std.testing.expect((try vc.acceptTopK(.dot, 3, &.{}, &empty)).accepted);
}

test "D2.5 invalid arguments are refused" {
    const rows = [_]vc.Interval{.{ .lo = 1, .hi = 2 }};
    var flags: [1]bool = .{true};
    try std.testing.expectError(error.InvalidInput, vc.acceptTopK(.dot, 0, &rows, &flags));
    var short: [0]bool = .{};
    try std.testing.expectError(error.InvalidInput, vc.acceptTopK(.dot, 1, &rows, &short));
    const bad = [_]vc.Interval{.{ .lo = 2, .hi = 1 }};
    try std.testing.expectError(error.InvalidInput, vc.acceptTopK(.dot, 1, &bad, &flags));
    try std.testing.expect(flags[0]); // untouched on refusal
}

test "D2.7 label only from a degenerate finite interval (PROVISIONAL)" {
    try std.testing.expectEqual(@as(f64, 2.5), vc.label(.{ .interval = .{ .lo = 2.5, .hi = 2.5 } }).value);
    try std.testing.expectEqual(@as(u64, 0), bits(vc.label(.{ .interval = .{ .lo = -0.0, .hi = 0.0 } }).value));
    try std.testing.expect(vc.label(.{ .interval = .{ .lo = 1.0, .hi = std.math.nextAfter(f64, 1.0, inf) } }) == .needs_exact);
    try std.testing.expect(vc.label(.{ .interval = .{ .lo = inf, .hi = inf } }) == .needs_exact);
    try std.testing.expect(vc.label(.needs_exact) == .needs_exact);
}
