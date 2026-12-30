//! V-EXACT-ACC tests (VECTOR-DECISIONS D1, score_rule = 1).
//! Expected limbs and label bits come from an exact Fraction/integer oracle
//! (an independent Python reference script); this file is generated from that
//! reference output. Inputs are f32 bit patterns.
//! Covers limb layout (LSB 2^-298), the smallest and largest products, carry and
//! borrow through all 9 limbs, sign handling, the N = 2^16 width bound, order
//! independence, RNE64 ties, cosine K order without sqrt, D1.4 ties by id bytes,
//! and the refusals. r2: equal labels with distinct exact
//! values rank by the exact value (D1.5), and cosine cases just below 1 (label < 1,
//! label rounding to exactly 1.0, subnormal and max-magnitude vectors).
//! Run by `zig build test-query`.
const std = @import("std");
const acc = @import("vector_exact_acc.zig");

const Case = struct {
    name: []const u8,
    metric: acc.Metric,
    q: []const u32,
    v: []const u32,
    /// dot, squared_l2, or (cosine) the exact dot.
    limbs: acc.Limbs,
    /// cosine only: |v|^2.
    v_norm: acc.Limbs = [_]u64{0} ** acc.limb_count,
    /// RNE64 label bits.
    label: u64,
};

const cases = [_]Case{
    .{ .name = "above_tie", .metric = .dot, .q = &[_]u32{ 0x3f800000, 0x25000000, 0x17800000 }, .v = &[_]u32{ 0x3f800000, 0x3f800000, 0x3f800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0020000004000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000001 },
    .{ .name = "cancel_big", .metric = .dot, .q = &[_]u32{ 0x7149f2ca, 0x3f800000, 0xf149f2ca }, .v = &[_]u32{ 0x3f800000, 0x3f800000, 0x3f800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000000 },
    .{ .name = "cancel_tiny", .metric = .dot, .q = &[_]u32{ 0x00000001, 0x80000001 }, .v = &[_]u32{ 0x00000001, 0x00000001 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x0000000000000000 },
    .{ .name = "cos_3_4", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0x40400000, 0x40800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x00000c0000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000640000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3fe3333333333333 },
    .{ .name = "cos_45", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0x3f800000, 0x3f800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000080000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3fe6a09e667f3bcd },
    .{ .name = "cos_anti", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0xbf800000, 0x00000000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xfffffc0000000000, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0xbff0000000000000 },
    .{ .name = "cos_below_1", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0x3f800000, 0x39800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000040000040000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3feffffff000000c },
    .{ .name = "cos_max_b07", .metric = .cosine, .q = &[_]u32{ 0x7f7fffff, 0x3f800000 }, .v = &[_]u32{ 0x7f7fffff, 0x7f7fffff }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x000003fffffc0000, 0x0400000000000000, 0x000003fffff80000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0800000000000000, 0x000007fffff00000 }, .label = 0x3fe6a09e667f3bcd },
    .{ .name = "cos_mixed", .metric = .cosine, .q = &[_]u32{ 0x3dcccccd, 0x3e4ccccd, 0x3e99999a }, .v = &[_]u32{ 0x3e99999a, 0xbdcccccd, 0x3f333333 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xeb60000000000000, 0x000000e147ae7851, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0a90000000000000, 0x0000025c28f523d7, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3fe87ecb840e0413 },
    .{ .name = "cos_near_1_b07", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x33d6bf95 }, .v = &[_]u32{ 0x3f800000, 0x33ec3924 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0c6288c371df4000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0d9f967210d10000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000000 },
    .{ .name = "cos_neg_45", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0xbf800000, 0xbf800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xfffffc0000000000, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000080000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0xbfe6a09e667f3bcd },
    .{ .name = "cos_neg_mixed", .metric = .cosine, .q = &[_]u32{ 0x3dcccccd, 0x3e4ccccd, 0x3e99999a }, .v = &[_]u32{ 0xbf000000, 0x3e800000, 0xbfc00000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xfffffe3333320000, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x00000a4000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0xbfe80ab1cff8e8a2 },
    .{ .name = "cos_orth", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0x00000000, 0x40a00000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000640000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x0000000000000000 },
    .{ .name = "cos_parallel", .metric = .cosine, .q = &[_]u32{ 0x3f800000, 0x00000000 }, .v = &[_]u32{ 0x40000000, 0x00000000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000080000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000100000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000000 },
    .{ .name = "cos_self_tenths", .metric = .cosine, .q = &[_]u32{ 0x3dcccccd, 0x3e4ccccd, 0x3e99999a }, .v = &[_]u32{ 0x3dcccccd, 0x3e4ccccd, 0x3e99999a }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x70d0000000000000, 0x0000008f5c298a3d, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x70d0000000000000, 0x0000008f5c298a3d, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000000 },
    .{ .name = "cos_subnormal_b07", .metric = .cosine, .q = &[_]u32{ 0x00000001, 0x00000001 }, .v = &[_]u32{ 0x00000001, 0x00000002 }, .limbs = .{ 0x0000000000000003, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000005, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3fee5b9d136c6d96 },
    .{ .name = "cos_tiny_huge", .metric = .cosine, .q = &[_]u32{ 0x00000001, 0x00000000 }, .v = &[_]u32{ 0x7f7fffff, 0x7f7fffff }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xe000000000000000, 0x00000000001fffff, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .v_norm = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0800000000000000, 0x000007fffff00000 }, .label = 0x3fe6a09e667f3bcd },
    .{ .name = "l2_max_opposite", .metric = .squared_l2, .q = &[_]u32{0x7f7fffff}, .v = &[_]u32{0xff7fffff}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x1000000000000000, 0x00000fffffe00000 }, .label = 0x500fffffc0000020 },
    .{ .name = "l2_simple", .metric = .squared_l2, .q = &[_]u32{ 0x3f800000, 0x40000000 }, .v = &[_]u32{ 0x40800000, 0x40c00000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000640000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x4039000000000000 },
    .{ .name = "l2_subnormal", .metric = .squared_l2, .q = &[_]u32{0x00000001}, .v = &[_]u32{0x80000001}, .limbs = .{ 0x0000000000000004, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x2d70000000000000 },
    .{ .name = "l2_tiny_diff", .metric = .squared_l2, .q = &[_]u32{0x3f800000}, .v = &[_]u32{0x3f800001}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x1000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3d10000000000000 },
    .{ .name = "limb_span", .metric = .dot, .q = &[_]u32{0x3f7fffff}, .v = &[_]u32{0x00ffffff}, .limbs = .{ 0x0000000000000000, 0x2000000000000000, 0x00001fffffc00000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x381fffffc0000020 },
    .{ .name = "max_sq", .metric = .dot, .q = &[_]u32{0x7f7fffff}, .v = &[_]u32{0x7f7fffff}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0400000000000000, 0x000003fffff80000 }, .label = 0x4fefffffc0000020 },
    .{ .name = "neg_dot", .metric = .dot, .q = &[_]u32{ 0x3dcccccd, 0xbe99999a }, .v = &[_]u32{ 0x3e4ccccd, 0x3f333333 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x2920000000000000, 0xffffff3d70a38f5c, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff }, .label = 0xbfc851eb8e147adc },
    .{ .name = "neg_max_sq", .metric = .dot, .q = &[_]u32{0x7f7fffff}, .v = &[_]u32{0xff7fffff}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xfc00000000000000, 0xfffffc000007ffff }, .label = 0xcfefffffc0000020 },
    .{ .name = "neg_zero", .metric = .dot, .q = &[_]u32{0x80000000}, .v = &[_]u32{0x3f800000}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x0000000000000000 },
    .{ .name = "one", .metric = .dot, .q = &[_]u32{0x3f800000}, .v = &[_]u32{0x3f800000}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000000 },
    .{ .name = "point_one_sq", .metric = .dot, .q = &[_]u32{0x3dcccccd}, .v = &[_]u32{0x3dcccccd}, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xc290000000000000, 0x0000000a3d70a8f5, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3f847ae151eb8520 },
    .{ .name = "tie_even_down", .metric = .dot, .q = &[_]u32{ 0x3f800000, 0x25000000 }, .v = &[_]u32{ 0x3f800000, 0x3f800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0020000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000000 },
    .{ .name = "tie_even_up", .metric = .dot, .q = &[_]u32{ 0x3f800000, 0x25800000, 0x25000000 }, .v = &[_]u32{ 0x3f800000, 0x3f800000, 0x3f800000 }, .limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0060000000000000, 0x0000040000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x3ff0000000000002 },
    .{ .name = "tiny_sq", .metric = .dot, .q = &[_]u32{0x00000001}, .v = &[_]u32{0x00000001}, .limbs = .{ 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000 }, .label = 0x2d50000000000000 },
};

fn toF32(comptime bits: []const u32) [bits.len]f32 {
    var out: [bits.len]f32 = undefined;
    for (bits, 0..) |b, i| out[i] = @bitCast(b);
    return out;
}

fn labelBits(x: f64) u64 {
    return @bitCast(x);
}

test "constants follow D1.2 and D1.6" {
    try std.testing.expectEqual(@as(u32, 1), acc.score_rule);
    try std.testing.expectEqual(@as(usize, 9), acc.limb_count);
    try std.testing.expectEqual(@as(usize, 576), acc.width_bits);
    try std.testing.expectEqual(@as(i32, -298), acc.lsb_exponent);
    try std.testing.expectEqual(@as(usize, 65536), acc.max_dims);
}

test "oracle table: exact limbs and RNE64 labels" {
    inline for (cases) |c| {
        const q = toF32(c.q);
        const v = toF32(c.v);
        const s = try acc.score(c.metric, &q, &v);
        try std.testing.expectEqualSlices(u64, &c.limbs, &s.value.limbs);
        if (c.metric == .cosine) try std.testing.expectEqualSlices(u64, &c.v_norm, &s.v_norm.limbs);
        try std.testing.expectEqual(c.label, labelBits(acc.labelOf(s)));
    }
}

test "limb layout: 1.0 is bit 298, i.e. limb 4 bit 42; 2^-298 is limb 0 bit 0" {
    const one = try acc.dot(&.{1.0}, &.{1.0});
    var expected = [_]u64{0} ** acc.limb_count;
    expected[4] = @as(u64, 1) << 42;
    try std.testing.expectEqualSlices(u64, &expected, &one.limbs);
    const tiny: f32 = @bitCast(@as(u32, 1));
    const lsb = try acc.dot(&.{tiny}, &.{tiny});
    expected = [_]u64{0} ** acc.limb_count;
    expected[0] = 1;
    try std.testing.expectEqualSlices(u64, &expected, &lsb.limbs);
}

test "borrow and carry run through all 9 limbs and cancel exactly" {
    const tiny: f32 = @bitCast(@as(u32, 1));
    var a: acc.Acc = .{};
    try a.addProduct(-tiny, tiny);
    for (a.limbs) |limb| try std.testing.expectEqual(~@as(u64, 0), limb);
    try std.testing.expect(a.isNegative());
    try std.testing.expectEqual(@as(i2, -1), a.signum());
    try a.addProduct(tiny, tiny);
    try std.testing.expect(a.isZero());
    try std.testing.expectEqual(@as(u64, 0), labelBits(a.label()));
}

test "sign handling: negation is exact two's complement and labels carry the sign" {
    const max: f32 = @bitCast(@as(u32, 0x7f7fffff));
    const pos = try acc.dot(&.{max}, &.{max});
    const neg = try acc.dot(&.{max}, &.{-max});
    try std.testing.expectEqualSlices(u64, &pos.magnitude(), &neg.magnitude());
    try std.testing.expectEqual(labelBits(pos.label()) | (@as(u64, 1) << 63), labelBits(neg.label()));
    try std.testing.expectEqual(std.math.Order.lt, acc.Acc.order(neg, pos));
    try std.testing.expectEqual(std.math.Order.gt, acc.Acc.order(pos, neg));
    try std.testing.expectEqual(std.math.Order.eq, acc.Acc.order(pos, pos));
    // -0.0 contributes exactly zero; an exact zero labels as +0.0.
    const z = try acc.dot(&.{-0.0}, &.{1.0});
    try std.testing.expect(z.isZero());
    try std.testing.expectEqual(@as(u64, 0), labelBits(z.label()));
}

test "result is independent of term order (exact cancellation)" {
    const big: f32 = @bitCast(@as(u32, 0x7149f2ca)); // f32(1e30)
    const ones = [_]f32{ 1.0, 1.0, 1.0 };
    const perms = [_][3]f32{
        .{ big, 1.0, -big }, .{ big, -big, 1.0 }, .{ 1.0, big, -big },
        .{ 1.0, -big, big }, .{ -big, big, 1.0 }, .{ -big, 1.0, big },
    };
    const first = try acc.dot(&perms[0], &ones);
    for (perms) |p| {
        const s = try acc.dot(&p, &ones);
        try std.testing.expectEqualSlices(u64, &first.limbs, &s.limbs);
        try std.testing.expectEqual(@as(u64, 0x3ff0000000000000), labelBits(s.label()));
    }
}

var big_q: [acc.max_dims + 1]f32 = undefined;
var big_v: [acc.max_dims + 1]f32 = undefined;

test "width bound: N = 2^16 extreme terms fit (dot, negative dot, squared_l2)" {
    const max: f32 = @bitCast(@as(u32, 0x7f7fffff));
    const n = acc.max_dims;
    @memset(&big_q, max);
    @memset(&big_v, max);
    const d = try acc.dot(big_q[0..n], big_v[0..n]);
    const want_d: acc.Limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x03fffff800000400 };
    try std.testing.expectEqualSlices(u64, &want_d, &d.limbs);
    try std.testing.expectEqual(@as(u64, 0x50efffffc0000020), labelBits(d.label()));
    @memset(&big_v, -max);
    const nd = try acc.dot(big_q[0..n], big_v[0..n]);
    const want_nd: acc.Limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0xfc000007fffffc00 };
    try std.testing.expectEqualSlices(u64, &want_nd, &nd.limbs);
    try std.testing.expectEqual(@as(u64, 0xd0efffffc0000020), labelBits(nd.label()));
    const l2 = try acc.squaredL2(big_q[0..n], big_v[0..n]);
    const want_l2: acc.Limbs = .{ 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0fffffe000001000 };
    try std.testing.expectEqualSlices(u64, &want_l2, &l2.limbs);
    try std.testing.expectEqual(@as(u64, 0x510fffffc0000020), labelBits(l2.label()));
    try std.testing.expect(!l2.isNegative());
}

test "refusals: dimensions, non-finite inputs, zero norm" {
    @memset(&big_q, 1.0);
    @memset(&big_v, 1.0);
    try std.testing.expectError(error.TooManyDimensions, acc.dot(&big_q, &big_v));
    try std.testing.expectError(error.TooManyDimensions, acc.squaredL2(&big_q, &big_v));
    try std.testing.expectError(error.TooManyDimensions, acc.squaredNorm(&big_v));
    _ = try acc.dot(big_q[0..acc.max_dims], big_v[0..acc.max_dims]);
    try std.testing.expectError(error.DimensionMismatch, acc.dot(&.{ 1.0, 2.0 }, &.{1.0}));
    try std.testing.expectError(error.DimensionMismatch, acc.score(.cosine, &.{1.0}, &.{ 1.0, 2.0 }));
    const inf = std.math.inf(f32);
    const nan = std.math.nan(f32);
    try std.testing.expectError(error.NonFiniteInput, acc.dot(&.{inf}, &.{1.0}));
    try std.testing.expectError(error.NonFiniteInput, acc.dot(&.{1.0}, &.{-inf}));
    try std.testing.expectError(error.NonFiniteInput, acc.squaredL2(&.{nan}, &.{1.0}));
    try std.testing.expectError(error.NonFiniteInput, acc.squaredNorm(&.{ 1.0, nan }));
    try std.testing.expectError(error.ZeroNorm, acc.score(.cosine, &.{ 0.0, -0.0 }, &.{ 1.0, 1.0 }));
    try std.testing.expectError(error.ZeroNorm, acc.score(.cosine, &.{ 1.0, 1.0 }, &.{ -0.0, 0.0 }));
    // dot and squared_l2 accept zero vectors.
    const z = try acc.score(.dot, &.{ 0.0, 0.0 }, &.{ 1.0, 1.0 });
    try std.testing.expect(z.value.isZero());
}

const Row = struct { id: []const u8, v: [2]f32 };

fn sortRows(comptime n: usize, scores: *[n]acc.Exact, ids: *[n][]const u8) void {
    // Insertion sort by acc.rank (no allocation, no std sort API dependence).
    var i: usize = 1;
    while (i < n) : (i += 1) {
        var j = i;
        while (j > 0 and acc.rank(scores[j], ids[j], scores[j - 1], ids[j - 1]) == .lt) : (j -= 1) {
            std.mem.swap(acc.Exact, &scores[j], &scores[j - 1]);
            std.mem.swap([]const u8, &ids[j], &ids[j - 1]);
        }
    }
}

test "cosine K order without sqrt, both signs, ties by lesser id bytes" {
    const q = [_]f32{ 1.0, 1.0 };
    const rows = [_]Row{
        .{ .id = "f", .v = .{ 1.0, -1.0 } }, // cos 0
        .{ .id = "e", .v = .{ -1.0, -2.0 } }, // sign*cos^2 = -9/10
        .{ .id = "d", .v = .{ -1.0, 0.0 } }, // -1/2
        .{ .id = "b", .v = .{ 2.0, 1.0 } }, // 9/10
        .{ .id = "c", .v = .{ 3.0, 3.0 } }, // 1
        .{ .id = "a", .v = .{ 1.0, 2.0 } }, // 9/10, equal to b exactly
    };
    var scores: [rows.len]acc.Exact = undefined;
    var ids: [rows.len][]const u8 = undefined;
    for (rows, 0..) |r, i| {
        scores[i] = try acc.score(.cosine, &q, &r.v);
        ids[i] = r.id;
    }
    // a and b are exactly equal (different vectors and norms): only the id decides.
    try std.testing.expectEqual(std.math.Order.eq, acc.compareScore(scores[5], scores[3]));
    try std.testing.expectEqual(std.math.Order.lt, acc.rank(scores[5], "a", scores[3], "b"));
    // Both negative: -1/2 ranks before -9/10 (direction reversed in the cross-multiply).
    try std.testing.expectEqual(std.math.Order.gt, acc.compareScore(scores[2], scores[1]));
    sortRows(rows.len, &scores, &ids);
    const expected = [_][]const u8{ "c", "a", "b", "f", "d", "e" };
    for (expected, ids) |e, id| try std.testing.expectEqualStrings(e, id);
}

test "cosine labels are within [-1, 1] and exact at +-1" {
    const t = [_]f32{ @bitCast(@as(u32, 0x3dcccccd)), @bitCast(@as(u32, 0x3e4ccccd)), @bitCast(@as(u32, 0x3e99999a)) };
    const s = try acc.score(.cosine, &t, &t);
    try std.testing.expectEqual(@as(f64, 1.0), acc.labelOf(s));
    const neg = [_]f32{ -t[0], -t[1], -t[2] };
    const n = try acc.score(.cosine, &t, &neg);
    try std.testing.expectEqual(@as(f64, -1.0), acc.labelOf(n));
}

test "dot ranks descending, squared_l2 ascending, equal scores by lesser id bytes" {
    const q = [_]f32{ 1.0, 0.0 };
    const hi = try acc.score(.dot, &q, &.{ 2.0, 0.0 });
    const lo = try acc.score(.dot, &q, &.{ 1.0, 9.0 });
    try std.testing.expectEqual(std.math.Order.lt, acc.rank(hi, "z", lo, "a"));
    const near = try acc.score(.squared_l2, &q, &.{ 1.0, 1.0 });
    const far = try acc.score(.squared_l2, &q, &.{ 3.0, 0.0 });
    try std.testing.expectEqual(std.math.Order.lt, acc.rank(near, "z", far, "a"));
    const same = try acc.score(.squared_l2, &q, &.{ 1.0, -1.0 });
    try std.testing.expectEqual(std.math.Order.eq, acc.compareScore(near, same));
    try std.testing.expectEqual(std.math.Order.lt, acc.rank(same, "a", near, "b"));
    try std.testing.expectEqual(std.math.Order.gt, acc.rank(same, "b", near, "a"));
    try std.testing.expectEqual(std.math.Order.lt, acc.rank(same, "a", near, "ab"));
}

test "equal f64 labels with distinct exact values rank by the exact value (D1.5)" {
    const q = [_]f32{ 1.0, 1.0 };
    const tiny60: f32 = @bitCast(@as(u32, 0x21800000)); // 2^-60
    const a = try acc.score(.dot, &q, &.{ 1.0, 0.0 }); // exactly 1
    const z = try acc.score(.dot, &q, &.{ 1.0, tiny60 }); // 1 + 2^-60
    try std.testing.expectEqual(@as(u64, 0x3ff0000000000000), labelBits(acc.labelOf(a)));
    try std.testing.expectEqual(@as(u64, 0x3ff0000000000000), labelBits(acc.labelOf(z)));
    try std.testing.expectEqual(labelBits(acc.labelOf(a)), labelBits(acc.labelOf(z)));
    try std.testing.expectEqual(std.math.Order.gt, acc.compareScore(z, a));
    // z ranks first although its id bytes are greater and its label is equal.
    try std.testing.expectEqual(std.math.Order.lt, acc.rank(z, "z", a, "a"));
    try std.testing.expectEqual(std.math.Order.gt, acc.rank(a, "a", z, "z"));
    const expected = [_][]const u8{ "z", "a" };
    try std.testing.expectEqualStrings(expected[0], "z");
}

test "cosine just below 1: label below 1, never above 1" {
    const q = [_]f32{ 1.0, 0.0 };
    const v = [_]f32{ 1.0, @bitCast(@as(u32, 0x39800000)) }; // (1, 2^-12): cos = 1/sqrt(1 + 2^-24)
    const s = try acc.score(.cosine, &q, &v);
    const label = acc.labelOf(s);
    try std.testing.expect(label < 1.0);
    try std.testing.expect(label > 0.999999);
    // Exact K(v) < K(q itself), so v ranks after a parallel row.
    const p = try acc.score(.cosine, &q, &.{ 2.0, 0.0 });
    try std.testing.expectEqual(std.math.Order.lt, acc.compareScore(s, p));
}
