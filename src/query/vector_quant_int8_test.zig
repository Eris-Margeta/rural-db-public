//! V-QUANT-INT8 tests (lease ROOT-20261010T2228; VECTOR-DECISIONS D2.4, D6.4; quant_rule = 1).
//! Every expected bit pattern is PROVISIONAL: it comes from Bot07's exact-fraction oracle
//! reviews/Bot07/V-QUANT-INT8/oracle/vq_oracle.py -> VQ-ORACLE.json (pinned before this file was
//! written) via gen_tests.py; Bot05's oracle fixtures replace them when published (ROOT-2228).
//! Inputs are f32 bit patterns; scales are f32 bits, norm bounds and endpoints binary64 bits.
//! r2 (Bot06 REVISE 1f086549, ROOT-20261010T2305): FMA-free directed rounding and the header check
//! against the codes; the 3 new tests take their bits from the same pinned oracle's functions
//! (VQ-ORACLE-r2-extra.json via gen_tests_r2.py). All r1 test bodies are unchanged.
//! NOT compiled or run by its author (patch only).
const std = @import("std");
const vq = @import("vector_quant_int8.zig");

const Case = struct {
    name: []const u8,
    x: []const u32,
    y: []const u32,
    x_scale: u32,
    x_codes: []const i8,
    x_q_norm_up: u64,
    x_r_norm_up: u64,
    y_scale: u32,
    y_codes: []const i8,
    y_q_norm_up: u64,
    y_r_norm_up: u64,
    dot_codes: i32,
    dot_lo: u64,
    dot_hi: u64,
    l2_lo: u64,
    l2_hi: u64,
};

const CASES_PROVISIONAL = [_]Case{
    .{ .name = "zeros", .x = &[_]u32{ 0x00000000, 0x00000000, 0x00000000 }, .y = &[_]u32{ 0x3f800000, 0x40000000, 0x40400000 }, .x_scale = 0x00000000, .x_codes = &[_]i8{ 0, 0, 0 }, .x_q_norm_up = 0x0000000000000000, .x_r_norm_up = 0x0000000000000000, .y_scale = 0x3d000000, .y_codes = &[_]i8{ 32, 64, 96 }, .y_q_norm_up = 0x405deeea11683f4a, .y_r_norm_up = 0x0000000000000000, .dot_codes = 0, .dot_lo = 0x0000000000000000, .dot_hi = 0x0000000000000000, .l2_lo = 0x402bffffffffffff, .l2_hi = 0x402c000000000002 },
    .{ .name = "neg_zero", .x = &[_]u32{ 0x80000000, 0x3f800000 }, .y = &[_]u32{ 0x3f800000, 0x80000000 }, .x_scale = 0x3c800000, .x_codes = &[_]i8{ 0, 64 }, .x_q_norm_up = 0x4050000000000000, .x_r_norm_up = 0x0000000000000000, .y_scale = 0x3c800000, .y_codes = &[_]i8{ 64, 0 }, .y_q_norm_up = 0x4050000000000000, .y_r_norm_up = 0x0000000000000000, .dot_codes = 0, .dot_lo = 0x0000000000000000, .dot_hi = 0x0000000000000000, .l2_lo = 0x4000000000000000, .l2_hi = 0x4000000000000000 },
    .{ .name = "empty", .x = &[_]u32{}, .y = &[_]u32{}, .x_scale = 0x00000000, .x_codes = &[_]i8{}, .x_q_norm_up = 0x0000000000000000, .x_r_norm_up = 0x0000000000000000, .y_scale = 0x00000000, .y_codes = &[_]i8{}, .y_q_norm_up = 0x0000000000000000, .y_r_norm_up = 0x0000000000000000, .dot_codes = 0, .dot_lo = 0x0000000000000000, .dot_hi = 0x0000000000000000, .l2_lo = 0x0000000000000000, .l2_hi = 0x0000000000000000 },
    .{ .name = "ties_e0", .x = &[_]u32{ 0x42fe0000, 0x3f000000, 0x3fc00000, 0x40200000, 0xbf000000, 0xbfc00000, 0x42fd0000, 0xc0200000 }, .y = &[_]u32{ 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000 }, .x_scale = 0x3f800000, .x_codes = &[_]i8{ 127, 0, 2, 2, 0, -2, 126, -2 }, .x_q_norm_up = 0x40665e364661c848, .x_r_norm_up = 0x3ff52a7fa9d2f8ea, .y_scale = 0x3c800000, .y_codes = &[_]i8{ 64, 64, 64, 64, 64, 64, 64, 64 }, .y_q_norm_up = 0x4066a09e667f3bcd, .y_r_norm_up = 0x0000000000000000, .dot_codes = 16192, .dot_lo = 0x406f284457ba5f02, .dot_hi = 0x40700bddd422d07f, .l2_lo = 0x40de50f4cd4ea1a8, .l2_hi = 0x40df416b32b15e57 },
    .{ .name = "boundary_127", .x = &[_]u32{ 0x417e0000, 0x3f800000, 0xc17e0000 }, .y = &[_]u32{ 0x3f800000, 0x40000000, 0x40400000 }, .x_scale = 0x3e000000, .x_codes = &[_]i8{ 127, 8, -127 }, .x_q_norm_up = 0x4066790fff440a50, .x_r_norm_up = 0x0000000000000000, .y_scale = 0x3d000000, .y_codes = &[_]i8{ 32, 64, 96 }, .y_q_norm_up = 0x405deeea11683f4a, .y_r_norm_up = 0x0000000000000000, .dot_codes = -7616, .dot_lo = 0xc03dc00000000000, .dot_hi = 0xc03dc00000000000, .l2_lo = 0x4082143ffffffffe, .l2_hi = 0x4082144000000001 },
    .{ .name = "just_above_127", .x = &[_]u32{ 0x42fe0001, 0x3f800000 }, .y = &[_]u32{ 0x42fe0001, 0x3f800000 }, .x_scale = 0x40000000, .x_codes = &[_]i8{ 64, 0 }, .x_q_norm_up = 0x4050000000000000, .x_r_norm_up = 0x3ff6a098be585732, .y_scale = 0x40000000, .y_codes = &[_]i8{ 64, 0 }, .y_q_norm_up = 0x4050000000000000, .y_r_norm_up = 0x3ff6a098be585732, .dot_codes = 4096, .dot_lo = 0x40cf49fb3a8d3d26, .dot_hi = 0x40d05b0262b9616d, .l2_lo = 0x0000000000000000, .l2_hi = 0x4096c098ae585b80 },
    .{ .name = "f32_max", .x = &[_]u32{ 0x7f7fffff, 0xff7fffff, 0x3f800000 }, .y = &[_]u32{ 0x7f7fffff, 0x3f800000, 0xff7fffff }, .x_scale = 0x7c800000, .x_codes = &[_]i8{ 64, -64, 0 }, .x_q_norm_up = 0x4056a09e667f3bcd, .x_r_norm_up = 0x4676a09e667f3bce, .y_scale = 0x7c800000, .y_codes = &[_]i8{ 64, 0, -64 }, .y_q_norm_up = 0x4056a09e667f3bcd, .y_r_norm_up = 0x4676a09e667f3bce, .dot_codes = 4096, .dot_lo = 0x4fefffff7fffffbf, .dot_hi = 0x4ff0000040000021, .l2_lo = 0x4ffffffefffffff6, .l2_hi = 0x5000000080000045 },
    .{ .name = "min_subnormal", .x = &[_]u32{ 0x00000001, 0x80000001, 0x00000000 }, .y = &[_]u32{ 0x00000001, 0x00000001, 0x00000001 }, .x_scale = 0x00000001, .x_codes = &[_]i8{ 1, -1, 0 }, .x_q_norm_up = 0x3ff6a09e667f3bcd, .x_r_norm_up = 0x0000000000000000, .y_scale = 0x00000001, .y_codes = &[_]i8{ 1, 1, 1 }, .y_q_norm_up = 0x3ffbb67ae8584cab, .y_r_norm_up = 0x0000000000000000, .dot_codes = 0, .dot_lo = 0x0000000000000000, .dot_hi = 0x0000000000000000, .l2_lo = 0x2d73ffffffffffff, .l2_hi = 0x2d74000000000001 },
    .{ .name = "subnormal_mix", .x = &[_]u32{ 0x00000200, 0x00000003, 0x80000007 }, .y = &[_]u32{ 0x00400000, 0x00000001, 0x00000002 }, .x_scale = 0x00000008, .x_codes = &[_]i8{ 64, 0, -1 }, .x_q_norm_up = 0x4050007ffe001000, .x_r_norm_up = 0x36b94c583ada5b53, .y_scale = 0x00010000, .y_codes = &[_]i8{ 64, 0, 0 }, .y_q_norm_up = 0x4050000000000000, .y_r_norm_up = 0x36b1e3779b97f4a8, .dot_codes = 4096, .dot_lo = 0x2f3fcd662f855397, .dot_hi = 0x2f40194ce83d5635, .l2_lo = 0x300ffdfaa1db55be, .l2_hi = 0x300ffe056e25e645 },
    .{ .name = "decimals", .x = &[_]u32{ 0x3dcccccd, 0xbe4ccccd, 0x3e99999a, 0x3f333333 }, .y = &[_]u32{ 0x3f000000, 0x3e800000, 0xbe000000, 0x3f666666 }, .x_scale = 0x3c000000, .x_codes = &[_]i8{ 13, -26, 38, 90 }, .x_q_norm_up = 0x40597b4adc0d9473, .x_r_norm_up = 0x3f771358cf1f70df, .y_scale = 0x3c000000, .y_codes = &[_]i8{ 64, 32, -16, 115 }, .y_q_norm_up = 0x40610c55e0a6a154, .y_r_norm_up = 0x3f59998000000000, .dot_codes = 9742, .dot_lo = 0x3fe2cb8f91cb67a6, .dot_hi = 0x3fe342706e34985a, .l2_lo = 0x3fe1b59fe641095c, .l2_hi = 0x3fe36cef75f600f0 },
    .{ .name = "identical", .x = &[_]u32{ 0x3dcccccd, 0x3e4ccccd, 0x3e99999a }, .y = &[_]u32{ 0x3dcccccd, 0x3e4ccccd, 0x3e99999a }, .x_scale = 0x3b800000, .x_codes = &[_]i8{ 26, 51, 77 }, .x_q_norm_up = 0x4057fcaa6f600f6e, .x_r_norm_up = 0x3f5f5a77b31e4d23, .y_scale = 0x3b800000, .y_codes = &[_]i8{ 26, 51, 77 }, .y_q_norm_up = 0x4057fcaa6f600f6e, .y_r_norm_up = 0x3f5f5a77b31e4d23, .dot_codes = 9206, .dot_lo = 0x3fc1cbe01cce198f, .dot_hi = 0x3fc22a1fe331e671, .l2_lo = 0x0000000000000000, .l2_hi = 0x3f778ff198f33940 },
    .{ .name = "opposite", .x = &[_]u32{ 0x40400000, 0xc0800000 }, .y = &[_]u32{ 0xc0400000, 0x40800000 }, .x_scale = 0x3d800000, .x_codes = &[_]i8{ 48, -64 }, .x_q_norm_up = 0x4054000000000000, .x_r_norm_up = 0x0000000000000000, .y_scale = 0x3d800000, .y_codes = &[_]i8{ -48, 64 }, .y_q_norm_up = 0x4054000000000000, .y_r_norm_up = 0x0000000000000000, .dot_codes = -6400, .dot_lo = 0xc039000000000000, .dot_hi = 0xc039000000000000, .l2_lo = 0x4059000000000000, .l2_hi = 0x4059000000000000 },
    .{ .name = "wide_range", .x = &[_]u32{ 0x7149f2ca, 0x3f800000, 0x8da24260 }, .y = &[_]u32{ 0x3f800000, 0x7149f2ca, 0x0da24260 }, .x_scale = 0x6e000000, .x_codes = &[_]i8{ 101, 0, 0 }, .x_q_norm_up = 0x4059400000000000, .x_r_norm_up = 0x456a6c0000000002, .y_scale = 0x6e000000, .y_codes = &[_]i8{ 0, 101, 0 }, .y_q_norm_up = 0x4059400000000000, .y_r_norm_up = 0x456a6c0000000002, .dot_codes = 0, .dot_lo = 0xcbb4d9e687640003, .dot_hi = 0x4bb4d9e687640003, .l2_lo = 0x4c73e749b1fffffd, .l2_hi = 0x4c73f1b679a1d903 },
};

fn floats(comptime raw: []const u32) [raw.len]f32 {
    var out: [raw.len]f32 = undefined;
    for (raw, 0..) |b, i| out[i] = @bitCast(b);
    return out;
}
fn bits(x: f64) u64 {
    return @bitCast(x);
}
fn bits32(x: f32) u32 {
    return @bitCast(x);
}
fn find(comptime name: []const u8) Case {
    inline for (CASES_PROVISIONAL) |c| {
        if (comptime std.mem.eql(u8, c.name, name)) return c;
    }
    @compileError("no case " ++ name);
}

test "quant_rule 1 table: scale, codes, norm bounds, dot and squared_l2 intervals (PROVISIONAL)" {
    inline for (CASES_PROVISIONAL) |c| {
        errdefer std.debug.print("case {s}\n", .{c.name});
        const x = floats(c.x);
        const y = floats(c.y);
        var cx: [c.x.len]i8 = undefined;
        var cy: [c.y.len]i8 = undefined;
        const hx = try vq.quantize(&x, &cx);
        const hy = try vq.quantize(&y, &cy);
        try std.testing.expectEqual(vq.quant_rule, hx.rule);
        try std.testing.expectEqual(c.x_scale, bits32(hx.scale));
        try std.testing.expectEqualSlices(i8, c.x_codes, &cx);
        try std.testing.expectEqual(c.x_q_norm_up, bits(hx.q_norm_up));
        try std.testing.expectEqual(c.x_r_norm_up, bits(hx.r_norm_up));
        try std.testing.expectEqual(c.y_scale, bits32(hy.scale));
        try std.testing.expectEqualSlices(i8, c.y_codes, &cy);
        try std.testing.expectEqual(c.y_q_norm_up, bits(hy.q_norm_up));
        try std.testing.expectEqual(c.y_r_norm_up, bits(hy.r_norm_up));
        try std.testing.expectEqual(c.dot_codes, try vq.dotCodes(&cx, &cy));
        const d = try vq.dotInterval(hx, &cx, hy, &cy);
        try std.testing.expectEqual(c.dot_lo, bits(d.interval.lo));
        try std.testing.expectEqual(c.dot_hi, bits(d.interval.hi));
        const l = try vq.squaredL2Interval(hx, &cx, hy, &cy);
        try std.testing.expectEqual(c.l2_lo, bits(l.interval.lo));
        try std.testing.expectEqual(c.l2_hi, bits(l.interval.hi));
    }
}

test "codes round half to even at scale 1 (PROVISIONAL)" {
    const x = [_]f32{ 127.0, 0.5, 1.5, 2.5, -0.5, -1.5, 126.5, -2.5 };
    var codes: [x.len]i8 = undefined;
    const h = try vq.quantize(&x, &codes);
    try std.testing.expectEqual(@as(f32, 1.0), h.scale);
    try std.testing.expectEqualSlices(i8, &.{ 127, 0, 2, 2, 0, -2, 126, -2 }, &codes);
}

test "no saturation: 127 * 2^e maps to 127, just above 127 moves to the next scale (PROVISIONAL)" {
    const b = comptime find("boundary_127");
    const xb = floats(b.x);
    var cb: [xb.len]i8 = undefined;
    const hb = try vq.quantize(&xb, &cb);
    try std.testing.expectEqual(@as(f32, 0.125), hb.scale); // 15.875 = 127 * 2^-3
    try std.testing.expectEqualSlices(i8, &.{ 127, 8, -127 }, &cb);
    try std.testing.expectEqual(@as(u64, 0), bits(hb.r_norm_up)); // exact
    const a = comptime find("just_above_127");
    const xa = floats(a.x);
    var ca: [xa.len]i8 = undefined;
    const ha = try vq.quantize(&xa, &ca);
    try std.testing.expectEqual(@as(f32, 2.0), ha.scale);
    try std.testing.expectEqualSlices(i8, &.{ 64, 0 }, &ca); // 63.50000381... -> 64, 0.5 -> 0 (even)
}

test "zeros, negative zero and empty input (PROVISIONAL)" {
    const z = [_]f32{ 0.0, -0.0, 0.0 };
    var cz: [3]i8 = .{ 9, 9, 9 };
    const hz = try vq.quantize(&z, &cz);
    try std.testing.expectEqual(@as(u32, 0), bits32(hz.scale));
    try std.testing.expectEqualSlices(i8, &.{ 0, 0, 0 }, &cz);
    try std.testing.expectEqual(@as(u64, 0), bits(hz.q_norm_up));
    try std.testing.expectEqual(@as(u64, 0), bits(hz.r_norm_up));
    const d = try vq.dotInterval(hz, &cz, hz, &cz);
    try std.testing.expectEqual(@as(u64, 0), bits(d.interval.lo));
    try std.testing.expectEqual(@as(u64, 0), bits(d.interval.hi));
    var ce: [0]i8 = .{};
    const he = try vq.quantize(&.{}, &ce);
    try std.testing.expectEqual(@as(u32, 0), bits32(he.scale));
    try std.testing.expectEqual(@as(i32, 0), try vq.dotCodes(&ce, &ce));
    const l = try vq.squaredL2Interval(he, &ce, he, &ce);
    try std.testing.expectEqual(@as(u64, 0), bits(l.interval.lo));
    try std.testing.expectEqual(@as(u64, 0), bits(l.interval.hi));
}

test "extreme scales: f32 max uses 2^122, the smallest subnormal uses 2^-149 (PROVISIONAL)" {
    const m = comptime find("f32_max");
    const xm = floats(m.x);
    var cm: [xm.len]i8 = undefined;
    const hm = try vq.quantize(&xm, &cm);
    try std.testing.expectEqual(@as(u32, 0x7c800000), bits32(hm.scale));
    try std.testing.expectEqualSlices(i8, &.{ 64, -64, 0 }, &cm);
    const s = comptime find("min_subnormal");
    const xs = floats(s.x);
    var cs: [xs.len]i8 = undefined;
    const hs = try vq.quantize(&xs, &cs);
    try std.testing.expectEqual(@as(u32, 0x00000001), bits32(hs.scale));
    try std.testing.expectEqualSlices(i8, &.{ 1, -1, 0 }, &cs);
    try std.testing.expectEqual(@as(u64, 0), bits(hs.r_norm_up));
}

test "refusals: non-finite input leaves codes untouched; dimension and code checks" {
    var codes: [2]i8 = .{ 5, 5 };
    try std.testing.expectError(error.NonFiniteInput, vq.quantize(&.{ 1.0, std.math.inf(f32) }, &codes));
    try std.testing.expectError(error.NonFiniteInput, vq.quantize(&.{ std.math.nan(f32), 1.0 }, &codes));
    try std.testing.expectEqualSlices(i8, &.{ 5, 5 }, &codes);
    try std.testing.expectError(error.DimensionMismatch, vq.quantize(&.{1.0}, &codes));
    try std.testing.expectError(error.DimensionMismatch, vq.dotCodes(&.{1}, &.{ 1, 2 }));
    try std.testing.expectError(error.InvalidCode, vq.dotCodes(&.{-128}, &.{1}));
    try std.testing.expectError(error.InvalidCode, vq.dotCodes(&.{1}, &.{-128}));
}

const all_127 = [_]i8{127} ** vq.max_dims;
const all_m127 = [_]i8{-127} ** vq.max_dims;
const too_many = [_]i8{0} ** (vq.max_dims + 1);
const too_many_f = [_]f32{0} ** (vq.max_dims + 1);
var too_many_codes: [vq.max_dims + 1]i8 = undefined;

test "exact i32 code dot at N = 133144 with |code| = 127; N = 133145 refused" {
    try std.testing.expectEqual(@as(usize, 133144), vq.max_dims);
    try std.testing.expectEqual(@as(i32, 2147479576), try vq.dotCodes(&all_127, &all_127));
    try std.testing.expectEqual(@as(i32, -2147479576), try vq.dotCodes(&all_127, &all_m127));
    try std.testing.expectError(error.TooManyDimensions, vq.dotCodes(&too_many, &too_many));
    try std.testing.expectError(error.TooManyDimensions, vq.quantize(&too_many_f, &too_many_codes));
}

test "headers: unknown quant_rule refused, malformed headers need the exact path" {
    const x = [_]f32{ 1.0, 2.0 };
    var c: [2]i8 = undefined;
    const h = try vq.quantize(&x, &c);
    var bad_rule = h;
    bad_rule.rule = 2;
    try std.testing.expectError(error.UnknownQuantRule, vq.dotInterval(bad_rule, &c, h, &c));
    try std.testing.expectError(error.UnknownQuantRule, vq.squaredL2Interval(h, &c, bad_rule, &c));
    var inf_r = h;
    inf_r.r_norm_up = std.math.inf(f64);
    try std.testing.expect((try vq.dotInterval(inf_r, &c, h, &c)) == .needs_exact);
    var odd_scale = h;
    odd_scale.scale = 3.0;
    try std.testing.expect((try vq.squaredL2Interval(h, &c, odd_scale, &c)) == .needs_exact);
    var neg_scale = h;
    neg_scale.scale = -h.scale;
    try std.testing.expect((try vq.dotInterval(neg_scale, &c, h, &c)) == .needs_exact);
    var zero_scale = h;
    zero_scale.scale = 0;
    try std.testing.expect((try vq.dotInterval(zero_scale, &c, h, &c)) == .needs_exact);
}

fn bits_of(r: vq.Inexact!f64) !u64 {
    return @bitCast(try r);
}

test "directed products and square roots are exact without FMA (r2, PROVISIONAL)" {
    // a = 1 + 2^-27: a*a = 1 + 2^-26 + 2^-54, the case an unfused @mulAdd gets wrong (Bot06 #5).
    const a: f64 = @bitCast(@as(u64, 0x3ff0000002000000));
    try std.testing.expectEqual(@as(u64, 0x3ff0000004000001), try bits_of(vq.mulUp(a, a)));
    try std.testing.expectEqual(@as(u64, 0x3ff0000004000000), try bits_of(vq.mulDown(a, a)));
    const third: f64 = @bitCast(@as(u64, 0x3fd5555555555555));
    try std.testing.expectEqual(@as(u64, 0x3ff0000000000000), try bits_of(vq.mulUp(third, 3.0)));
    try std.testing.expectEqual(@as(u64, 0x3fefffffffffffff), try bits_of(vq.mulDown(third, 3.0)));
    try std.testing.expectEqual(@as(u64, 0x2d50000000000000), try bits_of(vq.mulUp(0x1p-149, 0x1p-149)));
    try std.testing.expectEqual(@as(u64, 0x3ff6a09e667f3bcd), try bits_of(vq.sqrtUp(2.0)));
    try std.testing.expectEqual(@as(u64, 0x3ff6a09e667f3bcc), try bits_of(vq.sqrtDown(2.0)));
    try std.testing.expectEqual(@as(u64, 0x40e6a09cfe945910), try bits_of(vq.sqrtUp(2147479576.0)));
    try std.testing.expectEqual(@as(u64, 0x40e6a09cfe94590f), try bits_of(vq.sqrtDown(2147479576.0)));
    // Outside the exact TwoProduct domain the helpers refuse instead of guessing.
    try std.testing.expectError(error.OutOfRange, vq.mulUp(0x1p-500, 1.0));
    try std.testing.expectError(error.OutOfRange, vq.mulDown(0x1p500, 1.0));
    try std.testing.expectError(error.OutOfRange, vq.sqrtUp(0x1p-900));
}

test "tampered q_norm_up needs the exact path (r2)" {
    const x = [_]f32{ 1.0, 2.0 };
    var c: [2]i8 = undefined;
    const h = try vq.quantize(&x, &c);
    try std.testing.expectEqual(@as(u32, 0x3d000000), bits32(h.scale));
    try std.testing.expectEqualSlices(i8, &.{ 32, 64 }, &c);
    try std.testing.expectEqual(@as(u64, 0x4051e3779b97f4a8), bits(h.q_norm_up));
    try std.testing.expect((try vq.dotInterval(h, &c, h, &c)) == .interval);
    var quarter = h;
    quarter.q_norm_up = h.q_norm_up / 4;
    try std.testing.expect((try vq.dotInterval(quarter, &c, h, &c)) == .needs_exact);
    try std.testing.expect((try vq.squaredL2Interval(h, &c, quarter, &c)) == .needs_exact);
    var one_ulp = h;
    one_ulp.q_norm_up = std.math.nextAfter(f64, h.q_norm_up, std.math.inf(f64));
    try std.testing.expect((try vq.dotInterval(one_ulp, &c, h, &c)) == .needs_exact);
    var changed_codes = c;
    changed_codes[0] = 33; // header no longer matches its codes
    try std.testing.expect((try vq.dotInterval(h, &changed_codes, h, &c)) == .needs_exact);
}

test "scale 0 with nonzero codes, or a non-minimal scale, needs the exact path (r2)" {
    const z = [_]f32{ 0.0, 0.0 };
    var cz: [2]i8 = undefined;
    const hz = try vq.quantize(&z, &cz);
    try std.testing.expect((try vq.dotInterval(hz, &cz, hz, &cz)) == .interval);
    const forged = [_]i8{ 1, 0 };
    try std.testing.expect((try vq.dotInterval(hz, &forged, hz, &cz)) == .needs_exact);
    try std.testing.expect((try vq.squaredL2Interval(hz, &cz, hz, &forged)) == .needs_exact);
    // codes 16, 32 with a matching q_norm_up but scale 2^-5: quant_rule 1 would have used 2^-6.
    const x = [_]f32{ 1.0, 2.0 };
    var c: [2]i8 = undefined;
    const h = try vq.quantize(&x, &c);
    const half_codes = [_]i8{ 16, 32 };
    var non_minimal = h;
    non_minimal.q_norm_up = try vq.sqrtUp(16 * 16 + 32 * 32);
    try std.testing.expectEqual(@as(u64, 0x4041e3779b97f4a8), bits(non_minimal.q_norm_up));
    try std.testing.expect((try vq.dotInterval(non_minimal, &half_codes, h, &c)) == .needs_exact);
}
