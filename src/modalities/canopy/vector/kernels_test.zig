//! Canopy CV-05 tests: integer kernels of VEC-1 section 4.5. Every `*Simd` variant and the
//! comptime-selected entry point is bit-equal to its scalar reference on seeded inputs for every
//! dims 1..4,097 (all tail lengths), plane counts 1..4, and extreme values. Frozen fixtures were
//! computed by an independent Python reference (arbitrary-precision integers); refusals are typed.
const std = @import("std");
const rural = @import("rural");
const k = rural.canopy_vector_kernels;

const seed: u64 = 0x5eed_c0de_0005;

// ---- frozen fixtures (literals) ----
const fx_planes = [_]u64{ 0x4164d8399f767c45, 0x5bc8fbbcbde5c099, 0xb0c11fdecb91ce37, 0xd76d4330f1446bea };
const fx_qplanes = [_]u64{ 0xa6eb8c9ebd69fe29, 0x87b0b125ec1d7da0, 0xd7210dff076ce2ef, 0xc6a5387777330bdb, 0x3fc1ea36f17fd374, 0x0d464138a6233255 };
const fx_t = [_]i8{ -128, 127, 0, 5, -1, 100, -100, 127, -128, 3, -7 };
const fx_u = [_]i16{ -32768, 32767, 1, -2, 3, -32768, 32767, -32768, -32768, 100, -1 };
const fx_a = fx_t;
const fx_b = [_]i8{ 127, -128, 0, -5, 1, -100, 100, 127, -128, -3, 7 };

test "frozen fixture: bit kernel" {
    // P = 2 planes, nq = 3 query planes, 2 words.
    try std.testing.expectEqual(@as(i64, 764), try k.bitDotScalar(&fx_planes, 2, &fx_qplanes, 3, 2, false));
    try std.testing.expectEqual(@as(i64, -52), try k.bitDotScalar(&fx_planes, 2, &fx_qplanes, 3, 2, true));
    try std.testing.expectEqual(@as(i64, 764), try k.bitDotSimd(&fx_planes, 2, &fx_qplanes, 3, 2, false));
    try std.testing.expectEqual(@as(i64, -52), try k.bitDotSimd(&fx_planes, 2, &fx_qplanes, 3, 2, true));
    try std.testing.expectEqual(@as(i64, -52), try k.bitDot(&fx_planes, 2, &fx_qplanes, 3, 2, true));
}

test "frozen fixture: byte kernels" {
    try std.testing.expectEqual(@as(i64, 1835275), try k.dotI8I16Scalar(&fx_t, &fx_u));
    try std.testing.expectEqual(@as(i64, 1835275), try k.dotI8I16Simd(&fx_t, &fx_u));
    try std.testing.expectEqual(@as(i64, 1835275), try k.dotI8I16(&fx_t, &fx_u));
    try std.testing.expectEqual(@as(u64, 210386), try k.sqDistI8Scalar(&fx_a, &fx_b));
    try std.testing.expectEqual(@as(u64, 210386), try k.sqDistI8Simd(&fx_a, &fx_b));
    try std.testing.expectEqual(@as(u64, 210386), try k.sqDistI8(&fx_a, &fx_b));
}

test "refusals are typed" {
    var buf: [64]u64 = @splat(0);
    try std.testing.expectError(error.PlaneCountOutOfRange, k.bitDotScalar(buf[0..0], 0, buf[0..2], 1, 2, false));
    try std.testing.expectError(error.PlaneCountOutOfRange, k.bitDotSimd(buf[0..10], 5, buf[0..2], 1, 2, false));
    try std.testing.expectError(error.PlaneCountOutOfRange, k.bitDot(buf[0..2], 1, buf[0..0], 0, 2, false));
    try std.testing.expectError(error.PlaneCountOutOfRange, k.bitDot(buf[0..2], 1, buf[0..34], 17, 2, false));
    try std.testing.expectError(error.LengthMismatch, k.bitDotScalar(buf[0..3], 2, buf[0..2], 1, 2, false));
    try std.testing.expectError(error.LengthMismatch, k.bitDotSimd(buf[0..4], 2, buf[0..3], 1, 2, true));
    try std.testing.expectError(error.LengthMismatch, k.dotI8I16Scalar(&fx_t, fx_u[0..10]));
    try std.testing.expectError(error.LengthMismatch, k.dotI8I16Simd(&fx_t, fx_u[0..10]));
    try std.testing.expectError(error.LengthMismatch, k.sqDistI8Scalar(&fx_a, fx_b[0..3]));
    try std.testing.expectError(error.LengthMismatch, k.sqDistI8Simd(&fx_a, fx_b[0..3]));
}

test "empty byte kernels are zero" {
    try std.testing.expectEqual(@as(i64, 0), try k.dotI8I16(&.{}, &.{}));
    try std.testing.expectEqual(@as(u64, 0), try k.sqDistI8(&.{}, &.{}));
}

const max_words = (4097 + 63) / 64;

fn fillBits(r: std.Random, dst: []u64, mode: u2) void {
    for (dst) |*w| w.* = switch (mode) {
        0 => r.int(u64),
        1 => std.math.maxInt(u64),
        2 => 0,
        3 => r.int(u64) & r.int(u64) & r.int(u64),
    };
}

fn maskTail(buf: []u64, nplanes: usize, words: usize, dims: usize) void {
    const rem = dims % 64;
    if (rem == 0) return;
    const m = (@as(u64, 1) << @intCast(rem)) - 1;
    for (0..nplanes) |p| buf[p * words + words - 1] &= m;
}

test "bit kernel: simd and dispatched equal scalar for dims 1..4097, planes 1..4" {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    var pb: [4 * max_words]u64 = undefined;
    var qb: [16 * max_words]u64 = undefined;
    for (1..4098) |dims| {
        const words = (dims + 63) / 64;
        const np = 1 + (dims % 4);
        const nq = 1 + (dims * 7 % 16);
        const mode: u2 = @intCast(dims % 4);
        fillBits(r, pb[0 .. np * words], mode);
        fillBits(r, qb[0 .. nq * words], @intCast((dims / 4) % 4));
        maskTail(&pb, np, words, dims);
        for ([_]bool{ false, true }) |sg| {
            const want = try k.bitDotScalar(pb[0 .. np * words], np, qb[0 .. nq * words], nq, words, sg);
            try std.testing.expectEqual(want, try k.bitDotSimd(pb[0 .. np * words], np, qb[0 .. nq * words], nq, words, sg));
            try std.testing.expectEqual(want, try k.bitDot(pb[0 .. np * words], np, qb[0 .. nq * words], nq, words, sg));
        }
    }
}

test "bit kernel: every plane count 1..4 at tails 1..4097 with 4 query planes" {
    var prng = std.Random.DefaultPrng.init(seed +% 1);
    const r = prng.random();
    var pb: [4 * max_words]u64 = undefined;
    var qb: [4 * max_words]u64 = undefined;
    for (1..4098) |dims| {
        const words = (dims + 63) / 64;
        for (1..5) |np| {
            fillBits(r, pb[0 .. np * words], 0);
            fillBits(r, qb[0 .. 4 * words], 0);
            maskTail(&pb, np, words, dims);
            const want = try k.bitDotScalar(pb[0 .. np * words], np, qb[0 .. 4 * words], 4, words, true);
            try std.testing.expectEqual(want, try k.bitDotSimd(pb[0 .. np * words], np, qb[0 .. 4 * words], 4, words, true));
        }
    }
}

test "bit kernel: all-ones extremes and closed form" {
    var pb: [4 * max_words]u64 = undefined;
    var qb: [16 * max_words]u64 = undefined;
    for ([_]usize{ 1, 63, 64, 65, 1024, 4097 }) |dims| {
        const words = (dims + 63) / 64;
        @memset(pb[0 .. 4 * words], std.math.maxInt(u64));
        @memset(qb[0 .. 16 * words], std.math.maxInt(u64));
        maskTail(&pb, 4, words, dims);
        // sum_p 2^p = 15; query planes unsigned 16 planes: 2^16 - 1; signed: -1 * 2^15 + (2^15 - 1) = -1.
        try std.testing.expectEqual(@as(i64, @intCast(dims)) * 15 * 65535, try k.bitDotSimd(pb[0 .. 4 * words], 4, qb[0 .. 16 * words], 16, words, false));
        try std.testing.expectEqual(@as(i64, @intCast(dims)) * 15 * -1, try k.bitDotSimd(pb[0 .. 4 * words], 4, qb[0 .. 16 * words], 16, words, true));
        try std.testing.expectEqual(try k.bitDotScalar(pb[0 .. 4 * words], 4, qb[0 .. 16 * words], 16, words, true), try k.bitDotSimd(pb[0 .. 4 * words], 4, qb[0 .. 16 * words], 16, words, true));
    }
}

fn fillI8(r: std.Random, dst: []i8, mode: u2) void {
    for (dst) |*x| x.* = switch (mode) {
        0 => r.int(i8),
        1 => -128,
        2 => 127,
        3 => if (r.boolean()) @as(i8, -128) else @as(i8, 127),
    };
}

fn fillI16(r: std.Random, dst: []i16, mode: u2) void {
    for (dst) |*x| x.* = switch (mode) {
        0 => r.int(i16),
        1 => -32768,
        2 => 32767,
        3 => if (r.boolean()) @as(i16, -32768) else @as(i16, 32767),
    };
}

test "dot i8 x i16: simd equals scalar for dims 1..4097 incl. extreme values" {
    var prng = std.Random.DefaultPrng.init(seed +% 2);
    const r = prng.random();
    var t: [4097]i8 = undefined;
    var u: [4097]i16 = undefined;
    for (1..4098) |dims| {
        fillI8(r, t[0..dims], @intCast(dims % 4));
        fillI16(r, u[0..dims], @intCast((dims / 4) % 4));
        const want = try k.dotI8I16Scalar(t[0..dims], u[0..dims]);
        try std.testing.expectEqual(want, try k.dotI8I16Simd(t[0..dims], u[0..dims]));
        try std.testing.expectEqual(want, try k.dotI8I16(t[0..dims], u[0..dims]));
    }
}

test "dot i8 x i16: long all-extreme vector does not overflow a lane" {
    // 2^20 elements of (-128) * (-32768) = 2^22 each: total 2^42, lane accumulators flush correctly.
    const n = 1 << 20;
    const gpa = std.testing.allocator;
    const t = try gpa.alloc(i8, n);
    defer gpa.free(t);
    const u = try gpa.alloc(i16, n);
    defer gpa.free(u);
    @memset(t, -128);
    @memset(u, -32768);
    const want: i64 = @as(i64, n) << 22;
    try std.testing.expectEqual(want, try k.dotI8I16Scalar(t, u));
    try std.testing.expectEqual(want, try k.dotI8I16Simd(t, u));
    @memset(u, 32767);
    try std.testing.expectEqual(try k.dotI8I16Scalar(t, u), try k.dotI8I16Simd(t, u));
}

test "squared distance i8: simd equals scalar for dims 1..4097 incl. extreme values" {
    var prng = std.Random.DefaultPrng.init(seed +% 3);
    const r = prng.random();
    var a: [4097]i8 = undefined;
    var b: [4097]i8 = undefined;
    for (1..4098) |dims| {
        fillI8(r, a[0..dims], @intCast(dims % 4));
        fillI8(r, b[0..dims], @intCast((dims / 4) % 4));
        const want = try k.sqDistI8Scalar(a[0..dims], b[0..dims]);
        try std.testing.expectEqual(want, try k.sqDistI8Simd(a[0..dims], b[0..dims]));
        try std.testing.expectEqual(want, try k.sqDistI8(a[0..dims], b[0..dims]));
    }
}

test "squared distance i8: long extreme vector, closed form" {
    const n = 1 << 20;
    const gpa = std.testing.allocator;
    const a = try gpa.alloc(i8, n);
    defer gpa.free(a);
    const b = try gpa.alloc(i8, n);
    defer gpa.free(b);
    @memset(a, -128);
    @memset(b, 127);
    const want: u64 = @as(u64, n) * 255 * 255;
    try std.testing.expectEqual(want, try k.sqDistI8Scalar(a, b));
    try std.testing.expectEqual(want, try k.sqDistI8Simd(a, b));
}

test "unaligned slices give the same results" {
    var prng = std.Random.DefaultPrng.init(seed +% 4);
    const r = prng.random();
    var t: [300]i8 = undefined;
    var u: [300]i16 = undefined;
    fillI8(r, &t, 0);
    fillI16(r, &u, 0);
    for (0..8) |off| {
        const n = 257 - off;
        try std.testing.expectEqual(try k.dotI8I16Scalar(t[off..][0..n], u[off..][0..n]), try k.dotI8I16Simd(t[off..][0..n], u[off..][0..n]));
        try std.testing.expectEqual(try k.sqDistI8Scalar(t[off..][0..n], t[off + 1 ..][0..n]), try k.sqDistI8Simd(t[off..][0..n], t[off + 1 ..][0..n]));
    }
}

test "variant report names the selected path" {
    try std.testing.expect(k.report.len > 0);
    try std.testing.expect(std.mem.indexOf(u8, k.report, if (k.popcnt_in_use) "popcnt=hardware" else "popcnt=software") != null);
    try std.testing.expect(std.mem.indexOf(u8, k.report, @tagName(k.variant)) != null);
}
