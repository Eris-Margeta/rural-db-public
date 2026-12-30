//! Canopy CV-10 tests: stream `rural.canopy.stream/1` (key layout, block words, F4 domain
//! separation), uniform and polar coordinates (exactness, range, symmetry), the in-tree logarithm
//! against a big-integer reference computed here (VEC-1 section 4.6 item 4: target <= 1 ulp),
//! its constants recomputed exactly, Gaussian and uniform sanity on 10^6 draws (99.9 % intervals),
//! frozen stream and Gaussian bit patterns, and the operation check on prng.zig and rotation.zig
//! (no library transcendental, no fused multiply-add). The library is reached as @import("rural").
const std = @import("std");
const rural = @import("rural");
const prng = rural.canopy_vector_prng;
const vf = rural.vector_formats;
const Sha256 = std.crypto.hash.sha2.Sha256;
const prng_source = @embedFile("prng.zig");
const rotation_source = @embedFile("rotation.zig");

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(200_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

// ---- 1. stream -----------------------------------------------------------------------------

test "stream: key preimage is u8 21 || domain || u8 purpose || le64 seed || context (frozen)" {
    const head = prng.keyHead(.rotation, 0x0102030405060708);
    const want = hexBytes("15" ++ "727572616c2e63616e6f70792e73747265616d2f31" ++ "01" ++ "0807060504030201");
    try std.testing.expectEqualSlices(u8, &want, &head);
    try std.testing.expectEqual(@as(usize, 31), prng.head_bytes);
    try std.testing.expectEqual(@as(usize, 22), prng.purpose_offset);
    // key = SHA-256(head || context), recomputed by hand
    const ctx = prng.rotationContext(3);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 3, 0, 0, 0 }, &ctx);
    var manual: [prng.head_bytes + 4]u8 = undefined;
    @memcpy(manual[0..prng.head_bytes], &head);
    @memcpy(manual[prng.head_bytes..], &ctx);
    var k: [32]u8 = undefined;
    Sha256.hash(&manual, &k, .{});
    try std.testing.expectEqualSlices(u8, &k, &prng.key(.rotation, 0x0102030405060708, &ctx));
    // block_j = SHA-256(key || le64 j); words are its four le64 values, in order, block after block
    var s = prng.Stream.init(.rotation, 0x0102030405060708, &ctx);
    for (0..3) |j| {
        var pre: [40]u8 = undefined;
        @memcpy(pre[0..32], &k);
        std.mem.writeInt(u64, pre[32..40], j, .little);
        var b: [32]u8 = undefined;
        Sha256.hash(&pre, &b, .{});
        for (0..4) |w| try std.testing.expectEqual(std.mem.readInt(u64, b[8 * w ..][0..8], .little), s.next());
    }
    // other contexts
    try std.testing.expectEqualSlices(u8, &[_]u8{ 1, 0, 0, 0, 2, 0, 0, 0 }, &prng.graphContext(1, 2));
    const q = [_]f32{ 1.0, -0.0 };
    var qh: [32]u8 = undefined;
    Sha256.hash(&[_]u8{ 0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x00, 0x80 }, &qh, .{});
    try std.testing.expectEqualSlices(u8, &qh, &prng.queryContext(&q));
}

test "stream: frozen key and first words (seed 1, purpose 1, block 0)" {
    var s = prng.Stream.init(.rotation, 1, &prng.rotationContext(0));
    try std.testing.expectEqualSlices(u8, &hexBytes(frozen_key_1_1_0), &s.key);
    for (frozen_words_1_1_0) |w| try std.testing.expectEqual(w, s.next());
}

// Frozen from the independent Python reference (hashlib; VEC-1 section 4.6 item 1).
const frozen_key_1_1_0 = "a7a1bcfa8967be3865159163108417ea4f5a831ae9ab52d1110a0a6675961df8";
const frozen_words_1_1_0 = [_]u64{ 0xE23130B24C8AA76D, 0xE07D2A6F4499D66D, 0x06DF1249819D8770, 0x9A137B5B2E9291E2, 0x5DA5AB29B385CE30, 0xCA3D7FDA17FE5517 };

test "stream F4: rotation (1) and permutation (2) inputs differ from query rounding (3)" {
    const seeds = [_]u64{ 1, 0x5EED, 7, std.math.maxInt(u64) };
    for (seeds) |seed| {
        const h1 = prng.keyHead(.rotation, seed);
        const h2 = prng.keyHead(.permutation, seed);
        const h3 = prng.keyHead(.query_rounding, seed);
        const h4 = prng.keyHead(.graph_order, seed);
        try std.testing.expectEqual(@as(u8, 1), h1[prng.purpose_offset]);
        try std.testing.expectEqual(@as(u8, 2), h2[prng.purpose_offset]);
        try std.testing.expectEqual(@as(u8, 3), h3[prng.purpose_offset]);
        try std.testing.expectEqual(@as(u8, 4), h4[prng.purpose_offset]);
        // the heads differ exactly in the purpose byte
        for (0..prng.head_bytes) |i| {
            if (i == prng.purpose_offset) {
                try std.testing.expect(h1[i] != h3[i] and h2[i] != h3[i]);
            } else {
                try std.testing.expectEqual(h1[i], h3[i]);
                try std.testing.expectEqual(h2[i], h3[i]);
            }
        }
        // keys of every context differ (the query context is a digest of any query)
        const zero_query = [_]f32{0} ** 4;
        const k3 = prng.key(.query_rounding, seed, &prng.queryContext(&zero_query));
        const k1 = prng.key(.rotation, seed, &prng.rotationContext(0));
        const k2 = prng.key(.permutation, seed, &.{});
        try std.testing.expect(!std.mem.eql(u8, &k1, &k3));
        try std.testing.expect(!std.mem.eql(u8, &k2, &k3));
        try std.testing.expect(!std.mem.eql(u8, &k1, &k2));
    }
}

test "registry: canopy.stream accepted, defined in prng.zig" {
    const row = vf.find("canopy.stream") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(prng.domain, row.domain.?);
    try std.testing.expectEqual(@as(u32, 1), row.version);
    try std.testing.expect(row.kind == .encoding and row.alg_id == null);
    try std.testing.expect(row.status == .accepted and row.area == .canopy);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/prng.zig", row.file);
    try std.testing.expect(std.mem.startsWith(u8, row.source, row.file));
    try std.testing.expectEqualStrings("canopy.stream", vf.byDomain(prng.domain).?.key);
    var needle: [96]u8 = undefined;
    const text = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{row.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, prng_source, text) != null);
}

// ---- 2. uniform and polar coordinates --------------------------------------------------------

test "uniform: exact (2m+1) 2^-53, open (0,1), u(w) + u(~w) = 1; polar: exact, never 0, odd" {
    try std.testing.expectEqual(@as(f64, 0x1p-53), prng.uniform(0));
    try std.testing.expectEqual(@as(f64, 1.0 - 0x1p-53), prng.uniform(std.math.maxInt(u64)));
    try std.testing.expectEqual(@as(f64, 0.5 + 0x1p-53), prng.uniform(@as(u64, 1) << 63));
    try std.testing.expectEqual(prng.uniform(0xFFF), prng.uniform(0)); // low 12 bits unused
    try std.testing.expectEqual(@as(f64, -1.0 + 0x1p-52), prng.polarCoordinate(0));
    try std.testing.expectEqual(@as(f64, 1.0 - 0x1p-52), prng.polarCoordinate(std.math.maxInt(u64)));
    try std.testing.expectEqual(@as(f64, 0x1p-52), prng.polarCoordinate(@as(u64, 1) << 63));
    var rnd = std.Random.DefaultPrng.init(0xC0FFEE);
    const r = rnd.random();
    for (0..200_000) |_| {
        const w = r.int(u64);
        const u = prng.uniform(w);
        try std.testing.expect(u > 0 and u < 1);
        try std.testing.expectEqual(@as(f64, 1.0), u + prng.uniform(~w)); // exact: both on the 2^-53 grid
        const m: u64 = w >> 12;
        try std.testing.expectEqual(@as(u128, 2 * m + 1), @as(u128, @intFromFloat(u * 0x1p53)));
        const v = prng.polarCoordinate(w);
        try std.testing.expect(v != 0 and v > -1 and v < 1);
        try std.testing.expectEqual(-v, prng.polarCoordinate(~w));
        try std.testing.expectEqual(@as(i64, @intCast(2 * m + 1)) - (@as(i64, 1) << 52), @as(i64, @intFromFloat(v * 0x1p52)));
    }
}

// ---- 3. logarithm --------------------------------------------------------------------------

/// Fixed point with `frac` fraction bits in i512 (values below 2^20 in magnitude).
const frac: u9 = 200;
const Fx = i512;

/// ln 2 = 2 atanh(1/3) = sum_t 2 / ((2t+1) 3^(2t+1)), to within 2^-190.
fn ln2Fixed() Fx {
    var sum: Fx = 0;
    var pow3: Fx = 3;
    var t: Fx = 0;
    while (t < 140) : (t += 1) {
        sum += @divTrunc(@as(Fx, 2) << frac, (2 * t + 1) * pow3);
        pow3 *= 9;
    }
    return sum;
}

/// ln(x) for normal positive x, fixed point (error below 2^-185).
fn lnFixed(x: f64, ln2: Fx) Fx {
    const bits: u64 = @bitCast(x);
    var k: i64 = @as(i64, @intCast(bits >> 52)) - 1023;
    const mant: Fx = @intCast((bits & ((@as(u64, 1) << 52) - 1)) | (@as(u64, 1) << 52)); // m = mant / 2^52
    var scale: u9 = 52;
    if (mant * mant >= (@as(Fx, 1) << 105)) { // m >= sqrt 2 (m^2 >= 2), exact
        scale = 53; // m / 2
        k += 1;
    }
    const one: Fx = @as(Fx, 1) << scale;
    // s = (m - 1) / (m + 1); ln m = 2 * sum s^(2t+1) / (2t+1)
    const s: Fx = @divTrunc((mant - one) << frac, mant + one);
    const w: Fx = (s * s) >> frac;
    var p: Fx = s;
    var sum: Fx = 0;
    var t: Fx = 0;
    while (t < 60) : (t += 1) {
        sum += @divTrunc(p, 2 * t + 1);
        p = (p * w) >> frac;
    }
    return 2 * sum + @as(Fx, k) * ln2;
}

/// |r - ref| in units of 2^-20 ulp of ref (ulp = 2^(floor(log2 |ref|) - 52)).
fn ulpError(r: f64, ref: Fx) u64 {
    const bits: u64 = @bitCast(r);
    const be: i64 = @intCast((bits >> 52) & 0x7FF);
    const m: Fx = @intCast((bits & ((@as(u64, 1) << 52) - 1)) | (if (be == 0) 0 else @as(u64, 1) << 52));
    const e: i64 = (if (be == 0) -1074 else be - 1075) + frac;
    std.debug.assert(e >= 0);
    var rf: Fx = m << @intCast(e);
    if ((bits >> 63) != 0) rf = -rf;
    const diff: Fx = if (rf > ref) rf - ref else ref - rf;
    const mag: Fx = if (ref < 0) -ref else ref;
    std.debug.assert(mag > 0);
    const bl: i64 = 512 - @as(i64, @clz(@as(u512, @bitCast(mag))));
    const ulp_shift: i64 = bl - 1 - 52; // ulp = 2^ulp_shift fixed units
    const q = if (ulp_shift >= 20) diff >> @intCast(ulp_shift - 20) else diff << @intCast(20 - ulp_shift);
    return @intCast(@min(q, std.math.maxInt(u64)));
}

test "ln constants: ln2_hi, ln2_lo = RN(ln 2 - ln2_hi), sqrt 2 split, coefficients" {
    const ln2 = ln2Fixed();
    // ln2_hi = floor(ln 2 * 2^32) * 2^-32
    const hi_int: Fx = ln2 >> (frac - 32);
    try std.testing.expectEqual(@as(Fx, 0xB17217F7), hi_int);
    try std.testing.expectEqual(@as(f64, @floatFromInt(@as(u64, @intCast(hi_int)))) * 0x1p-32, prng.ln2_hi);
    // ln2_lo: the binary64 nearest ln 2 - ln2_hi (residual 2^-33 .. 2^-32, so ulp 2^-85)
    const resid: Fx = ln2 - (hi_int << (frac - 32));
    const lo_bits: u64 = @bitCast(prng.ln2_lo);
    const lo_m: Fx = @intCast((lo_bits & ((@as(u64, 1) << 52) - 1)) | (@as(u64, 1) << 52));
    const lo_e: i64 = @as(i64, @intCast(lo_bits >> 52)) - 1075;
    try std.testing.expectEqual(@as(i64, -85), lo_e);
    const lo_fx: Fx = lo_m << @intCast(frac + lo_e);
    const half_ulp: Fx = @as(Fx, 1) << @intCast(frac + lo_e - 1);
    const d = if (lo_fx > resid) lo_fx - resid else resid - lo_fx;
    try std.testing.expect(d < half_ulp);
    // RD(sqrt 2): (1 + f/2^52)^2 < 2 for f = sqrt2_down_fraction, >= 2 for f + 1
    const f: u128 = prng.sqrt2_down_fraction | (@as(u128, 1) << 52);
    try std.testing.expect(f * f < (@as(u128, 1) << 105));
    try std.testing.expect((f + 1) * (f + 1) > (@as(u128, 1) << 105));
    for (1..prng.series_terms + 1) |i| {
        const c = prng.seriesCoefficient(i);
        try std.testing.expectEqual(@as(f64, 2.0) / @as(f64, @floatFromInt(2 * i + 1)), c);
    }
    try std.testing.expectEqual(@as(f64, 2.0 / 23.0), prng.seriesCoefficient(11));
}

/// The bound, in 2^-20 ulp: VEC-1 section 4.6 item 4 target <= 1 ulp (2^20). Measured (x86-64) over
/// these inputs: 821,513 / 2^20 = 0.784 ulp.
const ln_bound_units: u64 = 1 << 20;

test "ln: within 1 ulp of the big-integer reference on edges and 10^5 seeded normal inputs" {
    const ln2 = ln2Fixed();
    try std.testing.expectEqual(@as(f64, 0.0), prng.ln(1.0));
    var worst: u64 = 0;
    var edges: [64]f64 = undefined;
    var ne: usize = 0;
    const add = struct {
        fn f(buf: []f64, n: *usize, x: f64) void {
            buf[n.*] = x;
            n.* += 1;
        }
    }.f;
    add(&edges, &ne, 2.0);
    add(&edges, &ne, 0.5);
    add(&edges, &ne, std.math.floatMin(f64)); // 2^-1022
    add(&edges, &ne, std.math.floatMax(f64));
    add(&edges, &ne, @bitCast(@as(u64, 0x0010000000000001)));
    add(&edges, &ne, @bitCast(@as(u64, 0x7FEFFFFFFFFFFFFE)));
    var up: f64 = 1.0;
    var down: f64 = 1.0;
    for (0..8) |_| {
        up = @bitCast(@as(u64, @bitCast(up)) + 1);
        down = @bitCast(@as(u64, @bitCast(down)) - 1);
        add(&edges, &ne, up);
        add(&edges, &ne, down);
    }
    // the sqrt 2 split and its mirror at sqrt(1/2)
    for ([_]u64{ 0x3FF6A09E667F3BCB, 0x3FF6A09E667F3BCC, 0x3FF6A09E667F3BCD, 0x3FF6A09E667F3BCE, 0x3FE6A09E667F3BCC, 0x3FE6A09E667F3BCD }) |b| add(&edges, &ne, @bitCast(b));
    add(&edges, &ne, 0x1p-104); // least Marsaglia s
    add(&edges, &ne, 1.0 - 0x1p-52);
    add(&edges, &ne, 10.0);
    add(&edges, &ne, 0.1);
    for (edges[0..ne]) |x| {
        const e = ulpError(prng.ln(x), lnFixed(x, ln2));
        worst = @max(worst, e);
        if (e > ln_bound_units) {
            std.debug.print("ln edge {x}: {d} / 2^20 ulp\n", .{ @as(u64, @bitCast(x)), e });
            return error.LnOverBound;
        }
    }
    var rnd = std.Random.DefaultPrng.init(0x10E);
    const r = rnd.random();
    for (0..100_000) |i| {
        const x: f64 = switch (i % 4) {
            // any normal positive value
            0 => @bitCast((@as(u64, r.intRangeAtMost(u64, 1, 0x7FE)) << 52) | (r.int(u64) >> 12)),
            // the binades next to 1, where s and k = 0 matter
            1 => @bitCast((@as(u64, r.intRangeAtMost(u64, 0x3FE, 0x3FF)) << 52) | (r.int(u64) >> 12)),
            // a Marsaglia s value
            2 => blk: {
                const v1 = prng.polarCoordinate(r.int(u64));
                const v2 = prng.polarCoordinate(r.int(u64));
                const s = v1 * v1 + v2 * v2;
                break :blk if (s < 1.0) s else 0.75;
            },
            // within 2^-20 of 1
            else => 1.0 + (prng.uniform(r.int(u64)) - 0.5) * 0x1p-19,
        };
        if (x == 1.0) continue;
        const e = ulpError(prng.ln(x), lnFixed(x, ln2));
        worst = @max(worst, e);
        if (e > ln_bound_units) {
            std.debug.print("ln {x}: {d} / 2^20 ulp\n", .{ @as(u64, @bitCast(x)), e });
            return error.LnOverBound;
        }
    }
    try std.testing.expect(worst <= ln_bound_units);
}

// ---- 4. Gaussian and uniform sanity --------------------------------------------------------

/// |count - n p| <= z sqrt(n p (1 - p)) + 1 with z = 3.2905 (two-sided 99.9 %).
fn inBinomial(count: u64, n: u64, p: f64) bool {
    const nf: f64 = @floatFromInt(n);
    const mean = nf * p;
    const half = 3.2905 * @sqrt(nf * p * (1 - p)) + 1;
    const c: f64 = @floatFromInt(count);
    return c >= mean - half and c <= mean + half;
}

test "Gaussian and uniform sanity on 10^6 draws: mean, variance, c = 2, 3 tails (99.9 %)" {
    const n: u64 = 1_000_000;
    const z = 3.2905;
    const nf: f64 = @floatFromInt(n);
    var s = prng.Stream.init(.rotation, 0x5EED, &prng.rotationContext(0));
    var sum: f64 = 0;
    var sum2: f64 = 0;
    var tails = [4]u64{ 0, 0, 0, 0 }; // >= 2, <= -2, >= 3, <= -3
    var i: u64 = 0;
    while (i < n) : (i += 2) {
        const p = prng.gaussianPair(&s);
        for (p) |g| {
            try std.testing.expect(std.math.isFinite(g) and g != 0);
            sum += g;
            sum2 += g * g;
            if (g >= 2) tails[0] += 1;
            if (g <= -2) tails[1] += 1;
            if (g >= 3) tails[2] += 1;
            if (g <= -3) tails[3] += 1;
        }
    }
    const mean = sum / nf;
    const variance = sum2 / nf - mean * mean;
    try std.testing.expect(@abs(mean) <= z / @sqrt(nf));
    try std.testing.expect(@abs(variance - 1) <= z * @sqrt(2.0 / nf));
    const p2 = 0.022750131948179195; // P(Z >= 2)
    const p3 = 0.0013498980316301035; // P(Z >= 3)
    try std.testing.expect(inBinomial(tails[0], n, p2));
    try std.testing.expect(inBinomial(tails[1], n, p2));
    try std.testing.expect(inBinomial(tails[2], n, p3));
    try std.testing.expect(inBinomial(tails[3], n, p3));

    var us = prng.Stream.init(.permutation, 0x5EED, &.{});
    var usum: f64 = 0;
    var usum2: f64 = 0;
    var below = [3]u64{ 0, 0, 0 }; // u < 0.1, u < 0.5, u > 0.99
    for (0..n) |_| {
        const u = prng.uniform(us.next());
        usum += u;
        usum2 += u * u;
        if (u < 0.1) below[0] += 1;
        if (u < 0.5) below[1] += 1;
        if (u > 0.99) below[2] += 1;
    }
    const umean = usum / nf;
    const uvar = usum2 / nf - umean * umean;
    try std.testing.expect(@abs(umean - 0.5) <= z * @sqrt(1.0 / 12.0 / nf));
    try std.testing.expect(@abs(uvar - 1.0 / 12.0) <= z * @sqrt((1.0 / 80.0 - 1.0 / 144.0) / nf));
    try std.testing.expect(inBinomial(below[0], n, 0.1));
    try std.testing.expect(inBinomial(below[1], n, 0.5));
    try std.testing.expect(inBinomial(below[2], n, 0.01));
}

test "Gaussian: pair rule, rejection, spare dropped, frozen bits (seed 1, block 0)" {
    // a pair is accepted iff s < 1; rejected words are consumed
    var a = prng.Stream.init(.rotation, 1, &prng.rotationContext(0));
    var b = prng.Stream.init(.rotation, 1, &prng.rotationContext(0));
    var out: [7]f64 = undefined;
    prng.fillGaussian(&a, &out);
    var k: usize = 0;
    var consumed: usize = 0;
    while (k < out.len) {
        const v1 = prng.polarCoordinate(b.next());
        const v2 = prng.polarCoordinate(b.next());
        consumed += 2;
        const s = v1 * v1 + v2 * v2;
        if (s >= 1.0) continue;
        const f = @sqrt((-2.0 * prng.ln(s)) / s);
        try std.testing.expectEqual(v1 * f, out[k]);
        if (k + 1 < out.len) try std.testing.expectEqual(v2 * f, out[k + 1]);
        k += 2;
    }
    // the spare of the 4th pair was drawn and dropped: both streams are at the same word
    try std.testing.expectEqual(b.next(), a.next());
    for (frozen_gauss_1_0, out) |want, got| try std.testing.expectEqual(want, @as(u64, @bitCast(got)));
}

// Frozen from the independent Python reference of the section 4.6 operation lists (IEEE binary64,
// round-to-nearest, same order), equal to this build.
const frozen_gauss_1_0 = [7]u64{ 0xBFD6915D21684950, 0x3FB36EE9F33B1EDA, 0xBFE1FBC8FC0451F2, 0x3FF36EA3656D1571, 0x3FCC91C876EED952, 0x3FBADDDAEE2A5728, 0x3FF35F291515FD51 };

// ---- 5. operation check --------------------------------------------------------------------

fn forbidden(text: []const u8) ?[]const u8 {
    const words = [_][]const u8{ "std.math.log", "std.math.exp", "std.math.sin", "std.math.cos", "std.math.pow", "@mulAdd", "@log", "@exp", "@sin", "@cos" };
    for (words) |w| if (std.mem.indexOf(u8, text, w) != null) return w;
    return null;
}

test "only + - * / sqrt on the rotation path: no library transcendental, no fused multiply-add" {
    try std.testing.expect(forbidden(prng_source) == null);
    try std.testing.expect(forbidden(rotation_source) == null);
    try std.testing.expect(forbidden("x = std.math.log(y)") != null); // the check itself works
}
