//! Canopy CV-04 tests: quant rule 2 (C-Q8), outward-rounded Stage Q intervals (dot, cosine,
//! squared_l2), blob codec `rural.canopy.vector-q8/1`, format registry cross-check
//! (src/query/vector_formats.zig), edge cases, refusals, thread-count determinism (1 vs 8 threads),
//! seeded decoder fuzz (>= 10^5 inputs), and 10^7 seeded property test against exact 576-bit Acc.
//! Frozen fixture bytes were produced by an independent Python reference using exact Fraction math.
const std = @import("std");
const rural = @import("rural");
const q8 = rural.canopy_vector_q8;
const ts = rural.canopy_vector_truth_segment;
const vf = rural.vector_formats;
const vea = q8.exact_acc;
const Sha256 = std.crypto.hash.sha2.Sha256;
const own_source = @embedFile("q8.zig");

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(2_000_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

const truth_dig = hexBytes("01" ++ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const space_id = truth_dig;

const fx_dot_bytes = hexBytes(
    "18727572616c2e63616e6f70792e766563746f722d71382f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "0200000000030000000300000002000000fbfff9ff" ++
        "2300b60076e311d15b" ++
        "68f9643c23b8234068f9643ccc057340e0e7853bd9a44f3f" ++
        "0149bffa9b020f764862d88c460a658f703e34596a5a01b4b7632390623063394d",
);

const fx_cos_bytes = hexBytes(
    "18727572616c2e63616e6f70792e766563746f722d71382f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "0200000001030000000300000002000000f9fff9ff" ++
        "4d66002bab551d4397" ++
        "2ff9643bec997f3f60cd933bc8557f3fd454443bfac57f3f" ++
        "01eebd492c7e06865b3dda8d252b0d1b6d4fbd9766718abdbd44cbd3bda7166325",
);

const fx_l2_bytes = hexBytes(
    "18727572616c2e63616e6f70792e766563746f722d71382f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "02000000020300000003000000020000006bfffbff" ++
        "0000002aaa63fd0636" ++
        "00000000000000000000000000000000ab99993cefb2894051b8944152b89441ad99993c09a9d93ff6283c40f7283c40" ++
        "01c313aba87a03b04273ba643861bb9fe677d7b5554361221692043715176dfb36",
);

fn restampDigest(buf: []u8) void {
    const body_len = buf.len - q8.digest_bytes;
    buf[body_len] = q8.alg_sha256;
    var h: [32]u8 = undefined;
    Sha256.hash(buf[0..body_len], &h, .{});
    @memcpy(buf[body_len + 1 ..], &h);
}

// ---- Exact real-number comparison between an f64 endpoint and a 576-bit vea.Exact score ----

const Big = [40]u64; // 2560 bits: plenty for all exact dot, l2, and cosine cross-multiplications.

fn bigCmp(a: []const u64, b: []const u64) std.math.Order {
    const n = @max(a.len, b.len);
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        const x: u64 = if (i < a.len) a[i] else 0;
        const y: u64 = if (i < b.len) b[i] else 0;
        if (x != y) return if (x < y) .lt else .gt;
    }
    return .eq;
}

fn bigMul(out: []u64, a: []const u64, b: []const u64) void {
    std.debug.assert(out.len >= a.len + b.len);
    @memset(out, 0);
    for (a, 0..) |x, i| {
        if (x == 0) continue;
        var carry: u64 = 0;
        for (b, 0..) |y, j| {
            const t: u128 = @as(u128, x) * @as(u128, y) + @as(u128, out[i + j]) + @as(u128, carry);
            out[i + j] = @truncate(t);
            carry = @truncate(t >> 64);
        }
        var k: usize = i + b.len;
        while (carry != 0) : (k += 1) {
            const s = @addWithOverflow(out[k], carry);
            out[k] = s[0];
            carry = s[1];
        }
    }
}

fn bigShiftLeft(out: *Big, a: []const u64, n: usize) void {
    @memset(out, 0);
    const ls = n / 64;
    const off: u6 = @intCast(n % 64);
    for (a, 0..) |x, i| {
        if (x == 0) continue;
        out[i + ls] |= x << off;
        if (off != 0) {
            const hi = x >> @as(u6, @intCast(64 - @as(u7, off)));
            if (hi != 0) out[i + ls + 1] |= hi;
        }
    }
}

/// Exact decomposition of finite f64 x = (-1)^neg * mant * 2^exp (mant < 2^53).
const F64Parts = struct { neg: bool, mant: u64, exp: i32 };

fn f64Parts(x: f64) F64Parts {
    std.debug.assert(std.math.isFinite(x));
    const bits: u64 = @bitCast(x);
    const neg = (bits >> 63) != 0;
    const field: u32 = @intCast((bits >> 52) & 0x7ff);
    const frac: u64 = bits & ((@as(u64, 1) << 52) - 1);
    if (field == 0) {
        if (frac == 0) return .{ .neg = false, .mant = 0, .exp = 0 };
        return .{ .neg = neg, .mant = frac, .exp = -1074 };
    }
    return .{ .neg = neg, .mant = frac | (@as(u64, 1) << 52), .exp = @as(i32, @intCast(field)) - 1023 - 52 };
}

/// Exact order of finite f64 `x` against 576-bit `Acc` (value = signed(limbs) * 2^-298).
fn cmpF64ToAcc(x: f64, acc: vea.Acc) std.math.Order {
    const p = f64Parts(x);
    const xs: i2 = if (p.mant == 0) 0 else if (p.neg) -1 else 1;
    const as = acc.signum();
    if (xs != as) return std.math.order(xs, as);
    if (xs == 0) return .eq;
    // Compare |x| = mant * 2^(p.exp) against |acc| = mag * 2^-298.
    const mag = acc.magnitude();
    const diff: i32 = p.exp - vea.lsb_exponent; // |x| * 2^298 = mant * 2^diff vs mag
    var wa: Big = undefined;
    var wb: Big = undefined;
    const xm = [1]u64{p.mant};
    if (diff >= 0) {
        if (diff > 640) return if (xs > 0) .gt else .lt; // |acc| < 2^575, mant >= 1
        bigShiftLeft(&wa, &xm, @intCast(diff));
        bigShiftLeft(&wb, &mag, 0);
    } else {
        const s: u32 = @intCast(-diff);
        if (s > 1200) return if (xs > 0) .lt else .gt;
        bigShiftLeft(&wa, &xm, 0);
        bigShiftLeft(&wb, &mag, s);
    }
    const o = bigCmp(&wa, &wb);
    return if (xs > 0) o else o.invert();
}

/// Exact order of finite f64 `x` against exact cosine = D / sqrt(Q * M).
fn cmpF64ToCosine(x: f64, ex: vea.Exact) std.math.Order {
    const p = f64Parts(x);
    const xs: i2 = if (p.mant == 0) 0 else if (p.neg) -1 else 1;
    const ds = ex.value.signum();
    if (xs != ds) return std.math.order(xs, ds);
    if (xs == 0) return .eq;
    // Both non-zero with same sign. Compare |x|^2 * Q * M vs D^2.
    // |x|^2 = mant^2 * 2^(2 * p.exp); Q * M and D^2 share the same 2^-596 factor, so compare
    // mant^2 * Q * M * 2^(2 * p.exp) against D^2.
    if (p.exp > 20) return if (xs > 0) .gt else .lt; // |x| > 2^20 > 1 >= |cos|
    const dm = ex.value.magnitude();
    var d2: [18]u64 = undefined;
    bigMul(&d2, &dm, &dm);
    var qm: [18]u64 = undefined;
    bigMul(&qm, &ex.q_norm.limbs, &ex.v_norm.limbs);
    const m2: u128 = @as(u128, p.mant) * @as(u128, p.mant);
    const m2_limbs = [2]u64{ @truncate(m2), @truncate(m2 >> 64) };
    var lhs_raw: [20]u64 = undefined;
    bigMul(&lhs_raw, &m2_limbs, &qm);

    const e2: i32 = 2 * p.exp;
    var wa: Big = undefined;
    var wb: Big = undefined;
    if (e2 >= 0) {
        bigShiftLeft(&wa, &lhs_raw, @intCast(e2));
        bigShiftLeft(&wb, &d2, 0);
    } else {
        const s: u32 = @intCast(-e2);
        if (s > 1300) return if (xs > 0) .lt else .gt; // |x| < 2^-650 < min non-zero cosine (>= 2^-575)
        bigShiftLeft(&wa, &lhs_raw, 0);
        bigShiftLeft(&wb, &d2, s);
    }
    const o = bigCmp(&wa, &wb);
    return if (xs > 0) o else o.invert();
}

/// Exact verification over R that iv.lo <= exact_score <= iv.hi (strictly stronger than labelOf).
fn verifyContainsExactReal(iv: q8.Interval, ex: vea.Exact) !void {
    try std.testing.expect(std.math.isFinite(iv.lo) and std.math.isFinite(iv.hi) and iv.lo <= iv.hi);
    switch (ex.metric) {
        .dot, .squared_l2 => {
            try std.testing.expect(cmpF64ToAcc(iv.lo, ex.value) != .gt);
            try std.testing.expect(cmpF64ToAcc(iv.hi, ex.value) != .lt);
        },
        .cosine => {
            try std.testing.expect(cmpF64ToCosine(iv.lo, ex) != .gt);
            try std.testing.expect(cmpF64ToCosine(iv.hi, ex) != .lt);
        },
    }
}

/// Exact verification over R plus RNE64 label containment check.
fn verifyContainsExact(iv: q8.Interval, ex: vea.Exact) !void {
    try verifyContainsExactReal(iv, ex);
    const lbl = vea.labelOf(ex);
    try std.testing.expect(iv.lo <= lbl and lbl <= iv.hi);
}

fn verifyOrientedContainsExact(iv: q8.Interval, ex: vea.Exact) !void {
    switch (ex.metric) {
        .dot, .cosine => try verifyContainsExact(iv, ex),
        .squared_l2 => {
            const raw: q8.Interval = .{ .lo = -iv.hi, .hi = -iv.lo };
            try verifyContainsExact(raw, ex);
        },
    }
}

fn toAccMetric(m: q8.Metric) vea.Metric {
    return switch (m) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

// ---- 1. Frozen fixtures (one blob per metric) ----

test "frozen fixtures: exact bytes for dot, cosine, squared_l2, round trip, and Stage Q containment" {
    const neg0: f32 = @bitCast(@as(u32, 0x8000_0000));
    const parts_2 = [_]q8.PartRange{ .{ .first_row = 0, .row_count = 2 }, .{ .first_row = 2, .row_count = 1 } };
    const parts_l2 = [_]q8.PartRange{ .{ .first_row = 0, .row_count = 1 }, .{ .first_row = 1, .row_count = 2 } };

    // Dot fixture
    const d0 = [_]f32{ 1.1, neg0, -2.3 };
    const d1 = [_]f32{ 0.0, 3.7, -0.9 };
    const d2 = [_]f32{ 0.13, -0.37, 0.71 };
    const d_vecs = [_][]const f32{ &d0, &d1, &d2 };
    var buf_dot: [512]u8 = undefined;
    const enc_dot = try q8.build(.{
        .truth_digest = truth_dig,
        .metric = .dot,
        .dims = 3,
        .parts = &parts_2,
        .vectors = &d_vecs,
    }, &buf_dot);
    try std.testing.expectEqualSlices(u8, &fx_dot_bytes, enc_dot);
    const dec_dot = try q8.decode(enc_dot);
    try std.testing.expectEqual(@as(i16, -5), dec_dot.partExponent(0));
    try std.testing.expectEqual(@as(i16, -7), dec_dot.partExponent(1));
    var rebuf: [512]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &fx_dot_bytes, try dec_dot.reencode(&rebuf));

    // Cosine fixture
    const c0 = [_]f32{ 3.0, 4.0, 0.0 };
    const c1 = [_]f32{ 1.0, -2.0, 2.0 };
    const c2 = [_]f32{ 0.3, 0.7, -1.1 };
    const c_vecs = [_][]const f32{ &c0, &c1, &c2 };
    var buf_cos: [512]u8 = undefined;
    const enc_cos = try q8.build(.{
        .truth_digest = truth_dig,
        .metric = .cosine,
        .dims = 3,
        .parts = &parts_2,
        .vectors = &c_vecs,
    }, &buf_cos);
    try std.testing.expectEqualSlices(u8, &fx_cos_bytes, enc_cos);
    const dec_cos = try q8.decode(enc_cos);
    try std.testing.expectEqual(@as(i16, -7), dec_cos.partExponent(0));
    try std.testing.expectEqual(@as(i16, -7), dec_cos.partExponent(1));
    try std.testing.expectEqualSlices(u8, &fx_cos_bytes, try dec_cos.reencode(&rebuf));

    // Squared L2 fixture (includes all-zero part 0 with -0.0)
    const l0 = [_]f32{ 0.0, neg0, 0.0 };
    const l1 = [_]f32{ 1.3, -2.7, 3.1 };
    const l2 = [_]f32{ -0.1, 0.2, 1.7 };
    const l_vecs = [_][]const f32{ &l0, &l1, &l2 };
    var buf_l2: [512]u8 = undefined;
    const enc_l2 = try q8.build(.{
        .truth_digest = truth_dig,
        .metric = .squared_l2,
        .dims = 3,
        .parts = &parts_l2,
        .vectors = &l_vecs,
    }, &buf_l2);
    try std.testing.expectEqualSlices(u8, &fx_l2_bytes, enc_l2);
    const dec_l2 = try q8.decode(enc_l2);
    try std.testing.expectEqual(@as(i16, -149), dec_l2.partExponent(0));
    try std.testing.expectEqual(@as(i16, -5), dec_l2.partExponent(1));
    try std.testing.expectEqualSlices(u8, &fx_l2_bytes, try dec_l2.reencode(&rebuf));

    // Verify Stage Q containment on all three frozen fixtures
    const q = [_]f32{ 0.7, -1.3, 2.1 };
    var u: [3]i16 = undefined;
    for ([_]struct { blob: q8.Blob, vecs: []const []const f32, parts: []const q8.PartRange }{
        .{ .blob = dec_dot, .vecs = &d_vecs, .parts = &parts_2 },
        .{ .blob = dec_cos, .vecs = &c_vecs, .parts = &parts_2 },
        .{ .blob = dec_l2, .vecs = &l_vecs, .parts = &parts_l2 },
    }) |item| {
        const pq = try q8.prepareQuery(item.blob.metric, &q, &u);
        for (item.parts, 0..) |p, pi| {
            for (0..p.row_count) |k| {
                const r = p.first_row + k;
                const ex = try vea.score(toAccMetric(item.blob.metric), &q, item.vecs[r]);
                const bnd = try item.blob.scoreRow(pi, r, pq, &u);
                try verifyContainsExact(bnd.interval, ex);
                const obnd = try item.blob.scoreRowOriented(pi, r, pq, &u);
                try verifyOrientedContainsExact(obnd.interval, ex);
            }
        }
    }
}

// ---- 2. Registry cross-check ----

test "registry: canopy.vector-q8 and quant_rule/2 accepted, rule 1 untouched, declarations verified" {
    const q8_row = vf.find("canopy.vector-q8") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(q8.domain, q8_row.domain.?);
    try std.testing.expectEqual(q8.alg_sha256, q8_row.alg_id.?);
    try std.testing.expectEqual(@as(u32, 1), q8_row.version);
    try std.testing.expect(q8_row.status == .accepted and q8_row.area == .canopy and q8_row.kind == .digest);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/q8.zig", q8_row.file);
    try std.testing.expectEqualStrings("canopy.vector-q8", vf.byDomain(q8.domain).?.key);

    const rule2 = vf.find("quant_rule/2") orelse return error.MissingFormat;
    try std.testing.expect(rule2.kind == .rule and rule2.domain == null and rule2.alg_id == null);
    try std.testing.expectEqual(q8.quant_rule, rule2.version);
    try std.testing.expect(rule2.status == .accepted and rule2.area == .canopy);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/q8.zig", rule2.file);

    // Rule 1 row unchanged
    const rule1 = vf.find("quant_rule") orelse return error.MissingFormat;
    try std.testing.expectEqual(@as(u32, 1), rule1.version);
    try std.testing.expect(rule1.area == .query and rule1.kind == .rule);

    // Declaration-text cross-checks
    var needle: [128]u8 = undefined;
    const dom_decl = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{q8_row.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, dom_decl) != null);
    const alg_decl = try std.fmt.bufPrint(&needle, "pub const alg_sha256: u8 = {d};", .{q8_row.alg_id.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, alg_decl) != null);
    const rule_decl = try std.fmt.bufPrint(&needle, "pub const quant_rule: u32 = {d};", .{rule2.version});
    try std.testing.expect(std.mem.indexOf(u8, own_source, rule_decl) != null);
}

// ---- 3. Edge cases: clamping boundary, half-even, extreme exponents, denormals, -0, all-zero, max-magnitude ----

test "edge cases: clamping boundary and round-half-even ties" {
    // Part clamping boundary at e = 0: 127.0 and nextDown(127.5) stay at e = 0; 127.5 bumps to e = 1.
    const v_127: f32 = 127.0;
    const v_below_half: f32 = std.math.nextAfter(f32, 127.5, 0.0); // 127.49999237...
    const v_half: f32 = 127.5;
    try std.testing.expectEqual(@as(i16, 0), q8.choosePartExponent(@bitCast(v_127)));
    try std.testing.expectEqual(@as(i16, 0), q8.choosePartExponent(@bitCast(v_below_half)));
    try std.testing.expectEqual(@as(i8, 127), q8.quantizeCoordI8(v_below_half, 0));
    try std.testing.expectEqual(@as(i8, -127), q8.quantizeCoordI8(-v_below_half, 0));
    try std.testing.expectEqual(@as(i16, 1), q8.choosePartExponent(@bitCast(v_half)));
    try std.testing.expectEqual(@as(i8, 64), q8.quantizeCoordI8(v_half, 1));

    // Half-to-even ties at e = 0
    try std.testing.expectEqual(@as(i8, 0), q8.quantizeCoordI8(0.5, 0));
    try std.testing.expectEqual(@as(i8, 2), q8.quantizeCoordI8(1.5, 0));
    try std.testing.expectEqual(@as(i8, 2), q8.quantizeCoordI8(2.5, 0));
    try std.testing.expectEqual(@as(i8, 4), q8.quantizeCoordI8(3.5, 0));
    try std.testing.expectEqual(@as(i8, 0), q8.quantizeCoordI8(-0.5, 0));
    try std.testing.expectEqual(@as(i8, -2), q8.quantizeCoordI8(-1.5, 0));
    try std.testing.expectEqual(@as(i8, -2), q8.quantizeCoordI8(-2.5, 0));
    try std.testing.expectEqual(@as(i8, 0), q8.quantizeCoordI8(@bitCast(@as(u32, 0x8000_0000)), 0));

    // Query clamping boundary at f = 0: 32767.0 and nextDown(32767.5) stay at f = 0; 32767.5 bumps to f = 1.
    const q_32767: f32 = 32767.0;
    const q_below_half: f32 = std.math.nextAfter(f32, 32767.5, 0.0);
    const q_half: f32 = 32767.5;
    try std.testing.expectEqual(@as(i16, 0), q8.chooseQueryExponent(@bitCast(q_32767)));
    try std.testing.expectEqual(@as(i16, 0), q8.chooseQueryExponent(@bitCast(q_below_half)));
    try std.testing.expectEqual(@as(i16, 32767), q8.quantizeCoordI16(q_below_half, 0));
    try std.testing.expectEqual(@as(i16, 1), q8.chooseQueryExponent(@bitCast(q_half)));
    try std.testing.expectEqual(@as(i16, 16384), q8.quantizeCoordI16(q_half, 1));
}

test "edge cases: extreme exponents, denormals, -0, all-zero part, max-magnitude rows" {
    const min_sub: f32 = @bitCast(@as(u32, 0x0000_0001)); // 2^-149
    const max_sub: f32 = @bitCast(@as(u32, 0x007f_ffff)); // (2^23-1)*2^-149
    const min_norm: f32 = @bitCast(@as(u32, 0x0080_0000)); // 2^-126
    const max_f32: f32 = std.math.floatMax(f32); // 0x7f7fffff
    const neg0: f32 = @bitCast(@as(u32, 0x8000_0000));

    try std.testing.expectEqual(@as(i16, -149), q8.choosePartExponent(0));
    try std.testing.expectEqual(@as(i16, -149), q8.choosePartExponent(@bitCast(min_sub)));
    try std.testing.expectEqual(@as(i16, 122), q8.choosePartExponent(@bitCast(max_f32)));
    try std.testing.expectEqual(@as(i8, 64), q8.quantizeCoordI8(max_f32, 122));
    try std.testing.expectEqual(@as(i16, 114), q8.chooseQueryExponent(@bitCast(max_f32)));

    // Extreme rows across multiple parts
    const r_zero = [_]f32{ 0.0, neg0, 0.0, neg0 };
    const r_sub = [_]f32{ min_sub, -min_sub, max_sub, -min_norm };
    const r_mid = [_]f32{ 1.0, -1.0, 0x1p60, -0x1p-60 };
    const r_max = [_]f32{ max_f32, -max_f32, max_f32, -max_f32 };
    const r_max1 = [_]f32{ max_f32, 0.0, 0.0, 0.0 };

    const queries = [_][4]f32{
        .{ 0.0, neg0, 0.0, 0.0 },
        .{ min_sub, min_sub, -min_sub, max_sub },
        .{ 1.0, 2.0, -3.0, 0.5 },
        .{ max_f32, -max_f32, 1.0, -min_sub },
        .{ 0x1p64, -0x1p64, 0x1p-100, -0x1p-149 },
    };

    var buf: [2048]u8 = undefined;
    var u: [4]i16 = undefined;

    // dot & squared_l2: all 5 extreme rows (including all-zero part and max_f32 rows)
    const all_vecs = [_][]const f32{ &r_zero, &r_sub, &r_mid, &r_max, &r_max1 };
    const all_parts = [_]q8.PartRange{
        .{ .first_row = 0, .row_count = 1 },
        .{ .first_row = 1, .row_count = 1 },
        .{ .first_row = 2, .row_count = 1 },
        .{ .first_row = 3, .row_count = 2 },
    };

    for ([_]q8.Metric{ .dot, .squared_l2 }) |metric| {
        const enc = try q8.build(.{
            .truth_digest = truth_dig,
            .metric = metric,
            .dims = 4,
            .parts = &all_parts,
            .vectors = &all_vecs,
        }, &buf);
        const blob = try q8.decode(enc);
        try std.testing.expectEqual(@as(i16, -149), blob.partExponent(0));
        try std.testing.expectEqual(@as(i16, 122), blob.partExponent(3));
        // Row 3 has ||d|| = 2 * 2^128 > max_f32 -> dnorm_up == +Inf -> Stage Q returns .needs_exact
        try std.testing.expect(std.math.isPositiveInf(blob.rowStats(3).dnorm_up));
        if (metric == .squared_l2) {
            try std.testing.expect(std.math.isPositiveInf(blob.rowStats(3).norm2_hi));
            try std.testing.expectEqual(std.math.floatMax(f32), blob.rowStats(3).norm2_lo);
        }

        for (queries) |q| {
            const pq = try q8.prepareQuery(metric, &q, &u);
            for (all_parts, 0..) |p, pi| {
                for (0..p.row_count) |k| {
                    const r = p.first_row + k;
                    const ex = try vea.score(toAccMetric(metric), &q, all_vecs[r]);
                    const bnd = try blob.scoreRow(pi, r, pq, &u);
                    switch (bnd) {
                        .interval => |iv| try verifyContainsExact(iv, ex),
                        .needs_exact => {}, // valid fail-closed on +Inf stat (rows 3, 4)
                    }
                }
            }
        }
    }

    // cosine: non-zero extreme rows (subnormal, mid, max_f32) and non-zero extreme queries
    const cos_vecs = [_][]const f32{ &r_sub, &r_mid, &r_max, &r_max1 };
    const cos_parts = [_]q8.PartRange{
        .{ .first_row = 0, .row_count = 1 },
        .{ .first_row = 1, .row_count = 1 },
        .{ .first_row = 2, .row_count = 2 },
    };
    const enc_cos = try q8.build(.{
        .truth_digest = truth_dig,
        .metric = .cosine,
        .dims = 4,
        .parts = &cos_parts,
        .vectors = &cos_vecs,
    }, &buf);
    const cos_blob = try q8.decode(enc_cos);
    for (queries[1..]) |q| {
        const pq = try q8.prepareQuery(.cosine, &q, &u);
        for (cos_parts, 0..) |p, pi| {
            for (0..p.row_count) |k| {
                const r = p.first_row + k;
                const ex = try vea.score(.cosine, &q, cos_vecs[r]);
                const bnd = try cos_blob.scoreRow(pi, r, pq, &u);
                // For cosine, every normalised row has |u_i| <= 1, so stats are ALWAYS finite -> interval!
                try verifyContainsExact(bnd.interval, ex);
            }
        }
    }
}

test "typical Stage Q width on D=1024 unit vectors for cosine" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xCA709_0401);
    const rnd = prng.random();
    const dims: usize = 1024;
    const nrows: usize = 16;

    const raw = try alloc.alloc(f32, nrows * dims);
    defer alloc.free(raw);
    const vecs = try alloc.alloc([]const f32, nrows);
    defer alloc.free(vecs);
    for (0..nrows) |r| {
        const dst = raw[r * dims ..][0..dims];
        for (dst) |*slot| slot.* = rnd.floatNorm(f32);
        vecs[r] = dst;
    }
    var q: [dims]f32 = undefined;
    for (&q) |*slot| slot.* = rnd.floatNorm(f32);
    var u: [dims]i16 = undefined;

    const parts = [_]q8.PartRange{.{ .first_row = 0, .row_count = nrows }};
    const need = try q8.encodedLen(.cosine, dims, nrows, 1);
    const buf = try alloc.alloc(u8, need);
    defer alloc.free(buf);
    const enc = try q8.build(.{
        .truth_digest = truth_dig,
        .metric = .cosine,
        .dims = dims,
        .parts = &parts,
        .vectors = vecs,
    }, buf);
    const blob = try q8.decode(enc);
    const pq = try q8.prepareQuery(.cosine, &q, &u);

    var sum_width: f64 = 0;
    for (0..nrows) |r| {
        const bnd = try blob.scoreRow(0, r, pq, &u);
        const ex = try vea.score(.cosine, &q, vecs[r]);
        try verifyContainsExact(bnd.interval, ex);
        sum_width += bnd.interval.hi - bnd.interval.lo;
    }
    const avg_width = sum_width / @as(f64, nrows);
    // Spec VEC-1 §4.2: typical half-width ~ 0.01 on D=1024 unit vectors (full width ~ 0.02..0.06).
    try std.testing.expect(avg_width > 0.0 and avg_width < 0.08);
}

// ---- 4. Determinism: build byte-equal at 1 and 8 threads (RawInput & Truth Segment) ----

test "determinism: build byte-equal at 1, 4, and 8 threads across all three metrics" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xCA709_0402);
    const rnd = prng.random();

    const part_count: usize = 16;
    const rows_per_part: usize = 8;
    const row_count: usize = part_count * rows_per_part;
    const dims: u32 = 64;

    const raw = try alloc.alloc(f32, row_count * dims);
    defer alloc.free(raw);
    const vecs = try alloc.alloc([]const f32, row_count);
    defer alloc.free(vecs);
    const ts_rows = try alloc.alloc(ts.Row, row_count);
    defer alloc.free(ts_rows);
    const id_store = try alloc.alloc([16]u8, row_count);
    defer alloc.free(id_store);
    var parts: [part_count]q8.PartRange = undefined;

    for (0..part_count) |p| {
        parts[p] = .{ .first_row = @intCast(p * rows_per_part), .row_count = rows_per_part };
        const scale = std.math.pow(f32, 2.0, @as(f32, @floatFromInt(@as(i32, @intCast(p)) * 7 - 40)));
        for (0..rows_per_part) |k| {
            const r = p * rows_per_part + k;
            const dst = raw[r * dims ..][0..dims];
            for (dst) |*slot| slot.* = (rnd.float(f32) - 0.5) * scale;
            dst[0] = scale; // guarantee non-zero for cosine
            vecs[r] = dst;
            const id_slice = try std.fmt.bufPrint(&id_store[r], "p{d:0>2}/r{d:0>3}", .{ p, k });
            ts_rows[r] = .{
                .partition = @intCast(p * 3 + 1),
                .id = id_slice,
                .revision = r + 1,
                .vector = dst,
            };
        }
    }

    // Build a real truth segment (CV-02) to test buildFromSegmentParallel too
    const ts_in: ts.Input = .{ .space_id = space_id, .dims = dims, .rows = ts_rows };
    const ts_buf = try alloc.alloc(u8, try ts.encodedLen(ts_in));
    defer alloc.free(ts_buf);
    const ts_bytes = try ts.encode(ts_in, ts_buf);
    const seg = try ts.decode(ts_bytes);

    for ([_]q8.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        const need = try q8.encodedLen(metric, dims, row_count, part_count);
        const b1 = try alloc.alloc(u8, need);
        defer alloc.free(b1);
        const b4 = try alloc.alloc(u8, need);
        defer alloc.free(b4);
        const b8 = try alloc.alloc(u8, need);
        defer alloc.free(b8);
        const s1 = try alloc.alloc(u8, need);
        defer alloc.free(s1);
        const s8 = try alloc.alloc(u8, need);
        defer alloc.free(s8);

        const raw_in: q8.RawInput = .{
            .truth_digest = seg.digest,
            .metric = metric,
            .dims = dims,
            .parts = &parts,
            .vectors = vecs,
        };
        const r1 = try q8.buildParallel(raw_in, b1, 1);
        const r4 = try q8.buildParallel(raw_in, b4, 4);
        const r8 = try q8.buildParallel(raw_in, b8, 8);
        const seg1 = try q8.buildFromSegmentParallel(seg, metric, s1, 1);
        const seg8 = try q8.buildFromSegmentParallel(seg, metric, s8, 8);

        try std.testing.expectEqualSlices(u8, r1, r4);
        try std.testing.expectEqualSlices(u8, r1, r8);
        try std.testing.expectEqualSlices(u8, r1, seg1);
        try std.testing.expectEqualSlices(u8, r1, seg8);
        _ = try q8.decode(r1);
    }
}

// ---- 5. Refusal tests ----

test "refusal: quant_rule != 2, bad digest, truncated, trailing byte, codes out of -127..127, bad stats" {
    // quant_rule != 2 (offsets: framing 0..26, truth_digest 26..59, quant_rule 59..63)
    for ([_]u32{ 0, 1, 3, 0xffff_ffff }) |bad_rule| {
        var mut = fx_dot_bytes;
        std.mem.writeInt(u32, mut[59..63], bad_rule, .little);
        restampDigest(&mut);
        try std.testing.expectError(error.UnsupportedQuantRule, q8.decode(&mut));
    }

    // Bad digest (flipped bit in digest and in body)
    var bad_dig = fx_dot_bytes;
    bad_dig[bad_dig.len - 1] ^= 0x01;
    try std.testing.expectError(error.BadDigest, q8.decode(&bad_dig));
    var bad_body = fx_dot_bytes;
    bad_body[q8.header_bytes] ^= 0x01;
    try std.testing.expectError(error.BadDigest, q8.decode(&bad_body));

    // Wrong domain / wrong alg_id
    var bad_dom = fx_dot_bytes;
    bad_dom[0] = 23;
    try std.testing.expectError(error.WrongDomain, q8.decode(&bad_dom));
    bad_dom = fx_dot_bytes;
    bad_dom[24] = '2';
    try std.testing.expectError(error.WrongDomain, q8.decode(&bad_dom));
    var bad_alg = fx_dot_bytes;
    bad_alg[25] = 2;
    try std.testing.expectError(error.WrongAlg, q8.decode(&bad_alg));
    bad_alg = fx_dot_bytes;
    bad_alg[26] = 2; // truth_digest alg_id
    try std.testing.expectError(error.WrongAlg, q8.decode(&bad_alg));
    bad_alg = fx_dot_bytes;
    bad_alg[bad_alg.len - q8.digest_bytes] = 2; // trailing digest alg_id
    try std.testing.expectError(error.WrongAlg, q8.decode(&bad_alg));

    // Unknown metric code (offset 63)
    var bad_metric = fx_dot_bytes;
    bad_metric[63] = 3;
    try std.testing.expectError(error.UnknownCode, q8.decode(&bad_metric));

    // Invalid dims / empty blob / invalid part count (offsets 64..76)
    var bad_hdr = fx_dot_bytes;
    std.mem.writeInt(u32, bad_hdr[64..68], 0, .little);
    try std.testing.expectError(error.InvalidDims, q8.decode(&bad_hdr));
    bad_hdr = fx_dot_bytes;
    std.mem.writeInt(u32, bad_hdr[64..68], q8.max_dims + 1, .little);
    try std.testing.expectError(error.InvalidDims, q8.decode(&bad_hdr));
    bad_hdr = fx_dot_bytes;
    std.mem.writeInt(u32, bad_hdr[68..72], 0, .little);
    try std.testing.expectError(error.EmptyBlob, q8.decode(&bad_hdr));
    bad_hdr = fx_dot_bytes;
    std.mem.writeInt(u32, bad_hdr[72..76], 0, .little);
    try std.testing.expectError(error.InvalidPartCount, q8.decode(&bad_hdr));
    bad_hdr = fx_dot_bytes;
    std.mem.writeInt(u32, bad_hdr[72..76], 4, .little); // > row_count=3
    try std.testing.expectError(error.InvalidPartCount, q8.decode(&bad_hdr));

    // Truncated at every byte length + trailing byte
    for (0..fx_dot_bytes.len) |n| {
        if (q8.decode(fx_dot_bytes[0..n])) |_| return error.TruncationAccepted else |_| {}
    }
    var trail: [fx_dot_bytes.len + 1]u8 = undefined;
    @memcpy(trail[0..fx_dot_bytes.len], &fx_dot_bytes);
    trail[fx_dot_bytes.len] = 0;
    try std.testing.expectError(error.TrailingByte, q8.decode(&trail));

    // Codes out of -127..127 (code == -128 = 0x80)
    const dec_dot = try q8.decode(&fx_dot_bytes);
    var bad_code = fx_dot_bytes;
    bad_code[dec_dot.codes_offset + 1] = 0x80;
    restampDigest(&bad_code);
    try std.testing.expectError(error.InvalidCode, q8.decode(&bad_code));
    // Also refused in dotCodes
    const t_bad = [_]i8{ 1, -128 };
    const u_ok = [_]i16{ 1, 1 };
    const t_ok = [_]i8{ 1, 1 };
    const u_bad = [_]i16{ 1, -32768 };
    try std.testing.expectError(error.InvalidCode, q8.dotCodes(&t_bad, &u_ok));
    try std.testing.expectError(error.InvalidCode, q8.dotCodes(&t_ok, &u_bad));

    // Invalid exponent (-150, 123)
    var bad_exp = fx_dot_bytes;
    std.mem.writeInt(i16, bad_exp[dec_dot.exponents_offset..][0..2], -150, .little);
    restampDigest(&bad_exp);
    try std.testing.expectError(error.InvalidExponent, q8.decode(&bad_exp));
    bad_exp = fx_dot_bytes;
    std.mem.writeInt(i16, bad_exp[dec_dot.exponents_offset..][0..2], 123, .little);
    restampDigest(&bad_exp);
    try std.testing.expectError(error.InvalidExponent, q8.decode(&bad_exp));

    // Invalid stats: NaN, -0.0, negative, norm2_lo == +Inf, norm2_lo > norm2_hi
    for ([_]u32{ 0x7fc0_0000, 0x8000_0000, 0xbf80_0000 }) |bad_bits| {
        var mut = fx_dot_bytes;
        std.mem.writeInt(u32, mut[dec_dot.stats_offset..][0..4], bad_bits, .little);
        restampDigest(&mut);
        try std.testing.expectError(error.InvalidStat, q8.decode(&mut));
    }
    const dec_l2 = try q8.decode(&fx_l2_bytes);
    var bad_n2 = fx_l2_bytes;
    std.mem.writeInt(u32, bad_n2[dec_l2.stats_offset + 8 ..][0..4], 0x7f80_0000, .little); // norm2_lo = +Inf
    restampDigest(&bad_n2);
    try std.testing.expectError(error.InvalidStat, q8.decode(&bad_n2));
    bad_n2 = fx_l2_bytes;
    std.mem.writeInt(u32, bad_n2[dec_l2.stats_offset + 8 ..][0..4], @bitCast(@as(f32, 2.0)), .little);
    std.mem.writeInt(u32, bad_n2[dec_l2.stats_offset + 12 ..][0..4], @bitCast(@as(f32, 1.0)), .little);
    restampDigest(&bad_n2);
    try std.testing.expectError(error.InvalidStat, q8.decode(&bad_n2));

    // Build refusals: NonFinite, ZeroNorm (cosine), short buffer untouched, MetricMismatch
    const v_nan = [_]f32{ 1.0, std.math.nan(f32) };
    const v_inf = [_]f32{ 1.0, std.math.inf(f32) };
    const v_zero = [_]f32{ 0.0, 0.0 };
    const v_ok = [_]f32{ 1.0, 2.0 };
    const p1 = [_]q8.PartRange{.{ .first_row = 0, .row_count = 1 }};
    var out_buf: [256]u8 = @splat(0xCC);
    try std.testing.expectError(error.NonFinite, q8.build(.{ .truth_digest = truth_dig, .metric = .dot, .dims = 2, .parts = &p1, .vectors = &.{&v_nan} }, &out_buf));
    try std.testing.expectError(error.NonFinite, q8.build(.{ .truth_digest = truth_dig, .metric = .dot, .dims = 2, .parts = &p1, .vectors = &.{&v_inf} }, &out_buf));
    try std.testing.expectError(error.ZeroNorm, q8.build(.{ .truth_digest = truth_dig, .metric = .cosine, .dims = 2, .parts = &p1, .vectors = &.{&v_zero} }, &out_buf));
    const need = try q8.encodedLen(.dot, 2, 1, 1);
    try std.testing.expectError(error.Truncated, q8.build(.{ .truth_digest = truth_dig, .metric = .dot, .dims = 2, .parts = &p1, .vectors = &.{&v_ok} }, out_buf[0 .. need - 1]));
    try std.testing.expectEqual(@as(u8, 0xCC), out_buf[0]);

    var q_u2: [2]i16 = @splat(0x5555);
    try std.testing.expectError(error.NonFinite, q8.prepareQuery(.dot, &v_nan, &q_u2));
    try std.testing.expectError(error.ZeroNorm, q8.prepareQuery(.cosine, &v_zero, &q_u2));
    try std.testing.expectEqual(@as(i16, 0x5555), q_u2[0]); // untouched on error

    var q_u3: [3]i16 = undefined;
    const pq_cos = try q8.prepareQuery(.cosine, &.{ 1.0, 2.0, 3.0 }, &q_u3);
    try std.testing.expectError(error.MetricMismatch, dec_dot.scoreRow(0, 0, pq_cos, &q_u3));
}

// ---- 6. Seeded decoder fuzz (>= 10^5 inputs) ----

test "fuzz: 100000 seeded decoder inputs, no crash, every accept re-encodes identically" {
    var prng = std.Random.DefaultPrng.init(0xCA709_F004);
    const rnd = prng.random();
    var accepted: usize = 0;
    var buf: [512]u8 = undefined;
    var rebuf: [512]u8 = undefined;
    const fixtures = [_][]const u8{ &fx_dot_bytes, &fx_cos_bytes, &fx_l2_bytes };

    for (0..100_000) |i| {
        const slice: []const u8 = switch (i % 4) {
            0 => blk: { // pure noise
                const n = rnd.uintLessThan(usize, buf.len);
                rnd.bytes(buf[0..n]);
                break :blk buf[0..n];
            },
            1 => blk: { // noise behind valid framing
                const n = q8.framing_bytes + rnd.uintLessThan(usize, buf.len - q8.framing_bytes);
                rnd.bytes(buf[0..n]);
                @memcpy(buf[0..q8.framing_bytes], fx_dot_bytes[0..q8.framing_bytes]);
                break :blk buf[0..n];
            },
            2 => blk: { // mutated fixture (with occasional restamped digest)
                const src = fixtures[rnd.uintLessThan(usize, fixtures.len)];
                var n = src.len;
                @memcpy(buf[0..n], src);
                for (0..rnd.intRangeAtMost(usize, 1, 3)) |_| {
                    buf[rnd.uintLessThan(usize, n)] = rnd.int(u8);
                }
                if (rnd.uintLessThan(u8, 4) == 0 and n >= q8.digest_bytes) {
                    restampDigest(buf[0..n]);
                }
                switch (rnd.uintLessThan(u8, 4)) {
                    0 => n -|= rnd.uintLessThan(usize, 8),
                    1 => if (n < buf.len) {
                        buf[n] = rnd.int(u8);
                        n += 1;
                    },
                    else => {},
                }
                break :blk buf[0..n];
            },
            else => blk: { // valid random blob across all 3 metrics
                const metric: q8.Metric = @enumFromInt(rnd.uintLessThan(u8, 3));
                const dims: u32 = rnd.intRangeAtMost(u32, 1, 4);
                var v0: [4]f32 = undefined;
                var v1: [4]f32 = undefined;
                for (0..dims) |d| {
                    v0[d] = (rnd.float(f32) - 0.5) * 20.0;
                    v1[d] = (rnd.float(f32) - 0.5) * 20.0;
                }
                if (metric == .cosine) {
                    v0[0] = 1.0;
                    v1[0] = -1.0;
                }
                const rcnt: usize = rnd.intRangeAtMost(usize, 1, 2);
                const pcnt: usize = if (rcnt == 2 and rnd.boolean()) 2 else 1;
                const p_arr = if (pcnt == 1)
                    [_]q8.PartRange{ .{ .first_row = 0, .row_count = @intCast(rcnt) }, undefined }
                else
                    [_]q8.PartRange{ .{ .first_row = 0, .row_count = 1 }, .{ .first_row = 1, .row_count = 1 } };
                const vecs_arr = [_][]const f32{ v0[0..dims], v1[0..dims] };
                const enc = try q8.build(.{
                    .truth_digest = truth_dig,
                    .metric = metric,
                    .dims = dims,
                    .parts = p_arr[0..pcnt],
                    .vectors = vecs_arr[0..rcnt],
                }, &buf);
                break :blk enc;
            },
        };

        const blob = q8.decode(slice) catch continue;
        accepted += 1;
        const again = try blob.reencode(&rebuf);
        try std.testing.expectEqualSlices(u8, slice, again);
    }
    try std.testing.expect(accepted >= 25_000);
}

// ---- 7. 10^7 seeded Stage Q soundness property test (all 3 metrics, dims 1..1,024, zero misses) ----

fn genCoord(rnd: std.Random, regime: u3) f32 {
    return switch (regime) {
        0 => (rnd.float(f32) - 0.5) * 2.0, // unit-ish
        1 => (rnd.float(f32) - 0.5) * 1000.0, // moderate
        2 => blk: { // wide exponent range (-60..+60)
            const exp: u32 = @intCast(rnd.intRangeAtMost(i32, 67, 187));
            const mant: u32 = rnd.int(u32) & 0x007f_ffff;
            const sign: u32 = @as(u32, rnd.int(u1)) << 31;
            break :blk @bitCast(sign | (exp << 23) | mant);
        },
        3 => blk: { // subnormals and tiny normals
            const sign: u32 = @as(u32, rnd.int(u1)) << 31;
            const bits: u32 = rnd.int(u32) & 0x01ff_ffff;
            break :blk @bitCast(sign | bits);
        },
        4 => blk: { // extreme large normals (near 2^120..max_f32)
            const exp: u32 = @intCast(rnd.intRangeAtMost(u32, 240, 254));
            const mant: u32 = rnd.int(u32) & 0x007f_ffff;
            const sign: u32 = @as(u32, rnd.int(u1)) << 31;
            break :blk @bitCast(sign | (exp << 23) | mant);
        },
        5 => blk: { // sparse with -0.0 and +0.0
            const pick = rnd.uintLessThan(u8, 8);
            break :blk switch (pick) {
                0 => 0.0,
                1 => @bitCast(@as(u32, 0x8000_0000)),
                2 => 127.5,
                3 => -127.5,
                else => (rnd.float(f32) - 0.5) * 16.0,
            };
        },
        6 => blk: { // near-clamping / power-of-two multiples
            const exp: u32 = @intCast(rnd.intRangeAtMost(u32, 1, 250));
            const sign: u32 = @as(u32, rnd.int(u1)) << 31;
            break :blk @bitCast(sign | (exp << 23));
        },
        7 => rnd.floatNorm(f32), // Gaussian
    };
}

test "property: 10^7 seeded Stage Q cases across all 3 metrics and dims 1..1024 (zero misses)" {
    const total_cases: u64 = 10_000_000;
    const num_threads: usize = 8;
    const cases_per_thread: u64 = total_cases / num_threads;
    comptime std.debug.assert(cases_per_thread * num_threads == total_cases);

    const Worker = struct {
        tid: usize,
        checked: u64 = 0,
        intervals: u64 = 0,
        needs_exact: u64 = 0,
        max_dim_seen: u32 = 0,
        min_dim_seen: u32 = 1025,
        failed: bool = false,

        fn run(self: *@This()) void {
            var prng = std.Random.DefaultPrng.init(0xCA709_10E7_0000 +% @as(u64, self.tid) *% 0x9E37_79B9_7F4A_7C15);
            const rnd = prng.random();

            const batch_rows: usize = 16;
            const batch_queries: usize = 16; // 256 cases per batch
            const max_d: usize = 1024;

            var row_storage: [batch_rows * max_d]f32 = undefined;
            var row_slices: [batch_rows][]const f32 = undefined;
            var query_storage: [batch_queries * max_d]f32 = undefined;
            var u_buf: [batch_queries * max_d]i16 = undefined;
            var pqs: [batch_queries]q8.PreparedQuery = undefined;
            var blob_buf: [q8.header_bytes + 4 + batch_rows * (max_d + 16) + q8.digest_bytes]u8 = undefined;

            var batch_idx: u64 = 0;
            while (self.checked < cases_per_thread) : (batch_idx += 1) {
                const metric: q8.Metric = @enumFromInt(@as(u8, @intCast((batch_idx + self.tid) % 3)));
                // Cover every single dimension in 1..1024 deterministically, weighted so 10^7 cases
                // finish promptly while still thoroughly testing every dim up to 1024!
                const dims: u32 = blk: {
                    if (batch_idx < 1024) {
                        // The first 1024 batches of every thread hit every dim 1..1024.
                        // 1024 batches * 256 = 262,144 cases at an average dim of 512.5 per thread:
                        // 16 rows x 16 queries only on small and medium dims, 4x4 on large dims.
                        break :blk @intCast(batch_idx + 1);
                    }
                    const bucket = rnd.uintLessThan(u8, 20);
                    if (bucket < 14) break :blk rnd.intRangeAtMost(u32, 1, 8);
                    if (bucket < 18) break :blk rnd.intRangeAtMost(u32, 9, 64);
                    break :blk rnd.intRangeAtMost(u32, 65, 1024);
                };
                if (dims > self.max_dim_seen) self.max_dim_seen = dims;
                if (dims < self.min_dim_seen) self.min_dim_seen = dims;

                const nrows: usize = if (dims <= 16) 16 else if (dims <= 64) 8 else 2;
                const nqueries: usize = if (dims <= 16) 16 else if (dims <= 64) 8 else 2;
                const regime: u3 = @truncate(batch_idx ^ self.tid);
                const q_regime: u3 = @truncate((batch_idx >> 3) +% self.tid);

                for (0..nrows) |r| {
                    const dst = row_storage[r * dims ..][0..dims];
                    var any_nz = false;
                    for (dst) |*slot| {
                        const v = genCoord(rnd, regime);
                        slot.* = v;
                        if (v != 0) any_nz = true;
                    }
                    if (metric == .cosine and !any_nz) dst[0] = 1.0;
                    row_slices[r] = dst;
                }

                const part_count: usize = if (nrows >= 2 and (batch_idx & 1) == 1) 2 else 1;
                const split_at: u32 = @intCast(nrows / 2);
                const parts_arr = if (part_count == 1)
                    [_]q8.PartRange{ .{ .first_row = 0, .row_count = @intCast(nrows) }, undefined }
                else
                    [_]q8.PartRange{
                        .{ .first_row = 0, .row_count = split_at },
                        .{ .first_row = split_at, .row_count = @intCast(nrows - split_at) },
                    };

                const enc = q8.build(.{
                    .truth_digest = truth_dig,
                    .metric = metric,
                    .dims = dims,
                    .parts = parts_arr[0..part_count],
                    .vectors = row_slices[0..nrows],
                }, &blob_buf) catch {
                    self.failed = true;
                    return;
                };
                const blob = q8.decode(enc) catch {
                    self.failed = true;
                    return;
                };

                for (0..nqueries) |qi| {
                    const qdst = query_storage[qi * dims ..][0..dims];
                    var any_nz = false;
                    for (qdst) |*slot| {
                        const v = genCoord(rnd, q_regime);
                        slot.* = v;
                        if (v != 0) any_nz = true;
                    }
                    if (metric == .cosine and !any_nz) qdst[0] = 1.0;
                    pqs[qi] = q8.prepareQuery(metric, qdst, u_buf[qi * dims ..][0..dims]) catch {
                        self.failed = true;
                        return;
                    };
                }

                for (0..nqueries) |qi| {
                    const q_slice = query_storage[qi * dims ..][0..dims];
                    const u_slice = u_buf[qi * dims ..][0..dims];
                    const pq = pqs[qi];
                    for (parts_arr[0..part_count], 0..) |p, pi| {
                        for (0..p.row_count) |k| {
                            if (self.checked >= cases_per_thread) return;
                            const r = p.first_row + k;
                            const ex = vea.score(toAccMetric(metric), q_slice, row_slices[r]) catch {
                                self.failed = true;
                                return;
                            };
                            const bnd = blob.scoreRow(pi, r, pq, u_slice) catch {
                                self.failed = true;
                                return;
                            };
                            switch (bnd) {
                                .interval => |iv| {
                                    verifyContainsExactReal(iv, ex) catch {
                                        self.failed = true;
                                        return;
                                    };
                                    self.intervals += 1;
                                },
                                .needs_exact => {
                                    self.needs_exact += 1;
                                },
                            }
                            self.checked += 1;
                        }
                    }
                }
            }
        }
    };

    var workers: [num_threads]Worker = undefined;
    var threads: [num_threads]std.Thread = undefined;
    for (&workers, 0..) |*w, i| {
        w.* = .{ .tid = i };
        threads[i] = try std.Thread.spawn(.{ .stack_size = 4 * 1024 * 1024 }, Worker.run, .{w});
    }
    for (threads) |t| t.join();

    var sum_checked: u64 = 0;
    var sum_intervals: u64 = 0;
    var max_d: u32 = 0;
    var min_d: u32 = 1025;
    for (workers) |w| {
        try std.testing.expect(!w.failed);
        sum_checked += w.checked;
        sum_intervals += w.intervals;
        if (w.max_dim_seen > max_d) max_d = w.max_dim_seen;
        if (w.min_dim_seen < min_d) min_d = w.min_dim_seen;
    }
    try std.testing.expectEqual(total_cases, sum_checked);
    try std.testing.expectEqual(@as(u32, 1), min_d);
    try std.testing.expectEqual(@as(u32, 1024), max_d);
    // Vast majority of cases must produce tight certified intervals, not .needs_exact.
    try std.testing.expect(sum_intervals > (total_cases * 9) / 10);
}

test "directed rounding primitives: TwoSum, Dekker TwoProduct, sqrt, div, f64ToF32, Acc" {
    // addUp / addDown around non-exact sums
    const a: f64 = 1.0;
    const tiny: f64 = 0x1p-100;
    try std.testing.expectEqual(q8.nextUp(1.0), q8.addUp(a, tiny));
    try std.testing.expectEqual(1.0, q8.addDown(a, tiny));
    try std.testing.expectEqual(1.0, q8.addUp(a, -tiny));
    try std.testing.expectEqual(q8.nextDown(1.0), q8.addDown(a, -tiny));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @bitCast(q8.addDown(1.0, -1.0)))); // exact zero is +0.0

    // mulUp / mulDown around non-exact product
    const x: f64 = 1.0 + 0x1p-52;
    const p_up = try q8.mulUp(x, x);
    const p_dn = try q8.mulDown(x, x);
    try std.testing.expect(p_dn < p_up);
    try std.testing.expectEqual(q8.nextUp(p_dn), p_up);

    // sqrtUp / sqrtDown around 2.0 and exact square 9.0
    const s2_up = try q8.sqrtUp(2.0);
    const s2_dn = try q8.sqrtDown(2.0);
    try std.testing.expect(s2_dn < s2_up and q8.nextUp(s2_dn) == s2_up);
    try std.testing.expectEqual(3.0, try q8.sqrtUp(9.0));
    try std.testing.expectEqual(3.0, try q8.sqrtDown(9.0));

    // divUp / divDown: positive, negative, exact, tiny < 2^-400, ultra-tiny < 2^-900
    const d_up = try q8.divUp(1.0, 3.0);
    const d_dn = try q8.divDown(1.0, 3.0);
    try std.testing.expect(d_dn < d_up and q8.nextUp(d_dn) == d_up);
    const nd_up = try q8.divUp(-1.0, 3.0);
    const nd_dn = try q8.divDown(-1.0, 3.0);
    try std.testing.expect(nd_dn < nd_up and q8.nextUp(nd_dn) == nd_up);
    try std.testing.expectEqual(-d_dn, nd_up);
    try std.testing.expectEqual(-d_up, nd_dn);
    // Tiny ratio < 2^-400 (scaled exact path)
    const t_up = try q8.divUp(0x1p-350, 3.0 * 0x1p100);
    const t_dn = try q8.divDown(0x1p-350, 3.0 * 0x1p100);
    try std.testing.expect(t_dn > 0.0 and t_dn < t_up and q8.nextUp(t_dn) == t_up);
    // Ultra-tiny ratio < 2^-900
    try std.testing.expectEqual(@as(f64, 0.0), try q8.divDown(0x1p-800, 0x1p200));
    try std.testing.expectEqual(@as(f64, 0x1p-899), try q8.divUp(0x1p-800, 0x1p200));
    try std.testing.expectEqual(@as(f64, -0x1p-899), try q8.divDown(-0x1p-800, 0x1p200));
    try std.testing.expectEqual(@as(f64, 0.0), try q8.divUp(-0x1p-800, 0x1p200));

    // f64ToF32Up / f64ToF32Down: subnormal, exact, max_f32, overflow to +Inf
    const min_sub_f32: f32 = @bitCast(@as(u32, 1));
    try std.testing.expectEqual(@as(f32, 0.0), q8.f64ToF32Down(0x1p-298));
    try std.testing.expectEqual(min_sub_f32, q8.f64ToF32Up(0x1p-298));
    try std.testing.expectEqual(std.math.floatMax(f32), q8.f64ToF32Down(0x1p128));
    try std.testing.expect(std.math.isPositiveInf(q8.f64ToF32Up(0x1p128)));

    // accSqrtToF32Up: exact square of f32 returns that exact f32, plus 2^-298 bumps by 1 ULP
    const exact_v = [_]f32{ 3.0, 4.0 };
    const acc25 = try vea.squaredNorm(&exact_v);
    try std.testing.expectEqual(@as(f32, 5.0), q8.accSqrtToF32Up(acc25));
    const tiny_plus = [_]f32{ 3.0, 4.0, min_sub_f32 };
    const acc25_plus = try vea.squaredNorm(&tiny_plus);
    try std.testing.expectEqual(std.math.nextAfter(f32, 5.0, std.math.inf(f32)), q8.accSqrtToF32Up(acc25_plus));
}

test "Lemma A hint independence: arbitrary/hostile codes with rigorous rho_up still contain exact score" {
    var prng = std.Random.DefaultPrng.init(0xCA709_A004);
    const rnd = prng.random();
    const dims: usize = 32;
    var o: [dims]f32 = undefined;
    var u_norm: [dims]f32 = undefined;
    var q: [dims]f32 = undefined;
    var u_q: [dims]i16 = undefined;
    var bad_t: [dims]i8 = undefined;

    for (0..3_000) |case_i| {
        const metric: q8.Metric = @enumFromInt(@as(u8, @intCast(case_i % 3)));
        for (&o, &q) |*ov, *qv| {
            ov.* = (rnd.float(f32) - 0.5) * 10.0;
            qv.* = (rnd.float(f32) - 0.5) * 10.0;
        }
        if (metric == .cosine) {
            o[0] = 1.0;
            q[0] = -1.0;
            try q8.normalizeRow(&o, &u_norm);
        }
        const target: []const f32 = if (metric == .cosine) &u_norm else &o;

        // Pick completely arbitrary/adversarial codes in [-127, 127] and exponent e in [-10, 5]
        const e: i16 = rnd.intRangeAtMost(i16, -10, 5);
        const scale64 = q8.pow2(e);
        var res_acc: vea.Acc = .{};
        var t_sq: u64 = 0;
        for (target, &bad_t) |tv, *ti| {
            const c = rnd.intRangeAtMost(i8, -127, 127);
            ti.* = c;
            const mag: u64 = @abs(c);
            t_sq += mag * mag;
            const d_f32: f32 = @floatCast(@as(f64, @floatFromInt(c)) * scale64);
            try res_acc.addSquaredDifference(tv, d_f32);
        }
        var stats: q8.RowStats = .{
            .rho_up = q8.accSqrtToF32Up(res_acc),
            .dnorm_up = if (t_sq == 0) 0.0 else q8.f64ToF32Up(scale64 * (try q8.sqrtUp(@floatFromInt(t_sq)))),
        };
        if (metric == .squared_l2) {
            const on2 = try vea.squaredNorm(&o);
            stats.norm2_lo = q8.f64ToF32Down(q8.roundAccToF64Down(on2));
            stats.norm2_hi = q8.f64ToF32Up(q8.roundAccToF64Up(on2));
        }

        const pq = try q8.prepareQuery(metric, &q, &u_q);
        const bnd = try q8.stageQInterval(metric, e, &bad_t, stats, pq, &u_q);
        const ex = try vea.score(toAccMetric(metric), &q, &o);
        try verifyContainsExact(bnd.interval, ex);
    }
}
