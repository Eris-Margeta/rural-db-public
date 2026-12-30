//! V-EXACT-ACC: exact canonical vector scores (VECTOR-DECISIONS D1, score_rule = 1).
//!
//! Pure and allocation-free. Every score is an exact signed fixed-point integer in a
//! 576-bit accumulator (9 little-endian u64 limbs, two's complement, LSB = 2^-298),
//! valid for dimension N <= 2^16 (D1.2). Additions are exact integer additions, so
//! the result does not depend on term order, SIMD width, threads or hardware.
//! Cosine is ordered without sqrt by K(v) = sign(dot) * dot^2 / |v|^2 (D1.3), and
//! every label is RNE64 of the exact value (D1.5).
//!
//! Input domain: canonical finite f32 values (D3). NaN and +-Inf are refused.
//! -0.0 and +0.0 contribute exactly zero.
//!
//! Pure functions only.
const std = @import("std");

pub const score_rule: u32 = 1;
pub const limb_count: usize = 9;
pub const width_bits: usize = 64 * limb_count;
/// The accumulator value is signed_integer(limbs) * 2^lsb_exponent.
pub const lsb_exponent: i32 = -298;
pub const max_dims: usize = 1 << 16;

pub const Error = error{ DimensionMismatch, TooManyDimensions, NonFiniteInput, ZeroNorm };
pub const Metric = enum { dot, cosine, squared_l2 };
pub const Limbs = [limb_count]u64;

/// A finite f32 written as (-1)^negative * m * 2^(shift - 149), with m < 2^24 and
/// shift in [0, 253]; the integer m * 2^shift is the value in units of 2^-149.
const Parts = struct { negative: bool, m: u64, shift: u32 };

fn parts(x: f32) Error!Parts {
    const bits: u32 = @bitCast(x);
    const negative = (bits >> 31) != 0;
    const field: u32 = (bits >> 23) & 0xff;
    const fraction: u32 = bits & 0x7fffff;
    if (field == 0xff) return error.NonFiniteInput;
    if (field == 0) return .{ .negative = negative, .m = fraction, .shift = 0 };
    return .{ .negative = negative, .m = fraction | (@as(u32, 1) << 23), .shift = field - 1 };
}

/// Exact signed fixed-point accumulator: value = signed(limbs) * 2^-298.
pub const Acc = struct {
    limbs: Limbs = [_]u64{0} ** limb_count,

    pub fn isZero(self: Acc) bool {
        for (self.limbs) |limb| if (limb != 0) return false;
        return true;
    }

    pub fn isNegative(self: Acc) bool {
        return (self.limbs[limb_count - 1] >> 63) != 0;
    }

    /// -1, 0 or 1.
    pub fn signum(self: Acc) i2 {
        if (self.isNegative()) return -1;
        if (self.isZero()) return 0;
        return 1;
    }

    /// |value| in units of 2^-298 (unsigned; never exceeds 2^575 for valid sums).
    pub fn magnitude(self: Acc) Limbs {
        var out = self.limbs;
        if (!self.isNegative()) return out;
        var carry: u1 = 1;
        for (&out) |*limb| {
            const sum = @addWithOverflow(~limb.*, @as(u64, carry));
            limb.* = sum[0];
            carry = sum[1];
        }
        return out;
    }

    /// Exact order of the two signed values.
    pub fn order(a: Acc, b: Acc) std.math.Order {
        const an = a.isNegative();
        const bn = b.isNegative();
        if (an != bn) return if (an) .lt else .gt;
        // Same sign: two's complement order equals unsigned order of the limbs.
        return cmpUnsigned(&a.limbs, &b.limbs);
    }

    /// Adds (negate ? -1 : +1) * mag * 2^shift, in units of 2^-298.
    /// mag < 2^49 and shift <= 507, so the term spans at most limbs shift/64 and shift/64 + 1.
    fn addTerm(self: *Acc, mag: u64, shift: u32, negate: bool) void {
        if (mag == 0) return;
        std.debug.assert(mag < (@as(u64, 1) << 49));
        std.debug.assert(shift <= 507);
        const index: usize = shift / 64;
        const offset: u7 = @intCast(shift % 64);
        const wide: u128 = @as(u128, mag) << offset;
        const term = [2]u64{ @truncate(wide), @truncate(wide >> 64) };
        var carry: u1 = 0;
        var i: usize = index;
        while (i < limb_count) : (i += 1) {
            const k = i - index;
            const t: u64 = if (k < 2) term[k] else 0;
            if (k >= 2 and carry == 0) break;
            if (negate) {
                const d1 = @subWithOverflow(self.limbs[i], t);
                const d2 = @subWithOverflow(d1[0], @as(u64, carry));
                self.limbs[i] = d2[0];
                carry = d1[1] | d2[1];
            } else {
                const s1 = @addWithOverflow(self.limbs[i], t);
                const s2 = @addWithOverflow(s1[0], @as(u64, carry));
                self.limbs[i] = s2[0];
                carry = s1[1] | s2[1];
            }
        }
        // A carry or borrow out of limb 8 is the two's complement wrap; the D1.2 width
        // bound (573 <= 576 bits for N <= 2^16) keeps every partial sum in range.
    }

    /// self += a * b, exactly.
    pub fn addProduct(self: *Acc, a: f32, b: f32) Error!void {
        const pa = try parts(a);
        const pb = try parts(b);
        self.addTerm(pa.m * pb.m, pa.shift + pb.shift, pa.negative != pb.negative);
    }

    /// self += (a - b)^2, exactly, as a^2 + b^2 - 2ab.
    pub fn addSquaredDifference(self: *Acc, a: f32, b: f32) Error!void {
        const pa = try parts(a);
        const pb = try parts(b);
        self.addTerm(pa.m * pa.m, 2 * pa.shift, false);
        self.addTerm(pb.m * pb.m, 2 * pb.shift, false);
        // -2ab: magnitude m_a*m_b at shift + 1, negated when ab is positive.
        self.addTerm(pa.m * pb.m, pa.shift + pb.shift + 1, pa.negative == pb.negative);
    }

    /// RNE64 of the exact value (D1.5). An exact zero is +0.0.
    pub fn label(self: Acc) f64 {
        const mag = self.magnitude();
        return roundToF64(self.isNegative(), &mag, lsb_exponent);
    }
};

fn checkDims(q: []const f32, v: []const f32) Error!void {
    if (q.len != v.len) return error.DimensionMismatch;
    if (q.len > max_dims) return error.TooManyDimensions;
}

/// Exact dot = sum q[i] * v[i].
pub fn dot(q: []const f32, v: []const f32) Error!Acc {
    try checkDims(q, v);
    var acc: Acc = .{};
    for (q, v) |a, b| try acc.addProduct(a, b);
    return acc;
}

/// Exact squared_l2 = sum (q[i] - v[i])^2.
pub fn squaredL2(q: []const f32, v: []const f32) Error!Acc {
    try checkDims(q, v);
    var acc: Acc = .{};
    for (q, v) |a, b| try acc.addSquaredDifference(a, b);
    return acc;
}

/// Exact |v|^2.
pub fn squaredNorm(v: []const f32) Error!Acc {
    if (v.len > max_dims) return error.TooManyDimensions;
    var acc: Acc = .{};
    for (v) |b| try acc.addProduct(b, b);
    return acc;
}

/// One exact row score. For cosine, `value` is the exact dot, `v_norm` is |v|^2 and
/// `q_norm` is |q|^2 (used only by the label; it is common to all rows of one query).
pub const Exact = struct {
    metric: Metric,
    value: Acc,
    v_norm: Acc = .{},
    q_norm: Acc = .{},
};

pub fn score(metric: Metric, q: []const f32, v: []const f32) Error!Exact {
    switch (metric) {
        .dot => return .{ .metric = .dot, .value = try dot(q, v) },
        .squared_l2 => return .{ .metric = .squared_l2, .value = try squaredL2(q, v) },
        .cosine => {
            const d = try dot(q, v);
            const qn = try squaredNorm(q);
            const vn = try squaredNorm(v);
            if (qn.isZero() or vn.isZero()) return error.ZeroNorm;
            return .{ .metric = .cosine, .value = d, .v_norm = vn, .q_norm = qn };
        },
    }
}

/// Exact order of the scores s(a) and s(b) of two rows for the same query and metric.
/// For cosine this compares K = sign(dot) * dot^2 / |v|^2 by cross-multiplication (D1.3).
pub fn compareScore(a: Exact, b: Exact) std.math.Order {
    std.debug.assert(a.metric == b.metric);
    if (a.metric != .cosine) return Acc.order(a.value, b.value);
    std.debug.assert(std.mem.eql(u64, &a.q_norm.limbs, &b.q_norm.limbs));
    const sa = a.value.signum();
    const sb = b.value.signum();
    if (sa != sb) return std.math.order(sa, sb);
    if (sa == 0) return .eq;
    const da = a.value.magnitude();
    const db = b.value.magnitude();
    var da2: [2 * limb_count]u64 = undefined;
    var db2: [2 * limb_count]u64 = undefined;
    mulInto(&da2, &da, &da);
    mulInto(&db2, &db, &db);
    var lhs: [3 * limb_count]u64 = undefined; // D_a^2 * M_b
    var rhs: [3 * limb_count]u64 = undefined; // D_b^2 * M_a
    mulInto(&lhs, &da2, &b.v_norm.limbs);
    mulInto(&rhs, &db2, &a.v_norm.limbs);
    const o = cmpUnsigned(&lhs, &rhs);
    // Both positive: larger D^2/M is larger K. Both negative: K = -D^2/M, reversed.
    return if (sa > 0) o else o.invert();
}

/// D1.4 total order: .lt means row a ranks before row b. dot and cosine rank
/// descending, squared_l2 ascending; exactly equal scores rank by lesser id bytes.
pub fn rank(a: Exact, a_id: []const u8, b: Exact, b_id: []const u8) std.math.Order {
    const o = compareScore(a, b);
    if (o != .eq) return switch (a.metric) {
        .squared_l2 => o,
        .dot, .cosine => o.invert(),
    };
    return std.mem.order(u8, a_id, b_id);
}

/// The D1.5 label RNE64(s) of one exact row score.
pub fn labelOf(s: Exact) f64 {
    return switch (s.metric) {
        .dot, .squared_l2 => s.value.label(),
        .cosine => cosineLabel(s.value, s.q_norm, s.v_norm),
    };
}

// ---------------------------------------------------------------------------
// Unsigned big-integer helpers on little-endian u64 slices (fixed buffers only).

fn cmpUnsigned(a: []const u64, b: []const u64) std.math.Order {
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

fn bitLen(a: []const u64) usize {
    var i: usize = a.len;
    while (i > 0) {
        i -= 1;
        if (a[i] != 0) return 64 * i + (64 - @as(usize, @clz(a[i])));
    }
    return 0;
}

fn bitAt(a: []const u64, i: usize) bool {
    if (i / 64 >= a.len) return false;
    const off: u6 = @intCast(i % 64);
    return ((a[i / 64] >> off) & 1) != 0;
}

/// True when any of bits [0, n) is set.
fn anyBelow(a: []const u64, n: usize) bool {
    const full = n / 64;
    for (a[0..@min(full, a.len)]) |limb| if (limb != 0) return true;
    const rem = n % 64;
    if (rem == 0 or full >= a.len) return false;
    const mask = (@as(u64, 1) << @as(u6, @intCast(rem))) - 1;
    return (a[full] & mask) != 0;
}

/// Bits [start, start + count) as an integer, count <= 64.
fn extractBits(a: []const u64, start: usize, count: usize) u64 {
    std.debug.assert(count >= 1 and count <= 64);
    const index = start / 64;
    const off: u6 = @intCast(start % 64);
    var value: u64 = if (index < a.len) a[index] >> off else 0;
    if (off != 0 and index + 1 < a.len) value |= a[index + 1] << @as(u6, @intCast(64 - @as(u7, off)));
    if (count == 64) return value;
    return value & ((@as(u64, 1) << @as(u6, @intCast(count))) - 1);
}

/// out = a * b (schoolbook); out.len >= a.len + b.len.
fn mulInto(out: []u64, a: []const u64, b: []const u64) void {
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

/// Wide enough for every scaled comparison in cosineLabel (see the bound there).
const wide_limbs: usize = 48;
const Wide = [wide_limbs]u64;

/// out = a << n; asserts the result fits.
fn shiftInto(out: *Wide, a: []const u64, n: usize) void {
    std.debug.assert(bitLen(a) + n <= 64 * wide_limbs);
    @memset(out, 0);
    const limb_shift = n / 64;
    const off: u6 = @intCast(n % 64);
    for (a, 0..) |x, i| {
        if (x == 0) continue;
        out[i + limb_shift] |= x << off;
        if (off != 0) {
            const hi = x >> @as(u6, @intCast(64 - @as(u7, off)));
            if (hi != 0) out[i + limb_shift + 1] |= hi;
        }
    }
}

/// Order of a * 2^sa against b * 2^sb.
fn cmpScaled(a: []const u64, sa: usize, b: []const u64, sb: usize) std.math.Order {
    const common = @min(sa, sb);
    var wa: Wide = undefined;
    var wb: Wide = undefined;
    shiftInto(&wa, a, sa - common);
    shiftInto(&wb, b, sb - common);
    return cmpUnsigned(&wa, &wb);
}

/// RNE64 of (-1)^negative * mag * 2^exp. The callers' ranges keep the result a normal,
/// finite f64 (D1 corollaries: 2^-298 <= |s| < 2^274), or exactly zero (+0.0).
fn roundToF64(negative: bool, mag: []const u64, exp: i32) f64 {
    const len = bitLen(mag);
    if (len == 0) return 0.0;
    var mant: u64 = undefined;
    var e: i32 = exp; // value = mant * 2^e
    if (len <= 53) {
        mant = extractBits(mag, 0, len);
    } else {
        const drop = len - 53;
        mant = extractBits(mag, drop, 53);
        const round_bit = bitAt(mag, drop - 1);
        const sticky = anyBelow(mag, drop - 1);
        if (round_bit and (sticky or (mant & 1) == 1)) mant += 1;
        e += @as(i32, @intCast(drop));
        if (mant == (@as(u64, 1) << 53)) {
            mant >>= 1;
            e += 1;
        }
    }
    // Normalise mant to [2^52, 2^53); then value = (mant / 2^52) * 2^(e + 52).
    const ml: u32 = 64 - @as(u32, @clz(mant));
    const up: u32 = 53 - ml;
    mant <<= @as(u6, @intCast(up));
    e -= @as(i32, @intCast(up));
    const biased = e + 52 + 1023;
    std.debug.assert(biased >= 1 and biased <= 2046);
    const bits: u64 = (@as(u64, @intFromBool(negative)) << 63) |
        (@as(u64, @intCast(biased)) << 52) |
        (mant & ((@as(u64, 1) << 52) - 1));
    return @bitCast(bits);
}

/// RNE64(D / sqrt(Q * M)) exactly, with D = dot, Q = |q|^2, M = |v|^2 in units of 2^-298.
/// Let R = D^2, P = Q * M and t = |D| / sqrt(P), so 0 < t <= 1 (Cauchy-Schwarz).
/// Find k with 2^k <= t < 2^(k+1), then the largest m with m^2 * P <= R * 2^g, g = 104 - 2k
/// (m = floor(t * 2^(52 - k)) in [2^52, 2^53)), and round with the midpoint test
/// (2m + 1)^2 * P against R * 2^(g + 2). All tests are exact integer comparisons.
fn cosineLabel(d: Acc, q_norm: Acc, v_norm: Acc) f64 {
    std.debug.assert(!q_norm.isZero() and !v_norm.isZero());
    if (d.isZero()) return 0.0;
    const negative = d.isNegative();
    const dm = d.magnitude();
    var r: [2 * limb_count]u64 = undefined;
    var p: [2 * limb_count]u64 = undefined;
    mulInto(&r, &dm, &dm);
    mulInto(&p, &q_norm.limbs, &v_norm.limbs);
    // Exponent search. Start from the bit-length estimate, then fix it exactly.
    const lr: i64 = @intCast(bitLen(&r));
    const lp: i64 = @intCast(bitLen(&p));
    var k: i64 = @divFloor(lr - lp, 2);
    if (k > 0) k = 0;
    // Invariant wanted: P * 2^(2k) <= R  and  R < P * 2^(2k + 2) (or k = 0, since t <= 1).
    while (cmpPow(&p, 2 * k, &r) == .gt) k -= 1;
    while (k < 0 and cmpPow(&p, 2 * k + 2, &r) != .gt) k += 1;
    // Bound: |k| <= 600 (t >= 2^-575), and R * 2^g has about bitLen(P) + 104 <= 1250 bits.
    const g: usize = @intCast(104 - 2 * k);
    var lo: u64 = @as(u64, 1) << 52;
    var hi: u64 = @as(u64, 1) << 53;
    while (hi - lo > 1) {
        const mid = lo + (hi - lo) / 2;
        if (squareTimesP(mid, &p, &r, g) != .gt) lo = mid else hi = mid;
    }
    var m = lo;
    // Midpoint m + 1/2: compare (2m + 1)^2 * P with R * 2^(g + 2).
    const c = squareTimesP(2 * m + 1, &p, &r, g + 2);
    if (c == .lt or (c == .eq and (m & 1) == 1)) m += 1;
    var kk = k;
    if (m == (@as(u64, 1) << 53)) {
        m >>= 1;
        kk += 1;
    }
    std.debug.assert(kk <= 0 and kk >= -1022);
    const biased: u64 = @intCast(kk + 1023);
    const bits: u64 = (@as(u64, @intFromBool(negative)) << 63) | (biased << 52) | (m & ((@as(u64, 1) << 52) - 1));
    return @bitCast(bits);
}

/// Order of P * 2^e against R, for a signed exponent e.
fn cmpPow(p: []const u64, e: i64, r: []const u64) std.math.Order {
    if (e >= 0) return cmpScaled(p, @intCast(e), r, 0);
    return cmpScaled(p, 0, r, @intCast(-e));
}

/// Order of x^2 * P against R * 2^shift, for x < 2^54.
fn squareTimesP(x: u64, p: []const u64, r: []const u64, shift: usize) std.math.Order {
    const sq: u128 = @as(u128, x) * @as(u128, x);
    const xs = [2]u64{ @truncate(sq), @truncate(sq >> 64) };
    var lhs: [2 * limb_count + 2]u64 = undefined;
    mulInto(&lhs, &xs, p);
    return cmpScaled(&lhs, 0, r, shift);
}
