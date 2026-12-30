//! V-LABEL-RNE64: the D1.5 / D5.4 label RNE64(s) of an exact score, with explicit
//! midpoint detection (VECTOR-DECISIONS D1.5, D2.7, D5.4).
//!
//! Pure and allocation-free; fixed stack buffers only. Depends only on the public
//! API of vector_exact_acc.zig (V-EXACT-ACC r2) and changes nothing there.
//!
//! Every label reports where the exact magnitude |s| lies between the two adjacent
//! f64 magnitudes lo <= |s| < hi (hi = lo + one ulp):
//!   exact           |s| == lo (s is representable; the label is s itself)
//!   below_midpoint  lo < |s| < (lo + hi) / 2   -> label lo
//!   at_midpoint     |s| == (lo + hi) / 2       -> label is the one of lo, hi with an even significand
//!   above_midpoint  (lo + hi) / 2 < |s| < hi   -> label hi
//! Rounding up may carry into the next binade (hi = 2^(k+1)); that is handled.
//!
//! Range (roundDyadic): exact zero keeps the caller's sign (+0.0 or -0.0); a
//! nonzero value that rounds to zero is a signed zero; subnormals round on the
//! 2^-1074 grid; any value whose RNE64 is not finite (|s| >= 2^1024 - 2^970, the
//! midpoint above the largest finite value included, since that tie goes to the
//! even 2^1024) is refused with error.LabelOverflow, never returned as +-Inf.
//! Accumulator scores (|s| < 2^278) and cosine labels (|s| <= 1) never overflow.
//!
//! Pure functions only.
const std = @import("std");
const vea = @import("vector_exact_acc.zig");

pub const Position = enum { exact, below_midpoint, at_midpoint, above_midpoint };

pub const Label = struct {
    value: f64,
    position: Position,

    /// D2.7: true when the exact value is a rounding midpoint of two f64 values.
    pub fn isMidpoint(self: Label) bool {
        return self.position == .at_midpoint;
    }
};

pub const Error = error{ LabelOverflow, ZeroNorm, InvalidNorm, CosineAboveOne, LabelBracket };

const frac_mask: u64 = (@as(u64, 1) << 52) - 1;
const sign_bit: u64 = @as(u64, 1) << 63;
/// Exponent of the smallest subnormal quantum, and of the largest binade.
const min_quantum_exp: i64 = -1074;
const max_exp: i64 = 1023;

/// RNE64 of (-1)^negative * mag * 2^exp2, for an unsigned little-endian magnitude
/// of any length.
pub fn roundDyadic(negative: bool, mag: []const u64, exp2: i32) Error!Label {
    const len = bitLen(mag);
    if (len == 0) return .{ .value = zero(negative), .position = .exact };
    const l: i64 = @intCast(len);
    const e2: i64 = exp2;
    // Leading bit at 2^(l - 1 + e2) >= 2^1024 rounds to no finite value.
    if (l - 1 + e2 > max_exp) return error.LabelOverflow;
    // Number of low bits that do not fit: 53 significant bits, but never below 2^-1074.
    const cut = @max(l - 53, min_quantum_exp - e2);
    if (cut <= 0) return .{ .value = try encode(negative, extractBits(mag, 0, len), e2), .position = .exact };
    const c: usize = @intCast(cut);
    var mant: u64 = 0;
    var half = false;
    var sticky = false;
    if (c > len) {
        sticky = true; // 0 < |s| < half a quantum
    } else {
        if (c < len) mant = extractBits(mag, c, len - c);
        half = bitAt(mag, c - 1);
        sticky = anyBelow(mag, c - 1);
    }
    const position: Position = if (half)
        (if (sticky) .above_midpoint else .at_midpoint)
    else
        (if (sticky) .below_midpoint else .exact);
    if (position == .above_midpoint or (position == .at_midpoint and (mant & 1) == 1)) mant += 1;
    return .{ .value = try encode(negative, mant, e2 + cut), .position = position };
}

/// The label of a V-EXACT-ACC accumulator (dot or squared_l2). An exact zero is +0.0.
pub fn ofAcc(acc: vea.Acc) Label {
    const mag = acc.magnitude();
    // |s| < 2^576 * 2^-298 = 2^278, so the label is always finite and normal.
    return roundDyadic(acc.isNegative(), &mag, vea.lsb_exponent) catch unreachable;
}

/// The label of one exact row score, any metric.
pub fn ofExact(s: vea.Exact) Error!Label {
    return switch (s.metric) {
        .dot, .squared_l2 => ofAcc(s.value),
        .cosine => ofCosine(s.value, s.q_norm, s.v_norm),
    };
}

const n2 = 2 * vea.limb_count;

/// The label of cosine = D / sqrt(Q * M), with D = dot, Q = |q|^2 and M = |v|^2 as
/// V-EXACT-ACC accumulators. With R = D^2 and P = Q * M, t = |D| / sqrt(P) is
/// compared with any dyadic y = m * 2^e through R against m^2 * P * 2^(2e), exactly.
/// The V-EXACT-ACC label is used only as a candidate; the bracket lo <= t < hi and
/// the midpoint are proved here, and a candidate more than one ulp off is refused.
pub fn ofCosine(d: vea.Acc, q_norm: vea.Acc, v_norm: vea.Acc) Error!Label {
    if (q_norm.isNegative() or v_norm.isNegative()) return error.InvalidNorm;
    if (q_norm.isZero() or v_norm.isZero()) return error.ZeroNorm;
    if (d.isZero()) return .{ .value = 0.0, .position = .exact };
    const negative = d.isNegative();
    const dm = d.magnitude();
    var r: [n2]u64 = undefined;
    var p: [n2]u64 = undefined;
    mulInto(&r, &dm, &dm);
    mulInto(&p, &q_norm.limbs, &v_norm.limbs);
    // Cauchy-Schwarz holds for real vectors; arbitrary accumulators are checked.
    if (cmpShifted(&r, 0, &p, 0) == .gt) return error.CosineAboveOne;
    const candidate = @abs(vea.labelOf(.{ .metric = .cosine, .value = d, .v_norm = v_norm, .q_norm = q_norm }));
    var lo: f64 = undefined;
    var hi: f64 = undefined;
    switch (cmpT(&r, &p, candidate)) {
        .eq => return .{ .value = withSign(negative, candidate), .position = .exact },
        .lt => {
            hi = candidate;
            lo = stepDown(candidate);
            switch (cmpT(&r, &p, lo)) {
                .eq => return .{ .value = withSign(negative, lo), .position = .exact },
                .lt => return error.LabelBracket,
                .gt => {},
            }
        },
        .gt => {
            lo = candidate;
            hi = stepUp(candidate);
            switch (cmpT(&r, &p, hi)) {
                .eq => return .{ .value = withSign(negative, hi), .position = .exact },
                .gt => return error.LabelBracket,
                .lt => {},
            }
        },
    }
    // Midpoint (lo + hi) / 2 = (m_lo + m_hi * 2^(e_hi - e_lo)) * 2^(e_lo - 1); it has
    // at most 54 significant bits (hi may sit in the next binade).
    const a = decompose(lo);
    const b = decompose(hi);
    const shift: u6 = @intCast(b.e - a.e); // 0, or 1 across a binade
    const mid_m = a.m + (b.m << shift);
    const position: Position = switch (cmpTm(&r, &p, mid_m, a.e - 1)) {
        .lt => .below_midpoint,
        .eq => .at_midpoint,
        .gt => .above_midpoint,
    };
    const lo_bits: u64 = @bitCast(lo);
    const value = switch (position) {
        .below_midpoint => lo,
        .above_midpoint => hi,
        .at_midpoint => if ((lo_bits & 1) == 0) lo else hi,
        .exact => unreachable,
    };
    return .{ .value = withSign(negative, value), .position = position };
}

// ---------------------------------------------------------------------------
// f64 helpers.

fn zero(negative: bool) f64 {
    return @bitCast(if (negative) sign_bit else @as(u64, 0));
}

fn withSign(negative: bool, x: f64) f64 {
    const bits: u64 = @bitCast(x);
    return @bitCast(if (negative) bits | sign_bit else bits);
}

/// (-1)^negative * mant * 2^k as f64, for mant <= 2^53. mant * 2^k must be exactly
/// representable (subnormal results have k == -1074).
fn encode(negative: bool, mant_in: u64, k_in: i64) Error!f64 {
    var mant = mant_in;
    var k = k_in;
    if (mant == 0) return zero(negative);
    var bl: i64 = 64 - @as(i64, @clz(mant));
    if (bl > 53) {
        // Only a rounding carry gets here: mant == 2^53.
        std.debug.assert(bl == 54 and (mant & 1) == 0);
        mant >>= 1;
        k += 1;
        bl = 53;
    }
    const e = bl - 1 + k;
    if (e > max_exp) return error.LabelOverflow;
    var bits: u64 = undefined;
    if (e >= -1022) {
        const up: u6 = @intCast(53 - bl);
        bits = (@as(u64, @intCast(e + 1023)) << 52) | ((mant << up) & frac_mask);
    } else {
        const up: u6 = @intCast(k - min_quantum_exp);
        bits = mant << up;
        std.debug.assert(bits < (@as(u64, 1) << 52));
    }
    if (negative) bits |= sign_bit;
    return @bitCast(bits);
}

const Parts = struct { m: u64, e: i64 };

/// A positive normal f64 as m * 2^e with 2^52 <= m < 2^53.
fn decompose(x: f64) Parts {
    const bits: u64 = @bitCast(x);
    const field: i64 = @intCast(bits >> 52);
    std.debug.assert(field >= 1 and field <= 2046);
    return .{ .m = (bits & frac_mask) | (@as(u64, 1) << 52), .e = field - 1075 };
}

fn stepUp(x: f64) f64 {
    const bits: u64 = @bitCast(x);
    return @bitCast(bits + 1);
}

fn stepDown(x: f64) f64 {
    const bits: u64 = @bitCast(x);
    return @bitCast(bits - 1);
}

/// Order of t = sqrt(R / P) against the positive normal f64 y.
fn cmpT(r: []const u64, p: []const u64, y: f64) std.math.Order {
    const yp = decompose(y);
    return cmpTm(r, p, yp.m, yp.e);
}

/// Order of t = sqrt(R / P) against m * 2^e (m < 2^54): R against m^2 * P * 2^(2e).
fn cmpTm(r: []const u64, p: []const u64, m: u64, e: i64) std.math.Order {
    std.debug.assert(m < (@as(u64, 1) << 54));
    const sq: u128 = @as(u128, m) * @as(u128, m);
    const ms = [2]u64{ @truncate(sq), @truncate(sq >> 64) };
    var rhs: [n2 + 2]u64 = undefined;
    mulInto(&rhs, &ms, p);
    const two_e = 2 * e;
    if (two_e >= 0) return cmpShifted(r, 0, &rhs, @intCast(two_e));
    return cmpShifted(r, @intCast(-two_e), &rhs, 0);
}

// ---------------------------------------------------------------------------
// Unsigned big-integer helpers on little-endian u64 slices (no allocation).

fn bitLen(a: []const u64) usize {
    var i: usize = a.len;
    while (i > 0) {
        i -= 1;
        if (a[i] != 0) return i * 64 + (64 - @as(usize, @clz(a[i])));
    }
    return 0;
}

fn bitAt(a: []const u64, i: usize) bool {
    const limb = i / 64;
    if (limb >= a.len) return false;
    return ((a[limb] >> @as(u6, @intCast(i % 64))) & 1) == 1;
}

/// True when any of bits [0, n) is set.
fn anyBelow(a: []const u64, n: usize) bool {
    const full = n / 64;
    for (a[0..@min(full, a.len)]) |limb| if (limb != 0) return true;
    const rest = n % 64;
    if (rest == 0 or full >= a.len) return false;
    return (a[full] & ((@as(u64, 1) << @as(u6, @intCast(rest))) - 1)) != 0;
}

/// Bits [start, start + count) as an integer, count <= 64.
fn extractBits(a: []const u64, start: usize, count: usize) u64 {
    std.debug.assert(count <= 64);
    var out: u64 = 0;
    var j: usize = 0;
    while (j < count) : (j += 1) {
        if (bitAt(a, start + j)) out |= @as(u64, 1) << @as(u6, @intCast(j));
    }
    return out;
}

fn mulInto(out: []u64, a: []const u64, b: []const u64) void {
    std.debug.assert(out.len >= a.len + b.len);
    @memset(out, 0);
    for (a, 0..) |x, i| {
        var carry: u64 = 0;
        for (b, 0..) |y, j| {
            const t: u128 = @as(u128, x) * @as(u128, y) + out[i + j] + carry;
            out[i + j] = @truncate(t);
            carry = @truncate(t >> 64);
        }
        out[i + b.len] = carry;
    }
}

/// Order of a * 2^sa against b * 2^sb, bit by bit from the top.
fn cmpShifted(a: []const u64, sa: usize, b: []const u64, sb: usize) std.math.Order {
    const la = bitLen(a);
    const lb = bitLen(b);
    if (la == 0 or lb == 0) return std.math.order(la, lb);
    const ta = la + sa;
    const tb = lb + sb;
    if (ta != tb) return std.math.order(ta, tb);
    var i: usize = ta;
    while (i > 0) {
        i -= 1;
        const x = i >= sa and bitAt(a, i - sa);
        const y = i >= sb and bitAt(b, i - sb);
        if (x != y) return if (x) .gt else .lt;
    }
    return .eq;
}
