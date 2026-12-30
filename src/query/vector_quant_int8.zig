//! V-QUANT-INT8: versioned deterministic int8 quantizer and the D2.4 bound (unit V-QUANT-INT8,
//! lease ROOT-20261010T2228; VECTOR-DECISIONS D2.4 and D6.4, sha256 1ac6571e...).
//!
//! Pure and allocation-free: imports only std, no IO. Not wired into any scan; whatever cannot be
//! certified comes back as `needs_exact` for the f64 / D1 path.
//!
//! quant_rule = 1 (D6.4: scale rule and rounding fixed and versioned, output bits deterministic):
//!   x: N finite f32 (N <= max_dims); NaN and +-Inf are refused.
//!   M = max |x_i|. If N == 0 or M == 0: scale = +0 and every code is 0.
//!   Otherwise e = the least integer >= -149 with M <= 127 * 2^e (so e <= 122) and scale = 2^e,
//!   an exact f32. Code q_i = x_i / 2^e rounded half to even. |q_i| <= 127 by the choice of e,
//!   so no saturation is ever needed and -128 never occurs.
//!   Residual r_i = x_i - scale * q_i, exact (Sterbenz when q_i != 0, r_i = x_i when q_i == 0).
//!   q_norm_up = RU(sqrt(sum q_i^2)); r_norm_up = RU(sqrt(S_N)) with S_0 = 0 and
//!   S_i = RU(S_{i-1} + r_i^2), i = 0..N-1 in order (r_i^2 is exact in f64).
//!   RU / RD are exact directed roundings to binary64, built only from round-to-nearest +, -, *
//!   and @sqrt as a first guess: TwoSum for sums, and Veltkamp/Dekker TwoProduct for products and
//!   for the exact y*y vs x test behind sqrt. No @mulAdd and no FMA anywhere (r2, Bot06 REVISE #5,
//!   ROOT-20261010T2305), so soundness does not depend on fusing. Zig's default strict float mode
//!   never contracts a*b+c, so the error-free transformations stay exact. Every stored bit is
//!   reproducible on every machine.
//!
//! D2.4: x = s_x q_x + r_x and |x.y - s_x s_y (q_x.q_y)| <= s_x |q_x| |r_y| + |r_x| |y|, with
//!   |y| <= s_y |q_y| + |r_y|. q_x.q_y is exact in i32 for N <= (2^31 - 1) / 127^2 = 133144.
//!   Every bound operation rounds outward; the centre s_x s_y (q_x.q_y) is exact in f64.
//!   TwoProduct is exact only for operands of magnitude in [2^-400, 2^400] (or 0); every product and
//!   square root here stays far inside that (|values| in [2^-201, 2^141]). Anything outside gives
//!   needs_exact, never a guessed bound.
//!
//! Header check (r2, Bot06 REVISE #6): the interval functions recompute q_norm_up from the codes
//!   and require bit equality, require every code to be 0 when scale is +0, and require
//!   max |code| >= 64 when scale > 2^-149 (the quant_rule 1 scale is minimal). Otherwise the result
//!   is needs_exact. scale and r_norm_up cannot be checked without x: they are trusted header data
//!   and must come from quantize() of the stored vector.
//!   squared_l2 = |x|^2 + |y|^2 - 2 x.y with interval norms
//!   |x| in [max(0, s|q| - |r|), s|q| + |r|]; its lower end is clamped at +0.
//!
//! Bot07, ROOT-20261010T2228. Patch only; not compiled or run by its author (BUILD-LEASE is Bot03's).
const std = @import("std");

pub const quant_rule: u8 = 1;
/// floor((2^31 - 1) / 127^2): the largest N whose code dot product is exact in i32 (D2.4).
pub const max_dims: usize = 133144;
pub const code_max: i8 = 127;
/// Smallest and largest scale exponents of quant_rule 1 (2^-149 .. 2^122, all exact f32).
pub const scale_exp_min: i32 = -149;
pub const scale_exp_max: i32 = 122;

/// ArithmeticFault cannot occur for quant_rule 1 input (all quantize() intermediates are inside the
/// exact TwoProduct domain); it exists so that a broken @sqrt first guess fails closed.
pub const Error = error{ DimensionMismatch, TooManyDimensions, NonFiniteInput, InvalidCode, UnknownQuantRule, ArithmeticFault };
/// Directed-rounding helpers refuse operands outside the exact TwoProduct domain.
pub const Inexact = error{OutOfRange};

/// Stored per vector next to its N codes.
pub const Header = struct {
    rule: u8 = quant_rule,
    /// +0 (zero or empty vector) or 2^e with e in [scale_exp_min, scale_exp_max].
    scale: f32,
    /// f64 upper bound of |q|_2 (rounded up).
    q_norm_up: f64,
    /// f64 upper bound of |r|_2 (rounded up).
    r_norm_up: f64,
};

/// A closed interval [lo, hi] that contains the exact value.
pub const Interval = struct { lo: f64, hi: f64 };
pub const Bound = union(enum) { interval: Interval, needs_exact };

comptime {
    std.debug.assert(max_dims == (std.math.maxInt(i32)) / (127 * 127));
}

// ---- exact directed rounding on binary64 (round-to-nearest hardware, error-free transforms) ----

fn pow2(e: i32) f64 {
    std.debug.assert(e >= -1022 and e <= 1023);
    return @bitCast(@as(u64, @intCast(e + 1023)) << 52);
}

/// Least binary64 strictly greater than finite x.
fn nextUp(x: f64) f64 {
    if (x == 0) return @bitCast(@as(u64, 1));
    const b: u64 = @bitCast(x);
    return @bitCast(if (x > 0) b + 1 else b - 1);
}

/// Greatest binary64 strictly less than finite x.
fn nextDown(x: f64) f64 {
    return -nextUp(-x);
}

/// Exact error of a + b (TwoSum; valid without overflow).
fn sumErr(a: f64, b: f64, s: f64) f64 {
    const bb = s - a;
    return (a - (s - bb)) + (b - bb);
}

fn addUp(a: f64, b: f64) f64 {
    const s = a + b;
    return if (sumErr(a, b, s) > 0) nextUp(s) else s;
}

fn addDown(a: f64, b: f64) f64 {
    const s = a + b;
    const r = if (sumErr(a, b, s) < 0) nextDown(s) else s;
    return if (r == 0) 0.0 else r; // RD of an exact zero is +0
}

/// Veltkamp split: a = hi + lo exactly, each half with at most 26 significant bits.
fn split(a: f64) [2]f64 {
    const t = 134217729.0 * a; // 2^27 + 1
    const hi = t - (t - a);
    return .{ hi, a - hi };
}

const Product = struct { p: f64, e: f64 };

/// |x| in [2^-400, 2^400], or x == 0: TwoProduct is exact (no overflow in the split, every
/// partial product, including lo*lo >= 2^-904, is a normal f64).
fn inDomain(x: f64) bool {
    if (x == 0) return true;
    const m = @abs(x);
    return m >= 0x1p-400 and m <= 0x1p400;
}

/// Dekker TwoProduct: a * b == p + e exactly, p = fl(a * b). Plain round-to-nearest ops only.
fn twoProduct(a: f64, b: f64) Inexact!Product {
    if (!inDomain(a) or !inDomain(b)) return error.OutOfRange;
    const p = a * b;
    if (a == 0 or b == 0) return .{ .p = p, .e = 0 };
    const ha = split(a);
    const hb = split(b);
    const e = (((ha[0] * hb[0] - p) + ha[0] * hb[1]) + ha[1] * hb[0]) + ha[1] * hb[1];
    return .{ .p = p, .e = e };
}

/// RU(a * b), exact.
pub fn mulUp(a: f64, b: f64) Inexact!f64 {
    const t = try twoProduct(a, b);
    return if (t.e > 0) nextUp(t.p) else t.p;
}

/// RD(a * b), exact; an exact zero is +0.
pub fn mulDown(a: f64, b: f64) Inexact!f64 {
    const t = try twoProduct(a, b);
    const r = if (t.e < 0) nextDown(t.p) else t.p;
    return if (r == 0) 0.0 else r;
}

/// Exact order of y * y against x, for y > 0, x > 0 in the sqrt domain.
fn orderSquare(y: f64, x: f64) Inexact!std.math.Order {
    const t = try twoProduct(y, y);
    // |t.e| <= ulp(t.p)/2 < t.p * 2^-52: far from x the sign of t.p - x decides.
    if (t.p > 2 * x) return .gt;
    if (t.p < 0.5 * x) return .lt;
    const d = t.p - x; // exact (Sterbenz: x/2 <= t.p <= 2x)
    return std.math.order(d, -t.e); // sign of d + t.e = sign of y*y - x
}

const sqrt_steps: usize = 64;

/// RU(sqrt(x)) = least binary64 y with y*y >= x, exact. @sqrt is only a first guess.
pub fn sqrtUp(x: f64) Inexact!f64 {
    if (x == 0) return 0;
    if (!(x >= 0x1p-800 and x <= 0x1p800)) return error.OutOfRange;
    var y = @sqrt(x);
    if (!(y >= 0x1p-400 and y <= 0x1p400)) return error.OutOfRange;
    var i: usize = 0;
    while ((try orderSquare(y, x)) == .lt) : (i += 1) {
        if (i == sqrt_steps) return error.OutOfRange;
        y = nextUp(y);
    }
    i = 0;
    while ((try orderSquare(nextDown(y), x)) != .lt) : (i += 1) {
        if (i == sqrt_steps) return error.OutOfRange;
        y = nextDown(y);
    }
    return y;
}

/// RD(sqrt(x)) = greatest binary64 y with y*y <= x, exact.
pub fn sqrtDown(x: f64) Inexact!f64 {
    if (x == 0) return 0;
    if (!(x >= 0x1p-800 and x <= 0x1p800)) return error.OutOfRange;
    var y = @sqrt(x);
    if (!(y >= 0x1p-400 and y <= 0x1p400)) return error.OutOfRange;
    var i: usize = 0;
    while ((try orderSquare(y, x)) == .gt) : (i += 1) {
        if (i == sqrt_steps) return error.OutOfRange;
        y = nextDown(y);
    }
    i = 0;
    while ((try orderSquare(nextUp(y), x)) != .gt) : (i += 1) {
        if (i == sqrt_steps) return error.OutOfRange;
        y = nextUp(y);
    }
    return y;
}

// ---- quantizer ----

/// A finite f32 as (-1)^negative * m * 2^(shift - 149), m < 2^24.
const Parts = struct { negative: bool, m: u32, shift: u32 };

fn parts(x: f32) Parts {
    const bits: u32 = @bitCast(x);
    const field: u32 = (bits >> 23) & 0xff;
    const fraction: u32 = bits & 0x7fffff;
    const negative = (bits >> 31) != 0;
    if (field == 0) return .{ .negative = negative, .m = fraction, .shift = 0 };
    return .{ .negative = negative, .m = fraction | (@as(u32, 1) << 23), .shift = field - 1 };
}

/// m * 2^shift <= 127 * 2^j (all in units of 2^-149).
fn fits(m: u32, shift: u32, j: u32) bool {
    if (j >= shift) {
        const d = j - shift;
        if (d >= 40) return true;
        return @as(u64, m) <= (@as(u64, 127) << @intCast(d));
    }
    const d = shift - j;
    if (d >= 8) return false; // m >= 1, so m * 2^8 > 127
    return (@as(u64, m) << @intCast(d)) <= 127;
}

/// m * 2^k rounded half to even, for |result| <= 127.
fn roundShift(m: u32, k: i32) u32 {
    if (k >= 0) return m << @intCast(k);
    const t: u32 = @intCast(-k);
    if (t >= 32) return 0; // m < 2^24: the value is below 1/2
    const q = m >> @intCast(t);
    const rem = m & ((@as(u32, 1) << @intCast(t)) - 1);
    const half = @as(u32, 1) << @intCast(t - 1);
    return if (rem > half or (rem == half and (q & 1) == 1)) q + 1 else q;
}

/// quant_rule 1. Writes x.len codes; on error `codes` is untouched.
pub fn quantize(x: []const f32, codes: []i8) Error!Header {
    if (x.len != codes.len) return error.DimensionMismatch;
    if (x.len > max_dims) return error.TooManyDimensions;
    var max_bits: u32 = 0;
    for (x) |v| {
        const b: u32 = @as(u32, @bitCast(v)) & 0x7fffffff;
        if (b >= 0x7f800000) return error.NonFiniteInput;
        if (b > max_bits) max_bits = b; // |x| order equals magnitude-bit order for finite f32
    }
    if (max_bits == 0) {
        @memset(codes, 0);
        return .{ .scale = 0, .q_norm_up = 0, .r_norm_up = 0 };
    }
    const mp = parts(@bitCast(max_bits));
    var j: u32 = 0; // e = j - 149
    while (!fits(mp.m, mp.shift, j)) j += 1;
    const e: i32 = @as(i32, @intCast(j)) + scale_exp_min;
    std.debug.assert(e <= scale_exp_max);
    const scale64 = pow2(e);
    var q_sq: u64 = 0;
    var r_sq: f64 = 0;
    for (x, codes) |v, *c| {
        const p = parts(v);
        const mag = roundShift(p.m, @as(i32, @intCast(p.shift)) - @as(i32, @intCast(j)));
        std.debug.assert(mag <= 127);
        const q: i8 = if (p.negative) -@as(i8, @intCast(mag)) else @intCast(mag);
        c.* = q;
        q_sq += @as(u64, mag) * mag;
        const r = @as(f64, v) - @as(f64, @floatFromInt(q)) * scale64; // exact
        r_sq = addUp(r_sq, r * r); // r * r exact: <= 48 significant bits, >= 2^-298
    }
    return .{
        .scale = @floatCast(scale64), // exact: 2^e with e in [-149, 122]
        // q_sq in [1, 2^31) and r_sq = 0 or in [2^-298, 2^262]: inside the exact domain.
        .q_norm_up = sqrtUp(@floatFromInt(q_sq)) catch return error.ArithmeticFault,
        .r_norm_up = sqrtUp(r_sq) catch return error.ArithmeticFault,
    };
}

/// Exact code dot product (D2.4). Codes must be in [-127, 127].
pub fn dotCodes(a: []const i8, b: []const i8) Error!i32 {
    if (a.len != b.len) return error.DimensionMismatch;
    if (a.len > max_dims) return error.TooManyDimensions;
    for (a) |c| if (c == -128) return error.InvalidCode;
    for (b) |c| if (c == -128) return error.InvalidCode;
    var d: i32 = 0;
    for (a, b) |p, q| d += @as(i32, p) * @as(i32, q); // |d| <= 127^2 * 133144 < 2^31
    return d;
}

// ---- D2.4 intervals ----

/// Refuses an unknown rule. Returns sum(code^2) when the header is one quant_rule 1 could have
/// produced for these codes (Bot06 REVISE #6), or null, which callers turn into needs_exact.
/// scale and r_norm_up are trusted (they cannot be checked without x).
fn checkHeader(h: Header, codes: []const i8) Error!?u64 {
    if (h.rule != quant_rule) return error.UnknownQuantRule;
    const sb: u32 = @bitCast(h.scale);
    const field = sb >> 23;
    const fraction = sb & 0x7fffff;
    const scale_ok = sb == 0 or
        (field == 0 and @popCount(fraction) == 1) or // 2^-149 .. 2^-127
        (fraction == 0 and field >= 1 and field <= @as(u32, @intCast(scale_exp_max + 127)));
    if (!scale_ok) return null;
    for ([_]f64{ h.q_norm_up, h.r_norm_up }) |n| {
        if (!std.math.isFinite(n) or n < 0) return null;
        if (n != 0 and n < 0x1p-149) return null; // never produced
    }
    var q_sq: u64 = 0;
    var max_abs: u8 = 0;
    for (codes) |c| {
        const a = @abs(c);
        q_sq += @as(u64, a) * a;
        if (a > max_abs) max_abs = a;
    }
    if (sb == 0) {
        if (q_sq != 0 or h.q_norm_up != 0) return null; // scale +0 means every code is 0
        return 0;
    }
    if (sb != 1 and max_abs < 64) return null; // minimal scale: max |x| / 2^e > 63.5 unless e = -149
    const expect = sqrtUp(@floatFromInt(q_sq)) catch return null;
    if (@as(u64, @bitCast(expect)) != @as(u64, @bitCast(h.q_norm_up))) return null;
    return q_sq;
}

fn finished(lo: f64, hi: f64) Bound {
    if (!std.math.isFinite(lo) or !std.math.isFinite(hi) or lo > hi) return .needs_exact;
    return .{ .interval = .{ .lo = lo, .hi = hi } };
}

const Norm = struct { lo: f64, hi: f64 };

fn normInterval(h: Header, q_sq: u64) Inexact!Norm {
    const s: f64 = h.scale;
    const hi = addUp(try mulUp(s, h.q_norm_up), h.r_norm_up);
    const lo = addDown(try mulDown(s, try sqrtDown(@floatFromInt(q_sq))), -h.r_norm_up);
    return .{ .lo = if (lo > 0) lo else 0.0, .hi = hi };
}

fn dotCore(hx: Header, hy: Header, d: i32) Inexact!Interval {
    const sx: f64 = hx.scale;
    const sy: f64 = hy.scale;
    const c = @as(f64, @floatFromInt(d)) * (sx * sy); // exact: 31-bit integer times 2^(ex+ey) >= 2^-298
    const y_norm_up = addUp(try mulUp(sy, hy.q_norm_up), hy.r_norm_up);
    const err = addUp(try mulUp(try mulUp(sx, hx.q_norm_up), hy.r_norm_up), try mulUp(hx.r_norm_up, y_norm_up));
    return .{ .lo = addDown(c, -err), .hi = addUp(c, err) };
}

/// D2.4 interval for x.y from two quant_rule 1 vectors (header + codes).
pub fn dotInterval(hx: Header, cx: []const i8, hy: Header, cy: []const i8) Error!Bound {
    const d = try dotCodes(cx, cy);
    _ = (try checkHeader(hx, cx)) orelse return .needs_exact;
    _ = (try checkHeader(hy, cy)) orelse return .needs_exact;
    const iv = dotCore(hx, hy, d) catch return .needs_exact;
    return finished(iv.lo, iv.hi);
}

/// D2.4 squared_l2 = |x|^2 + |y|^2 - 2 x.y with interval norms; the lower end is clamped at +0.
pub fn squaredL2Interval(hx: Header, cx: []const i8, hy: Header, cy: []const i8) Error!Bound {
    const d = try dotCodes(cx, cy);
    const qx = (try checkHeader(hx, cx)) orelse return .needs_exact;
    const qy = (try checkHeader(hy, cy)) orelse return .needs_exact;
    return l2Core(hx, qx, hy, qy, d) catch .needs_exact;
}

fn l2Core(hx: Header, qx: u64, hy: Header, qy: u64, d: i32) Inexact!Bound {
    const dot = try dotCore(hx, hy, d);
    const nx = try normInterval(hx, qx);
    const ny = try normInterval(hy, qy);
    const lo = addDown(addDown(try mulDown(nx.lo, nx.lo), try mulDown(ny.lo, ny.lo)), -2 * dot.hi);
    const hi = addUp(addUp(try mulUp(nx.hi, nx.hi), try mulUp(ny.hi, ny.hi)), -2 * dot.lo);
    return finished(if (lo > 0) lo else 0.0, hi);
}

test "dotCodes max dimensions boundary" {
    const allocator = std.testing.allocator;
    const a = try allocator.alloc(i8, max_dims);
    const b = try allocator.alloc(i8, max_dims);
    defer allocator.free(a);
    defer allocator.free(b);
    @memset(a, 0);
    @memset(b, 0);
    const d = try dotCodes(a, b);
    try std.testing.expect(d == 0);
}

test "dotCodes TooManyDimensions" {
    const allocator = std.testing.allocator;
    const a = try allocator.alloc(i8, max_dims + 1);
    const b = try allocator.alloc(i8, max_dims + 1);
    defer allocator.free(a);
    defer allocator.free(b);
    @memset(a, 0);
    @memset(b, 0);
    const err = dotCodes(a, b);
    try std.testing.expectError(error.TooManyDimensions, err);
}

test "quantize NonFiniteInput boundary" {
    const allocator = std.testing.allocator;
    const codes = try allocator.alloc(i8, 1);
    defer allocator.free(codes);

    // Test +Inf (0x7f800000)
    var x_inf: [1]f32 = undefined;
    x_inf[0] = @bitCast(@as(u32, 0x7f800000));
    var err = quantize(&x_inf, codes);
    try std.testing.expectError(error.NonFiniteInput, err);

    // Test -Inf (0xff800000)
    var x_ninf: [1]f32 = undefined;
    x_ninf[0] = @bitCast(@as(u32, 0xff800000));
    err = quantize(&x_ninf, codes);
    try std.testing.expectError(error.NonFiniteInput, err);

    // Test NaN (0x7f800001)
    var x_nan: [1]f32 = undefined;
    x_nan[0] = @bitCast(@as(u32, 0x7f800001));
    err = quantize(&x_nan, codes);
    try std.testing.expectError(error.NonFiniteInput, err);

    // Test largest finite f32 (0x7f7fffff) - should succeed
    var x_max_finite: [1]f32 = undefined;
    x_max_finite[0] = @bitCast(@as(u32, 0x7f7fffff));
    const h = try quantize(&x_max_finite, codes);
    try std.testing.expect(h.scale != 0);

    // Test negative largest finite f32 (0xff7fffff) - should succeed
    var x_min_finite: [1]f32 = undefined;
    x_min_finite[0] = @bitCast(@as(u32, 0xff7fffff));
    const h2 = try quantize(&x_min_finite, codes);
    try std.testing.expect(h2.scale != 0);
}

test "sqrtDown OutOfRange below lower bound" {
    const err = sqrtDown(0x1p-801);
    try std.testing.expectError(error.OutOfRange, err);
}

test "sqrtDown OutOfRange above upper bound" {
    const err = sqrtDown(0x1p801);
    try std.testing.expectError(error.OutOfRange, err);
}

test "sqrtDown exact lower boundary succeeds" {
    const y = try sqrtDown(0x1p-800);
    try std.testing.expect(std.math.isFinite(y));
}

test "sqrtDown exact upper boundary succeeds" {
    // Frozen sqrtDown checks orderSquare(nextUp(y), x); at x = 0x1p800, y = 0x1p400 so
    // nextUp(y) > 0x1p400 exceeds inDomain (2^400) and returns OutOfRange. nextDown(0x1p800)
    // is the exact greatest input accepted (y = nextDown(0x1p400), nextUp(y) = 0x1p400).
    const y = try sqrtDown(nextDown(0x1p800));
    try std.testing.expect(std.math.isFinite(y));
    try std.testing.expectEqual(nextDown(0x1p400), y);
    try std.testing.expectError(error.OutOfRange, sqrtDown(0x1p800));
}
