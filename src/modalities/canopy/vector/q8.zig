//! Canopy CV-04: quant rule 2 (C-Q8), outward-rounded Stage Q interval, and canonical blob codec
//! `rural.canopy.vector-q8/1` (master spec chapter 21 sections 4.2, 5, 5.4; D-R50, D-R54;
//! RF-178, RF-181).
//!
//! Pure over caller buffers: no IO, no heap allocation. Directed rounding on binary64 uses only
//! round-to-nearest +, -, *, /, @sqrt with TwoSum and Veltkamp/Dekker TwoProduct
//! (no @mulAdd, no FMA). Exact residual ||o - d||^2 uses the
//! 576-bit accumulator of src/query/vector_exact_acc.zig (lines 123, 153, 161).
//!
//! Quant rule 2 (per-part scale):
//!   - Per part one exponent e (i16 in [-149, 122]), the least exponent such that no coordinate in
//!     the part clamps under t_i = round-half-even(x_i / 2^e) in [-127, 127]. An all-zero part
//!     takes e = -149.
//!   - For `dot` and `squared_l2`, x = o (stored f32 row). For `cosine`, x = canonNorm(o):
//!     norm64 = @sqrt(squaredNorm(o).label()), x_i = @floatCast(@as(f64, o_i) / norm64); zero rows
//!     are refused with error.ZeroNorm. ||o/||o|| - canonNorm(o)|| <= 2^-24 < 2^-22 (cosine_slack).
//!   - d = 2^e * t. ||x - d||^2 is exact in Acc; rho_up = RU_f32(sqrt(||x - d||^2)) with zero
//!     double rounding (every finite f32 squared is exact in f64).
//!   - dnorm_up = RU_f32(2^e * sqrt(sum t_i^2)).
//!   - For `squared_l2`, norm2_lo = RD_f32(||o||^2), norm2_hi = RU_f32(||o||^2) from exact Acc.
//!   - Values exceeding f32 max round up to +Inf (Stage Q then returns .needs_exact).
//!
//! Query side:
//!   - u in [-32767, 32767]^D with step 2^f (f in [-149, 114], least with no clamp), residual
//!     s = q - 2^f * u exact in f64 by Sterbenz, s_norm_up = RU_f64(sqrt(sum s_i^2)).
//!   - <t, u> is an exact i64 (|<t, u>| <= 65536 * 127 * 32767 < 2^38 < 2^53).
//!
//! Blob layout `rural.canopy.vector-q8/1`, all integers little-endian, floats as IEEE-754 le32:
//!   u8 len(domain) || domain (24 B) || u8 alg_id (1 = SHA-256)          26 B
//!   truth_digest      33 B  u8 alg_id (1) || 32 B
//!   le32 quant_rule   = 2                                                4 B
//!   u8 metric         0 = dot | 1 = cosine | 2 = squared_l2              1 B
//!   le32 dims         1..65536                                           4 B
//!   le32 row_count    1..2^32-1                                          4 B
//!   le32 part_count   1..row_count                                       4 B
//!   part_exponents    part_count x le16 (i16, each in [-149, 122])
//!   codes             row_count x dims x i8 (row-major, each in [-127, 127])
//!   row_stats         row_count x (8 B for dot/cosine, 16 B for squared_l2):
//!                     le32 rho_up || le32 dnorm_up [|| le32 norm2_lo || le32 norm2_hi]
//!   digest            33 B  u8 alg_id (1) || SHA-256(all preceding bytes)
const std = @import("std");
const vs = @import("../../../query/vector_space.zig");
const vea = @import("../../../query/vector_exact_acc.zig");
const ts = @import("truth_segment.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-q8/1";
comptime {
    if (domain.len != 24) @compileError("rural.canopy.vector-q8/1 is 24 bytes");
}
pub const alg_sha256: u8 = 1;
pub const quant_rule: u32 = 2;
comptime {
    if (alg_sha256 != vs.alg_sha256 or alg_sha256 != ts.alg_sha256) @compileError("alg_sha256 mismatch");
}

pub const exact_acc = vea;
pub const Metric = vs.Metric;

pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const framing_bytes: usize = 1 + domain.len + 1;
pub const header_bytes: usize = framing_bytes + digest_bytes + 4 + 1 + 4 + 4 + 4;
pub const max_dims: u32 = vs.max_dims;
pub const code_max: i8 = 127;
pub const query_code_max: i16 = 32767;
pub const exp_min: i16 = -149;
pub const exp_max: i16 = 122;
pub const query_exp_min: i16 = -149;
pub const query_exp_max: i16 = 114;
pub const cosine_slack: f64 = 0x1p-22;
pub const max_build_threads: usize = 64;

comptime {
    if (digest_bytes != 33) @compileError("digest_bytes must be 33");
    if (framing_bytes != 26) @compileError("framing_bytes must be 26");
    if (header_bytes != 76) @compileError("q8 header is 76 bytes");
}

pub const Digest = [digest_bytes]u8;

pub const Interval = struct {
    lo: f64,
    hi: f64,
};

pub const Bound = union(enum) {
    interval: Interval,
    needs_exact,
};

pub const RowStats = struct {
    rho_up: f32,
    dnorm_up: f32,
    norm2_lo: f32 = 0.0,
    norm2_hi: f32 = 0.0,
};

pub const PreparedQuery = struct {
    metric: Metric,
    dims: u32,
    f: i16,
    q_norm_lo: f64,
    q_norm_up: f64,
    q_norm2_lo: f64,
    q_norm2_hi: f64,
    s_norm_up: f64,
};

pub const PartRange = struct {
    first_row: u32,
    row_count: u32,
};

pub const RawInput = struct {
    truth_digest: Digest,
    metric: Metric,
    dims: u32,
    parts: []const PartRange,
    vectors: []const []const f32,
};

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than the blob it announces, or caller output buffer too small.
    Truncated,
    /// Bytes after the trailing 33-byte digest.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// quant_rule != 2.
    UnsupportedQuantRule,
    /// Unknown metric code.
    UnknownCode,
    InvalidDims,
    /// row_count == 0.
    EmptyBlob,
    /// part_count == 0 or part_count > row_count.
    InvalidPartCount,
    /// Part ranges do not partition 0..row_count contiguously with non-empty parts.
    InvalidPartDirectory,
    /// Part or query exponent outside valid bounds.
    InvalidExponent,
    /// Quantized code outside [-127, 127] (i.e. -128) or query code == -32768.
    InvalidCode,
    /// Stat float is NaN, negative (incl. -0.0), norm2_lo non-finite, or norm2_lo > norm2_hi.
    InvalidStat,
    DimensionMismatch,
    /// Non-finite f32 input (NaN or +-Inf).
    NonFinite,
    /// Zero vector in a cosine space (row or query).
    ZeroNorm,
    /// Length or count overflow outside format bounds.
    NonCanonical,
    /// Trailing 33-byte digest mismatch.
    BadDigest,
    /// PreparedQuery metric does not match the blob's metric.
    MetricMismatch,
    /// Worker thread spawn failed in parallel build.
    ThreadSpawnFailed,
};

pub const Inexact = error{OutOfRange};

// ---- exact directed rounding on binary64 (no FMA; TwoSum + Veltkamp/Dekker TwoProduct) ----

pub fn pow2(e: i32) f64 {
    std.debug.assert(e >= -1022 and e <= 1023);
    return @bitCast(@as(u64, @intCast(e + 1023)) << 52);
}

/// Least binary64 strictly greater than finite x.
pub fn nextUp(x: f64) f64 {
    if (x == 0) return @bitCast(@as(u64, 1));
    const b: u64 = @bitCast(x);
    if (x > 0) return @bitCast(b + 1);
    if (b == 0x8000_0000_0000_0001) return 0.0;
    return @bitCast(b - 1);
}

/// Greatest binary64 strictly less than finite x.
pub fn nextDown(x: f64) f64 {
    const r = -nextUp(-x);
    return if (r == 0) 0.0 else r;
}

/// Exact error of a + b (TwoSum; valid when a, b, s are finite).
fn sumErr(a: f64, b: f64, s: f64) f64 {
    const bb = s - a;
    return (a - (s - bb)) + (b - bb);
}

pub fn addUp(a: f64, b: f64) f64 {
    const s = a + b;
    if (!std.math.isFinite(s)) {
        if (std.math.isInf(s) and s < 0 and std.math.isFinite(a) and std.math.isFinite(b)) {
            return -std.math.floatMax(f64);
        }
        return s;
    }
    const r = if (sumErr(a, b, s) > 0) nextUp(s) else s;
    return if (r == 0) 0.0 else r;
}

pub fn addDown(a: f64, b: f64) f64 {
    const s = a + b;
    if (!std.math.isFinite(s)) {
        if (std.math.isInf(s) and s > 0 and std.math.isFinite(a) and std.math.isFinite(b)) {
            return std.math.floatMax(f64);
        }
        return s;
    }
    const r = if (sumErr(a, b, s) < 0) nextDown(s) else s;
    return if (r == 0) 0.0 else r;
}

/// Veltkamp split: a = hi + lo exactly, each half with at most 26 significant bits.
fn split(a: f64) [2]f64 {
    const t = 134217729.0 * a; // 2^27 + 1
    const hi = t - (t - a);
    return .{ hi, a - hi };
}

const Product = struct { p: f64, e: f64 };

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
    const r = if (t.e > 0) nextUp(t.p) else t.p;
    return if (r == 0) 0.0 else r;
}

/// RD(a * b), exact; an exact zero is +0.
pub fn mulDown(a: f64, b: f64) Inexact!f64 {
    const t = try twoProduct(a, b);
    const r = if (t.e < 0) nextDown(t.p) else t.p;
    return if (r == 0) 0.0 else r;
}

fn orderSquare(y: f64, x: f64) Inexact!std.math.Order {
    const t = try twoProduct(y, y);
    if (t.p > 2.0 * x) return .gt;
    if (t.p < 0.5 * x) return .lt;
    const d = t.p - x; // exact by Sterbenz
    return std.math.order(d, -t.e);
}

const refine_steps: usize = 64;

/// RU(sqrt(x)) = least binary64 y with y*y >= x, exact.
pub fn sqrtUp(x: f64) Inexact!f64 {
    if (x == 0) return 0.0;
    if (!(x >= 0x1p-800 and x <= 0x1p800)) return error.OutOfRange;
    var y = @sqrt(x);
    if (!(y >= 0x1p-400 and y <= 0x1p400)) return error.OutOfRange;
    var i: usize = 0;
    while ((try orderSquare(y, x)) == .lt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextUp(y);
    }
    i = 0;
    while ((try orderSquare(nextDown(y), x)) != .lt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextDown(y);
    }
    return y;
}

/// RD(sqrt(x)) = greatest binary64 y with y*y <= x, exact.
pub fn sqrtDown(x: f64) Inexact!f64 {
    if (x == 0) return 0.0;
    if (!(x >= 0x1p-800 and x < 0x1p800)) return error.OutOfRange;
    var y = @sqrt(x);
    if (!(y >= 0x1p-400 and y <= 0x1p400)) return error.OutOfRange;
    var i: usize = 0;
    while ((try orderSquare(y, x)) == .gt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextDown(y);
    }
    i = 0;
    while ((try orderSquare(nextUp(y), x)) != .gt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextUp(y);
    }
    return y;
}

/// Exact order of y * b against a, for b > 0, y and b in TwoProduct domain.
fn orderProduct(y: f64, b: f64, a: f64) Inexact!std.math.Order {
    const t = try twoProduct(y, b);
    if (a > 0) {
        if (t.p > 2.0 * a) return .gt;
        if (t.p < 0.5 * a) return .lt;
    } else {
        if (t.p < 2.0 * a) return .lt;
        if (t.p > 0.5 * a) return .gt;
    }
    const d = t.p - a; // exact by Sterbenz
    return std.math.order(d, -t.e);
}

fn divUpCore(a: f64, b: f64) Inexact!f64 {
    var y = a / b;
    if (!std.math.isFinite(y) or !inDomain(y)) return error.OutOfRange;
    var i: usize = 0;
    while ((try orderProduct(y, b, a)) == .lt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextUp(y);
    }
    i = 0;
    while ((try orderProduct(nextDown(y), b, a)) != .lt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextDown(y);
    }
    return if (y == 0) 0.0 else y;
}

fn divDownCore(a: f64, b: f64) Inexact!f64 {
    var y = a / b;
    if (!std.math.isFinite(y) or !inDomain(y)) return error.OutOfRange;
    var i: usize = 0;
    while ((try orderProduct(y, b, a)) == .gt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextDown(y);
    }
    i = 0;
    while ((try orderProduct(nextUp(y), b, a)) != .gt) : (i += 1) {
        if (i == refine_steps) return error.OutOfRange;
        y = nextUp(y);
    }
    return if (y == 0) 0.0 else y;
}

/// RU(a / b) for b > 0 in TwoProduct domain; handles tiny non-zero quotients without failing.
pub fn divUp(a: f64, b: f64) Inexact!f64 {
    if (!(b > 0) or !std.math.isFinite(a) or !std.math.isFinite(b) or !inDomain(b)) return error.OutOfRange;
    if (a == 0) return 0.0;
    const y = a / b;
    if (!std.math.isFinite(y)) return error.OutOfRange;
    const ay = @abs(y);
    if (ay < 0x1p-400) {
        if (ay >= 0x1p-900 and @abs(a) <= 0x1p400) {
            return (try divUpCore(a * 0x1p512, b)) * 0x1p-512;
        }
        return if (a > 0) 0x1p-899 else 0.0;
    }
    return divUpCore(a, b);
}

/// RD(a / b) for b > 0 in TwoProduct domain; handles tiny non-zero quotients without failing.
pub fn divDown(a: f64, b: f64) Inexact!f64 {
    if (!(b > 0) or !std.math.isFinite(a) or !std.math.isFinite(b) or !inDomain(b)) return error.OutOfRange;
    if (a == 0) return 0.0;
    const y = a / b;
    if (!std.math.isFinite(y)) return error.OutOfRange;
    const ay = @abs(y);
    if (ay < 0x1p-400) {
        if (ay >= 0x1p-900 and @abs(a) <= 0x1p400) {
            return (try divDownCore(a * 0x1p512, b)) * 0x1p-512;
        }
        return if (a > 0) 0.0 else -0x1p-899;
    }
    return divDownCore(a, b);
}

/// Exact directed rounding of non-negative finite f64 to f32 (RU; > floatMax(f32) -> +Inf).
pub fn f64ToF32Up(x: f64) f32 {
    std.debug.assert(std.math.isFinite(x) and x >= 0);
    if (x == 0) return 0.0;
    if (x > @as(f64, std.math.floatMax(f32))) return std.math.inf(f32);
    const y: f32 = @floatCast(x);
    if (@as(f64, y) < x) return @bitCast(@as(u32, @bitCast(y)) + 1);
    return if (y == 0) 0.0 else y;
}

/// Exact directed rounding of non-negative finite f64 to f32 (RD; > floatMax(f32) -> floatMax(f32)).
pub fn f64ToF32Down(x: f64) f32 {
    std.debug.assert(std.math.isFinite(x) and x >= 0);
    if (x == 0) return 0.0;
    if (x > @as(f64, std.math.floatMax(f32))) return std.math.floatMax(f32);
    const y: f32 = @floatCast(x);
    if (@as(f64, y) > x) return @bitCast(@as(u32, @bitCast(y)) - 1);
    return if (y == 0) 0.0 else y;
}

// ---- exact Acc directed rounding to f64 / f32 ----

fn bitLen(a: []const u64) usize {
    var i: usize = a.len;
    while (i > 0) {
        i -= 1;
        if (a[i] != 0) return 64 * i + (64 - @as(usize, @clz(a[i])));
    }
    return 0;
}

fn anyBelow(a: []const u64, n: usize) bool {
    const full = n / 64;
    for (a[0..@min(full, a.len)]) |limb| if (limb != 0) return true;
    const rem = n % 64;
    if (rem == 0 or full >= a.len) return false;
    const mask = (@as(u64, 1) << @as(u6, @intCast(rem))) - 1;
    return (a[full] & mask) != 0;
}

fn extractBits(a: []const u64, start: usize, count: usize) u64 {
    std.debug.assert(count >= 1 and count <= 64);
    const index = start / 64;
    const off: u6 = @intCast(start % 64);
    var value: u64 = if (index < a.len) a[index] >> off else 0;
    if (off != 0 and index + 1 < a.len) value |= a[index + 1] << @as(u6, @intCast(64 - @as(u7, off)));
    if (count == 64) return value;
    return value & ((@as(u64, 1) << @as(u6, @intCast(count))) - 1);
}

fn roundNonNegAccToF64(acc: vea.Acc, comptime round_up: bool) f64 {
    std.debug.assert(!acc.isNegative());
    const len = bitLen(&acc.limbs);
    if (len == 0) return 0.0;
    var mant: u64 = undefined;
    var e: i32 = vea.lsb_exponent;
    if (len <= 53) {
        mant = extractBits(&acc.limbs, 0, len);
    } else {
        const drop = len - 53;
        mant = extractBits(&acc.limbs, drop, 53);
        e += @as(i32, @intCast(drop));
        if (round_up and anyBelow(&acc.limbs, drop)) {
            mant += 1;
            if (mant == (@as(u64, 1) << 53)) {
                mant >>= 1;
                e += 1;
            }
        }
    }
    const ml: u32 = 64 - @as(u32, @clz(mant));
    const up: u32 = 53 - ml;
    mant <<= @as(u6, @intCast(up));
    e -= @as(i32, @intCast(up));
    const biased = e + 52 + 1023;
    std.debug.assert(biased >= 1 and biased <= 2046);
    const bits: u64 = (@as(u64, @intCast(biased)) << 52) | (mant & ((@as(u64, 1) << 52) - 1));
    return @bitCast(bits);
}

/// Exact RU_f64(acc) for non-negative 576-bit Acc.
pub fn roundAccToF64Up(acc: vea.Acc) f64 {
    return roundNonNegAccToF64(acc, true);
}

/// Exact RD_f64(acc) for non-negative 576-bit Acc.
pub fn roundAccToF64Down(acc: vea.Acc) f64 {
    return roundNonNegAccToF64(acc, false);
}

/// Exact RU_f32(sqrt(acc)) for non-negative Acc. Zero double rounding: every finite f32 y has
/// y^2 exact in f64 (<= 48-bit significand, exponent >= -298), so acc <= y^2 iff RU_f64(acc) <= y^2.
pub fn accSqrtToF32Up(acc: vea.Acc) f32 {
    std.debug.assert(!acc.isNegative());
    if (acc.isZero()) return 0.0;
    const a_up = roundAccToF64Up(acc);
    const s_up = sqrtUp(a_up) catch unreachable; // a_up in [2^-298, 2^272) subset [2^-800, 2^800]
    return f64ToF32Up(s_up);
}

// ---- exact f32 integer decomposition and half-to-even rounding ----

const Parts = struct { negative: bool, m: u32, shift: u32 };

fn f32Parts(x: f32) Parts {
    const bits: u32 = @bitCast(x);
    const field: u32 = (bits >> 23) & 0xff;
    const fraction: u32 = bits & 0x7fffff;
    const negative = (bits >> 31) != 0;
    if (field == 0) return .{ .negative = negative, .m = fraction, .shift = 0 };
    return .{ .negative = negative, .m = fraction | (@as(u32, 1) << 23), .shift = field - 1 };
}

fn isFiniteBits(bits: u32) bool {
    return (bits & 0x7f80_0000) != 0x7f80_0000;
}

/// m * 2^k rounded half to even, returning null if result > limit.
fn roundShiftChecked(m: u32, k: i32, limit: u32) ?u32 {
    if (m == 0) return 0;
    if (k >= 0) {
        if (k >= 32) return null;
        const v: u64 = @as(u64, m) << @intCast(k);
        return if (v <= limit) @intCast(v) else null;
    }
    const t: u32 = @intCast(-k);
    if (t >= 32) return 0; // m < 2^24, so m * 2^-t < 2^-8 < 1/2
    const q = m >> @intCast(t);
    const rem = m & ((@as(u32, 1) << @intCast(t)) - 1);
    const half = @as(u32, 1) << @intCast(t - 1);
    const r = if (rem > half or (rem == half and (q & 1) == 1)) q + 1 else q;
    return if (r <= limit) r else null;
}

/// Least exponent e in [-149, 122] such that round-half-even(max / 2^e) <= 127 (no clamp).
/// An all-zero part (max_bits == 0) takes e = -149.
pub fn choosePartExponent(max_bits: u32) i16 {
    std.debug.assert((max_bits & 0x8000_0000) == 0 and isFiniteBits(max_bits));
    if (max_bits == 0) return exp_min;
    const mp = f32Parts(@bitCast(max_bits));
    var j: u32 = 0; // e = j - 149
    while (roundShiftChecked(mp.m, @as(i32, @intCast(mp.shift)) - @as(i32, @intCast(j)), code_max) == null) {
        j += 1;
    }
    const e: i16 = @intCast(@as(i32, @intCast(j)) + exp_min);
    std.debug.assert(e >= exp_min and e <= exp_max);
    return e;
}

/// Least exponent f in [-149, 114] such that round-half-even(max / 2^f) <= 32767 (no clamp).
/// An all-zero query (max_bits == 0) takes f = -149.
pub fn chooseQueryExponent(max_bits: u32) i16 {
    std.debug.assert((max_bits & 0x8000_0000) == 0 and isFiniteBits(max_bits));
    if (max_bits == 0) return query_exp_min;
    const mp = f32Parts(@bitCast(max_bits));
    var j: u32 = 0; // f = j - 149
    while (roundShiftChecked(mp.m, @as(i32, @intCast(mp.shift)) - @as(i32, @intCast(j)), query_code_max) == null) {
        j += 1;
    }
    const f: i16 = @intCast(@as(i32, @intCast(j)) + query_exp_min);
    std.debug.assert(f >= query_exp_min and f <= query_exp_max);
    return f;
}

/// Exact round-half-even(v / 2^e) in [-127, 127], assuming e was chosen so v does not clamp.
pub fn quantizeCoordI8(v: f32, e: i16) i8 {
    std.debug.assert(e >= exp_min and e <= exp_max and std.math.isFinite(v));
    const p = f32Parts(v);
    const j: i32 = @as(i32, e) - exp_min;
    const mag = roundShiftChecked(p.m, @as(i32, @intCast(p.shift)) - j, code_max) orelse unreachable;
    return if (p.negative) -@as(i8, @intCast(mag)) else @intCast(mag);
}

/// Exact round-half-even(v / 2^f) in [-32767, 32767], assuming f was chosen so v does not clamp.
pub fn quantizeCoordI16(v: f32, f: i16) i16 {
    std.debug.assert(f >= query_exp_min and f <= query_exp_max and std.math.isFinite(v));
    const p = f32Parts(v);
    const j: i32 = @as(i32, f) - query_exp_min;
    const mag = roundShiftChecked(p.m, @as(i32, @intCast(p.shift)) - j, query_code_max) orelse unreachable;
    return if (p.negative) -@as(i16, @intCast(mag)) else @intCast(mag);
}

/// Canonical normalisation for cosine: norm64 = @sqrt(squaredNorm(o).label()), u_i = fl32(o_i / norm64).
/// Pure, zero allocation; refuses non-finite inputs and zero vectors.
pub fn normalizeRow(o: []const f32, out: []f32) Error!void {
    if (o.len != out.len) return error.DimensionMismatch;
    if (o.len == 0 or o.len > max_dims) return error.InvalidDims;
    const norm2 = vea.squaredNorm(o) catch |err| return switch (err) {
        error.NonFiniteInput => error.NonFinite,
        error.TooManyDimensions => error.InvalidDims,
        else => error.NonFinite,
    };
    if (norm2.isZero()) return error.ZeroNorm;
    const norm64 = @sqrt(norm2.label());
    for (o, out) |v, *dst| {
        dst.* = @floatCast(@as(f64, v) / norm64);
    }
}

/// Scalar reference for exact integer code dot product <t, u> in i64 (|<t, u>| < 2^38).
/// Validates t[i] in [-127, 127] and u[i] in [-32767, 32767].
pub fn dotCodes(t: []const i8, u: []const i16) Error!i64 {
    if (t.len != u.len) return error.DimensionMismatch;
    if (t.len == 0 or t.len > max_dims) return error.InvalidDims;
    var acc: i64 = 0;
    for (t, u) |ti, ui| {
        if (ti == -128 or ui == -32768) return error.InvalidCode;
        acc += @as(i64, ti) * @as(i64, ui);
    }
    return acc;
}

/// Fast scalar integer dot product when codes are already validated (e.g. from decoded Blob).
pub fn dotCodesUnchecked(t: []const i8, u: []const i16) i64 {
    std.debug.assert(t.len == u.len and t.len <= max_dims);
    var acc: i64 = 0;
    for (t, u) |ti, ui| {
        acc += @as(i64, ti) * @as(i64, ui);
    }
    return acc;
}

// ---- Query side ----

/// Quantise query q into caller buffer u_out (i16^D) with step 2^f and compute exact norm bounds
/// and residual norm ||s||_up. On error, u_out is untouched.
pub fn prepareQuery(metric: Metric, q: []const f32, u_out: []i16) Error!PreparedQuery {
    if (q.len != u_out.len) return error.DimensionMismatch;
    if (q.len == 0 or q.len > max_dims) return error.InvalidDims;

    var max_bits: u32 = 0;
    for (q) |v| {
        const b: u32 = @as(u32, @bitCast(v)) & 0x7fff_ffff;
        if (b >= 0x7f80_0000) return error.NonFinite;
        if (b > max_bits) max_bits = b;
    }

    if (max_bits == 0) {
        if (metric == .cosine) return error.ZeroNorm;
        @memset(u_out, 0);
        return .{
            .metric = metric,
            .dims = @intCast(q.len),
            .f = query_exp_min,
            .q_norm_lo = 0.0,
            .q_norm_up = 0.0,
            .q_norm2_lo = 0.0,
            .q_norm2_hi = 0.0,
            .s_norm_up = 0.0,
        };
    }

    const f = chooseQueryExponent(max_bits);
    const scale64 = pow2(f);
    var s_sq: f64 = 0.0;
    for (q, u_out) |v, *dst| {
        const ui = quantizeCoordI16(v, f);
        dst.* = ui;
        const s = @as(f64, v) - @as(f64, @floatFromInt(ui)) * scale64; // exact by Sterbenz
        s_sq = addUp(s_sq, s * s); // s * s exact in f64 (<= 48-bit significand)
    }
    const s_norm_up = sqrtUp(s_sq) catch unreachable; // s_sq == 0 or in [2^-298, 2^242]

    const q_norm2_acc = vea.squaredNorm(q) catch unreachable; // already validated finite & dims
    const q_norm2_lo = roundAccToF64Down(q_norm2_acc);
    const q_norm2_hi = roundAccToF64Up(q_norm2_acc);
    const q_norm_lo = sqrtDown(q_norm2_lo) catch unreachable; // in [2^-298, 2^272)
    const q_norm_up = sqrtUp(q_norm2_hi) catch unreachable;

    return .{
        .metric = metric,
        .dims = @intCast(q.len),
        .f = f,
        .q_norm_lo = q_norm_lo,
        .q_norm_up = q_norm_up,
        .q_norm2_lo = q_norm2_lo,
        .q_norm2_hi = q_norm2_hi,
        .s_norm_up = s_norm_up,
    };
}

// ---- Stage Q outward-rounded intervals ----

fn finished(lo: f64, hi: f64) Bound {
    if (!std.math.isFinite(lo) or !std.math.isFinite(hi) or lo > hi) return .needs_exact;
    return .{ .interval = .{ .lo = lo, .hi = hi } };
}

fn dotIntervalCore(e: i16, dot_int: i64, stats: RowStats, pq: PreparedQuery) Inexact!Interval {
    if (e < exp_min or e > exp_max) return error.OutOfRange;
    if (pq.f < query_exp_min or pq.f > query_exp_max) return error.OutOfRange;
    const rho: f64 = stats.rho_up;
    const dnorm: f64 = stats.dnorm_up;
    if (!std.math.isFinite(rho) or rho < 0 or !std.math.isFinite(dnorm) or dnorm < 0) return error.OutOfRange;
    if (!std.math.isFinite(pq.q_norm_up) or pq.q_norm_up < 0 or !std.math.isFinite(pq.s_norm_up) or pq.s_norm_up < 0) return error.OutOfRange;
    // |dot_int| < 2^38 < 2^53 and e + f in [-298, 236], so center is exact in f64.
    const center = @as(f64, @floatFromInt(dot_int)) * pow2(@as(i32, e) + @as(i32, pq.f));
    if (!std.math.isFinite(center)) return error.OutOfRange;
    const term1 = try mulUp(rho, pq.q_norm_up);
    const term2 = try mulUp(dnorm, pq.s_norm_up);
    const err = addUp(term1, term2);
    return .{
        .lo = addDown(center, -err),
        .hi = addUp(center, err),
    };
}

/// Stage Q raw metric interval from a precomputed exact integer dot product <t, u>.
/// Returns an interval around:
///   - `dot`:        <o, q>
///   - `cosine`:     <o, q> / (||o|| ||q||)   (clamped to [-1, 1])
///   - `squared_l2`: ||o - q||^2 >= 0         (non-negative, matching vector_exact_acc.squaredL2)
pub fn stageQFromDot(metric: Metric, e: i16, dot_int: i64, stats: RowStats, pq: PreparedQuery) Bound {
    const dot_iv = dotIntervalCore(e, dot_int, stats, pq) catch return .needs_exact;
    if (!std.math.isFinite(dot_iv.lo) or !std.math.isFinite(dot_iv.hi) or dot_iv.lo > dot_iv.hi) return .needs_exact;
    switch (metric) {
        .dot => return finished(dot_iv.lo, dot_iv.hi),
        .cosine => {
            if (!(pq.q_norm_lo > 0) or !(pq.q_norm_up >= pq.q_norm_lo)) return .needs_exact;
            const raw_lo = if (dot_iv.lo > 0)
                (divDown(dot_iv.lo, pq.q_norm_up) catch return .needs_exact)
            else if (dot_iv.lo < 0)
                (divDown(dot_iv.lo, pq.q_norm_lo) catch return .needs_exact)
            else
                0.0;
            const raw_hi = if (dot_iv.hi > 0)
                (divUp(dot_iv.hi, pq.q_norm_lo) catch return .needs_exact)
            else if (dot_iv.hi < 0)
                (divUp(dot_iv.hi, pq.q_norm_up) catch return .needs_exact)
            else
                0.0;
            const lo = @max(-1.0, addDown(raw_lo, -cosine_slack));
            const hi = @min(1.0, addUp(raw_hi, cosine_slack));
            return finished(lo, hi);
        },
        .squared_l2 => {
            const n_lo: f64 = stats.norm2_lo;
            const n_hi: f64 = stats.norm2_hi;
            if (!std.math.isFinite(n_lo) or !std.math.isFinite(n_hi) or n_lo < 0 or n_lo > n_hi) return .needs_exact;
            if (!std.math.isFinite(pq.q_norm2_lo) or !std.math.isFinite(pq.q_norm2_hi) or pq.q_norm2_lo < 0 or pq.q_norm2_lo > pq.q_norm2_hi) return .needs_exact;
            // Multiplying by 2 is exact in f64 (exponent + 1; |dot| < 2^275).
            const sum_lo = addDown(n_lo, pq.q_norm2_lo);
            const sum_hi = addUp(n_hi, pq.q_norm2_hi);
            const lo_raw = addDown(sum_lo, -2.0 * dot_iv.hi);
            const hi_raw = addUp(sum_hi, -2.0 * dot_iv.lo);
            const lo = if (lo_raw > 0.0) lo_raw else 0.0;
            return finished(lo, hi_raw);
        },
    }
}

/// Stage Q oriented score interval (higher is better: dot = <o,q>, cosine = <o,q>/(||o||||q||),
/// squared_l2 = -||o-q||^2; VEC-1 section 4, Lemma C).
pub fn stageQOrientedFromDot(metric: Metric, e: i16, dot_int: i64, stats: RowStats, pq: PreparedQuery) Bound {
    const raw = stageQFromDot(metric, e, dot_int, stats, pq);
    return switch (raw) {
        .needs_exact => .needs_exact,
        .interval => |iv| switch (metric) {
            .dot, .cosine => .{ .interval = iv },
            .squared_l2 => .{ .interval = .{
                .lo = if (iv.hi == 0) 0.0 else -iv.hi,
                .hi = if (iv.lo == 0) 0.0 else -iv.lo,
            } },
        },
    };
}

pub fn stageQInterval(metric: Metric, e: i16, t: []const i8, stats: RowStats, pq: PreparedQuery, u: []const i16) Error!Bound {
    if (pq.dims != t.len or pq.dims != u.len) return error.DimensionMismatch;
    const d = try dotCodes(t, u);
    return stageQFromDot(metric, e, d, stats, pq);
}

pub fn stageQOrientedInterval(metric: Metric, e: i16, t: []const i8, stats: RowStats, pq: PreparedQuery, u: []const i16) Error!Bound {
    if (pq.dims != t.len or pq.dims != u.len) return error.DimensionMismatch;
    const d = try dotCodes(t, u);
    return stageQOrientedFromDot(metric, e, d, stats, pq);
}

// ---- Blob layout & C-Q8 builder ----

fn metricFromByte(b: u8) Error!Metric {
    return switch (b) {
        0 => .dot,
        1 => .cosine,
        2 => .squared_l2,
        else => error.UnknownCode,
    };
}

pub fn rowStatBytes(metric: Metric) usize {
    return switch (metric) {
        .dot, .cosine => 8,
        .squared_l2 => 16,
    };
}

const Layout = struct {
    exponents_offset: usize,
    codes_offset: usize,
    stats_offset: usize,
    digest_offset: usize,
    total_len: usize,
};

fn computeLayout(metric: Metric, dims: u32, row_count: u32, part_count: u32) Error!Layout {
    if (dims == 0 or dims > max_dims) return error.InvalidDims;
    if (row_count == 0) return error.EmptyBlob;
    if (part_count == 0 or part_count > row_count) return error.InvalidPartCount;

    const exp_bytes = std.math.mul(usize, part_count, 2) catch return error.NonCanonical;
    const code_elems = std.math.mul(usize, row_count, dims) catch return error.NonCanonical;
    const stats_bytes = std.math.mul(usize, row_count, rowStatBytes(metric)) catch return error.NonCanonical;

    const exponents_offset = header_bytes;
    const codes_offset = std.math.add(usize, exponents_offset, exp_bytes) catch return error.NonCanonical;
    const stats_offset = std.math.add(usize, codes_offset, code_elems) catch return error.NonCanonical;
    const digest_offset = std.math.add(usize, stats_offset, stats_bytes) catch return error.NonCanonical;
    const total_len = std.math.add(usize, digest_offset, digest_bytes) catch return error.NonCanonical;

    return .{
        .exponents_offset = exponents_offset,
        .codes_offset = codes_offset,
        .stats_offset = stats_offset,
        .digest_offset = digest_offset,
        .total_len = total_len,
    };
}

/// Exact encoded byte length of a `rural.canopy.vector-q8/1` blob.
pub fn encodedLen(metric: Metric, dims: u32, row_count: u32, part_count: u32) Error!usize {
    const layout = try computeLayout(metric, dims, row_count, part_count);
    return layout.total_len;
}

fn readU16(bytes: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, bytes[off..][0..2], .little);
}

fn readI16(bytes: []const u8, off: usize) i16 {
    return std.mem.readInt(i16, bytes[off..][0..2], .little);
}

fn readU32(bytes: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}

fn writeI16(buf: []u8, off: usize, v: i16) void {
    std.mem.writeInt(i16, buf[off..][0..2], v, .little);
}

fn writeU32(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .little);
}

fn writeF32(buf: []u8, off: usize, v: f32) void {
    writeU32(buf, off, @bitCast(v));
}

/// Canonical stat validation: sign bit must be 0 (no negative or -0.0), not NaN;
/// if `require_finite`, +Inf is also refused.
fn validStatBits(bits: u32, require_finite: bool) bool {
    if ((bits >> 31) != 0) return false; // negative or -0.0
    if (bits > 0x7f80_0000) return false; // NaN
    if (require_finite and bits == 0x7f80_0000) return false; // +Inf
    return true;
}

fn rowSquaredNormFromSegment(seg: ts.Segment, row_idx: usize) Error!vea.Acc {
    var acc: vea.Acc = .{};
    for (0..seg.dims) |d| {
        const v = seg.rowCoord(row_idx, d);
        acc.addProduct(v, v) catch return error.NonFinite;
    }
    return acc;
}

fn rowSquaredNormFromSlice(vec: []const f32) Error!vea.Acc {
    return vea.squaredNorm(vec) catch |err| return switch (err) {
        error.NonFiniteInput => error.NonFinite,
        error.TooManyDimensions => error.InvalidDims,
        else => error.NonFinite,
    };
}

/// Quantise one part from a decoded truth segment directly into its disjoint output slices.
fn buildPartFromSegment(
    seg: ts.Segment,
    metric: Metric,
    part_idx: usize,
    layout: Layout,
    out: []u8,
) Error!void {
    const pe = seg.partAt(part_idx);
    const dims: usize = seg.dims;
    const first_row: usize = pe.first_row;
    const row_count: usize = pe.row_count;

    // Pass 1: validate finiteness / cosine zero-norm and find max magnitude bit pattern in part.
    var max_bits: u32 = 0;
    for (0..row_count) |k| {
        const r = first_row + k;
        if (metric == .cosine) {
            const norm2 = try rowSquaredNormFromSegment(seg, r);
            if (norm2.isZero()) return error.ZeroNorm;
            const norm64 = @sqrt(norm2.label());
            for (0..dims) |d| {
                const u: f32 = @floatCast(@as(f64, seg.rowCoord(r, d)) / norm64);
                const b: u32 = @as(u32, @bitCast(u)) & 0x7fff_ffff;
                if (b > max_bits) max_bits = b;
            }
        } else {
            for (0..dims) |d| {
                const b: u32 = seg.rowCoordBits(r, d) & 0x7fff_ffff;
                if (b >= 0x7f80_0000) return error.NonFinite;
                if (b > max_bits) max_bits = b;
            }
        }
    }

    const e = choosePartExponent(max_bits);
    writeI16(out, layout.exponents_offset + part_idx * 2, e);
    const scale64 = pow2(e);
    const stat_stride = rowStatBytes(metric);

    // Pass 2: quantise every row in the part and compute exact residual norm & dnorm_up.
    for (0..row_count) |k| {
        const r = first_row + k;
        const code_off = layout.codes_offset + r * dims;
        const stat_off = layout.stats_offset + r * stat_stride;

        var res_acc: vea.Acc = .{};
        var t_sq: u64 = 0;

        if (metric == .cosine) {
            const norm2 = rowSquaredNormFromSegment(seg, r) catch unreachable;
            const norm64 = @sqrt(norm2.label());
            for (0..dims) |d| {
                const u: f32 = @floatCast(@as(f64, seg.rowCoord(r, d)) / norm64);
                const t = quantizeCoordI8(u, e);
                out[code_off + d] = @bitCast(t);
                const mag: u64 = @abs(t);
                t_sq += mag * mag;
                const d64 = @as(f64, @floatFromInt(t)) * scale64;
                const d_f32: f32 = @floatCast(d64); // |u| <= 1, so e <= -6 and d64 is always exact f32
                res_acc.addSquaredDifference(u, d_f32) catch unreachable;
            }
        } else {
            for (0..dims) |d| {
                const v = seg.rowCoord(r, d);
                const t = quantizeCoordI8(v, e);
                out[code_off + d] = @bitCast(t);
                const mag: u64 = @abs(t);
                t_sq += mag * mag;
                const d64 = @as(f64, @floatFromInt(t)) * scale64;
                if (@abs(d64) < 0x1p128) {
                    const d_f32: f32 = @floatCast(d64); // exact in f32
                    res_acc.addSquaredDifference(v, d_f32) catch unreachable;
                } else {
                    // Only reachable for e == 122, |t| == 64 (d64 == +-2^128); v - d64 is exact f32.
                    const diff_f32: f32 = @floatCast(@as(f64, v) - d64);
                    std.debug.assert(@as(f64, diff_f32) == @as(f64, v) - d64);
                    res_acc.addProduct(diff_f32, diff_f32) catch unreachable;
                }
            }
        }

        const rho_up = accSqrtToF32Up(res_acc);
        const dnorm_up: f32 = if (t_sq == 0)
            0.0
        else
            f64ToF32Up(scale64 * (sqrtUp(@floatFromInt(t_sq)) catch unreachable));

        writeF32(out, stat_off, rho_up);
        writeF32(out, stat_off + 4, dnorm_up);

        if (metric == .squared_l2) {
            const o_norm2 = rowSquaredNormFromSegment(seg, r) catch unreachable;
            const norm2_lo = f64ToF32Down(roundAccToF64Down(o_norm2));
            const norm2_hi = f64ToF32Up(roundAccToF64Up(o_norm2));
            writeF32(out, stat_off + 8, norm2_lo);
            writeF32(out, stat_off + 12, norm2_hi);
        }
    }
}

/// Quantise one part from raw caller slices directly into its disjoint output slices.
fn buildPartFromRaw(
    input: RawInput,
    part_idx: usize,
    layout: Layout,
    out: []u8,
) Error!void {
    const pe = input.parts[part_idx];
    const dims: usize = input.dims;
    const first_row: usize = pe.first_row;
    const row_count: usize = pe.row_count;

    var max_bits: u32 = 0;
    for (0..row_count) |k| {
        const vec = input.vectors[first_row + k];
        if (vec.len != dims) return error.DimensionMismatch;
        if (input.metric == .cosine) {
            const norm2 = try rowSquaredNormFromSlice(vec);
            if (norm2.isZero()) return error.ZeroNorm;
            const norm64 = @sqrt(norm2.label());
            for (vec) |v| {
                const u: f32 = @floatCast(@as(f64, v) / norm64);
                const b: u32 = @as(u32, @bitCast(u)) & 0x7fff_ffff;
                if (b > max_bits) max_bits = b;
            }
        } else {
            for (vec) |v| {
                const b: u32 = @as(u32, @bitCast(v)) & 0x7fff_ffff;
                if (b >= 0x7f80_0000) return error.NonFinite;
                if (b > max_bits) max_bits = b;
            }
        }
    }

    const e = choosePartExponent(max_bits);
    writeI16(out, layout.exponents_offset + part_idx * 2, e);
    const scale64 = pow2(e);
    const stat_stride = rowStatBytes(input.metric);

    for (0..row_count) |k| {
        const r = first_row + k;
        const vec = input.vectors[r];
        const code_off = layout.codes_offset + r * dims;
        const stat_off = layout.stats_offset + r * stat_stride;

        var res_acc: vea.Acc = .{};
        var t_sq: u64 = 0;

        if (input.metric == .cosine) {
            const norm2 = rowSquaredNormFromSlice(vec) catch unreachable;
            const norm64 = @sqrt(norm2.label());
            for (vec, 0..) |v, d| {
                const u: f32 = @floatCast(@as(f64, v) / norm64);
                const t = quantizeCoordI8(u, e);
                out[code_off + d] = @bitCast(t);
                const mag: u64 = @abs(t);
                t_sq += mag * mag;
                const d64 = @as(f64, @floatFromInt(t)) * scale64;
                const d_f32: f32 = @floatCast(d64);
                res_acc.addSquaredDifference(u, d_f32) catch unreachable;
            }
        } else {
            for (vec, 0..) |v, d| {
                const t = quantizeCoordI8(v, e);
                out[code_off + d] = @bitCast(t);
                const mag: u64 = @abs(t);
                t_sq += mag * mag;
                const d64 = @as(f64, @floatFromInt(t)) * scale64;
                if (@abs(d64) < 0x1p128) {
                    const d_f32: f32 = @floatCast(d64);
                    res_acc.addSquaredDifference(v, d_f32) catch unreachable;
                } else {
                    const diff_f32: f32 = @floatCast(@as(f64, v) - d64);
                    std.debug.assert(@as(f64, diff_f32) == @as(f64, v) - d64);
                    res_acc.addProduct(diff_f32, diff_f32) catch unreachable;
                }
            }
        }

        const rho_up = accSqrtToF32Up(res_acc);
        const dnorm_up: f32 = if (t_sq == 0)
            0.0
        else
            f64ToF32Up(scale64 * (sqrtUp(@floatFromInt(t_sq)) catch unreachable));

        writeF32(out, stat_off, rho_up);
        writeF32(out, stat_off + 4, dnorm_up);

        if (input.metric == .squared_l2) {
            const o_norm2 = rowSquaredNormFromSlice(vec) catch unreachable;
            const norm2_lo = f64ToF32Down(roundAccToF64Down(o_norm2));
            const norm2_hi = f64ToF32Up(roundAccToF64Up(o_norm2));
            writeF32(out, stat_off + 8, norm2_lo);
            writeF32(out, stat_off + 12, norm2_hi);
        }
    }
}

fn writeHeaderAndDigest(
    out: []u8,
    truth_digest: Digest,
    metric: Metric,
    dims: u32,
    row_count: u32,
    part_count: u32,
    layout: Layout,
) void {
    var at: usize = 0;
    out[at] = @intCast(domain.len);
    at += 1;
    @memcpy(out[at..][0..domain.len], domain);
    at += domain.len;
    out[at] = alg_sha256;
    at += 1;
    @memcpy(out[at..][0..digest_bytes], &truth_digest);
    at += digest_bytes;
    writeU32(out, at, quant_rule);
    at += 4;
    out[at] = @intFromEnum(metric);
    at += 1;
    writeU32(out, at, dims);
    at += 4;
    writeU32(out, at, row_count);
    at += 4;
    writeU32(out, at, part_count);
    at += 4;
    std.debug.assert(at == header_bytes);

    var hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(out[0..layout.digest_offset], &hash, .{});
    out[layout.digest_offset] = alg_sha256;
    @memcpy(out[layout.digest_offset + 1 ..][0..Sha256.digest_length], &hash);
}

fn validateRawInput(input: RawInput) Error!Layout {
    if (input.truth_digest[0] != alg_sha256) return error.WrongAlg;
    if (input.dims == 0 or input.dims > max_dims) return error.InvalidDims;
    if (input.vectors.len == 0) return error.EmptyBlob;
    if (input.vectors.len > std.math.maxInt(u32)) return error.NonCanonical;
    if (input.parts.len == 0 or input.parts.len > input.vectors.len) return error.InvalidPartCount;

    var expected_first: u64 = 0;
    for (input.parts) |p| {
        if (p.row_count == 0 or p.first_row != expected_first) return error.InvalidPartDirectory;
        expected_first += p.row_count;
    }
    if (expected_first != input.vectors.len) return error.InvalidPartDirectory;

    // Pre-validate all rows so `out` stays untouched on any validation error.
    for (input.vectors) |vec| {
        if (vec.len != input.dims) return error.DimensionMismatch;
        var any_nonzero = false;
        for (vec) |v| {
            const b: u32 = @as(u32, @bitCast(v)) & 0x7fff_ffff;
            if (b >= 0x7f80_0000) return error.NonFinite;
            if (b != 0) any_nonzero = true;
        }
        if (input.metric == .cosine and !any_nonzero) return error.ZeroNorm;
    }

    return computeLayout(
        input.metric,
        input.dims,
        @intCast(input.vectors.len),
        @intCast(input.parts.len),
    );
}

fn validateSegmentForBuild(seg: ts.Segment, metric: Metric) Error!Layout {
    if (seg.digest[0] != alg_sha256) return error.WrongAlg;
    const layout = try computeLayout(metric, seg.dims, seg.row_count, seg.part_count);
    if (metric == .cosine) {
        for (0..seg.row_count) |r| {
            var any_nonzero = false;
            for (0..seg.dims) |d| {
                const b = seg.rowCoordBits(r, d) & 0x7fff_ffff;
                if (b >= 0x7f80_0000) return error.NonFinite;
                if (b != 0) any_nonzero = true;
            }
            if (!any_nonzero) return error.ZeroNorm;
        }
    }
    return layout;
}

/// Pure single-threaded reference build from a decoded truth segment into caller buffer `out`.
/// On error `out` is untouched.
pub fn buildFromSegment(seg: ts.Segment, metric: Metric, out: []u8) Error![]u8 {
    return buildFromSegmentParallel(seg, metric, out, 1);
}

/// Part-parallel build from a decoded truth segment into caller buffer `out`.
/// Deterministic: output bytes are identical for any `num_threads >= 1`.
pub fn buildFromSegmentParallel(seg: ts.Segment, metric: Metric, out: []u8, num_threads: usize) Error![]u8 {
    const layout = try validateSegmentForBuild(seg, metric);
    if (out.len < layout.total_len) return error.Truncated;
    const dst = out[0..layout.total_len];

    const part_count: usize = seg.part_count;
    const worker_count = @min(@max(num_threads, 1), @min(part_count, max_build_threads));

    if (worker_count <= 1) {
        for (0..part_count) |p| try buildPartFromSegment(seg, metric, p, layout, dst);
    } else {
        const Ctx = struct {
            seg: ts.Segment,
            metric: Metric,
            layout: Layout,
            dst: []u8,
            next_part: std.atomic.Value(usize),
            failed: std.atomic.Value(u32),

            fn run(ctx: *@This()) void {
                while (true) {
                    const p = ctx.next_part.fetchAdd(1, .monotonic);
                    if (p >= ctx.seg.part_count) break;
                    buildPartFromSegment(ctx.seg, ctx.metric, p, ctx.layout, ctx.dst) catch {
                        ctx.failed.store(1, .release);
                        return;
                    };
                }
            }
        };
        var ctx: Ctx = .{
            .seg = seg,
            .metric = metric,
            .layout = layout,
            .dst = dst,
            .next_part = std.atomic.Value(usize).init(0),
            .failed = std.atomic.Value(u32).init(0),
        };
        var threads: [max_build_threads - 1]std.Thread = undefined;
        var spawned: usize = 0;
        var spawn_err = false;
        while (spawned < worker_count - 1) : (spawned += 1) {
            threads[spawned] = std.Thread.spawn(.{}, Ctx.run, .{&ctx}) catch {
                spawn_err = true;
                break;
            };
        }
        Ctx.run(&ctx);
        for (threads[0..spawned]) |t| t.join();
        if (spawn_err) return error.ThreadSpawnFailed;
        if (ctx.failed.load(.acquire) != 0) return error.NonFinite;
    }

    writeHeaderAndDigest(dst, seg.digest, metric, seg.dims, seg.row_count, seg.part_count, layout);
    return dst;
}

/// Pure single-threaded reference build from raw caller row slices into caller buffer `out`.
/// On error `out` is untouched.
pub fn build(input: RawInput, out: []u8) Error![]u8 {
    return buildParallel(input, out, 1);
}

/// Part-parallel build from raw caller row slices into caller buffer `out`.
/// Deterministic: output bytes are identical for any `num_threads >= 1`.
pub fn buildParallel(input: RawInput, out: []u8, num_threads: usize) Error![]u8 {
    const layout = try validateRawInput(input);
    if (out.len < layout.total_len) return error.Truncated;
    const dst = out[0..layout.total_len];

    const part_count = input.parts.len;
    const worker_count = @min(@max(num_threads, 1), @min(part_count, max_build_threads));

    if (worker_count <= 1) {
        for (0..part_count) |p| try buildPartFromRaw(input, p, layout, dst);
    } else {
        const Ctx = struct {
            input: RawInput,
            layout: Layout,
            dst: []u8,
            next_part: std.atomic.Value(usize),
            failed: std.atomic.Value(u32),

            fn run(ctx: *@This()) void {
                while (true) {
                    const p = ctx.next_part.fetchAdd(1, .monotonic);
                    if (p >= ctx.input.parts.len) break;
                    buildPartFromRaw(ctx.input, p, ctx.layout, ctx.dst) catch {
                        ctx.failed.store(1, .release);
                        return;
                    };
                }
            }
        };
        var ctx: Ctx = .{
            .input = input,
            .layout = layout,
            .dst = dst,
            .next_part = std.atomic.Value(usize).init(0),
            .failed = std.atomic.Value(u32).init(0),
        };
        var threads: [max_build_threads - 1]std.Thread = undefined;
        var spawned: usize = 0;
        var spawn_err = false;
        while (spawned < worker_count - 1) : (spawned += 1) {
            threads[spawned] = std.Thread.spawn(.{}, Ctx.run, .{&ctx}) catch {
                spawn_err = true;
                break;
            };
        }
        Ctx.run(&ctx);
        for (threads[0..spawned]) |t| t.join();
        if (spawn_err) return error.ThreadSpawnFailed;
        if (ctx.failed.load(.acquire) != 0) return error.NonFinite;
    }

    writeHeaderAndDigest(
        dst,
        input.truth_digest,
        input.metric,
        input.dims,
        @intCast(input.vectors.len),
        @intCast(part_count),
        layout,
    );
    return dst;
}

// ---- Strict C-Q8 Blob Decoder & Borrowed View ----

/// Borrowed view over a strictly decoded `rural.canopy.vector-q8/1` blob. Zero allocation.
pub const Blob = struct {
    bytes: []const u8,
    truth_digest: Digest,
    metric: Metric,
    dims: u32,
    row_count: u32,
    part_count: u32,
    exponents_offset: usize,
    codes_offset: usize,
    stats_offset: usize,
    digest: Digest,

    pub fn partExponent(self: Blob, part_idx: usize) i16 {
        std.debug.assert(part_idx < self.part_count);
        return readI16(self.bytes, self.exponents_offset + part_idx * 2);
    }

    pub fn rowCodes(self: Blob, row_idx: usize) []const i8 {
        std.debug.assert(row_idx < self.row_count);
        const stride: usize = self.dims;
        const raw = self.bytes[self.codes_offset + row_idx * stride ..][0..stride];
        return @ptrCast(raw);
    }

    pub fn rowStats(self: Blob, row_idx: usize) RowStats {
        std.debug.assert(row_idx < self.row_count);
        const stride = rowStatBytes(self.metric);
        const off = self.stats_offset + row_idx * stride;
        const rho_up: f32 = @bitCast(readU32(self.bytes, off));
        const dnorm_up: f32 = @bitCast(readU32(self.bytes, off + 4));
        if (self.metric == .squared_l2) {
            return .{
                .rho_up = rho_up,
                .dnorm_up = dnorm_up,
                .norm2_lo = @bitCast(readU32(self.bytes, off + 8)),
                .norm2_hi = @bitCast(readU32(self.bytes, off + 12)),
            };
        }
        return .{ .rho_up = rho_up, .dnorm_up = dnorm_up };
    }

    /// Stage Q raw metric interval for row `row_idx` in part `part_idx`.
    pub fn scoreRow(self: Blob, part_idx: usize, row_idx: usize, pq: PreparedQuery, u: []const i16) Error!Bound {
        if (pq.metric != self.metric) return error.MetricMismatch;
        if (part_idx >= self.part_count) return error.InvalidPartCount;
        if (row_idx >= self.row_count) return error.NonCanonical;
        if (pq.dims != self.dims or u.len != self.dims) return error.DimensionMismatch;
        const t = self.rowCodes(row_idx);
        const d = dotCodesUnchecked(t, u);
        return stageQFromDot(self.metric, self.partExponent(part_idx), d, self.rowStats(row_idx), pq);
    }

    /// Stage Q oriented score interval (higher is better) for row `row_idx` in part `part_idx`.
    pub fn scoreRowOriented(self: Blob, part_idx: usize, row_idx: usize, pq: PreparedQuery, u: []const i16) Error!Bound {
        if (pq.metric != self.metric) return error.MetricMismatch;
        if (part_idx >= self.part_count) return error.InvalidPartCount;
        if (row_idx >= self.row_count) return error.NonCanonical;
        if (pq.dims != self.dims or u.len != self.dims) return error.DimensionMismatch;
        const t = self.rowCodes(row_idx);
        const d = dotCodesUnchecked(t, u);
        return stageQOrientedFromDot(self.metric, self.partExponent(part_idx), d, self.rowStats(row_idx), pq);
    }

    /// Re-encode a decoded blob from its structured accessors into `out` (exact round-trip check).
    pub fn reencode(self: Blob, out: []u8) Error![]u8 {
        const layout = try computeLayout(self.metric, self.dims, self.row_count, self.part_count);
        if (out.len < layout.total_len) return error.Truncated;
        const dst = out[0..layout.total_len];

        for (0..self.part_count) |p| {
            writeI16(dst, layout.exponents_offset + p * 2, self.partExponent(p));
        }
        const dims: usize = self.dims;
        const stat_stride = rowStatBytes(self.metric);
        for (0..self.row_count) |r| {
            const codes = self.rowCodes(r);
            const raw: []const u8 = @ptrCast(codes);
            @memcpy(dst[layout.codes_offset + r * dims ..][0..dims], raw);
            const st = self.rowStats(r);
            const off = layout.stats_offset + r * stat_stride;
            writeF32(dst, off, st.rho_up);
            writeF32(dst, off + 4, st.dnorm_up);
            if (self.metric == .squared_l2) {
                writeF32(dst, off + 8, st.norm2_lo);
                writeF32(dst, off + 12, st.norm2_hi);
            }
        }
        writeHeaderAndDigest(dst, self.truth_digest, self.metric, self.dims, self.row_count, self.part_count, layout);
        return dst;
    }
};

/// Strict decoder for `rural.canopy.vector-q8/1`. Never returns a partial result.
pub fn decode(bytes: []const u8) Error!Blob {
    if (bytes.len < 1) return error.Truncated;
    if (bytes[0] != domain.len) return error.WrongDomain;
    if (bytes.len < 1 + domain.len) return error.Truncated;
    if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes.len < framing_bytes) return error.Truncated;
    if (bytes[framing_bytes - 1] != alg_sha256) return error.WrongAlg;
    if (bytes.len < header_bytes) return error.Truncated;

    const truth_digest: Digest = bytes[framing_bytes..][0..digest_bytes].*;
    if (truth_digest[0] != alg_sha256) return error.WrongAlg;

    const rule = readU32(bytes, framing_bytes + digest_bytes);
    if (rule != quant_rule) return error.UnsupportedQuantRule;

    const metric = try metricFromByte(bytes[framing_bytes + digest_bytes + 4]);
    const dims = readU32(bytes, framing_bytes + digest_bytes + 5);
    if (dims == 0 or dims > max_dims) return error.InvalidDims;
    const row_count = readU32(bytes, framing_bytes + digest_bytes + 9);
    if (row_count == 0) return error.EmptyBlob;
    const part_count = readU32(bytes, framing_bytes + digest_bytes + 13);
    if (part_count == 0 or part_count > row_count) return error.InvalidPartCount;

    const layout = computeLayout(metric, dims, row_count, part_count) catch return error.Truncated;
    if (bytes.len < layout.total_len) return error.Truncated;
    if (bytes.len > layout.total_len) return error.TrailingByte;

    // Verify trailing 33-byte digest before accepting any payload.
    const digest: Digest = bytes[layout.digest_offset..][0..digest_bytes].*;
    if (digest[0] != alg_sha256) return error.WrongAlg;
    var expected_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes[0..layout.digest_offset], &expected_hash, .{});
    if (!std.mem.eql(u8, &expected_hash, digest[1..])) return error.BadDigest;

    // Validate per-part exponents.
    for (0..part_count) |p| {
        const e = readI16(bytes, layout.exponents_offset + p * 2);
        if (e < exp_min or e > exp_max) return error.InvalidExponent;
    }

    // Validate every code in [-127, 127] (refuse -128 = 0x80).
    const codes_end = layout.stats_offset;
    for (bytes[layout.codes_offset..codes_end]) |b| {
        if (b == 0x80) return error.InvalidCode;
    }

    // Validate every row stat.
    const stat_stride = rowStatBytes(metric);
    for (0..row_count) |r| {
        const off = layout.stats_offset + r * stat_stride;
        const rho_bits = readU32(bytes, off);
        const dnorm_bits = readU32(bytes, off + 4);
        if (!validStatBits(rho_bits, false) or !validStatBits(dnorm_bits, false)) return error.InvalidStat;
        if (metric == .squared_l2) {
            const lo_bits = readU32(bytes, off + 8);
            const hi_bits = readU32(bytes, off + 12);
            if (!validStatBits(lo_bits, true) or !validStatBits(hi_bits, false)) return error.InvalidStat;
            const lo: f32 = @bitCast(lo_bits);
            const hi: f32 = @bitCast(hi_bits);
            if (lo > hi) return error.InvalidStat;
        }
    }

    return .{
        .bytes = bytes,
        .truth_digest = truth_digest,
        .metric = metric,
        .dims = dims,
        .row_count = row_count,
        .part_count = part_count,
        .exponents_offset = layout.exponents_offset,
        .codes_offset = layout.codes_offset,
        .stats_offset = layout.stats_offset,
        .digest = digest,
    };
}
