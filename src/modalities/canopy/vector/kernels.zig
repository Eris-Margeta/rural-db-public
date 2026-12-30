//! Canopy CV-05: integer kernels of VEC-1 section 4.5 (RF-181, D-R54).
//!
//! Pure functions over caller slices: no allocation, no IO, no float. Every kernel has a scalar
//! reference (`*Scalar`), which is the definition, and a 128-bit `@Vector` variant (`*Simd`)
//! that is bit-equal to it: integer addition is associative, so lane order cannot change a
//! result. The public entry points (`bitDot`, `dotI8I16`, `sqDistI8`) pick the variant at
//! comptime from the target; targets without 128-bit integer SIMD (`i686` baseline, riscv64
//! without V, ...) compile only the scalar path.
//!
//! Only 128-bit vector types are used (no AVX2 is assumed, VEC-1 section 12).

const std = @import("std");
const builtin = @import("builtin");

pub const Error = error{
    /// The two operand slices have different lengths, or a plane buffer is not `planes * words`.
    LengthMismatch,
    /// Plane count outside `1..max_planes` (data) or `1..max_query_planes` (query).
    PlaneCountOutOfRange,
};

/// Stored data planes P <= 4 (VEC-1 section 4.4 item 3).
pub const max_planes: usize = 4;
/// Query planes: an i16-range integer query in two's complement.
pub const max_query_planes: usize = 16;

pub const Variant = enum { scalar, simd128 };

/// Variant chosen at comptime from the target (VEC-1 section 4.5.4).
pub const variant: Variant = if (simdAvailable()) .simd128 else .scalar;

fn simdAvailable() bool {
    return switch (builtin.cpu.arch) {
        .x86_64 => true,
        .x86 => std.Target.x86.featureSetHas(builtin.cpu.features, .sse2),
        .aarch64, .aarch64_be => true,
        .arm, .armeb, .thumb, .thumbeb => std.Target.arm.featureSetHas(builtin.cpu.features, .neon),
        .wasm32, .wasm64 => std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128),
        else => false,
    };
}

/// True when `@popCount` on a 64-bit word is one hardware instruction in this build
/// (x86 POPCNT, aarch64 CNT, ...). On a baseline `x86_64` target it is a bit-twiddling
/// sequence, which is slower; build the release for `x86_64_v2` or newer.
pub const popcnt_in_use: bool = switch (builtin.cpu.arch) {
    .x86_64, .x86 => std.Target.x86.featureSetHas(builtin.cpu.features, .popcnt),
    .aarch64, .aarch64_be => true,
    .arm, .armeb, .thumb, .thumbeb => std.Target.arm.featureSetHas(builtin.cpu.features, .neon),
    .riscv64, .riscv32 => std.Target.riscv.featureSetHas(builtin.cpu.features, .zbb),
    .wasm32, .wasm64 => true,
    else => false,
};

/// One-line statement of what this binary runs, for logs and the bench report.
pub const report: []const u8 = switch (variant) {
    .scalar => if (popcnt_in_use) "canopy-kernels: scalar, popcnt=hardware" else "canopy-kernels: scalar, popcnt=software",
    .simd128 => if (popcnt_in_use) "canopy-kernels: simd128, popcnt=hardware" else "canopy-kernels: simd128, popcnt=software",
};

// ---------------------------------------------------------------------------------------------
// Bit kernel
// ---------------------------------------------------------------------------------------------

/// <v, z~> = sum_p sum_j s_j * 2^(p+j) * popcount(plane_p AND qplane_j), exact integer.
///
/// Layout (plane-major, as the C-BITS blob, VEC-1 section 5.4): `planes[p*words ..][0..words]`
/// is data plane p; `qplanes[j*words ..][0..words]` is query plane j, `words` = ceil(dims/64).
/// Bits beyond `dims` must be zero in at least one operand; the kernel does not look at `dims`.
/// Data planes have weight +2^p. Query plane j has weight +2^j, except that with `q_signed`
/// the top query plane (j = nq-1) has weight -2^j (two's-complement query integer).
pub fn bitDotScalar(
    planes: []const u64,
    nplanes: usize,
    qplanes: []const u64,
    nq: usize,
    words: usize,
    q_signed: bool,
) Error!i64 {
    try checkBit(planes, nplanes, qplanes, nq, words);
    var total: i64 = 0;
    for (0..nplanes) |p| {
        const pl = planes[p * words ..][0..words];
        for (0..nq) |j| {
            const ql = qplanes[j * words ..][0..words];
            var c: u64 = 0;
            for (pl, ql) |a, b| c += @popCount(a & b);
            total +%= weighted(c, p, j, nq, q_signed);
        }
    }
    return total;
}

/// 128-bit `@Vector` variant of `bitDotScalar`; bit-equal to it. Falls back to the scalar
/// reference on targets without 128-bit integer SIMD.
pub fn bitDotSimd(
    planes: []const u64,
    nplanes: usize,
    qplanes: []const u64,
    nq: usize,
    words: usize,
    q_signed: bool,
) Error!i64 {
    if (comptime variant == .scalar) return bitDotScalar(planes, nplanes, qplanes, nq, words, q_signed);
    try checkBit(planes, nplanes, qplanes, nq, words);
    const V = @Vector(2, u64);
    var total: i64 = 0;
    for (0..nplanes) |p| {
        const pl = planes[p * words ..][0..words];
        for (0..nq) |j| {
            const ql = qplanes[j * words ..][0..words];
            var c: u64 = 0;
            if (comptime popcnt_in_use) {
                // Hardware POPCNT is one instruction per word and beats any vector bit-count:
                // the AND is 128-bit, the count stays in the scalar unit, four chains in flight.
                var c0: u64 = 0;
                var c1: u64 = 0;
                var c2: u64 = 0;
                var c3: u64 = 0;
                var i: usize = 0;
                while (i + 4 <= words) : (i += 4) {
                    const x0: V = @as(V, pl[i..][0..2].*) & @as(V, ql[i..][0..2].*);
                    const x1: V = @as(V, pl[i + 2 ..][0..2].*) & @as(V, ql[i + 2 ..][0..2].*);
                    c0 += @popCount(x0[0]);
                    c1 += @popCount(x0[1]);
                    c2 += @popCount(x1[0]);
                    c3 += @popCount(x1[1]);
                }
                while (i < words) : (i += 1) c0 += @popCount(pl[i] & ql[i]);
                c = c0 + c1 + c2 + c3;
            } else {
                // No POPCNT: a lane-wise vector bit-count (shift/mask/add) is used rather
                // than the same sequence on scalar words.
                var acc0: V = @splat(0);
                var acc1: V = @splat(0);
                var i: usize = 0;
                while (i + 4 <= words) : (i += 4) {
                    acc0 += @as(V, @popCount(@as(V, pl[i..][0..2].*) & @as(V, ql[i..][0..2].*)));
                    acc1 += @as(V, @popCount(@as(V, pl[i + 2 ..][0..2].*) & @as(V, ql[i + 2 ..][0..2].*)));
                }
                const sum = acc0 + acc1;
                c = sum[0] + sum[1];
                while (i < words) : (i += 1) c += @popCount(pl[i] & ql[i]);
            }
            total +%= weighted(c, p, j, nq, q_signed);
        }
    }
    return total;
}

/// Variant selected at comptime for the target.
pub const bitDot = switch (variant) {
    .scalar => bitDotScalar,
    .simd128 => bitDotSimd,
};

inline fn weighted(c: u64, p: usize, j: usize, nq: usize, q_signed: bool) i64 {
    const mag: i64 = @as(i64, @intCast(c)) << @intCast(p + j);
    return if (q_signed and j + 1 == nq) -mag else mag;
}

fn checkBit(planes: []const u64, nplanes: usize, qplanes: []const u64, nq: usize, words: usize) Error!void {
    if (nplanes < 1 or nplanes > max_planes) return error.PlaneCountOutOfRange;
    if (nq < 1 or nq > max_query_planes) return error.PlaneCountOutOfRange;
    if (planes.len != nplanes * words or qplanes.len != nq * words) return error.LengthMismatch;
}

// ---------------------------------------------------------------------------------------------
// Byte kernels
// ---------------------------------------------------------------------------------------------

/// <t, u> for t in i8 and u in i16, accumulated in i64 (exact; |sum| <= len * 2^22).
pub fn dotI8I16Scalar(t: []const i8, u: []const i16) Error!i64 {
    if (t.len != u.len) return error.LengthMismatch;
    var s: i64 = 0;
    for (t, u) |a, b| s += @as(i32, a) * @as(i32, b);
    return s;
}

/// 128-bit `@Vector` variant of `dotI8I16Scalar`; bit-equal to it.
pub fn dotI8I16Simd(t: []const i8, u: []const i16) Error!i64 {
    if (comptime variant == .scalar) return dotI8I16Scalar(t, u);
    if (t.len != u.len) return error.LengthMismatch;
    const V8 = @Vector(8, i8);
    const V16 = @Vector(8, i16);
    const V32 = @Vector(4, i32);
    // One iteration adds at most 2 * 2^22 to a lane; 128 iterations stay far below 2^31.
    const flush_iters = 128;
    var total: i64 = 0;
    var i: usize = 0;
    while (i + 8 <= t.len) {
        var acc: V32 = @splat(0);
        var it: usize = 0;
        while (it < flush_iters and i + 8 <= t.len) : ({
            it += 1;
            i += 8;
        }) {
            const a: V8 = t[i..][0..8].*;
            const b: V16 = u[i..][0..8].*;
            const aw: V16 = a;
            const lo = @as(V32, @shuffle(i16, aw, undefined, [4]i32{ 0, 1, 2, 3 })) *
                @as(V32, @shuffle(i16, b, undefined, [4]i32{ 0, 1, 2, 3 }));
            const hi = @as(V32, @shuffle(i16, aw, undefined, [4]i32{ 4, 5, 6, 7 })) *
                @as(V32, @shuffle(i16, b, undefined, [4]i32{ 4, 5, 6, 7 }));
            acc += lo + hi;
        }
        const lanes: [4]i32 = acc;
        for (lanes) |l| total += l;
    }
    while (i < t.len) : (i += 1) total += @as(i32, t[i]) * @as(i32, u[i]);
    return total;
}

/// Squared Euclidean distance between two i8 code vectors, exact in u64
/// (each term <= 255^2, so no overflow for any slice that fits in memory).
pub fn sqDistI8Scalar(a: []const i8, b: []const i8) Error!u64 {
    if (a.len != b.len) return error.LengthMismatch;
    var s: u64 = 0;
    for (a, b) |x, y| {
        const d: i32 = @as(i32, x) - @as(i32, y);
        s += @as(u32, @intCast(d * d));
    }
    return s;
}

/// 128-bit `@Vector` variant of `sqDistI8Scalar`; bit-equal to it.
pub fn sqDistI8Simd(a: []const i8, b: []const i8) Error!u64 {
    if (comptime variant == .scalar) return sqDistI8Scalar(a, b);
    if (a.len != b.len) return error.LengthMismatch;
    const V8 = @Vector(8, i8);
    const V16 = @Vector(8, i16);
    const V32 = @Vector(4, i32);
    // One iteration adds at most 2 * 255^2 to a lane; 4096 iterations stay below 2^31.
    const flush_iters = 4096;
    var total: u64 = 0;
    var i: usize = 0;
    while (i + 8 <= a.len) {
        var acc: V32 = @splat(0);
        var it: usize = 0;
        while (it < flush_iters and i + 8 <= a.len) : ({
            it += 1;
            i += 8;
        }) {
            const x: V8 = a[i..][0..8].*;
            const y: V8 = b[i..][0..8].*;
            const xw: V16 = x;
            const yw: V16 = y;
            const d = xw - yw; // |d| <= 255, fits i16
            const lo: V32 = @shuffle(i16, d, undefined, [4]i32{ 0, 1, 2, 3 });
            const hi: V32 = @shuffle(i16, d, undefined, [4]i32{ 4, 5, 6, 7 });
            acc += lo * lo + hi * hi;
        }
        const lanes: [4]i32 = acc;
        for (lanes) |l| total += @as(u32, @intCast(l));
    }
    while (i < a.len) : (i += 1) {
        const d: i32 = @as(i32, a[i]) - @as(i32, b[i]);
        total += @as(u32, @intCast(d * d));
    }
    return total;
}

/// Variant selected at comptime for the target.
pub const dotI8I16 = switch (variant) {
    .scalar => dotI8I16Scalar,
    .simd128 => dotI8I16Simd,
};

/// Variant selected at comptime for the target.
pub const sqDistI8 = switch (variant) {
    .scalar => sqDistI8Scalar,
    .simd128 => sqDistI8Simd,
};
