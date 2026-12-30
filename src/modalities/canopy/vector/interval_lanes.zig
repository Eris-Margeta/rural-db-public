//! Canopy CV-06: the f64 interval stage for four rows at a time.
//!
//! Each lane of a `@Vector(4, f64)` runs exactly the operation sequence of the frozen scalar leaf
//! src/query/vector_certified.zig for its own row: dotInterval (:63), squaredL2Interval (:78) and
//! cosineKey (:123). Same order (i = 0..N-1, sequential), same rounding (IEEE round-to-nearest
//! lane-wise add, sub, mul; |x| is exact), no FMA and no @mulAdd (Zig's default strict float mode,
//! as the leaf relies on). The per-row epilogue (the error term E, the outward nextafter, the
//! finiteness test and the cosine key) is scalar and repeats the leaf's expressions literally, or
//! calls the leaf itself (vector_certified.cosineKeyInterval :103), so every lane is bit-equal
//! to the leaf, including `needs_exact` and the error set.
//!
//! Lanes are independent: a row's lane never reads another row's data, so the result of a row does
//! not depend on which other rows share its batch. f64 `@Vector(4, f64)` lowers to AVX (256-bit FP)
//! where present and to two SSE2 halves otherwise, with identical IEEE results.
//!
//! cosineKey: the leaf computes K from dotInterval(q, v), dotInterval(v, v) and dotInterval(q, q).
//! The last one depends on q only, so `cosineKey4` takes it once from the caller (`qNorm2`, which
//! is the leaf's own dotInterval(q, q)); the value is the same bits the leaf computes per row.
//!
//! Pure: no IO, no allocation.
const std = @import("std");
const vc = @import("../../../query/vector_certified.zig");

/// The frozen scalar leaf, re-exported for tests and callers (src/root.zig does not export it).
pub const certified = vc;
pub const lanes: usize = 4;
pub const Score = vc.Score;
pub const Error = vc.Error;
/// One lane's answer: exactly what the scalar leaf returns for that row.
pub const LaneResult = Error!Score;

const V = @Vector(lanes, f64);
const inf = std.math.inf(f64);

// The leaf's private helpers (vector_certified.zig:37-42), repeated literally.
fn up(x: f64) f64 {
    return std.math.nextAfter(f64, x, inf);
}
fn down(x: f64) f64 {
    return std.math.nextAfter(f64, x, -inf);
}

// vector_certified.zig:51-56 (widen).
fn widen(s: f64, e: f64) Score {
    const lo = down(s - e);
    const hi = up(s + e);
    if (!std.math.isFinite(lo) or !std.math.isFinite(hi)) return .needs_exact;
    return .{ .interval = .{ .lo = lo, .hi = hi } };
}

// vector_certified.zig:70-72 (dotInterval epilogue).
fn dotEpilogue(len: usize, s: f64, abs_sum: f64) Score {
    if (abs_sum == 0) return .{ .interval = .{ .lo = 0, .hi = 0 } };
    const n: f64 = @floatFromInt(len);
    return widen(s, up((n * 0x1p-52) * abs_sum));
}

// vector_certified.zig:85-87 (squaredL2Interval epilogue).
fn l2Epilogue(len: usize, s: f64) Score {
    if (s == 0) return .{ .interval = .{ .lo = 0, .hi = 0 } };
    const n: f64 = @floatFromInt(len + 2);
    return widen(s, up((n * 0x1p-52) * s));
}

inline fn gather(v: [lanes][]const f32, i: usize) V {
    return .{ v[0][i], v[1][i], v[2][i], v[3][i] };
}

/// Coordinates i..i+3 of the four rows, transposed: out[c] = (v0[i+c], v1[i+c], v2[i+c], v3[i+c]).
/// Only loads and shuffles; every lane still sees its own coordinates in ascending order.
inline fn gather4(v: [lanes][]const f32, i: usize) [4]V {
    const W = @Vector(4, f32);
    const r0: [4]f64 = @as(V, @as(W, v[0][i..][0..4].*));
    const r1: [4]f64 = @as(V, @as(W, v[1][i..][0..4].*));
    const r2: [4]f64 = @as(V, @as(W, v[2][i..][0..4].*));
    const r3: [4]f64 = @as(V, @as(W, v[3][i..][0..4].*));
    var out: [4]V = undefined;
    inline for (0..4) |c| out[c] = .{ r0[c], r1[c], r2[c], r3[c] };
    return out;
}

const Check = struct { ok: [lanes]bool, err: [lanes]?Error, all_ok: bool };

/// Same predicate as `for (x) |e| if (!std.math.isFinite(e)) return false;` (an f32 is finite iff
/// its exponent field is not all ones), sixteen values per step.
fn allFinite(x: []const f32) bool {
    const W = 16;
    const exp_mask: @Vector(W, u32) = @splat(0x7f80_0000);
    var i: usize = 0;
    while (i + W <= x.len) : (i += W) {
        const bits: @Vector(W, u32) = @bitCast(@as(@Vector(W, f32), x[i..][0..W].*));
        if (@reduce(.Or, (bits & exp_mask) == exp_mask)) return false;
    }
    for (x[i..]) |e| if (!std.math.isFinite(e)) return false;
    return true;
}

fn checkAll(q: []const f32, v: [lanes][]const f32) Check {
    var c: Check = .{ .ok = undefined, .err = .{null} ** lanes, .all_ok = true };
    // checkPair (vector_certified.zig:44-49) per lane: the length test first, then finiteness of q
    // and of v; q's finiteness is shared by every lane and is taken once.
    const q_ok = q.len != 0 and q.len <= vc.max_dims and allFinite(q);
    for (v, 0..) |row, j| {
        if (row.len != q.len or q.len == 0 or q.len > vc.max_dims) {
            c.err[j] = error.InvalidInput;
            c.ok[j] = false;
        } else c.ok[j] = q_ok and allFinite(row);
        if (!c.ok[j]) c.all_ok = false;
    }
    return c;
}

/// Four rows of vector_certified.dotInterval(q, v[j]).
pub fn dotInterval4(q: []const f32, v: [lanes][]const f32) [lanes]LaneResult {
    const c = checkAll(q, v);
    var out: [lanes]LaneResult = undefined;
    if (!c.all_ok) {
        for (&out, 0..) |*o, j| o.* = if (c.err[j]) |e| e else if (!c.ok[j]) .needs_exact else vc.dotInterval(q, v[j]);
        return out;
    }
    var s: V = @splat(0);
    var abs_sum: V = @splat(0);
    var i: usize = 0;
    while (i + 4 <= q.len) : (i += 4) {
        const xs = gather4(v, i);
        inline for (0..4) |cc| {
            const p = @as(V, @splat(@as(f64, q[i + cc]))) * xs[cc]; // exact per lane
            s += p;
            abs_sum += @abs(p);
        }
    }
    while (i < q.len) : (i += 1) {
        const p = @as(V, @splat(@as(f64, q[i]))) * gather(v, i);
        s += p;
        abs_sum += @abs(p);
    }
    const sa: [lanes]f64 = s;
    const aa: [lanes]f64 = abs_sum;
    for (&out, 0..) |*o, j| o.* = dotEpilogue(q.len, sa[j], aa[j]);
    return out;
}

/// Four rows of vector_certified.squaredL2Interval(q, v[j]).
pub fn squaredL2Interval4(q: []const f32, v: [lanes][]const f32) [lanes]LaneResult {
    const c = checkAll(q, v);
    var out: [lanes]LaneResult = undefined;
    if (!c.all_ok) {
        for (&out, 0..) |*o, j| o.* = if (c.err[j]) |e| e else if (!c.ok[j]) .needs_exact else vc.squaredL2Interval(q, v[j]);
        return out;
    }
    var s: V = @splat(0);
    var i: usize = 0;
    while (i + 4 <= q.len) : (i += 4) {
        const xs = gather4(v, i);
        inline for (0..4) |cc| {
            const d = @as(V, @splat(@as(f64, q[i + cc]))) - xs[cc];
            s += d * d;
        }
    }
    while (i < q.len) : (i += 1) {
        const d = @as(V, @splat(@as(f64, q[i]))) - gather(v, i);
        s += d * d;
    }
    const sa: [lanes]f64 = s;
    for (&out, 0..) |*o, j| o.* = l2Epilogue(q.len, sa[j]);
    return out;
}

/// The leaf's dotInterval(q, q), taken once per query for `cosineKey4`.
pub fn qNorm2(q: []const f32) Error!Score {
    return vc.dotInterval(q, q);
}

/// Four rows of vector_certified.cosineKey(q, v[j]). `q_norm2` must be `qNorm2(q)` (an error of
/// it is passed in as the caller got it, so each lane reports what the leaf reports).
pub fn cosineKey4(q: []const f32, v: [lanes][]const f32, q_norm2: Error!Score) [lanes]LaneResult {
    const c = checkAll(q, v);
    var out: [lanes]LaneResult = undefined;
    // The leaf evaluates dotInterval(q, v), then dotInterval(v, v), then dotInterval(q, q), each with
    // `try`, so the first error in that order wins. A lane with an InvalidInput pair fails at the
    // first call; a lane with a non-finite value gets needs_exact from the first two calls and then
    // the q-norm call decides; both paths go through the leaf for that lane.
    if (!c.all_ok) {
        for (&out, 0..) |*o, j| o.* = if (c.ok[j]) laneCosine(q, v[j], q_norm2) else vc.cosineKey(q, v[j]);
        return out;
    }
    var s: V = @splat(0);
    var abs_sum: V = @splat(0);
    var n2: V = @splat(0);
    var n2_abs: V = @splat(0);
    var i: usize = 0;
    while (i + 4 <= q.len) : (i += 4) {
        const xs = gather4(v, i);
        inline for (0..4) |cc| {
            const x = xs[cc];
            const p = @as(V, @splat(@as(f64, q[i + cc]))) * x;
            s += p;
            abs_sum += @abs(p);
            const pp = x * x;
            n2 += pp;
            n2_abs += @abs(pp);
        }
    }
    while (i < q.len) : (i += 1) {
        const x = gather(v, i);
        const p = @as(V, @splat(@as(f64, q[i]))) * x;
        s += p;
        abs_sum += @abs(p);
        const pp = x * x;
        n2 += pp;
        n2_abs += @abs(pp);
    }
    const sa: [lanes]f64 = s;
    const aa: [lanes]f64 = abs_sum;
    const na: [lanes]f64 = n2;
    const naa: [lanes]f64 = n2_abs;
    for (&out, 0..) |*o, j| {
        const dot = dotEpilogue(q.len, sa[j], aa[j]);
        const vn = dotEpilogue(q.len, na[j], naa[j]);
        const qn = q_norm2 catch |e| {
            o.* = e;
            continue;
        };
        o.* = vc.cosineKeyInterval(dot, vn, qn);
    }
    return out;
}

/// One finite lane through the leaf's own sequence with the caller's q norm (used on the slow path).
fn laneCosine(q: []const f32, v: []const f32, q_norm2: Error!Score) LaneResult {
    const dot = try vc.dotInterval(q, v);
    const vn = try vc.dotInterval(v, v);
    return vc.cosineKeyInterval(dot, vn, try q_norm2);
}
