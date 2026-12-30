//! V-CERT-F64: certified intervals for f64 kernels and the top-k acceptance test (unit V-CERT-F64,
//! VECTOR-DECISIONS D2.2, D2.5, D2.6, D2.7).
//! Pure: imports only std, no IO, no allocation. Does not call V-EXACT-ACC and is not used by
//! vector_search.zig; whatever it cannot decide comes back as `needs_exact` for the D1 path.
//!
//! D2.2  Inputs are canonical f32 widened to f64, so every product is exact. Accumulation here is
//!       sequential (i = 0..N-1); the bound holds for any order. For dot:
//!         s~ = fl(sum p_i), S~ = fl(sum |p_i|), E = 2*N*u*S~, u = 2^-53, N <= 2^16.
//!       For squared_l2 with d_i = fl(q_i - v_i): E = 2*(N+2)*u*s~.
//!       Endpoints lo = nextDown(fl(s~ - E)), hi = nextUp(fl(s~ + E)).
//! D2.5  acceptTopK: strict separation along the fast order, then of t_k' against every other row.
//! D2.6  cosineKeyInterval: K = sign(dot)*dot^2/|v|^2 interval from dot and |v|^2 intervals.
//! D2.7  label: a label may come from the interval only when it pins a single binary64 value.
//!
//! assumed_defaults:
//!   AD-2 every rounded operation after the exact products is followed by one outward nextafter
//!        ("always nudge"): E = nextUp(fl(2Nu * S~)); cosine K ops likewise. Sound and reproducible.
//!   AD-3 S~ == 0 (dot) or s~ == 0 (squared_l2) means the exact score is 0: returns [0, 0].
//!   AD-4 a non-finite input forces needs_exact (D2.3's rule applied to the f64 kernel too).
//!   AD-5 a NaN endpoint in acceptTopK: not accepted, every row flagged for rescore.
//!   AD-6 rescore set: every row whose interval meets a failed boundary band (closed):
//!        (a) [lo(t_j), hi(t_j+1)]; (b) [lo(t_k'), max hi(r) over the failing r].
//!   AD-7 with binary64 endpoints D2.7 holds iff lo == hi (a binary64 is its own RNE64 and is
//!        never a binary64 rounding midpoint); -0 is returned as +0 (RNE64 of exact 0).
//!   AD-8 cosine: |q|^2 is taken only for the D1.3 zero-norm refusal; hi(|v|^2) == 0 or
//!        hi(|q|^2) == 0 -> ZeroNorm; lo(|v|^2) <= 0 < hi -> needs_exact.
//!   AD-9 Metric codes 0 dot, 1 cosine, 2 squared_l2 (as V-SPACE-DESC / the counted codec).
const std = @import("std");

pub const max_dims: usize = 1 << 16;
pub const Metric = enum(u8) { dot = 0, cosine = 1, squared_l2 = 2 };
pub const Error = error{ InvalidInput, ZeroNorm };

/// A closed real interval [lo, hi] that contains the exact score (or key).
pub const Interval = struct { lo: f64, hi: f64 };
/// Either a certified interval or a request for the exact (D1) path.
pub const Score = union(enum) { interval: Interval, needs_exact };
pub const Label = union(enum) { value: f64, needs_exact };

const inf = std.math.inf(f64);
fn up(x: f64) f64 {
    return std.math.nextAfter(f64, x, inf);
}
fn down(x: f64) f64 {
    return std.math.nextAfter(f64, x, -inf);
}

fn checkPair(q: []const f32, v: []const f32) Error!bool {
    if (q.len != v.len or q.len == 0 or q.len > max_dims) return error.InvalidInput;
    for (q) |x| if (!std.math.isFinite(x)) return false;
    for (v) |x| if (!std.math.isFinite(x)) return false;
    return true;
}

fn widen(s: f64, e: f64) Score {
    const lo = down(s - e);
    const hi = up(s + e);
    if (!std.math.isFinite(lo) or !std.math.isFinite(hi)) return .needs_exact;
    return .{ .interval = .{ .lo = lo, .hi = hi } };
}

/// D2.2 dot-product interval.
pub fn dotInterval(q: []const f32, v: []const f32) Error!Score {
    if (!try checkPair(q, v)) return .needs_exact;
    var s: f64 = 0;
    var abs_sum: f64 = 0;
    for (q, v) |a, b| {
        const p = @as(f64, a) * @as(f64, b); // exact: 48-bit significands, exponent >= -298
        s += p;
        abs_sum += @abs(p);
    }
    if (abs_sum == 0) return .{ .interval = .{ .lo = 0, .hi = 0 } }; // AD-3
    const n: f64 = @floatFromInt(q.len);
    return widen(s, up((n * 0x1p-52) * abs_sum)); // 2*N*u = N*2^-52, exact
}

/// D2.2 squared_l2 interval.
pub fn squaredL2Interval(q: []const f32, v: []const f32) Error!Score {
    if (!try checkPair(q, v)) return .needs_exact;
    var s: f64 = 0;
    for (q, v) |a, b| {
        const d = @as(f64, a) - @as(f64, b);
        s += d * d;
    }
    if (s == 0) return .{ .interval = .{ .lo = 0, .hi = 0 } }; // AD-3: all d_i are 0
    const n: f64 = @floatFromInt(q.len + 2);
    return widen(s, up((n * 0x1p-52) * s));
}

fn checkNorm(n: Score) Error!?Interval {
    const iv = switch (n) {
        .needs_exact => return null,
        .interval => |iv| iv,
    };
    if (std.math.isNan(iv.lo) or std.math.isNan(iv.hi)) return null;
    if (iv.lo > iv.hi or iv.hi < 0) return error.InvalidInput;
    if (iv.hi == 0) return error.ZeroNorm;
    return iv;
}

/// D2.6 cosine key interval K = sign(dot)*dot^2/|v|^2, every operation rounded outward (AD-2).
/// q_norm2 is used only for the zero-norm refusal (AD-8).
pub fn cosineKeyInterval(dot: Score, v_norm2: Score, q_norm2: Score) Error!Score {
    const vn = (try checkNorm(v_norm2)) orelse return .needs_exact;
    _ = (try checkNorm(q_norm2)) orelse return .needs_exact;
    const d = switch (dot) {
        .needs_exact => return .needs_exact,
        .interval => |iv| iv,
    };
    if (std.math.isNan(d.lo) or std.math.isNan(d.hi)) return .needs_exact;
    if (d.lo > d.hi) return error.InvalidInput;
    if (vn.lo <= 0) return .needs_exact;
    const k: Interval = if (d.lo > 0)
        .{ .lo = down(down(d.lo * d.lo) / vn.hi), .hi = up(up(d.hi * d.hi) / vn.lo) }
    else if (d.hi < 0)
        .{ .lo = -up(up(d.lo * d.lo) / vn.lo), .hi = -down(down(d.hi * d.hi) / vn.hi) }
    else
        .{ .lo = -up(up(d.lo * d.lo) / vn.lo), .hi = up(up(d.hi * d.hi) / vn.lo) };
    return .{ .interval = k };
}

/// D2.6 convenience: K interval for one (q, v) pair with the D2.2 kernel; zero q or v -> ZeroNorm.
pub fn cosineKey(q: []const f32, v: []const f32) Error!Score {
    return cosineKeyInterval(try dotInterval(q, v), try dotInterval(v, v), try dotInterval(q, q));
}

pub const Acceptance = struct { accepted: bool, rescore_count: usize };

/// D2.5 acceptance test. `rows` holds the interval of every permitted row; rows[0..k'] is the fast
/// top-k' in fast order (k' = min(k, rows.len)), the rest in any order. Scores for cosine are K
/// intervals. On return rescore[i] says whether row i must be rescored (AD-6); rescore.len must equal
/// rows.len. k == 0, a length mismatch or lo > hi -> InvalidInput (rescore untouched).
pub fn acceptTopK(metric: Metric, k: usize, rows: []const Interval, rescore: []bool) Error!Acceptance {
    if (k == 0 or rescore.len != rows.len) return error.InvalidInput;
    var any_nan = false;
    for (rows) |r| {
        if (std.math.isNan(r.lo) or std.math.isNan(r.hi)) {
            any_nan = true;
        } else if (r.lo > r.hi) return error.InvalidInput;
    }
    if (any_nan) { // AD-5
        @memset(rescore, true);
        return .{ .accepted = false, .rescore_count = rows.len };
    }
    @memset(rescore, false);
    const kk = @min(k, rows.len);
    var accepted = true;
    var j: usize = 0;
    while (j + 1 < kk) : (j += 1) {
        const a = oriented(metric, rows[j]);
        const b = oriented(metric, rows[j + 1]);
        if (!(a.lo > b.hi)) { // (a), strict
            accepted = false;
            markBand(metric, rows, rescore, .{ .lo = a.lo, .hi = b.hi });
        }
    }
    if (kk > 0 and kk < rows.len) {
        const last = oriented(metric, rows[kk - 1]);
        var worst: ?f64 = null;
        for (rows[kk..]) |r| {
            const o = oriented(metric, r);
            if (!(last.lo > o.hi)) worst = if (worst) |w| @max(w, o.hi) else o.hi; // (b), strict
        }
        if (worst) |w| {
            accepted = false;
            markBand(metric, rows, rescore, .{ .lo = last.lo, .hi = w });
        }
    }
    var count: usize = 0;
    for (rescore) |flag| count += @intFromBool(flag);
    return .{ .accepted = accepted, .rescore_count = count };
}

/// "Better" is higher; squared_l2 is negated (D2.5).
fn oriented(metric: Metric, r: Interval) Interval {
    return if (metric == .squared_l2) .{ .lo = -r.hi, .hi = -r.lo } else r;
}

fn markBand(metric: Metric, rows: []const Interval, rescore: []bool, band: Interval) void {
    for (rows, rescore) |r, *flag| {
        const o = oriented(metric, r);
        if (o.lo <= band.hi and o.hi >= band.lo) flag.* = true;
    }
}

/// D2.7 label eligibility (AD-7): only an interval that pins one finite binary64 yields a label.
pub fn label(score: Score) Label {
    const iv = switch (score) {
        .needs_exact => return .needs_exact,
        .interval => |iv| iv,
    };
    if (iv.lo == iv.hi and std.math.isFinite(iv.lo)) return .{ .value = if (iv.lo == 0) 0.0 else iv.lo };
    return .needs_exact;
}
