//! V-WIRE-FLAT: an additive certified flat search entry point (unit V-WIRE-FLAT, lease
//! ROOT-20261010T2326; VECTOR-DECISIONS D1, D2.4, D2.5, D2.7, D5.2).
//!
//! Pure and allocation-free: every buffer comes from the caller (`Work`, `hits`); no IO.
//! It composes four accepted leaves and changes none of them; vector_search.zig and the
//! wire format are UNCHANGED, and switching the default path is a later unit (needs Eris).
//!   1. V-QUANT-INT8 (vector_quant_int8.zig): D2.4 int8 candidate intervals.
//!   2. V-CERT-F64 (vector_certified.zig): D2.2/D2.6 f64 interval rescore, D2.5 acceptTopK.
//!   3. V-EXACT-ACC (vector_exact_acc.zig): D1 exact scores and the D1.4 order (fallback).
//!   4. V-LABEL-RNE64 (vector_label.zig): D1.5/D2.7 labels RNE64(s).
//!
//! Pipeline for one query (k' = min(k, n)):
//!   int8:  every row gets a D2.4 interval (cosine: K interval from the int8 dot and f64 norms);
//!          rows ordered by oriented interval midpoint (ties: lesser id bytes); D2.5 acceptTopK.
//!   f64:   rows flagged by D2.5 that hold an int8 interval are rescored with V-CERT-F64; the
//!          order is rebuilt and D2.5 runs again.
//!   exact: let L be the k'-th largest oriented lower bound. A row with oriented hi < L is
//!          strictly beaten by k' rows, so it cannot be in the top k'. Every other row (and
//!          every row without an interval) gets its exact D1 score; those rows are ordered by
//!          V-EXACT-ACC rank (D1.4, ties by lesser id bytes) and the first k' are returned.
//!   Labels of returned rows always come from V-LABEL-RNE64 on the exact score, except a
//!   dot/squared_l2 interval with lo == hi, whose V-CERT label is already exact (D2.7).
//! complete = true only when D2.5 accepts (D5.2): at the int8 or f64 stage, or when the D1
//! accumulator stage, which D2.5 names as its final rescore, has decided every candidate.
//! AD-W5 (r3, ROOT-20261010T2351 DR-2): if that exact stage would need more than
//! `Options.exact_budget` rows, the result is complete = false with rows in fast order, but every
//! returned row still carries its D1 label RNE64(s) (D5.4: labels are never null; k' x N work, D2.7).
//!
//! Spec notes carried (ROOT-2326):
//!   Bot05 S-2: acceptTopK has no needs_exact slot. A row without a usable interval never
//!              enters acceptTopK; its presence sends the query to the exact stage.
//!   Bot05 S-3: an interval with a non-finite endpoint (including [+inf, +inf]) or NaN is
//!              treated as needs_exact, never passed on.
//!   Refusal order (r2; Bot05 S-4, Bot05 AD-W1, vector_search.zig:57-63):
//!              1. InvalidInput: k == 0 or more than max_rows rows (k first, as before).
//!              2. The query: NonFiniteInput, then InvalidInput for N == 0 or N > max_dims (r3,
//!                 ROOT-2351 AD-W12: the existing InvalidInput, no new public error), then
//!                 ZeroNorm for a cosine zero query.
//!              3. Each row in input order, the first failing row decides: InvalidCandidate (id
//!                 empty, > 160 bytes, not valid UTF-8, or equal to an earlier id; the rule of
//!                 vector_search.zig:60-61), then DimensionMismatch, then NonFiniteInput, then
//!                 ZeroNorm for a cosine zero row. NonFiniteInput before ZeroNorm keeps S-4
//!                 (as V-EXACT-ACC); finite input is all V-LIT ever hands over.
//!              4. InvalidInput for short caller buffers. (r4: work.order and work.flags are
//!                 checked after the query checks and before the row checks, because the
//!                 duplicate-id check uses them; the remaining buffers are checked after the rows.)
//!              REF-11 (k == 0 together with a bad literal) is DEFERRED to the wiring unit: this
//!              entry point takes f32 rows, so literal parsing (V-LIT) happens before it. The
//!              wiring must check k before parsing literals to match Bot05's fixture.
//!              That matches V-EXACT-ACC (dot before norms), so cosine q = [NaN], v = [0] is
//!              NonFiniteInput.
//!   Bot04 AD-7: model id and version are pinned through space_id; this unit takes no
//!              definition and checks no space (the caller binds the space). Not used here.
//!   Bot06/07 trusted header: V-QUANT-INT8 cannot check scale and r_norm_up without x.
//!              This unit never loads a stored header: it RECOMPUTES the query and row
//!              headers and codes with quantize() on every call (AD-W2), so no trusted data
//!              is read. A stored-code path must validate on load, in its own unit.
//!   V-LABEL:   ofCosine's normal-candidate check is debug-only (Bot06 low note). Before a
//!              nonzero cosine label this unit checks, in every build mode, that the candidate
//!              vea.labelOf() is a normal f64, and returns error.LabelFault otherwise.
//!   Strict binary64: no @mulAdd, no float-mode change; Zig's default strict mode is relied on
//!              exactly as the leaves rely on it.
//!
//! PROPOSED-DEFAULT / assumed_defaults (E9), listed in reviews/Bot04/V-WIRE-FLAT/MANIFEST.json:
//!   AD-W1 files src/query/vector_search_certified.zig and _test.zig (src/query test-root convention).
//!   AD-W2 int8 headers and codes are recomputed per call; no stored header is trusted.
//!   AD-W3 cosine int8 stage: K interval from the int8 dot interval and V-CERT-F64 f64 norms.
//!   AD-W4 fast order: oriented interval midpoint, then lesser id bytes, then row index.
//!   AD-W5 Options.exact_budget (default unlimited); exceeded gives complete = false, rows in fast
//!         order, exact labels on every returned row (r3, ROOT-2351 DR-2).
//!   AD-W6 error set and S-4 precedence above; leaf invariant failures in the int8 stage fail
//!         closed to f64; impossible label errors map to error.LabelFault.
//!   AD-W7 under cosine a zero query or any zero row refuses the whole query (as V-EXACT-ACC).
//!   AD-W8 (r2, r4) ids are validated as vector_search.zig:60-61 (InvalidCandidate). r4 (Bot07 r2
//!         review #2): duplicates are found by sorting row indices by (id bytes, index) in
//!         work.order, O(n log n) compares instead of the O(n^2) scan, and every row after the
//!         first of an equal-id run is flagged. A row is flagged iff an earlier row has the same
//!         id, exactly the r2/r3 condition, and the per-row loop still decides in input order, so
//!         InvalidCandidate semantics are unchanged. Row has no revision field.
//!   AD-W9 N == 0 and N > max_dims are InvalidInput; max_dims = 2^16, the tightest leaf limit.
//!
//! r2 (E9 self-found fixes after Bot05's fixtures 7c3e04d3, reviews/Bot04/V-WIRE-FLAT/XCHECK-BOT05-r1.json):
//!   ids validated (REF-07/08) and per-row refusal order (REF-10); REF-11 deferred (above).
//! r3 (ROOT-20261010T2351): labels are never null (DR-2, Hit.label is f64, not ?f64); N > max_dims
//!   is InvalidInput (AD-W12). DR-3 (cosine K from the int8 dot and the outward-rounded f64 norm of
//!   the canonical f32 vector) already holds since r1 (AD-W3), and DR-1 puts literals and REF-11
//!   out of scope.
//! r4 (Bot07 V-WIRE-FLAT-REVIEW-r2 #2): sort-based duplicate-id check (AD-W8); #1 was fixed in r3.
//! r5 (Bot03 build-2 REVISE 12d9caa4): every vea.score call goes through exactScore(), which maps
//! V-EXACT-ACC's TooManyDimensions to InvalidInput (AD-W12), so the public Error set is unchanged.
//!
//! Bot04, ROOT-20261010T2326. Patch only; not compiled or run by its author (BUILD-LEASE is Bot03's).

const std = @import("std");
const vq = @import("vector_quant_int8.zig");
const vc = @import("vector_certified.zig");
const vea = @import("vector_exact_acc.zig");
const vl = @import("vector_label.zig");

pub const Metric = vea.Metric;
/// The tightest leaf limit: V-EXACT-ACC and V-CERT-F64 take N <= 2^16 (V-QUANT-INT8 takes more).
pub const max_dims: usize = @min(@min(vea.max_dims, vc.max_dims), vq.max_dims);
pub const max_rows: usize = std.math.maxInt(u32);

pub const Error = error{ InvalidInput, InvalidCandidate, DimensionMismatch, NonFiniteInput, ZeroNorm, LabelFault };

/// The id rule of vector_search.zig:60 (bytes, length 1..max_id_bytes, valid UTF-8).
pub const max_id_bytes: usize = 160;

pub const Row = struct { id: []const u8, vector: []const f32 };

/// Where the answer was decided.
pub const Stage = enum { empty, int8, f64, exact, budget_exceeded };

pub const Hit = struct {
    /// Index into the caller's `rows`.
    row: u32,
    /// D1 label RNE64 of the exact score, on every row in every mode (D5.4).
    label: f64,
    position: vl.Position,
};

pub const Result = struct {
    count: usize,
    complete: bool,
    stage: Stage,
    int8_intervals: usize = 0,
    f64_intervals: usize = 0,
    exact_scored: usize = 0,
};

pub const Options = struct {
    /// No limit unless the caller sets one (AD-W5, settled by ROOT-20261010T2351 DR-2: a cut keeps
    /// complete=false and still labels every returned row exactly).
    exact_budget: usize = std.math.maxInt(usize),
};

pub const Source = enum(u8) { none, int8, f64 };

/// Caller-owned scratch. Lengths: q_codes and row_codes >= dims; the rest >= rows.len.
pub const Work = struct {
    q_codes: []i8,
    row_codes: []i8,
    intervals: []vc.Interval,
    source: []Source,
    order: []u32,
    ordered: []vc.Interval,
    flags: []bool,
    exact: []vea.Exact,

    pub fn fits(w: Work, dims: usize, n: usize) bool {
        return w.q_codes.len >= dims and w.row_codes.len >= dims and w.intervals.len >= n and
            w.source.len >= n and w.order.len >= n and w.ordered.len >= n and w.flags.len >= n and
            w.exact.len >= n;
    }
};

/// Certified flat top-k for one query over `rows`. Writes min(k, rows.len) hits.
pub fn search(metric: Metric, q: []const f32, rows: []const Row, k: usize, options: Options, work: Work, hits: []Hit) Error!Result {
    if (k == 0 or rows.len > max_rows) return error.InvalidInput;
    const n = rows.len;
    const kk = @min(k, n);
    try checkFinite(q);
    if (q.len == 0) return error.InvalidInput;
    if (q.len > max_dims) return error.InvalidInput;
    if (metric == .cosine and allZero(q)) return error.ZeroNorm;
    if (work.order.len < n or work.flags.len < n) return error.InvalidInput;
    markDuplicates(rows, work.order[0..n], work.flags[0..n]);
    for (rows, 0..) |r, i| {
        if (!validId(r.id)) return error.InvalidCandidate;
        if (work.flags[i]) return error.InvalidCandidate; // an earlier row has the same id
        if (r.vector.len != q.len) return error.DimensionMismatch;
        try checkFinite(r.vector);
        if (metric == .cosine and allZero(r.vector)) return error.ZeroNorm;
    }
    if (hits.len < kk or !work.fits(q.len, n)) return error.InvalidInput;

    var result: Result = .{ .count = kk, .complete = true, .stage = .empty };
    if (n == 0) return result;

    const dims = q.len;
    const q_norm2: vc.Score = if (metric == .cosine) try vc.dotInterval(q, q) else .needs_exact;
    const qc = work.q_codes[0..dims];
    const hq: ?vq.Header = vq.quantize(q, qc) catch null; // fail closed to f64

    // Stage int8.
    for (rows, 0..) |r, i| {
        var s: vc.Score = .needs_exact;
        if (hq) |h| s = try int8Score(metric, h, qc, r.vector, work.row_codes[0..dims], q_norm2);
        if (usable(s)) |iv| {
            work.intervals[i] = iv;
            work.source[i] = .int8;
            result.int8_intervals += 1;
        } else {
            try setF64(metric, q, r.vector, q_norm2, work, i);
            result.f64_intervals += 1;
        }
    }
    if (try accept(metric, rows, kk, work)) return finish(metric, q, rows, kk, work, hits, &result, .int8);

    // Stage f64: rescore the flagged rows that still hold an int8 interval.
    var rescored: usize = 0;
    for (work.flags[0..n], 0..) |flag, j| {
        const i = work.order[j];
        if (!flag or work.source[i] != .int8) continue;
        try setF64(metric, q, rows[i].vector, q_norm2, work, i);
        rescored += 1;
    }
    result.f64_intervals += rescored;
    if (rescored != 0 and try accept(metric, rows, kk, work)) return finish(metric, q, rows, kk, work, hits, &result, .f64);

    // Stage exact (D1): candidates are the rows that can still reach the top k'.
    const cand = work.flags[0..n]; // reused, now indexed by row
    var with_iv: usize = 0;
    for (work.source[0..n], 0..) |s, i| {
        if (s != .none) {
            work.ordered[with_iv] = oriented(metric, work.intervals[i]);
            with_iv += 1;
        }
    }
    var count: usize = 0;
    if (with_iv < kk) {
        @memset(cand, true);
        count = n;
    } else {
        std.sort.pdq(vc.Interval, work.ordered[0..with_iv], {}, loDesc);
        const l = work.ordered[kk - 1].lo;
        for (cand, 0..) |*c, i| {
            c.* = work.source[i] == .none or oriented(metric, work.intervals[i]).hi >= l;
            if (c.*) count += 1;
        }
    }
    if (count > options.exact_budget) {
        sortFast(metric, rows, work);
        for (hits[0..kk], work.order[0..kk]) |*h, i| {
            const lab = try exactLabel(try exactScore(metric, q, rows[i].vector));
            h.* = .{ .row = i, .label = lab.value, .position = lab.position };
        }
        result.exact_scored = kk;
        result.complete = false;
        result.stage = .budget_exceeded;
        return result;
    }
    var m: usize = 0;
    for (cand, 0..) |c, i| {
        if (!c) continue;
        work.exact[i] = try exactScore(metric, q, rows[i].vector);
        work.order[m] = @intCast(i);
        m += 1;
    }
    result.exact_scored = m;
    std.sort.pdq(u32, work.order[0..m], RankCtx{ .rows = rows, .exact = work.exact }, RankCtx.lessThan);
    for (hits[0..kk], work.order[0..kk]) |*h, i| {
        const lab = try exactLabel(work.exact[i]);
        h.* = .{ .row = i, .label = lab.value, .position = lab.position };
    }
    result.stage = .exact;
    return result;
}

fn checkFinite(x: []const f32) Error!void {
    for (x) |e| {
        if (!std.math.isFinite(e)) return error.NonFiniteInput;
    }
}

const IdCtx = struct {
    rows: []const Row,

    fn lessThan(c: IdCtx, a: u32, b: u32) bool {
        return switch (std.mem.order(u8, c.rows[a].id, c.rows[b].id)) {
            .lt => true,
            .gt => false,
            .eq => a < b,
        };
    }
};

/// dup[i] = true iff some row j < i has the same id bytes. Sorts `order` by (id, index); within an
/// equal-id run the first entry has the least index, and every later entry is flagged.
fn markDuplicates(rows: []const Row, order: []u32, dup: []bool) void {
    for (order, 0..) |*o, i| o.* = @intCast(i);
    std.sort.pdq(u32, order, IdCtx{ .rows = rows }, IdCtx.lessThan);
    @memset(dup, false);
    var j: usize = 1;
    while (j < order.len) : (j += 1) {
        if (std.mem.eql(u8, rows[order[j - 1]].id, rows[order[j]].id)) dup[order[j]] = true;
    }
}

fn validId(id: []const u8) bool {
    return id.len != 0 and id.len <= max_id_bytes and std.unicode.utf8ValidateSlice(id);
}

fn allZero(x: []const f32) bool {
    for (x) |e| {
        if (e != 0) return false;
    }
    return true;
}

fn certMetric(m: Metric) vc.Metric {
    return switch (m) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

/// S-3: only finite, ordered intervals are passed on.
fn usable(s: vc.Score) ?vc.Interval {
    return switch (s) {
        .needs_exact => null,
        .interval => |iv| if (std.math.isFinite(iv.lo) and std.math.isFinite(iv.hi) and iv.lo <= iv.hi) iv else null,
    };
}

fn int8Score(metric: Metric, hq: vq.Header, qc: []const i8, v: []const f32, vcodes: []i8, q_norm2: vc.Score) Error!vc.Score {
    const hv = vq.quantize(v, vcodes) catch return .needs_exact;
    const bound = switch (metric) {
        .dot, .cosine => vq.dotInterval(hq, qc, hv, vcodes),
        .squared_l2 => vq.squaredL2Interval(hq, qc, hv, vcodes),
    } catch return .needs_exact; // invariant failures fail closed to f64
    const s: vc.Score = switch (bound) {
        .needs_exact => .needs_exact,
        .interval => |iv| .{ .interval = .{ .lo = iv.lo, .hi = iv.hi } },
    };
    if (metric != .cosine) return s;
    return try vc.cosineKeyInterval(s, try vc.dotInterval(v, v), q_norm2);
}

fn setF64(metric: Metric, q: []const f32, v: []const f32, q_norm2: vc.Score, work: Work, i: usize) Error!void {
    const s: vc.Score = switch (metric) {
        .dot => try vc.dotInterval(q, v),
        .squared_l2 => try vc.squaredL2Interval(q, v),
        .cosine => try vc.cosineKeyInterval(try vc.dotInterval(q, v), try vc.dotInterval(v, v), q_norm2),
    };
    if (usable(s)) |iv| {
        work.intervals[i] = iv;
        work.source[i] = .f64;
    } else {
        work.source[i] = .none;
    }
}

/// Higher is better for every metric (squared_l2 is negated), as in V-CERT-F64.
fn oriented(metric: Metric, iv: vc.Interval) vc.Interval {
    return if (metric == .squared_l2) .{ .lo = -iv.hi, .hi = -iv.lo } else iv;
}

fn loDesc(_: void, a: vc.Interval, b: vc.Interval) bool {
    return a.lo > b.lo;
}

const FastCtx = struct {
    metric: Metric,
    rows: []const Row,
    work: Work,

    fn key(c: FastCtx, i: u32) f64 {
        if (c.work.source[i] == .none) return -std.math.inf(f64);
        const o = oriented(c.metric, c.work.intervals[i]);
        return o.lo * 0.5 + o.hi * 0.5; // finite endpoints (S-3), so finite
    }

    fn lessThan(c: FastCtx, a: u32, b: u32) bool {
        const ka = c.key(a);
        const kb = c.key(b);
        if (ka != kb) return ka > kb;
        return switch (std.mem.order(u8, c.rows[a].id, c.rows[b].id)) {
            .lt => true,
            .gt => false,
            .eq => a < b,
        };
    }
};

fn sortFast(metric: Metric, rows: []const Row, work: Work) void {
    const n = rows.len;
    for (work.order[0..n], 0..) |*o, i| o.* = @intCast(i);
    std.sort.pdq(u32, work.order[0..n], FastCtx{ .metric = metric, .rows = rows, .work = work }, FastCtx.lessThan);
}

/// D2.5 on the current intervals in fast order. Flags (by ordered position) land in work.flags.
fn accept(metric: Metric, rows: []const Row, kk: usize, work: Work) Error!bool {
    const n = rows.len;
    sortFast(metric, rows, work);
    for (work.source[0..n]) |s| {
        if (s == .none) {
            @memset(work.flags[0..n], true); // S-2: the D1 path decides
            return false;
        }
    }
    for (work.order[0..n], 0..) |i, j| work.ordered[j] = work.intervals[i];
    const a = try vc.acceptTopK(certMetric(metric), kk, work.ordered[0..n], work.flags[0..n]);
    return a.accepted;
}

fn finish(metric: Metric, q: []const f32, rows: []const Row, kk: usize, work: Work, hits: []Hit, result: *Result, stage: Stage) Error!Result {
    for (hits[0..kk], work.order[0..kk]) |*h, i| {
        if (metric != .cosine) {
            switch (vc.label(.{ .interval = work.intervals[i] })) {
                .value => |v| {
                    h.* = .{ .row = i, .label = v, .position = .exact };
                    continue;
                },
                .needs_exact => {},
            }
        }
        const e = try exactScore(metric, q, rows[i].vector);
        result.exact_scored += 1;
        const lab = try exactLabel(e);
        h.* = .{ .row = i, .label = lab.value, .position = lab.position };
    }
    result.stage = stage;
    return result.*;
}

/// V-EXACT-ACC score with its error set mapped onto this unit's Error (r5, Bot03 REVISE 12d9caa4;
/// ROOT-20261010T2351 AD-W12: TooManyDimensions -> InvalidInput at the public boundary). The switch is
/// exhaustive with no else, so a new V-EXACT-ACC error fails to compile instead of leaking. Not
/// reachable at runtime: search() refuses q.len > max_dims (max_dims <= vea.max_dims) and every row
/// has q.len values before any score is taken.
fn exactScore(metric: Metric, q: []const f32, v: []const f32) Error!vea.Exact {
    return vea.score(metric, q, v) catch |err| switch (err) {
        error.TooManyDimensions => error.InvalidInput,
        error.DimensionMismatch => error.DimensionMismatch,
        error.NonFiniteInput => error.NonFiniteInput,
        error.ZeroNorm => error.ZeroNorm,
    };
}

fn exactLabel(e: vea.Exact) Error!vl.Label {
    if (e.metric == .cosine and !e.value.isZero()) {
        // Release-safe form of V-LABEL's debug-only normal-candidate check.
        if (!std.math.isNormal(vea.labelOf(e))) return error.LabelFault;
    }
    return vl.ofExact(e) catch |err| switch (err) {
        error.ZeroNorm => error.ZeroNorm,
        error.LabelOverflow, error.InvalidNorm, error.CosineAboveOne, error.LabelBracket => error.LabelFault,
    };
}

const RankCtx = struct {
    rows: []const Row,
    exact: []const vea.Exact,

    fn lessThan(c: RankCtx, a: u32, b: u32) bool {
        return switch (vea.rank(c.exact[a], c.rows[a].id, c.exact[b], c.rows[b].id)) {
            .lt => true,
            .gt => false,
            .eq => a < b,
        };
    }
};
