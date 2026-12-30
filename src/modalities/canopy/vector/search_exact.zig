//! Canopy CV-06: the `exact` class over one snapshot's stored tables (master spec chapter 21,
//! sections 4.1, 4.2 Lemma A / Stage Q / Lemma C, 4.5.4, 9.3, 11.2 items 1, 2, 6, 16 items 2-5).
//!
//! Pure: caller buffers only (`Work`, `hits`), no IO, no allocation.
//! src/query/vector_search_certified.zig:4); a thread it starts has the stack std.Thread gives it.
//! It composes other modules and changes none of them:
//!   - truth rows: truth_segment.zig Segment (:526; findPart-style directory walk over partAt
//!     :546, rowId :574, readRowVector :605), decoded by the caller with decode (:639);
//!   - Stage Q: q8.zig Blob (:1292; partExponent :1304, rowCodes :1309, rowStats :1316),
//!     prepareQuery (:608), stageQOrientedFromDot (:735), with the CV-05 byte kernel
//!     kernels.zig dotI8I16 (:264, the variant of dotI8I16Simd :181 / dotI8I16Scalar :173);
//!   - f64 interval stage: src/query/vector_certified.zig dotInterval (:63), squaredL2Interval
//!     (:78), cosineKeyInterval (:103), cosineKey (:123), four rows at a time through
//!     interval_lanes.zig (bit-equal per lane) and the scalar leaf for the remainder;
//!   - exact stage: src/query/vector_exact_acc.zig score (:177), compareScore (:193), rank (:218);
//!   - labels: src/query/vector_label.zig ofExact (:85), RNE64 of the exact score, with
//!     the LabelFault rule of `exactLabel` below.
//!
//! Pipeline for one query.
//!   1. Candidates: every row of every authorised part (`Input.authorised`, ascending partition
//!      values) of every segment whose dead bit is clear, and every tail row of an authorised
//!      partition. A part not on the list is never opened: its rows, codes and vector bytes are
//!      never read (only the part directory entry is compared).
//!   2. Stage Q per segment row from the q8 table (oriented, rounded outward): [L, U]. A segment
//!      without a usable table (null, other truth digest, other metric or shape) gives U = +inf
//!      (the answer is unchanged, only slower: VEC-1 section 11.2 item 6).
//!   3. Tail rows are scored exactly, always, first. Segment rows are walked by U descending
//!      (ties by segment, row). tau is the exact k-th best score among the rows scored exactly so
//!      far (or the seed, whichever is better); it only rises. Lemma C: a row with U (rounded up)
//!      < tau (rounded down into the Stage Q domain) cannot be in the top k; the walk stops at the
//!      first such row, since every later row has a smaller U.
//!   4. Survivors get the f64 interval of vector_certified (four per lane set); a row whose
//!      oriented f64 upper end is below tau (rounded down into that domain: the raw score for dot
//!      and squared_l2, K = sign(dot) dot^2 / |v|^2 for cosine) is pruned by the same lemma.
//!   5. The rest get the exact 576-bit score and enter the k-best heap (D1 order: rank).
//!   Tripwire (VEC-1 section 4.2, 11.2.6): every exactly scored segment row must lie inside its
//!   Stage Q interval. A violation drops that segment's q8 table for this query, counts
//!   `derived_corrupt`, and the query is run again from the start without that table.
//!
//! complete: `complete = true` means the answer
//! is the exact D1 top k. If the exact stage would need more than `Options.exact_budget` exact
//! scores, the walk stops: complete = false, rows in fast order, and every returned row still has
//! its D1 label RNE64(s) (labels are never null). Fast order here = the rows scored exactly before
//! the cut, in D1 order, then the following rows of the walk (tail first, then U descending).
//!
//! Seed threshold (VEC-1 section 9.3, 6.1): `Input.seed` is the exact score of the k-th best of k
//! rows scored exactly elsewhere. It starts tau; rows strictly worse than it are left out of the
//! answer, so the answer may hold fewer than k rows, and merging it (rank) with those k rows gives
//! the exact top k of the union by Lemma C.
//!
//! Refusal order (typed; never a partial result): InvalidInput (k-independent shape: query length
//! 0 or > max_dims, seed metric or query norm mismatch), NonFiniteInput (query), ZeroNorm (cosine
//! zero query), WrongSpace / DimensionMismatch (segment space or dims), InvalidAuthorisedList (not
//! strictly ascending), InvalidDeadBitmap (word count != ceil(rows/64) or a padding bit set), then
//! each authorised tail row in order (InvalidCandidate, DimensionMismatch, NonFiniteInput,
//! ZeroNorm), then InvalidInput for short caller buffers. ZeroNorm and LabelFault may also come from
//! a cosine zero segment row reached by the walk (vector_exact_acc refuses it).
//!
//! Threads (`Options.threads`, default 1 = the walk above, unchanged). The candidates in reference
//! order (tail first, then segment, row) are cut into contiguous parts, one per thread; the caller
//! runs part 0. Each part makes, sorts and walks its own candidates and keeps its own k best; the
//! parts are joined with `vector_exact_acc.rank`. A row left out of its part's k best has k better
//! rows in that part, so the join of the parts' k best holds the top k of all rows.
//!   Shared threshold. A part publishes the score of the k-th best row of its own full heap, after
//!   the row that moved it is in the heap: k rows scored exactly, so Lemma C allows it for every row.
//!   A reader that sees an old value prunes less, never more. A part uses another part's threshold
//!   only for rows that come after its source rows in the order of the serial walk (`Shared.adopt`),
//!   and every threshold is lowered by `slack`. Hence at each row a part's threshold is never above
//!   the one the serial walk has there, and the parts score exactly at least every row the serial
//!   walk scores. Two things follow. (a) A table fault the serial walk meets is met here too; it
//!   cannot hide behind a threshold raised early by another thread. (b) If the parts stay within
//!   `exact_budget`, so does the serial walk.
//!   Budget. If the parts need more than `exact_budget` exact scores, their work is dropped and the
//!   serial walk gives the answer (`Result.serial_fallback`). While the budget is below the number of
//!   candidates, a tripwire or an error in a part does the same, because the serial walk may be cut
//!   before it gets there. A budget below k goes to the serial walk at once.
//!   Tripwire and errors. Either one stops all parts; the event first in walk order counts. A
//!   tripwire drops the table and starts the parts again; an error is returned, never a partial
//!   answer. If a thread cannot be started, the caller runs its part.
//!   Same for every thread count: ids, order, labels, positions, scores, `complete`. The work
//!   counters depend on timing. With faulty tables the parts may drop a table the serial walk did
//!   not catch.
//!
//! Strict binary64: no @mulAdd, no float-mode change (Zig's default strict mode, as the leaves).
const std = @import("std");
const ts = @import("truth_segment.zig");
const q8 = @import("q8.zig");
const kernels = @import("kernels.zig");
const il = @import("interval_lanes.zig");
const vc = @import("../../../query/vector_certified.zig");
const vea = @import("../../../query/vector_exact_acc.zig");
const vl = @import("../../../query/vector_label.zig");

/// Leaves re-exported for callers and tests (src/root.zig does not export them).
pub const exact_acc = vea;
pub const label_rne = vl;
pub const certified = vc;
pub const Metric = vea.Metric;
pub const Exact = vea.Exact;
pub const Digest = [33]u8;
pub const max_dims: usize = @min(vea.max_dims, vc.max_dims);
pub const max_id_bytes: usize = ts.max_id_bytes;
/// `Ref.segment` of a tail row; `Ref.row` is then the index into `Input.tail`.
pub const tail_segment: u32 = std.math.maxInt(u32);

pub const Error = error{
    InvalidInput,
    InvalidCandidate,
    DimensionMismatch,
    NonFiniteInput,
    ZeroNorm,
    WrongSpace,
    InvalidAuthorisedList,
    InvalidDeadBitmap,
    LabelFault,
};

/// The names a result carries (VEC-1 section 7.5), passed in by the caller.
pub const Names = struct {
    space_id: ts.SpaceId,
    definition_id: Digest,
    generation: u64,
    manifest_id: Digest,
};

pub const SegmentInput = struct {
    segment: ts.Segment,
    /// Decoded C-Q8 table of this segment, or null. A table that names another truth digest, another
    /// metric or another shape is not used (counted in `derived_ignored`).
    q8: ?q8.Blob = null,
    /// The le64 words of `rural.canopy.vector-dead/1` (VEC-1 section 5.7) as u64 values:
    /// ceil(rows/64) words, bit i mod 64 of word i/64 = row i, set = not current. All zero (or
    /// with the tail supersession the caller knows OR-ed in, as store.zig SegmentInput.dead) is fine.
    dead: []const u64,
};

pub const TailRow = struct { id: []const u8, partition: u32, vector: []const f32 };

pub const Input = struct {
    names: Names,
    metric: Metric,
    query: []const f32,
    k: usize,
    segments: []const SegmentInput,
    /// Authorised partition values, strictly ascending.
    authorised: []const u32,
    tail: []const TailRow = &.{},
    /// Optional starting threshold: the exact score of the k-th best of k rows scored elsewhere.
    seed: ?Exact = null,
};

pub const Options = struct {
    /// Most exact (576-bit) scores the walk may take; no limit by default.
    exact_budget: usize = std.math.maxInt(usize),
    /// Most threads one search may use, the caller included (0 is treated as 1).
    threads: usize = 1,
    /// Fewer candidates per thread than this: fewer threads (starting one costs more than it saves).
    min_rows_per_thread: usize = 512,
};

/// Upper bound of the threads of one search, whatever `Options.threads` says.
pub const max_threads: usize = 64;

pub const Ref = struct { segment: u32, row: u32 };

pub const Hit = struct {
    ref: Ref,
    /// Borrowed from the segment bytes or the tail row.
    id: []const u8,
    /// D1 label RNE64 of the exact score, on every returned row.
    label: f64,
    position: vl.Position,
    /// The exact score (for a shard merge with `vector_exact_acc.rank`).
    score: Exact,
};

pub const Result = struct {
    names: Names,
    count: usize,
    complete: bool,
    /// Candidate rows (authorised, not dead, segment and tail) of the last walk.
    candidates: usize = 0,
    /// Segment rows that got a Stage Q interval.
    stage_q_rows: usize = 0,
    /// Rows that never reached the f64 stage (Stage Q pruning).
    stage_q_pruned: usize = 0,
    f64_rows: usize = 0,
    f64_pruned: usize = 0,
    /// Exact scores taken by the walk (counted against exact_budget).
    exact_scored: usize = 0,
    /// Extra exact scores for labels of fast-order rows after a budget cut.
    label_scored: usize = 0,
    /// q8 tables dropped by the tripwire.
    derived_corrupt: usize = 0,
    /// q8 tables present but not usable for this query (other digest, metric or shape).
    derived_ignored: usize = 0,
    /// Times the walk started over after a tripwire.
    restarts: usize = 0,
    /// Threads that took part in the last walk, the caller included.
    threads: usize = 1,
    /// The threaded walk could not prove that the budget holds; this is the serial walk's answer.
    serial_fallback: bool = false,
};

pub const Candidate = struct { u: f64, l: f64, ref: Ref };
pub const Scored = struct { score: Exact, ref: Ref };

/// Per-thread state of a threaded walk. Caller memory; `search` sets every field.
pub const Part = struct {
    /// The published threshold: `tq` and `tf` are valid by Lemma C, `pos` is a U that none of the
    /// rows behind them is below. `pos` is written first and read last, so a reader never pairs a
    /// threshold with a `pos` older than it.
    pos: std.atomic.Value(f64) align(std.atomic.cache_line) = .init(inf),
    tq: std.atomic.Value(f64) = .init(-inf),
    tf: std.atomic.Value(f64) = .init(-inf),

    // Written by the part's own thread, read after the join.
    counts: Counts = .{},
    kept: usize = 0,
    event: ?Event = null,
    // Used by the caller only.
    taken: usize = 0,
    thread: ?std.Thread = null,

    const Counts = struct {
        candidates: usize = 0,
        stage_q_rows: usize = 0,
        stage_q_pruned: usize = 0,
        f64_rows: usize = 0,
        f64_pruned: usize = 0,
        exact_scored: usize = 0,
    };
    const Event = struct { at: Candidate, what: union(enum) { tripwire, err: Error } };
};

/// Caller scratch. Sizes from `sizes()`, and from `Sizes.forOptions` for more than one thread.
pub const Work = struct {
    u_codes: []i16,
    rows4: []f32,
    candidates: []Candidate,
    scored: []Scored,
    heap: []u32,
    q8_off: []bool,
    /// One per thread; not used by a search on one thread.
    parts: []Part = &.{},
};

/// The least length of each `Work` slice (and of `hits`).
pub const WorkSizes = struct {
    u_codes: usize,
    rows4: usize,
    candidates: usize,
    scored: usize,
    heap: usize,
    q8_off: usize,
    parts: usize,
    hits: usize,
};

pub const Sizes = struct {
    dims: usize,
    candidates: usize,
    keep: usize,
    segments: usize,

    /// The threads a search with these options uses.
    pub fn threads(sz: Sizes, options: Options) usize {
        const by_rows = @max(sz.candidates / @max(options.min_rows_per_thread, 1), 1);
        return @min(@max(options.threads, 1), max_threads, by_rows);
    }

    /// Buffer sizes for a search with these options.
    pub fn forOptions(sz: Sizes, options: Options) WorkSizes {
        const t = sz.threads(options);
        return .{
            .u_codes = sz.dims,
            .rows4 = 4 * sz.dims * t,
            .candidates = sz.candidates,
            .scored = sz.keep * t,
            .heap = sz.keep * t,
            .q8_off = sz.segments,
            .parts = if (t > 1) t else 0,
            .hits = sz.keep,
        };
    }
};

/// Buffer sizes for one query on one thread: u_codes >= dims, rows4 >= 4 * dims, candidates >=
/// candidates, scored, heap and hits >= keep, q8_off >= segments; `Sizes.forOptions` gives them for
/// any number of threads. An upper bound (dead rows are counted); reads only part directories.
pub fn sizes(input: Input) Error!Sizes {
    var n: usize = 0;
    for (input.segments) |s| {
        var cursor: usize = 0;
        for (input.authorised) |p| {
            const pi = findPartIndex(s.segment, p, &cursor) orelse continue;
            const e = s.segment.partAt(pi);
            n += e.row_count;
        }
    }
    for (input.tail) |t| {
        if (isAuthorised(input.authorised, t.partition)) n += 1;
    }
    return .{ .dims = input.query.len, .candidates = n, .keep = @min(input.k, n), .segments = input.segments.len };
}

/// The exact `exact`-class top k for one query (see the file header). Writes `Result.count` hits.
pub fn search(input: Input, options: Options, work: Work, hits: []Hit) Error!Result {
    try validate(input);
    const sz = try sizes(input);
    const dims = input.query.len;
    const need = sz.forOptions(options);
    if (work.u_codes.len < need.u_codes or work.rows4.len < need.rows4 or work.candidates.len < need.candidates or
        work.scored.len < need.scored or work.heap.len < need.heap or work.q8_off.len < need.q8_off or
        work.parts.len < need.parts or hits.len < need.hits) return error.InvalidInput;

    var result: Result = .{ .names = input.names, .count = 0, .complete = true, .candidates = sz.candidates };
    if (input.k == 0 or sz.candidates == 0) return result;

    // Which q8 tables can serve this query at all.
    const qm = q8Metric(input.metric);
    result.derived_ignored = markTables(input, work.q8_off);
    const any_q8 = std.mem.indexOfScalar(bool, work.q8_off[0..sz.segments], false) != null;
    const pq: ?q8.PreparedQuery = if (any_q8)
        (q8.prepareQuery(qm, input.query, work.u_codes[0..dims]) catch null)
    else
        null;

    const threads = sz.threads(options);
    var serial_fallback = false;
    if (threads > 1) {
        if (options.exact_budget >= sz.keep) {
            if (try searchParts(input, options, work, hits, pq, sz, threads, result)) |r| return r;
        }
        serial_fallback = true;
        _ = markTables(input, work.q8_off); // the serial walk starts from the same tables as on 1 thread
    }

    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        std.debug.assert(attempt <= input.segments.len);
        const outcome = try walk(input, options, work, hits, pq, sz, &result);
        switch (outcome) {
            .done => {
                result.serial_fallback = serial_fallback;
                return result;
            },
            .tripwire => |seg| {
                work.q8_off[seg] = true;
                result.derived_corrupt += 1;
                result.restarts += 1;
                const keep_corrupt = result.derived_corrupt;
                const keep_ignored = result.derived_ignored;
                const keep_restarts = result.restarts;
                result = .{ .names = input.names, .count = 0, .complete = true, .candidates = sz.candidates };
                result.derived_corrupt = keep_corrupt;
                result.derived_ignored = keep_ignored;
                result.restarts = keep_restarts;
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Validation

fn validate(input: Input) Error!void {
    const q = input.query;
    if (q.len == 0 or q.len > max_dims) return error.InvalidInput;
    for (q) |x| if (!std.math.isFinite(x)) return error.NonFiniteInput;
    if (input.metric == .cosine and allZero(q)) return error.ZeroNorm;
    if (input.seed) |s| {
        if (s.metric != input.metric) return error.InvalidInput;
        if (s.metric == .cosine) {
            const qn = vea.squaredNorm(q) catch return error.InvalidInput;
            if (!std.mem.eql(u64, &qn.limbs, &s.q_norm.limbs)) return error.InvalidInput;
        }
    }
    for (input.segments) |s| {
        if (!std.mem.eql(u8, &s.segment.space_id, &input.names.space_id)) return error.WrongSpace;
        if (s.segment.dims != q.len) return error.DimensionMismatch;
    }
    var j: usize = 1;
    while (j < input.authorised.len) : (j += 1) {
        if (!(input.authorised[j - 1] < input.authorised[j])) return error.InvalidAuthorisedList;
    }
    for (input.segments) |s| {
        const rows: usize = s.segment.row_count;
        const words = (rows + 63) / 64;
        if (s.dead.len != words) return error.InvalidDeadBitmap;
        const tail_bits = rows % 64;
        if (tail_bits != 0 and (s.dead[words - 1] >> @intCast(tail_bits)) != 0) return error.InvalidDeadBitmap;
    }
    for (input.tail) |t| {
        if (!isAuthorised(input.authorised, t.partition)) continue; // never read
        if (!validId(t.id)) return error.InvalidCandidate;
        if (t.vector.len != q.len) return error.DimensionMismatch;
        for (t.vector) |x| if (!std.math.isFinite(x)) return error.NonFiniteInput;
        if (input.metric == .cosine and allZero(t.vector)) return error.ZeroNorm;
    }
}

fn validId(id: []const u8) bool {
    return id.len != 0 and id.len <= max_id_bytes and std.unicode.utf8ValidateSlice(id);
}

fn allZero(x: []const f32) bool {
    for (x) |e| if (e != 0) return false;
    return true;
}

fn isAuthorised(list: []const u32, p: u32) bool {
    var lo: usize = 0;
    var hi: usize = list.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (list[mid] == p) return true;
        if (list[mid] < p) lo = mid + 1 else hi = mid;
    }
    return false;
}

/// Index of `partition` in the segment's part directory (binary search from `cursor.*`, which moves
/// forward because the authorised list is ascending). Reads directory entries only.
fn findPartIndex(seg: ts.Segment, partition: u32, cursor: *usize) ?usize {
    var lo: usize = cursor.*;
    var hi: usize = seg.part_count;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const e = seg.partAt(mid).partition;
        if (e == partition) {
            cursor.* = mid + 1;
            return mid;
        }
        if (e < partition) lo = mid + 1 else hi = mid;
    }
    cursor.* = lo;
    return null;
}

fn q8Metric(m: Metric) q8.Metric {
    return switch (m) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

fn tableFits(b: q8.Blob, seg: ts.Segment, m: q8.Metric) bool {
    return std.mem.eql(u8, &b.truth_digest, &seg.digest) and b.metric == m and b.dims == seg.dims and
        b.row_count == seg.row_count and b.part_count == seg.part_count;
}

/// Sets `off` for every segment without a usable q8 table; returns how many had one that does not fit.
fn markTables(input: Input, off: []bool) usize {
    const qm = q8Metric(input.metric);
    var ignored: usize = 0;
    for (input.segments, off[0..input.segments.len]) |s, *o| {
        o.* = if (s.q8) |b| !tableFits(b, s.segment, qm) else true;
        if (o.* and s.q8 != null) ignored += 1;
    }
    return ignored;
}

fn isDead(words: []const u64, row: usize) bool {
    return (words[row / 64] >> @intCast(row % 64)) & 1 == 1;
}

// ---------------------------------------------------------------------------------------------
// Directed bounds of an exact score in the Stage Q domain and in the f64 (vector_certified) domain

const inf = std.math.inf(f64);

/// [RD, RU] of a signed accumulator value.
fn accBounds(a: vea.Acc) vc.Interval {
    if (!a.isNegative()) return .{ .lo = q8.roundAccToF64Down(a), .hi = q8.roundAccToF64Up(a) };
    const m: vea.Acc = .{ .limbs = a.magnitude() };
    return .{ .lo = -q8.roundAccToF64Up(m), .hi = -q8.roundAccToF64Down(m) };
}

/// An interval containing the oriented score S of VEC-1 section 4 (dot <o,q>, cosine
/// <o,q>/(|o||q|), squared_l2 -|o-q|^2): the domain of q8.stageQOrientedFromDot.
fn boundsQ(s: Exact) vc.Interval {
    switch (s.metric) {
        .dot => return accBounds(s.value),
        .squared_l2 => {
            const b = accBounds(s.value);
            return .{ .lo = -b.hi, .hi = -b.lo };
        },
        .cosine => {
            const d = accBounds(s.value);
            const vn = accBounds(s.v_norm);
            const qn = accBounds(s.q_norm);
            const n_lo: ?f64 = blk: {
                const a = q8.sqrtDown(vn.lo) catch break :blk null;
                const b = q8.sqrtDown(qn.lo) catch break :blk null;
                const p = q8.mulDown(a, b) catch break :blk null;
                break :blk if (p > 0) p else null;
            };
            const n_hi: ?f64 = blk: {
                const a = q8.sqrtUp(vn.hi) catch break :blk null;
                const b = q8.sqrtUp(qn.hi) catch break :blk null;
                break :blk q8.mulUp(a, b) catch null;
            };
            var lo: f64 = -1.0;
            var hi: f64 = 1.0;
            if (d.lo >= 0) {
                if (n_hi) |n| lo = q8.divDown(d.lo, n) catch 0.0 else lo = 0.0;
            } else if (n_lo) |n| lo = q8.divDown(d.lo, n) catch -1.0;
            if (d.hi <= 0) {
                if (n_hi) |n| hi = q8.divUp(d.hi, n) catch 0.0 else hi = 0.0;
            } else if (n_lo) |n| hi = q8.divUp(d.hi, n) catch 1.0;
            return .{ .lo = @max(lo, -1.0), .hi = @min(hi, 1.0) };
        },
    }
}

/// A lower bound of the oriented f64-stage score of `s`: dot, -squared_l2, or the cosine key
/// K = sign(dot) dot^2 / |v|^2 of vector_certified.cosineKeyInterval (:103).
fn lowerF(s: Exact) f64 {
    switch (s.metric) {
        .dot => return accBounds(s.value).lo,
        .squared_l2 => return -accBounds(s.value).hi,
        .cosine => {
            const sg = s.value.signum();
            if (sg == 0) return 0.0;
            const d = accBounds(s.value);
            const vn = accBounds(s.v_norm);
            if (sg > 0) {
                const d2 = q8.mulDown(d.lo, d.lo) catch return 0.0;
                return q8.divDown(d2, vn.hi) catch 0.0;
            }
            const d2 = q8.mulUp(d.lo, d.lo) catch return -inf;
            if (!(vn.lo > 0)) return -inf;
            return -(q8.divUp(d2, vn.lo) catch return -inf);
        },
    }
}

/// Oriented upper end of a usable f64-stage interval, or null (needs_exact / not finite).
fn upperF(metric: Metric, s: vc.Score) ?f64 {
    const iv = switch (s) {
        .needs_exact => return null,
        .interval => |iv| iv,
    };
    if (!std.math.isFinite(iv.lo) or !std.math.isFinite(iv.hi) or iv.lo > iv.hi) return null;
    return if (metric == .squared_l2) -iv.lo else iv.hi;
}

// ---------------------------------------------------------------------------------------------
// The walk

const Outcome = union(enum) { done, tripwire: usize };

const Ctx = struct {
    input: Input,
    work: Work,

    fn id(c: Ctx, r: Ref) []const u8 {
        if (r.segment == tail_segment) return c.input.tail[r.row].id;
        return c.input.segments[r.segment].segment.rowId(r.row);
    }

    /// D1: does a rank before b? Exactly equal (score, id) never occurs for distinct current rows;
    /// it is broken by the reference so the order is total.
    fn before(c: Ctx, a: *const Scored, b: *const Scored) bool {
        return switch (vea.rank(a.score, c.id(a.ref), b.score, c.id(b.ref))) {
            .lt => true,
            .gt => false,
            .eq => refLess(a.ref, b.ref),
        };
    }
};

fn refLess(a: Ref, b: Ref) bool {
    if (a.segment != b.segment) return a.segment < b.segment;
    return a.row < b.row;
}

fn candLess(_: void, a: Candidate, b: Candidate) bool {
    if (a.u != b.u) return a.u > b.u;
    return refLess(a.ref, b.ref);
}

/// True if `s` is strictly worse than `t` by score alone.
fn worseScore(s: Exact, t: Exact) bool {
    const o = vea.compareScore(s, t);
    return switch (s.metric) {
        .squared_l2 => o == .gt,
        .dot, .cosine => o == .lt,
    };
}

fn rowVector(c: Ctx, r: Ref, slot: usize) []const f32 {
    if (r.segment == tail_segment) return c.input.tail[r.row].vector;
    const dims = c.input.query.len;
    return c.input.segments[r.segment].segment.readRowVector(r.row, c.work.rows4[slot * dims ..][0..dims]);
}

fn exactScore(metric: Metric, q: []const f32, v: []const f32) Error!Exact {
    return vea.score(metric, q, v) catch |err| switch (err) {
        error.TooManyDimensions => error.InvalidInput,
        error.DimensionMismatch => error.DimensionMismatch,
        error.NonFiniteInput => error.NonFiniteInput,
        error.ZeroNorm => error.ZeroNorm,
    };
}

/// Release-safe normal-candidate check for a
/// nonzero cosine label, then vector_label.ofExact (:85).
fn exactLabel(e: Exact) Error!vl.Label {
    if (e.metric == .cosine and !e.value.isZero()) {
        if (!std.math.isNormal(vea.labelOf(e))) return error.LabelFault;
    }
    return vl.ofExact(e) catch |err| switch (err) {
        error.ZeroNorm => error.ZeroNorm,
        error.LabelOverflow, error.InvalidNorm, error.CosineAboveOne, error.LabelBracket => error.LabelFault,
    };
}

fn f64Scalar(metric: Metric, q: []const f32, v: []const f32, q_norm2: vc.Error!vc.Score) Error!vc.Score {
    return switch (metric) {
        .dot => vc.dotInterval(q, v),
        .squared_l2 => vc.squaredL2Interval(q, v),
        .cosine => blk: {
            const d = try vc.dotInterval(q, v);
            const vn = try vc.dotInterval(v, v);
            break :blk vc.cosineKeyInterval(d, vn, try q_norm2);
        },
    } catch |err| switch (err) {
        error.InvalidInput => error.InvalidInput,
        error.ZeroNorm => error.ZeroNorm,
    };
}

const Heap = struct {
    ctx: Ctx,
    n: usize = 0,
    cap: usize,

    fn slot(h: *Heap, i: usize) *Scored {
        return &h.ctx.work.scored[h.ctx.work.heap[i]];
    }
    /// Heap order: the worst row (last in D1) at the top.
    fn above(h: *Heap, i: usize, j: usize) bool {
        return h.ctx.before(h.slot(j), h.slot(i));
    }
    fn swap(h: *Heap, i: usize, j: usize) void {
        const t = h.ctx.work.heap[i];
        h.ctx.work.heap[i] = h.ctx.work.heap[j];
        h.ctx.work.heap[j] = t;
    }
    fn siftUp(h: *Heap, start: usize) void {
        var i = start;
        while (i > 0) {
            const p = (i - 1) / 2;
            if (!h.above(i, p)) break;
            h.swap(i, p);
            i = p;
        }
    }
    fn siftDown(h: *Heap, start: usize) void {
        var i = start;
        while (true) {
            const l = 2 * i + 1;
            if (l >= h.n) break;
            var m = l;
            if (l + 1 < h.n and h.above(l + 1, l)) m = l + 1;
            if (!h.above(m, i)) break;
            h.swap(i, m);
            i = m;
        }
    }
    /// Offer one exactly scored row. Returns true if the heap is full and its top changed.
    fn offer(h: *Heap, s: Scored) bool {
        if (h.cap == 0) return false;
        if (h.n < h.cap) {
            h.ctx.work.heap[h.n] = @intCast(h.n);
            h.ctx.work.scored[h.n] = s;
            h.n += 1;
            h.siftUp(h.n - 1);
            return h.n == h.cap;
        }
        if (!h.ctx.before(&s, h.slot(0))) return false;
        h.slot(0).* = s;
        h.siftDown(0);
        return true;
    }
    fn top(h: *Heap) *Scored {
        return h.slot(0);
    }
};

const SortCtx = struct {
    ctx: Ctx,
    fn lessThan(c: SortCtx, a: u32, b: u32) bool {
        return c.ctx.before(&c.ctx.work.scored[a], &c.ctx.work.scored[b]);
    }
};

/// The candidate of one live segment row, with its Stage Q interval if `blob` gives one.
inline fn segCandidate(blob: ?q8.Blob, e: i16, codes: []const i16, pq: ?q8.PreparedQuery, ref: Ref, stage_q_rows: *usize) Candidate {
    var c: Candidate = .{ .u = inf, .l = -inf, .ref = ref };
    if (blob) |b| {
        const dot = kernels.dotI8I16(b.rowCodes(ref.row), codes) catch null;
        if (dot) |d| switch (q8.stageQOrientedFromDot(b.metric, e, d, b.rowStats(ref.row), pq.?)) {
            .interval => |iv| {
                c.u = iv.hi;
                c.l = iv.lo;
                stage_q_rows.* += 1;
            },
            .needs_exact => {},
        };
    }
    return c;
}

/// The f64 stage of one batch of segment rows; reads row j into rows4 slot j.
inline fn f64Batch(ctx: Ctx, q_norm2: vc.Error!vc.Score, batch: []const Candidate, out: *[il.lanes]vc.Score) Error!void {
    const q = ctx.input.query;
    const metric = ctx.input.metric;
    var vs: [il.lanes][]const f32 = undefined;
    for (batch, 0..) |c, j| vs[j] = rowVector(ctx, c.ref, j);
    if (batch.len == il.lanes) {
        const res = switch (metric) {
            .dot => il.dotInterval4(q, vs),
            .squared_l2 => il.squaredL2Interval4(q, vs),
            .cosine => il.cosineKey4(q, vs, q_norm2),
        };
        for (res, 0..) |r, j| out[j] = r catch |err| switch (err) {
            error.InvalidInput => return error.InvalidInput,
            error.ZeroNorm => return error.ZeroNorm,
        };
    } else {
        for (0..batch.len) |j| out[j] = try f64Scalar(metric, q, vs[j], q_norm2);
    }
}

/// Tripwire (VEC-1 section 4.2): is the exact score outside the row's Stage Q interval?
inline fn outsideStageQ(c: Candidate, score: Exact) bool {
    if (c.l == -inf and c.u == inf) return false;
    const bq = boundsQ(score);
    return bq.lo > c.u or bq.hi < c.l;
}

fn walk(input: Input, options: Options, work: Work, hits: []Hit, pq: ?q8.PreparedQuery, sz: Sizes, result: *Result) Error!Outcome {
    const ctx: Ctx = .{ .input = input, .work = work };
    const q = input.query;
    const metric = input.metric;

    // 1. Candidates: tail rows first, then segment rows with their Stage Q interval.
    var m: usize = 0;
    for (input.tail, 0..) |t, i| {
        if (!isAuthorised(input.authorised, t.partition)) continue;
        work.candidates[m] = .{ .u = inf, .l = -inf, .ref = .{ .segment = tail_segment, .row = @intCast(i) } };
        m += 1;
    }
    const tail_n = m;
    for (input.segments, 0..) |s, si| {
        const blob: ?q8.Blob = if (work.q8_off[si] or pq == null) null else s.q8;
        var cursor: usize = 0;
        for (input.authorised) |p| {
            const pi = findPartIndex(s.segment, p, &cursor) orelse continue;
            const part = s.segment.partAt(pi);
            const e: i16 = if (blob) |b| b.partExponent(pi) else 0;
            var r: usize = part.first_row;
            const end: usize = @as(usize, part.first_row) + part.row_count;
            while (r < end) : (r += 1) {
                if (isDead(s.dead, r)) continue;
                const ref: Ref = .{ .segment = @intCast(si), .row = @intCast(r) };
                work.candidates[m] = segCandidate(blob, e, work.u_codes[0..q.len], pq, ref, &result.stage_q_rows);
                m += 1;
            }
        }
    }
    std.debug.assert(m <= sz.candidates);
    result.candidates = m;
    std.sort.pdq(Candidate, work.candidates[tail_n..m], {}, candLess);

    // 2. The walk.
    var heap: Heap = .{ .ctx = ctx, .cap = sz.keep };
    var tq: f64 = -inf;
    var tf: f64 = -inf;
    if (input.seed) |s| {
        tq = boundsQ(s).lo;
        tf = lowerF(s);
    }
    const q_norm2: vc.Error!vc.Score = if (metric == .cosine) vc.dotInterval(q, q) else .needs_exact;
    var f64_seen: usize = 0;
    var cut: ?usize = null;

    var i: usize = 0;
    outer: while (i < m) {
        const c0 = work.candidates[i];
        if (c0.u < tq) break; // Lemma C: every later row has U <= this U < tau
        // A batch: one tail row alone (no f64 stage), or up to four segment rows.
        var b: usize = 1;
        var f64s: [il.lanes]vc.Score = undefined;
        const is_tail = c0.ref.segment == tail_segment;
        if (!is_tail) {
            while (b < il.lanes and i + b < m and work.candidates[i + b].u >= tq) b += 1;
            try f64Batch(ctx, q_norm2, work.candidates[i..][0..b], &f64s);
            f64_seen += b;
            result.f64_rows += b;
        }
        for (0..b) |j| {
            const c = work.candidates[i + j];
            if (!is_tail) {
                if (c.u < tq) { // tau rose inside this batch
                    result.f64_pruned += 1;
                    continue;
                }
                if (upperF(metric, f64s[j])) |hi| {
                    if (hi < tf) {
                        result.f64_pruned += 1;
                        continue;
                    }
                }
            }
            if (result.exact_scored >= options.exact_budget) {
                cut = i + j;
                break :outer;
            }
            // Segment rows were read into rows4 slot j for the f64 stage above.
            const v = if (is_tail) input.tail[c.ref.row].vector else work.rows4[j * q.len ..][0..q.len];
            const score = try exactScore(metric, q, v);
            result.exact_scored += 1;
            if (outsideStageQ(c, score)) return .{ .tripwire = c.ref.segment };
            if (heap.offer(.{ .score = score, .ref = c.ref })) {
                var t = heap.top().score;
                if (input.seed) |s| {
                    if (worseScore(t, s)) t = s;
                }
                tq = @max(tq, boundsQ(t).lo);
                tf = @max(tf, lowerF(t));
            }
        }
        i += b;
    }
    result.stage_q_pruned = m - tail_n - f64_seen;

    // 3. The answer.
    const n = heap.n;
    std.sort.pdq(u32, work.heap[0..n], SortCtx{ .ctx = ctx }, SortCtx.lessThan);
    var count: usize = 0;
    for (work.heap[0..n]) |si| {
        const s = work.scored[si];
        if (input.seed) |seed| {
            if (worseScore(s.score, seed)) continue;
        }
        const lab = try exactLabel(s.score);
        hits[count] = .{ .ref = s.ref, .id = ctx.id(s.ref), .label = lab.value, .position = lab.position, .score = s.score };
        count += 1;
    }
    if (cut) |start| {
        // Budget cut: fast order continues with the walk order; each label is exact.
        result.complete = false;
        var p = start;
        while (count < sz.keep and p < m) : (p += 1) {
            const c = work.candidates[p];
            const v = if (c.ref.segment == tail_segment) input.tail[c.ref.row].vector else rowVector(ctx, c.ref, 0);
            const score = try exactScore(metric, q, v);
            result.label_scored += 1;
            if (input.seed) |seed| {
                if (worseScore(score, seed)) continue;
            }
            const lab = try exactLabel(score);
            hits[count] = .{ .ref = c.ref, .id = ctx.id(c.ref), .label = lab.value, .position = lab.position, .score = score };
            count += 1;
        }
    }
    result.count = count;
    return .done;
}

// ---------------------------------------------------------------------------------------------
// The walk on several threads (see "Threads" in the file header)

/// Lowers a threshold a little. boundsQ().lo and lowerF() are at most a few units in the last place
/// below the true value (exact accumulators of at most 2^16 f32 terms never leave the domain of the
/// q8.zig directed operations), but for cosine they are not monotone to the last bit: of two scores
/// the lesser may get the greater bound. After this step a lesser score never has the greater one.
fn slack(x: f64) f64 {
    return x - @abs(x) * 0x1p-40;
}

const Threshold = struct {
    q: f64 = -inf,
    f: f64 = -inf,

    fn of(s: Exact) Threshold {
        return .{ .q = slack(boundsQ(s).lo), .f = slack(lowerF(s)) };
    }
    fn raise(t: *Threshold, o: Threshold) void {
        t.q = @max(t.q, o.q);
        t.f = @max(t.f, o.f);
    }
};

const Shared = struct {
    input: Input,
    work: Work,
    pq: ?q8.PreparedQuery,
    keep: usize,
    budget: usize,
    /// Authorised tail rows and authorised segment rows (dead ones counted).
    tail_rows: usize,
    seg_rows: usize,
    q_norm2: vc.Error!vc.Score,
    /// From `Input.seed`.
    base: Threshold,
    parts: []Part,
    exact: std.atomic.Value(usize) = .init(0),
    over_budget: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),

    fn cutAt(sh: *const Shared, total: usize, t: usize) usize {
        const n = sh.parts.len;
        return total / n * t + @min(t, total % n);
    }

    /// Raises `th` by the other parts' thresholds that may be used for a row of part `t` with upper
    /// end `u` and for every later row of that part: those whose source rows all come earlier in the
    /// order of the serial walk (U descending, then reference; lower parts hold lower references).
    fn adopt(sh: *const Shared, t: usize, u: f64, th: *Threshold) void {
        for (sh.parts, 0..) |*p, j| {
            if (j == t) continue;
            const seen: Threshold = .{ .q = p.tq.load(.acquire), .f = p.tf.load(.acquire) };
            const pos = p.pos.load(.monotonic);
            if (pos > u or (pos == u and j < t)) th.raise(seen);
        }
    }
};

fn runPart(sh: *Shared, t: usize) void {
    var at: Candidate = .{ .u = inf, .l = -inf, .ref = .{ .segment = 0, .row = 0 } };
    walkPart(sh, t, &at) catch |err| {
        sh.parts[t].event = .{ .at = at, .what = .{ .err = err } };
        sh.stop.store(true, .monotonic);
    };
}

/// Part `t`: its candidates, sorted; the walk over them; its k best, sorted. `at` = the row in hand.
fn walkPart(sh: *Shared, t: usize, at: *Candidate) Error!void {
    const input = sh.input;
    const q = input.query;
    const metric = input.metric;
    const part = &sh.parts[t];
    const n = &part.counts;
    const tail_lo = sh.cutAt(sh.tail_rows, t);
    const tail_hi = sh.cutAt(sh.tail_rows, t + 1);
    const seg_lo = sh.cutAt(sh.seg_rows, t);
    const seg_hi = sh.cutAt(sh.seg_rows, t + 1);
    const cands = sh.work.candidates[tail_lo + seg_lo .. tail_hi + seg_hi];
    const ctx: Ctx = .{ .input = input, .work = .{
        .u_codes = sh.work.u_codes,
        .rows4 = sh.work.rows4[4 * q.len * t ..][0 .. 4 * q.len],
        .candidates = cands,
        .scored = sh.work.scored[sh.keep * t ..][0..sh.keep],
        .heap = sh.work.heap[sh.keep * t ..][0..sh.keep],
        .q8_off = sh.work.q8_off,
    } };

    // 1. Candidates.
    var m: usize = 0;
    var seen: usize = 0;
    for (input.tail, 0..) |row, i| {
        if (seen == tail_hi) break;
        if (!isAuthorised(input.authorised, row.partition)) continue;
        if (seen >= tail_lo) {
            cands[m] = .{ .u = inf, .l = -inf, .ref = .{ .segment = tail_segment, .row = @intCast(i) } };
            m += 1;
        }
        seen += 1;
    }
    const tail_n = m;
    seen = 0;
    for (input.segments, 0..) |s, si| {
        if (seen >= seg_hi) break;
        const blob: ?q8.Blob = if (sh.work.q8_off[si] or sh.pq == null) null else s.q8;
        var cursor: usize = 0;
        for (input.authorised) |p| {
            const pi = findPartIndex(s.segment, p, &cursor) orelse continue;
            const e = s.segment.partAt(pi);
            const first: usize = e.first_row;
            const begin = seen;
            seen += e.row_count;
            if (seen <= seg_lo) continue;
            if (begin >= seg_hi) break;
            const exp: i16 = if (blob) |b| b.partExponent(pi) else 0;
            for (first + (@max(begin, seg_lo) - begin)..first + (@min(seen, seg_hi) - begin)) |r| {
                if (r % 1024 == 0 and sh.stop.load(.monotonic)) return;
                if (isDead(s.dead, r)) continue;
                const ref: Ref = .{ .segment = @intCast(si), .row = @intCast(r) };
                cands[m] = segCandidate(blob, exp, sh.work.u_codes[0..q.len], sh.pq, ref, &n.stage_q_rows);
                m += 1;
            }
        }
    }
    n.candidates = m;
    std.sort.pdq(Candidate, cands[tail_n..m], {}, candLess);

    // 2. The walk.
    var heap: Heap = .{ .ctx = ctx, .cap = sh.keep };
    var th = sh.base;
    var own: Threshold = .{};
    var i: usize = 0;
    while (i < m) {
        const c0 = cands[i];
        at.* = c0;
        if (sh.stop.load(.monotonic)) return;
        sh.adopt(t, c0.u, &th);
        if (c0.u < th.q) break; // Lemma C: every later row of this part has U <= this U < tau
        var b: usize = 1;
        var f64s: [il.lanes]vc.Score = undefined;
        const is_tail = c0.ref.segment == tail_segment;
        if (!is_tail) {
            while (b < il.lanes and i + b < m and cands[i + b].u >= th.q) b += 1;
            try f64Batch(ctx, sh.q_norm2, cands[i..][0..b], &f64s);
            n.f64_rows += b;
        }
        for (cands[i..][0..b], 0..) |c, j| {
            at.* = c;
            if (!is_tail) {
                const below = c.u < th.q or if (upperF(metric, f64s[j])) |hi| hi < th.f else false;
                if (below) {
                    n.f64_pruned += 1;
                    continue;
                }
            }
            if (sh.exact.fetchAdd(1, .monotonic) >= sh.budget) {
                sh.over_budget.store(true, .monotonic);
                sh.stop.store(true, .monotonic);
                return;
            }
            const v = if (is_tail) input.tail[c.ref.row].vector else ctx.work.rows4[j * q.len ..][0..q.len];
            const score = try exactScore(metric, q, v);
            n.exact_scored += 1;
            if (outsideStageQ(c, score)) {
                part.event = .{ .at = c, .what = .tripwire };
                sh.stop.store(true, .monotonic);
                return;
            }
            if (heap.offer(.{ .score = score, .ref = c.ref })) {
                // The row is in the heap and the heap is full: its top is the k-th best of k rows.
                own.raise(.of(heap.top().score));
                th.raise(own);
                part.pos.store(c.u, .monotonic);
                part.tq.store(own.q, .release);
                part.tf.store(own.f, .release);
            }
        }
        i += b;
    }
    n.stage_q_pruned = m - tail_n - n.f64_rows;
    part.kept = heap.n;
    std.sort.pdq(u32, ctx.work.heap[0..heap.n], SortCtx{ .ctx = ctx }, SortCtx.lessThan);
}

/// The search on `threads` > 1 threads. Null: the serial walk has to give the answer.
fn searchParts(input: Input, options: Options, work: Work, hits: []Hit, pq: ?q8.PreparedQuery, sz: Sizes, threads: usize, start: Result) Error!?Result {
    const parts = work.parts[0..threads];
    var tail_rows: usize = 0;
    for (input.tail) |t| tail_rows += @intFromBool(isAuthorised(input.authorised, t.partition));
    var dropped: usize = 0;
    while (true) {
        std.debug.assert(dropped <= input.segments.len);
        for (parts) |*p| p.* = .{};
        var sh: Shared = .{
            .input = input,
            .work = work,
            .pq = pq,
            .keep = sz.keep,
            .budget = options.exact_budget,
            .tail_rows = tail_rows,
            .seg_rows = sz.candidates - tail_rows,
            .q_norm2 = if (input.metric == .cosine) vc.dotInterval(input.query, input.query) else .needs_exact,
            .base = if (input.seed) |s| .of(s) else .{},
            .parts = parts,
        };
        for (parts[1..], 1..) |*p, t| p.thread = std.Thread.spawn(.{}, runPart, .{ &sh, t }) catch null;
        runPart(&sh, 0);
        var started: usize = 1;
        for (parts[1..], 1..) |*p, t| {
            if (p.thread == null) runPart(&sh, t) else started += 1;
        }
        for (parts[1..]) |*p| if (p.thread) |h| h.join();

        var first: ?Part.Event = null;
        for (parts) |*p| if (p.event) |e| {
            if (first == null or candLess({}, e.at, first.?.at)) first = e;
        };
        if (sh.over_budget.load(.monotonic)) return null;
        if (first) |e| {
            if (options.exact_budget < sz.candidates) return null;
            switch (e.what) {
                .err => |err| return err,
                .tripwire => {
                    work.q8_off[e.at.ref.segment] = true;
                    dropped += 1;
                    continue;
                },
            }
        }

        var result = start;
        result.candidates = 0;
        result.derived_corrupt = dropped;
        result.restarts = dropped;
        result.threads = started;
        for (parts) |*p| {
            result.candidates += p.counts.candidates;
            result.stage_q_rows += p.counts.stage_q_rows;
            result.stage_q_pruned += p.counts.stage_q_pruned;
            result.f64_rows += p.counts.f64_rows;
            result.f64_pruned += p.counts.f64_pruned;
            result.exact_scored += p.counts.exact_scored;
        }
        result.count = try join(.{ .input = input, .work = work }, parts, sz.keep, hits);
        return result;
    }
}

/// The k best of the parts' sorted k best, in D1 order, without the rows worse than the seed.
fn join(ctx: Ctx, parts: []Part, keep: usize, hits: []Hit) Error!usize {
    var count: usize = 0;
    for (0..keep) |_| {
        var best: ?*const Scored = null;
        var from: usize = 0;
        for (parts, 0..) |*p, t| {
            if (p.taken == p.kept) continue;
            const s = &ctx.work.scored[keep * t + ctx.work.heap[keep * t + p.taken]];
            if (best == null or ctx.before(s, best.?)) {
                best = s;
                from = t;
            }
        }
        const s = best orelse break;
        parts[from].taken += 1;
        if (ctx.input.seed) |seed| {
            if (worseScore(s.score, seed)) break; // every later one is no better
        }
        const lab = try exactLabel(s.score);
        hits[count] = .{ .ref = s.ref, .id = ctx.id(s.ref), .label = lab.value, .position = lab.position, .score = s.score };
        count += 1;
    }
    return count;
}
