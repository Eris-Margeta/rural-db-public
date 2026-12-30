//! Canopy CV-11: graph build `canopy-vamana/1` and the C-GRAPH codec `rural.canopy.vector-graph/1`
//! (master spec chapter 21 sections 6.2, 6.3, 5.4, 4.5 item 3, 4.6 item 1 purpose 4, 11.2 item 4,
//! 16 item 6; RF-181, RF-182).
//!
//! Pure: caller buffers (output bytes + caller work area), no IO, no allocation. Threads are
//! std.Thread with a caller-given count, joined before every return; no global state.
//!
//! Geometry (section 6.2), per part, integers only:
//!   t = the part's C-Q8 codes (q8.zig:1309 `Blob.rowCodes`; one exponent per part, so code
//!   distances are plain integers). `cosine`: C-Q8 already holds the codes of normalised rows
//!   (q8.zig:14). `dot`: M2 = max ||t||^2 over the part's rows (recomputed, not stored),
//!   e = isqrt(M2 - ||t||^2) (floor), d2(a,b) = ||t_a - t_b||^2 + (e_a - e_b)^2; `cosine` and
//!   `squared_l2` take e = 0. Search augments the query with 0.
//!   Bounds (asserted by the test at D = 65,536 with max-magnitude codes): |t_i| <= 127
//!   (q8.zig:64), so ||t||^2 <= 127^2 * 65,536 = 1,057,030,144 < 2^30 and e < 2^15;
//!   ||t_a - t_b||^2 <= 254^2 * 65,536 = 4,228,120,576 < 2^33 and, for `dot`, ||a||^2 =
//!   ||t||^2 + e^2 <= M2 gives d2 <= 4 * M2 < 2^32; so every d2 < 2^33 fits u64. RobustPrune
//!   compares alpha_num^2 * d2(p*, c) <= alpha_den^2 * d2(p, c) with alpha^2 < 2^32, so each side
//!   is < 2^65 and the compare is done in u128 (`dominated`).
//!
//! Build `canopy-vamana/1` (section 6.3), per part with n >= min_rows rows:
//!   order   local ordinals sorted by key_i = prng.key(.graph_order, seed, le32 partition ||
//!           le32 i) (prng.zig:51, :82), bytewise, ties by ordinal.
//!   entry   integer centroid of the codes (and of e for `dot`), each coordinate the sum S
//!           (|S| < 2^39, i64) divided by n rounded half to even: q = floorDiv(S, n),
//!           r = S - q*n, q + 1 if 2r > n or (2r = n and q odd); entry = the row with the least
//!           d2 to the centroid, ties by lesser ordinal. Computed once, before pass 1.
//!   rounds  c = max(1, floor(n/50)). Pass 1 (alpha = 1): with m points done the next round takes
//!           min(max(1, m), c, n - m) points (1, 1, 2, 4, ...). Pass 2 (alpha_num/alpha_den): same
//!           order, rounds of c, the last takes the remainder. Per round:
//!           (1) every point p of the round beam-searches the graph as it stood before the round:
//!               a list of at most L_build nodes ordered by (d2 to p, ordinal), starting as
//!               {entry}; expand the nearest unexpanded node until none is left; visited = the
//!               expanded nodes (on an empty graph this is {entry});
//!           (2) candidates = (visited + current out-list of p) without p; new list =
//!               RobustPrune(p, candidates, alpha, R);
//!           (3) the new lists are written;
//!           (4) reverse edges of the round grouped by target, sources ascending and unique;
//!               target list = old + sources, sorted by (d2, ordinal) if it fits in R, else
//!               RobustPrune with the pass's alpha.
//!           Steps (1)-(2) of a round read only the graph before the round and step (4) touches
//!           only the target's own list, so the result is independent of the thread count and of
//!           the SIMD width (integer kernels, section 4.5 item 3).
//!   RobustPrune(p, V, alpha, R): repeatedly take the closest remaining candidate p* by
//!           (d2, ordinal), keep it (stop at R kept), drop every remaining c with
//!           alpha_num^2 * d2(p*, c) <= alpha_den^2 * d2(p, c). Kept lists are therefore ascending
//!           by (d2, ordinal).
//!   Parts with n < min_rows have no graph (they are scanned).
//!
//! C-GRAPH blob (section 5.4), integers little-endian:
//!   u8 len(domain) = 27 || domain || u8 alg_id (1 = SHA-256)                  29 B
//!   truth_digest 33 B (= the C-Q8 truth digest) || q8_digest 33 B (= the C-Q8 trailing digest)
//!   le16 R (>= 1) || le16 L_build (>= R) || le16 alpha_num (>= alpha_den) || le16 alpha_den (>= 1)
//!   || le64 seed (!= 0) || u8 geometry (0 dot augmented, 1 cosine, 2 squared_l2 = the C-Q8 metric)
//!   per part with n >= min_rows, ascending partition (the truth part order):
//!     le32 partition || le32 n || le32 entry || n x R le32 local ordinals; unused slots
//!     FFFFFFFF, only at the tail; each list ascending by (d2, ordinal), no self edge, no duplicate
//!   digest 33 B  u8 alg_id (1) || SHA-256(all preceding bytes)
//! The part sequence carries no count: it is fixed by the truth parts and min_rows, so the strict
//! decoder (`decode`) knows the exact length before it reads a list.
const std = @import("std");
const q8 = @import("q8.zig");
const ts = @import("truth_segment.zig");
const d2def = @import("definition2.zig");
const prng = @import("prng.zig");
const kernels = @import("kernels.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-graph/1";
comptime {
    if (domain.len != 27) @compileError("rural.canopy.vector-graph/1 is 27 bytes");
}
pub const alg_sha256: u8 = 1;
pub const build_name = "canopy-vamana/1";

pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const Digest = [digest_bytes]u8;
pub const framing_bytes: usize = 1 + domain.len + 1;
/// framing, truth digest, q8 digest, R, L_build, alpha_num, alpha_den, seed, geometry.
pub const header_bytes: usize = framing_bytes + digest_bytes + digest_bytes + 2 + 2 + 2 + 2 + 8 + 1;
/// partition, n, entry.
pub const part_head_bytes: usize = 12;
/// Unused adjacency slot.
pub const no_edge: u32 = 0xFFFF_FFFF;
/// Upper bound on build threads (the caller's count is clamped to it).
pub const max_threads: usize = 64;
/// A phase spawns at most ceil(items / min_items_per_worker) workers, so that tiny rounds do not
/// pay a thread spawn per item (the split never changes the bytes).
pub const min_items_per_worker: usize = 4;
/// Round cap divisor: c = max(1, floor(n / round_divisor)) (section 6.3).
pub const round_divisor: u32 = 50;

comptime {
    if (header_bytes != 112) @compileError("C-GRAPH header is 112 bytes");
}

pub const Geometry = enum(u8) { dot_augmented = 0, cosine = 1, squared_l2 = 2 };

pub fn geometryOf(m: q8.Metric) Geometry {
    return switch (m) {
        .dot => .dot_augmented,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

/// Build parameters: the graph fields of the definition (definition2.zig:79 `Graph`) plus its seed.
pub const Params = struct {
    r: u16,
    l_build: u16,
    alpha_num: u16,
    alpha_den: u16,
    min_rows: u32,
    seed: u64,
};

pub fn paramsFromDefinition(g: d2def.Graph, seed: u64) Params {
    return .{ .r = g.r, .l_build = g.l_build, .alpha_num = g.alpha_num, .alpha_den = g.alpha_den, .min_rows = g.min_rows, .seed = seed };
}

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than the blob it announces, or a caller buffer too small.
    Truncated,
    /// Bytes after the end of the blob its header and the truth parts announce.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    BadDigest,
    /// The blob names another truth digest than the C-Q8 table it is checked against.
    WrongTruthDigest,
    /// The blob names another C-Q8 digest.
    WrongQ8Digest,
    /// Geometry byte with no defined meaning.
    UnknownCode,
    /// Geometry differs from the C-Q8 metric.
    GeometryMismatch,
    /// R, L_build, alpha or min_rows outside the definition's rules (definition2.zig:168).
    InvalidParams,
    ZeroSeed,
    /// The caller's part list does not tile the C-Q8 rows (count, order, contiguity).
    PartMismatch,
    /// A part record names another partition than the next truth part with a graph.
    WrongPartition,
    /// A part record's n differs from the truth part's row count.
    WrongRowCount,
    /// An ordinal (neighbour or entry) >= n.
    OrdinalOutOfRange,
    SelfEdge,
    DuplicateEdge,
    /// A list not ascending by (d2, ordinal).
    UnsortedList,
    /// A used slot after an unused (FFFFFFFF) slot.
    SlotAfterEnd,
    /// The caller work area is smaller than `workLen`.
    WorkTooSmall,
    /// num_threads == 0.
    InvalidThreadCount,
};

pub fn validateParams(p: Params) Error!void {
    if (p.r < 1 or p.l_build < p.r or p.alpha_den < 1 or p.alpha_num < p.alpha_den or p.min_rows < 1) return error.InvalidParams;
    if (p.seed == 0) return error.ZeroSeed;
}

/// The parts must be the truth segment's part directory (truth_segment.zig:84 `PartEntry`) for
/// the rows of this C-Q8 table: one entry per C-Q8 part, ascending partition, contiguous rows
/// starting at 0, every part non-empty.
pub fn checkParts(q: *const q8.Blob, parts: []const ts.PartEntry) Error!void {
    if (parts.len != q.part_count) return error.PartMismatch;
    var next_row: u64 = 0;
    for (parts, 0..) |p, i| {
        if (p.row_count == 0 or p.first_row != next_row) return error.PartMismatch;
        if (i > 0 and parts[i - 1].partition >= p.partition) return error.PartMismatch;
        next_row += p.row_count;
    }
    if (next_row != q.row_count) return error.PartMismatch;
}

// ---- integer helpers ------------------------------------------------------------------------

/// floor(sqrt(x)), digit by digit, integers only.
pub fn isqrt(x: u64) u32 {
    var op = x;
    var res: u64 = 0;
    var one: u64 = 1 << 62;
    while (one > op) one >>= 2;
    while (one != 0) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    return @intCast(res);
}

/// S / n rounded half to even (section 6.3): q = floorDiv(S, n), r = S - q*n,
/// q + 1 if 2r > n, or if 2r = n and q is odd. Requires |S| < 2^39 and 1 <= n < 2^32.
pub fn divRoundHalfEven(s: i64, n: u32) i64 {
    const nn: i64 = n;
    const q = @divFloor(s, nn);
    const r = s - q * nn;
    if (2 * r > nn or (2 * r == nn and @mod(q, 2) == 1)) return q + 1;
    return q;
}

/// True when candidate c is dropped by p*: alpha_num^2 * d2(p*, c) <= alpha_den^2 * d2(p, c),
/// in u128 (each side < 2^32 * 2^33 = 2^65).
pub fn dominated(alpha_num: u16, alpha_den: u16, d_star_c: u64, d_p_c: u64) bool {
    const an: u128 = @as(u64, alpha_num) * alpha_num;
    const ad: u128 = @as(u64, alpha_den) * alpha_den;
    return an * d_star_c <= ad * d_p_c;
}

fn sqNorm(t: []const i8) u64 {
    var s: u64 = 0;
    for (t) |x| {
        const v: i32 = x;
        s += @as(u32, @intCast(v * v));
    }
    return s;
}

/// Per-part view of the code geometry.
const Space = struct {
    codes: [*]const i8,
    dims: usize,
    /// Augmented coordinate per local row (all zero unless `dot`).
    e: []const u32,

    fn row(self: *const Space, i: u32) []const i8 {
        return self.codes[@as(usize, i) * self.dims ..][0..self.dims];
    }

    fn dist(self: *const Space, a: u32, b: u32) u64 {
        const s = kernels.sqDistI8(self.row(a), self.row(b)) catch unreachable;
        const de: i64 = @as(i64, self.e[a]) - @as(i64, self.e[b]);
        return s + @as(u64, @intCast(de * de));
    }
};

fn partCodes(q: *const q8.Blob, part: ts.PartEntry) [*]const i8 {
    return q.rowCodes(part.first_row).ptr;
}

/// M2 = max ||t||^2 over the part (dot only).
fn partM2(codes: [*]const i8, dims: usize, n: u32) u64 {
    var m: u64 = 0;
    for (0..n) |i| m = @max(m, sqNorm(codes[i * dims ..][0..dims]));
    return m;
}

const Cand = struct {
    d: u64,
    o: u32,
    /// beam: 1 = expanded; prune: 1 = dropped.
    flag: u32 = 0,

    fn less(a: Cand, b: Cand) bool {
        return a.d < b.d or (a.d == b.d and a.o < b.o);
    }
    fn lessThan(_: void, a: Cand, b: Cand) bool {
        return less(a, b);
    }
};

// ---- build trace (for a replay) ------------------------------------------------------------

pub const PassTrace = struct {
    rounds: u64 = 0,
    points: u64 = 0,
    /// Largest round (points).
    max_round: u64 = 0,
    /// Expanded nodes over all searches (= sum of |visited|).
    expansions: u64 = 0,
    max_visited: u64 = 0,
    /// Distance evaluations in step (1) beam search, (2) candidate set + RobustPrune,
    /// (4) reverse-edge merge.
    search_dists: u64 = 0,
    prune_dists: u64 = 0,
    reverse_dists: u64 = 0,
    reverse_targets: u64 = 0,
    /// Targets whose merged list exceeded R and went through RobustPrune.
    reverse_pruned: u64 = 0,

    fn add(self: *PassTrace, o: PassTrace) void {
        self.expansions += o.expansions;
        self.max_visited = @max(self.max_visited, o.max_visited);
        self.search_dists += o.search_dists;
        self.prune_dists += o.prune_dists;
        self.reverse_dists += o.reverse_dists;
        self.reverse_targets += o.reverse_targets;
        self.reverse_pruned += o.reverse_pruned;
    }
};

pub const Trace = struct {
    graph_parts: u64 = 0,
    graph_rows: u64 = 0,
    /// Distance evaluations of the entry choice (n per part).
    entry_dists: u64 = 0,
    pass: [2]PassTrace = .{ .{}, .{} },
};

// ---- work area -------------------------------------------------------------------------------

const Carver = struct {
    buf: []u8,
    off: usize = 0,
    measure: bool,

    fn take(self: *Carver, comptime T: type, n: usize) []T {
        self.off = std.mem.alignForward(usize, self.off, @alignOf(T));
        const bytes = n * @sizeOf(T);
        defer self.off += bytes;
        if (self.measure) return &.{};
        const p: [*]T = @ptrCast(@alignCast(self.buf.ptr + self.off));
        return p[0..n];
    }
};

const Scratch = struct {
    seen: []u32,
    epoch: u32 = 0,
    beam: []Cand,
    vis: []Cand,
    cand: []Cand,
    trace: PassTrace = .{},

    fn reset(self: *Scratch, n: u32) void {
        @memset(self.seen[0..n], 0);
        self.epoch = 0;
    }

    fn nextEpoch(self: *Scratch, n: u32) u32 {
        if (self.epoch == std.math.maxInt(u32)) {
            @memset(self.seen[0..n], 0);
            self.epoch = 0;
        }
        self.epoch += 1;
        return self.epoch;
    }
};

const Work = struct {
    keys: [][32]u8,
    order: []u32,
    e: []u32,
    adj: []u32,
    newlists: []u32,
    pairs: []u64,
    groups: []u32,
    centroid: []i8,
    sums: []i64,
    scratch: []Scratch,
    seen: []u32,
    beam: []Cand,
    vis: []Cand,
    cand: []Cand,
};

const Dims = struct { n_max: usize, c_max: usize, dims: usize, r: usize, l: usize, threads: usize };

fn carveWork(c: *Carver, d: Dims) Work {
    const pairs_max = d.c_max * d.r;
    const cand_cap = d.n_max + d.r;
    return .{
        .keys = c.take([32]u8, d.n_max),
        .order = c.take(u32, d.n_max),
        .e = c.take(u32, d.n_max),
        .adj = c.take(u32, d.n_max * d.r),
        .newlists = c.take(u32, pairs_max),
        .pairs = c.take(u64, pairs_max),
        .groups = c.take(u32, pairs_max + 1),
        .centroid = c.take(i8, d.dims),
        .sums = c.take(i64, d.dims),
        .scratch = c.take(Scratch, d.threads),
        .seen = c.take(u32, d.threads * d.n_max),
        .beam = c.take(Cand, d.threads * d.l),
        .vis = c.take(Cand, d.threads * d.n_max),
        .cand = c.take(Cand, d.threads * cand_cap),
    };
}

fn effectiveThreads(num_threads: usize) Error!usize {
    if (num_threads == 0) return error.InvalidThreadCount;
    return @min(num_threads, max_threads);
}

fn roundCap(n: u32) u32 {
    return @max(1, n / round_divisor);
}

fn workDims(q: *const q8.Blob, parts: []const ts.PartEntry, p: Params, threads: usize) Dims {
    var n_max: usize = 0;
    for (parts) |part| {
        if (part.row_count >= p.min_rows) n_max = @max(n_max, part.row_count);
    }
    const c_max: usize = if (n_max == 0) 0 else roundCap(@intCast(n_max));
    return .{ .n_max = n_max, .c_max = c_max, .dims = q.dims, .r = p.r, .l = p.l_build, .threads = threads };
}

/// Bytes of the C-GRAPH blob for this C-Q8 table, part list and parameters.
pub fn encodedLen(q: *const q8.Blob, parts: []const ts.PartEntry, p: Params) Error!usize {
    try validateParams(p);
    try checkParts(q, parts);
    return bodyLen(parts, p.r, p.min_rows);
}

fn bodyLen(parts: []const ts.PartEntry, r: u16, min_rows: u32) Error!usize {
    var total: u64 = header_bytes + digest_bytes;
    for (parts) |part| {
        if (part.row_count < min_rows) continue;
        const lists = std.math.mul(u64, @as(u64, part.row_count) * r, 4) catch return error.Truncated;
        total = std.math.add(u64, total, part_head_bytes + lists) catch return error.Truncated;
    }
    return std.math.cast(usize, total) orelse error.Truncated;
}

/// Words (u64) of the caller work area `build` needs at `num_threads`.
pub fn workLen(q: *const q8.Blob, parts: []const ts.PartEntry, p: Params, num_threads: usize) Error!usize {
    try validateParams(p);
    try checkParts(q, parts);
    const d = workDims(q, parts, p, try effectiveThreads(num_threads));
    var c: Carver = .{ .buf = &.{}, .measure = true };
    _ = carveWork(&c, d);
    return std.math.divCeil(usize, c.off, 8) catch unreachable;
}

// ---- build -------------------------------------------------------------------------------

const PartCtx = struct {
    sp: Space,
    n: u32,
    r: usize,
    l: usize,
    entry: u32,
    adj: []u32,
    newlists: []u32,
    pairs: []u64,
    groups: []u32,
    scratch: []Scratch,
    // current round
    points: []const u32 = &.{},
    group_count: usize = 0,
    alpha_num: u16 = 1,
    alpha_den: u16 = 1,

    fn list(self: *const PartCtx, i: u32) []u32 {
        return self.adj[@as(usize, i) * self.r ..][0..self.r];
    }
};

/// Writes RobustPrune(p, cand, alpha, R) into out (padded with no_edge). `cand` is sorted by
/// (d2 to p, ordinal), unique, without p. Returns the distance evaluations made.
fn robustPrune(sp: *const Space, cand: []Cand, alpha_num: u16, alpha_den: u16, out: []u32) u64 {
    const r = out.len;
    var kept: usize = 0;
    var dists: u64 = 0;
    for (cand) |*c| c.flag = 0;
    var i: usize = 0;
    while (i < cand.len and kept < r) : (i += 1) {
        if (cand[i].flag != 0) continue;
        const star = cand[i].o;
        out[kept] = star;
        kept += 1;
        if (kept == r) break;
        for (cand[i + 1 ..]) |*c| {
            if (c.flag != 0) continue;
            dists += 1;
            if (dominated(alpha_num, alpha_den, sp.dist(star, c.o), c.d)) c.flag = 1;
        }
    }
    @memset(out[kept..], no_edge);
    return dists;
}

/// Step (1): beam search of width L from the entry over the graph before the round. Leaves the
/// expanded nodes in s.vis[0..return].
fn beamSearch(ctx: *const PartCtx, s: *Scratch, p: u32) usize {
    const sp = &ctx.sp;
    const ep = s.nextEpoch(ctx.n);
    const beam = s.beam;
    const l = ctx.l;
    var len: usize = 1;
    beam[0] = .{ .d = sp.dist(p, ctx.entry), .o = ctx.entry };
    s.trace.search_dists += 1;
    s.seen[ctx.entry] = ep;
    var nvis: usize = 0;
    var cursor: usize = 0;
    while (true) {
        while (cursor < len and beam[cursor].flag != 0) cursor += 1;
        if (cursor == len) break;
        beam[cursor].flag = 1;
        const node = beam[cursor];
        s.vis[nvis] = .{ .d = node.d, .o = node.o };
        nvis += 1;
        for (ctx.list(node.o)) |nb| {
            if (nb == no_edge) break;
            if (s.seen[nb] == ep) continue;
            s.seen[nb] = ep;
            const c: Cand = .{ .d = sp.dist(p, nb), .o = nb };
            s.trace.search_dists += 1;
            if (len == l and !Cand.less(c, beam[l - 1])) continue;
            var i: usize = if (len < l) len else l - 1;
            while (i > 0 and Cand.less(c, beam[i - 1])) : (i -= 1) beam[i] = beam[i - 1];
            beam[i] = c;
            if (len < l) len += 1;
            if (i < cursor) cursor = i;
        }
    }
    s.trace.expansions += nvis;
    s.trace.max_visited = @max(s.trace.max_visited, nvis);
    return nvis;
}

/// Steps (1)-(2) for round point j.
fn forwardPoint(ctx: *const PartCtx, s: *Scratch, j: usize) void {
    const p = ctx.points[j];
    const nvis = beamSearch(ctx, s, p);
    const ep = s.nextEpoch(ctx.n);
    var k: usize = 0;
    for (s.vis[0..nvis]) |v| {
        if (v.o == p) continue;
        s.seen[v.o] = ep;
        s.cand[k] = .{ .d = v.d, .o = v.o };
        k += 1;
    }
    for (ctx.list(p)) |nb| {
        if (nb == no_edge) break;
        if (nb == p or s.seen[nb] == ep) continue;
        s.seen[nb] = ep;
        s.cand[k] = .{ .d = ctx.sp.dist(p, nb), .o = nb };
        s.trace.prune_dists += 1;
        k += 1;
    }
    std.sort.pdq(Cand, s.cand[0..k], {}, Cand.lessThan);
    const out = ctx.newlists[j * ctx.r ..][0..ctx.r];
    s.trace.prune_dists += robustPrune(&ctx.sp, s.cand[0..k], ctx.alpha_num, ctx.alpha_den, out);
}

/// Step (4) for reverse-edge group g.
fn reverseGroup(ctx: *const PartCtx, s: *Scratch, g: usize) void {
    const lo = ctx.groups[g];
    const hi = ctx.groups[g + 1];
    const t: u32 = @intCast(ctx.pairs[lo] >> 32);
    const lst = ctx.list(t);
    const ep = s.nextEpoch(ctx.n);
    var k: usize = 0;
    for (lst) |x| {
        if (x == no_edge) break;
        s.seen[x] = ep;
        s.cand[k] = .{ .d = ctx.sp.dist(t, x), .o = x };
        k += 1;
    }
    for (ctx.pairs[lo..hi]) |pr| {
        const src: u32 = @truncate(pr);
        if (s.seen[src] == ep) continue;
        s.seen[src] = ep;
        s.cand[k] = .{ .d = ctx.sp.dist(t, src), .o = src };
        k += 1;
    }
    s.trace.reverse_dists += k;
    s.trace.reverse_targets += 1;
    std.sort.pdq(Cand, s.cand[0..k], {}, Cand.lessThan);
    if (k <= ctx.r) {
        for (s.cand[0..k], 0..) |c, i| lst[i] = c.o;
        @memset(lst[k..], no_edge);
    } else {
        s.trace.reverse_pruned += 1;
        s.trace.reverse_dists += robustPrune(&ctx.sp, s.cand[0..k], ctx.alpha_num, ctx.alpha_den, lst);
    }
}

const Phase = enum { forward, reverse };

fn runShare(ctx: *const PartCtx, phase: Phase, w: usize, workers: usize) void {
    const s = &ctx.scratch[w];
    const items = switch (phase) {
        .forward => ctx.points.len,
        .reverse => ctx.group_count,
    };
    var j = w;
    while (j < items) : (j += workers) {
        switch (phase) {
            .forward => forwardPoint(ctx, s, j),
            .reverse => reverseGroup(ctx, s, j),
        }
    }
}

/// Runs one phase over its items with up to `threads` workers (static stride split). Each item
/// writes only its own output, so the result does not depend on the split. A worker whose
/// thread cannot be spawned runs on the calling thread after its own share.
fn runPhase(ctx: *const PartCtx, phase: Phase, threads: usize) void {
    const items = switch (phase) {
        .forward => ctx.points.len,
        .reverse => ctx.group_count,
    };
    const workers = @max(1, @min(threads, std.math.divCeil(usize, items, min_items_per_worker) catch unreachable));
    var handles: [max_threads]?std.Thread = @splat(null);
    for (1..workers) |w| {
        handles[w] = std.Thread.spawn(.{}, runShare, .{ ctx, phase, w, workers }) catch null;
    }
    runShare(ctx, phase, 0, workers);
    for (1..workers) |w| {
        if (handles[w]) |h| h.join() else runShare(ctx, phase, w, workers);
    }
}

fn runRound(ctx: *PartCtx, points: []const u32, threads: usize, pt: *PassTrace) void {
    ctx.points = points;
    runPhase(ctx, .forward, threads);
    // (3) write the new lists
    for (points, 0..) |p, j| @memcpy(ctx.list(p), ctx.newlists[j * ctx.r ..][0..ctx.r]);
    // (4) reverse edges grouped by target, sources ascending (pairs are target << 32 | source)
    var np: usize = 0;
    for (points, 0..) |p, j| {
        for (ctx.newlists[j * ctx.r ..][0..ctx.r]) |t| {
            if (t == no_edge) break;
            ctx.pairs[np] = (@as(u64, t) << 32) | p;
            np += 1;
        }
    }
    std.sort.pdq(u64, ctx.pairs[0..np], {}, std.sort.asc(u64));
    var ng: usize = 0;
    for (0..np) |i| {
        if (i == 0 or (ctx.pairs[i] >> 32) != (ctx.pairs[i - 1] >> 32)) {
            ctx.groups[ng] = @intCast(i);
            ng += 1;
        }
    }
    ctx.groups[ng] = @intCast(np);
    ctx.group_count = ng;
    runPhase(ctx, .reverse, threads);
    pt.rounds += 1;
    pt.points += points.len;
    pt.max_round = @max(pt.max_round, points.len);
}

/// The entry: the row nearest the integer centroid (ties by lesser ordinal).
fn chooseEntry(sp: *const Space, n: u32, centroid: []i8, sums: []i64) u32 {
    @memset(sums, 0);
    var e_sum: i64 = 0;
    for (0..n) |i| {
        for (sp.row(@intCast(i)), sums) |x, *s| s.* += x;
        e_sum += sp.e[i];
    }
    for (sums, centroid) |s, *c| c.* = @intCast(divRoundHalfEven(s, n));
    const ce = divRoundHalfEven(e_sum, n);
    var best: u32 = 0;
    var best_d: u64 = std.math.maxInt(u64);
    for (0..n) |i| {
        const s = kernels.sqDistI8(sp.row(@intCast(i)), centroid) catch unreachable;
        const de = @as(i64, sp.e[i]) - ce;
        const d = s + @as(u64, @intCast(de * de));
        if (d < best_d) {
            best_d = d;
            best = @intCast(i);
        }
    }
    return best;
}

const KeyOrder = struct {
    keys: []const [32]u8,
    fn lessThan(self: KeyOrder, a: u32, b: u32) bool {
        return switch (std.mem.order(u8, &self.keys[a], &self.keys[b])) {
            .lt => true,
            .gt => false,
            .eq => a < b,
        };
    }
};

/// Build order of a part (section 6.3, stream purpose 4).
fn buildOrder(seed: u64, partition: u32, n: u32, keys: [][32]u8, order: []u32) void {
    for (0..n) |i| {
        const ctx = prng.graphContext(partition, @intCast(i));
        keys[i] = prng.key(.graph_order, seed, &ctx);
        order[i] = @intCast(i);
    }
    std.sort.pdq(u32, order[0..n], KeyOrder{ .keys = keys[0..n] }, KeyOrder.lessThan);
}

fn buildPart(q: *const q8.Blob, part: ts.PartEntry, p: Params, w: *const Work, threads: usize, trace: *Trace) u32 {
    const n = part.row_count;
    const dims: usize = q.dims;
    const codes = partCodes(q, part);
    const e = w.e[0..n];
    if (q.metric == .dot) {
        const m2 = partM2(codes, dims, n);
        for (e, 0..) |*x, i| x.* = isqrt(m2 - sqNorm(codes[i * dims ..][0..dims]));
    } else @memset(e, 0);
    const sp: Space = .{ .codes = codes, .dims = dims, .e = e };

    buildOrder(p.seed, part.partition, n, w.keys, w.order);
    const entry = chooseEntry(&sp, n, w.centroid, w.sums);
    trace.entry_dists += n;

    const r: usize = p.r;
    const c = roundCap(n);
    for (w.scratch[0..threads]) |*s| s.reset(n);
    @memset(w.adj[0 .. @as(usize, n) * r], no_edge);
    var ctx: PartCtx = .{
        .sp = sp,
        .n = n,
        .r = r,
        .l = p.l_build,
        .entry = entry,
        .adj = w.adj[0 .. @as(usize, n) * r],
        .newlists = w.newlists,
        .pairs = w.pairs,
        .groups = w.groups,
        .scratch = w.scratch[0..threads],
    };
    const order = w.order[0..n];
    for (0..2) |pass| {
        ctx.alpha_num = if (pass == 0) 1 else p.alpha_num;
        ctx.alpha_den = if (pass == 0) 1 else p.alpha_den;
        for (ctx.scratch) |*s| s.trace = .{};
        var m: u32 = 0;
        while (m < n) {
            const size: u32 = if (pass == 0) @min(@max(1, m), c, n - m) else @min(c, n - m);
            runRound(&ctx, order[m..][0..size], threads, &trace.pass[pass]);
            m += size;
        }
        for (ctx.scratch) |*s| trace.pass[pass].add(s.trace);
    }
    trace.graph_parts += 1;
    trace.graph_rows += n;
    return entry;
}

fn writeHeader(dst: []u8, q: *const q8.Blob, p: Params) void {
    dst[0] = @intCast(domain.len);
    @memcpy(dst[1..][0..domain.len], domain);
    dst[framing_bytes - 1] = alg_sha256;
    var off: usize = framing_bytes;
    @memcpy(dst[off..][0..digest_bytes], &q.truth_digest);
    off += digest_bytes;
    @memcpy(dst[off..][0..digest_bytes], &q.digest);
    off += digest_bytes;
    inline for (.{ p.r, p.l_build, p.alpha_num, p.alpha_den }) |v| {
        std.mem.writeInt(u16, dst[off..][0..2], v, .little);
        off += 2;
    }
    std.mem.writeInt(u64, dst[off..][0..8], p.seed, .little);
    off += 8;
    dst[off] = @intFromEnum(geometryOf(q.metric));
}

fn writeDigest(dst: []u8) void {
    const at = dst.len - digest_bytes;
    dst[at] = alg_sha256;
    Sha256.hash(dst[0..at], dst[at + 1 ..][0..32], .{});
}

/// Builds the C-GRAPH blob of a decoded C-Q8 table (q8.zig:1385 `decode`) whose parts are the
/// truth segment's part directory. `work` holds at least `workLen(q, parts, p, num_threads)`
/// words. The bytes do not depend on `num_threads` (1..; clamped to `max_threads`).
pub fn build(q: *const q8.Blob, parts: []const ts.PartEntry, p: Params, out: []u8, work: []u64, num_threads: usize, trace: ?*Trace) Error![]u8 {
    try validateParams(p);
    try checkParts(q, parts);
    const threads = try effectiveThreads(num_threads);
    const len = try bodyLen(parts, p.r, p.min_rows);
    if (out.len < len) return error.Truncated;
    const d = workDims(q, parts, p, threads);
    var measure: Carver = .{ .buf = &.{}, .measure = true };
    _ = carveWork(&measure, d);
    const work_bytes = std.mem.sliceAsBytes(work);
    if (work_bytes.len < measure.off) return error.WorkTooSmall;
    var carver: Carver = .{ .buf = work_bytes, .measure = false };
    const w = carveWork(&carver, d);
    const cand_cap = d.n_max + d.r;
    for (w.scratch, 0..) |*s, i| s.* = .{
        .seen = w.seen[i * d.n_max ..][0..d.n_max],
        .beam = w.beam[i * d.l ..][0..d.l],
        .vis = w.vis[i * d.n_max ..][0..d.n_max],
        .cand = w.cand[i * cand_cap ..][0..cand_cap],
    };

    var local_trace: Trace = .{};
    const tr = trace orelse &local_trace;
    tr.* = .{};
    const dst = out[0..len];
    writeHeader(dst, q, p);
    var off: usize = header_bytes;
    for (parts) |part| {
        if (part.row_count < p.min_rows) continue;
        const entry = buildPart(q, part, p, &w, threads, tr);
        std.mem.writeInt(u32, dst[off..][0..4], part.partition, .little);
        std.mem.writeInt(u32, dst[off + 4 ..][0..4], part.row_count, .little);
        std.mem.writeInt(u32, dst[off + 8 ..][0..4], entry, .little);
        off += part_head_bytes;
        for (w.adj[0 .. @as(usize, part.row_count) * p.r]) |v| {
            std.mem.writeInt(u32, dst[off..][0..4], v, .little);
            off += 4;
        }
    }
    std.debug.assert(off + digest_bytes == len);
    writeDigest(dst);
    return dst;
}

// ---- strict decode -----------------------------------------------------------------------

/// One part's graph inside a decoded blob.
pub const PartGraph = struct {
    partition: u32,
    n: u32,
    entry: u32,
    r: u16,
    /// n x R le32.
    lists: []const u8,

    pub fn neighbor(self: PartGraph, ord: u32, slot: usize) u32 {
        std.debug.assert(ord < self.n and slot < self.r);
        return std.mem.readInt(u32, self.lists[(@as(usize, ord) * self.r + slot) * 4 ..][0..4], .little);
    }

    /// Used slots of a list (they come first).
    pub fn degree(self: PartGraph, ord: u32) usize {
        var k: usize = 0;
        while (k < self.r and self.neighbor(ord, k) != no_edge) k += 1;
        return k;
    }
};

pub const PartIterator = struct {
    bytes: []const u8,
    off: usize,
    end: usize,
    r: u16,

    pub fn next(self: *PartIterator) ?PartGraph {
        if (self.off >= self.end) return null;
        const b = self.bytes[self.off..];
        const n = std.mem.readInt(u32, b[4..8], .little);
        const size = @as(usize, n) * self.r * 4;
        defer self.off += part_head_bytes + size;
        return .{
            .partition = std.mem.readInt(u32, b[0..4], .little),
            .n = n,
            .entry = std.mem.readInt(u32, b[8..12], .little),
            .r = self.r,
            .lists = b[part_head_bytes..][0..size],
        };
    }
};

/// Borrowed view over a strictly decoded C-GRAPH blob. Zero allocation.
pub const Graph = struct {
    bytes: []const u8,
    truth_digest: Digest,
    q8_digest: Digest,
    r: u16,
    l_build: u16,
    alpha_num: u16,
    alpha_den: u16,
    seed: u64,
    geometry: Geometry,
    graph_parts: u32,
    digest: Digest,

    pub fn parts(self: *const Graph) PartIterator {
        return .{ .bytes = self.bytes, .off = header_bytes, .end = self.bytes.len - digest_bytes, .r = self.r };
    }

    /// Re-encodes the decoded fields into `out` (exact round trip).
    pub fn reencode(self: *const Graph, out: []u8) Error![]u8 {
        if (out.len < self.bytes.len) return error.Truncated;
        const dst = out[0..self.bytes.len];
        dst[0] = @intCast(domain.len);
        @memcpy(dst[1..][0..domain.len], domain);
        dst[framing_bytes - 1] = alg_sha256;
        var off: usize = framing_bytes;
        @memcpy(dst[off..][0..digest_bytes], &self.truth_digest);
        off += digest_bytes;
        @memcpy(dst[off..][0..digest_bytes], &self.q8_digest);
        off += digest_bytes;
        inline for (.{ self.r, self.l_build, self.alpha_num, self.alpha_den }) |v| {
            std.mem.writeInt(u16, dst[off..][0..2], v, .little);
            off += 2;
        }
        std.mem.writeInt(u64, dst[off..][0..8], self.seed, .little);
        off += 8;
        dst[off] = @intFromEnum(self.geometry);
        off += 1;
        var it = self.parts();
        while (it.next()) |pg| {
            std.mem.writeInt(u32, dst[off..][0..4], pg.partition, .little);
            std.mem.writeInt(u32, dst[off + 4 ..][0..4], pg.n, .little);
            std.mem.writeInt(u32, dst[off + 8 ..][0..4], pg.entry, .little);
            off += part_head_bytes;
            for (0..pg.n) |i| for (0..pg.r) |s| {
                std.mem.writeInt(u32, dst[off..][0..4], pg.neighbor(@intCast(i), s), .little);
                off += 4;
            };
        }
        writeDigest(dst);
        return dst;
    }
};

fn readU16(b: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, b[off..][0..2], .little);
}
fn readU32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .little);
}

/// Distance helper for the decoder: no work area, so `dot`'s e is recomputed per row.
const CheckSpace = struct {
    codes: [*]const i8,
    dims: usize,
    m2: ?u64,

    fn row(self: *const CheckSpace, i: u32) []const i8 {
        return self.codes[@as(usize, i) * self.dims ..][0..self.dims];
    }
    fn eOf(self: *const CheckSpace, i: u32) u32 {
        const m2 = self.m2 orelse return 0;
        return isqrt(m2 - sqNorm(self.row(i)));
    }
};

fn checkList(cs: *const CheckSpace, pg: PartGraph, i: u32) Error!void {
    var deg: usize = 0;
    var ended = false;
    for (0..pg.r) |s| {
        const v = pg.neighbor(i, s);
        if (v == no_edge) {
            ended = true;
            continue;
        }
        if (ended) return error.SlotAfterEnd;
        if (v >= pg.n) return error.OrdinalOutOfRange;
        if (v == i) return error.SelfEdge;
        deg += 1;
    }
    if (deg < 2) return;
    const e_i = cs.eOf(i);
    var prev: Cand = undefined;
    for (0..deg) |s| {
        const v = pg.neighbor(i, s);
        const de = @as(i64, e_i) - @as(i64, cs.eOf(v));
        const c: Cand = .{ .d = (kernels.sqDistI8(cs.row(i), cs.row(v)) catch unreachable) + @as(u64, @intCast(de * de)), .o = v };
        if (s > 0 and !Cand.less(prev, c)) {
            for (0..deg) |a| for (a + 1..deg) |b| {
                if (pg.neighbor(i, a) == pg.neighbor(i, b)) return error.DuplicateEdge;
            };
            return error.UnsortedList;
        }
        prev = c;
    }
}

/// Strict decoder for `rural.canopy.vector-graph/1`, checked against the C-Q8 table it was built
/// from, the truth part directory and the definition's min_rows: exact length, framing, digest,
/// header (digests, parameters, geometry), one record per part with n >= min_rows in part order,
/// entry < n, and every list: ordinals < n, no self edge, no duplicate, ascending by
/// (d2, ordinal), unused slots only at the tail. Never returns a partial result.
pub fn decode(bytes: []const u8, q: *const q8.Blob, parts: []const ts.PartEntry, min_rows: u32) Error!Graph {
    if (bytes.len < 1) return error.Truncated;
    if (bytes[0] != domain.len) return error.WrongDomain;
    if (bytes.len < 1 + domain.len) return error.Truncated;
    if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes.len < framing_bytes) return error.Truncated;
    if (bytes[framing_bytes - 1] != alg_sha256) return error.WrongAlg;
    if (bytes.len < header_bytes + digest_bytes) return error.Truncated;

    var off: usize = framing_bytes;
    const truth_digest: Digest = bytes[off..][0..digest_bytes].*;
    off += digest_bytes;
    const q8_digest: Digest = bytes[off..][0..digest_bytes].*;
    off += digest_bytes;
    if (truth_digest[0] != alg_sha256 or q8_digest[0] != alg_sha256) return error.WrongAlg;
    if (!std.mem.eql(u8, &truth_digest, &q.truth_digest)) return error.WrongTruthDigest;
    if (!std.mem.eql(u8, &q8_digest, &q.digest)) return error.WrongQ8Digest;
    const p: Params = .{
        .r = readU16(bytes, off),
        .l_build = readU16(bytes, off + 2),
        .alpha_num = readU16(bytes, off + 4),
        .alpha_den = readU16(bytes, off + 6),
        .min_rows = min_rows,
        .seed = std.mem.readInt(u64, bytes[off + 8 ..][0..8], .little),
    };
    off += 16;
    try validateParams(p);
    const g_byte = bytes[off];
    if (g_byte > 2) return error.UnknownCode;
    const geometry: Geometry = @enumFromInt(g_byte);
    if (geometry != geometryOf(q.metric)) return error.GeometryMismatch;
    try checkParts(q, parts);

    const len = try bodyLen(parts, p.r, min_rows);
    if (bytes.len < len) return error.Truncated;
    if (bytes.len > len) return error.TrailingByte;
    const digest: Digest = bytes[len - digest_bytes ..][0..digest_bytes].*;
    if (digest[0] != alg_sha256) return error.WrongAlg;
    var h: [32]u8 = undefined;
    Sha256.hash(bytes[0 .. len - digest_bytes], &h, .{});
    if (!std.mem.eql(u8, &h, digest[1..])) return error.BadDigest;

    var it: PartIterator = .{ .bytes = bytes, .off = header_bytes, .end = len - digest_bytes, .r = p.r };
    var graph_parts: u32 = 0;
    for (parts) |part| {
        if (part.row_count < min_rows) continue;
        // Read the record head at the position the truth parts fix (n is checked before use).
        const head = bytes[it.off..][0..part_head_bytes];
        if (readU32(head, 0) != part.partition) return error.WrongPartition;
        if (readU32(head, 4) != part.row_count) return error.WrongRowCount;
        const pg = it.next().?;
        if (pg.entry >= pg.n) return error.OrdinalOutOfRange;
        const codes = partCodes(q, part);
        const cs: CheckSpace = .{
            .codes = codes,
            .dims = q.dims,
            .m2 = if (q.metric == .dot) partM2(codes, q.dims, pg.n) else null,
        };
        for (0..pg.n) |i| try checkList(&cs, pg, @intCast(i));
        graph_parts += 1;
    }
    std.debug.assert(it.off == len - digest_bytes);
    return .{
        .bytes = bytes[0..len],
        .truth_digest = truth_digest,
        .q8_digest = q8_digest,
        .r = p.r,
        .l_build = p.l_build,
        .alpha_num = p.alpha_num,
        .alpha_den = p.alpha_den,
        .seed = p.seed,
        .geometry = geometry,
        .graph_parts = graph_parts,
        .digest = digest,
    };
}
