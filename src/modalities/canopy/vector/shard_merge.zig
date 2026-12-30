//! Canopy CD-01: exact merge of per-shard hit lists (master spec chapter 21, sections 9.1, 9.3,
//! 16 items 2-4, acceptance test 7 exact part; design note CANOPY-B
//! section 9.2: `bounded(delta)` composes unchanged).
//!
//! Pure: caller buffers only (`cursors`, `out`), no IO, no allocation.
//! Nothing here scores a row: every shard already
//! returned its top k with the exact accumulator score (search_exact.zig Hit :133, score
//! :141) and the D1 label RNE64 of it (label :138, position :139).
//!
//! Merge. Each shard list is in D1 order (src/query/vector_exact_acc.zig rank :218, ties by lesser
//! id bytes). Lemma D (VEC-1 section 9.3): the global top k is inside the union of the shard top-k
//! lists, so a k-way merge by `rank` that keeps the first k rows is the exact global top k. Labels,
//! positions and scores are carried unchanged; they are exact on every shard.
//!
//! Shards are disjoint by construction (VEC-1 section 9.1): the same id in two shards is refused.
//!
//! Classes (VEC-1 section 9.3): all `exact` -> `exact`; `exact` and `bounded(delta)`, or all
//! `bounded(delta)` -> `bounded(delta)` (the union bound of section 4.3 is over at most k*L tests on
//! the k true rows, not over shards); any `approximate` -> `approximate`. Two shards that report
//! different delta for one request are refused: a class never changes silently (section 16 item 4).
//! `complete` of the merge is the AND of the shards' `complete` (section 16 item 3, as in
//! search_exact.zig).
//!
//! Threshold forwarding (VEC-1 section 9.3, Lemma C section 4.2): `tauAfter` is the exact score of
//! the k-th best row merged so far. The caller passes it as `Input.seed` of the next shard's
//! search_exact.zig search (:203): rows strictly worse than it cannot be in the global top k,
//! so the shard leaves them out and the merged answer is unchanged.
//!
//! Refusal order (typed; never a partial result, nothing is written to `out` before all checks
//! pass): NoShards, InvalidInput (short buffers), per shard in order: InvalidDelta, TooManyHits (a
//! shard returned more than k rows), MetricMismatch, QueryMismatch (cosine: other query norm),
//! UnsortedShard (not strictly increasing in D1 order); then MixedDelta; then DuplicateId.
const std = @import("std");
const se = @import("search_exact.zig");
const vea = @import("../../../query/vector_exact_acc.zig");

pub const Exact = vea.Exact;
pub const Hit = se.Hit;
pub const max_delta_log2: u8 = 64;

pub const Error = error{
    NoShards,
    InvalidInput,
    InvalidDelta,
    TooManyHits,
    MetricMismatch,
    QueryMismatch,
    UnsortedShard,
    MixedDelta,
    DuplicateId,
};

/// The answer class of one result (VEC-1 section 3). `bounded` carries delta_log2 (delta = 2^-n,
/// 1..64, as definition2.zig default_delta_log2 :14).
pub const Class = union(enum) {
    exact,
    bounded: u8,
    approximate,

    pub fn eql(a: Class, b: Class) bool {
        return switch (a) {
            .exact => b == .exact,
            .approximate => b == .approximate,
            .bounded => |x| switch (b) {
                .bounded => |y| x == y,
                else => false,
            },
        };
    }
};

/// One shard's answer to one request: hits in D1 order, at most k.
pub const ShardResult = struct {
    class: Class,
    complete: bool,
    hits: []const Hit,
};

/// A merged row and the index (into the `shards` argument) of the shard it came from.
pub const Merged = struct { shard: u32, hit: Hit };

pub const Outcome = struct {
    class: Class,
    complete: bool,
    count: usize,
};

/// Class of the merge of shards with these classes (VEC-1 section 9.3). Pure; refuses an empty
/// list, a delta outside 1..64 and two different deltas.
pub fn composeClass(classes: []const Class) Error!Class {
    if (classes.len == 0) return error.NoShards;
    var delta: ?u8 = null;
    var approx = false;
    for (classes) |c| switch (c) {
        .exact => {},
        .approximate => approx = true,
        .bounded => |d| {
            if (d < 1 or d > max_delta_log2) return error.InvalidDelta;
            if (delta) |e| {
                if (e != d) return error.MixedDelta;
            } else delta = d;
        },
    };
    if (approx) return .approximate;
    if (delta) |d| return .{ .bounded = d };
    return .exact;
}

/// Rows the merge can return: min(k, total rows over the shards). Size of `out`.
pub fn outLen(k: usize, shards: []const ShardResult) usize {
    var n: usize = 0;
    for (shards) |s| n += s.hits.len;
    return @min(k, n);
}

/// Exact merge of the shard lists: the first k rows of their union in D1 order. `cursors` needs
/// shards.len entries, `out` needs `outLen(k, shards)`; the result rows are `out[0..count]`.
pub fn merge(k: usize, shards: []const ShardResult, cursors: []usize, out: []Merged) Error!Outcome {
    if (shards.len == 0) return error.NoShards;
    if (cursors.len < shards.len or out.len < outLen(k, shards)) return error.InvalidInput;
    if (shards.len > std.math.maxInt(u32)) return error.InvalidInput;

    var metric: ?vea.Metric = null;
    var q_norm: ?vea.Acc = null;
    for (shards) |s| {
        switch (s.class) {
            .bounded => |d| if (d < 1 or d > max_delta_log2) return error.InvalidDelta,
            else => {},
        }
        if (s.hits.len > k) return error.TooManyHits;
        for (s.hits, 0..) |h, i| {
            if (metric) |m| {
                if (h.score.metric != m) return error.MetricMismatch;
            } else metric = h.score.metric;
            if (h.score.metric == .cosine) {
                if (q_norm) |qn| {
                    if (!std.mem.eql(u64, &qn.limbs, &h.score.q_norm.limbs)) return error.QueryMismatch;
                } else q_norm = h.score.q_norm;
            }
            if (i > 0 and vea.rank(s.hits[i - 1].score, s.hits[i - 1].id, h.score, h.id) != .lt)
                return error.UnsortedShard;
        }
    }

    var complete = true;
    var delta: ?u8 = null;
    var approx = false;
    for (shards) |s| {
        complete = complete and s.complete;
        switch (s.class) {
            .exact => {},
            .approximate => approx = true,
            .bounded => |d| {
                if (delta) |e| {
                    if (e != d) return error.MixedDelta;
                } else delta = d;
            },
        }
    }
    const class: Class = if (approx) .approximate else if (delta) |d| .{ .bounded = d } else .exact;

    // Disjoint shards (VEC-1 section 9.1). Every returned row is compared, not only the first k:
    // a duplicate hidden past the cut is still a broken partition.
    for (shards, 0..) |a, ai| {
        for (shards[ai..], ai..) |b, bi| {
            for (a.hits, 0..) |x, xi| {
                const from = if (ai == bi) xi + 1 else 0;
                for (b.hits[from..]) |y| {
                    if (std.mem.eql(u8, x.id, y.id)) return error.DuplicateId;
                }
            }
        }
    }

    const want = outLen(k, shards);
    @memset(cursors[0..shards.len], 0);
    var count: usize = 0;
    while (count < want) : (count += 1) {
        var best: ?usize = null;
        for (shards, 0..) |s, i| {
            if (cursors[i] >= s.hits.len) continue;
            if (best) |b| {
                const x = s.hits[cursors[i]];
                const y = shards[b].hits[cursors[b]];
                if (vea.rank(x.score, x.id, y.score, y.id) == .lt) best = i;
            } else best = i;
        }
        const b = best.?; // count < total rows, so some shard has a row left
        out[count] = .{ .shard = @intCast(b), .hit = shards[b].hits[cursors[b]] };
        cursors[b] += 1;
    }
    return .{ .class = class, .complete = complete, .count = count };
}

/// The exact score of the k-th best merged row when at least k rows are merged, else null: the
/// seed threshold of the next shard's search (search_exact.zig Input.seed :123). `merged` is
/// the output of `merge` (D1 order). k = 0 gives null.
pub fn tauAfter(merged: []const Merged, k: usize) ?Exact {
    if (k == 0 or merged.len < k) return null;
    return merged[k - 1].hit.score;
}
