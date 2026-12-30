//! Exhaustive authorized-slice component. Caller owns authority/publication/source custody.
const std = @import("std");
const numeric = @import("../model/canonical_value.zig");
pub const Metric = enum { dot, cosine, squared_l2 };
pub const Binding = struct { store_id: [16]u8, incarnation: [16]u8, root_digest: [32]u8, branch_id: u64, snapshot: u64, policy_epoch: u64, space: u64, generation: u64, dimension: usize, metric: Metric, codec_version: u32 = numeric.exact_f32_codec_version };
pub const Candidate = struct { id: []const u8, revision: u64, coordinates: []const f32 };
pub const Hit = struct { id: []const u8, revision: u64, score: f64 };
pub const Result = struct { count: usize = 0, hits: [16]Hit = undefined, evaluated: usize = 0, binding: Binding };
pub const Error = error{ InvalidBinding, StoreMismatch, IncarnationMismatch, RootMismatch, BranchMismatch, SnapshotMismatch, PolicyMismatch, SpaceMismatch, GenerationMismatch, MetricMismatch, DimensionMismatch, CodecMismatch, UnsupportedCodec, NonFinite, ZeroNorm, BudgetExceeded, InvalidCandidate };
fn validateBinding(requested: Binding, current: Binding) Error!void {
    if (std.mem.allEqual(u8, &requested.store_id, 0) or std.mem.allEqual(u8, &requested.incarnation, 0) or std.mem.allEqual(u8, &requested.root_digest, 0) or requested.branch_id == 0 or requested.policy_epoch == 0 or requested.space == 0 or requested.generation == 0) return error.InvalidBinding;
    if (!std.mem.eql(u8, &requested.store_id, &current.store_id)) return error.StoreMismatch;
    if (!std.mem.eql(u8, &requested.incarnation, &current.incarnation)) return error.IncarnationMismatch;
    if (!std.mem.eql(u8, &requested.root_digest, &current.root_digest)) return error.RootMismatch;
    if (requested.branch_id != current.branch_id) return error.BranchMismatch;
    if (requested.snapshot != current.snapshot) return error.SnapshotMismatch;
    if (requested.policy_epoch != current.policy_epoch) return error.PolicyMismatch;
    if (requested.space != current.space) return error.SpaceMismatch;
    if (requested.generation != current.generation) return error.GenerationMismatch;
    if (requested.metric != current.metric) return error.MetricMismatch;
    if (requested.codec_version != current.codec_version) return error.CodecMismatch;
    if (requested.codec_version != numeric.exact_f32_codec_version) return error.UnsupportedCodec;
    if (requested.dimension != current.dimension or requested.dimension == 0 or requested.dimension > 256) return error.DimensionMismatch;
}
/// Stored f32, strict fixed-order f64 arithmetic. No FMA/reassociation or hidden normalization.
pub fn score(metric: Metric, query: []const f32, vector: []const f32) Error!f64 {
    @setFloatMode(.strict);
    if (query.len == 0 or query.len > 256 or query.len != vector.len) return error.DimensionMismatch;
    var dot: f64 = 0;
    var squared: f64 = 0;
    var qnorm: f64 = 0;
    var vnorm: f64 = 0;
    for (query, vector) |qf, vf| {
        if (!std.math.isFinite(qf) or !std.math.isFinite(vf)) return error.NonFinite;
        const q: f64 = qf;
        const v: f64 = vf;
        switch (metric) {
            .dot => {
                const product = q * v;
                dot = dot + product;
            },
            .squared_l2 => {
                const delta = q - v;
                const product = delta * delta;
                squared = squared + product;
            },
            .cosine => {
                const product = q * v;
                dot = dot + product;
                const qp = q * q;
                qnorm = qnorm + qp;
                const vp = v * v;
                vnorm = vnorm + vp;
            },
        }
    }
    const result = switch (metric) {
        .dot => dot,
        .squared_l2 => squared,
        .cosine => blk: {
            if (qnorm == 0 or vnorm == 0) return error.ZeroNorm;
            break :blk dot / (@sqrt(qnorm) * @sqrt(vnorm));
        },
    };
    if (!std.math.isFinite(result)) return error.NonFinite;
    return result;
}
fn before(metric: Metric, a: Hit, b: Hit) bool {
    if (a.score == b.score) return std.mem.lessThan(u8, a.id, b.id);
    return if (metric == .squared_l2) a.score < b.score else a.score > b.score;
}
/// Fully covers at most64 caller-authorized live candidates. IDs/hits borrow caller bytes.
/// Wrong binding refuses before candidate inspection. Failure returns no partial Result.
pub fn search(requested: Binding, current: Binding, query: []const f32, candidates: []const Candidate, limit: usize) Error!Result {
    try validateBinding(requested, current);
    if (query.len != requested.dimension) return error.DimensionMismatch;
    if (candidates.len > 64 or limit == 0 or limit > 16) return error.BudgetExceeded;
    for (query) |q| if (!std.math.isFinite(q)) return error.NonFinite;
    if (requested.metric == .cosine) {
        _ = try score(.cosine, query, query);
    }
    var result: Result = .{ .binding = requested };
    for (candidates, 0..) |candidate, i| {
        if (candidate.id.len == 0 or candidate.id.len > 160 or candidate.revision == 0 or !std.unicode.utf8ValidateSlice(candidate.id)) return error.InvalidCandidate;
        for (candidates[0..i]) |previous| if (std.mem.eql(u8, previous.id, candidate.id)) return error.InvalidCandidate;
        if (candidate.coordinates.len != requested.dimension) return error.DimensionMismatch;
        const hit: Hit = .{ .id = candidate.id, .revision = candidate.revision, .score = try score(requested.metric, query, candidate.coordinates) };
        result.evaluated += 1;
        var position: usize = 0;
        while (position < result.count and !before(requested.metric, hit, result.hits[position])) : (position += 1) {}
        if (position == limit) continue;
        const next_count = @min(result.count + 1, limit);
        var dest = next_count - 1;
        while (dest > position) : (dest -= 1) result.hits[dest] = result.hits[dest - 1];
        result.hits[position] = hit;
        result.count = next_count;
    }
    return result;
}
