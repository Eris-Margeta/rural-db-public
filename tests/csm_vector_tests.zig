const std = @import("std");
const vector = @import("rural").vector_search;
const base: vector.Binding = .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 10, .policy_epoch = 7, .space = 1, .generation = 1, .dimension = 2, .metric = .dot };
const candidates = [_]vector.Candidate{ .{ .id = "b", .revision = 1, .coordinates = &.{ 0, 1 } }, .{ .id = "a", .revision = 2, .coordinates = &.{ 1, 0 } } };
test "R05 independent exact dot cosine and squared L2 literal rankings" {
    for ([_]vector.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        var binding = base;binding.metric = metric;const result = try vector.search(binding, binding, &.{ 1, 0 }, &candidates, 2);
        try std.testing.expectEqual(@as(usize, 2), result.evaluated);try std.testing.expectEqual(@as(usize, 2), result.count);try std.testing.expectEqualStrings("a", result.hits[0].id);try std.testing.expectEqual(@as(u64, 2), result.hits[0].revision);
        try std.testing.expectEqual(@as(f64, if (metric == .squared_l2) 0 else 1), result.hits[0].score);try std.testing.expectEqual(@as(f64, if (metric == .squared_l2) 2 else 0), result.hits[1].score);
    }
    try std.testing.expectApproxEqAbs(@as(f64, 0.6), try vector.score(.cosine, &.{ 1, 0 }, &.{ 3, 4 }), 1e-15);
}
test "R05 ties stable IDs exact coverage and top limit" {
    const same = [_]vector.Candidate{ .{ .id = "c", .revision = 1, .coordinates = &.{ 1, 0 } }, .{ .id = "a", .revision = 1, .coordinates = &.{ 1, 0 } }, .{ .id = "b", .revision = 1, .coordinates = &.{ 1, 0 } } };
    const result = try vector.search(base, base, &.{ 1, 0 }, &same, 2);try std.testing.expectEqual(@as(usize, 3), result.evaluated);try std.testing.expectEqualStrings("a", result.hits[0].id);try std.testing.expectEqualStrings("b", result.hits[1].id);
    const empty = try vector.search(base, base, &.{ 1, 0 }, &.{}, 2);try std.testing.expectEqual(@as(usize, 0), empty.count);
}
test "R05 binding mismatch refuses before malformed candidates and no partial success" {
    const malformed = [_]vector.Candidate{.{ .id = "", .revision = 0, .coordinates = &.{} }};
    var changed = base;changed.policy_epoch = 8;try std.testing.expectError(error.PolicyMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.snapshot = 11;try std.testing.expectError(error.SnapshotMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.space = 2;try std.testing.expectError(error.SpaceMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.store_id = .{2} ** 16;try std.testing.expectError(error.StoreMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.incarnation = .{4} ** 16;try std.testing.expectError(error.IncarnationMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.root_digest = .{4} ** 32;try std.testing.expectError(error.RootMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.branch_id = 3;try std.testing.expectError(error.BranchMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.metric = .cosine;try std.testing.expectError(error.MetricMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.dimension = 3;try std.testing.expectError(error.DimensionMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    changed = base;changed.generation = 2;try std.testing.expectError(error.GenerationMismatch, vector.search(base, changed, &.{ 1, 0 }, &malformed, 2));
    try std.testing.expectError(error.DimensionMismatch, vector.search(base, base, &.{1}, &candidates, 2));
    try std.testing.expectError(error.BudgetExceeded, vector.search(base, base, &.{ 1, 0 }, &candidates, 17));
}
test "R05 finite f32 extrema remain finite f64 and invalid or zero norms refuse" {
    const maximum = std.math.floatMax(f32);
    try std.testing.expect(std.math.isFinite(try vector.score(.dot, &.{maximum}, &.{maximum})));
    try std.testing.expect(std.math.isFinite(try vector.score(.squared_l2, &.{maximum}, &.{-maximum})));
    try std.testing.expectError(error.NonFinite, vector.score(.dot, &.{std.math.nan(f32)}, &.{1}));try std.testing.expectError(error.NonFinite, vector.score(.dot, &.{std.math.inf(f32)}, &.{1}));
    try std.testing.expectError(error.ZeroNorm, vector.score(.cosine, &.{ 0, 0 }, &.{ 1, 0 }));try std.testing.expectError(error.ZeroNorm, vector.score(.cosine, &.{ 1, 0 }, &.{ 0, 0 }));
    try std.testing.expectError(error.InvalidCandidate, vector.search(base, base, &.{ 1, 0 }, &.{ candidates[0], candidates[0] }, 2));
}
