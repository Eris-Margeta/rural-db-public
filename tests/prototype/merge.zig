const std = @import("std");
const rural = @import("rural");
const merge = rural.branch_merge;
const L = merge.Limits{};
fn snap(branch_id: u64, head: u64, records: []const merge.Record) merge.Snapshot {
    return .{ .branch_id = branch_id, .head = head, .records = records };
}
test "merge commits disjoint changes and requires an explicit conflict resolution" {
    var plan = try merge.diff(std.testing.allocator, L, snap(1, 4, &.{ .{ .id = "a", .value = "0" }, .{ .id = "b", .value = "0" } }), snap(3, 5, &.{ .{ .id = "a", .value = "source" }, .{ .id = "b", .value = "0" } }), snap(4, 6, &.{ .{ .id = "a", .value = "0" }, .{ .id = "b", .value = "target" } }));
    defer plan.deinit();
    try std.testing.expectEqual(@as(usize, 1), plan.changes.len);
    var result = try merge.resolve(std.testing.allocator, L, &plan, 5, 6, &.{});
    defer result.deinit();
    try std.testing.expectEqualStrings("source", result.records[0].value);
    try std.testing.expectEqualStrings("target", result.records[1].value);
    var conflict = try merge.diff(std.testing.allocator, L, snap(1, 1, &.{.{ .id = "a", .value = "0" }}), snap(3, 2, &.{.{ .id = "a", .value = "left" }}), snap(4, 2, &.{.{ .id = "a", .value = "right" }}));
    defer conflict.deinit();
    try std.testing.expectError(error.UnresolvedConflict, merge.resolve(std.testing.allocator, L, &conflict, 2, 2, &.{}));
    var resolved = try merge.resolve(std.testing.allocator, L, &conflict, 2, 2, &.{.{ .id = "a", .choice = .target }});
    defer resolved.deinit();
    try std.testing.expectEqualStrings("right", resolved.records[0].value);
}
test "merge rejects stale heads and unsorted snapshots" {
    try std.testing.expectError(error.DuplicateRecord, merge.diff(std.testing.allocator, L, snap(1, 1, &.{ .{ .id = "b", .value = "0" }, .{ .id = "a", .value = "0" } }), snap(3, 1, &.{}), snap(4, 1, &.{})));
    var plan = try merge.diff(std.testing.allocator, L, snap(1, 1, &.{}), snap(3, 2, &.{.{ .id = "a", .value = "left" }}), snap(4, 2, &.{}));
    defer plan.deinit();
    try std.testing.expectError(error.StaleHead, merge.resolve(std.testing.allocator, L, &plan, 3, 2, &.{}));
}

test "identical create update and deletion produce no target-visible change" {
    const base = [_]merge.Record{ .{ .id = "deleted", .value = "old" }, .{ .id = "updated", .value = "old" } };
    const same = [_]merge.Record{ .{ .id = "created", .value = "new" }, .{ .id = "updated", .value = "new" } };
    var plan = try merge.diff(std.testing.allocator, L, snap(1, 1, &base), snap(3, 2, &same), snap(4, 3, &same));
    defer plan.deinit();
    try std.testing.expectEqual(@as(usize, 0), plan.changes.len);
    var result = try merge.resolve(std.testing.allocator, L, &plan, 2, 3, &.{});
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.records.len);
    try std.testing.expectEqualStrings("created", result.records[0].id);
    try std.testing.expectEqualStrings("new", result.records[1].value);
}

fn conflictPlan(a: std.mem.Allocator) !merge.Diff {
    return merge.diff(a, L, snap(1, 1, &.{.{ .id = "a", .value = "base" }}), snap(3, 2, &.{ .{ .id = "a", .value = "source" }, .{ .id = "b", .value = "create" } }), snap(4, 3, &.{.{ .id = "a", .value = "target" }}));
}
test "resolution IDs must be unique members of actual conflict set" {
    var plan = try conflictPlan(std.testing.allocator);
    defer plan.deinit();
    for ([_][]const merge.Resolution{
        &.{ .{ .id = "a", .choice = .source }, .{ .id = "unknown", .choice = .target } },
        &.{ .{ .id = "a", .choice = .source }, .{ .id = "b", .choice = .target } },
        &.{ .{ .id = "a", .choice = .source }, .{ .id = "a", .choice = .target } },
    }) |choices| {
        if (merge.resolve(std.testing.allocator, L, &plan, 2, 3, choices)) |value| {
            var unexpected = value;
            unexpected.deinit();
            return error.AcceptedInvalidResolution;
        } else |err| try std.testing.expectEqual(error.InvalidResolution, err);
    }
    try std.testing.expectError(error.UnresolvedConflict, merge.resolve(std.testing.allocator, L, &plan, 2, 3, &.{}));
}
fn allocationExercise(a: std.mem.Allocator) !void {
    var plan = try conflictPlan(a);
    defer plan.deinit();
    var result = try merge.resolve(a, L, &plan, 2, 3, &.{.{ .id = "a", .choice = .source }});
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.records.len);
    try std.testing.expectEqualStrings("source", result.records[0].value);
    try std.testing.expectEqualStrings("create", result.records[1].value);
}
test "complete choices own result and roll back every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationExercise, .{});
}

test "missing later conflict releases already copied output" {
    var plan = try merge.diff(std.testing.allocator, L, snap(1, 1, &.{.{ .id = "z", .value = "base" }}), snap(3, 2, &.{ .{ .id = "a", .value = "created" }, .{ .id = "z", .value = "source" } }), snap(4, 3, &.{.{ .id = "z", .value = "target" }}));
    defer plan.deinit();
    try std.testing.expectError(error.UnresolvedConflict, merge.resolve(std.testing.allocator, L, &plan, 2, 3, &.{}));
    for ([_]merge.Choice{ .base, .source, .target, .delete }) |choice| {
        var result = try merge.resolve(std.testing.allocator, L, &plan, 2, 3, &.{.{ .id = "z", .choice = choice }});
        defer result.deinit();
        try std.testing.expectEqualStrings("created", result.records[0].value);
        if (choice == .delete) try std.testing.expectEqual(@as(usize, 1), result.records.len) else {
            const expected = switch (choice) {
                .base => "base",
                .source => "source",
                .target => "target",
                .delete => unreachable,
            };
            try std.testing.expectEqualStrings(expected, result.records[1].value);
        }
    }
}
