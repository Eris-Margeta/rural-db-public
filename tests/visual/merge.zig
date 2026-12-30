const std = @import("std");
const rural = @import("rural");
const ui = rural.visual_merge;
const q: ui.client.Query = .{ .source_branch_id = 3, .source_head = 8, .target_branch_id = 1, .target_head = 7, .collection = "items" };
const g: ui.Guard = .{ .store = @as([16]u8, @splat(1)), .source = 3, .source_head = 8, .target = 1, .target_head = 7, .collection = "items", .blocked = false, .source_deleted = false, .target_deleted = false };
fn fixture(a: std.mem.Allocator) !ui.client.Snapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const changes = try arena.allocator().alloc(ui.client.Change, 2);
    changes[0] = .{ .id = try arena.allocator().dupe(u8, "a"), .kind = .update, .base_body = .null, .source_body = .null, .target_body = .null };
    changes[1] = .{ .id = try arena.allocator().dupe(u8, "b"), .kind = .conflict, .base_body = .null, .source_body = .null, .target_body = .null };
    return .{ .arena = arena, .stamp = .{ .store_id = @splat(1), .branch_id = 1, .snapshot = 7, .schema_version = 1, .metric_version = 0, .authority_epoch = 2, .coverage_position = 8 }, .query = q, .base_head = 5, .plan_hash = @splat(2), .changes = changes };
}
fn exercise(a: std.mem.Allocator) !void {
    var panel: ui.Panel = .{};
    defer panel.deinit();
    try panel.begin(q);
    var value = try fixture(a);
    var transferred = false;
    defer if (!transferred) value.deinit();
    try panel.accept(panel.generation, value);
    transferred = true;
    try std.testing.expect(!panel.ready(g));
    try std.testing.expectError(error.MergeNotReady, panel.confirm(g));
    try std.testing.expect(panel.mode == .compare);
    try std.testing.expectError(error.NotConflict, panel.choose(.base));
    panel.selected = 1;
    try panel.choose(.source);
    try std.testing.expect(panel.ready(g));
    var choices: [128]ui.mutation.MergeResolution = undefined;
    const decisions = try panel.resolutions(&choices);
    try std.testing.expectEqual(@as(usize, 1), decisions.len);
    try std.testing.expectEqualStrings("b", decisions[0].id);
    try panel.confirm(g);
    try std.testing.expect(panel.mode == .confirm);
    var stale = g;
    stale.target_deleted = true;
    try std.testing.expect(!panel.ready(stale));
    stale = g;
    stale.source_deleted = true;
    try std.testing.expect(!panel.ready(stale));
    stale = g;
    stale.store = @as([16]u8, @splat(9));
    try std.testing.expect(!panel.ready(stale));
    stale = g;
    stale.source = 5;
    try std.testing.expect(!panel.ready(stale));
    stale = g;
    stale.blocked = true;
    try std.testing.expect(!panel.ready(stale));
    stale = g;
    stale.source_head += 1;
    try std.testing.expect(!panel.ready(stale));
    stale = g;
    stale.target_head += 1;
    try std.testing.expect(!panel.ready(stale));
    try std.testing.expectEqual(@as(u64, 1), panel.snapshot.?.stamp.branch_id);
    panel.invalidate();
    try std.testing.expect(!panel.ready(g));
    try std.testing.expect(panel.choices[1] == null);
}
test "merge UI explicit conflict set target stamp and postpoll guards" {
    try exercise(std.testing.allocator);
}
test "merge UI ownership allocation rollback" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exercise, .{});
}
test "merge UI closes pending comparison and owns copied query selection" {
    var panel: ui.Panel = .{};
    defer panel.deinit();
    var collection = [_]u8{ 'i', 't', 'e', 'm', 's' };
    var query = q;
    query.collection = &collection;
    try panel.begin(query);
    collection[0] = 'X';
    try std.testing.expectEqualStrings("items", panel.query().collection);
    const generation = panel.generation;
    panel.close();
    try std.testing.expect(!panel.accepts(generation));
    var value = try fixture(std.testing.allocator);
    defer value.deinit();
    try std.testing.expectError(error.StaleComparison, panel.accept(generation, value));
    try panel.begin(q);
    try std.testing.expect(panel.generation != generation);
}

test "compare target selection allows deleted intermediary but refuses cousin and deleted source" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const Branch = rural.client_branches.Entry;
    var entries = [_]Branch{
        .{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 7, .deleted = false, .record_count = 1 },
        .{ .id = 3, .parent_id = 1, .base_head = 5, .created_sequence = 6, .head = 9, .deleted = true, .record_count = 0 },
        .{ .id = 4, .parent_id = 3, .base_head = 7, .created_sequence = 8, .head = 8, .deleted = false, .record_count = 1 },
        .{ .id = 5, .parent_id = 1, .base_head = 5, .created_sequence = 9, .head = 9, .deleted = false, .record_count = 1 },
    };
    const stamp: rural.product_contracts.ViewStamp = .{ .store_id = @splat(1), .branch_id = 4, .snapshot = 8, .schema_version = 1, .metric_version = 0, .authority_epoch = 2, .coverage_position = 9 };
    const inventory: rural.client_branches.Snapshot = .{ .arena = arena, .stamp = stamp, .entries = &entries, .observed_sequence = 9 };
    const query = try ui.queryFor(stamp, "items", &inventory, 0);
    try std.testing.expectEqual(@as(u64, 4), query.source_branch_id);
    try std.testing.expectEqual(@as(u64, 1), query.target_branch_id);
    try std.testing.expectError(error.InvalidMerge, ui.queryFor(stamp, "items", &inventory, 3));
    entries[2].deleted = true;
    try std.testing.expectError(error.InvalidMerge, ui.queryFor(stamp, "items", &inventory, 0));
}
