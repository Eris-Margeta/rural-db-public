const std = @import("std");
const rural = @import("rural");
const branches = rural.visual_branches;
const catalog = rural.branch_catalog;
const merge = rural.branch_merge;
test "lineage view retains a selected descendant after parent deletion and exposes conflicts" {
    const entries = [_]catalog.Entry{ .{ .id = 1, .parent_id = 0, .base_head = 0, .name = "main", .depth = 0 }, .{ .id = 3, .parent_id = 1, .base_head = 7, .name = "parent", .depth = 1, .deleted = true }, .{ .id = 4, .parent_id = 3, .base_head = 9, .name = "child", .depth = 2 } };
    var conflict_id = [_]u8{ 'r', 'e', 'c', 'o', 'r', 'd', '-', 'a' };
    const changes = [_]merge.Change{.{ .conflict = .{ .id = &conflict_id } }};
    var model = try branches.build(std.testing.allocator, &entries, 4, &changes);
    defer model.deinit();
    try std.testing.expect(model.nodes[1].deleted);
    try std.testing.expect(model.nodes[2].selected);
    try std.testing.expectEqual(@as(u64, 3), model.nodes[2].parent_id);
    try std.testing.expectEqualStrings("record-a", model.conflicts[0].id);
}

test "native branch intentions reject protected targets and preserve source until explicit switch" {
    var panel: branches.Panel = .{ .active = 3 };
    defer panel.deinit();
    panel.open();
    const generation = panel.generation;
    try std.testing.expect(panel.accepts(generation));
    try std.testing.expectEqual(@as(u64, 4), try branches.Panel.target("4", 3));
    for ([_][]const u8{ "", "1", "2", "3", "04", "-4", "4x", "18446744073709551616" }) |text|
        try std.testing.expectError(error.InvalidBranch, branches.Panel.target(text, 3));
    try std.testing.expect(!panel.canMutate(1, true, false));
    try std.testing.expect(!panel.canMutate(3, true, true));
    try std.testing.expect(panel.canMutate(3, true, false));
    try std.testing.expectError(error.PendingCommand, panel.choose(true));
    panel.close();
    try std.testing.expect(!panel.accepts(generation));
    try std.testing.expectEqual(@as(u64, 3), panel.active);
}

test "native switch distinguishes highlighted deleted ancestor from surviving child" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    const entries = try arena.allocator().alloc(branches.client.Entry, 3);
    entries[0] = .{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 7, .deleted = false, .record_count = 1 };
    entries[1] = .{ .id = 3, .parent_id = 1, .base_head = 7, .created_sequence = 8, .head = 10, .deleted = true, .record_count = 1 };
    entries[2] = .{ .id = 4, .parent_id = 3, .base_head = 9, .created_sequence = 10, .head = 10, .deleted = false, .record_count = 1 };
    var panel: branches.Panel = .{};
    defer panel.deinit();
    panel.accept(.{ .arena = arena, .entries = entries, .observed_sequence = 10, .stamp = .{ .store_id = @splat(0), .branch_id = 1, .snapshot = 7, .schema_version = 1, .metric_version = 0, .authority_epoch = 1, .coverage_position = 10 } });
    panel.open();
    panel.selected = 1;
    try std.testing.expectError(error.DeletedBranch, panel.choose(false));
    try std.testing.expectEqual(@as(u64, 1), panel.active);
    panel.active = 3;
    try std.testing.expect(panel.activeDeleted());
    try std.testing.expect(!panel.canMutate(3, true, false));
    panel.selected = 0;
    try std.testing.expectEqual(@as(u64, 1), try panel.choose(false));
    try std.testing.expect(!panel.activeDeleted());
    panel.open();
    panel.selected = 2;
    try std.testing.expectEqual(@as(u64, 4), try panel.choose(false));
    try std.testing.expect(!panel.visible);
}

test "verified original drop returns main while fork keeps its recovered source" {
    try std.testing.expectEqual(@as(u64, 1), branches.afterReceipt(7, 3, 7, 7));
    try std.testing.expectEqual(@as(u64, 7), branches.afterReceipt(7, 3, 7, 8));
    try std.testing.expectEqual(@as(u64, 7), branches.afterReceipt(7, 2, 7, 7));
}
