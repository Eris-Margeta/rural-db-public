const std = @import("std");
const rural = @import("rural");
const contracts = rural.product_contracts;

fn packet() contracts.ViewPacket {
    return .{
        .stamp = .{ .store_id = .{7} ** 16, .branch_id = 3, .snapshot = 9, .schema_version = 1, .metric_version = 1, .authority_epoch = 2, .coverage_position = 8 },
        .generation = 4,
        .selected_id = "task-1",
        .records = &.{
            "{\"id\":\"task-1\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":4,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"title\":\"Čisti pod\",\"units\":\"minutes\"},\"deleted\":false}",
            "{\"id\":\"note-2\",\"collection\":\"notes\",\"schema_id\":\"note\",\"schema_version\":1,\"revision\":2,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"text\":\"Čarolija živi\"},\"deleted\":false}",
        },
        .diagnostics = &.{},
    };
}

test "3d and structured lenses retain packet record identity revision and stamp" {
    const view = packet();
    var two_d = try rural.visual_render2d.build(std.testing.allocator, view, 1200, 800);
    defer two_d.deinit(std.testing.allocator);
    var three_d = try rural.visual_lens3d.build(std.testing.allocator, view);
    defer three_d.deinit(std.testing.allocator);
    var record = try rural.visual_record_lens.build(std.testing.allocator, view);
    defer record.deinit(std.testing.allocator);

    try std.testing.expectEqual(view.stamp.snapshot, three_d.stamp.snapshot);
    try std.testing.expectEqual(view.stamp.snapshot, record.stamp.snapshot);
    try std.testing.expectEqualStrings(two_d.cards[0].id, three_d.nodes[0].id);
    try std.testing.expectEqualStrings(two_d.cards[0].id, record.selected().?.id);
    try std.testing.expectEqual(@as(u64, 4), three_d.nodes[0].revision);
    try std.testing.expectEqual(@as(u64, 4), record.selected().?.revision);
    try std.testing.expect(three_d.nodes[0].selected);
}

test "3d picking and record keyboard fallback select only packet records" {
    var three_d = try rural.visual_lens3d.build(std.testing.allocator, packet());
    defer three_d.deinit(std.testing.allocator);
    const initial = three_d.nodes[0].center;
    const scale = 110 / three_d.camera.distance;
    const x = 500 + (initial.x * @cos(three_d.camera.yaw) - initial.z * @sin(three_d.camera.yaw)) * scale;
    const y = 400 + (initial.x * @sin(three_d.camera.yaw) + initial.z * @cos(three_d.camera.yaw)) * scale;
    try std.testing.expectEqualStrings("task-1", rural.visual_lens3d.pick(&three_d, x, y, 1000, 800).?);
    try std.testing.expect(rural.visual_lens3d.pick(&three_d, 0, 0, 1000, 800) == null);
    var record = try rural.visual_record_lens.build(std.testing.allocator, packet());
    defer record.deinit(std.testing.allocator);
    record.moveSelection(true);
    try std.testing.expectEqualStrings("note-2", record.selected().?.id);
    record.moveSelection(false);
    try std.testing.expectEqualStrings("task-1", record.selected().?.id);
}

test "empty and stale packets clear a deleted selection across lenses" {
    var selected_view = packet();
    var selected = try rural.visual_record_lens.build(std.testing.allocator, selected_view);
    defer selected.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("task-1", selected.selected().?.id);

    selected_view.records = &.{packet().records[1]};
    selected_view.stamp.snapshot = 10;
    var after_delete = try rural.visual_record_lens.build(std.testing.allocator, selected_view);
    defer after_delete.deinit(std.testing.allocator);
    try std.testing.expect(after_delete.selected() == null);
    var two_d = try rural.visual_render2d.build(std.testing.allocator, selected_view, 1024, 768);
    defer two_d.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), two_d.cards.len);
    try std.testing.expect(!two_d.cards[0].selected);
    var three_d = try rural.visual_lens3d.build(std.testing.allocator, selected_view);
    defer three_d.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), three_d.nodes.len);
    try std.testing.expect(!three_d.nodes[0].selected);

    selected_view.records = &.{};
    var empty = try rural.visual_record_lens.build(std.testing.allocator, selected_view);
    defer empty.deinit(std.testing.allocator);
    try std.testing.expect(empty.selected() == null);
    empty.moveSelection(true);
    try std.testing.expect(empty.selected() == null);
}

test "3d work is bounded and camera pan leaves record identity unchanged" {
    const template = "{{\"id\":\"node-{d}\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":2,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{{\"title\":\"x\"}},\"deleted\":false}}";
    const n = rural.visual_lens3d.max_visible_nodes + 1;
    const records = try std.testing.allocator.alloc([]const u8, n);
    defer {
        for (records) |item| std.testing.allocator.free(item);
        std.testing.allocator.free(records);
    }
    for (records, 0..) |*item, index| item.* = try std.fmt.allocPrint(std.testing.allocator, template, .{index});
    const view: contracts.ViewPacket = .{ .stamp = .{ .store_id = .{1} ** 16, .branch_id = 1, .snapshot = 2, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 }, .generation = 1, .selected_id = "node-256", .records = records, .diagnostics = &.{} };
    var model = try rural.visual_lens3d.build(std.testing.allocator, view);
    defer model.deinit(std.testing.allocator);
    try std.testing.expectEqual(rural.visual_lens3d.max_visible_nodes, model.nodes.len);
    try std.testing.expectEqualStrings("node-256", model.nodes[model.nodes.len - 1].id);
    try std.testing.expect(model.nodes[model.nodes.len - 1].selected);
    model.camera.pan(3, 2, -1);
    try std.testing.expectEqual(@as(f32, 3), model.camera.focus.x);
    try std.testing.expectEqualStrings("node-0", model.nodes[0].id);
}
