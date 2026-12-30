const std = @import("std");
const rural = @import("rural");
const contracts = rural.product_contracts;

test "lens2d renders packet records and preserves selected identity" {
    const record = "{\"id\":\"task-1\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":4,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"title\":\"Čisti pod\",\"done\":false},\"deleted\":false}";
    const packet: contracts.ViewPacket = .{ .stamp = .{ .store_id = .{1} ** 16, .branch_id = 3, .snapshot = 9, .schema_version = 1, .metric_version = 1, .authority_epoch = 2, .coverage_position = 8 }, .generation = 4, .selected_id = "task-1", .records = &.{record}, .diagnostics = &.{} };
    var model = try rural.visual_render2d.build(std.testing.allocator, packet, 1200, 800); defer model.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), model.cards.len);
    try std.testing.expect(model.cards[0].selected);
    try std.testing.expect(std.mem.indexOf(u8, model.receipt, "branch 3") != null);
    const card = model.cards[0].bounds;
    try std.testing.expectEqualStrings("task-1", rural.visual_render2d.hitTest(&model, card.x + 1, card.y + 1).?);
    var inspected = try rural.visual_inspector.inspect(std.testing.allocator, record); defer inspected.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("tasks", inspected.collection);
    try std.testing.expectEqual(@as(usize, 2), inspected.values.len);
}

test "constrained geometry stays positive and resize keeps selection by ID" {
    const record = "{\"id\":\"task-1\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":4,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"title\":\"x\"},\"deleted\":false}";
    const view: contracts.ViewPacket = .{ .stamp = .{ .store_id = .{1} ** 16, .branch_id = 1, .snapshot = 2, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 }, .generation = 1, .selected_id = "task-1", .records = &.{record}, .diagnostics = &.{} };
    var compact = try rural.visual_render2d.build(std.testing.allocator, view, 320, 100);
    defer compact.deinit(std.testing.allocator);
    const layout = compact.layout;
    try std.testing.expect(layout.islands.width > 0 and layout.floor.width > 0 and layout.inspector.width > 0);
    try std.testing.expect(layout.floor.x + layout.floor.width <= layout.inspector.x);
    try std.testing.expect(layout.receipt.y >= layout.floor.y + layout.floor.height);
    var resized = try rural.visual_render2d.build(std.testing.allocator, view, 1440, 900);
    defer resized.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("task-1", resized.cards[0].id);
    try std.testing.expect(resized.cards[0].selected);
}

test "selected record remains visible beyond bounded card slice" {
    const record_template = "{{\"id\":\"record-{d}\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{{\"title\":\"x\"}},\"deleted\":false}}";
    const n = rural.visual_render2d.max_visible_cards + 1;
    const records = try std.testing.allocator.alloc([]const u8, n);
    defer {
        for (records) |item| std.testing.allocator.free(item);
        std.testing.allocator.free(records);
    }
    for (records, 0..) |*item, index| item.* = try std.fmt.allocPrint(std.testing.allocator, record_template, .{index});
    const view: contracts.ViewPacket = .{ .stamp = .{ .store_id = .{1} ** 16, .branch_id = 1, .snapshot = 2, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 }, .generation = 1, .selected_id = "record-96", .records = records, .diagnostics = &.{} };
    var model = try rural.visual_render2d.build(std.testing.allocator, view, 1440, 900);
    defer model.deinit(std.testing.allocator);
    try std.testing.expect(model.cards.len <= rural.visual_render2d.max_visible_cards);
    try std.testing.expectEqualStrings("record-96", model.cards[model.cards.len - 1].id);
    try std.testing.expect(model.cards[model.cards.len - 1].selected);
}
