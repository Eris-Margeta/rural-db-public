const std = @import("std");
const rural = @import("rural");
const ui = rural.visual_sky;
const client = rural.client_sky;
fn catalog(a: std.mem.Allocator) !client.CatalogSnapshot {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    var config: rural.sky_catalog.Catalog = .{};
    try config.sources.add(.{ .source_id = try arena.allocator().dupe(u8, "one"), .island_id = "north" });
    try config.sources.add(.{ .source_id = "missing", .island_id = "north" });
    try config.sources.add(.{ .source_id = "other", .island_id = "south" });
    try config.metrics.add(.{ .id = "metric", .version = 1, .source_metric = "hits", .aggregation = .count });
    try config.metrics.add(.{ .id = "metric", .version = 2, .source_metric = "hits", .aggregation = .count });
    return .{ .arena = arena, .config = config, .control_head = 9, .stamp = .{ .store_id = .{1} ** 16, .branch_id = 2, .snapshot = 9, .schema_version = 1, .metric_version = 0, .authority_epoch = 9, .coverage_position = 9 } };
}
fn lifecycle(a: std.mem.Allocator) !void {
    var panel: ui.Panel = .{};
    defer panel.deinit();
    panel.open();
    const first = panel.generation;
    try std.testing.expect(panel.accepts(first));
    panel.acceptCatalog(try catalog(a));
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const query = try panel.query(arena.allocator(), 3600001);
    try std.testing.expectEqual(@as(i64, 1), query.start_ms);
    try std.testing.expectEqual(@as(i64, 3600001), query.end_ms);
    try std.testing.expectEqual(@as(usize, 2), query.required_sources.len);
    try std.testing.expectEqualStrings("north", query.island_id);
    panel.cycle(1);
    try std.testing.expect(!panel.accepts(first));
    try std.testing.expect(panel.dirty);
    try std.testing.expectEqual(@as(u32, 2), (try panel.query(arena.allocator(), 3600001)).metric_version);
    panel.close();
    try std.testing.expect(!panel.accepts(panel.generation));
    panel.open();
    panel.last_success = 1;
    panel.historical = false;
    panel.tick(ui.refresh_ns);
    try std.testing.expect(!panel.historical);
    panel.tick(ui.refresh_ns + 1);
    try std.testing.expect(panel.historical);
    panel.day = true;
    try std.testing.expectEqual(@as(i64, 1), (try panel.query(arena.allocator(), 86400001)).start_ms);
    try std.testing.expectError(error.Overflow, panel.query(arena.allocator(), std.math.minInt(i64)));
}
test "Sky selection generation rolling expiry and coverage population" {
    try lifecycle(std.testing.allocator);
}
test "Sky panel allocation cleanup" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, lifecycle, .{});
}
test "first native store pins both readers without late repinning" {
    var expected: ?[16]u8 = null;
    try ui.pinStore(&expected, .{1} ** 16);
    try ui.pinStore(&expected, .{1} ** 16);
    try std.testing.expectError(error.StoreIdentityMismatch, ui.pinStore(&expected, .{2} ** 16));
    try std.testing.expectEqual([_]u8{1} ** 16, expected.?);
}

test "captured labels remain owned across selection changes and wrong island is rejected" {
    const a = std.testing.allocator;
    var panel: ui.Panel = .{};
    defer panel.deinit();
    panel.open();
    panel.acceptCatalog(try catalog(a));
    var arena = std.heap.ArenaAllocator.init(a);
    const query = try panel.query(arena.allocator(), 3600001);
    var snapshot: client.Snapshot = .{ .arena = arena, .query = query, .stamp = .{ .store_id = .{1} ** 16, .branch_id = 1, .snapshot = 10, .schema_version = 1, .metric_version = 1, .authority_epoch = 9, .coverage_position = 10 }, .summary = .{ .value = 9007199254740993, .definition = panel.catalog.?.config.metrics.entries[0], .coverage = .{ .expected_sources = 2, .covered_sources = 1, .processed_position = 10 }, .main_head = 10, .control_head = 9, .observed_sequence = 10, .processed_position = 10 } };
    snapshot.query.island_id = "south";
    try std.testing.expectError(error.SelectionMismatch, panel.acceptSnapshot(snapshot, 1));
    snapshot.query.island_id = "north";
    try panel.acceptSnapshot(snapshot, 1);
    panel.cycle(1);
    try std.testing.expectEqual(@as(u32, 1), panel.snapshot.?.query.metric_version);
    try std.testing.expectEqualStrings("north", panel.snapshot.?.query.island_id);
    try std.testing.expectEqual(@as(i64, 9007199254740993), panel.snapshot.?.summary.value);
    try std.testing.expect(panel.historical);
}

test "Sky labels escape controls and clearly mark UTF8 safe truncation" {
    var storage: [1024]u8 = undefined;
    const short = try ui.label(&storage, "a\x00\n", 80);
    try std.testing.expectEqualStrings("\"a\\u0000\\n\"", short);
    const truncated = try ui.label(&storage, "ČžČžČžČž", 4);
    try std.testing.expect(std.unicode.utf8ValidateSlice(truncated));
    try std.testing.expect(std.mem.endsWith(u8, truncated, "... [truncated]"));
}
