const std = @import("std");
const rural = @import("rural");
const Fixture = struct {
    format: []const u8,
    rows: []const struct { id: []const u8, body: std.json.Value },
    ascending: []const []const u8,
    descending: []const []const u8,
};

fn insert(engine: *rural.state_engine.Engine, id: []const u8, body: std.json.Value, request: u8) !void {
    const a = std.testing.allocator;
    const key = try rural.document.key(a, "items", id);
    defer a.free(key);
    const value = try rural.document.encode(a, .{ .id = id, .collection = "items", .schema_id = "item", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "items" }, body);
    defer a.free(value);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{request} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

test "PF00 golden scalar order and descending ID ties are stable" {
    const a = std.testing.allocator;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "tests/fixtures/performance/v1/contracts.json", a, .limited(8192));
    defer a.free(bytes);
    const fixture = try std.json.parseFromSlice(Fixture, a, bytes, .{});
    defer fixture.deinit();
    try std.testing.expectEqualStrings("rural-performance-fixture/1", fixture.value.format);
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    for (fixture.value.rows, 1..) |row, i| try insert(&engine, row.id, row.body, @intCast(i));
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    for ([_]bool{ false, true }) |descending| {
        var rows = try rural.query_execute.run(a, &snapshot, .{ .branch_id = 1, .collection = "items", .sort = .{ .field = "rank", .descending = descending }, .limit = 6 }, .{});
        defer rural.query_execute.deinitResults(a, &rows);
        const expected = if (descending) fixture.value.descending else fixture.value.ascending;
        try std.testing.expectEqual(expected.len, rows.items.len);
        for (expected, rows.items) |id, row| try std.testing.expectEqualStrings(id, row.id);
    }
}

test "PF00 a non-winning unsupported sort value remains an error" {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var body = std.json.ObjectMap{};
    defer body.deinit(std.testing.allocator);
    try body.put(std.testing.allocator, "rank", .{ .integer = 1 });
    try insert(&engine, "a", .{ .object = body }, 1);
    try body.put(std.testing.allocator, "rank", .{ .object = .{} });
    try insert(&engine, "z", .{ .object = body }, 2);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.UnsupportedSortValue, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .sort = .{ .field = "rank" }, .limit = 1 }, .{}));
}
