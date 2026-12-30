const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;

fn put(engine: *rural.state_engine.Engine, key: []const u8, value: []const u8, nonce: u8) !void {
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
    var prepared = try engine.prepare(.{
        .context = engine.currentContext(),
        .receipt_epoch = engine.receipt_epochs.active,
        .request_id = .{nonce} ** 16,
        .request_hash = rural.state_engine.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}
fn envelope(allocator: std.mem.Allocator, collection: []const u8, id: []const u8, deleted: bool) ![]u8 {
    return rural.document.encode(allocator, .{ .collection = collection, .id = id, .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "s", .deleted = deleted }, .{ .object = .{} });
}

test "internal document pages preserve independently expected >200 membership across newer writes" {
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const oracle = arena.allocator();
    var expected: [205]struct { key: []const u8, encoded: []const u8 } = undefined;
    for (&expected, 0..) |*row, i| {
        const id = try std.fmt.allocPrint(a, "id/{d:0>3}", .{i});
        defer a.free(id);
        // Independent expected escaping and ordering: the production key codec
        // does not derive the expected membership oracle.
        row.* = .{
            .key = try std.fmt.allocPrint(oracle, "document/items%2Fselected/id%2F{d:0>3}", .{i}),
            .encoded = try envelope(oracle, "items/selected", id, i == 101),
        };
        const key = try rural.document.key(a, "items/selected", id);
        defer a.free(key);
        try put(&engine, key, row.encoded, @intCast(i + 1));
    }
    const other = try envelope(a, "other", "extra", false);
    defer a.free(other);
    try put(&engine, "document/other/extra", other, 206);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const extra = try envelope(a, "items/selected", "new", false);
    defer a.free(extra);
    try put(&engine, "document/items%2Fselected/new", extra, 207);
    var after: ?[]u8 = null;
    defer if (after) |key| a.free(key);
    var seen: usize = 0;
    var pages: usize = 0;
    while (true) {
        var page = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items/selected", .after_key = after }, .{});
        defer page.deinit();
        pages += 1;
        for (page.rows.items) |row| {
            try std.testing.expect(seen < expected.len);
            try std.testing.expect(std.mem.eql(u8, expected[seen].key, row.key));
            try std.testing.expect(std.mem.eql(u8, expected[seen].encoded, row.encoded));
            seen += 1;
        }
        if (after) |key| a.free(key);
        after = null;
        if (page.complete) {
            try std.testing.expect(page.continuation == null);
            break;
        }
        try std.testing.expect(page.rows.items.len > 0);
        after = try a.dupe(u8, page.continuation.?);
        if (pages == 1) {
            const changed = try envelope(a, "items/selected", "id/204", true);
            defer a.free(changed);
            try put(&engine, expected[204].key, changed, 208);
        }
        try std.testing.expect(pages < 10);
    }
    try std.testing.expectEqual(@as(usize, 205), seen);
    try std.testing.expect(pages > 1);
}

fn smallFixture() !rural.state_engine.Engine {
    var engine = try rural.state_engine.Engine.init(a, .{});
    errdefer engine.deinit();
    for ([_][]const u8{ "a", "b" }, 0..) |id, i| {
        const key = try rural.document.key(a, "items", id);
        defer a.free(key);
        const bytes = try envelope(a, "items", id, i == 1);
        defer a.free(bytes);
        try put(&engine, key, bytes, @intCast(i + 1));
    }
    return engine;
}
test "document pages exact row and byte boundaries retain next row" {
    var engine = try smallFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const key = "document/items/a";
    const single = key.len + snapshot.get(key).?.len + key.len;
    var first = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{ .max_bytes = single });
    defer first.deinit();
    try std.testing.expectEqual(@as(usize, 1), first.rows.items.len);
    try std.testing.expect(!first.complete);
    try std.testing.expectEqualStrings(key, first.continuation.?);
    var second = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items", .after_key = first.continuation }, .{ .max_rows = 1 });
    defer second.deinit();
    try std.testing.expectEqualStrings("document/items/b", second.rows.items[0].key);
    try std.testing.expect(second.complete);
    try std.testing.expect(second.continuation == null);
    const last_bytes = "document/items/b".len + snapshot.get("document/items/b").?.len;
    var exact = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items", .after_key = key }, .{ .max_bytes = last_bytes });
    defer exact.deinit();
    try std.testing.expect(exact.complete and exact.continuation == null);
    try std.testing.expectEqual(@as(usize, 1), exact.rows.items.len);
    try std.testing.expectError(error.ResponseTooLarge, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{ .max_bytes = single - 1 }));
    var empty = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "empty" }, .{});
    defer empty.deinit();
    try std.testing.expect(empty.complete and empty.rows.items.len == 0);
}
test "document pages validate positions branches and fixed ceilings" {
    var engine = try smallFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const request: rural.query_plan.DocumentPage = .{ .branch_id = 1, .collection = "items" };
    for ([_]rural.query_execute.DocumentPageLimits{ .{ .max_rows = 0 }, .{ .max_rows = 201 }, .{ .max_visited = 0 }, .{ .max_visited = 100001 }, .{ .max_bytes = 65537 } }) |limits| {
        try std.testing.expectError(error.LimitExceeded, rural.query_execute.documentPage(a, &snapshot, request, limits));
    }
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.documentPage(a, &snapshot, request, .{ .max_visited = 1 }));
    for ([_]u64{ 0, 2, 3 }) |branch| try std.testing.expectError(error.InvalidBranch, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = branch, .collection = "items" }, .{}));
    try std.testing.expectError(error.ReservedNamespace, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "_private" }, .{}));
    try std.testing.expectError(error.InvalidDocument, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items", .after_key = "document/other/a" }, .{}));
    try std.testing.expectError(error.InvalidDocument, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items", .after_key = "document/items/a%2f" }, .{}));
    try std.testing.expectError(error.InvalidIdentifier, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items", .after_key = "document/items/a\n\x1b\"" }, .{}));
}
test "document pages refuse malformed entries and envelope key disagreement" {
    for ([_][]const u8{ "document/items/bad%2f", "document/items/wrong" }, 0..) |key, i| {
        var engine = try rural.state_engine.Engine.init(a, .{});
        defer engine.deinit();
        const bytes = try envelope(a, "items", "different", false);
        defer a.free(bytes);
        try put(&engine, key, bytes, 1);
        var snapshot = try engine.snapshot(1);
        defer snapshot.deinit();
        try std.testing.expectError(if (i == 0) error.InvalidDocument else error.DocumentIdentityMismatch, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{}));
    }
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    try put(&engine, "document/items/a", "{}", 1);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.MissingBody, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{}));
}
const Cancel = struct {
    calls: usize = 0,
    fail_at: usize,
    fn check(context: ?*anyopaque) !void {
        const self: *Cancel = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        if (self.calls == self.fail_at) return error.Canceled;
    }
};
fn allocationPage(allocator: std.mem.Allocator, snapshot: *const rural.state_engine.Snapshot) !void {
    var page = try rural.query_execute.documentPage(allocator, snapshot, .{ .branch_id = 1, .collection = "items" }, .{ .max_rows = 1 });
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 1), page.rows.items.len);
}
test "document pages cancel all checkpoints and roll back allocation failures" {
    var engine = try smallFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var probe = Cancel{ .fail_at = std.math.maxInt(usize) };
    var page = try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{ .budget = .{ .context = &probe, .checkpoint = Cancel.check } });
    page.deinit();
    for (1..probe.calls + 1) |fail_at| {
        var cancel = Cancel{ .fail_at = fail_at };
        try std.testing.expectError(error.Canceled, rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{ .budget = .{ .context = &cancel, .checkpoint = Cancel.check } }));
    }
    try std.testing.checkAllAllocationFailures(a, allocationPage, .{&snapshot});
}

test "document page owned buffers survive source snapshot release" {
    var page = page: {
        var engine = try smallFixture();
        defer engine.deinit();
        var snapshot = try engine.snapshot(1);
        defer snapshot.deinit();
        break :page try rural.query_execute.documentPage(a, &snapshot, .{ .branch_id = 1, .collection = "items" }, .{ .max_rows = 1 });
    };
    defer page.deinit();
    try std.testing.expectEqualStrings("document/items/a", page.rows.items[0].key);
    try std.testing.expectEqualStrings("document/items/a", page.continuation.?);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try rural.document.decode(arena.allocator(), page.rows.items[0].encoded);
    try std.testing.expectEqualStrings("a", decoded.header.id);
}
