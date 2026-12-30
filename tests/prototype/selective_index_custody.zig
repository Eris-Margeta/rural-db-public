//! Actual Application equality reads and visible whole-operation admission work.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const secondary = rural.document_index.secondary;
const a = std.testing.allocator;
const Reply = std.json.Parsed(std.json.Value);
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
    .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
        .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 },
};
const definition = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true,\"unique\":true}]}}";
fn send(app: *App, store_id: [16]u8, request_id: u8, head: ?u64, operation: []const u8, arguments: []const u8) !Reply {
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, (try app.database.status()).receipt_epoch }) else try a.dupe(u8, "");
    defer a.free(expected);
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        rural.product_contracts.protocol, std.fmt.bytesToHex(store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{request_id} ** 16, .lower), expected, operation, arguments,
    });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const io = app.database.io;
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn refusalMessage(code: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "Selective custody refusal \"{f}\"", .{std.zig.fmtString(code)});
}
test "refusal diagnostic escapes fixture text" {
    const message = try refusalMessage("bad\n\x1b\"");
    defer a.free(message);
    try std.testing.expect(std.mem.eql(u8, message,
        \\Selective custody refusal "bad\n\x1b\""
    ));
}
fn ok(reply: *const Reply) !void {
    if (!reply.value.object.get("ok").?.bool) {
        const message = try refusalMessage(reply.value.object.get("error").?.object.get("code").?.string);
        defer a.free(message);
        std.debug.print("{s}\n", .{message});
        return error.TestUnexpectedResult;
    }
}
fn command(app: *App, store_id: [16]u8, id: u8, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, store_id, id, head, operation, args);
    defer reply.deinit();
    try ok(&reply);
}
fn literal(app: *App, store_id: [16]u8, request_id: u8, predicates: []const u8, expected_id: ?[]const u8, rank: i64) !void {
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"predicates\":{s}}}", .{predicates});
    defer a.free(args);
    const reply = try send(app, store_id, request_id, null, "query", args);
    defer reply.deinit();
    try ok(&reply);
    const rows = reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, if (expected_id == null) 0 else 1), rows.len);
    if (expected_id) |id| {
        try std.testing.expect(std.mem.eql(u8, id, rows[0].object.get("id").?.string));
        try std.testing.expectEqual(rank, try rural.document_schema.integerValue(rows[0].object.get("body").?.object.get("rank").?));
    }
}

const maintained: rural.documents.MaintainedIndex = .{ .collection = "notes", .generation = 7,
    .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 } };

fn checkReads(app: *App, store_id: [16]u8, count: usize) !void {
    var audit: secondary.AuditWork = .{};
    var lookup: secondary.LookupWork = .{};
    app.index_work = &audit;
    defer app.index_work = null;
    app.index_lookup_work = &lookup;
    defer app.index_lookup_work = null;

    const rank_two = "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]";
    try literal(app, store_id, 200, rank_two, "b", 2);
    // The root holds one schema, one document and one index entry per rank.
    try std.testing.expectEqual(1 + 2 * count, audit.map_visits);
    try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);

    const admitted = audit;
    lookup = .{};
    try literal(app, store_id, 201, rank_two, "b", 2);
    try std.testing.expectEqual(admitted, audit);
    try std.testing.expectEqual(@as(usize, 1), lookup.index_seeks);
    try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);

    try literal(app, store_id, 202, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":9}]", null, 0);
    try std.testing.expectEqual(admitted, audit);
    try literal(app, store_id, 203, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2},{\"field\":\"rank\",\"operator\":\"gt\",\"value\":3}]", null, 0);
    try std.testing.expectEqual(admitted, audit);
}

test "public Application repeated equality reads do not repeat full-root admission" {
    for ([_]usize{ 2, 4 }) |count| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const store_id = original: {
            var db = try Database.open(a, std.testing.io, tmp.dir, "selective", options);
            defer db.close();
            var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
            defer app.deinitLeases();
            try rural.service_profile.bootstrap(&db);
            const store_id = (try db.status()).store_id;
            try command(&app, store_id, 1, 0, "define_schema", definition);
            app.maintained_index = maintained;
            for (0..count) |i| {
                const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"{c}\",\"body\":{{\"rank\":{d}}}}}", .{ @as(u8, @intCast('a' + i)), i + 1 });
                defer a.free(args);
                try command(&app, store_id, @intCast(i + 2), i + 3, "create", args);
            }
            try checkReads(&app, store_id, count);
            break :original store_id;
        };

        var db = try Database.open(a, std.testing.io, tmp.dir, "selective", options);
        defer db.close();
        var app: App = .{ .database = &db, .session_id = .{8} ** 16, .maintained_index = maintained };
        defer app.deinitLeases();
        try checkReads(&app, store_id, count);
    }
}
