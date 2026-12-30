const std = @import("std");
const rural = @import("rural");
const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 } };
const Database = rural.database.Database;
const Mutation = rural.state_engine.Mutation;
const marker: Mutation = .{ .put = .{ .key = "control/profile", .value = "rural.service-profile/2" } };

fn expectUpdateRefused(db: *Database, expected_code: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const status = try db.status();
    var app: rural.service_application.Application = .{ .database = db, .session_id = .{1} ** 16 };
    const id = "08080808080808080808080808080808";
    const body = try std.json.Stringify.valueAlloc(a, .{
        .protocol = rural.client.protocol,
        .store_id = &std.fmt.bytesToHex(status.store_id, .lower),
        .session_id = &std.fmt.bytesToHex(app.session_id, .lower),
        .receipt_epoch = try std.fmt.allocPrint(a, "{d}", .{status.receipt_epoch}),
        .request_id = id,
        .branch_id = "2",
        .expected_head = "3",
        .operation = "register_source",
        .arguments = .{ .source_id = "new", .island_id = "i" },
    }, .{});
    const io = std.testing.io;
    const response = try rural.service_application.Application.dispatch(&app, .{
        .allocator = a,
        .io = io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .command,
        .principal_id = "owner",
        .can_write = true,
    });
    var reply = try rural.client.decode(a, response.body, id);
    defer reply.deinit();
    try std.testing.expect(std.mem.eql(u8, expected_code, reply.errorCode() orelse return error.ExpectedUpdateRefusal));
}

fn expectProfileRefused(id: u8, mutations: []const Mutation, bootstrap_error: anyerror, update_code: ?[]const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = mutations } };
        const status = try db.status();
        _ = try db.transact(status.store_id, .{
            .receipt_epoch = status.receipt_epoch,
            .context = status.context,
            .request_id = .{id} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(command),
            .command = command,
        });
        try std.testing.expectError(bootstrap_error, rural.service_profile.bootstrap(&db));
        if (update_code) |code| try expectUpdateRefused(&db, code);
    }

    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    const status = try db.status();
    try std.testing.expectEqual(3, status.sequence);
    var control = try db.snapshot(2, status.context);
    defer control.deinit();
    try std.testing.expectEqual(mutations.len, control.count());
    for (mutations) |mutation| {
        const entry = switch (mutation) {
            .put, .create => |entry| entry,
            .delete => unreachable,
        };
        try std.testing.expect(std.mem.eql(u8, entry.value, control.get(entry.key) orelse return error.MissingProfileRecord));
    }
}

test "profile2 marker alone does not qualify as configured profile" {
    try expectProfileRefused(7, &.{marker}, error.UnrecognizedProfile, null);
}

test "profile2 rejects unknown shape alias key unsupported format and domain overflow without rewrite" {
    const cases = [_]struct { key: []const u8, value: []const u8, err: anyerror = error.InvalidCatalog, code: []const u8 = "corrupt_store" }{
        .{ .key = "control/source/s", .value = "{\"format\":\"1\",\"source_id\":\"s\",\"island_id\":\"i\",\"extra\":true}" },
        .{ .key = "control/source/alias", .value = "{\"format\":\"1\",\"source_id\":\"s\",\"island_id\":\"i\"}" },
        .{ .key = "control/source/s", .value = "{\"format\":\"9\",\"source_id\":\"s\",\"island_id\":\"i\"}", .err = error.UnsupportedCatalogFormat, .code = "unsupported_format" },
        .{ .key = "control/foreign", .value = "{}" },
        .{ .key = "control/foreign", .value = "bad\n\x1b\"" },
    };
    for (cases) |case| {
        try expectProfileRefused(7, &.{ marker, .{ .create = .{ .key = case.key, .value = case.value } } }, case.err, case.code);
    }
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var changes: [66]rural.state_engine.Mutation = undefined;
    changes[0] = marker;
    for (changes[1..], 0..) |*change, i| {
        const source_id = try std.fmt.allocPrint(a, "s{d}", .{i});
        change.* = .{ .create = .{ .key = try std.fmt.allocPrint(a, "control/source/{s}", .{source_id}), .value = try std.fmt.allocPrint(a, "{{\"format\":\"1\",\"source_id\":\"{s}\",\"island_id\":\"i\"}}", .{source_id}) } };
    }
    try expectProfileRefused(9, &changes, error.SourceLimit, "limit_exceeded");
}
