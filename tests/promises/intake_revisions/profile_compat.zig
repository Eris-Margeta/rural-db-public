// Original profile-intake assertions with current Database store/epoch arguments.
const std = @import("std");
const rural = @import("rural");
const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 } };
test "profile2 marker alone does not qualify as configured profile" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = "control/profile", .value = "rural.service-profile/2" } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{7} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    try std.testing.expectError(error.UnrecognizedProfile, rural.service_profile.bootstrap(&db));
}

test "profile2 rejects unknown shape alias key unsupported format and domain overflow without rewrite" {
    const cases = [_]struct { key: []const u8, value: []const u8 }{
        .{ .key = "control/source/s", .value = "{\"format\":\"1\",\"source_id\":\"s\",\"island_id\":\"i\",\"extra\":true}" },
        .{ .key = "control/source/alias", .value = "{\"format\":\"1\",\"source_id\":\"s\",\"island_id\":\"i\"}" },
        .{ .key = "control/source/s", .value = "{\"format\":\"9\",\"source_id\":\"s\",\"island_id\":\"i\"}" },
        .{ .key = "control/foreign", .value = "{}" },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{ .{ .put = .{ .key = "control/profile", .value = "rural.service-profile/2" } }, .{ .create = .{ .key = case.key, .value = case.value } } } } };
        _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{7} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
        if (rural.service_profile.bootstrap(&db)) |_| return error.TestExpectedError else |_| {}
        try std.testing.expectEqual(3, (try db.status()).sequence);
    }
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var changes: [66]rural.state_engine.Mutation = undefined;
    changes[0] = .{ .put = .{ .key = "control/profile", .value = "rural.service-profile/2" } };
    for (changes[1..], 0..) |*change, i| {
        const source_id = try std.fmt.allocPrint(a, "s{d}", .{i});
        change.* = .{ .create = .{ .key = try std.fmt.allocPrint(a, "control/source/{s}", .{source_id}), .value = try std.fmt.allocPrint(a, "{{\"format\":\"1\",\"source_id\":\"{s}\",\"island_id\":\"i\"}}", .{source_id}) } };
    }
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &changes } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{9} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    try std.testing.expectError(error.SourceLimit, rural.service_profile.bootstrap(&db));
    try std.testing.expectEqual(3, (try db.status()).sequence);
}
