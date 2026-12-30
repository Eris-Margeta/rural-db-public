const std = @import("std");
const rural = @import("rural");
const profile = rural.service_profile;
const Database = rural.database.Database;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 } };

fn commit(db: *Database, id: [16]u8, command: rural.state_engine.Command) !void {
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = id, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
}

test "profile initializes once and reopens without appending" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try profile.bootstrap(&db);
    try std.testing.expectEqual(2, (try db.status()).sequence);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try profile.bootstrap(&db);
    try std.testing.expectEqual(2, (try db.status()).sequence);
    var control = try db.snapshot(2, (try db.status()).context);
    defer control.deinit();
    try std.testing.expectEqualStrings("rural.service-profile/7", control.get("control/profile").?);
}

test "profile resumes only recognized first fork" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try commit(&db, profile.fork_request_id, profile.fork_command);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try profile.bootstrap(&db);
    try std.testing.expectEqual(2, (try db.status()).sequence);
    var foreign = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "foreign", options);
    defer foreign.close();
    try commit(&foreign, .{9} ** 16, profile.fork_command);
    try std.testing.expectError(error.UnrecognizedProfile, profile.bootstrap(&foreign));
    try std.testing.expectEqual(1, (try foreign.status()).sequence);
}

test "profile rejects existing data and newer marker without mutation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try commit(&db, .{9} ** 16, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "legacy", .value = "data" } }} } });
    try std.testing.expectError(error.UnrecognizedProfile, profile.bootstrap(&db));
    try std.testing.expectEqual(1, (try db.status()).sequence);
    const cases = [_]struct { name: []const u8, marker: []const u8, expected: anyerror }{
        .{ .name = "newer", .marker = "rural.service-profile/99", .expected = error.UnsupportedProfileVersion },
        .{ .name = "incomplete-work", .marker = "rural.service-profile/6", .expected = error.UnrecognizedProfile },
    };
    for (cases) |case| {
        var candidate = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, case.name, options);
        defer candidate.close();
        try profile.bootstrap(&candidate);
        try commit(&candidate, .{9} ** 16, .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = "control/profile", .value = case.marker } }} } });
        try std.testing.expectError(case.expected, profile.bootstrap(&candidate));
        try std.testing.expectEqual(3, (try candidate.status()).sequence);
    }
}

test "runtime publication replaces credentials and descriptor with private files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const creds: profile.Credentials = .{ .session_id = .{0xab} ** 16, .token = .{0xcd} ** 32 };
    try profile.publish(std.testing.allocator, std.testing.io, tmp.dir, 8123, .{0xef} ** 16, creds);
    const token = try tmp.dir.openFile(std.testing.io, "runtime-owner-token", .{});
    defer token.close(std.testing.io);
    try std.testing.expectEqual(0o600, (try token.stat(std.testing.io)).permissions.toMode() & 0o777);
    var bytes: [1024]u8 = undefined;
    const count = try token.readPositionalAll(std.testing.io, &bytes, 0);
    try std.testing.expectEqualStrings("cd" ** 32, bytes[0..count]);
    try profile.publish(std.testing.allocator, std.testing.io, tmp.dir, 8124, .{0xef} ** 16, .{ .session_id = .{0x11} ** 16, .token = .{0x22} ** 32 });
    const descriptor = try tmp.dir.openFile(std.testing.io, "runtime.json", .{});
    defer descriptor.close(std.testing.io);
    try std.testing.expectEqual(0o600, (try descriptor.stat(std.testing.io)).permissions.toMode() & 0o777);
    const length = try descriptor.readPositionalAll(std.testing.io, &bytes, 0);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes[0..length], .{});
    defer parsed.deinit();
    try std.testing.expectEqual(8124, parsed.value.object.get("endpoint_port").?.integer);
    try std.testing.expectEqualStrings("11" ** 16, parsed.value.object.get("session_id").?.string);
    try std.testing.expectEqualStrings("ef" ** 16, parsed.value.object.get("store_id").?.string);
    try std.testing.expectEqualStrings("runtime-owner-token", parsed.value.object.get("owner_token_file").?.string);
    try std.testing.expectEqualStrings("rural.prototype/2", parsed.value.object.get("protocol").?.string);
}

test "runtime publication preserves preexisting staging paths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const name = ".rural-runtime-" ++ "ab" ** 16 ++ "-runtime-owner-token";
    const file = try tmp.dir.createFile(std.testing.io, name, .{ .read = true, .exclusive = true });
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, "foreign", 0);
    try std.testing.expectError(error.PathAlreadyExists, profile.publish(std.testing.allocator, std.testing.io, tmp.dir, 8123, .{0} ** 16, .{ .session_id = .{0xab} ** 16, .token = .{0} ** 32 }));
    const retained = try tmp.dir.openFile(std.testing.io, name, .{});
    defer retained.close(std.testing.io);
    var bytes: [7]u8 = undefined;
    try std.testing.expectEqual(7, try retained.readPositionalAll(std.testing.io, &bytes, 0));
    try std.testing.expectEqualStrings("foreign", &bytes);
}

test "profile rejects forged marker modified control and missing main without writes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cases = [_][]const u8{ "forged", "modified", "missing-main", "rewritten-marker" };
    for (cases, 0..) |name, index| {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, name, options);
        defer db.close();
        if (index == 0) {
            try commit(&db, profile.fork_request_id, profile.fork_command);
            try commit(&db, .{9} ** 16, .{ .batch = .{ .branch_id = 2, .expected_head = 1, .mutations = &.{.{ .create = .{ .key = profile.marker_key, .value = profile.marker } }} } });
        } else {
            try profile.bootstrap(&db);
            if (index == 2) {
                try commit(&db, .{9} ** 16, .{ .drop = .{ .branch_id = 1, .expected_head = 0 } });
            } else {
                try commit(&db, .{9} ** 16, .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = if (index == 1) "control/foreign" else profile.marker_key, .value = profile.marker } }} } });
            }
        }
        const before = (try db.status()).sequence;
        db.close();
        db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, name, options);
        try std.testing.expectError(error.UnrecognizedProfile, profile.bootstrap(&db));
        try std.testing.expectEqual(before, (try db.status()).sequence);
    }
}

test "profile permits later data writes and user forks on reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try profile.bootstrap(&db);
    try commit(&db, .{8} ** 16, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "document/example", .value = "data" } }} } });
    try commit(&db, .{9} ** 16, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 3 } });
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try profile.bootstrap(&db);
    try std.testing.expectEqual(4, (try db.status()).sequence);
}

test "completed profile survives durable receipt retirement checkpoint and reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retired", options);
    defer db.close();
    try profile.bootstrap(&db);
    for ([_]u64{1, 1, 2}, 0..) |floor, i| {
        const status = try db.status();
        const command: rural.state_engine.Command = .{ .rotate_receipts = .{ .expected_active = status.receipt_epoch, .new_floor = floor } };
        _ = try db.transact(db.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context,
            .request_id = [_]u8{@intCast(80 + i)} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    }
    _ = try db.publishCheckpoint("retiredProfile");
    const expected = (try db.status()).sequence;
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retired", options);
    try profile.bootstrap(&db);
    try std.testing.expectEqual(expected, (try db.status()).sequence);
    try std.testing.expectError(error.ReceiptExpired, db.receipt(db.store_id, 1, profile.fork_request_id, (try db.status()).context));
}
