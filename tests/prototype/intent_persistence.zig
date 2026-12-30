const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;
const records = rural.intent_records;
const compass = rural.intent_compass;
const mandate = rural.intent_mandate;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 128 * 1024, .max_log_bytes = 1024 * 1024 } };

fn request(db: *Database, id: u8, command: state.Command) !state.Request {
    return .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
}

fn verify(db: *Database, a: std.mem.Allocator, compass_key: []const u8, mandate_key: []const u8, original: []const u8, child_bytes: []const u8, mandate_bytes: []const u8) !void {
    const context = (try db.status()).context;
    var main = try db.snapshot(1, context);
    defer main.deinit();
    var control = try db.snapshot(2, context);
    defer control.deinit();
    var child = try db.snapshot(3, context);
    defer child.deinit();
    try std.testing.expectEqualStrings(original, main.get(compass_key).?);
    try std.testing.expectEqualStrings(child_bytes, child.get(compass_key).?);
    try std.testing.expectEqualStrings(mandate_bytes, control.get(mandate_key).?);
    try std.testing.expect(main.get(mandate_key) == null);
    try std.testing.expect(child.get(mandate_key) == null);
    const decoded = try records.decodeCompass(a, main.get(compass_key).?);
    try std.testing.expectEqual([_]u8{7} ** 16, decoded.id);
    try std.testing.expectEqual(@as(u64, 3), decoded.value.revision);
    try std.testing.expectEqualStrings("Čuvati vrt", decoded.value.priorities[0].value.qualitative);
    try std.testing.expect(decoded.value.priorities[1].value == .unmeasured);
    const permission = try records.decodeMandate(a, control.get(mandate_key).?);
    try std.testing.expectEqual(decoded.id, permission.compass_id);
    try std.testing.expectEqual(@as(u64, 1), permission.compass_branch);
    try std.testing.expectEqual(@as(u64, 3), permission.value.compass_revision);
    const copied = try records.decodeCompass(a, child.get(compass_key).?);
    try std.testing.expectEqual(@as(u64, 4), copied.value.revision);
    try std.testing.expectEqualStrings("Child observation", copied.value.priorities[0].value.qualitative);
}

test "intent facts persist through actual journal reopen fork and backup without cloning control mandate" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var value = try compass.Compass.init("fixture-a", "garden");
    try value.addPriority(.{ .name = "care", .definition = "Care for garden", .desired_outcome = "Healthy plants", .preferred_tradeoff = "Time", .hard_boundary = "No harmful inputs", .value = .{ .qualitative = "Čuvati vrt" } });
    try value.addPriority(.{ .name = "unknown", .definition = "Unknown yield", .desired_outcome = "Observe", .preferred_tradeoff = "None", .hard_boundary = "No invented measurement", .value = .unmeasured });
    const compass_id = [_]u8{7} ** 16;
    const mandate_id = [_]u8{8} ** 16;
    const compass_key = try records.compassKey(a, compass_id);
    const mandate_key = try records.mandateKey(a, mandate_id);
    const original = try records.encodeCompass(a, .{ .id = compass_id, .value = value });
    var permission = try mandate.Mandate.init("fixture-a", "garden", value.revision, 10000);
    permission.permitted_actions = "create_task";
    const mandate_bytes = try records.encodeMandate(a, .{ .id = mandate_id, .compass_id = compass_id, .compass_branch = 1, .value = permission });
    var child_value = value;
    var changed = value.priorities[0];
    changed.value = .{ .qualitative = "Child observation" };
    try child_value.replacePriority(0, changed);
    const child_bytes = try records.encodeCompass(a, .{ .id = compass_id, .value = child_value });
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    var opened = true;
    defer if (opened) db.close();
    _ = try db.transact(db.store_id, try request(&db, 1, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 0 } }));
    const create: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = compass_key, .value = original } }} } };
    const first = try db.transact(db.store_id, try request(&db, 2, create));
    _ = try db.transact(db.store_id, try request(&db, 3, .{ .batch = .{ .branch_id = 2, .expected_head = 1, .mutations = &.{.{ .create = .{ .key = mandate_key, .value = mandate_bytes } }} } }));
    _ = try db.transact(db.store_id, try request(&db, 4, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = first.receipt.head } }));
    {
        var copied = try db.snapshot(3, (try db.status()).context);
        defer copied.deinit();
        try std.testing.expectEqualStrings(original, copied.get(compass_key).?);
        try std.testing.expect(copied.get(mandate_key) == null);
    }
    _ = try db.transact(db.store_id, try request(&db, 5, .{ .batch = .{ .branch_id = 3, .expected_head = 4, .mutations = &.{.{ .put = .{ .key = compass_key, .value = child_bytes } }} } }));
    db.close();
    opened = false;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    opened = true;
    try verify(&db, a, compass_key, mandate_key, original, child_bytes, mandate_bytes);
    const before = try db.status();
    const replay = try db.transact(db.store_id, try request(&db, 2, create));
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(first.receipt, replay.receipt);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    _ = try rural.backup.create(a, std.testing.io, &db, tmp.dir, "intent.rural", .{ .max_backup_bytes = 1024 * 1024 });
    var restored = try rural.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "intent.rural", "restored", options, 1024 * 1024);
    defer restored.database.close();
    try verify(&restored.database, a, compass_key, mandate_key, original, child_bytes, mandate_bytes);
    const restored_status = try restored.database.status();
    try std.testing.expectEqual(before.store_id, restored.manifest.store_id);
    try std.testing.expect(!std.mem.eql(u8, &before.store_id, &restored_status.store_id));
    try std.testing.expectEqual(before.sequence, restored_status.sequence);
    try std.testing.expectEqual(before.sequence + 1, restored_status.receipt_sequence_floor);
    try std.testing.expectEqual(@as(usize, 0), restored_status.receipts);
    try std.testing.expectError(error.WrongStore, restored.database.receipt(before.store_id, first.receipt.receipt_epoch, .{2} ** 16, restored_status.context));
    try std.testing.expect((try restored.database.receipt(restored_status.store_id, restored_status.receipt_epoch, .{2} ** 16, restored_status.context)) == null);
    try std.testing.expectEqual(first.receipt, (try db.receipt(db.store_id, first.receipt.receipt_epoch, .{2} ** 16, (try db.status()).context)).?);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
}
