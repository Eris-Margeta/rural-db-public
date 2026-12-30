const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const Database = rural.database.Database;
fn request(db: *Database, epoch: u64, id: u8, command: state.Command) !state.Request {
    return .{ .receipt_epoch = epoch, .context = (try db.status()).context, .request_id = [_]u8{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command };
}
test "native receipt epoch checkpoint reopen preserves identity and refuses foreign admission" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 2048, .max_log_bytes = 16384 },
        .state = .{ .max_receipts = rural.store_limits.min_max_receipts, .max_branches = 4, .max_records_per_branch = 8, .max_mutations = 4, .max_key_bytes = 128, .max_value_bytes = 1024 } };
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "database", options);
    var owned = true; defer if (owned) db.close();
    const incarnation = db.store_id;
    const first = try request(&db, 1, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "Q", .value = "7" } }} } });
    const outcome = try db.transact(incarnation, first);
    try std.testing.expectError(error.WrongStore, db.transact([_]u8{0} ** 16, first));
    _ = try db.publishCheckpoint("epochcheckpoint");
    db.close(); owned = false;
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "database", options);
    defer reopened.close();
    try std.testing.expectEqualDeep(incarnation, reopened.store_id);
    const replay = try reopened.transact(incarnation, first);
    try std.testing.expectEqual(outcome.receipt.sequence, replay.receipt.sequence);
    try std.testing.expectEqual(@as(u64, 1), (try reopened.status()).sequence);
    var snapshot = try reopened.snapshot(1, (try reopened.status()).context); defer snapshot.deinit();
    try std.testing.expectEqualStrings("7", snapshot.get("Q").?);
}
