const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const result_key = "__rural/intake-request/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const accounting_key = "__rural/event-accounting/1";
fn apply(engine: *state.Engine, id: u8, command: state.Command) !void {
    var staged = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(), .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command });
    defer staged.deinit(); _ = try engine.commit(&staged);
}
fn expectFacts(engine: *state.Engine) !void {
    var parent = try engine.snapshot(1); defer parent.deinit();
    var child = try engine.snapshot(3); defer child.deinit();
    try std.testing.expectEqualStrings("parent-new", parent.get(result_key).?);
    try std.testing.expectEqualStrings("old-result", child.get(result_key).?);
    try std.testing.expectEqualStrings("parent-account", parent.get(accounting_key).?);
    try std.testing.expectEqualStrings("old-account", child.get(accounting_key).?);
    try std.testing.expectEqualStrings("7", parent.get("counter").?);
    try std.testing.expectEqualStrings("7", child.get("counter").?);
    try std.testing.expectEqual(@as(u64, 3), parent.head);
    try std.testing.expectEqual(@as(u64, 2), child.head);
}
test "retiring all original receipts conserves inherited side and accounting facts through checkpoint" {
    var engine = try state.Engine.init(std.testing.allocator, .{ .max_receipts = 16 }); defer engine.deinit();
    try apply(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = result_key, .value = "old-result" } },
        .{ .create = .{ .key = accounting_key, .value = "old-account" } },
        .{ .create = .{ .key = "counter", .value = "7" } },
    } } });
    try apply(&engine, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } });
    try apply(&engine, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{
        .{ .put = .{ .key = result_key, .value = "parent-new" } },
        .{ .put = .{ .key = accounting_key, .value = "parent-account" } },
    } } });
    try expectFacts(&engine);
    try apply(&engine, 4, .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } });
    try apply(&engine, 5, .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } });
    try std.testing.expectError(error.ReceiptExpired, engine.receipt(1, .{1} ** 16));
    try expectFacts(&engine);
    var image = try engine.exportCheckpoint(std.testing.allocator, 1048576); defer image.deinit();
    var restored = try state.Engine.importCheckpoint(std.testing.allocator, .{ .max_receipts = 16 }, &image.image, 1048576);
    defer restored.deinit();
    try expectFacts(&restored);
    try std.testing.expectError(error.ReceiptExpired, restored.receipt(1, .{2} ** 16));
}

fn databaseFacts(db: *rural.database.Database) !void {
    const context = (try db.status()).context;
    var parent = try db.snapshot(1, context); defer parent.deinit();
    var child = try db.snapshot(3, context); defer child.deinit();
    try std.testing.expectEqualStrings("parent-new", parent.get(result_key).?);
    try std.testing.expectEqualStrings("old-result", child.get(result_key).?);
    try std.testing.expectEqualStrings("parent-account", parent.get(accounting_key).?);
    try std.testing.expectEqualStrings("old-account", child.get(accounting_key).?);
    try std.testing.expectEqualStrings("7", parent.get("counter").?);
    try std.testing.expectEqualStrings("7", child.get("counter").?);
    try std.testing.expectEqual(@as(u64, 5), parent.head);
    try std.testing.expectEqual(@as(u64, 4), child.head);
}
fn databaseApply(db: *rural.database.Database, epoch: u64, id: u8, command: state.Command) !void {
    _ = try db.transact(db.store_id, .{ .receipt_epoch = epoch, .context = (try db.status()).context,
        .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}
test "fresh restored admission conserves retired inherited facts without old identity replay" {
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 },
        .state = .{ .max_receipts = 1024 } };
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var source = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    try rural.service_profile.bootstrap(&source);
    const original = source.store_id;
    try databaseApply(&source, 1, 10, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = result_key, .value = "old-result" } },
        .{ .create = .{ .key = accounting_key, .value = "old-account" } },
        .{ .create = .{ .key = "counter", .value = "7" } },
    } } });
    try databaseApply(&source, 1, 11, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 3 } });
    try databaseApply(&source, 1, 12, .{ .batch = .{ .branch_id = 1, .expected_head = 3, .mutations = &.{
        .{ .put = .{ .key = result_key, .value = "parent-new" } },
        .{ .put = .{ .key = accounting_key, .value = "parent-account" } },
    } } });
    try databaseApply(&source, 1, 13, .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } });
    try databaseApply(&source, 2, 14, .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } });
    try databaseFacts(&source);
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "facts.rural", .{ .max_backup_bytes = 1048576 });
    var destination = try rural.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "facts.rural", "restored", options, 1048576);
    defer destination.database.close();
    try std.testing.expect(!std.mem.eql(u8, &original, &destination.database.store_id));
    try rural.service_profile.bootstrap(&destination.database);
    try databaseFacts(&destination.database);
    const status = try destination.database.status();
    try std.testing.expectEqual(@as(u64, 7), status.sequence);
    try std.testing.expectEqual(@as(u64, 8), status.receipt_sequence_floor);
    try std.testing.expectError(error.WrongStore, destination.database.receipt(original, 1, .{10} ** 16, status.context));
    try std.testing.expectEqual(@as(?state.Receipt, null), try destination.database.receipt(destination.database.store_id, 1, .{10} ** 16, status.context));
}
