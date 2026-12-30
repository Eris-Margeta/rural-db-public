const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 }, .state = .{ .max_receipts = 1024 } };
const backup_cap: usize = 1048576;
const pre_context: state.Context = .{ .authorization_epoch = 1, .catalog_version = 1 };
const advanced_context: state.Context = .{ .authorization_epoch = 2, .catalog_version = 1 };
const advance_id = [_]u8{0x11} ** 16;
const admitted_id = [_]u8{0x12} ** 16;
const stale_id = [_]u8{0x13} ** 16;
const authority_key = "fixture/authority";

test "restored WAL store keeps the advanced authorization epoch and refuses the pre-advance context" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    try rural.service_profile.bootstrap(&source);
    const original = source.store_id;
    const booted = try source.status();
    try std.testing.expectEqual(pre_context, booted.context);
    try std.testing.expectEqual(@as(u64, 2), booted.sequence);
    {
        var view = try source.snapshot(1, pre_context);
        defer view.deinit();
        try std.testing.expectEqual(@as(u64, 0), view.head);
    }

    const advance: state.Command = .{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 1 } };
    const advanced = try source.transact(original, .{
        .receipt_epoch = 1,
        .context = pre_context,
        .request_id = advance_id,
        .request_hash = state.Engine.hashCommand(advance),
        .command = advance,
    });
    try std.testing.expectEqual(@as(u64, 1), advanced.receipt.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 3), advanced.receipt.sequence);
    try std.testing.expectEqual(@as(u64, 0), advanced.receipt.branch_id);
    try std.testing.expectEqual(@as(u64, 0), advanced.receipt.head);
    const before = try source.status();
    try std.testing.expectEqual(@as(u64, 3), before.sequence);
    try std.testing.expectEqual(advanced_context, before.context);
    const stored = (try source.receipt(original, 1, advance_id, advanced_context)).?;
    try std.testing.expectEqual(@as(u64, 1), stored.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 3), stored.sequence);
    try std.testing.expectEqual(@as(u64, 0), stored.branch_id);
    try std.testing.expectEqual(@as(u64, 0), stored.head);

    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "synthetic-authority.rural", .{ .max_backup_bytes = backup_cap });
    var result = try rural.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "synthetic-authority.rural", "restored-authority", options, backup_cap);
    var live = true;
    defer if (live) result.database.close();
    const fresh = result.database.store_id;
    try std.testing.expect(!std.mem.eql(u8, &original, &fresh));
    try std.testing.expect(!std.mem.allEqual(u8, &fresh, 0));
    const opened = try result.database.status();
    try rural.service_profile.bootstrap(&result.database);
    const status = try result.database.status();
    try std.testing.expectEqual(opened.sequence, status.sequence);
    try std.testing.expectEqual(opened.receipts, status.receipts);
    try std.testing.expectEqual(@as(u64, 3), status.sequence);
    try std.testing.expectEqual(@as(u64, 4), status.receipt_sequence_floor);
    try std.testing.expectEqual(@as(u64, 1), status.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 1), status.receipt_floor);
    try std.testing.expectEqual(@as(usize, 0), status.receipts);
    try std.testing.expectEqual(@as(usize, 2), status.branch_slots);
    try std.testing.expect(!status.recovery_required);
    try std.testing.expectEqual(advanced_context, status.context);
    try std.testing.expectError(error.WrongStore, result.database.receipt(original, 1, advance_id, status.context));
    try std.testing.expectEqual(@as(?state.Receipt, null), try result.database.receipt(fresh, 1, advance_id, status.context));
    {
        var view = try result.database.snapshot(1, status.context);
        defer view.deinit();
        try std.testing.expectEqual(@as(u64, 0), view.head);
        try std.testing.expect(view.get(authority_key) == null);
    }

    const batch: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = authority_key, .value = "2" } }} } };
    try std.testing.expectError(error.AuthorizationEpochMismatch, result.database.transact(fresh, .{
        .receipt_epoch = 1,
        .context = pre_context,
        .request_id = stale_id,
        .request_hash = state.Engine.hashCommand(batch),
        .command = batch,
    }));
    const held = try result.database.status();
    try std.testing.expectEqual(@as(u64, 3), held.sequence);
    try std.testing.expectEqual(@as(usize, 0), held.receipts);
    try std.testing.expectEqual(advanced_context, held.context);
    {
        var view = try result.database.snapshot(1, held.context);
        defer view.deinit();
        try std.testing.expectEqual(@as(u64, 0), view.head);
        try std.testing.expect(view.get(authority_key) == null);
    }

    const admitted = try result.database.transact(fresh, .{
        .receipt_epoch = 1,
        .context = advanced_context,
        .request_id = admitted_id,
        .request_hash = state.Engine.hashCommand(batch),
        .command = batch,
    });
    try std.testing.expectEqual(@as(u64, 1), admitted.receipt.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 4), admitted.receipt.sequence);
    try std.testing.expectEqual(@as(u64, 1), admitted.receipt.branch_id);
    try std.testing.expectEqual(@as(u64, 4), admitted.receipt.head);
    const after = try result.database.status();
    try std.testing.expectEqual(advanced_context, after.context);
    {
        var view = try result.database.snapshot(1, after.context);
        defer view.deinit();
        try std.testing.expectEqual(@as(u64, 4), view.head);
        try std.testing.expectEqualStrings("2", view.get(authority_key).?);
    }

    live = false;
    result.database.close();
    result.database = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "restored-authority", options);
    live = true;
    try std.testing.expectEqualSlices(u8, &fresh, &result.database.store_id);
    try rural.service_profile.bootstrap(&result.database);
    const reopened = try result.database.status();
    try std.testing.expectEqual(@as(u64, 4), reopened.sequence);
    try std.testing.expectEqual(@as(u64, 4), reopened.receipt_sequence_floor);
    try std.testing.expectEqual(@as(usize, 1), reopened.receipts);
    try std.testing.expectEqual(advanced_context, reopened.context);
    {
        var view = try result.database.snapshot(1, reopened.context);
        defer view.deinit();
        try std.testing.expectEqualStrings("2", view.get(authority_key).?);
    }
    try std.testing.expectEqual(@as(?state.Receipt, null), try result.database.receipt(fresh, 1, advance_id, reopened.context));
    const replay = (try result.database.receipt(fresh, 1, admitted_id, reopened.context)).?;
    try std.testing.expectEqual(@as(u64, 4), replay.sequence);
}
