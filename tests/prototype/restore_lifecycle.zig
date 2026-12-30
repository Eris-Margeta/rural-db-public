const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 }, .state = .{ .max_receipts = 1024 } };
test "synthetic restored writable store has fresh admission and conserved domain profile" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var source = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options); defer source.close();
    try rural.service_profile.bootstrap(&source);
    const original = source.store_id;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "fixture/counter", .value = "7" } }} } };
    const id = [_]u8{9} ** 16;
    _ = try source.transact(original, .{ .receipt_epoch = 1, .context = (try source.status()).context,
        .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "synthetic.rural", .{ .max_backup_bytes = 1048576 });
    var result = try rural.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "synthetic.rural", "restored", options, 1048576);
    var live = true;
    defer if (live) result.database.close();
    const fresh = result.database.store_id;
    try std.testing.expect(!std.mem.eql(u8, &original, &fresh));
    try rural.service_profile.bootstrap(&result.database);
    {
        var capture = try result.database.captureCheckpoint(); defer capture.deinit();
        var image = try capture.engine.exportCheckpoint(std.testing.allocator, 1048576); defer image.deinit();
        const anchor = image.image.profile_anchor.?;
        try std.testing.expectEqualSlices(u8, &fresh, anchor[8..24]);
        try std.testing.expectEqualSlices(u8, &original, anchor[24..40]);
    }
    const status = try result.database.status();
    try std.testing.expectEqual(@as(u64, 3), status.sequence);
    try std.testing.expectEqual(@as(u64, 4), status.receipt_sequence_floor);
    try std.testing.expectError(error.WrongStore, result.database.receipt(original, 1, id, status.context));
    try std.testing.expectEqual(@as(?state.Receipt, null), try result.database.receipt(fresh, 1, id, status.context));
    {
        var view = try result.database.snapshot(1, status.context); defer view.deinit();
        try std.testing.expectEqualStrings("7", view.get("fixture/counter").?);
        try std.testing.expectEqual(@as(u64, 3), view.head);
    }
    const fresh_command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 3,
        .mutations = &.{.{ .put = .{ .key = "fixture/counter", .value = "8" } }} } };
    _ = try result.database.transact(fresh, .{ .receipt_epoch = 1, .context = status.context,
        .request_id = [_]u8{10} ** 16, .request_hash = state.Engine.hashCommand(fresh_command), .command = fresh_command });
    live = false;
    result.database.close();
    result.database = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "restored", options);
    live = true;
    try rural.service_profile.bootstrap(&result.database);
    var view = try result.database.snapshot(1, (try result.database.status()).context); defer view.deinit();
    try std.testing.expectEqualStrings("8", view.get("fixture/counter").?);
}
