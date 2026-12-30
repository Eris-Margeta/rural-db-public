const std = @import("std");
const rural = @import("rural");
const io = std.testing.io;
const a = std.testing.allocator;
test "native Database retains budget after backend drain until owned result release" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    var db = try rural.database.Database.openNative(a, io, tmp.dir, "native", .{
        .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024,
    });
    defer db.closeChecked() catch {};
    try std.testing.expect(db.backend == .paged);
    try std.testing.expectEqual([_]u8{2} ** 16, (try db.status()).store_id);
    const owned_allocator = db.allocator;
    const result = try owned_allocator.alloc(u8, 32);
    var result_live = true; defer if (result_live) owned_allocator.free(result);
    try std.testing.expectError(error.Busy, db.closeChecked());
    try std.testing.expect(db.native_owner_closed);
    try std.testing.expectError(error.OutOfMemory, owned_allocator.alloc(u8, 1));
    try std.testing.expectError(error.Closed, rural.database.NativeBudget.reserve(db.native_budget.?, 1));
    try std.testing.expectEqual(@as(usize, 32), db.native_budget.?.dynamic);
    try std.testing.expectError(error.Closed, db.status());
    try std.testing.expectError(error.Closed, db.nativeRead(1));
    owned_allocator.free(result); result_live = false;
    try std.testing.expectEqual(@as(usize, 0), db.native_budget.?.dynamic);
    try db.closeChecked();
    try std.testing.expect(db.native_budget == null);
    try db.closeChecked();
}

test "native Database uses shared request decisions and preserves failed batch and exact retry" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "mutations", .fromMode(0o700));
    var db = try rural.database.Database.openNative(a, io, tmp.dir, "mutations", .{
        .mode = .create, .store_id = .{3} ** 16, .incarnation = .{4} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024,
    });
    defer db.close();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{ .{ .create = .{ .key = "a", .value = "one" } } } } };
    const request: rural.state_engine.Request = .{ .receipt_epoch = 1, .context = (try db.status()).context,
        .request_id = .{1} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command };
    try std.testing.expectError(error.WrongStore, db.transact(.{3} ** 16, request));
    const first = try db.transact(.{4} ** 16, request);
    try std.testing.expectEqual(@as(u64, 1), first.receipt.sequence);
    const retry = try db.transact(.{4} ** 16, request);
    try std.testing.expect(retry.replayed);
    const failed_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 1,
        .mutations = &.{ .{ .create = .{ .key = "b", .value = "two" } }, .{ .create = .{ .key = "a", .value = "bad" } } } } };
    try std.testing.expectError(error.RecordExists, db.transact(.{4} ** 16, .{ .receipt_epoch = 1, .context = request.context,
        .request_id = .{2} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(failed_command), .command = failed_command }));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    var handle = try db.nativeRead(1); defer handle.deinit();
    const source: rural.read_view.Source = .{ .disk = &handle.view };
    var buffer: [8192]u8 = undefined;
    try std.testing.expectEqualStrings("one", (try source.getInto("a", &buffer, null)).?.value);
    try std.testing.expect((try source.getInto("b", &buffer, null)) == null);
}

test "shared profile bootstrap uses native captured facts and survives rotation and reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "profile", .fromMode(0o700));
    var options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{5} ** 16, .incarnation = .{6} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    var db = try rural.database.Database.openNative(a, io, tmp.dir, "profile", options);
    var live = true; defer if (live) db.close();
    try rural.service_profile.bootstrap(&db);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
    try std.testing.expectEqual(@as(u64, 2), (try db.branchInfo(2, (try db.status()).context)).head);
    const command: rural.state_engine.Command = .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } };
    _ = try db.transact(.{6} ** 16, .{ .receipt_epoch = 1, .context = (try db.status()).context,
        .request_id = .{99} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    try db.closeChecked(); live = false;
    options.mode = .existing;
    db = try rural.database.Database.openNative(a, io, tmp.dir, "profile", options); live = true;
    try rural.service_profile.bootstrap(&db);
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).receipt_epoch);
}
