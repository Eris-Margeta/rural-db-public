//! Restore regressions.
//! Documented WAL restore semantics stay binding:
//! fresh store identity, empty retry ledger, receipt floor = captured sequence + 1.
const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const Database = rural.database.Database;
const restore = rural.restore;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 }, .state = .{ .max_receipts = 1024 } };
const max_backup = 1048576;

fn put(db: *Database, id: u8, head: u64, key: []const u8, value: []const u8) !rural.database.CommitResult {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head,
        .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
    return db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context,
        .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}

fn expectAbsent(dir: std.Io.Dir, name: []const u8) !void {
    try std.testing.expectError(error.FileNotFound, dir.access(std.testing.io, name, .{}));
}

fn expectNoRestoreResidue(dir: std.Io.Dir, destination: []const u8) !void {
    var staging: [96]u8 = undefined;
    var rebound: [96]u8 = undefined;
    try expectAbsent(dir, try std.fmt.bufPrint(&staging, ".rural-restore-staging-{s}", .{destination}));
    try expectAbsent(dir, try std.fmt.bufPrint(&rebound, ".rural-rebound-{s}", .{destination}));
}

test "RF-1 empty store restores under a fresh identity with floor 1 and accepts a new write" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const original = source.store_id;
    try std.testing.expectEqual(@as(u64, 0), (try source.status()).sequence);
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "empty.rural", .{ .max_backup_bytes = max_backup });
    var result = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "empty.rural", "restored", options, max_backup);
    var live = true;
    defer if (live) result.database.close();
    const fresh = result.database.store_id;
    try std.testing.expect(!std.mem.eql(u8, &original, &fresh));
    const status = try result.database.status();
    try std.testing.expectEqual(@as(u64, 0), status.sequence);
    try std.testing.expectEqual(@as(u64, 1), status.receipt_sequence_floor);
    try std.testing.expectError(error.WrongStore, result.database.receipt(original, 1, .{1} ** 16, status.context));
    try expectNoRestoreResidue(tmp.dir, "restored");
    const first = try put(&result.database, 1, 0, "k", "v1");
    try std.testing.expectEqual(@as(u64, 1), first.receipt.sequence);
    live = false;
    result.database.close();
    result.database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "restored", options);
    live = true;
    try std.testing.expectEqualSlices(u8, &fresh, &result.database.store_id);
    var view = try result.database.snapshot(1, (try result.database.status()).context);
    defer view.deinit();
    try std.testing.expectEqualStrings("v1", view.get("k").?);
}

test "RF-2 successful restore leaves no staging or rebound directory and keeps documented semantics" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const original = source.store_id;
    _ = try put(&source, 1, 0, "k", "v1");
    _ = try put(&source, 2, 1, "k", "v2");
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = max_backup });
    var result = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", options, max_backup);
    defer result.database.close();
    try expectNoRestoreResidue(tmp.dir, "restored");
    const status = try result.database.status();
    try std.testing.expectEqual(@as(u64, 2), status.sequence);
    try std.testing.expectEqual(@as(u64, 3), status.receipt_sequence_floor);
    try std.testing.expect(!std.mem.eql(u8, &original, &result.database.store_id));
    try std.testing.expectEqual(@as(?state.Receipt, null), try result.database.receipt(result.database.store_id, 1, .{1} ** 16, status.context));
    var view = try result.database.snapshot(1, status.context);
    defer view.deinit();
    try std.testing.expectEqualStrings("v2", view.get("k").?);
    // Default (option off): the private replay copy is kept inside the destination
    // and nothing is deleted or logged.
    const destination = try tmp.dir.openDir(std.testing.io, "restored", .{});
    defer destination.close(std.testing.io);
    try destination.access(std.testing.io, restore.replay_dir_name, .{});
    try expectAbsent(destination, restore.replay_log_name);
}

test "RF-3 a failed same-name restore leaves no staging, and a retry under a new name succeeds" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    _ = try put(&source, 1, 0, "k", "v1");
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = max_backup });
    var first = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", options, max_backup);
    first.database.close();
    try std.testing.expectError(error.PathAlreadyExists, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", options, max_backup));
    try expectNoRestoreResidue(tmp.dir, "restored");
    var second = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored-again", options, max_backup);
    defer second.database.close();
    try expectNoRestoreResidue(tmp.dir, "restored-again");
}

const ParentSyncFault = struct {
    var parent_inode: u64 = 0;
    var parent: ?std.Io.Dir = null;
    var injected = false;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const stat = file.stat(std.testing.io) catch return error.InputOutput;
        if (stat.kind == .directory and stat.inode == parent_inode) {
            if (parent.?.access(std.testing.io, "uncertain", .{})) |_| {
                injected = true;
                return error.InputOutput;
            } else |err| if (err != error.FileNotFound) return error.InputOutput;
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "RF-4 post-publication uncertainty leaves no staging and a complete destination" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    _ = try put(&source, 1, 0, "k", "v1");
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = max_backup });
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = ParentSyncFault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    ParentSyncFault.parent_inode = (try tmp.dir.stat(std.testing.io)).inode;
    ParentSyncFault.parent = tmp.dir;
    ParentSyncFault.injected = false;
    defer ParentSyncFault.parent = null;
    try std.testing.expectError(error.RestorePublicationUnknown, restore.intoNewDirectory(std.testing.allocator, io, tmp.dir, "capture.rural", "uncertain", options, max_backup));
    try std.testing.expect(ParentSyncFault.injected);
    try expectNoRestoreResidue(tmp.dir, "uncertain");
    var proof = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "uncertain", options);
    defer proof.close();
    try std.testing.expectEqual(@as(u64, 1), (try proof.status()).sequence);
}

test "RF-5 opt-in replay-copy removal logs before deleting; the default never deletes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    _ = try put(&source, 1, 0, "k", "v1");
    _ = try rural.backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = max_backup });
    try std.testing.expect(!(restore.RestoreOptions{}).remove_replay_copy);
    var result = try restore.intoNewDirectoryWith(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", tmp.dir, "clean", options, max_backup, .{ .remove_replay_copy = true });
    defer result.database.close();
    try expectNoRestoreResidue(tmp.dir, "clean");
    const destination = try tmp.dir.openDir(std.testing.io, "clean", .{});
    defer destination.close(std.testing.io);
    try expectAbsent(destination, restore.replay_dir_name);
    const log = try destination.readFileAlloc(std.testing.io, restore.replay_log_name, std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(log);
    try std.testing.expect(std.mem.startsWith(u8, log, "remove " ++ restore.replay_dir_name ++ " source_store="));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, log, "\n"));
    var view = try result.database.snapshot(1, (try result.database.status()).context);
    defer view.deinit();
    try std.testing.expectEqualStrings("v1", view.get("k").?);
}

test "C0116 restored destination alone" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "source");
    try tmp.dir.createDirPath(io, "capture");
    try tmp.dir.createDirPath(io, "destination");

    const captured = "captured\n\x1b\"value";
    var source_id: [16]u8 = undefined;
    var captured_sequence: u64 = undefined;
    const fresh_id = restored: {
        const source_parent = try tmp.dir.openDir(io, "source", .{});
        defer source_parent.close(io);
        const capture_parent = try tmp.dir.openDir(io, "capture", .{});
        defer capture_parent.close(io);
        const destination_parent = try tmp.dir.openDir(io, "destination", .{});
        defer destination_parent.close(io);

        var source = try Database.open(allocator, io, source_parent, "store", options);
        defer source.close();
        source_id = source.store_id;
        captured_sequence = (try put(&source, 1, 0, "original", captured)).receipt.sequence;
        _ = try rural.backup.create(allocator, io, &source, capture_parent, "input.rural", .{ .max_backup_bytes = max_backup });
        var result = try restore.intoNewDirectoryWith(allocator, io, capture_parent, "input.rural", destination_parent, "store", options, max_backup, .{ .remove_replay_copy = true });
        defer result.database.close();
        try expectAbsent(destination_parent, "store/" ++ restore.replay_dir_name);
        break :restored result.database.store_id;
    };

    try tmp.dir.rename("source/store", tmp.dir, "source/store-aside", io);
    try tmp.dir.rename("capture/input.rural", tmp.dir, "capture/input-aside.rural", io);
    try expectAbsent(tmp.dir, "source/store");
    try expectAbsent(tmp.dir, "capture/input.rural");

    const destination_parent = try tmp.dir.openDir(io, "destination", .{});
    defer destination_parent.close(io);
    var reopen_options = options;
    reopen_options.journal.create_if_missing = false;
    const first_sequence = captured_sequence + 1;
    {
        var db = try Database.open(allocator, io, destination_parent, "store", reopen_options);
        defer db.close();
        try std.testing.expect(!std.mem.eql(u8, &source_id, &db.store_id));
        try std.testing.expectEqualSlices(u8, &fresh_id, &db.store_id);
        const status = try db.status();
        try std.testing.expectEqual(captured_sequence, status.sequence);
        try std.testing.expectEqual(first_sequence, status.receipt_sequence_floor);
        var view = try db.snapshot(1, status.context);
        defer view.deinit();
        try std.testing.expect(std.mem.eql(u8, captured, view.get("original") orelse return error.MissingOriginal));
        const first = try put(&db, 2, captured_sequence, "new", "destination write");
        try std.testing.expectEqual(first_sequence, first.receipt.sequence);
    }

    var db = try Database.open(allocator, io, destination_parent, "store", reopen_options);
    defer db.close();
    try std.testing.expectEqualSlices(u8, &fresh_id, &db.store_id);
    const status = try db.status();
    try std.testing.expectEqual(first_sequence, status.sequence);
    var view = try db.snapshot(1, status.context);
    defer view.deinit();
    try std.testing.expect(std.mem.eql(u8, "destination write", view.get("new") orelse return error.MissingWrite));
    try expectAbsent(tmp.dir, "source/store");
    try expectAbsent(tmp.dir, "capture/input.rural");
}
