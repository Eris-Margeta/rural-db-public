//! R1b supplementary oracles O1b/O5/O6/O7 v2 (Bot02, ROOT-20261010T1640; v1 5a3e99f1). NOT compiled or run.
//! v2: O1b adds receipt() and different-request refusal; O6 adds foreign-store and
//! valid-size different-descriptor variants. No v1 assertion removed or weakened.
//! Exercises the EXISTING HEAD native fence (native_backend.zig e403); no engine edit.
//! Separate file so tests/prototype/native_recovery_fence.zig (750c8d9c) keeps
//! every existing assertion byte-for-byte. Fault hooks are process-local.
const std = @import("std");
const rural = @import("rural");
const io = std.testing.io;
const a = std.testing.allocator;
const incarnation = [_]u8{2} ** 16;

const Fault = struct {
    var point: ?rural.native_backend.PublicationPoint = null;
    var token: u8 = 0;
    fn inject(_: *anyopaque, at: rural.native_backend.PublicationPoint) anyerror!void {
        if (point) |armed| if (armed == at) return error.InjectedPublication;
    }
};
const CountSync = struct {
    var count: usize = 0;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        count += 1;
        return io.vtable.fileSync(userdata, file);
    }
};
fn options(mode: rural.native_backend.OpenMode) rural.native_backend.Options {
    return .{ .mode = mode, .store_id = .{1} ** 16, .incarnation = incarnation, .receipt_cap = 64,
        .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024,
        .publication_fault = .{ .context = &Fault.token, .inject = Fault.inject } };
}
/// `key` is comptime so the one-element mutation array is comptime-known and static;
/// a runtime key made `&.{...}` a stack temporary that dangled after return (campaign-v5 red).
fn command(comptime key: []const u8) rural.state_engine.Command {
    return .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = key, .value = "value" } }} } };
}
fn request(context: rural.state_engine.Context, cmd: rural.state_engine.Command) rural.state_engine.Request {
    return .{ .receipt_epoch = 1, .context = context, .request_id = .{3} ** 16,
        .request_hash = rural.state_engine.Engine.hashCommand(cmd), .command = cmd };
}
/// Sorted-insensitive (name,size,sha256) inventory excluding owner.lock.
const Inventory = struct {
    names: [18][96]u8 = undefined, lens: [18]usize = undefined, sizes: [18]u64 = undefined, hashes: [18][32]u8 = undefined, count: usize = 0,
    fn capture(dir: std.Io.Dir) !Inventory {
        var out: Inventory = .{};
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            if (std.mem.eql(u8, entry.name, "owner.lock")) continue;
            if (out.count == 18 or entry.name.len > 96) return error.InvalidInventory;
            const file = try dir.openFile(io, entry.name, .{ .follow_symlinks = false }); defer file.close(io);
            const stat = try file.stat(io);
            var hash = std.crypto.hash.sha2.Sha256.init(.{});
            var offset: u64 = 0; var buffer: [4096]u8 = undefined;
            while (offset < stat.size) {
                const n = try file.readPositionalAll(io, buffer[0..@intCast(@min(buffer.len, stat.size - offset))], offset);
                if (n == 0) return error.InvalidInventory;
                hash.update(buffer[0..n]); offset += n;
            }
            @memcpy(out.names[out.count][0..entry.name.len], entry.name); out.lens[out.count] = entry.name.len;
            out.sizes[out.count] = stat.size; hash.final(&out.hashes[out.count]); out.count += 1;
        }
        return out;
    }
    fn expectSame(self: Inventory, dir: std.Io.Dir) !void {
        const after = try capture(dir);
        try std.testing.expectEqual(self.count, after.count);
        for (0..self.count) |i| {
            var found = false;
            for (0..after.count) |j| if (std.mem.eql(u8, self.names[i][0..self.lens[i]], after.names[j][0..after.lens[j]])) {
                found = true;
                try std.testing.expectEqual(self.sizes[i], after.sizes[j]);
                try std.testing.expectEqual(self.hashes[i], after.hashes[j]);
            };
            try std.testing.expect(found);
        }
    }
};

/// Shared prefix of native_recovery_fence.zig: unknown publication, then a plain reopen.
fn unknownThenReopen(tmp: *std.testing.TmpDir, db: *rural.database.Database, req: *rural.state_engine.Request, check_in_process: bool) !void {
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    Fault.point = null;
    db.* = try rural.database.Database.openNative(a, io, tmp.dir, "native", options(.create));
    const context = (try db.status()).context;
    req.* = request(context, command("original"));
    Fault.point = .after_replace_before_directory_sync;
    try std.testing.expectError(error.PublicationUnknown, db.transact(incarnation, req.*));
    Fault.point = null;
    if (check_in_process) {
        // O1b (V2): poisoned owner refuses everything in-process; no path back to serving.
        try std.testing.expectError(error.RecoveryRequired, db.status());
        try std.testing.expectError(error.RecoveryRequired, db.transact(incarnation, req.*));
        try std.testing.expectError(error.RecoveryRequired, db.receipt(incarnation, 1, req.request_id, context));
        var other = request(context, command("other"));
        other.request_id = .{4} ** 16;
        try std.testing.expectError(error.RecoveryRequired, db.transact(incarnation, other));
        try std.testing.expectError(error.RecoveryRequired, db.receipt(incarnation, 1, other.request_id, context));
        try std.testing.expectError(error.RecoveryRequired, db.status());
    }
    // closeChecked on a poisoned owner succeeds (native close does not call usable()).
    try db.closeChecked();
    var reopen = options(.existing); reopen.publication_fault = null;
    db.* = try rural.database.Database.openNative(a, io, tmp.dir, "native", reopen);
}

test "O1b poisoned native owner returns RecoveryRequired until close and reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db: rural.database.Database = undefined; var req: rural.state_engine.Request = undefined;
    try unknownThenReopen(&tmp, &db, &req, true);
    defer db.close();
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

test "O5 same request id with a different command hash is IdempotencyConflict after fenced reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db: rural.database.Database = undefined; var req: rural.state_engine.Request = undefined;
    try unknownThenReopen(&tmp, &db, &req, false);
    defer db.close();
    const before = try db.status();
    const directory = try tmp.dir.openDir(io, "native", .{ .iterate = true }); defer directory.close(io);
    const saved = try Inventory.capture(directory);
    var changed = req; const other = command("different");
    changed.command = other; changed.request_hash = rural.state_engine.Engine.hashCommand(other);
    try std.testing.expectError(error.IdempotencyConflict, db.transact(incarnation, changed));
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts);
    try saved.expectSame(directory);
    // Original identity still replays the original receipt.
    try std.testing.expect((try db.transact(incarnation, req)).replayed);
}

test "O6 CURRENT identity mismatch (nlink 2) fails open with InvalidCurrent before any fsync" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db: rural.database.Database = undefined; var req: rural.state_engine.Request = undefined;
    try unknownThenReopen(&tmp, &db, &req, false);
    try db.closeChecked();
    const directory = try tmp.dir.openDir(io, "native", .{ .iterate = true }); defer directory.close(io);
    // "current-" prefix is an admitted crash-orphan name (native_backend.zig open inventory).
    try std.Io.Dir.hardLink(directory, "CURRENT", directory, "current-oracle-link", io, .{});
    const saved = try Inventory.capture(directory);
    var vtable = io.vtable.*; vtable.fileSync = CountSync.sync;
    const observed: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var reopen = options(.existing); reopen.publication_fault = null;
    CountSync.count = 0;
    if (rural.database.Database.openNative(a, observed, tmp.dir, "native", reopen)) |opened| {
        var unexpected = opened; try unexpected.closeChecked();
        return error.MissingIdentityValidation;
    } else |err| try std.testing.expectEqual(error.InvalidCurrent, err);
    try std.testing.expectEqual(@as(usize, 0), CountSync.count);
    try saved.expectSame(directory);
    // Test-owned fixture cleanup: removing the extra link restores an admissible store.
    try directory.deleteFile(io, "current-oracle-link");
    db = try rural.database.Database.openNative(a, io, tmp.dir, "native", reopen);
    defer db.close();
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

test "O7 before_replace fault is a definite non-publication: not poisoned, no receipt, later commits as new" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    Fault.point = null;
    var db = try rural.database.Database.openNative(a, io, tmp.dir, "native", options(.create));
    defer db.close();
    const directory = try tmp.dir.openDir(io, "native", .{ .iterate = true }); defer directory.close(io);
    const before = try db.status();
    const saved = try Inventory.capture(directory);
    const req = request(before.context, command("original"));
    Fault.point = .before_replace;
    try std.testing.expectError(error.InjectedPublication, db.transact(incarnation, req));
    Fault.point = null;
    // Not poisoned: status serves; nothing selected; no receipt; unselected run and CURRENT temp discarded.
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts);
    try std.testing.expect((try db.receipt(incarnation, 1, req.request_id, after.context)) == null);
    try saved.expectSame(directory);
    const committed = try db.transact(incarnation, req);
    try std.testing.expect(!committed.replayed);
    try std.testing.expectEqual(@as(u64, 1), committed.receipt.head);
    try std.testing.expectEqual(before.sequence + 1, (try db.status()).sequence);
}

/// Shared O6 probe: reopen must fail with `expected` before any fsync and leave the
/// directory byte-identical.
fn expectZeroSyncRefusal(tmp: *std.testing.TmpDir, directory: std.Io.Dir, reopen: rural.native_backend.Options, expected: anyerror) !void {
    const saved = try Inventory.capture(directory);
    var vtable = io.vtable.*; vtable.fileSync = CountSync.sync;
    const observed: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    CountSync.count = 0;
    if (rural.database.Database.openNative(a, observed, tmp.dir, "native", reopen)) |opened| {
        var unexpected = opened; try unexpected.closeChecked();
        return error.MissingIdentityValidation;
    } else |err| try std.testing.expectEqual(expected, err);
    try std.testing.expectEqual(@as(usize, 0), CountSync.count);
    try saved.expectSame(directory);
}

test "O6b foreign store_id fails open with ForeignStore before any fsync" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db: rural.database.Database = undefined; var req: rural.state_engine.Request = undefined;
    try unknownThenReopen(&tmp, &db, &req, false);
    try db.closeChecked();
    const directory = try tmp.dir.openDir(io, "native", .{ .iterate = true }); defer directory.close(io);
    var foreign = options(.existing); foreign.publication_fault = null; foreign.store_id = .{9} ** 16;
    try expectZeroSyncRefusal(&tmp, directory, foreign, error.ForeignStore);
    var reopen = options(.existing); reopen.publication_fault = null;
    db = try rural.database.Database.openNative(a, io, tmp.dir, "native", reopen);
    defer db.close();
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

test "O6c valid-size checksum-valid CURRENT with a different descriptor fails open with InvalidRun before any fsync" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db: rural.database.Database = undefined; var req: rural.state_engine.Request = undefined;
    try unknownThenReopen(&tmp, &db, &req, false);
    try db.closeChecked();
    const directory = try tmp.dir.openDir(io, "native", .{ .iterate = true }); defer directory.close(io);
    var original: [256]u8 = undefined;
    {
        const current = try directory.openFile(io, "CURRENT", .{ .follow_symlinks = false }); defer current.close(io);
        try std.testing.expectEqual(original.len, try current.readPositionalAll(io, &original, 0));
    }
    // Same generation+digest (so the same run name) but receipt_epoch+1: the
    // descriptor still validates (floor 1 <= epoch 2) and encodes with a valid
    // checksum, yet the run header no longer matches (paged_store.zig:394-395
    // runHeader equality -> InvalidRun), before any fsync. (records+1 is not usable:
    // Manifest.validate ties records to file_bytes, so encode would refuse it.)
    var changed = try rural.paged_manifest.decode(&original);
    changed.root.receipt_epoch += 1;
    const forged = try rural.paged_manifest.encode(changed);
    {
        const current = try directory.createFile(io, "CURRENT", .{ .truncate = true }); defer current.close(io);
        try current.writePositionalAll(io, &forged, 0);
    }
    var reopen = options(.existing); reopen.publication_fault = null;
    try expectZeroSyncRefusal(&tmp, directory, reopen, error.InvalidRun);
    {
        const current = try directory.createFile(io, "CURRENT", .{ .truncate = true }); defer current.close(io);
        try current.writePositionalAll(io, &original, 0);
    }
    db = try rural.database.Database.openNative(a, io, tmp.dir, "native", reopen);
    defer db.close();
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}
