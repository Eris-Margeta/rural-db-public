//! GAP-REC-FENCE oracle for the backup publication owner.
//! Injected file.sync failure is a process-local durability probe.
//! It is not a power cut and not macOS F_FULLFSYNC.
//! These functions are the runtime counterexample. They fail unless
//! recovery withholds a success result while checkpoint publication is
//! unresolved, then fences before any later acknowledgement.

const std = @import("std");
const rural = @import("rural");
const recovery = rural.service_recovery;
const Database = rural.database.Database;
const io = std.testing.io;
const a = std.testing.allocator;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

const Mode = enum { fail_directory_after_current_rename, record };
const leaf_max = 96;
const Observed = struct {
    kind: enum { file, directory },
    size: u64,
    name: [leaf_max]u8,
    name_len: u8,
};
const Opened = struct { handle: std.posix.fd_t, name: [leaf_max]u8, len: u8 };

const Probe = struct {
    threadlocal var mode: Mode = .fail_directory_after_current_rename;
    threadlocal var armed: bool = false;
    threadlocal var vtable: std.Io.VTable = undefined;
    threadlocal var trace: [24]Observed = undefined;
    threadlocal var trace_len: usize = 0;
    threadlocal var opened: [24]Opened = undefined;
    threadlocal var opened_len: usize = 0;

    fn reset(next: Mode) void {
        mode = next;
        armed = false;
        trace_len = 0;
        opened_len = 0;
    }
    fn ioFault() std.Io {
        var table = io.vtable.*;
        table.dirOpenFile = openFile;
        table.dirRename = rename;
        table.fileSync = sync;
        vtable = table;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }
    fn leaf(path: []const u8) []const u8 {
        const slash = std.mem.lastIndexOfScalar(u8, path, '/');
        return if (slash) |at| path[at + 1 ..] else path;
    }
    fn remember(file: std.Io.File, path: []const u8) void {
        if (mode != .record or opened_len == opened.len) return;
        const name = leaf(path);
        if (name.len > leaf_max) return;
        opened[opened_len] = .{ .handle = file.handle, .name = [_]u8{0} ** leaf_max, .len = @intCast(name.len) };
        @memcpy(opened[opened_len].name[0..name.len], name);
        opened_len += 1;
    }
    fn openedName(file: std.Io.File) []const u8 {
        var index = opened_len;
        while (index > 0) {
            index -= 1;
            if (opened[index].handle == file.handle) return opened[index].name[0..opened[index].len];
        }
        return "";
    }
    fn openFile(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, open_options: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        const file = try io.vtable.dirOpenFile(userdata, dir, path, open_options);
        remember(file, path);
        return file;
    }
    fn rename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        if (mode == .fail_directory_after_current_rename and std.mem.eql(u8, new_path, "CURRENT")) armed = true;
    }
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const stat = file.stat(io) catch return error.InputOutput;
        if (mode == .record and trace_len < trace.len) {
            const found = openedName(file);
            trace[trace_len] = .{
                .kind = if (stat.kind == .directory) .directory else .file,
                .size = stat.size,
                .name = [_]u8{0} ** leaf_max,
                .name_len = @intCast(found.len),
            };
            @memcpy(trace[trace_len].name[0..found.len], found);
            trace_len += 1;
        }
        // Stay armed. The publication sync and any same-call fence sync
        // must both fail, or a later successful directory sync could
        // acknowledge an outcome this call has not resolved.
        if (mode == .fail_directory_after_current_rename and armed and stat.kind == .directory) {
            return error.InputOutput;
        }
        return io.vtable.fileSync(userdata, file);
    }
};

fn artifactCount(dir: std.Io.Dir) !usize {
    var count: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (std.mem.startsWith(u8, entry.name, ".")) continue;
        if (std.mem.endsWith(u8, entry.name, ".rural")) count += 1;
    }
    return count;
}

fn nameIs(item: Observed, expected: []const u8) bool {
    return item.name_len == expected.len and std.mem.eql(u8, item.name[0..item.name_len], expected);
}

/// Journal is the handle opened before the probe, so that step is its size.
/// Image, manifest, and CURRENT must be the leaf names opened on database.io.
fn hasFence(journal_size: u64, image_name: []const u8, manifest_name: []const u8) bool {
    var stage: u8 = 0;
    for (Probe.trace[0..Probe.trace_len]) |item| {
        if (stage == 0 and item.kind == .file and item.size == journal_size) {
            stage = 1;
        } else if (stage == 1 and item.kind == .file and nameIs(item, image_name)) {
            stage = 2;
        } else if (stage == 2 and item.kind == .file and nameIs(item, manifest_name)) {
            stage = 3;
        } else if (stage == 3 and item.kind == .file and nameIs(item, "CURRENT")) {
            stage = 4;
        } else if (stage == 4 and item.kind == .directory) return true;
    }
    return false;
}

fn openWal(tmp: *std.testing.TmpDir, db: *Database, profile: *std.Io.Dir, owner: *recovery.Recovery) !void {
    db.* = try Database.open(a, io, tmp.dir, "source", options);
    errdefer db.close();
    profile.* = try tmp.dir.openDir(io, "source", .{ .iterate = true });
    errdefer profile.close(io);
    owner.* = try recovery.Recovery.init(a, io, profile.*);
}

pub fn unresolvedCheckpointDirectorySyncIsNotASuccessAck() !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db: Database = undefined;
    var profile: std.Io.Dir = undefined;
    var owner: recovery.Recovery = undefined;
    try openWal(&tmp, &db, &profile, &owner);
    defer db.close();
    defer profile.close(io);
    defer owner.deinit();
    const before = try db.status();
    const intent = recovery.backup_intents.Intent.init(before.store_id, before.receipt_epoch, .{91} ** 16);
    Probe.reset(.fail_directory_after_current_rename);
    db.io = Probe.ioFault();
    try std.testing.expectError(error.BackupPublicationUnknown, owner.executeBound(&db, intent));
    _ = try db.backend.wal.journal.dir.statFile(io, "CURRENT", .{});
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
    const reserved = (try owner.bindings.?.inventory(before.store_id, intent.id)).found.?.record;
    try std.testing.expectEqual(recovery.backup_intents.State.reserved, reserved.state);
}

pub fn unboundExecuteAlsoWithholdsUnresolvedCheckpointAck() !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db: Database = undefined;
    var profile: std.Io.Dir = undefined;
    var owner: recovery.Recovery = undefined;
    try openWal(&tmp, &db, &profile, &owner);
    defer profile.close(io);
    var owner_live = true;
    defer if (owner_live) owner.deinit();
    var db_live = true;
    defer if (db_live) db.close();
    const journal_size = (try db.backend.wal.journal.file.stat(io)).size;
    try std.testing.expect(journal_size != rural.checkpoint.current_size);
    Probe.reset(.fail_directory_after_current_rename);
    db.io = Probe.ioFault();
    try std.testing.expectError(error.BackupPublicationUnknown, owner.execute(&db, .{92} ** 16));
    _ = try db.backend.wal.journal.dir.statFile(io, "CURRENT", .{});
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));

    owner.deinit();
    owner_live = false;
    try db.closeChecked();
    db_live = false;
    db = try Database.open(a, io, tmp.dir, "source", options);
    db_live = true;
    owner = try recovery.Recovery.init(a, io, profile);
    owner_live = true;
    const journal_after = (try db.backend.wal.journal.file.stat(io)).size;
    try std.testing.expectEqual(journal_size, journal_after);
    const current = try rural.checkpoint.tryReadCurrent(a, io, db.backend.wal.journal.dir) orelse return error.InvalidCurrent;
    const image_name = rural.checkpoint.generationName("checkpoint-", current.generation);
    const manifest_name = rural.checkpoint.generationName("manifest-", current.generation);
    const store = db.backend.wal.journal.dir;
    const image_size = (try store.statFile(io, &image_name, .{})).size;
    const manifest_size = (try store.statFile(io, &manifest_name, .{})).size;
    try std.testing.expect(journal_size != image_size);
    try std.testing.expect(journal_size != manifest_size);
    try std.testing.expect(journal_size != rural.checkpoint.current_size);
    try std.testing.expect(image_size != manifest_size);
    try std.testing.expect(image_size != rural.checkpoint.current_size);
    try std.testing.expect(manifest_size != rural.checkpoint.current_size);
    Probe.reset(.record);
    db.io = Probe.ioFault();
    const replay = try owner.execute(&db, .{92} ** 16);
    try std.testing.expect(replay.replayed);
    try std.testing.expect(replay.checkpoint_publish == null);
    try std.testing.expect(hasFence(journal_size, &image_name, &manifest_name));
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));
}

pub fn retryRestartAndDuplicateFenceOneEffect() !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db: Database = undefined;
    var profile: std.Io.Dir = undefined;
    var owner: recovery.Recovery = undefined;
    try openWal(&tmp, &db, &profile, &owner);
    defer profile.close(io);
    var owner_live = true;
    defer if (owner_live) owner.deinit();
    var db_live = true;
    defer if (db_live) db.close();
    const before = try db.status();
    const intent = recovery.backup_intents.Intent.init(before.store_id, before.receipt_epoch, .{93} ** 16);
    const journal_size = (try db.backend.wal.journal.file.stat(io)).size;
    try std.testing.expect(journal_size != rural.checkpoint.current_size);
    Probe.reset(.fail_directory_after_current_rename);
    db.io = Probe.ioFault();
    try std.testing.expectError(error.BackupPublicationUnknown, owner.executeBound(&db, intent));
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));

    owner.deinit();
    owner_live = false;
    try db.closeChecked();
    db_live = false;
    db = try Database.open(a, io, tmp.dir, "source", options);
    db_live = true;
    owner = try recovery.Recovery.init(a, io, profile);
    owner_live = true;
    const journal_after = (try db.backend.wal.journal.file.stat(io)).size;
    try std.testing.expectEqual(journal_size, journal_after);
    const current = try rural.checkpoint.tryReadCurrent(a, io, db.backend.wal.journal.dir) orelse return error.InvalidCurrent;
    const image_name = rural.checkpoint.generationName("checkpoint-", current.generation);
    const manifest_name = rural.checkpoint.generationName("manifest-", current.generation);
    const store = db.backend.wal.journal.dir;
    const image_size = (try store.statFile(io, &image_name, .{})).size;
    const manifest_size = (try store.statFile(io, &manifest_name, .{})).size;
    try std.testing.expect(journal_size != image_size);
    try std.testing.expect(journal_size != manifest_size);
    try std.testing.expect(journal_size != rural.checkpoint.current_size);
    try std.testing.expect(image_size != manifest_size);
    try std.testing.expect(image_size != rural.checkpoint.current_size);
    try std.testing.expect(manifest_size != rural.checkpoint.current_size);
    Probe.reset(.record);
    db.io = Probe.ioFault();
    const replay = try owner.executeBound(&db, intent);
    try std.testing.expect(replay.replayed);
    try std.testing.expect(replay.checkpoint_publish == null);
    try std.testing.expect(hasFence(journal_size, &image_name, &manifest_name));
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));
    const captured = (try owner.bindings.?.inventory(before.store_id, intent.id)).found.?.record;
    try std.testing.expectEqual(recovery.backup_intents.State.captured, captured.state);

    const again = try owner.executeBound(&db, intent);
    try std.testing.expect(again.replayed);
    try std.testing.expect(again.checkpoint_publish == null);
    try std.testing.expectEqual(replay.manifest, again.manifest);
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    var changed = intent;
    changed.epoch = before.receipt_epoch + 1;
    try std.testing.expectError(error.IdempotencyConflict, owner.executeBound(&db, changed));
    try std.testing.expectEqual(@as(usize, 1), try artifactCount(owner.directory));
}
