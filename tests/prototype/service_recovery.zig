const std = @import("std");
const rural = @import("rural");
const recovery = rural.service_recovery;
const Database = rural.database.Database;
const io = std.testing.io;
const a = std.testing.allocator;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

test "backup quota preserves retry manifest across subsequent writes and owner reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options);
    defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{});
    defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    const first = try owner.execute(&db, .{1} ** 16);
    try std.testing.expect(!first.replayed);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "later" } }} } };
    const status = try db.status();
    _ = try db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{9} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    for (2..5) |id| _ = try owner.execute(&db, .{@as(u8, @intCast(id))} ** 16);
    try std.testing.expectError(error.BackupQuotaExceeded, owner.execute(&db, .{5} ** 16));
    owner.deinit();
    owner = try recovery.Recovery.init(a, io, profile);
    defer owner.deinit();
    const retry = try owner.execute(&db, .{1} ** 16);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(first.manifest, retry.manifest);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

test "dedicated busy gate does not gate database mutations" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options);
    defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{});
    defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    defer owner.deinit();
    try std.testing.expect(owner.gate.tryLock());
    defer owner.gate.unlock(io);
    try std.testing.expectError(error.BackupBusy, owner.execute(&db, .{1} ** 16));
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "value" } }} } };
    const status = try db.status();
    _ = try db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{9} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
}

test "overlapping backup cancel leaves no staging artifact and later backup succeeds" {
    // Concurrent backup admission is refused with BackupBusy while the gate is
    // held; that is the cancellation/refusal boundary for overlapping backup.
    // The checkpoint-aware backup lifecycle is not tested here.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options);
    defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{});
    defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    defer owner.deinit();
    const before = (try db.status()).sequence;
    try std.testing.expect(owner.gate.tryLock());
    try std.testing.expectError(error.BackupBusy, owner.execute(&db, .{1} ** 16));
    // No half-published staging while the overlapping attempt is refused.
    var it = owner.directory.iterate();
    while (try it.next(io)) |entry| {
        try std.testing.expect(!std.mem.startsWith(u8, entry.name, ".rural-backup-staging-"));
    }
    try std.testing.expectEqual(before, (try db.status()).sequence);
    owner.gate.unlock(io);
    const first = try owner.execute(&db, .{1} ** 16);
    try std.testing.expect(!first.replayed);
    const retry = try owner.execute(&db, .{1} ** 16);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(first.manifest, retry.manifest);
}

test "unknown entries staging collisions and oversized files fail without cleanup" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options);
    defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{});
    defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    defer owner.deinit();
    const cases = [_]struct { name: []const u8, size: u64, expected: anyerror }{
        .{ .name = "unexpected", .size = 0, .expected = error.UnsafeBackupEntry },
        .{ .name = ".rural-backup-staging-01010101010101010101010101010101.rural", .size = 0, .expected = error.PathAlreadyExists },
        .{ .name = "02020202020202020202020202020202.rural", .size = recovery.max_backup_bytes + 1, .expected = error.BackupLimitExceeded },
    };
    for (cases) |case| {
        const file = try owner.directory.createFile(io, case.name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        try file.setLength(io, case.size);
        file.close(io);
        try std.testing.expectError(case.expected, owner.execute(&db, .{1} ** 16));
        try std.testing.expectEqual(case.size, (try owner.directory.statFile(io, case.name, .{})).size);
        try owner.directory.deleteFile(io, case.name);
    }
}

const SyncProbe = struct {
    var owner: *recovery.Recovery = undefined;
    var db: *Database = undefined;
    var calls: usize = 0;
    var mutation_completed: bool = false;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        calls += 1;
        if (calls == 1) {
            // Artifact sync remains suspended throughout nested CRUD and admission.
            const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "during-sync", .value = "committed" } }} } };
            const status = db.status() catch return error.Unexpected;
            _ = db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{8} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command }) catch return error.Unexpected;
            var snapshot = db.snapshot(1, status.context) catch return error.Unexpected;
            defer snapshot.deinit();
            if (!std.mem.eql(u8, snapshot.get("during-sync") orelse return error.Unexpected, "committed")) return error.Unexpected;
            if (owner.execute(db, .{7} ** 16)) |_| return error.Unexpected else |err| if (err != error.BackupBusy) return error.Unexpected;
            mutation_completed = true;
        }
        if (calls == 2) return error.InputOutput;
        return io.vtable.fileSync(userdata, file);
    }
};

test "CRUD progresses during suspended artifact sync and uncertain publication retries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options);
    defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{});
    defer profile.close(io);
    var vtable = io.vtable.*;
    vtable.fileSync = SyncProbe.sync;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var owner = try recovery.Recovery.init(a, io, profile);
    owner.io = fault_io;
    defer owner.deinit();
    SyncProbe.owner = &owner;
    SyncProbe.db = &db;
    SyncProbe.calls = 0;
    SyncProbe.mutation_completed = false;
    try std.testing.expectError(error.BackupPublicationUnknown, owner.execute(&db, .{1} ** 16));
    try std.testing.expect(SyncProbe.mutation_completed);
    owner.io = io;
    const retry = try owner.execute(&db, .{1} ** 16);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(@as(u64, 0), retry.manifest.last_sequence);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

const InitFault = struct {
    fn sync(_: ?*anyopaque, _: std.Io.File) std.Io.File.SyncError!void {
        return error.InputOutput;
    }
};

test "initialization requires profile directory sync and refuses unsafe paths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "profile", .fromMode(0o700));
    const profile = try tmp.dir.openDir(io, "profile", .{});
    defer profile.close(io);
    var vtable = io.vtable.*;
    vtable.fileSync = InitFault.sync;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    try std.testing.expectError(error.InputOutput, recovery.Recovery.init(a, fault_io, profile));
    var owner = try recovery.Recovery.init(a, io, profile);
    owner.deinit();
    // Condition: the handle must allow fchmod. On Linux a directory opened without `.iterate` is an O_PATH
    // handle, which fchmod refuses with BADF; with `.iterate` the test runs on every system.
    const backups = try profile.openDir(io, "backups", .{ .iterate = true });
    try backups.setPermissions(io, .fromMode(0o755));
    try std.testing.expectEqual(@as(u32, 0o755), @as(u32, @intCast((try backups.stat(io)).permissions.toMode() & 0o777)));
    backups.close(io);
    try std.testing.expectError(error.UnsafeBackupDirectory, recovery.Recovery.init(a, io, profile));
    try profile.deleteDir(io, "backups");
    try profile.symLink(io, ".", "backups", .{ .is_directory = true });
    if (recovery.Recovery.init(a, io, profile)) |value| {
        var unexpected = value;
        unexpected.deinit();
        return error.UnsafeLinkAccepted;
    } else |_| {}
}

test "artifact symlink is not followed or removed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options);
    defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{});
    defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    defer owner.deinit();
    const name = "01010101010101010101010101010101.rural";
    try owner.directory.symLink(io, "../journal.rural", name, .{});
    try std.testing.expectError(error.UnsafeBackupFile, owner.execute(&db, .{1} ** 16));
    try std.testing.expectEqual(std.Io.File.Kind.sym_link, (try owner.directory.statFile(io, name, .{ .follow_symlinks = false })).kind);
}

const PublishAfterBackupFault = struct {
    threadlocal var renames: usize = 0;
    threadlocal var fail_at: usize = 1;
    threadlocal var vtable: std.Io.VTable = undefined;
    fn replace(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        renames += 1;
        // Publishing a checkpoint renames its image, its manifest and CURRENT (docs/storage.md).
        // Backup publication uses Recovery.io and is unaffected. A failed CURRENT rename is uncertain, so the
        // service reads CURRENT back and reports that the checkpoint is absent.
        if (renames == fail_at) return error.HardwareFailure;
        return io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
    }
    fn faultIo() std.Io {
        var table = io.vtable.*;
        table.dirRename = replace;
        vtable = table;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }
};

test "post-backup checkpoint publish failure is reported not swallowed" {
    for ([_][]const u8{ "HardwareFailure", "HardwareFailure", "checkpoint_absent_after_fence" }, 1..) |expected, fail_at| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try Database.open(a, io, tmp.dir, "source", options);
        defer db.close();
        const profile = try tmp.dir.openDir(io, "source", .{});
        defer profile.close(io);
        var owner = try recovery.Recovery.init(a, io, profile);
        defer owner.deinit();
        PublishAfterBackupFault.renames = 0;
        PublishAfterBackupFault.fail_at = fail_at;
        db.io = PublishAfterBackupFault.faultIo();
        const result = try owner.execute(&db, .{1} ** 16);
        try std.testing.expect(!result.replayed);
        const outcome = result.checkpoint_publish orelse return error.PublishOutcomeMissing;
        try std.testing.expect(outcome == .failed);
        try std.testing.expectEqualStrings(expected, outcome.failed);
        try std.testing.expectEqual(fail_at, PublishAfterBackupFault.renames);
        // Backup artifact remains; CURRENT was not installed.
        _ = try owner.directory.statFile(io, &result.name, .{});
        try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(io, "CURRENT", .{}));
    }
}

test "online backup binding preserves original after rotation retirement and owner reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options); defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{}); defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    var owner_live = true; defer if (owner_live) owner.deinit();
    const initial = try db.status();
    const original = recovery.backup_intents.Intent.init(initial.store_id, initial.receipt_epoch, .{31} ** 16);
    const first = try owner.executeBound(&db, original);
    try std.testing.expect(!first.replayed);
    const bytes = try owner.directory.readFileAlloc(io, &first.name, a, .limited(recovery.max_backup_bytes)); defer a.free(bytes);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "later", .value = "not-in-original" } }} } };
    _ = try db.transact(initial.store_id, .{ .receipt_epoch = initial.receipt_epoch, .context = initial.context,
        .request_id = .{32} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const rotate: rural.state_engine.Command = .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } };
    _ = try db.transact(initial.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context,
        .request_id = .{33} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(rotate), .command = rotate });
    try std.testing.expectError(error.SealedEpoch, owner.executeBound(&db, recovery.backup_intents.Intent.init(initial.store_id, 1, .{34} ** 16)));
    var changed = original; changed.epoch = 2;
    try std.testing.expectError(error.IdempotencyConflict, owner.executeBound(&db, changed));
    changed = original; changed.logical[0] ^= 1;
    try std.testing.expectError(error.IdempotencyConflict, owner.executeBound(&db, changed));
    const retire: rural.state_engine.Command = .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } };
    _ = try db.transact(initial.store_id, .{ .receipt_epoch = 2, .context = (try db.status()).context,
        .request_id = .{35} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(retire), .command = retire });
    const before = try db.status();
    try std.testing.expectError(error.ReceiptExpired, owner.executeBound(&db, recovery.backup_intents.Intent.init(initial.store_id, 1, .{36} ** 16)));
    try std.testing.expectError(error.FutureEpoch, owner.executeBound(&db, recovery.backup_intents.Intent.init(initial.store_id, 4, .{37} ** 16)));
    owner.deinit(); owner_live = false;
    try db.closeChecked();
    db = try Database.open(a, io, tmp.dir, "source", options);
    try std.testing.expectEqual(initial.store_id, (try db.status()).store_id);
    owner = try recovery.Recovery.init(a, io, profile); owner_live = true;
    const replay = try owner.executeBound(&db, original);
    try std.testing.expect(replay.replayed); try std.testing.expectEqual(first.manifest, replay.manifest);
    const retained = try owner.directory.readFileAlloc(io, &first.name, a, .limited(recovery.max_backup_bytes)); defer a.free(retained);
    try std.testing.expectEqualSlices(u8, bytes, retained);
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence); try std.testing.expectEqual(before.receipts, after.receipts);
    try owner.directory.deleteFile(io, &first.name);
    try std.testing.expectError(error.BackupPublicationUnknown, owner.executeBound(&db, original));
    changed = original; changed.epoch = after.receipt_epoch;
    try std.testing.expectError(error.IdempotencyConflict, owner.executeBound(&db, changed));
}

test "invalid new epoch has no ledger initialization and legacy final stays unbound" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options); defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{}); defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile); defer owner.deinit();
    const status = try db.status();
    try std.testing.expectError(error.FutureEpoch, owner.executeBound(&db, recovery.backup_intents.Intent.init(status.store_id, status.receipt_epoch + 1, .{41} ** 16)));
    try std.testing.expectError(error.FileNotFound, profile.statFile(io, "backup-intents", .{ .follow_symlinks = false }));
    const legacy = try owner.execute(&db, .{42} ** 16);
    try std.testing.expectError(error.BackupBindingUnbound, owner.executeBound(&db, recovery.backup_intents.Intent.init(status.store_id, status.receipt_epoch, .{42} ** 16)));
    try std.testing.expectError(error.FileNotFound, profile.statFile(io, "backup-intents", .{ .follow_symlinks = false }));
    _ = try owner.directory.statFile(io, &legacy.name, .{});
}

const ReserveFixture = struct {
    ledger: *recovery.backup_intents.Ledger,
    intent: recovery.backup_intents.Intent,
    fn reserve(context: *anyopaque) anyerror!void {
        const self: *ReserveFixture = @ptrCast(@alignCast(context)); try self.ledger.reserve(self.intent);
    }
};
test "reserved missing final survives database reopen and never recaptures" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options); defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{}); defer profile.close(io);
    var ledger = try recovery.backup_intents.Ledger.init(io, profile);
    const status = try db.status();
    const pending = recovery.backup_intents.Intent.init(status.store_id, status.receipt_epoch, .{51} ** 16);
    var fixture: ReserveFixture = .{ .ledger = &ledger, .intent = pending };
    try db.reserveBackupIntent(status.store_id, status.receipt_epoch, .{ .context = &fixture, .reserve = ReserveFixture.reserve });
    ledger.deinit(); try db.closeChecked();
    db = try Database.open(a, io, tmp.dir, "source", options);
    var owner = try recovery.Recovery.init(a, io, profile); defer owner.deinit();
    try std.testing.expectError(error.BackupPublicationUnknown, owner.executeBound(&db, pending));
    try std.testing.expectError(error.BackupPublicationUnknown, owner.executeBound(&db, pending));
    var it = owner.directory.iterate(); try std.testing.expect((try it.next(io)) == null);
    try std.testing.expectEqual(status.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(status.receipts, (try db.status()).receipts);
}
const BoundPublishFault = struct {
    var target: std.Io.File.INode = undefined;
    var fail: bool = false;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const stat = file.stat(io) catch return error.InputOutput;
        if (fail and stat.kind == .directory and stat.inode == target) { fail = false; return error.InputOutput; }
        return io.vtable.fileSync(userdata, file);
    }
};
test "bound published uncertainty reconciles original final after actual reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options); defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{}); defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile);
    var owner_live = true; defer if (owner_live) owner.deinit();
    const status = try db.status();
    const pending = recovery.backup_intents.Intent.init(status.store_id, status.receipt_epoch, .{61} ** 16);
    var table = io.vtable.*; table.fileSync = BoundPublishFault.sync;
    owner.io = .{ .userdata = io.userdata, .vtable = &table };
    BoundPublishFault.target = (try owner.directory.stat(io)).inode; BoundPublishFault.fail = true;
    try std.testing.expectError(error.BackupPublicationUnknown, owner.executeBound(&db, pending));
    const reserved = (try owner.bindings.?.inventory(status.store_id, pending.id)).found.?.record;
    try std.testing.expectEqual(recovery.backup_intents.State.reserved, reserved.state);
    owner.deinit(); owner_live = false; try db.closeChecked();
    db = try Database.open(a, io, tmp.dir, "source", options);
    owner = try recovery.Recovery.init(a, io, profile); owner_live = true;
    const replay = try owner.executeBound(&db, pending);
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(status.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(status.receipts, (try db.status()).receipts);
    const captured = (try owner.bindings.?.inventory(status.store_id, pending.id)).found.?.record;
    try std.testing.expectEqual(recovery.backup_intents.State.captured, captured.state);
    const file = try owner.directory.openFile(io, &replay.name, .{ .mode = .read_write }); defer file.close(io);
    var byte: [1]u8 = undefined; _ = try file.readPositionalAll(io, &byte, 0); byte[0] ^= 1; try file.writePositionalAll(io, &byte, 0);
    if (owner.executeBound(&db, pending)) |_| return error.TamperedBackupAccepted else |_| {}
    try std.testing.expectEqual(status.sequence, (try db.status()).sequence);
}
test "paged bound backup refuses before ledger effects" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    var db = try Database.openNative(a, io, tmp.dir, "native", .{
        .mode = .create, .store_id = .{71} ** 16, .incarnation = .{72} ** 16, .receipt_cap = 16,
        .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 16 * 1024 * 1024,
    }); defer db.close();
    const profile = try tmp.dir.openDir(io, "native", .{}); defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile); defer owner.deinit();
    try std.testing.expectError(error.UnsupportedNativeOperation, owner.executeBound(&db, recovery.backup_intents.Intent.init(.{72} ** 16, 1, .{73} ** 16)));
    try std.testing.expectError(error.FileNotFound, profile.statFile(io, "backup-intents", .{}));
}

const RotateDuringArchiveSync = struct {
    var database: *Database = undefined;
    var rotated: bool = false;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const stat = file.stat(io) catch return error.InputOutput;
        if (!rotated and stat.kind == .file and stat.size >= 8) {
            var magic: [8]u8 = undefined;
            if ((file.readPositionalAll(io, &magic, 0) catch return error.InputOutput) == magic.len and std.mem.eql(u8, &magic, "RURALBK1")) {
                // This is archive streaming, never the reservation callback.
                // Observe the real writer gate released before performing a
                // genuine fresh rotation while this admitted backup completes.
                if (!database.writer_mutex.tryLock()) return error.InputOutput;
                database.writer_mutex.unlock(io);
                const status = database.status() catch return error.InputOutput;
                const command: rural.state_engine.Command = .{ .rotate_receipts = .{ .expected_active = status.receipt_epoch, .new_floor = status.receipt_floor } };
                _ = database.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context,
                    .request_id = .{81} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command }) catch return error.InputOutput;
                rotated = true;
            }
        }
        return io.vtable.fileSync(userdata, file);
    }
};
test "admitted original backup finishes after genuine rotation during unlocked archive sync" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "source", options); defer db.close();
    const profile = try tmp.dir.openDir(io, "source", .{}); defer profile.close(io);
    var owner = try recovery.Recovery.init(a, io, profile); defer owner.deinit();
    var table = io.vtable.*; table.fileSync = RotateDuringArchiveSync.sync;
    owner.io = .{ .userdata = io.userdata, .vtable = &table };
    RotateDuringArchiveSync.database = &db; RotateDuringArchiveSync.rotated = false;
    const initial = try db.status();
    const intent = recovery.backup_intents.Intent.init(initial.store_id, initial.receipt_epoch, .{82} ** 16);
    const first = try owner.executeBound(&db, intent);
    try std.testing.expect(RotateDuringArchiveSync.rotated);
    try std.testing.expect(!first.replayed);
    try std.testing.expectEqual(@as(u64, 0), first.manifest.last_sequence);
    const current = try db.status();
    try std.testing.expectEqual(@as(u64, 2), current.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 1), current.sequence);
    const binding = (try owner.bindings.?.inventory(initial.store_id, intent.id)).found.?.record;
    try std.testing.expectEqual(intent, binding.intent);
    try std.testing.expectEqual(recovery.backup_intents.State.captured, binding.state);
    const replay = try owner.executeBound(&db, intent);
    try std.testing.expect(replay.replayed); try std.testing.expectEqual(first.manifest, replay.manifest);
    try std.testing.expectEqual(current.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(current.receipts, (try db.status()).receipts);
}

const gap_rec_fence = @import("gap_rec_fence");

test "GAP-REC-FENCE unresolved checkpoint directory sync is not a success ACK" {
    try gap_rec_fence.unresolvedCheckpointDirectorySyncIsNotASuccessAck();
}

test "GAP-REC-FENCE unbound execute withholds unresolved checkpoint ACK" {
    try gap_rec_fence.unboundExecuteAlsoWithholdsUnresolvedCheckpointAck();
}

test "GAP-REC-FENCE retry restart and duplicate fence one effect" {
    try gap_rec_fence.retryRestartAndDuplicateFenceOneEffect();
}
