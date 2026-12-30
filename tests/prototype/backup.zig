const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;
const backup = rural.backup;
const restore = rural.restore;

const options: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
};

fn request(db: *Database, id: u8, command: state.Command) !state.Request {
    return .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
}

test "backup captures validated history and restore replays only into a new directory" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const first = try source.transact(source.store_id, try request(&source, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "record", .value = "first" } }},
    } }));
    _ = try source.transact(source.store_id, try request(&source, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    _ = try source.transact(source.store_id, try request(&source, 3, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 1,
        .mutations = &.{.{ .put = .{ .key = "record", .value = "changed" } }},
    } }));
    const source_before = try source.status();
    const manifest = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqual(source_before.sequence, manifest.last_sequence);
    try std.testing.expectEqual(source_before.sequence, (try source.status()).sequence);

    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", options, 1024 * 1024);
    defer restored.database.close();
    try std.testing.expectEqual(source_before.sequence, (try restored.database.status()).sequence);
    // A clear WAL restore publishes a fresh store identity
    // with an empty retry ledger and floor = captured sequence + 1 (docs/storage.md; tests/prototype/restore_lifecycle.zig:31-33).
    // Was: expectEqual(first.receipt, restored.receipt(restored id, 1, {1}**16).?)
    try std.testing.expectEqual(@as(u64, 1), first.receipt.sequence);
    try std.testing.expectError(error.WrongStore, restored.database.receipt(source.store_id, 1, .{1} ** 16, (try restored.database.status()).context));
    try std.testing.expectEqual(@as(?state.Receipt, null), try restored.database.receipt(restored.database.store_id, 1, .{1} ** 16, (try restored.database.status()).context));
    try std.testing.expectEqual(source_before.sequence + 1, (try restored.database.status()).receipt_sequence_floor);
    var parent = try restored.database.snapshot(1, (try restored.database.status()).context);
    defer parent.deinit();
    var child = try restored.database.snapshot(2, (try restored.database.status()).context);
    defer child.deinit();
    try std.testing.expectEqualStrings("changed", parent.get("record").?);
    try std.testing.expectEqualStrings("first", child.get("record").?);
    try std.testing.expectError(error.PathAlreadyExists, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", options, 1024 * 1024));
}

test "backup retention across advance" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original = "before\n\x1b\"";
    const updated = "after";
    const limit = 1024 * 1024;

    const restored_id = blk: {
        var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
        defer source.close();
        const create = try request(&source, 1, .{ .batch = .{
            .branch_id = 1,
            .expected_head = 0,
            .mutations = &.{.{ .create = .{ .key = "record", .value = original } }},
        } });
        const first = try source.transact(source.store_id, create);
        var retained = try source.snapshot(1, (try source.status()).context);
        defer retained.deinit();
        const capture = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = limit });
        try std.testing.expectEqual(retained.head, capture.last_sequence);
        try std.testing.expectEqual(source.store_id, capture.store_id);

        _ = try source.transact(source.store_id, try request(&source, 2, .{ .batch = .{
            .branch_id = 1,
            .expected_head = retained.head,
            .mutations = &.{.{ .put = .{ .key = "record", .value = updated } }},
        } }));
        var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", options, limit);
        defer restored.database.close();
        const status = try restored.database.status();
        try std.testing.expect(!std.mem.eql(u8, &source.store_id, &status.store_id));
        try std.testing.expectEqual(capture.last_sequence + 1, status.receipt_sequence_floor);
        try std.testing.expectError(error.WrongStore, restored.database.receipt(source.store_id, create.receipt_epoch, create.request_id, status.context));
        try std.testing.expectEqual(@as(?state.Receipt, null), try restored.database.receipt(status.store_id, create.receipt_epoch, create.request_id, status.context));
        const source_context = (try source.status()).context;
        try std.testing.expectEqual(first.receipt, (try source.receipt(source.store_id, create.receipt_epoch, create.request_id, source_context)).?);

        var live = try source.snapshot(1, source_context);
        defer live.deinit();
        var view = try restored.database.snapshot(1, status.context);
        defer view.deinit();
        try std.testing.expect(std.mem.eql(u8, updated, live.get("record").?));
        try std.testing.expect(std.mem.eql(u8, original, retained.get("record").?));
        try std.testing.expect(std.mem.eql(u8, original, view.get("record").?));
        break :blk status.store_id;
    };

    // Read from disk again after the retained snapshot and both stores have closed.
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "restored", options);
    defer reopened.close();
    try std.testing.expectEqual(restored_id, reopened.store_id);
    var view = try reopened.snapshot(1, (try reopened.status()).context);
    defer view.deinit();
    try std.testing.expect(std.mem.eql(u8, original, view.get("record").?));
}

fn artifactDigest(dir: std.Io.Dir, name: []const u8, limit: usize) ![32]u8 {
    const bytes = try dir.readFileAlloc(std.testing.io, name, std.testing.allocator, .limited(limit));
    defer std.testing.allocator.free(bytes);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return digest;
}

test "C0116 artifact outlives source branch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const artifact = "capture.rural";
    const limit = 1024 * 1024;
    const branch = 3;
    const original = "branch before drop\n\x1b\"";
    const later = "parent after capture";
    const captured_head, const captured_digest = source_store: {
        var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
        defer source.close();
        const fork = try source.transact(source.store_id, try request(&source, 1, .{ .fork = .{
            .source_branch_id = 1,
            .target_branch_id = branch,
            .expected_source_head = 0,
        } }));
        _ = try source.transact(source.store_id, try request(&source, 2, .{ .batch = .{
            .branch_id = branch,
            .expected_head = fork.receipt.head,
            .mutations = &.{.{ .create = .{ .key = "record", .value = original } }},
        } }));

        const head, const digest = capture: {
            var reader = try source.snapshot(branch, (try source.status()).context);
            defer reader.deinit();
            try std.testing.expect(std.mem.eql(u8, original, reader.get("record") orelse return error.MissingSourceRecord));
            _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, artifact, .{ .max_backup_bytes = limit });
            break :capture .{ reader.head, try artifactDigest(tmp.dir, artifact, limit) };
        };

        try appendRecord(&source, 3, 0, "record", later);
        _ = try source.transact(source.store_id, try request(&source, 4, .{ .drop = .{ .branch_id = branch, .expected_head = head } }));
        const context = (try source.status()).context;
        if (source.snapshot(branch, context)) |snapshot| {
            var unexpected = snapshot;
            unexpected.deinit();
            return error.DroppedBranchReadable;
        } else |err| try std.testing.expectEqual(error.BranchDeleted, err);
        var parent = try source.snapshot(1, context);
        defer parent.deinit();
        try std.testing.expect(std.mem.eql(u8, later, parent.get("record") orelse return error.MissingControlRecord));
        break :source_store .{ head, digest };
    };

    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, artifact, "restored", options, limit);
    defer restored.database.close();
    var recovered = try restored.database.snapshot(branch, (try restored.database.status()).context);
    defer recovered.deinit();
    try std.testing.expectEqual(captured_head, recovered.head);
    try std.testing.expect(std.mem.eql(u8, original, recovered.get("record") orelse return error.MissingRestoredRecord));
    try std.testing.expectEqual(captured_digest, try artifactDigest(tmp.dir, artifact, limit));
}

test "backup version 1 refuses without destination or artifact mutation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    _ = try source.transact(source.store_id, try request(&source, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "record", .value = "legacy" } }},
    } }));
    const captured = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "v2.rural", .{ .max_backup_bytes = 1024 * 1024 });
    const v2 = try tmp.dir.readFileAlloc(std.testing.io, "v2.rural", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(v2);
    const payload = v2[backup.header_size..];
    var v1_header: [backup.header_size_v1]u8 = undefined;
    @memcpy(v1_header[0..backup.magic.len], backup.magic);
    std.mem.writeInt(u32, v1_header[8..12], backup.format_version_v1, .little);
    std.mem.writeInt(u64, v1_header[12..20], payload.len, .little);
    @memcpy(v1_header[20..36], &captured.store_id);
    std.mem.writeInt(u64, v1_header[36..44], captured.last_sequence, .little);
    @memcpy(v1_header[44..76], &captured.checksum);
    var out = try tmp.dir.createFile(std.testing.io, "v1.rural", .{
        .read = true,
        .truncate = true,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer out.close(std.testing.io);
    try out.writePositionalAll(std.testing.io, &v1_header, 0);
    try out.writePositionalAll(std.testing.io, payload, backup.header_size_v1);
    try out.sync(std.testing.io);

    const original = try tmp.dir.readFileAlloc(std.testing.io, "v1.rural", std.testing.allocator, .limited(1024 * 1024)); defer std.testing.allocator.free(original);
    if (restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "v1.rural", "restored-v1", options, 1024 * 1024)) |value| { var accepted = value; accepted.database.close(); return error.ExpectedUnsupportedBackupVersion; } else |err| try std.testing.expectEqual(error.UnsupportedBackupVersion, err);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(std.testing.io, "restored-v1", .{}));
    const retained = try tmp.dir.readFileAlloc(std.testing.io, "v1.rural", std.testing.allocator, .limited(1024 * 1024)); defer std.testing.allocator.free(retained);
    try std.testing.expectEqualSlices(u8, original, retained);
}

test "truncated and checksum-corrupt backups fail before a destination is created" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    _ = try source.transact(source.store_id, try request(&source, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "record", .value = "value" } }},
    } }));
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = 1024 * 1024 });
    var file = try tmp.dir.openFile(std.testing.io, "capture.rural", .{ .mode = .read_write, .allow_directory = false });
    defer file.close(std.testing.io);
    try file.setLength(std.testing.io, backup.header_size - 1);
    try file.sync(std.testing.io);
    try std.testing.expectError(error.TruncatedBackup, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "truncated", options, 1024 * 1024));

    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "checksum.rural", .{ .max_backup_bytes = 1024 * 1024 });
    var corrupt = try tmp.dir.openFile(std.testing.io, "checksum.rural", .{ .mode = .read_write, .allow_directory = false });
    defer corrupt.close(std.testing.io);
    try corrupt.writePositionalAll(std.testing.io, "X", backup.header_size);
    try corrupt.sync(std.testing.io);
    try std.testing.expectError(error.BackupChecksumMismatch, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "checksum.rural", "corrupt", options, 1024 * 1024));
}

fn expectAbsent(dir: std.Io.Dir, name: []const u8) !void {
    if (dir.openFile(std.testing.io, name, .{})) |file| {
        file.close(std.testing.io);
        return error.UnexpectedFile;
    } else |err| try std.testing.expectEqual(error.FileNotFound, err);
}

test "backup budget includes framing at exact and insufficient boundaries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    var replay = try source.captureLog();
    defer replay.deinit();
    const total = replay.bytes.len + backup.header_size;
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "exact", .{ .max_backup_bytes = total });
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "exact", "restored", options, total);
    defer restored.database.close();
    try std.testing.expectError(error.BackupLimitExceeded, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "short", .{ .max_backup_bytes = total - 1 }));
    try expectAbsent(tmp.dir, "short");
    try expectAbsent(tmp.dir, ".rural-backup-staging-short");
    try std.testing.expectError(error.BackupLimitExceeded, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "zero", .{ .max_backup_bytes = 0 }));
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "maximum", .{ .max_backup_bytes = std.math.maxInt(usize) });
}

const BackupFaults = struct {
    var canceled_write = false;
    threadlocal var partial_write: bool = false;
    threadlocal var directory_sync: bool = false;
    threadlocal var failing_write: ?usize = null;

    fn write(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        if (canceled_write) {
            canceled_write = false;
            return error.Canceled;
        }
        if (failing_write) |n| {
            failing_write = if (n == 0) null else n - 1;
            if (n == 0) return error.InputOutput;
        }
        if (partial_write) {
            partial_write = false;
            _ = try std.testing.io.vtable.fileWritePositional(userdata, file, &.{}, &.{data[0][0..@min(7, data[0].len)]}, 1, offset);
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (directory_sync and (file.stat(std.testing.io) catch return error.InputOutput).kind == .directory)
            return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "backup partial write cleanup permits same name retry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = BackupFaults.write;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    BackupFaults.partial_write = true;
    defer BackupFaults.partial_write = false;
    try std.testing.expectError(error.InputOutput, backup.create(std.testing.allocator, io, &source, tmp.dir, "retry", .{ .max_backup_bytes = 1024 * 1024 }));
    try expectAbsent(tmp.dir, ".rural-backup-staging-retry");
    try expectAbsent(tmp.dir, "retry");
    _ = try backup.create(std.testing.allocator, io, &source, tmp.dir, "retry", .{ .max_backup_bytes = 1024 * 1024 });
}

test "backup rename conflict cleans owned staging and preserves existing artifacts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const final = try tmp.dir.createFile(std.testing.io, "existing", .{ .read = true, .exclusive = true });
    defer final.close(std.testing.io);
    try final.writePositionalAll(std.testing.io, "sentinel", 0);
    try std.testing.expectError(error.PathAlreadyExists, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "existing", .{ .max_backup_bytes = 1024 * 1024 }));
    try expectAbsent(tmp.dir, ".rural-backup-staging-existing");
    var bytes: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 8), try final.readPositionalAll(std.testing.io, &bytes, 0));
    try std.testing.expectEqualStrings("sentinel", &bytes);
    try tmp.dir.deleteFile(std.testing.io, "existing");
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "existing", .{ .max_backup_bytes = 1024 * 1024 });
    const prior = try tmp.dir.createFile(std.testing.io, ".rural-backup-staging-prior", .{ .read = true, .exclusive = true });
    defer prior.close(std.testing.io);
    try prior.writePositionalAll(std.testing.io, "sentinel", 0);
    try std.testing.expectError(error.PathAlreadyExists, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "prior", .{ .max_backup_bytes = 1024 * 1024 }));
    try std.testing.expectEqual(@as(usize, 8), try prior.readPositionalAll(std.testing.io, &bytes, 0));
    try std.testing.expectEqualStrings("sentinel", &bytes);
}

test "backup directory sync uncertainty preserves the published capture" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = BackupFaults.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    BackupFaults.directory_sync = true;
    defer BackupFaults.directory_sync = false;
    try std.testing.expectError(error.BackupPublicationUnknown, backup.create(std.testing.allocator, io, &source, tmp.dir, "published", .{ .max_backup_bytes = 1024 * 1024 }));
    try expectAbsent(tmp.dir, ".rural-backup-staging-published");
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "published", "restored", options, 1024 * 1024);
    defer restored.database.close();
}

test "backup rejects insufficient budget before journal allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var source = try Database.open(failing.allocator(), std.testing.io, tmp.dir, "source", options);
    defer source.close();
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.BackupLimitExceeded, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "bounded", .{ .max_backup_bytes = backup.header_size }));
}

test "restore refuses publicly readable artifact" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture", .{ .max_backup_bytes = 1024 * 1024 });
    const file = try tmp.dir.openFile(std.testing.io, "capture", .{ .mode = .read_write });
    defer file.close(std.testing.io);
    try file.setPermissions(std.testing.io, .fromMode(0o644));
    try std.testing.expectError(error.UnsafeBackupFile, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture", "restored", options, 1024 * 1024));
}

test "retry resyncs original artifact after source changes and rejects foreign store" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const original = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture", .{ .max_backup_bytes = 1024 * 1024 });
    _ = try source.transact(source.store_id, try request(&source, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "later", .value = "later" } }} } }));
    const replayed = try backup.inspectAndSync(std.testing.allocator, std.testing.io, tmp.dir, "capture", original.store_id, options.journal.max_payload, 1024 * 1024);
    try std.testing.expectEqualDeep(original, replayed);
    try std.testing.expect((try source.status()).sequence > replayed.last_sequence);
    var foreign = original.store_id;
    foreign[0] ^= 1;
    try std.testing.expectError(error.ForeignBackupStore, backup.inspectAndSync(std.testing.allocator, std.testing.io, tmp.dir, "capture", foreign, options.journal.max_payload, 1024 * 1024));
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = BackupFaults.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    BackupFaults.directory_sync = true;
    defer BackupFaults.directory_sync = false;
    try std.testing.expectError(error.BackupPublicationUnknown, backup.inspectAndSync(std.testing.allocator, io, tmp.dir, "capture", original.store_id, options.journal.max_payload, 1024 * 1024));
    try std.testing.expectEqualDeep(original, try backup.inspectAndSync(std.testing.allocator, std.testing.io, tmp.dir, "capture", original.store_id, options.journal.max_payload, 1024 * 1024));
}

test "restore from separate directory preserves original capture and refuses unsafe links" {
    var source_dir = std.testing.tmpDir(.{});
    defer source_dir.cleanup();
    var destination_dir = std.testing.tmpDir(.{});
    defer destination_dir.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, source_dir.dir, "source", options);
    defer source.close();
    const original = try backup.create(std.testing.allocator, std.testing.io, &source, source_dir.dir, "capture", .{ .max_backup_bytes = 1024 * 1024 });
    var result = try restore.intoNewDirectoryFrom(std.testing.allocator, std.testing.io, source_dir.dir, "capture", destination_dir.dir, "restored", options, 1024 * 1024);
    defer result.database.close();
    try std.testing.expectEqualDeep(original, result.manifest);
    // Restore binds a fresh store identity (docs/storage.md; tests/prototype/restore_lifecycle.zig:31-33).
    // Was: expectEqual(original.store_id, restored status.store_id)
    const restored_id = (try result.database.status()).store_id;
    try std.testing.expect(!std.mem.eql(u8, &original.store_id, &restored_id));
    try std.testing.expectEqualSlices(u8, &result.database.store_id, &restored_id);
    try expectAbsent(source_dir.dir, "restored");
    try source_dir.dir.symLink(std.testing.io, "capture", "link", .{});
    if (backup.inspectAndSync(std.testing.allocator, std.testing.io, source_dir.dir, "link", original.store_id, options.journal.max_payload, 1024 * 1024)) |_| return error.AcceptedSymbolicLink else |_| {}
    try std.Io.Dir.hardLink(source_dir.dir, "capture", source_dir.dir, "hard", std.testing.io, .{});
    try std.testing.expectError(error.UnsafeBackupFile, backup.inspectAndSync(std.testing.allocator, std.testing.io, source_dir.dir, "capture", original.store_id, options.journal.max_payload, 1024 * 1024));
}

/// Upper bound on heap bytes one backup capture may allocate. Far below any
/// journal used here, so materialising the image fails it.
const capture_bound = 4096;

const LiveBytes = struct {
    backing: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,

    fn allocator(self: *LiveBytes) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn owner(raw: *anyopaque) *LiveBytes {
        return @ptrCast(@alignCast(raw));
    }
    fn grow(self: *LiveBytes, n: usize) void {
        self.live += n;
        self.peak = @max(self.peak, self.live);
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self = owner(raw);
        const ptr = self.backing.rawAlloc(len, alignment, ra) orelse return null;
        self.grow(len);
        return ptr;
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self = owner(raw);
        if (!self.backing.rawResize(memory, alignment, new_len, ra)) return false;
        if (new_len > memory.len) self.grow(new_len - memory.len) else self.live -= memory.len - new_len;
        return true;
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self = owner(raw);
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ra) orelse return null;
        if (new_len > memory.len) self.grow(new_len - memory.len) else self.live -= memory.len - new_len;
        return ptr;
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self = owner(raw);
        self.live -= memory.len;
        self.backing.rawFree(memory, alignment, ra);
    }
};

test "streamed backup matches the journal bytes and restores without allocating the image" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var accounted = LiveBytes{ .backing = std.testing.allocator };
    var source = try Database.open(accounted.allocator(), std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const blob = "0123456789abcdef" ** 512;
    var head: u64 = 0;
    var n: u8 = 1;
    while (n <= 12) : (n += 1) {
        var key: [4]u8 = undefined;
        const key_text = std.fmt.bufPrint(&key, "k{d:0>2}", .{n}) catch unreachable;
        _ = try source.transact(source.store_id, try request(&source, n, .{ .batch = .{
            .branch_id = 1,
            .expected_head = head,
            .mutations = &.{.{ .create = .{ .key = key_text, .value = blob } }},
        } }));
        head += 1;
    }
    const before = accounted.live;
    accounted.peak = before;
    const manifest = try backup.create(accounted.allocator(), std.testing.io, &source, tmp.dir, "streamed.rural", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqual(before, accounted.live);
    try std.testing.expect(accounted.peak - before < capture_bound);
    const journal_bytes = try tmp.dir.readFileAlloc(std.testing.io, "source/" ++ rural.journal.file_name, std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(journal_bytes);
    const artifact = try tmp.dir.readFileAlloc(std.testing.io, "streamed.rural", std.testing.allocator, .limited(1024 * 1024 + backup.header_size));
    defer std.testing.allocator.free(artifact);
    try std.testing.expect(journal_bytes.len > rural.journal.capture_chunk_bytes);
    try std.testing.expect(journal_bytes.len > 16 * capture_bound);
    try std.testing.expectEqualSlices(u8, journal_bytes, artifact[backup.header_size..]);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(journal_bytes, &digest, .{});
    try std.testing.expectEqualSlices(u8, &digest, &manifest.checksum);
    try std.testing.expectEqual(@as(u64, journal_bytes.len), manifest.journal_bytes);
    const again = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "streamed-again.rural", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqualDeep(manifest, again);
    const second = try tmp.dir.readFileAlloc(std.testing.io, "streamed-again.rural", std.testing.allocator, .limited(1024 * 1024 + backup.header_size));
    defer std.testing.allocator.free(second);
    try std.testing.expectEqualSlices(u8, artifact, second);

    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "streamed.rural", "restored", options, 1024 * 1024 + backup.header_size);
    defer restored.database.close();
    try std.testing.expectEqual(manifest.last_sequence, (try restored.database.status()).sequence);
    // Restore binds a fresh store identity; requests bound
    // to the original store refuse with WrongStore (docs/storage.md; tests/prototype/restore_lifecycle.zig:31-33).
    // Was: expectEqual(manifest.store_id, restored status.store_id)
    const restored_id = (try restored.database.status()).store_id;
    try std.testing.expect(!std.mem.eql(u8, &manifest.store_id, &restored_id));
    try std.testing.expectError(error.WrongStore, restored.database.receipt(manifest.store_id, 1, .{1} ** 16, (try restored.database.status()).context));
    var snapshot = try restored.database.snapshot(1, (try restored.database.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings(blob, snapshot.get("k12").?);
}

test "streamed backup copies a frame larger than one chunk" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Production journal payload limit, so one frame spans many capture chunks.
    const large: rural.database.Options = .{ .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 } };
    const limit = large.journal.max_log_bytes + backup.header_size;
    var accounted = LiveBytes{ .backing = std.testing.allocator };
    var source = try Database.open(accounted.allocator(), std.testing.io, tmp.dir, "source", large);
    defer source.close();
    const value = try std.testing.allocator.alloc(u8, large.journal.max_payload - rural.journal.capture_chunk_bytes + 7);
    defer std.testing.allocator.free(value);
    for (value, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    _ = try source.transact(source.store_id, try request(&source, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "large", .value = value } }},
    } }));
    _ = try source.transact(source.store_id, try request(&source, 2, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 1,
        .mutations = &.{.{ .create = .{ .key = "after", .value = "tail" } }},
    } }));
    const before = accounted.live;
    accounted.peak = before;
    const manifest = try backup.create(accounted.allocator(), std.testing.io, &source, tmp.dir, "large.rural", .{ .max_backup_bytes = limit });
    try std.testing.expect(accounted.peak - before < capture_bound);
    const journal_bytes = try tmp.dir.readFileAlloc(std.testing.io, "source/" ++ rural.journal.file_name, std.testing.allocator, .limited(large.journal.max_log_bytes));
    defer std.testing.allocator.free(journal_bytes);
    const artifact = try tmp.dir.readFileAlloc(std.testing.io, "large.rural", std.testing.allocator, .limited(limit));
    defer std.testing.allocator.free(artifact);
    try std.testing.expect(journal_bytes.len > value.len);
    try std.testing.expectEqualSlices(u8, journal_bytes, artifact[backup.header_size..]);
    try std.testing.expectEqual(@as(u64, journal_bytes.len), manifest.journal_bytes);

    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "large.rural", "restored", large, limit);
    defer restored.database.close();
    try std.testing.expectEqual(manifest.last_sequence, (try restored.database.status()).sequence);
    var snapshot = try restored.database.snapshot(1, (try restored.database.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualSlices(u8, value, snapshot.get("large").?);
    try std.testing.expectEqualStrings("tail", snapshot.get("after").?);
}

test "streamed backup write failure removes staging without poisoning the journal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = BackupFaults.write;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var source = try Database.open(std.testing.allocator, io, tmp.dir, "source", options);
    defer source.close();
    _ = try source.transact(source.store_id, try request(&source, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "record", .value = "first" } }},
    } }));
    // The copy writes through the database's Io: writes 0 and 1 are the journal
    // header frame, 2 is the first frame header, 3 is that frame's payload.
    BackupFaults.failing_write = 3;
    defer BackupFaults.failing_write = null;
    try std.testing.expectError(error.InputOutput, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "copy", .{ .max_backup_bytes = 1024 * 1024 }));
    try std.testing.expectEqual(@as(?usize, null), BackupFaults.failing_write);
    try expectAbsent(tmp.dir, ".rural-backup-staging-copy");
    try expectAbsent(tmp.dir, "copy");
    try std.testing.expect(!(try source.status()).recovery_required);

    _ = try source.transact(source.store_id, try request(&source, 2, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 1,
        .mutations = &.{.{ .put = .{ .key = "record", .value = "second" } }},
    } }));
    const manifest = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "copy", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqual((try source.status()).sequence, manifest.last_sequence);
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "copy", "restored", options, 1024 * 1024);
    defer restored.database.close();
    var snapshot = try restored.database.snapshot(1, (try restored.database.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("second", snapshot.get("record").?);
}

fn inspectWithAllocator(a: std.mem.Allocator, dir: std.Io.Dir, store: rural.journal.StoreId) !void {
    _ = try backup.inspectAndSync(a, std.testing.io, dir, "capture", store, options.journal.max_payload, 1024 * 1024);
}

test "artifact inspection rolls back every allocation failure" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer source.close();
    const original = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.checkAllAllocationFailures(std.testing.allocator, inspectWithAllocator, .{ tmp.dir, original.store_id });
}

const cap_options: rural.database.Options = .{
    .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    .state = .{ .max_receipts = 4096, .max_records_per_branch = 4096, .max_value_bytes = 1024 * 1024 },
};

fn idOf(n: u64) [16]u8 {
    var id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, id[0..8], n, .little);
    return id;
}

fn appendRecord(db: *Database, n: u64, head: u64, key: []const u8, value: []const u8) !void {
    const command: state.Command = .{ .batch = .{
        .branch_id = 1,
        .expected_head = head,
        .mutations = &.{.{ .create = .{ .key = key, .value = value } }},
    } };
    _ = try db.transact(db.store_id, .{
        .receipt_epoch = 1,
        .context = (try db.status()).context,
        .request_id = idOf(n),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
}

fn fillUntil(db: *Database, target: u64, value: []const u8, head: *u64, n: *u64) !void {
    var key: [16]u8 = undefined;
    const limit: u64 = db.options.journal.max_log_bytes;
    while (db.backend.wal.journal.size < target) {
        // Leave room for key, intent framing and the frame header.
        if (db.backend.wal.journal.size + value.len + 64 * 1024 > limit) return;
        const key_text = try std.fmt.bufPrint(&key, "k{d}", .{n.*});
        try appendRecord(db, n.*, head.*, key_text, value);
        head.* += 1;
        n.* += 1;
    }
}

const Writer = struct {
    db: *Database,
    stop: std.atomic.Value(bool) = .init(false),
    writes: std.atomic.Value(u64) = .init(0),
    head: u64,
    n: u64,
    context: state.Context,
    failed: bool = false,
    /// Bounded so a fast host cannot run the writer into the receipt cap
    /// (`cap_options.state.max_receipts`) while a capture is still copying.
    limit: u64 = 1024,
    failure: ?anyerror = null,

    fn run(self: *Writer) void {
        var key: [16]u8 = undefined;
        while (!self.stop.load(.acquire) and self.writes.load(.monotonic) < self.limit) {
            const key_text = std.fmt.bufPrint(&key, "w{d}", .{self.n}) catch {
                self.failed = true;
                return;
            };
            const command: state.Command = .{ .batch = .{
                .branch_id = 1,
                .expected_head = self.head,
                .mutations = &.{.{ .create = .{ .key = key_text, .value = "concurrent" } }},
            } };
            _ = self.db.transact(self.db.store_id, .{
                .receipt_epoch = 1,
                .context = self.context,
                .request_id = idOf(self.n),
                .request_hash = state.Engine.hashCommand(command),
                .command = command,
            }) catch |err| {
                if (err == error.LogLimitExceeded) return;
                self.failed = true;
                self.failure = err;
                return;
            };
            self.head += 1;
            self.n += 1;
            _ = self.writes.fetchAdd(1, .release);
        }
    }
};

test "a frozen prefix copied after later commits restores exactly the frozen state" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, io, tmp.dir, "source", options);
    defer source.close();
    try appendRecord(&source, 1, 0, "marker", "frozen");
    try appendRecord(&source, 2, 1, "second", "frozen");
    // Freeze exactly as copyLogBounded does, then release the gate.
    try source.writer_mutex.lock(io);
    const frozen = source.backend.wal.journal.freezePrefix(options.journal.max_log_bytes) catch |err| {
        source.writer_mutex.unlock(io);
        return err;
    };
    source.writer_mutex.unlock(io);
    // With the gate free, writers commit past the prefix before the copy runs.
    try appendRecord(&source, 3, 2, "after-freeze", "later");
    try appendRecord(&source, 4, 3, "marker-2", "later");
    try std.testing.expect(source.backend.wal.journal.size > frozen.size);

    try tmp.dir.createDir(io, "frozen", .fromMode(0o700));
    var out = try tmp.dir.createFile(io, "frozen/" ++ rural.journal.file_name, .{ .read = true, .exclusive = true, .permissions = .fromMode(0o600) });
    const copied = source.backend.wal.journal.copyFrozenPrefix(frozen, out, 0) catch |err| {
        out.close(io);
        return err;
    };
    try out.sync(io);
    out.close(io);
    try std.testing.expectEqual(frozen.size, copied.journal_bytes);
    try std.testing.expectEqual(@as(u64, 2), copied.last_sequence);
    try std.testing.expectEqual(frozen.store_id, copied.store_id);
    const live = try tmp.dir.readFileAlloc(io, "source/" ++ rural.journal.file_name, std.testing.allocator, .limited(options.journal.max_log_bytes));
    defer std.testing.allocator.free(live);
    const image = try tmp.dir.readFileAlloc(io, "frozen/" ++ rural.journal.file_name, std.testing.allocator, .limited(options.journal.max_log_bytes));
    defer std.testing.allocator.free(image);
    try std.testing.expectEqualSlices(u8, live[0..@intCast(frozen.size)], image);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(image, &digest, .{});
    try std.testing.expectEqualSlices(u8, &digest, &copied.checksum);

    // A copied journal is an existing store and requires its original limits.
    const source_limits = try tmp.dir.readFileAlloc(io, "source/table.limits", std.testing.allocator, .limited(17));
    defer std.testing.allocator.free(source_limits);
    try std.testing.expectEqual(@as(usize, 16), source_limits.len);
    var limits_file = try tmp.dir.createFile(io, "frozen/table.limits", .{ .read = true, .exclusive = true, .permissions = .fromMode(0o600) });
    defer limits_file.close(io);
    try limits_file.writePositionalAll(io, source_limits, 0);
    try limits_file.sync(io);
    const copied_limits = try tmp.dir.readFileAlloc(io, "frozen/table.limits", std.testing.allocator, .limited(17));
    defer std.testing.allocator.free(copied_limits);
    try std.testing.expectEqual(@as(usize, 16), copied_limits.len);
    try std.testing.expectEqualSlices(u8, source_limits, copied_limits);

    var reopened = try Database.open(std.testing.allocator, io, tmp.dir, "frozen", options);
    defer reopened.close();
    try std.testing.expectEqual(source.options.state.max_receipts, reopened.options.state.max_receipts);
    try std.testing.expectEqual(@as(u64, 2), (try reopened.status()).sequence);
    var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("frozen", snapshot.get("marker").?);
    try std.testing.expect(snapshot.get("after-freeze") == null);
    try std.testing.expect(snapshot.get("marker-2") == null);
    // The source kept serving: its head moved on past the frozen prefix.
    try std.testing.expectEqual(@as(u64, 4), (try source.status()).sequence);
}

test "a corrupt frozen prefix found by the unlocked copy poisons the source" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, io, tmp.dir, "source", options);
    defer source.close();
    try appendRecord(&source, 1, 0, "marker", "frozen-value");
    try appendRecord(&source, 2, 1, "second", "frozen-value");
    const size = source.backend.wal.journal.size;
    // Flip one payload byte inside the committed prefix; the file size is unchanged.
    var file = try tmp.dir.openFile(io, "source/" ++ rural.journal.file_name, .{ .mode = .read_write });
    var byte: [1]u8 = undefined;
    const at = size - 8;
    _ = try file.readPositionalAll(io, &byte, at);
    byte[0] ^= 0xff;
    try file.writePositionalAll(io, &byte, at);
    file.close(io);
    var out = try tmp.dir.createFile(io, "copy.bin", .{ .read = true, .truncate = true });
    defer out.close(io);
    try std.testing.expectError(error.RecoveryRequired, source.copyLogBounded(options.journal.max_log_bytes, out, 0));
    try std.testing.expectError(error.RecoveryRequired, appendRecord(&source, 3, 2, "after", "refused"));
    try std.testing.expectError(error.RecoveryRequired, backup.create(std.testing.allocator, io, &source, tmp.dir, "refused.rural", .{ .max_backup_bytes = 1024 * 1024 }));
}

const BackupRunner = struct {
    db: *Database,
    dir: std.Io.Dir,
    name: []const u8,
    manifest: ?rural.backup.Manifest = null,
    failed: bool = false,

    fn run(self: *BackupRunner) void {
        self.manifest = backup.create(std.heap.smp_allocator, std.testing.io, self.db, self.dir, self.name, .{ .max_backup_bytes = cap_options.journal.max_log_bytes + backup.header_size }) catch {
            self.failed = true;
            return;
        };
    }
};

test "concurrent backups beside a writer each capture a committed prefix" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.heap.smp_allocator, io, tmp.dir, "source", cap_options);
    defer source.close();
    var head: u64 = 0;
    var n: u64 = 1;
    const value = try std.testing.allocator.alloc(u8, 64 * 1024);
    defer std.testing.allocator.free(value);
    @memset(value, 'c');
    try fillUntil(&source, 4 << 20, value, &head, &n);
    var writer: Writer = .{ .db = &source, .head = head, .n = n, .context = (try source.status()).context };
    const writer_thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    var first: BackupRunner = .{ .db = &source, .dir = tmp.dir, .name = "first.rural" };
    var second: BackupRunner = .{ .db = &source, .dir = tmp.dir, .name = "second.rural" };
    const first_thread = std.Thread.spawn(.{}, BackupRunner.run, .{&first}) catch |err| {
        writer.stop.store(true, .release);
        writer_thread.join();
        return err;
    };
    const second_thread = std.Thread.spawn(.{}, BackupRunner.run, .{&second}) catch |err| {
        first_thread.join();
        writer.stop.store(true, .release);
        writer_thread.join();
        return err;
    };
    first_thread.join();
    second_thread.join();
    writer.stop.store(true, .release);
    writer_thread.join();
    if (writer.failure) |err| std.debug.print("concurrent writer failed: {t}\n", .{err});
    try std.testing.expect(!writer.failed and !first.failed and !second.failed);
    const limit = cap_options.journal.max_log_bytes;
    const journal_bytes = try tmp.dir.readFileAlloc(io, "source/" ++ rural.journal.file_name, std.testing.allocator, .limited(limit));
    defer std.testing.allocator.free(journal_bytes);
    for ([_]*BackupRunner{ &first, &second }, [_][]const u8{ "restored-first", "restored-second" }) |runner, restored_name| {
        const manifest = runner.manifest.?;
        const artifact = try tmp.dir.readFileAlloc(io, runner.name, std.testing.allocator, .limited(limit + backup.header_size));
        defer std.testing.allocator.free(artifact);
        try std.testing.expect(journal_bytes.len >= manifest.journal_bytes);
        try std.testing.expectEqualSlices(u8, journal_bytes[0..@intCast(manifest.journal_bytes)], artifact[backup.header_size..]);
        var restored = try restore.intoNewDirectory(std.heap.smp_allocator, io, tmp.dir, runner.name, restored_name, cap_options, limit + backup.header_size);
        defer restored.database.close();
        try std.testing.expectEqual(manifest.last_sequence, (try restored.database.status()).sequence);
    }
}

fn compactedFixture(dir: std.Io.Dir) !Database {
    var source = try Database.open(std.testing.allocator, std.testing.io, dir, "original", options);
    var open = true;
    defer if (open) source.close();
    _ = try appendRecord(&source, 1, 0, "first", "one");
    _ = try source.publishCheckpoint("v3fixture");
    _ = try appendRecord(&source, 2, 1, "second", "two");
    source.close();
    open = false;
    _ = try rural.compact.intoNewDirectory(std.testing.allocator, std.testing.io, dir, "original", dir, "compact", .{
        .max_payload = options.journal.max_payload,
        .max_log_bytes = options.journal.max_log_bytes,
    });
    return Database.open(std.testing.allocator, std.testing.io, dir, "compact", options);
}

fn checkpointCaptureAllocation(allocator: std.mem.Allocator, db: *Database, dir: std.Io.Dir) !void {
    _ = try backup.create(allocator, std.testing.io, db, dir, "allocation.rural", .{ .max_backup_bytes = 1024 * 1024 });
    try dir.deleteFile(std.testing.io, "allocation.rural");
}

fn checkpointRestoreAllocation(allocator: std.mem.Allocator, dir: std.Io.Dir) !void {
    var restored = try restore.intoNewDirectory(allocator, std.testing.io, dir, "v3.rural", "allocation-restore", options, 1024 * 1024);
    restored.database.close();
    try dir.deleteTree(std.testing.io, "allocation-restore");
}

fn checkpointRestoreFailures(dir: std.Io.Dir) !void {
    var baseline = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    try checkpointRestoreAllocation(baseline.allocator(), dir);
    try std.testing.expectEqual(baseline.allocated_bytes, baseline.freed_bytes);
    const allocation_count = baseline.alloc_index;
    try std.testing.expect(allocation_count < 256);
    for (0..allocation_count) |index| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = index });
        if (restore.intoNewDirectory(failing.allocator(), std.testing.io, dir, "v3.rural", "allocation-restore", options, 1024 * 1024)) |value| {
            var db = value.database;
            db.close();
            try dir.deleteTree(std.testing.io, "allocation-restore");
            return error.InjectedFailureSwallowed;
        } else |err| {
            try std.testing.expect(failing.has_induced_failure);
            switch (err) {
                error.OutOfMemory, error.RecoveryRequired => {
                    try expectAbsent(dir, "allocation-restore");
                    try expectAbsent(dir, ".rural-restore-staging-allocation-restore");
                },
                error.RestorePublicationUnknown => {
                    var proof = try Database.open(std.testing.allocator, std.testing.io, dir, "allocation-restore", options);
                    try std.testing.expectEqual(@as(u64, 2), (try proof.status()).sequence);
                    proof.close();
                    try dir.deleteTree(std.testing.io, "allocation-restore");
                },
                else => return err,
            }
        }
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
}

test "checkpoint backup refuses section corruption and rolls back allocation failures" {
    checkpointCorruption() catch |err| {
        std.debug.print("checkpointCorruption failed: {t}\n", .{err});
        return err;
    };
}

fn checkpointCorruption() !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try compactedFixture(tmp.dir);
    defer source.close();
    std.debug.print("v3 capture allocation sweep\n", .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkpointCaptureAllocation, .{ &source, tmp.dir });
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "v3.rural", .{ .max_backup_bytes = 1024 * 1024 });
    std.debug.print("v3 restore allocation sweep\n", .{});
    try checkpointRestoreFailures(tmp.dir);
    const original = try tmp.dir.readFileAlloc(std.testing.io, "v3.rural", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(original);
    const image_start = backup.header_size_v3 + rural.checkpoint.current_size + rural.checkpoint.manifest_size;
    const image_len: usize = @intCast(std.mem.readInt(u64, original[88..96], .little));
    const journal_start = image_start + image_len;
    // Each section's first byte and digest, reserved header, wrong-store and
    // future format mutations must refuse without any final destination.
    const offsets = [_]usize{ 8, 20, 80, 84, 88, 96, 128, 160, 192, backup.header_size_v3, backup.header_size_v3 + rural.checkpoint.current_size, image_start, journal_start };
    std.debug.print("v3 section mutation sweep\n", .{});
    for (offsets) |at| {
        const changed = try std.testing.allocator.dupe(u8, original);
        defer std.testing.allocator.free(changed);
        changed[at] ^= 0x40;
        const file = try tmp.dir.createFile(std.testing.io, "corrupt-v3.rural", .{ .permissions = .fromMode(0o600) });
        try file.writePositionalAll(std.testing.io, changed, 0);
        file.close(std.testing.io);
        if (restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "corrupt-v3.rural", "corrupt-target", options, 1024 * 1024)) |value| {
            var db = value.database;
            db.close();
            return error.CorruptBackupAccepted;
        } else |_| {}
        try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "corrupt-target", .{}));
    }
    // Re-seal CURRENT's own checksum and outer section digest: this must
    // exercise cross-generation validation, not merely a checksum refusal.
    const resealed = try std.testing.allocator.dupe(u8, original);
    defer std.testing.allocator.free(resealed);
    var different = try rural.checkpoint.decodeCurrent(original[backup.header_size_v3..][0..rural.checkpoint.current_size]);
    different.generation += 1;
    const current_bytes = rural.checkpoint.encodeCurrent(different);
    @memcpy(resealed[backup.header_size_v3..][0..rural.checkpoint.current_size], &current_bytes);
    var current_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&current_bytes, &current_digest, .{});
    @memcpy(resealed[96..128], &current_digest);
    const resealed_file = try tmp.dir.createFile(std.testing.io, "resealed-v3", .{ .permissions = .fromMode(0o600) });
    try resealed_file.writePositionalAll(std.testing.io, resealed, 0);
    resealed_file.close(std.testing.io);
    try std.testing.expectError(error.BackupManifestMismatch, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "resealed-v3", "resealed-target", options, 1024 * 1024));
    try expectAbsent(tmp.dir, "resealed-target");
    @memcpy(resealed, original);
    std.mem.writeInt(u64, resealed[88..96], std.math.maxInt(u64), .little);
    const overflow_file = try tmp.dir.createFile(std.testing.io, "overflow-v3", .{ .permissions = .fromMode(0o600) });
    try overflow_file.writePositionalAll(std.testing.io, resealed, 0);
    overflow_file.close(std.testing.io);
    try std.testing.expectError(error.InvalidBackup, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "overflow-v3", "overflow-target", options, 1024 * 1024));
    try expectAbsent(tmp.dir, "overflow-target");
    for ([_]usize{ backup.header_size_v3 - 1, backup.header_size_v3, image_start, journal_start, original.len - 1 }) |length| {
        const file = try tmp.dir.createFile(std.testing.io, "truncated-v3.rural", .{ .permissions = .fromMode(0o600) });
        try file.writePositionalAll(std.testing.io, original[0..length], 0);
        file.close(std.testing.io);
        try std.testing.expectError(error.TruncatedBackup, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "truncated-v3.rural", "truncated-target", options, 1024 * 1024));
    }
    try std.testing.expectError(error.BackupLimitExceeded, backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "short-v3", .{ .max_backup_bytes = original.len - 1 }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, ".rural-backup-staging-short-v3", .{}));
}

test "checkpoint capture beside finite live writes recovers the declared prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try compactedFixture(tmp.dir);
    defer source.close();
    var writer: Writer = .{ .db = &source, .head = 2, .n = 3, .context = (try source.status()).context, .limit = 32 };
    const thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    var joined = false;
    defer if (!joined) {
        writer.stop.store(true, .release);
        thread.join();
    };
    const manifest = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "concurrent-v3", .{ .max_backup_bytes = 1024 * 1024 });
    thread.join();
    joined = true;
    try std.testing.expect(!writer.failed);
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "concurrent-v3", "concurrent-restored", options, 1024 * 1024);
    defer restored.database.close();
    try std.testing.expectEqual(manifest.last_sequence, (try restored.database.status()).sequence);
    const context = (try restored.database.status()).context;
    var snapshot = try restored.database.snapshot(1, context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("one", snapshot.get("first").?);
    try std.testing.expectEqualStrings("two", snapshot.get("second").?);
    var n: u64 = 3;
    while (n <= 34) : (n += 1) {
        var key_buf: [16]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buf, "w{d}", .{n});
        if (n <= manifest.last_sequence) {
            try std.testing.expectEqualStrings("concurrent", snapshot.get(key).?);
            // The restored store has an empty retry ledger; the
            // historical receipt stays valid on the source (docs/storage.md; tests/prototype/restore_lifecycle.zig:31-33).
            // Was: restored receipt(n).? with sequence n, equal to the source receipt
            try std.testing.expectEqual(@as(?state.Receipt, null), try restored.database.receipt(restored.database.store_id, 1, idOf(n), context));
            try std.testing.expectEqual(n, (try source.receipt(source.store_id, 1, idOf(n), context)).?.sequence);
        } else {
            try std.testing.expect(snapshot.get(key) == null);
            try std.testing.expect(try restored.database.receipt(restored.database.store_id, 1, idOf(n), context) == null);
        }
    }
}

const RestoreSyncFault = struct {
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

test "checkpoint restore preserves existing targets and post-publication uncertainty" {
    checkpointPublication() catch |err| {
        std.debug.print("checkpointPublication failed: {t}\n", .{err});
        return err;
    };
}

fn checkpointPublication() !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try compactedFixture(tmp.dir);
    defer source.close();
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "v3.rural", .{ .max_backup_bytes = 1024 * 1024 });
    const sentinel = try tmp.dir.createFile(std.testing.io, "existing-file", .{});
    try sentinel.writePositionalAll(std.testing.io, "preserve", 0);
    sentinel.close(std.testing.io);
    try tmp.dir.createDir(std.testing.io, "existing-dir", .fromMode(0o700));
    try tmp.dir.createDir(std.testing.io, ".rural-restore-staging-existing-stage", .fromMode(0o700));
    for ([_][]const u8{ "existing-file", "existing-dir", "existing-stage" }) |target| {
        std.debug.print("v3 collision {s}\n", .{target});
        try std.testing.expectError(error.PathAlreadyExists, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "v3.rural", target, options, 1024 * 1024));
    }
    const bytes = try tmp.dir.readFileAlloc(std.testing.io, "existing-file", std.testing.allocator, .limited(9));
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("preserve", bytes);
    try tmp.dir.access(std.testing.io, "existing-dir", .{});
    try tmp.dir.access(std.testing.io, ".rural-restore-staging-existing-stage", .{});
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = RestoreSyncFault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    RestoreSyncFault.parent_inode = (try tmp.dir.stat(std.testing.io)).inode;
    try expectAbsent(tmp.dir, "uncertain");
    RestoreSyncFault.parent = tmp.dir;
    RestoreSyncFault.injected = false;
    defer RestoreSyncFault.parent = null;
    std.debug.print("v3 publication sync injection\n", .{});
    try std.testing.expectError(error.RestorePublicationUnknown, restore.intoNewDirectory(std.testing.allocator, io, tmp.dir, "v3.rural", "uncertain", options, 1024 * 1024));
    try std.testing.expect(RestoreSyncFault.injected);
    try expectAbsent(tmp.dir, ".rural-restore-staging-uncertain");
    var proof = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "uncertain", options);
    defer proof.close();
    try std.testing.expectEqual(@as(u64, 2), (try proof.status()).sequence);
}

test "checkpoint capture cancellation releases pin and permits exact-name retry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try compactedFixture(tmp.dir);
    defer source.close();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = BackupFaults.write;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    BackupFaults.canceled_write = true;
    defer BackupFaults.canceled_write = false;
    try std.testing.expectError(error.Canceled, backup.create(std.testing.allocator, io, &source, tmp.dir, "canceled-v3", .{ .max_backup_bytes = 1024 * 1024 }));
    try expectAbsent(tmp.dir, "canceled-v3");
    try expectAbsent(tmp.dir, ".rural-backup-staging-canceled-v3");
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "canceled-v3", .{ .max_backup_bytes = 1024 * 1024 });
}

test "checkpoint backup preserves a configured branch capacity above 1024" {
    const configured: rural.database.Options = .{
        .state = .{ .max_branches = 2048, .max_receipts = 2048 },
        .journal = options.journal,
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "many-branches", configured);
    var open = true;
    defer if (open) source.close();
    var n: u64 = 1;
    while (n <= 1024) : (n += 1) {
        const command: state.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = n + 1, .expected_source_head = 0 } };
        _ = try source.transact(source.store_id, .{ .receipt_epoch = 1, .context = (try source.status()).context, .request_id = idOf(n), .request_hash = state.Engine.hashCommand(command), .command = command });
    }
    const expected = try source.branchInventory(std.testing.allocator, (try source.status()).context, 2048);
    defer std.testing.allocator.free(expected.infos);
    try std.testing.expectEqual(@as(usize, 1025), expected.infos.len);
    const published = try source.publishCheckpoint("manybranches");
    source.close();
    open = false;
    // Offline compact currently decodes at its existing 1024-branch cap.
    // Build a legal independent compacted fixture, then let Database.open
    // validate the full checkpoint/journal composition under configured limits.
    try tmp.dir.createDir(std.testing.io, "many-compact", .fromMode(0o700));
    const input = try tmp.dir.openDir(std.testing.io, "many-branches", .{});
    defer input.close(std.testing.io);
    const output = try tmp.dir.openDir(std.testing.io, "many-compact", .{});
    defer output.close(std.testing.io);
    const image_name = rural.checkpoint.generationName("checkpoint-", published.identity.generation);
    const manifest_name = rural.checkpoint.generationName("manifest-", published.identity.generation);
    for ([_][]const u8{ "CURRENT", &image_name, &manifest_name, "table.limits" }) |name| {
        const bytes = try input.readFileAlloc(std.testing.io, name, std.testing.allocator, .limited(1024 * 1024 + 1));
        defer std.testing.allocator.free(bytes);
        const file = try output.createFile(std.testing.io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        try file.writePositionalAll(std.testing.io, bytes, 0);
        try file.sync(std.testing.io);
        file.close(std.testing.io);
    }
    var payload: [48]u8 = .{0} ** 48;
    @memcpy(payload[0..8], "RURALJNL");
    std.mem.writeInt(u32, payload[8..12], rural.journal.file_version_compact, .little);
    @memcpy(payload[16..32], &published.identity.store_id);
    std.mem.writeInt(u64, payload[32..40], published.identity.sequence, .little);
    std.mem.writeInt(u64, payload[40..48], published.identity.journal_offset, .little);
    const framed = try rural.log_frame.encode(std.testing.allocator, .{ .kind = .catalog, .sequence = 0, .payload = &payload }, payload.len);
    defer std.testing.allocator.free(framed);
    const journal_file = try output.createFile(std.testing.io, rural.journal.file_name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    try journal_file.writePositionalAll(std.testing.io, framed, 0);
    try journal_file.sync(std.testing.io);
    journal_file.close(std.testing.io);
    var compacted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "many-compact", configured);
    defer compacted.close();
    _ = try backup.create(std.testing.allocator, std.testing.io, &compacted, tmp.dir, "many-v3", .{ .max_backup_bytes = 1024 * 1024 });
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "many-v3", "many-restored", configured, 1024 * 1024);
    defer restored.database.close();
    const actual = try restored.database.branchInventory(std.testing.allocator, (try restored.database.status()).context, 2048);
    defer std.testing.allocator.free(actual.infos);
    try std.testing.expectEqual(expected.observed_sequence, actual.observed_sequence);
    try std.testing.expectEqualSlices(state.BranchInfo, expected.infos, actual.infos);
}

// These tests pin the intended
// refusal of version 3 (journal.zig accepts only file_version 4 and
// file_version_compact 5) and keep the capacity coverage with the current
// compact version. The
// fixture of "checkpoint backup preserves a configured branch
// capacity above 1024" uses file_version_compact.
const b9_options: rural.database.Options = .{
    .state = .{ .max_branches = 2048, .max_receipts = 2048 },
    .journal = options.journal,
};

fn b9ManyBranches(dir: std.Io.Dir, name: []const u8) !rural.checkpoint.Identity {
    var db = try Database.open(std.testing.allocator, std.testing.io, dir, name, b9_options);
    defer db.close();
    var i: u64 = 1;
    while (i <= 1024) : (i += 1) {
        const command: state.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = i + 1, .expected_source_head = 0 } };
        _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = idOf(i), .request_hash = state.Engine.hashCommand(command), .command = command });
    }
    return (try db.publishCheckpoint("manybranches")).identity;
}

fn b9CompactFixture(dir: std.Io.Dir, from: []const u8, to: []const u8, identity: rural.checkpoint.Identity, version: u32) !void {
    try dir.createDir(std.testing.io, to, .fromMode(0o700));
    const input = try dir.openDir(std.testing.io, from, .{});
    defer input.close(std.testing.io);
    const output = try dir.openDir(std.testing.io, to, .{});
    defer output.close(std.testing.io);
    const image_name = rural.checkpoint.generationName("checkpoint-", identity.generation);
    const manifest_name = rural.checkpoint.generationName("manifest-", identity.generation);
    for ([_][]const u8{ "CURRENT", &image_name, &manifest_name, "table.limits" }) |leaf| {
        const bytes = try input.readFileAlloc(std.testing.io, leaf, std.testing.allocator, .limited(1024 * 1024 + 1));
        defer std.testing.allocator.free(bytes);
        const file = try output.createFile(std.testing.io, leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(std.testing.io);
        try file.writePositionalAll(std.testing.io, bytes, 0);
        try file.sync(std.testing.io);
    }
    var payload: [48]u8 = .{0} ** 48;
    @memcpy(payload[0..8], "RURALJNL");
    std.mem.writeInt(u32, payload[8..12], version, .little);
    @memcpy(payload[16..32], &identity.store_id);
    std.mem.writeInt(u64, payload[32..40], identity.sequence, .little);
    std.mem.writeInt(u64, payload[40..48], identity.journal_offset, .little);
    const framed = try rural.log_frame.encode(std.testing.allocator, .{ .kind = .catalog, .sequence = 0, .payload = &payload }, payload.len);
    defer std.testing.allocator.free(framed);
    const journal_file = try output.createFile(std.testing.io, rural.journal.file_name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer journal_file.close(std.testing.io);
    try journal_file.writePositionalAll(std.testing.io, framed, 0);
    try journal_file.sync(std.testing.io);
}

test "B9-V3 a compact journal header with version 3 is refused as unsupported (intended)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const identity = try b9ManyBranches(tmp.dir, "many-branches");
    try b9CompactFixture(tmp.dir, "many-branches", "many-compact-v3", identity, 3);
    try std.testing.expectError(error.RecoveryRequired, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "many-compact-v3", b9_options));
    var reopened = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "many-compact-v3", .{
        .max_payload = b9_options.journal.max_payload, .max_log_bytes = b9_options.journal.max_log_bytes, .create_if_missing = false });
    defer reopened.close();
    try std.testing.expectEqual(rural.journal.RecoveryReason.unsupported_file_version, reopened.recovery.required.reason);
}

test "B9-CUR checkpoint backup preserves a configured branch capacity above 1024 (current compact version)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const identity = try b9ManyBranches(tmp.dir, "many-branches");
    var expected_sequence: u64 = 0;
    var expected_infos: []state.BranchInfo = &.{};
    defer if (expected_infos.len != 0) std.testing.allocator.free(expected_infos);
    {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "many-branches", b9_options);
        defer db.close();
        const inventory = try db.branchInventory(std.testing.allocator, (try db.status()).context, 2048);
        expected_sequence = inventory.observed_sequence;
        expected_infos = inventory.infos;
    }
    try std.testing.expectEqual(@as(usize, 1025), expected_infos.len);
    try b9CompactFixture(tmp.dir, "many-branches", "many-compact", identity, rural.journal.file_version_compact);
    var compacted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "many-compact", b9_options);
    defer compacted.close();
    _ = try backup.create(std.testing.allocator, std.testing.io, &compacted, tmp.dir, "many-current", .{ .max_backup_bytes = 1024 * 1024 });
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "many-current", "many-restored", b9_options, 1024 * 1024);
    defer restored.database.close();
    const actual = try restored.database.branchInventory(std.testing.allocator, (try restored.database.status()).context, 2048);
    defer std.testing.allocator.free(actual.infos);
    try std.testing.expectEqual(expected_sequence, actual.observed_sequence);
    try std.testing.expectEqualSlices(state.BranchInfo, expected_infos, actual.infos);
}
