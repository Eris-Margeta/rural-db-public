//! Hostile cases at the WAL backup and new-directory restore entry points.
const std = @import("std");
const db = @import("engine/database.zig");
const state = @import("engine/state.zig");
const backup = @import("storage/backup.zig");
const checkpoint = @import("storage/checkpoint.zig");
const compact = @import("storage/compact.zig");
const fault = @import("storage/grove_fault_io.zig");
const format = @import("storage/grove_format.zig");
const journal = @import("storage/journal.zig");
const restore = @import("storage/restore.zig");

const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;
const maximum = 128 * 1024;
const receipt_cap = 2048;
const limits: db.Options = .{ .journal = .{ .max_payload = 4096, .max_log_bytes = maximum } };
const source_options: db.Options = .{ .journal = limits.journal, .state = .{ .max_receipts = receipt_cap } };
const existing_options: db.Options = .{ .journal = .{
    .max_payload = limits.journal.max_payload,
    .max_log_bytes = limits.journal.max_log_bytes,
    .create_if_missing = false,
} };
const backup_options: backup.Options = .{ .max_backup_bytes = maximum };
const versions = [_]u32{ backup.format_version, backup.format_version_v3 };
const target = "restored";
const staging = ".rural-restore-staging-" ++ target;
const replay_path = target ++ "/" ++ restore.replay_dir_name ++ "/";
const Sha256 = std.crypto.hash.sha2.Sha256;

fn request(owner: *db.Database, id: u8, head: u64, mutations: []const state.Mutation) !state.Request {
    const status = try owner.status();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations } };
    return .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = @splat(id),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

const first = [_]state.Mutation{.{ .create = .{ .key = "first", .value = "\x00\xfffirst" } }};
const second = [_]state.Mutation{.{ .create = .{ .key = "second", .value = "second\x00\x80" } }};

const Fixture = struct {
    source: db.Database,
    requests: [2]state.Request,
    receipts: [2]state.Receipt,
};

fn openFixture(dir: Io.Dir, version: u32) !Fixture {
    var source = try db.Database.open(a, io, dir, "source", source_options);
    var close_source = true;
    defer if (close_source) source.close();
    const initial = try request(&source, 1, 0, &first);
    const initial_receipt = (try source.transact(source.store_id, initial)).receipt;
    if (version == backup.format_version_v3) _ = try source.publishCheckpoint("hostile");
    const suffix = try request(&source, 2, 1, &second);
    const suffix_receipt = (try source.transact(source.store_id, suffix)).receipt;
    const requests = [2]state.Request{ initial, suffix };
    const receipts = [2]state.Receipt{ initial_receipt, suffix_receipt };
    close_source = false;
    if (version == backup.format_version) return .{ .source = source, .requests = requests, .receipts = receipts };
    source.close();
    _ = try compact.intoNewDirectory(a, io, dir, "source", dir, "compact", .{
        .max_payload = limits.journal.max_payload,
        .max_log_bytes = limits.journal.max_log_bytes,
    });
    return .{
        .source = try db.Database.open(a, io, dir, "compact", existing_options),
        .requests = requests,
        .receipts = receipts,
    };
}

fn captureFixture(dir: Io.Dir, version: u32) ![]u8 {
    var fixture = try openFixture(dir, version);
    defer fixture.source.close();
    _ = try backup.create(a, io, &fixture.source, dir, "clean", backup_options);
    const bytes = try read(dir, "clean");
    errdefer a.free(bytes);
    try t.expectEqual(version, std.mem.readInt(u32, bytes[8..12], .little));
    return bytes;
}

fn read(dir: Io.Dir, name: []const u8) ![]u8 {
    return dir.readFileAlloc(io, name, a, .limited(maximum));
}

fn writeDamaged(dir: Io.Dir, bytes: []const u8) !void {
    const file = try dir.createFile(io, "damaged", .{ .truncate = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}

fn expectAbsent(dir: Io.Dir, name: []const u8) !void {
    try t.expectError(error.FileNotFound, dir.access(io, name, .{}));
}

fn expectRestoreError(expected: anyerror, result: anyerror!restore.Result) !void {
    if (result) |restored| {
        var owner = restored.database;
        owner.close();
    } else |err| {
        return t.expectEqual(expected, err);
    }
    return t.expectError(expected, result);
}

fn expectDamaged(dir: Io.Dir, bytes: []const u8, expected: anyerror) !void {
    try writeDamaged(dir, bytes);
    try expectRestoreError(expected, restore.intoNewDirectory(a, io, dir, "damaged", target, limits, maximum));
    try expectAbsent(dir, target);
    try expectAbsent(dir, staging);
}

fn journalStart(bytes: []const u8) usize {
    return bytes.len - @as(usize, @intCast(std.mem.readInt(u64, bytes[12..20], .little)));
}

test "R1118 backup truncation and declared journal length mismatch fail closed" {
    for (versions) |version| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const bytes = try captureFixture(tmp.dir, version);
        defer a.free(bytes);
        const headers = if (version == backup.format_version) backup.header_size else backup.header_size_v3;
        const cuts = [_]usize{ 0, backup.header_size_v1 - 1, headers - 1, headers, journalStart(bytes), bytes.len - 1 };
        for (cuts) |cut| try expectDamaged(tmp.dir, bytes[0..cut], error.TruncatedBackup);

        // Intact body and digest isolate the outer length check.
        const declared = bytes[12..20];
        const length = std.mem.readInt(u64, declared, .little);
        std.mem.writeInt(u64, declared, length + 1, .little);
        try expectDamaged(tmp.dir, bytes, error.TruncatedBackup);
    }
}

test "R1118 backup header and body bit flips fail with typed errors" {
    for (versions) |version| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const bytes = try captureFixture(tmp.dir, version);
        defer a.free(bytes);
        const flip = struct { offset: usize, expected: anyerror };
        const common = [_]flip{
            .{ .offset = 0, .expected = error.InvalidBackup },
            .{ .offset = 20, .expected = error.BackupManifestMismatch },
            .{ .offset = 36, .expected = error.BackupManifestMismatch },
            .{ .offset = 44, .expected = error.BackupChecksumMismatch },
            .{ .offset = 79, .expected = error.InvalidLimits },
            .{ .offset = bytes.len - 1, .expected = error.BackupChecksumMismatch },
        };
        const sections = [_]flip{
            .{ .offset = 192, .expected = error.InvalidBackup },
            .{ .offset = backup.header_size_v3, .expected = error.BackupChecksumMismatch },
            .{ .offset = backup.header_size_v3 + checkpoint.current_size, .expected = error.BackupChecksumMismatch },
            .{ .offset = backup.header_size_v3 + checkpoint.current_size + checkpoint.manifest_size, .expected = error.BackupChecksumMismatch },
        };
        for (common) |item| {
            bytes[item.offset] ^= 0x80;
            try expectDamaged(tmp.dir, bytes, item.expected);
            bytes[item.offset] ^= 0x80;
        }
        if (version == backup.format_version_v3) {
            for (sections) |item| {
                bytes[item.offset] ^= 0x80;
                try expectDamaged(tmp.dir, bytes, item.expected);
                bytes[item.offset] ^= 0x80;
            }
        }
    }
}

test "R1118 backup rejects retired and unknown header versions" {
    for (versions) |version| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const bytes = try captureFixture(tmp.dir, version);
        defer a.free(bytes);
        for ([_]u32{ backup.format_version_v1, std.math.maxInt(u32) }) |invalid| {
            std.mem.writeInt(u32, bytes[8..12], invalid, .little);
            try expectDamaged(tmp.dir, bytes, error.UnsupportedBackupVersion);
        }
    }
}

test "R1118 backup rejects duplicate and out-of-order checkpoint sections with matching outer hashes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try captureFixture(tmp.dir, backup.format_version_v3);
    defer a.free(bytes);
    const current_start = backup.header_size_v3;
    const manifest_start = current_start + checkpoint.current_size;
    const image_start = manifest_start + std.mem.readInt(u32, bytes[84..88], .little);
    const journal_start = journalStart(bytes);
    const image = bytes[image_start..journal_start];

    const duplicate = try std.mem.concat(a, u8, &.{ bytes[0..journal_start], image, bytes[journal_start..] });
    defer a.free(duplicate);
    std.mem.writeInt(u64, duplicate[88..96], image.len * 2, .little);
    Sha256.hash(duplicate[image_start .. journal_start + image.len], duplicate[160..192], .{});
    try expectDamaged(tmp.dir, duplicate, error.BackupManifestMismatch);

    const reordered = try std.mem.concat(a, u8, &.{
        bytes[0..current_start], bytes[manifest_start..image_start], bytes[current_start..manifest_start], bytes[image_start..],
    });
    defer a.free(reordered);
    Sha256.hash(reordered[current_start..manifest_start], reordered[96..128], .{});
    Sha256.hash(reordered[manifest_start..image_start], reordered[128..160], .{});
    try expectDamaged(tmp.dir, reordered, error.InvalidCurrent);
}

const ConcurrentCapture = struct {
    threadlocal var active: ?*ConcurrentCapture = null;
    owner: *db.Database,
    io: Io,
    dir: Io.Dir,
    intent: state.Request,
    sync_reached: Io.Event = .unset,
    sync_release: Io.Event = .unset,
    backup_waiting: Io.Event = .unset,
    paused: bool = false,
    waited: bool = false,
    committed: anyerror!db.CommitResult = undefined,
    captured: anyerror!backup.Manifest = undefined,

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (active) |self| {
            if (file.handle == self.owner.backend.wal.journal.file.handle and !self.paused) {
                self.paused = true;
                self.sync_reached.set(io);
                self.sync_release.waitUncancelable(io);
            }
        }
        return io.vtable.fileSync(userdata, file);
    }

    fn futexWait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        if (active) |self| {
            if (ptr == @as(*const u32, @ptrCast(&self.owner.writer_mutex.state.raw)) and !self.waited) {
                self.waited = true;
                self.backup_waiting.set(io);
            }
        }
        return io.vtable.futexWait(userdata, ptr, expected, timeout);
    }

    fn commit(self: *ConcurrentCapture) void {
        active = self;
        defer active = null;
        defer self.sync_reached.set(io);
        self.committed = self.owner.transact(self.owner.store_id, self.intent);
    }

    fn capture(self: *ConcurrentCapture) void {
        active = self;
        defer active = null;
        defer self.backup_waiting.set(io);
        self.captured = backup.create(a, self.io, self.owner, self.dir, "live", backup_options);
    }
};

test "R1118 backup waits for an in-flight commit at journal sync" {
    try expectInFlightCapture(null);
}

test "R1118 backup captures the full journal when an in-flight commit rolls the active segment" {
    // A segment may exceed the threshold for its first frame. The next frame
    // rolls deterministically, without large values or timing assumptions.
    try expectInFlightCapture(1);
}

fn expectInFlightCapture(segment_bytes: ?u64) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = io.vtable.*;
    vtable.fileSync = ConcurrentCapture.sync;
    vtable.futexWait = ConcurrentCapture.futexWait;
    const gated_io: Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var options = source_options;
    options.journal.segment_bytes = segment_bytes;
    var source = try db.Database.open(a, gated_io, tmp.dir, "source", options);
    defer source.close();
    _ = try source.transact(source.store_id, try request(&source, 1, 0, &first));
    var gate: ConcurrentCapture = .{
        .owner = &source,
        .io = gated_io,
        .dir = tmp.dir,
        .intent = try request(&source, 2, 1, &second),
    };
    {
        var reader: ?std.Thread = null;
        const writer = try std.Thread.spawn(.{}, ConcurrentCapture.commit, .{&gate});
        defer {
            gate.sync_release.set(io);
            writer.join();
            if (reader) |thread| thread.join();
        }
        gate.sync_reached.waitUncancelable(io);
        try t.expect(gate.paused);
        const active_journal = &source.backend.wal.journal;
        try t.expectEqual(@as(u32, if (segment_bytes == null) 1 else 2), active_journal.segment);
        try t.expect((try active_journal.file.stat(io)).size > active_journal.size);
        reader = try std.Thread.spawn(.{}, ConcurrentCapture.capture, .{&gate});
        gate.backup_waiting.waitUncancelable(io);
        try t.expect(gate.waited);
        try t.expectEqual(@as(u64, 1), (try source.status()).sequence);
        try expectAbsent(tmp.dir, "live");
    }
    const committed = try gate.committed;
    const captured = try gate.captured;
    try t.expectEqual(committed.receipt.sequence, captured.last_sequence);
    var live = try source.captureLog();
    defer live.deinit();
    var restored = try restore.intoNewDirectory(a, io, tmp.dir, "live", target, limits, maximum);
    defer restored.database.close();
    try expectFile(tmp.dir, replay_path ++ journal.file_name, live.bytes);
    try expectState(&source, &restored.database);
}

test "R1118 backup restore preserves an existing non-empty target" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try captureFixture(tmp.dir, backup.format_version_v3);
    defer a.free(bytes);
    const existing = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, target, source_options);
        defer owner.close();
        const intent = try request(&owner, 9, 0, &.{.{ .create = .{ .key = "sentinel", .value = "keep" } }});
        break :blk .{ owner.store_id, intent, (try owner.transact(owner.store_id, intent)).receipt };
    };
    const before = try read(tmp.dir, target ++ "/" ++ journal.file_name);
    defer a.free(before);
    try expectRestoreError(error.PathAlreadyExists, restore.intoNewDirectory(a, io, tmp.dir, "clean", target, limits, maximum));
    try expectAbsent(tmp.dir, staging);
    try expectAbsent(tmp.dir, replay_path);
    try expectFile(tmp.dir, target ++ "/" ++ journal.file_name, before);

    var owner = try db.Database.open(a, io, tmp.dir, target, existing_options);
    defer owner.close();
    const status = try owner.status();
    try t.expect(!status.recovery_required);
    try t.expectEqual(existing[0], status.store_id);
    const retry = try owner.transact(existing[0], existing[1]);
    try t.expect(retry.replayed);
    try t.expectEqualDeep(existing[2], retry.receipt);
}

const RestoreCut = struct {
    threadlocal var active: ?*RestoreCut = null;
    faults: fault.State = .{},
    journal_handle: ?Io.File.Handle = null,
    written: u64 = 0,

    fn shortWrite(_: *anyopaque, point: format.FaultPoint, ordinal: u64) format.FaultAction {
        return if (point == .frame_write and ordinal == 1) .short_write else .proceed;
    }

    fn createFile(userdata: ?*anyopaque, dir: Io.Dir, path: []const u8, options: Io.Dir.CreateFileOptions) Io.File.OpenError!Io.File {
        const file = try io.vtable.dirCreateFile(userdata, dir, path, options);
        if (active) |self| {
            if (std.mem.eql(u8, path, journal.file_name)) self.journal_handle = file.handle;
        }
        return file;
    }

    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        if (active) |self| {
            if (self.journal_handle == file.handle and data.len == 1 and header.len == 0 and splat == 1) {
                fault.write(fault.link(&self.faults), io, file, .frame_write, data[0], offset) catch |err| {
                    self.written = (file.stat(io) catch return err).size;
                    return err;
                };
                return data[0].len;
            }
        }
        return io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }
};

test "R1118 backup restore interrupted after checkpoint writes leaves no partial target and can retry" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try captureFixture(tmp.dir, backup.format_version_v3);
    defer a.free(bytes);
    const journal_bytes = std.mem.readInt(u64, bytes[12..20], .little);
    var cut: RestoreCut = .{};
    const hook: format.FaultHook = .{ .context = &cut, .visit = RestoreCut.shortWrite };
    cut.faults.attach(format, &hook);
    var vtable = io.vtable.*;
    vtable.dirCreateFile = RestoreCut.createFile;
    vtable.fileWritePositional = RestoreCut.write;
    const cut_io: Io = .{ .userdata = io.userdata, .vtable = &vtable };
    {
        RestoreCut.active = &cut;
        defer RestoreCut.active = null;
        try expectRestoreError(error.InputOutput, restore.intoNewDirectory(a, cut_io, tmp.dir, "clean", target, limits, maximum));
    }
    try t.expectEqual(@as(u64, 1), cut.faults.ordinals[@intFromEnum(fault.Point.frame_write)]);
    try t.expectEqual(journal_bytes / 2, cut.written);
    try expectAbsent(tmp.dir, target);
    try expectAbsent(tmp.dir, staging);
    try expectFile(tmp.dir, "clean", bytes);

    var restored = try restore.intoNewDirectory(a, io, tmp.dir, "clean", target, limits, maximum);
    defer restored.database.close();
    const status = try restored.database.status();
    try t.expect(!status.recovery_required);
    try t.expectEqual(@as(u64, 2), status.sequence);
    try expectFile(tmp.dir, replay_path ++ journal.file_name, bytes[journalStart(bytes)..]);
}

fn expectFile(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const actual = try read(dir, name);
    defer a.free(actual);
    try t.expectEqualSlices(u8, expected, actual);
}

fn expectState(source: *db.Database, target_db: *db.Database) !void {
    const expected = try source.status();
    const actual = try target_db.status();
    try t.expect(!actual.recovery_required);
    try t.expectEqual(expected.sequence, actual.sequence);
    try t.expectEqualDeep(expected.context, actual.context);
    try t.expect(!std.mem.eql(u8, &expected.store_id, &actual.store_id));

    var original = try source.snapshot(1, expected.context);
    defer original.deinit();
    var restored = try target_db.snapshot(1, actual.context);
    defer restored.deinit();
    try t.expectEqual(original.head, restored.head);
    try t.expectEqual(original.count(), restored.count());
    var iterator = original.iterator();
    defer iterator.deinit();
    while (iterator.next()) |entry| {
        try t.expectEqualSlices(u8, entry.value, restored.get(entry.key) orelse return error.TestExpectedEqual);
    }
}

test "R1118 backup clean WAL and compacted restores round-trip state and captured receipt bytes" {
    for (versions) |version| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var fixture = try openFixture(tmp.dir, version);
        defer fixture.source.close();
        const captured = try backup.create(a, io, &fixture.source, tmp.dir, "clean", backup_options);
        const artifact = try backup.readValidated(a, io, tmp.dir, "clean", limits.journal.max_payload, maximum);
        defer a.free(artifact.bytes);
        try t.expectEqual(version, std.mem.readInt(u32, artifact.bytes[8..12], .little));
        try t.expectEqual(receipt_cap, captured.max_receipts);

        var restored = try restore.intoNewDirectory(a, io, tmp.dir, "clean", target, limits, maximum);
        defer restored.database.close();
        try t.expectEqualDeep(captured, restored.manifest);
        try expectState(&fixture.source, &restored.database);
        try t.expectEqual(receipt_cap, restored.database.options.state.max_receipts);

        // The exact captured source journal and checkpoint carry the original
        // receipts. The published WAL store mints its own retry identity.
        var original = try fixture.source.captureLog();
        defer original.deinit();
        try t.expectEqualSlices(u8, original.bytes, artifact.journal_image);
        try expectFile(tmp.dir, replay_path ++ journal.file_name, artifact.journal_image);
        if (version == backup.format_version_v3) {
            const selected = try checkpoint.decodeManifest(artifact.checkpoint_manifest);
            const manifest = checkpoint.generationName("manifest-", selected.identity.generation);
            const image = checkpoint.generationName("checkpoint-", selected.identity.generation);
            try expectFile(tmp.dir, replay_path ++ "CURRENT", artifact.current);
            try expectFile(tmp.dir, replay_path ++ manifest, artifact.checkpoint_manifest);
            try expectFile(tmp.dir, replay_path ++ image, artifact.image);
            try expectFile(tmp.dir, "compact/" ++ image, artifact.image);
        }

        const status = try restored.database.status();
        try t.expectEqual(@as(usize, 0), status.receipts);
        try t.expectEqual(captured.last_sequence + 1, status.receipt_sequence_floor);
        for (fixture.requests, fixture.receipts) |intent, expected| {
            const retry = try fixture.source.transact(fixture.source.store_id, intent);
            try t.expect(retry.replayed);
            try t.expectEqualDeep(expected, retry.receipt);
            try t.expectError(error.WrongStore, restored.database.transact(captured.store_id, intent));
            try t.expectEqual(null, try restored.database.receipt(status.store_id, status.receipt_epoch, intent.request_id, status.context));
        }

        const next = try request(&restored.database, 3, status.sequence, &.{.{ .create = .{ .key = "after", .value = "restore" } }});
        const accepted = try restored.database.transact(status.store_id, next);
        try t.expect(!accepted.replayed);
        const replayed = try restored.database.transact(status.store_id, next);
        try t.expect(replayed.replayed);
        try t.expectEqualDeep(accepted.receipt, replayed.receipt);
    }
}

const H12Count = struct {
    point: format.FaultPoint,
    fail: format.FaultAction = .sync_failure,
    fail_at: usize = 0,
    calls: usize = 0,
    fn visitHook(raw: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        const self: *H12Count = @ptrCast(@alignCast(raw));
        if (point != self.point) return .proceed;
        self.calls += 1;
        return if (self.calls == self.fail_at) self.fail else .proceed;
    }
    fn hook(self: *H12Count) format.FaultHook {
        return .{ .context = self, .visit = visitHook };
    }
};
const h12_options: db.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 }, .state = .{ .max_receipts = 1024 } };
const h12_max = 1048576;

fn capture(tmp: *std.testing.TmpDir) !void {
    var source = try db.Database.open(a, io, tmp.dir, "source", h12_options);
    defer source.close();
    _ = try backup.create(a, io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = h12_max });
}

fn expectRestoreFails(tmp: *std.testing.TmpDir, counter: *H12Count, want: anyerror) !void {
    var hook = counter.hook();
    var fstate: fault.State = .{};
    fstate.attach(format, &hook);
    const failed = restore.intoNewDirectoryWith(a, io, tmp.dir, "capture.rural", tmp.dir, "restored", h12_options, h12_max, .{ .remove_replay_copy = true, .fault = fault.link(&fstate) });
    if (failed) |result| {
        var leaked = result;
        leaked.database.close();
        return error.TestExpectedError;
    } else |err| try t.expectEqual(want, err);
    try t.expectError(error.FileNotFound, tmp.dir.access(io, "restored", .{}));
    try t.expectError(error.FileNotFound, tmp.dir.access(io, ".rural-restore-staging-restored", .{}));
}

test "hygiene12: restore staging delete failure is returned, nothing published" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try capture(&tmp);
    var counter: H12Count = .{ .point = .roll_remove, .fail_at = 1 };
    try expectRestoreFails(&tmp, &counter, error.InputOutput);
    try t.expectEqual(@as(usize, 1), counter.calls);
}

test "hygiene12: restore staging directory sync failure is returned, nothing published" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try capture(&tmp);
    var counter: H12Count = .{ .point = .directory_sync, .fail_at = 1 };
    try expectRestoreFails(&tmp, &counter, error.InputOutput);
}

test "hygiene12: backup staging is exclusive, never truncated, and published only after fsync" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var source = try db.Database.open(a, io, tmp.dir, "source", h12_options);
    defer source.close();
    // A foreign file at the staging name: create must refuse and leave its bytes alone.
    const staged = ".rural-backup-staging-b.rural";
    try tmp.dir.writeFile(io, .{ .sub_path = staged, .data = "precious" });
    try t.expectError(error.PathAlreadyExists, backup.create(a, io, &source, tmp.dir, "b.rural", .{ .max_backup_bytes = h12_max }));
    const kept = try tmp.dir.readFileAlloc(io, staged, a, .limited(64));
    defer a.free(kept);
    try t.expectEqualStrings("precious", kept);
    try t.expectError(error.FileNotFound, tmp.dir.access(io, "b.rural", .{}));
    // Normal path: the final name appears complete (header + payload), the staging name is gone.
    try tmp.dir.deleteFile(io, staged);
    _ = try backup.create(a, io, &source, tmp.dir, "b.rural", .{ .max_backup_bytes = h12_max });
    try t.expectError(error.FileNotFound, tmp.dir.access(io, staged, .{}));
    const done = try tmp.dir.readFileAlloc(io, "b.rural", a, .limited(h12_max));
    defer a.free(done);
    try t.expect(done.len >= backup.header_size);
}
