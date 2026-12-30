const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const Captured = rural.database.CapturedCheckpoint;
const state = rural.state_engine;
const Io = std.Io;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

fn edit(db: *Database, id: u8, head: u64, value: []const u8) !rural.database.CommitResult {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{.{ .put = .{ .key = "record", .value = value } }} } };
    return db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = .{id} ** 32, .command = command });
}

test "checkpoint capture pins exact published state and survives later writes and close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var empty = try db.captureCheckpoint();
    defer empty.deinit();
    try std.testing.expectEqual(@as(u64, 0), empty.sequence);
    try std.testing.expectEqual(@as(u64, rural.journal.file_header_size), empty.journal_offset);
    const first = try edit(&db, 1, 0, "before");
    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    var journal = try db.captureLog();
    defer journal.deinit();
    try std.testing.expectEqual(@as(u64, journal.bytes.len), captured.journal_offset);
    try std.testing.expectEqual(first.receipt.sequence, captured.sequence);
    try std.testing.expectEqual((try db.status()).store_id, captured.store_id);
    _ = try edit(&db, 2, 1, "after");
    db.close();
    var old = try captured.engine.snapshot(1);
    defer old.deinit();
    try std.testing.expectEqualStrings("before", old.get("record").?);
    try std.testing.expectEqual(first.receipt, (try captured.engine.receipt(1, .{1} ** 16)).?);
    try std.testing.expect((try captured.engine.receipt(1, .{2} ** 16)) == null);
    try std.testing.expectError(error.Closed, db.captureCheckpoint());
}

test "checkpoint clone allocation failure releases gates and leaves the database usable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    db.allocator = failing.allocator();
    defer db.allocator = std.testing.allocator;
    try std.testing.expectError(error.OutOfMemory, db.captureCheckpoint());
    db.allocator = std.testing.allocator;
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    try std.testing.expect(!(try db.status()).recovery_required);
    _ = try edit(&db, 1, 0, "accepted");
    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    try std.testing.expectEqual(@as(u64, 1), captured.sequence);
}

test "checkpoint capture fences external journal size and header changes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]bool{ false, true }) |header_change| {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, if (header_change) "header" else "size", options);
        defer db.close();
        try db.backend.wal.journal.file.writePositionalAll(std.testing.io, "X", if (header_change) 0 else db.backend.wal.journal.size);
        try std.testing.expectError(error.RecoveryRequired, db.captureCheckpoint());
        try std.testing.expect((try db.status()).recovery_required);
        try std.testing.expectError(error.RecoveryRequired, edit(&db, 1, 0, "refuse"));
    }
}

const SyncFailure = struct {
    threadlocal var target: ?Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        if (target == file.handle) return error.InputOutput;
    }
};

const BoundaryFailure = struct {
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var target_stat: ?Io.File.Stat = null;
    threadlocal var fail_stat = false;
    threadlocal var cancel = false;
    fn stat(userdata: ?*anyopaque, file: Io.File) Io.File.StatError!Io.File.Stat {
        if (target == file.handle and fail_stat) return error.AccessDenied;
        return std.testing.io.vtable.fileStat(userdata, file);
    }
    fn read(userdata: ?*anyopaque, file: Io.File, data: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
        // Capture verifies its header through a reopened segment descriptor.
        // Bind the injected fault to the file, not one particular open handle.
        if (target_stat) |expected| {
            const actual = std.testing.io.vtable.fileStat(userdata, file) catch return error.InputOutput;
            if (actual.inode == expected.inode and !fail_stat) {
                if (cancel) return error.Canceled;
                return error.InputOutput;
            }
        }
        return std.testing.io.vtable.fileReadPositional(userdata, file, data, offset);
    }
};

test "checkpoint unreadable boundary fences writes but canceled read does not" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileStat = BoundaryFailure.stat;
    vtable.fileReadPositional = BoundaryFailure.read;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    defer {
        BoundaryFailure.target = null;
        BoundaryFailure.target_stat = null;
        BoundaryFailure.fail_stat = false;
        BoundaryFailure.cancel = false;
    }
    for ([_][]const u8{ "stat", "read", "cancel" }, 0..) |name, mode| {
        var db = try Database.open(std.testing.allocator, io, tmp.dir, name, options);
        defer db.close();
        BoundaryFailure.target = db.backend.wal.journal.file.handle;
        BoundaryFailure.target_stat = try db.backend.wal.journal.file.stat(std.testing.io);
        BoundaryFailure.fail_stat = mode == 0;
        BoundaryFailure.cancel = mode == 2;
        try std.testing.expectError(if (mode == 0) error.AccessDenied else if (mode == 2) error.Canceled else error.InputOutput, db.captureCheckpoint());
        BoundaryFailure.target = null;
        BoundaryFailure.target_stat = null;
        try std.testing.expectEqual(mode != 2, (try db.status()).recovery_required);
        if (mode != 2) {
            try std.testing.expectError(error.RecoveryRequired, edit(&db, 1, 0, "refused"));
        } else {
            _ = try edit(&db, 1, 0, "accepted");
            var captured = try db.captureCheckpoint();
            defer captured.deinit();
            try std.testing.expectEqual(@as(u64, 1), captured.sequence);
        }
    }
}

test "checkpoint capture refuses unknown sync until explicit close and replay" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFailure.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    SyncFailure.target = db.backend.wal.journal.file.handle;
    defer SyncFailure.target = null;
    try std.testing.expectError(error.AppendOutcomeUnknown, edit(&db, 1, 0, "unknown"));
    try std.testing.expectError(error.RecoveryRequired, db.captureCheckpoint());
    db.close();
    SyncFailure.target = null;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    try std.testing.expectEqual(@as(u64, 1), captured.sequence);
    const replay = try edit(&db, 1, 0, "unknown");
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual((try captured.engine.receipt(1, .{1} ** 16)).?, replay.receipt);
}

const Barrier = struct {
    var active: ?*Barrier = null; // Set before spawn; cleared only after joins.
    target: Io.File.Handle,
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle != self.target) return;
        self.entered.store(true, .release);
        wait(&self.release) catch return error.InputOutput;
    }

    fn wait(flag: *std.atomic.Value(bool)) !void {
        for (0..5000) |_| {
            if (flag.load(.acquire)) return;
            try Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
        }
        return error.TestBarrierTimeout;
    }
};

const Writer = struct {
    db: *Database,
    failure: ?anyerror = null,
    fn run(self: *Writer) void {
        _ = edit(self.db, 1, 0, "durable") catch |err| {
            self.failure = err;
        };
    }
};

const Capture = struct {
    db: *Database,
    started: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    value: ?Captured = null,
    failure: ?anyerror = null,
    fn run(self: *Capture) void {
        self.started.store(true, .release);
        defer self.done.store(true, .release);
        self.value = self.db.captureCheckpoint() catch |err| {
            self.failure = err;
            return;
        };
    }
};

test "checkpoint waits for sync publication while independent reads remain available" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = Barrier.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    var barrier: Barrier = .{ .target = db.backend.wal.journal.file.handle };
    Barrier.active = &barrier;
    defer Barrier.active = null;
    var writer: Writer = .{ .db = &db };
    const writer_thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    var writer_joined = false;
    defer if (!writer_joined) {
        barrier.release.store(true, .release);
        writer_thread.join();
    };
    try Barrier.wait(&barrier.entered);
    var old = try db.snapshot(1, (try db.status()).context);
    defer old.deinit();
    try std.testing.expectEqual(@as(u64, 0), old.head);
    var capture: Capture = .{ .db = &db };
    defer if (capture.value) |*value| value.deinit();
    const capture_thread = try std.Thread.spawn(.{}, Capture.run, .{&capture});
    var capture_joined = false;
    defer if (!capture_joined) {
        barrier.release.store(true, .release);
        capture_thread.join();
    };
    try Barrier.wait(&capture.started);
    try Io.sleep(std.testing.io, .fromMilliseconds(25), .awake);
    try std.testing.expect(!capture.done.load(.acquire));
    barrier.release.store(true, .release);
    writer_thread.join();
    writer_joined = true;
    capture_thread.join();
    capture_joined = true;
    if (writer.failure) |err| return err;
    if (capture.failure) |err| return err;
    const result = &capture.value.?;
    try std.testing.expectEqual(@as(u64, 1), result.sequence);
    try std.testing.expectEqual(db.backend.wal.journal.size, result.journal_offset);
    var current = try result.engine.snapshot(1);
    defer current.deinit();
    try std.testing.expectEqualStrings("durable", current.get("record").?);
    try std.testing.expect(old.get("record") == null);
}

fn applyCommand(db: *Database, id: u8, value: state.Command) !void {
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(value), .logical_request_hash = .{id} ** 32, .command = value });
}

test "published checkpoint and streaming intents equal full journal replay with old history retained" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    _ = try edit(&db, 1, 0, "before");
    try applyCommand(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 9, .expected_source_head = 1 } });
    try applyCommand(&db, 3, .{ .batch = .{ .branch_id = 9, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = "record", .value = "child" } }} } });
    try applyCommand(&db, 4, .{ .fork = .{ .source_branch_id = 9, .target_branch_id = 4, .expected_source_head = 3 } });
    try applyCommand(&db, 5, .{ .drop = .{ .branch_id = 9, .expected_head = 3 } });
    try applyCommand(&db, 6, .{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 3 } });
    var prefix = try db.captureLog();
    defer prefix.deinit();
    const published = try db.publishCheckpoint("capturefixture");
    try std.testing.expectEqual(@as(u64, 1), published.identity.generation);
    try std.testing.expectEqual(@as(u64, 6), published.identity.sequence);
    _ = try edit(&db, 7, 1, "after");
    try applyCommand(&db, 8, .{ .drop = .{ .branch_id = 1, .expected_head = 7 } });
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);

    try std.testing.expectEqual(@as(u64, 8), (try db.status()).sequence);
    try std.testing.expectEqual(@as(usize, 8), (try db.status()).receipts);
    try std.testing.expectError(error.BranchDeleted, db.snapshot(1, (try db.status()).context));
    try std.testing.expectError(error.BranchDeleted, db.snapshot(9, (try db.status()).context));
    var survivor = try db.snapshot(4, (try db.status()).context);
    defer survivor.deinit();
    try std.testing.expectEqualStrings("child", survivor.get("record").?);
    try std.testing.expectEqual(@as(u64, 6), (try db.receipt(db.store_id, 1, .{6} ** 16, (try db.status()).context)).?.sequence);
    try std.testing.expectEqual(@as(u64, 1), (try db.receipt(db.store_id, 1, .{1} ** 16, (try db.status()).context)).?.sequence);
    // The earlier lookup was keyed by branch scope (0 = catalog control, 1 = the dropped branch);
    // the epoch-keyed lookup no longer implies it, so the scope is asserted explicitly.
    try std.testing.expectEqual(@as(state.BranchId, 0), (try db.receipt(db.store_id, 1, .{6} ** 16, (try db.status()).context)).?.branch_id);
    try std.testing.expectEqual(@as(state.BranchId, 1), (try db.receipt(db.store_id, 1, .{1} ** 16, (try db.status()).context)).?.branch_id);

    // Historical roots used by merge remain reconstructible from the full log.
    var history = try db.captureLog();
    defer history.deinit();
    try std.testing.expectEqualSlices(u8, prefix.bytes, history.bytes[0..prefix.bytes.len]);
    var old_child = try rural.engine_history.snapshotAt(std.testing.allocator, &history, 9, 3, .{});
    defer old_child.deinit();
    try std.testing.expectEqualStrings("child", old_child.get("record").?);
}

test "Database.open uses published checkpoint plus suffix and equals a full-replay twin" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var writer = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer writer.close();
    _ = try edit(&writer, 1, 0, "seed");
    _ = try writer.publishCheckpoint("openpath1");
    _ = try edit(&writer, 2, 1, "suffix");
    var expected = try writer.captureCheckpoint();
    defer expected.deinit();
    var expected_image = try expected.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer expected_image.deinit();
    writer.close();

    var via_checkpoint = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer via_checkpoint.close();
    var actual = try via_checkpoint.captureCheckpoint();
    defer actual.deinit();
    var actual_image = try actual.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer actual_image.deinit();
    try std.testing.expectEqualDeep(expected_image.image, actual_image.image);
    try std.testing.expectEqual(@as(u64, 2), (try via_checkpoint.status()).sequence);
}

test "corrupt CURRENT fails closed on open without falling back to full replay" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    _ = try edit(&db, 1, 0, "seed");
    _ = try db.publishCheckpoint("corrupt1");
    // Flip one CURRENT byte after a valid publication.
    const current = try db.backend.wal.journal.dir.openFile(std.testing.io, "CURRENT", .{ .mode = .read_write, .follow_symlinks = false });
    defer current.close(std.testing.io);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try current.readPositionalAll(std.testing.io, &byte, 40));
    byte[0] ^= 0xff;
    try current.writePositionalAll(std.testing.io, &byte, 40);
    db.close();
    try std.testing.expectError(error.RecoveryRequired, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options));
}

test "publishCheckpoint advances generation and open still matches" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    _ = try edit(&db, 1, 0, "one");
    const first = try db.publishCheckpoint("gen1");
    try std.testing.expectEqual(@as(u64, 1), first.identity.generation);
    _ = try edit(&db, 2, 1, "two");
    const second = try db.publishCheckpoint("gen2");
    try std.testing.expectEqual(@as(u64, 2), second.identity.generation);
    try std.testing.expectEqual(@as(u64, 2), second.identity.sequence);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try std.testing.expectEqualStrings("two", snap.get("record").?);
}

// Sized for 10,000+ commits: 16,384-slot tables and a 64 MiB journal.
// Bulk tests use smp_allocator: with the testing allocator, replaying 10,000
// frames peaked near 2 GiB. Leak checks for the frozen view stay in
// allocation_cleanup and the failure-index test below.
const bulk: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    .state = .{ .max_receipts = 16_384 },
};

fn checkpointLimits(from: rural.database.Options) rural.checkpoint.Limits {
    return .{
        .max_branches = from.state.max_branches,
        .max_receipts = from.state.max_receipts,
        .max_records_per_branch = from.state.max_records_per_branch,
        .max_key_bytes = from.state.max_key_bytes,
        .max_value_bytes = from.state.max_value_bytes,
        .max_suffix_bytes = from.journal.max_log_bytes,
        .max_frame_payload = from.journal.max_payload,
    };
}

fn requestId(n: u32) [16]u8 {
    var id: [16]u8 = .{0xA0} ** 16;
    std.mem.writeInt(u32, id[0..4], n, .little);
    return id;
}

fn resultKey(buffer: *[64]u8, n: u32) []const u8 {
    return std.fmt.bufPrint(buffer, "__rural/intake-request/{d:0>8}", .{n}) catch unreachable;
}

/// Service-shaped commit on branch 1: `record` becomes `v<sequence>` and one
/// new intake result `r<n>` takes a result-table slot.
fn ingest(db: *Database, n: u32, head: u64) !rural.database.CommitResult {
    var key: [64]u8 = undefined;
    var value: [24]u8 = undefined;
    var result: [24]u8 = undefined;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{
        .{ .put = .{ .key = "record", .value = try std.fmt.bufPrint(&value, "v{d}", .{head + 1}) } },
        .{ .create = .{ .key = resultKey(&key, n), .value = try std.fmt.bufPrint(&result, "r{d}", .{n}) } },
    } } };
    return db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = requestId(n), .request_hash = state.Engine.hashCommand(command), .command = command });
}

test "held checkpoint capture survives 10,000 later commits and recovers through checkpoint plus suffix" {
    const checkpoint = rural.checkpoint;
    const limits = checkpointLimits(bulk);
    const later: u32 = 10_000;
    const gpa = std.heap.smp_allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(gpa, std.testing.io, tmp.dir, "store", bulk);
    defer db.close();
    _ = try ingest(&db, 0, 0);
    try applyCommand(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    try std.testing.expectEqual(@as(u64, 2), captured.sequence);

    var head: u64 = 1;
    for (1..later + 1) |i| head = (try ingest(&db, @intCast(i), head)).receipt.sequence;
    try std.testing.expectEqual(@as(u64, 2 + later), (try db.status()).sequence);

    {
        var late = try db.captureCheckpoint();
        defer late.deinit();
        try std.testing.expectEqual(@as(u64, 2 + later), late.sequence);
    }

    // Nothing committed after the capture is visible through it.
    var key: [64]u8 = undefined;
    var frozen_main = try captured.engine.snapshot(1);
    defer frozen_main.deinit();
    try std.testing.expectEqualStrings("v1", frozen_main.get("record").?);
    try std.testing.expectEqualStrings("r0", frozen_main.get(resultKey(&key, 0)).?);
    try std.testing.expect(frozen_main.get(resultKey(&key, 1)) == null);
    try std.testing.expect(frozen_main.get(resultKey(&key, later)) == null);
    var frozen_child = try captured.engine.snapshot(2);
    defer frozen_child.deinit();
    try std.testing.expectEqualStrings("r0", frozen_child.get(resultKey(&key, 0)).?);
    try std.testing.expect(frozen_child.get(resultKey(&key, 1)) == null);
    try std.testing.expect((try captured.engine.receipt(1, requestId(0))) != null);
    try std.testing.expect((try captured.engine.receipt(1, requestId(1))) == null);
    var image = try captured.engine.exportCheckpoint(gpa, rural.checkpoint_image.default_max_bytes);
    defer image.deinit();
    try std.testing.expectEqual(@as(u64, 2), image.image.sequence);
    try std.testing.expectEqual(@as(usize, 2), image.image.receipts.len);
    try std.testing.expectEqual(@as(usize, 2), image.image.branches[0].records.len);
    try std.testing.expectEqual(@as(usize, 2), image.image.branches[1].records.len);

    // Publish the held capture, reopen, then recover it plus the suffix.
    var log = try db.captureLog();
    defer log.deinit();
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(log.bytes[0..@intCast(captured.journal_offset)], &digest, .{});
    const identity: checkpoint.Identity = .{ .store_id = captured.store_id, .generation = 1, .sequence = captured.sequence, .journal_offset = captured.journal_offset, .prefix_sha256 = digest };
    const encoded = try checkpoint.encodeImage(gpa, &image.image, identity, limits);
    defer gpa.free(encoded);
    _ = try checkpoint.publish(gpa, std.testing.io, db.backend.wal.journal.dir, encoded, identity, "heldcapture", limits);
    db.close();
    db = try Database.open(gpa, std.testing.io, tmp.dir, "store", bulk);

    var loaded = try checkpoint.load(gpa, std.testing.io, db.backend.wal.journal.dir, db.store_id, limits);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(u64, 2), loaded.manifest.identity.sequence);
    var recovered = try state.Engine.importCheckpoint(gpa, bulk.state, &loaded.image.owned.image, rural.checkpoint_image.default_max_bytes);
    defer recovered.deinit();
    var stream = try checkpoint.SuffixReader.init(gpa, std.testing.io, db.backend.wal.journal.file, loaded.manifest.identity, limits);
    defer stream.deinit();
    var replayed: u32 = 0;
    while (true) switch (try stream.next()) {
        .end => break,
        .torn_final_frame => return error.UnexpectedTornFixture,
        .frame => |frame| {
            var intent = try rural.intent_codec.decode(gpa, frame.payload, .{
                .max_encoded_bytes = bulk.journal.max_payload,
                .max_mutations = bulk.state.max_mutations,
                .max_key_bytes = bulk.state.max_key_bytes,
                .max_value_bytes = bulk.state.max_value_bytes,
            });
            defer intent.deinit();
            _ = try recovered.replayDurable(frame.sequence, intent.request);
            replayed += 1;
        },
    };
    try std.testing.expectEqual(later, replayed);
    try std.testing.expectEqual(@as(usize, 2 + later), recovered.receiptCount());
    var recovered_image = try recovered.exportCheckpoint(gpa, rural.checkpoint_image.default_max_bytes);
    defer recovered_image.deinit();
    var full = try db.captureCheckpoint();
    defer full.deinit();
    var full_image = try full.engine.exportCheckpoint(gpa, rural.checkpoint_image.default_max_bytes);
    defer full_image.deinit();
    try std.testing.expectEqualDeep(full_image.image, recovered_image.image);
    var survivor = try recovered.snapshot(1);
    defer survivor.deinit();
    try std.testing.expectEqualStrings("r10000", survivor.get(resultKey(&key, later)).?);
    try std.testing.expectEqualStrings("v10002", survivor.get("record").?);
}

/// Checks one capture against the invariant every `ingest` commit keeps:
/// sequence n holds `record = v<n>` and exactly n intake results on branch 1.
fn expectExact(captured: *Captured, import_it: bool) !void {
    var image = try captured.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer image.deinit();
    try std.testing.expectEqual(captured.sequence, image.image.sequence);
    try std.testing.expectEqual(captured.sequence, @as(u64, image.image.receipts.len));
    const main = image.image.branches[0];
    const sequence: usize = @intCast(captured.sequence);
    try std.testing.expectEqual(sequence + @intFromBool(sequence > 0), main.records.len);
    if (sequence > 0) {
        var expected: [24]u8 = undefined;
        const last = main.records[main.records.len - 1];
        try std.testing.expectEqualStrings("record", last.key);
        try std.testing.expectEqualStrings(try std.fmt.bufPrint(&expected, "v{d}", .{sequence}), last.value);
        try std.testing.expectEqual(captured.sequence, image.image.receipts[sequence - 1].sequence);
    }
    if (import_it) {
        var restored = try state.Engine.importCheckpoint(std.testing.allocator, bulk.state, &image.image, rural.checkpoint_image.default_max_bytes);
        restored.deinit();
    }
}

const Committer = struct {
    db: *Database,
    commits: u32,
    done: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    fn run(self: *Committer) void {
        defer self.done.store(true, .release);
        var head: u64 = 0;
        var n: u32 = 0;
        while (n < self.commits) : (n += 1) {
            head = (ingest(self.db, n, head) catch |err| {
                self.failure = err;
                return;
            }).receipt.sequence;
        }
    }
};

test "checkpoint captures taken during concurrent commits are exact and do not limit the writer" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "store", bulk);
    defer db.close();
    // Held across every concurrent commit below.
    var held = try db.captureCheckpoint();
    defer held.deinit();
    const commits: u32 = 3_000;
    var committer: Committer = .{ .db = &db, .commits = commits };
    const thread = try std.Thread.spawn(.{}, Committer.run, .{&committer});
    var joined = false;
    defer if (!joined) thread.join();
    var mid_run: usize = 0;
    var previous: u64 = 0;
    while (!committer.done.load(.acquire)) {

        var captured = try db.captureCheckpoint();
        defer captured.deinit();
        try std.testing.expect(captured.sequence >= previous);
        previous = captured.sequence;
        try expectExact(&captured, false);
        if (captured.sequence > 0 and captured.sequence < commits) mid_run += 1;
    }
    thread.join();
    joined = true;
    if (committer.failure) |err| return err;
    try std.testing.expect(mid_run >= 4);
    try std.testing.expectEqual(@as(u64, 0), held.sequence);
    try expectExact(&held, true);
    var final = try db.captureCheckpoint();
    defer final.deinit();
    try std.testing.expectEqual(@as(u64, commits), final.sequence);
    try expectExact(&final, true);
}

const FairnessProbe = struct {
    db: *Database,
    granted: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    fn run(self: *FairnessProbe) void {
        var captured = self.db.captureCheckpoint() catch |err| {
            self.failure = err;
            return;
        };
        defer captured.deinit();
        self.granted.store(true, .release);
    }
};

test "pending capture receives the writer gate within two commits without a yield sleep" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "store", bulk);
    defer db.close();
    const commits: u32 = 50_000;
    var committer: Committer = .{ .db = &db, .commits = commits };
    const commit_thread = try std.Thread.spawn(.{}, Committer.run, .{&committer});
    defer commit_thread.join();
    // Let the committer enter its tight loop.
    while (db.writer_commit_count.load(.monotonic) < 100) {
        std.Thread.yield() catch {};
        if (committer.done.load(.acquire)) break;
    }
    var probe: FairnessProbe = .{ .db = &db };
    const capture_thread = try std.Thread.spawn(.{}, FairnessProbe.run, .{&probe});
    capture_thread.join();
    if (probe.failure) |err| return err;
    try std.testing.expect(probe.granted.load(.acquire));
    const request = db.last_capture_request_commits.load(.acquire);
    const grant = db.last_capture_grant_commits.load(.acquire);
    const gap = grant -% request;
    std.debug.print("capture fairness: request_commits={d} grant_commits={d} gap={d}\n", .{ request, grant, gap });
    try std.testing.expect(gap <= 2);
}

test "checkpoint capture at the full receipt and result tables and the journal cap" {
    var capped = options;
    capped.state.max_receipts = 1_024;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", capped);
    defer db.close();
    var head: u64 = 0;
    for (0..1_024) |i| head = (try ingest(&db, @intCast(i), head)).receipt.sequence;
    try std.testing.expectError(error.ReceiptCapacity, ingest(&db, 1_024, head));
    const size = db.backend.wal.journal.size;
    db.close();
    capped.journal.max_log_bytes = @intCast(size);
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", capped);
    try std.testing.expectEqual(size, try db.admitLogCapture(size));
    try std.testing.expectError(error.LogLimitExceeded, db.admitLogCapture(size - 1));

    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    try std.testing.expectEqual(@as(u64, 1_024), captured.sequence);
    try std.testing.expectEqual(size, captured.journal_offset);
    // The capture takes no table slot and no journal byte.
    try std.testing.expectError(error.ReceiptCapacity, ingest(&db, 1_024, head));
    const retry = try ingest(&db, 0, 0);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(@as(u64, 1), retry.receipt.sequence);
    try std.testing.expectEqual(size, db.backend.wal.journal.size);

    var image = try captured.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer image.deinit();
    try std.testing.expectEqual(@as(usize, 1_024), image.image.receipts.len);
    try std.testing.expectEqual(@as(usize, 1_025), image.image.branches[0].records.len);
    var restored = try state.Engine.importCheckpoint(std.testing.allocator, capped.state, &image.image, rural.checkpoint_image.default_max_bytes);
    defer restored.deinit();
    try std.testing.expectEqual(@as(usize, 1_024), restored.receiptCount());
    var again = try restored.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer again.deinit();
    try std.testing.expectEqualDeep(image.image, again.image);
    const current = try db.status();
    try std.testing.expectEqual(@as(u64, 1_024), current.sequence);
    try std.testing.expect(!current.recovery_required);
}

test "checkpoint capture allocation failure at every index leaves the owner usable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    _ = try ingest(&db, 0, 0);
    try applyCommand(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
    var index: usize = 0;
    while (true) : (index += 1) {
        try std.testing.expect(index < 32);
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = index });
        db.allocator = failing.allocator();
        const result = db.captureCheckpoint();
        db.allocator = std.testing.allocator;
        if (result) |value| {
            var captured = value;
            defer captured.deinit();
            try std.testing.expectEqual(@as(u64, 2), captured.sequence);
            try expectExact2(&captured);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(!(try db.status()).recovery_required);
        }
    }
    _ = try ingest(&db, 1, 1);
}

fn expectExact2(captured: *Captured) !void {
    var image = try captured.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer image.deinit();
    try std.testing.expectEqual(@as(usize, 2), image.image.branches.len);
    try std.testing.expectEqual(@as(usize, 2), image.image.receipts.len);
}



fn countGenerationFiles(parent: std.Io.Dir, store: []const u8, prefix: []const u8) !usize {
    const dir = try parent.openDir(std.testing.io, store, .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(std.testing.io);
    var count: usize = 0;
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        if (entry.kind == .file and std.mem.startsWith(u8, entry.name, prefix)) count += 1;
    }
    return count;
}

test "mismatched journal prefix hash returns RecoveryRequired on open" {
    const frame = @import("rural").log_frame;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    _ = try edit(&db, 1, 0, "seed");
    _ = try edit(&db, 2, 1, "keep");
    const published = try db.publishCheckpoint("prefix1");
    try std.testing.expectEqual(@as(u64, 1), published.identity.generation);
    // Rewrite the first transaction under the covered prefix with a different
    // payload of equal length and a valid checksum. Journal open still accepts
    // the frame; checkpoint open must refuse on prefix_sha256 mismatch.
    const journal_file = try db.backend.wal.journal.dir.openFile(std.testing.io, "journal.log", .{ .mode = .read_write, .follow_symlinks = false });
    defer journal_file.close(std.testing.io);
    try std.testing.expect(published.identity.journal_offset > rural.journal.file_header_size + frame.header_size);
    var header: [frame.header_size]u8 = undefined;
    try std.testing.expectEqual(header.len, try journal_file.readPositionalAll(std.testing.io, &header, rural.journal.file_header_size));
    const fields = try frame.inspectHeader(&header, options.journal.max_payload);
    try std.testing.expectEqual(@as(u64, 1), fields.sequence);
    const payload = try std.testing.allocator.alloc(u8, fields.payload_length);
    defer std.testing.allocator.free(payload);
    try std.testing.expectEqual(fields.payload_length, try journal_file.readPositionalAll(std.testing.io, payload, rural.journal.file_header_size + frame.header_size));
    payload[0] ^= 0xff;
    const replacement = try frame.encode(std.testing.allocator, .{ .kind = .transaction, .sequence = 1, .payload = payload }, options.journal.max_payload);
    defer std.testing.allocator.free(replacement);
    try journal_file.writePositionalAll(std.testing.io, replacement, rural.journal.file_header_size);
    try journal_file.sync(std.testing.io);
    db.close();
    try std.testing.expectError(error.RecoveryRequired, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options));
}

test "five publishes retain only CURRENT and one previous generation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var head: u64 = 0;
    var i: u8 = 0;
    while (i < 5) : (i += 1) {
        head = (try edit(&db, i + 1, head, "v")).receipt.sequence;
        var nonce: [8]u8 = undefined;
        const name = try std.fmt.bufPrint(&nonce, "gen{d}", .{i + 1});
        const published = try db.publishCheckpoint(name);
        try std.testing.expectEqual(@as(u64, i + 1), published.identity.generation);
    }
    try std.testing.expectEqual(@as(usize, 2), try countGenerationFiles(tmp.dir, "store", "checkpoint-"));
    try std.testing.expectEqual(@as(usize, 2), try countGenerationFiles(tmp.dir, "store", "manifest-"));
    _ = try db.backend.wal.journal.dir.statFile(std.testing.io, "checkpoint-0000000000000004.bin", .{});
    _ = try db.backend.wal.journal.dir.statFile(std.testing.io, "checkpoint-0000000000000005.bin", .{});
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "checkpoint-0000000000000001.bin", .{}));
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "checkpoint-0000000000000002.bin", .{}));
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "checkpoint-0000000000000003.bin", .{}));
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try std.testing.expectEqual(@as(u64, 5), (try db.status()).sequence);
}

const ConcurrentPublish = struct {
    db: *Database,
    done: std.atomic.Value(usize) = .init(0),
    ok: std.atomic.Value(usize) = .init(0),
    generations: [2]u64 = .{ 0, 0 },
    fn run(self: *ConcurrentPublish, index: usize) void {
        var nonce: [8]u8 = undefined;
        const name = std.fmt.bufPrint(&nonce, "thr{d}", .{index}) catch {
            _ = self.done.fetchAdd(1, .monotonic);
            return;
        };
        if (self.db.publishCheckpoint(name)) |manifest| {
            self.generations[index] = manifest.identity.generation;
            _ = self.ok.fetchAdd(1, .monotonic);
        } else |_| {}
        _ = self.done.fetchAdd(1, .monotonic);
    }
};

test "concurrent publishCheckpoint serializes and never reuses a generation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    _ = try edit(&db, 1, 0, "seed");
    var probe: ConcurrentPublish = .{ .db = &db };
    const t0 = try std.Thread.spawn(.{}, ConcurrentPublish.run, .{ &probe, @as(usize, 0) });
    const t1 = try std.Thread.spawn(.{}, ConcurrentPublish.run, .{ &probe, @as(usize, 1) });
    t0.join();
    t1.join();
    try std.testing.expectEqual(@as(usize, 2), probe.done.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), probe.ok.load(.monotonic));
    try std.testing.expect(probe.generations[0] != probe.generations[1]);
    try std.testing.expect(probe.generations[0] == 1 or probe.generations[0] == 2);
    try std.testing.expect(probe.generations[1] == 1 or probe.generations[1] == 2);
    try std.testing.expectEqual(@as(usize, 2), try countGenerationFiles(tmp.dir, "store", "checkpoint-"));
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}
