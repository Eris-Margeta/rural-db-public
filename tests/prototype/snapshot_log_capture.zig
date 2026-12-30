const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const Database = rural.database.Database;
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
    .state = .{ .max_receipts = 1024, .max_mutations = 8, .max_records_per_branch = 16,
        .max_branches = 2, .max_key_bytes = 128, .max_value_bytes = 1024, .max_request_bytes = 8192 },
};

fn commit(db: *Database, setup: rural.database.Status, id: u8, command: state.Command) !void {
    _ = try db.transact(setup.store_id, .{ .receipt_epoch = setup.receipt_epoch,
        .context = setup.context, .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command });
}

fn literalFinal(x: ?[]const u8, obsolete: ?[]const u8) bool {
    return x != null and std.mem.eql(u8, x.?, "new") and obsolete == null;
}

test "snapshot and bounded journal capture share literal global boundary and preserve old owners" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "capture", options);
    var opened = true;
    defer if (opened) db.close();
    const setup = try db.status();
    const context = setup.context;
    {
        var empty = try db.captureSnapshotLog(.{ .branch_id = 1, .context = context, .max_log_bytes = 65536 });
        defer empty.deinit();
        try std.testing.expectEqual(@as(u64, 0), empty.sequence);
        try std.testing.expectEqual(@as(u64, 0), empty.floor);
        try std.testing.expectEqual(@as(u64, 0), empty.replay.last_sequence);
    }
    try commit(&db, setup, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{ .{ .put = .{ .key = "x", .value = "old" } }, .{ .put = .{ .key = "obsolete", .value = "present" } } } } });
    try commit(&db, setup, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
    var initial = try db.captureSnapshotLog(.{ .branch_id = 1, .context = context, .max_log_bytes = 65536 });
    var initial_owned = true;
    defer if (initial_owned) initial.deinit();
    try std.testing.expectEqual(@as(u64, 2), initial.sequence);
    try std.testing.expectEqual(@as(u64, 1), initial.snapshot.head);
    try std.testing.expectEqualStrings("old", initial.snapshot.get("x").?);
    try commit(&db, setup, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 1,
        .mutations = &.{ .{ .put = .{ .key = "x", .value = "new" } }, .{ .delete = "obsolete" } } } });
    try commit(&db, setup, 4, .{ .batch = .{ .branch_id = 2, .expected_head = 2,
        .mutations = &.{.{ .put = .{ .key = "side", .value = "other branch" } }} } });
    var later = try db.captureSnapshotLog(.{ .branch_id = 1, .context = context,
        .max_log_bytes = 65536, .after_sequence = initial.sequence });
    defer later.deinit();
    try std.testing.expectEqual(@as(u64, 4), later.sequence);
    try std.testing.expectEqual(@as(u64, 4), later.replay.last_sequence);
    try std.testing.expectEqual(@as(u64, 3), later.snapshot.head);
    try std.testing.expectEqualDeep(initial.store_id, later.store_id);
    try std.testing.expectEqual(initial.open_id, later.open_id);
    try std.testing.expectEqualDeep(context, later.context);
    try std.testing.expectEqualStrings("new", later.snapshot.get("x").?);
    try std.testing.expect(later.snapshot.get("obsolete") == null);
    try std.testing.expect(later.snapshot.get("side") == null);
    try std.testing.expectEqualStrings("old", initial.snapshot.get("x").?);
    try std.testing.expectEqualStrings("present", initial.snapshot.get("obsolete").?);
    // Independent literal map: apply only a completely validated branch-1 batch.
    var x: ?[]const u8 = "old";
    var obsolete: ?[]const u8 = "present";
    var covered: u64 = 0;
    var selected: usize = 0;
    while (try later.replay.next()) |frame| {
        try std.testing.expectEqual(covered + 1, frame.sequence);
        covered = frame.sequence;
        try std.testing.expectEqual(rural.log_frame.RecordKind.transaction, frame.kind);
        var decoded = try rural.intent_codec.decode(std.testing.allocator, frame.payload, .{
            .max_encoded_bytes = 8192, .max_mutations = 8, .max_key_bytes = 128, .max_value_bytes = 1024 });
        defer decoded.deinit();
        if (frame.sequence <= initial.sequence) continue;
        const batch = decoded.request.command.batch;
        if (frame.sequence == 3) {
            try std.testing.expectEqual(@as(u64, 1), batch.branch_id);
            try std.testing.expectEqual(@as(u64, 1), batch.expected_head);
            try std.testing.expectEqual(@as(usize, 2), batch.mutations.len);
            try std.testing.expectEqualStrings("x", batch.mutations[0].put.key);
            try std.testing.expectEqualStrings("new", batch.mutations[0].put.value);
            try std.testing.expectEqualStrings("obsolete", batch.mutations[1].delete);
            // Validate the entire envelope before changing either literal entry.
            x = batch.mutations[0].put.value;
            obsolete = null;
            selected += 1;
        } else {
            try std.testing.expectEqual(@as(u64, 4), frame.sequence);
            try std.testing.expectEqual(@as(u64, 2), batch.branch_id);
            try std.testing.expectEqual(@as(usize, 1), batch.mutations.len);
            try std.testing.expectEqualStrings("side", batch.mutations[0].put.key);
            try std.testing.expectEqualStrings("other branch", batch.mutations[0].put.value);
        }
    }
    try std.testing.expectEqual(@as(u64, 4), covered);
    try std.testing.expectEqual(@as(usize, 1), selected);
    try std.testing.expect(literalFinal(x, obsolete));
    // Omitting the selected transaction must be rejected by the same oracle.
    try std.testing.expect(!literalFinal("old", "present"));
    initial.deinit();
    initial_owned = false;
    try std.testing.expectError(error.LogLimitExceeded, db.captureSnapshotLog(.{ .branch_id = 1, .context = context, .max_log_bytes = 1 }));
    try std.testing.expectError(error.FeedCursorAhead, db.captureSnapshotLog(.{ .branch_id = 1, .context = context, .max_log_bytes = 65536, .after_sequence = 5 }));
    var stale = context;
    stale.authorization_epoch += 1;
    try std.testing.expectError(error.AuthorizationEpochMismatch, db.captureSnapshotLog(.{ .branch_id = 1, .context = stale, .max_log_bytes = 65536 }));
    {
        var usable = try db.captureSnapshotLog(.{ .branch_id = 1, .context = context, .max_log_bytes = 65536, .after_sequence = 4 });
        defer usable.deinit();
        try std.testing.expectEqual(@as(u64, 4), usable.sequence);
        try std.testing.expect(!(try db.status()).recovery_required);
    }
    db.close();
    opened = false;
    try std.testing.expectError(error.Closed, db.captureSnapshotLog(.{ .branch_id = 1, .context = context, .max_log_bytes = 65536 }));
    try std.testing.expectEqualStrings("new", later.snapshot.get("x").?);
    try std.testing.expectEqual(@as(u64, 4), later.replay.last_sequence);
}

const Barrier = struct {
    var active: ?*Barrier = null; // Set before spawn; cleared only after joins.
    target: std.Io.File.Handle,
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle != self.target) return;
        self.entered.store(true, .release);
        wait(&self.release) catch return error.InputOutput;
    }

    fn wait(flag: *std.atomic.Value(bool)) !void {
        for (0..5000) |_| {
            if (flag.load(.acquire)) return;
            try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
        }
        return error.TestBarrierTimeout;
    }
};

const Writer = struct {
    db: *Database,
    setup: rural.database.Status,
    failure: ?anyerror = null,
    fn run(self: *Writer) void {
        commit(self.db, self.setup, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "record", .value = "durable" } }} } }) catch |err| {
            self.failure = err;
        };
    }
};

const Capture = struct {
    db: *Database,
    context: state.Context,
    started: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    value: ?rural.database.CapturedSnapshotLog = null,
    failure: ?anyerror = null,
    fn run(self: *Capture) void {
        self.started.store(true, .release);
        defer self.done.store(true, .release);
        self.value = self.db.captureSnapshotLog(.{ .branch_id = 1, .context = self.context, .max_log_bytes = 65536 }) catch |err| {
            self.failure = err;
            return;
        };
    }
};

test "snapshot log capture waits for synced publication without blocking old readers" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = Barrier.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    const setup = try db.status();
    var barrier: Barrier = .{ .target = db.backend.wal.journal.file.handle };
    Barrier.active = &barrier;
    defer Barrier.active = null;
    var writer: Writer = .{ .db = &db, .setup = setup };
    const writer_thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    var writer_joined = false;
    defer if (!writer_joined) {
        barrier.release.store(true, .release);
        writer_thread.join();
    };
    try Barrier.wait(&barrier.entered);
    var old = try db.snapshot(1, setup.context);
    defer old.deinit();
    try std.testing.expectEqual(@as(u64, 0), old.head);
    var capture: Capture = .{ .db = &db, .context = setup.context };
    defer if (capture.value) |*value| value.deinit();
    const capture_thread = try std.Thread.spawn(.{}, Capture.run, .{&capture});
    var capture_joined = false;
    defer if (!capture_joined) {
        barrier.release.store(true, .release);
        capture_thread.join();
    };
    try Barrier.wait(&capture.started);
    var observed_pending = false;
    for (0..5000) |_| {
        if (db.capture_pending.load(.acquire) > 0) { observed_pending = true; break; }
        try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
    }
    try std.testing.expect(observed_pending);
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
    try std.testing.expectEqual(@as(u64, 1), result.replay.last_sequence);
    try std.testing.expectEqual(@as(u64, 1), result.snapshot.head);
    try std.testing.expectEqualStrings("durable", result.snapshot.get("record").?);
    try std.testing.expect(old.get("record") == null);
}

const CancelRead = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn read(userdata: ?*anyopaque, file: std.Io.File, data: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
        if (target == file.handle) return error.Canceled;
        return std.testing.io.vtable.fileReadPositional(userdata, file, data, offset);
    }
};

test "snapshot log capture allocation refusal and cancellation release retained root and gates" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileReadPositional = CancelRead.read;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "faults", options);
    defer db.close();
    const setup = try db.status();
    const journal = &db.backend.wal.journal;
    const request: rural.database.SnapshotLogRequest = .{ .branch_id = 1,
        .context = setup.context, .max_log_bytes = 65536 };
    for (0..2) |mode| {
        const before = try db.status();
        var held = try db.captureSnapshotLog(request);
        defer held.deinit();
        if (mode == 0) {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
            const original = journal.allocator;
            journal.allocator = failing.allocator();
            defer journal.allocator = original;
            try std.testing.expectError(error.OutOfMemory, db.captureSnapshotLog(request));
        } else {
            CancelRead.target = journal.file.handle;
            defer CancelRead.target = null;
            try std.testing.expectError(error.Canceled, db.captureSnapshotLog(request));
        }
        try std.testing.expectEqual(@as(u32, 0), db.capture_pending.load(.acquire));
        const after = try db.status();
        try std.testing.expectEqual(before.sequence, after.sequence);
        try std.testing.expectEqualDeep(before.context, after.context);
        try std.testing.expect(!after.recovery_required);
        try std.testing.expectEqual(before.sequence, held.snapshot.head);
        if (mode == 0) {
            try std.testing.expect(held.snapshot.get("x") == null);
        } else {
            try std.testing.expect(std.mem.eql(u8, "usable", held.snapshot.get("x").?));
            try std.testing.expectEqual(@as(u64, 1), (try held.replay.next()).?.sequence);
        }
        try std.testing.expect((try held.replay.next()) == null);
        try commit(&db, setup, @intCast(mode + 1), .{ .batch = .{ .branch_id = 1,
            .expected_head = before.sequence, .mutations = &.{.{ .put = .{ .key = "x", .value = "usable" } }} } });
        var captured = try db.captureSnapshotLog(request);
        defer captured.deinit();
        try std.testing.expectEqual(before.sequence + 1, captured.sequence);
        try std.testing.expectEqualStrings("usable", captured.snapshot.get("x").?);
    }
}
