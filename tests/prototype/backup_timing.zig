//! Timing-only backup writer-gate hold evidence. Excluded from the functional lane.
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const backup = rural.backup;
const restore = rural.restore;
const state = rural.state_engine;

const cap_options: rural.database.Options = .{
    .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    .state = .{ .max_receipts = 4096, .max_records_per_branch = 4096, .max_value_bytes = 1024 * 1024 },
};
const admission_deadline_ns: u64 = 50 * std.time.ns_per_ms;

fn awakeNs(started: std.Io.Clock.Timestamp) u64 {
    return @intCast(@max(started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds, 0));
}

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
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch,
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

/// Historical hold: stream the image while the writer gate is held.
fn gatedCopyHold(db: *Database, file: std.Io.File) !u64 {
    const io = std.testing.io;
    try db.writer_mutex.lock(io);
    defer db.writer_mutex.unlock(io);
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    _ = try db.backend.wal.journal.copyValidated(db.options.journal.max_log_bytes, file, 0);
    return awakeNs(started);
}

const Writer = struct {
    db: *Database,
    stop: std.atomic.Value(bool) = .init(false),
    writes: std.atomic.Value(u64) = .init(0),
    head: u64,
    n: u64,
    context: state.Context,
    receipt_epoch: u64,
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
            _ = self.db.transact(self.db.store_id, .{ .receipt_epoch = self.receipt_epoch,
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



test "backup writer-gate hold stays inside the admission deadline up to the journal cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "source", cap_options);
    defer source.close();
    var head: u64 = 0;
    var n: u64 = 1;
    try appendRecord(&source, n, head, "marker", "frozen");
    head += 1;
    n += 1;
    const value = try std.testing.allocator.alloc(u8, 128 * 1024);
    defer std.testing.allocator.free(value);
    @memset(value, 'j');
    var gated = try tmp.dir.createFile(std.testing.io, "gated.bin", .{ .read = true, .truncate = true });
    defer gated.close(std.testing.io);

    const targets = [_]u64{ 1 << 20, 8 << 20, 32 << 20, cap_options.journal.max_log_bytes };
    var gated_at_cap: u64 = 0;
    for (targets, 0..) |target, index| {
        try fillUntil(&source, target, value, &head, &n);
        const gated_ns = try gatedCopyHold(&source, gated);
        const name = switch (index) {
            0 => "m1.rural",
            1 => "m8.rural",
            2 => "m32.rural",
            else => "cap.rural",
        };
        const manifest = try backup.create(std.heap.smp_allocator, std.testing.io, &source, tmp.dir, name, .{ .max_backup_bytes = cap_options.journal.max_log_bytes + backup.header_size });
        const hold_ns = source.last_capture_hold_ns.load(.monotonic);
        std.debug.print("backup-hold journal_bytes={d} gated_copy_us={d} capture_hold_us={d}\n", .{ source.backend.wal.journal.size, gated_ns / 1000, hold_ns / 1000 });
        try std.testing.expectEqual(source.backend.wal.journal.size, manifest.journal_bytes);
        try std.testing.expect(hold_ns <= admission_deadline_ns);
        if (index + 1 == targets.len) gated_at_cap = gated_ns;
        if (index != 1) continue;

        // Concurrent appends must not tear the frozen prefix. There is still
        // room below the cap, so the writer can commit while the copy runs.
        const current = try source.status();
        var writer: Writer = .{ .db = &source, .head = head, .n = n, .context = current.context, .receipt_epoch = current.receipt_epoch };
        const thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
        const live = try backup.create(std.heap.smp_allocator, std.testing.io, &source, tmp.dir, "live.rural", .{ .max_backup_bytes = cap_options.journal.max_log_bytes + backup.header_size });
        const live_hold = source.last_capture_hold_ns.load(.monotonic);
        writer.stop.store(true, .release);
        thread.join();
        std.debug.print("backup-hold concurrent journal_bytes={d} capture_hold_us={d} writer_commits={d}\n", .{ live.journal_bytes, live_hold / 1000, writer.writes.load(.acquire) });
        if (writer.failure) |err| std.debug.print("concurrent writer failed: {t}\n", .{err});
        try std.testing.expect(!writer.failed);
        try std.testing.expect(live_hold <= admission_deadline_ns);
        try std.testing.expect(writer.writes.load(.acquire) > 0);
        const journal_limit = cap_options.journal.max_log_bytes;
        const journal_bytes = try tmp.dir.readFileAlloc(std.testing.io, "source/" ++ rural.journal.file_name, std.testing.allocator, .limited(journal_limit));
        defer std.testing.allocator.free(journal_bytes);
        const artifact = try tmp.dir.readFileAlloc(std.testing.io, "live.rural", std.testing.allocator, .limited(journal_limit + backup.header_size));
        defer std.testing.allocator.free(artifact);
        try std.testing.expect(journal_bytes.len >= live.journal_bytes);
        try std.testing.expectEqualSlices(u8, journal_bytes[0..@intCast(live.journal_bytes)], artifact[backup.header_size..]);
        try appendRecord(&source, writer.n, writer.head, "after-backup", "later");
        head = writer.head + 1;
        n = writer.n + 1;
        var restored = try restore.intoNewDirectory(std.heap.smp_allocator, std.testing.io, tmp.dir, "live.rural", "restored", cap_options, journal_limit + backup.header_size);
        defer restored.database.close();
        const restored_status = try restored.database.status();
        try std.testing.expectEqual(live.last_sequence, restored_status.sequence);
        try std.testing.expectEqual(live.store_id, restored.manifest.store_id);
        try std.testing.expect(!std.mem.eql(u8, &live.store_id, &restored_status.store_id));
        try std.testing.expectEqual(@as(usize, 0), restored_status.receipts);
        try std.testing.expectEqual(live.last_sequence + 1, restored_status.receipt_sequence_floor);
        try std.testing.expectError(error.WrongStore, restored.database.receipt(live.store_id, restored_status.receipt_epoch, idOf(1), restored_status.context));
        try std.testing.expect((try restored.database.receipt(restored_status.store_id, restored_status.receipt_epoch, idOf(1), restored_status.context)) == null);
        var snapshot = try restored.database.snapshot(1, (try restored.database.status()).context);
        defer snapshot.deinit();
        try std.testing.expectEqualStrings("frozen", snapshot.get("marker").?);
        try std.testing.expect(snapshot.get("after-backup") == null);
    }
    try std.testing.expect(gated_at_cap > 0);
}
