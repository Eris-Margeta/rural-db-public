//! Scheduled compaction measurements and a deterministic equality control.
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;

fn put(db: *Database, id: u16, head: u64, value: []const u8) !rural.database.CommitResult {
    const command: state.Command = .{ .batch = .{
        .branch_id = 1,
        .expected_head = head,
        .mutations = &.{.{ .put = .{ .key = "k", .value = value } }},
    } };
    var request_id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u16, request_id[0..2], id, .little);
    var logical: [32]u8 = .{0} ** 32;
    std.mem.writeInt(u16, logical[0..2], id, .little);
    const status = try db.status();
    return db.transact(status.store_id, .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = request_id,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = logical,
        .command = command,
    });
}

fn hashJournal(parent: std.Io.Dir, name: []const u8) ![32]u8 {
    const dir = try parent.openDir(std.testing.io, name, .{ .follow_symlinks = false });
    defer dir.close(std.testing.io);
    const file = try dir.openFile(std.testing.io, rural.journal.file_name, .{ .mode = .read_only, .follow_symlinks = false });
    defer file.close(std.testing.io);
    const stat = try file.stat(std.testing.io);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var at: u64 = 0;
    while (at < stat.size) {
        const want: usize = @intCast(@min(buffer.len, stat.size - at));
        try std.testing.expectEqual(want, try file.readPositionalAll(std.testing.io, buffer[0..want], at));
        hasher.update(buffer[0..want]);
        at += want;
    }
    return hasher.finalResult();
}

test "compact timing near 64 MiB journal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const opts: rural.database.Options = .{
        .state = .{ .max_mutations = 128, .max_receipts = 50_000, .max_value_bytes = 64 * 1024 },
        .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 96 * 1024 * 1024 },
    };
    var source = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "wide", opts);
    var head: u64 = 0;
    var id: u16 = 1;
    var pad: [48 * 1024]u8 = undefined;
    @memset(&pad, 'x');
    while (source.backend.wal.journal.size < 64 * 1024 * 1024 and id < 40_000) : (id += 1) {
        const result = try put(&source, id, head, pad[0..]);
        head = result.receipt.sequence;
        if (id == 1_000) {
            var nonce: [8]u8 = "widecp01".*;
            _ = try source.publishCheckpoint(&nonce);
        }
    }
    try std.testing.expect(source.backend.wal.journal.size >= 64 * 1024 * 1024);
    const source_bytes = source.backend.wal.journal.size;
    const source_sequence = (try source.status()).sequence;
    source.close();
    var times: [3]u64 = undefined;
    var compacted_bytes: u64 = 0;
    for (&times, 0..) |*sample, trial| {
        var name_buf: [16]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "out{d}", .{trial});
        const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
        const result = try rural.compact.intoNewDirectory(
            std.heap.smp_allocator,
            std.testing.io,
            tmp.dir,
            "wide",
            tmp.dir,
            name,
            .{ .max_payload = opts.journal.max_payload, .max_log_bytes = opts.journal.max_log_bytes },
        );
        sample.* = @intCast(started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds);
        compacted_bytes = result.compacted_journal_bytes;
    }
    std.debug.print(
        "compact 64MiB timing: source_bytes={d} compacted_bytes={d} ns={d}/{d}/{d}\n",
        .{ source_bytes, compacted_bytes, times[0], times[1], times[2] },
    );
    _ = source_sequence;
}

const bulk_options: rural.database.Options = .{
    .state = .{ .max_mutations = 128, .max_receipts = 20_000 },
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
};

fn checkReopenedRows(
    parent: std.Io.Dir,
    name: []const u8,
    sequence: u64,
    expected_value: []const u8,
    samples: ?*[3]u64,
) !void {
    var opts = bulk_options;
    opts.journal.create_if_missing = false;
    for (0..if (samples != null) @as(usize, 3) else 1) |trial| {
        const started = if (samples != null) std.Io.Clock.Timestamp.now(std.testing.io, .awake) else null;
        var reopened = try Database.open(std.testing.allocator, std.testing.io, parent, name, opts);
        defer reopened.close();
        const status = try reopened.status();
        try std.testing.expectEqual(sequence, status.sequence);
        if (samples) |times| times[trial] = @intCast(started.?.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds);

        var rows = try reopened.snapshot(1, status.context);
        defer rows.deinit();
        try std.testing.expectEqual(@as(usize, 1), rows.count());
        const actual = rows.get("k") orelse return error.MissingFinalRow;
        try std.testing.expect(std.mem.eql(u8, expected_value, actual));
    }
}

fn checkCompactionEquality(checkpoint_at: u16, commits: u16, value_prefix: []const u8, comptime measure: bool) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var value_buf: [16]u8 = undefined;
    const source_bytes = blk: {
        var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bulk", bulk_options);
        defer source.close();
        var head: u64 = 0;
        for (1..@as(usize, commits) + 1) |i| {
            const value = try std.fmt.bufPrint(&value_buf, "{s}{d}", .{ value_prefix, i });
            const result = try put(&source, @intCast(i), head, value);
            head = result.receipt.sequence;
            if (i == checkpoint_at) _ = try source.publishCheckpoint("bulkcp01");
        }
        try std.testing.expectEqual(@as(u64, commits), (try source.status()).sequence);
        break :blk source.backend.wal.journal.size;
    };

    const before = try hashJournal(tmp.dir, "bulk");
    const started = if (measure) std.Io.Clock.Timestamp.now(std.testing.io, .awake) else {};
    const result = try rural.compact.intoNewDirectory(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "bulk",
        tmp.dir,
        "bulk-out",
        .{ .max_payload = bulk_options.journal.max_payload, .max_log_bytes = bulk_options.journal.max_log_bytes },
    );
    const compact_ns: u64 = if (measure) @intCast(started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds) else 0;
    try std.testing.expectEqual(before, try hashJournal(tmp.dir, "bulk"));
    try std.testing.expectEqual(@as(u64, checkpoint_at), result.base_sequence);
    try std.testing.expect(result.compacted_journal_bytes < source_bytes);

    const expected_value = try std.fmt.bufPrint(&value_buf, "{s}{d}", .{ value_prefix, commits });
    var open_ns: [3]u64 = undefined;
    var source_open_ns: [3]u64 = undefined;
    try checkReopenedRows(tmp.dir, "bulk-out", commits, expected_value, if (measure) &open_ns else null);
    try checkReopenedRows(tmp.dir, "bulk", commits, expected_value, if (measure) &source_open_ns else null);
    if (measure) std.debug.print(
        "compact timing: source_bytes={d} compacted_bytes={d} compact_ns={d} source_open_ns={d}/{d}/{d} compacted_open_ns={d}/{d}/{d}\n",
        .{ source_bytes, result.compacted_journal_bytes, compact_ns, source_open_ns[0], source_open_ns[1], source_open_ns[2], open_ns[0], open_ns[1], open_ns[2] },
    );
}

test "compact with 10,000 commits preserves equality and source hash" {
    try checkCompactionEquality(8_000, 10_000, "b", true);
}

test "small compaction equality" {
    try checkCompactionEquality(3, 5, "b\n\x1b\"", false);
}
