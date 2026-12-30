//! Finite functional journal/retry/reopen oracle; no elapsed measurements.
const std = @import("std");
const rural = @import("rural");

const Database = rural.database.Database;
const intake = rural.intake;
const durable = rural.durable_intake;

pub const Counters = struct {
    attempted: u64 = 0,
    accepted: u64 = 0,
    duplicate: u64 = 0,
    rejected: u64 = 0,
    pending: u64 = 0,
};

pub const Report = struct {
    counters: Counters,
    durable_sequence: u64,
    records_after_restart: usize,
    receipts_after_restart: usize,
    committed_batches: u64,
    /// This probe has no service queue or UI process, so those measurements
    /// must remain absent instead of being inferred from journal latency.
    ui_input_p95_ns: ?u64 = null,
    frame_p95_ns: ?u64 = null,
    read_p95_ns: ?u64 = null,
};

pub const Options = struct {
    total_events: u32 = 20_000,
    /// Atomic durable batches are bounded by state.Limits.max_mutations.
    batch_size: u16 = 1000,
    journal_max_bytes: usize = 16 * 1024 * 1024,
    /// Explicit finite receipt bound for refusal/recovery fixtures.
    max_receipts: ?usize = null,
};

fn requestId(id: u64) [16]u8 {
    var request_id: [16]u8 = [_]u8{0} ** 16;
    std.mem.writeInt(u64, request_id[8..16], id, .big);
    return request_id;
}

/// Exercises bounded atomic event batches through prepare -> journal
/// append/sync -> publish, then verifies receipts and records after reopen.
/// This is intentionally not a mixed load test of service and UI.
pub fn runDurableJournalProbe(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8, options: Options) !Report {
    if (options.total_events == 0 or options.batch_size == 0 or options.batch_size > 1000) return error.InvalidEventCount;
    const table_cap = @max(@as(usize, options.total_events), rural.store_limits.min_max_receipts);
    const db_options: rural.database.Options = .{
        .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = options.journal_max_bytes },
        .state = .{ .max_records_per_branch = options.total_events, .max_receipts = options.max_receipts orelse table_cap },
    };
    var db = try Database.open(allocator, io, parent, name, db_options);
    errdefer db.close();
    var expected_head = (try db.status()).sequence;
    var sources: intake.Sources.Registry = .{};
    try sources.add(.{ .source_id = "fixture", .island_id = "local" });
    var counters: Counters = .{};
    var committed_batches: u64 = 0;
    var event: u32 = 0;
    var batch_id: u64 = 1;
    while (event < options.total_events) {
        const count: usize = @min(@as(usize, options.batch_size), @as(usize, options.total_events - event));
        var id_storage: [1000][32]u8 = undefined;
        var events: [1000]intake.Event = undefined;
        for (0..count) |index| {
            const id = try std.fmt.bufPrint(&id_storage[index], "event-{d:0>5}", .{event + @as(u32, @intCast(index))});
            events[index] = .{ .source_id = "fixture", .event_id = id, .metric = "events", .units = 1, .event_time_ms = @intCast(event + @as(u32, @intCast(index))) };
        }
        counters.attempted += count;
        const result = durable.commit(allocator, &db, &sources, requestId(batch_id), expected_head, events[0..count]) catch |err| switch (err) {
            error.RecordLimit, error.ReceiptLimit => return err,
            else => return err,
        };
        if (result.replayed) counters.duplicate += count else {
            counters.accepted += count;
            committed_batches += 1;
            expected_head = result.receipt.head;
        }
        if (event == 0) {
            counters.attempted += count;
            const duplicate = try durable.commit(allocator, &db, &sources, requestId(batch_id), expected_head - 1, events[0..count]);
            if (!duplicate.replayed) return error.MissingDuplicateReceipt;
            counters.duplicate += count;
        }
        event += @intCast(count);
        batch_id += 1;
    }
    db.close();

    var reopened = try Database.open(allocator, io, parent, name, db_options);
    defer reopened.close();
    const reopened_status = try reopened.status();
    var snapshot = try reopened.snapshot(1, reopened_status.context);
    defer snapshot.deinit();
    if (snapshot.count() != options.total_events or reopened_status.receipts != committed_batches) return error.RestartMismatch;
    return .{
        .counters = counters,
        .durable_sequence = reopened_status.sequence,
        .records_after_restart = snapshot.count(),
        .receipts_after_restart = reopened_status.receipts,
        .committed_batches = committed_batches,
    };
}

test "journal probe retains atomic batches and duplicate receipt after restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const report = try runDurableJournalProbe(std.testing.allocator, std.testing.io, tmp.dir, "p26", .{ .total_events = 512 });
    try std.testing.expectEqual(@as(u64, 1024), report.counters.attempted);
    try std.testing.expectEqual(@as(u64, 512), report.counters.accepted);
    try std.testing.expectEqual(@as(u64, 512), report.counters.duplicate);
    try std.testing.expectEqual(@as(usize, 512), report.records_after_restart);
    try std.testing.expectEqual(@as(u64, 1), report.committed_batches);
    try std.testing.expect(report.ui_input_p95_ns == null);
}

test "journal probe admits the exact engine mutation ceiling in one receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const report = try runDurableJournalProbe(std.testing.allocator, std.testing.io, tmp.dir, "p26-limit", .{ .total_events = 1000, .batch_size = 1000 });
    try std.testing.expectEqual(@as(u64, 1), report.committed_batches);
    try std.testing.expectEqual(@as(usize, 1000), report.records_after_restart);
    try std.testing.expectEqual(@as(usize, 1), report.receipts_after_restart);
}

test "journal probe rejects a batch beyond the engine mutation ceiling" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expectError(error.InvalidEventCount, runDurableJournalProbe(std.testing.allocator, std.testing.io, tmp.dir, "p26-over-limit", .{ .total_events = 1, .batch_size = 1001 }));
}

test "finite journal oracle returns receipt-cap refusal rather than repeating the same batch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expectError(error.ReceiptCapacity, runDurableJournalProbe(std.testing.allocator, std.testing.io, tmp.dir, "receipt-cap", .{
        .total_events = 1_025, .batch_size = 1, .max_receipts = rural.store_limits.min_max_receipts,
    }));
}
