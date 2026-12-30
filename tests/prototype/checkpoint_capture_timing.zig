//! Checkpoint timing evidence and its untimed branch inventory companion.
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
const branch_count = 1_024;

fn requestId(n: u32) [16]u8 {
    var id: [16]u8 = .{0xA0} ** 16;
    std.mem.writeInt(u32, id[0..4], n, .little);
    return id;
}

fn resultKey(buffer: *[64]u8, n: u32) []const u8 {
    return std.fmt.bufPrint(buffer, "__rural/intake-request/{d:0>8}", .{n}) catch unreachable;
}

fn ingest(db: *Database, n: u32, head: u64) !rural.database.CommitResult {
    var key: [64]u8 = undefined;
    var value: [24]u8 = undefined;
    var result: [24]u8 = undefined;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{
        .{ .put = .{ .key = "record", .value = try std.fmt.bufPrint(&value, "v{d}", .{head + 1}) } },
        .{ .create = .{ .key = resultKey(&key, n), .value = try std.fmt.bufPrint(&result, "r{d}", .{n}) } },
    } } };
    return transact(db, n, command);
}

fn transact(db: *Database, n: u32, command: state.Command) !rural.database.CommitResult {
    const status = try db.status();
    return db.transact(db.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = requestId(n), .request_hash = state.Engine.hashCommand(command), .command = command });
}

fn populateBranches(db: *Database) !void {
    _ = try ingest(db, 0, 0);
    for (0..branch_count - 1) |i| {
        const command: state.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2 + i, .expected_source_head = 1 } };
        _ = try transact(db, @intCast(100_000 + i), command);
    }
}

const later_value = "later\n\x1b\"";

fn expectInventory(capture: *const rural.database.CapturedCheckpoint, seed: *const state.Snapshot, updated: ?*const state.Snapshot) !void {
    const sequence: u64 = if (updated != null) branch_count + 1 else branch_count;
    try std.testing.expectEqual(sequence, capture.sequence);
    try std.testing.expectEqual(branch_count, capture.engine.view.branchSlots());
    try std.testing.expectEqual(sequence, capture.engine.receiptCount());

    // Branch IDs are also their first heads: one seed batch, then forks in ID order.
    for (1..branch_count + 1) |id| {
        const changed = id == 1 and updated != null;
        var snap = try capture.engine.snapshot(id);
        defer snap.deinit();
        try std.testing.expectEqual(id, snap.branch_id);
        try std.testing.expectEqual(if (changed) sequence else id, snap.head);
        try std.testing.expectEqual((updated orelse seed).root_nonce, snap.root_nonce);
        try std.testing.expect(snap.data.root == (if (changed) updated.? else seed).data.root);
        const value = snap.get("record") orelse return error.MissingRecord;
        try std.testing.expect(std.mem.eql(u8, if (changed) later_value else "v1", value));

        const request = requestId(if (id == 1) 0 else @intCast(100_000 + (id - 2)));
        const receipt = (try capture.engine.receipt(1, request)) orelse return error.MissingReceipt;
        try std.testing.expectEqual(request, receipt.request_id);
        try std.testing.expectEqual(id, receipt.sequence);
        try std.testing.expectEqual(id, receipt.branch_id);
    }
    const later = try capture.engine.receipt(1, requestId(1));
    try std.testing.expectEqual(updated != null, later != null);
    if (later) |receipt| {
        try std.testing.expectEqual(requestId(1), receipt.request_id);
        try std.testing.expectEqual(sequence, receipt.sequence);
        try std.testing.expectEqual(1, receipt.branch_id);
    }
}

test "capture branch inventory matches all generated roots and receipts across a later write" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try populateBranches(&db);
    const context = (try db.status()).context;
    var seed = try db.snapshot(1, context);
    defer seed.deinit();
    var held = try db.captureCheckpoint();
    defer held.deinit();
    try expectInventory(&held, &seed, null);

    _ = try transact(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{
        .{ .put = .{ .key = "record", .value = later_value } },
    } } });
    var updated = try db.snapshot(1, context);
    defer updated.deinit();
    try std.testing.expect(seed.data.root != updated.data.root);
    try std.testing.expect(seed.root_nonce != updated.root_nonce);
    try expectInventory(&held, &seed, null);
    var fresh = try db.captureCheckpoint();
    defer fresh.deinit();
    try expectInventory(&fresh, &seed, &updated);
}

test "checkpoint capture hold p99 at max_branches stays under 1 ms" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try populateBranches(&db);
    var samples: [64]u64 = undefined;
    for (&samples) |*slot| {
        db.last_capture_hold_ns.store(0, .monotonic);
        var captured = try db.captureCheckpoint();
        defer captured.deinit();
        slot.* = db.last_capture_hold_ns.load(.monotonic);
    }
    std.mem.sort(u64, &samples, {}, std.sort.asc(u64));
    const p99 = samples[(samples.len * 99) / 100];
    std.debug.print("checkpoint capture writer-gate hold at 1,024 branches: p50={d} ns p99={d} ns max={d} ns profile=" ++ @tagName(@import("builtin").mode) ++ " samples={d}\n", .{ samples[samples.len / 2], p99, samples[samples.len - 1], samples.len });
    try std.testing.expect(p99 <= 1_000_000);
    var captured = try db.captureCheckpoint();
    defer captured.deinit();
    var image = try captured.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
    defer image.deinit();
    try std.testing.expectEqual(@as(usize, 1_024), image.image.branches.len);
}

test "open timing full journal versus checkpoint plus empty suffix" {
    // Apple M3 evidence helper: 20,000 records in batches of 64, then compare
    // three full-journal opens against three checkpoint opens (empty suffix).
    const seed: rural.database.Options = .{
        .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
        .state = .{ .max_receipts = 100_000, .max_mutations = 128 },
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "store", seed);
        defer db.close();
        var head: u64 = 0;
        var batch_index: u32 = 0;
        var muts: [64]state.Mutation = undefined;
        var keys: [64][16]u8 = undefined;
        var vals: [64][16]u8 = undefined;
        var remaining: usize = 20_000;
        while (remaining > 0) {
            const n = @min(64, remaining);
            for (0..n) |i| {
                const index = 20_000 - remaining + i;
                @memset(&keys[i], 0);
                @memset(&vals[i], 0);
                _ = try std.fmt.bufPrint(&keys[i], "k{d}", .{index});
                _ = try std.fmt.bufPrint(&vals[i], "v{d}", .{index});
                muts[i] = .{ .put = .{ .key = keys[i][0..], .value = vals[i][0..] } };
            }
            var request_id: [16]u8 = undefined;
            @memset(&request_id, 0);
            std.mem.writeInt(u32, request_id[0..4], batch_index, .little);
            var logical: [32]u8 = undefined;
            @memcpy(logical[0..16], &request_id);
            @memcpy(logical[16..], &request_id);
            const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = muts[0..n] } };
            const status = try db.status();
            const result = try db.transact(db.store_id, .{
                .receipt_epoch = status.receipt_epoch,
                .context = status.context,
                .request_id = request_id,
                .request_hash = state.Engine.hashCommand(command),
                .logical_request_hash = logical,
                .command = command,
            });
            head = result.receipt.head;
            batch_index += 1;
            remaining -= n;
        }
        try std.testing.expectEqual(@as(u64, 313), (try db.status()).sequence);
    }
    var full_ns: [3]u64 = undefined;
    for (&full_ns) |*sample| {
        const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
        var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "store", seed);
        defer db.close();
        try std.testing.expectEqual(@as(u64, 313), (try db.status()).sequence);
        sample.* = @intCast(started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds);
    }
    {
        var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "store", seed);
        defer db.close();
        _ = try db.publishCheckpoint("opentiming");
    }
    var checkpoint_ns: [3]u64 = undefined;
    for (&checkpoint_ns) |*sample| {
        const started = std.Io.Clock.Timestamp.now(std.testing.io, .awake);
        var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "store", seed);
        defer db.close();
        try std.testing.expectEqual(@as(u64, 313), (try db.status()).sequence);
        sample.* = @intCast(started.durationTo(std.Io.Clock.Timestamp.now(std.testing.io, .awake)).raw.nanoseconds);
    }
    std.debug.print(
        "L16 open timing evidence: full_ns={d}/{d}/{d} checkpoint_ns={d}/{d}/{d} records=20000 sequences=313\n",
        .{ full_ns[0], full_ns[1], full_ns[2], checkpoint_ns[0], checkpoint_ns[1], checkpoint_ns[2] },
    );
}
