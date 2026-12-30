const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;
const options: rural.database.Options = .{
    .state = .{ .max_mutations = 128 },
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 32 * 1024 * 1024 },
};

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
    return db.transact(db.store_id, .{
        .receipt_epoch = 1,
        .context = (try db.status()).context,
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

test "compacted store reopen equals source and leaves source bytes unchanged" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    var head: u64 = 0;
    var i: u16 = 1;
    while (i <= 200) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    var nonce: [8]u8 = "compact1".*;
    const published = try source.publishCheckpoint(&nonce);
    try std.testing.expect(published.identity.sequence > 0);
    while (i <= 250) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    const source_status = try source.status();
    var source_snap = try source.snapshot(1, source_status.context);
    defer source_snap.deinit();
    const expected_value = source_snap.get("k").?;
    source.close();

    const before = try hashJournal(tmp.dir, "source");
    const result = try rural.compact.intoNewDirectory(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "source",
        tmp.dir,
        "compacted",
        .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes },
    );
    try std.testing.expect(result.compacted_journal_bytes < result.source_journal_bytes);
    try std.testing.expectEqual(published.identity.sequence, result.base_sequence);
    try std.testing.expectEqual(published.identity.journal_offset, result.base_offset);
    const after = try hashJournal(tmp.dir, "source");
    try std.testing.expectEqual(before, after);

    var compacted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "compacted", .{
        .state = options.state,
        .journal = .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes, .create_if_missing = false },
    });
    defer compacted.close();
    try std.testing.expectEqual(source_status.sequence, (try compacted.status()).sequence);
    try std.testing.expectEqual(source_status.store_id, (try compacted.status()).store_id);
    var compact_snap = try compacted.snapshot(1, (try compacted.status()).context);
    defer compact_snap.deinit();
    try std.testing.expectEqualStrings(expected_value, compact_snap.get("k").?);
    try std.testing.expect(compacted.backend.wal.journal.base_sequence == published.identity.sequence);
}

test "compact with 10,000 commits preserves equality and source hash" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bulk", .{
        .state = .{ .max_mutations = 128, .max_receipts = 20_000 },
        .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    });
    var head: u64 = 0;
    var i: u16 = 1;
    while (i <= 8_000) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "b{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    var nonce: [8]u8 = "bulkcp01".*;
    _ = try source.publishCheckpoint(&nonce);
    while (i <= 10_000) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "b{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    const source_sequence = (try source.status()).sequence;
    source.close();
    const before = try hashJournal(tmp.dir, "bulk");
    _ = try rural.compact.intoNewDirectory(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "bulk",
        tmp.dir,
        "bulk-out",
        .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    );
    try std.testing.expectEqual(before, try hashJournal(tmp.dir, "bulk"));
    for (0..3) |_| {
        var compacted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bulk-out", .{
            .state = .{ .max_mutations = 128, .max_receipts = 20_000 },
            .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024, .create_if_missing = false },
        });
        defer compacted.close();
        try std.testing.expectEqual(source_sequence, (try compacted.status()).sequence);
    }
    for (0..3) |_| {
        var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bulk", .{
            .state = .{ .max_mutations = 128, .max_receipts = 20_000 },
            .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024, .create_if_missing = false },
        });
        defer reopened.close();
        try std.testing.expectEqual(source_sequence, (try reopened.status()).sequence);
    }
}

test "version-3 compacted journal header is accepted only with matching base fields" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var payload: [rural.journal.file_header_payload_v3]u8 = undefined;
    @memcpy(payload[0..8], "RURALJNL");
    std.mem.writeInt(u32, payload[8..12], rural.journal.file_version_compact, .little);
    @memset(payload[12..16], 0);
    @memset(payload[16..32], 7);
    std.mem.writeInt(u64, payload[32..40], 5, .little);
    std.mem.writeInt(u64, payload[40..48], rural.journal.file_header_size, .little);
    const header = try rural.log_frame.encode(std.testing.allocator, .{
        .kind = .catalog,
        .sequence = 0,
        .payload = &payload,
    }, payload.len);
    defer std.testing.allocator.free(header);
    try std.testing.expectEqual(@as(usize, rural.journal.file_header_size_v3), header.len);
    const meta = try rural.journal.validateSnapshot(header, 1024);
    try std.testing.expectEqual(@as(u64, 5), meta.base_sequence);
    try std.testing.expectEqual(@as(u64, rural.journal.file_header_size), meta.base_offset);
    try std.testing.expectEqual(@as(u64, 5), meta.last_sequence);
}

test "compact preserves 4096 table.limits under default reopen options" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var create_options = options;
    create_options.state.max_receipts = 4_096;
    create_options.state.max_records_per_branch = 4_096;
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "sized-source", create_options);
    var head: u64 = 0;
    var i: u16 = 1;
    while (i <= 20) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    var nonce: [8]u8 = "sizecp01".*;
    _ = try source.publishCheckpoint(&nonce);
    while (i <= 30) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    try std.testing.expectEqual(@as(usize, 4_096), source.backend.wal.engine.limits.max_receipts);
    source.close();

    _ = try rural.compact.intoNewDirectory(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "sized-source",
        tmp.dir,
        "sized-compacted",
        .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes },
    );

    var compacted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "sized-compacted", .{
        .state = .{},
        .journal = .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes, .create_if_missing = false },
    });
    defer compacted.close();
    try std.testing.expectEqual(@as(usize, 4_096), compacted.options.state.max_receipts);
    try std.testing.expectEqual(@as(usize, 4_096), compacted.backend.wal.engine.limits.max_receipts);
}

test "checkpoint-dependent backup restores original receipts and later state" {
    checkpointRoundTrip() catch |err| {
        std.debug.print("checkpoint round trip failed: {t}\n", .{err});
        return err;
    };
}

fn checkpointRoundTrip() !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", .{ .state = .{ .max_receipts = 4096 }, .journal = options.journal });
    var head: u64 = 0;
    var i: u16 = 1;
    while (i <= 40) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    var nonce: [8]u8 = "bkrefus1".*;
    const published = try source.publishCheckpoint(&nonce);
    while (i <= 60) : (i += 1) {
        var value_buf: [16]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "v{d}", .{i});
        const result = try put(&source, i, head, value);
        head = result.receipt.sequence;
    }
    const source_before = try hashJournal(tmp.dir, "source");
    source.close();

    _ = try rural.compact.intoNewDirectory(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "source",
        tmp.dir,
        "compacted",
        .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes },
    );
    try std.testing.expectEqual(source_before, try hashJournal(tmp.dir, "source"));

    var compacted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "compacted", .{
        .state = options.state,
        .journal = .{
            .max_payload = options.journal.max_payload,
            .max_log_bytes = options.journal.max_log_bytes,
            .create_if_missing = false,
        },
    });
    var compacted_open = true;
    defer if (compacted_open) compacted.close();
    try std.testing.expect(compacted.backend.wal.journal.base_sequence == published.identity.sequence);
    try std.testing.expect(compacted.backend.wal.journal.base_sequence != 0);

    const late = try put(&compacted, 61, head, "v61");
    head = late.receipt.sequence;
    const before = try hashJournal(tmp.dir, "compacted");
    const captured = try rural.backup.create(std.testing.allocator, std.testing.io, &compacted, tmp.dir, "compact.rural", .{ .max_backup_bytes = 32 * 1024 * 1024 });
    try std.testing.expectEqual(head, captured.last_sequence);
    try std.testing.expectEqual(before, try hashJournal(tmp.dir, "compacted"));
    var restored = try rural.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "compact.rural", "restored", options, 32 * 1024 * 1024);
    const restored_status = try restored.database.status();
    try std.testing.expectEqual(head, restored_status.sequence);
    try std.testing.expectEqual(@as(usize, 4096), restored.database.options.state.max_receipts);
    var snapshot = try restored.database.snapshot(1, restored_status.context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("v61", snapshot.get("k").?);
    // Restore
    // publishes a fresh identity with an empty retry ledger, floor = captured
    // sequence + 1; historical retries stay valid only on the original store
    // (docs/storage.md; tests/prototype/restore_lifecycle.zig:31-33).
    // Was: every original request 1..61 retried on the restored store replays with
    // sequence = id and equals the compacted source receipt. The per-id sequence
    // check is kept on the compacted source; data/head checks above are unchanged.
    try std.testing.expect(!std.mem.eql(u8, &compacted.store_id, &restored.database.store_id));
    try std.testing.expectEqual(head + 1, restored_status.receipt_sequence_floor);
    var receipt_id: u16 = 1;
    while (receipt_id <= 61) : (receipt_id += 1) {
        var original_id: [16]u8 = .{0} ** 16;
        std.mem.writeInt(u16, original_id[0..2], receipt_id, .little);
        try std.testing.expectError(error.WrongStore, restored.database.receipt(compacted.store_id, 1, original_id, restored_status.context));
        try std.testing.expectEqual(@as(?state.Receipt, null), try restored.database.receipt(restored.database.store_id, 1, original_id, restored_status.context));
        try std.testing.expectEqual(@as(u64, receipt_id), (try compacted.receipt(compacted.store_id, 1, original_id, (try compacted.status()).context)).?.sequence);
    }
    var service = try rural.service_recovery.Recovery.init(std.testing.allocator, std.testing.io, compacted.backend.wal.journal.dir);
    defer service.deinit();
    const service_capture = try service.execute(&compacted, .{9} ** 16);
    try std.testing.expect(service_capture.checkpoint_publish == null);
    compacted.close();
    compacted_open = false;
    var source_reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "compacted", options);
    defer source_reopened.close();
    const original_retry = try put(&source_reopened, 1, 0, "v1");
    try std.testing.expect(original_retry.replayed);
    try std.testing.expectEqual(@as(u64, 1), original_retry.receipt.sequence);
    restored.database.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "restored", options);
    defer reopened.close();
    try std.testing.expectEqual(head, (try reopened.status()).sequence);
}

test "compact missing limits refuses before target creation and preserves source journal" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options); _ = try put(&source, 1, 0, "kept"); _ = try source.publishCheckpoint("missinglim"); source.close();
    const before = try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", std.testing.allocator, .limited(32 * 1024 * 1024)); defer std.testing.allocator.free(before);
    try tmp.dir.deleteFile(std.testing.io, "source/table.limits");
    try std.testing.expectError(error.MissingStoreLimits, rural.compact.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "source", tmp.dir, "target", .{ .max_payload = 64 * 1024, .max_log_bytes = 32 * 1024 * 1024 }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(std.testing.io, "target", .{}));
    const after = try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", std.testing.allocator, .limited(32 * 1024 * 1024)); defer std.testing.allocator.free(after); try std.testing.expectEqualSlices(u8, before, after);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(std.testing.io, "source/table.limits", .{}));
}
