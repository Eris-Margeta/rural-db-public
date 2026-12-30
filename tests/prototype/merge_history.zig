const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
test "history caller cap refuses without poisoning subsequent capture" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try std.testing.expectError(error.LogLimitExceeded, db.captureLogBounded(1));
    var replay = try db.captureLogBounded(options.journal.max_log_bytes);
    defer replay.deinit();
    try std.testing.expectEqual(@as(u64, 0), replay.last_sequence);
}
const history = rural.engine_history;
fn commit(db: *Database, id: u8, command: state.Command) !void {
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}
fn fixture(db: *Database) !void {
    try commit(db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "document", .value = "original" } }} } });
    try commit(db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } });
    try commit(db, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .put = .{ .key = "document", .value = "current" } }} } });
    try commit(db, 4, .{ .fork = .{ .source_branch_id = 3, .target_branch_id = 4, .expected_source_head = 2 } });
    try commit(db, 5, .{ .drop = .{ .branch_id = 3, .expected_head = 2 } });
}
test "exact historical roots match independently retained snapshots and outlive capture" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    var opened = true;
    defer if (opened) db.close();
    try commit(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "document", .value = "original" } }} } });
    var oracle = try db.snapshot(1, (try db.status()).context);
    defer oracle.deinit();
    try commit(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } });
    var child_oracle = try db.snapshot(3, (try db.status()).context);
    defer child_oracle.deinit();
    try commit(&db, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .put = .{ .key = "document", .value = "current" } }} } });
    try commit(&db, 4, .{ .fork = .{ .source_branch_id = 3, .target_branch_id = 4, .expected_source_head = 2 } });
    try commit(&db, 5, .{ .drop = .{ .branch_id = 3, .expected_head = 2 } });
    var replay = try db.captureLogBounded(options.journal.max_log_bytes);
    var retained = true;
    defer if (retained) replay.deinit();
    _ = try replay.next();
    const position = replay.position;
    var past = try history.snapshotAt(std.testing.allocator, &replay, 1, 1, .{});
    defer past.deinit();
    var old_child = try history.snapshotAt(std.testing.allocator, &replay, 3, 2, .{});
    defer old_child.deinit();
    var grandchild = try history.snapshotAt(std.testing.allocator, &replay, 4, 4, .{});
    defer grandchild.deinit();
    try std.testing.expectEqual(position, replay.position);
    try std.testing.expectEqualStrings(oracle.get("document").?, past.get("document").?);
    try std.testing.expectEqualStrings(child_oracle.get("document").?, old_child.get("document").?);
    try std.testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(std.testing.allocator, &replay, 1, 2, .{}));
    try std.testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(std.testing.allocator, &replay, 1, 6, .{}));
    try std.testing.expectError(error.UnknownBranch, history.snapshotAt(std.testing.allocator, &replay, 99, 1, .{}));
    try std.testing.expectError(error.BranchDeleted, history.snapshotAt(std.testing.allocator, &replay, 3, 5, .{}));
    try std.testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(std.testing.allocator, &replay, 3, 0, .{}));
    try commit(&db, 6, .{ .batch = .{ .branch_id = 4, .expected_head = 4, .mutations = &.{.{ .put = .{ .key = "document", .value = "later" } }} } });
    try std.testing.expectEqual(@as(u64, 5), replay.last_sequence);
    db.close();
    opened = false;
    replay.deinit();
    retained = false;
    try std.testing.expectEqualStrings("original", past.get("document").?);
    try std.testing.expectEqualStrings("original", grandchild.get("document").?);
}
fn reconstruct(a: std.mem.Allocator, replay: *const rural.journal.Replay) !void {
    var snapshot = try history.snapshotAt(a, replay, 4, 4, .{});
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("original", snapshot.get("document").?);
}
const Stop = struct {
    calls: usize = 0,
    at: usize,
    fn checkpoint(context: ?*anyopaque) anyerror!void {
        const self: *Stop = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        if (self.calls == self.at) return error.Canceled;
    }
};
test "history frame state limits checkpoints and exhaustive allocations" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try fixture(&db);
    var replay = try db.captureLog();
    defer replay.deinit();
    try std.testing.expectError(error.InvalidLimits, history.snapshotAt(std.testing.allocator, &replay, 1, 0, .{ .max_frames = 0 }));
    try std.testing.expectError(error.InvalidLimits, history.snapshotAt(std.testing.allocator, &replay, 1, 0, .{ .state = .{ .max_branches = 0 } }));
    try std.testing.expectError(error.HistoryFrameLimit, history.snapshotAt(std.testing.allocator, &replay, 4, 4, .{ .max_frames = 3 }));
    try std.testing.expectError(error.BranchLimit, history.snapshotAt(std.testing.allocator, &replay, 4, 4, .{ .state = .{ .max_branches = 1 } }));
    for (1..11) |at| {
        var stop = Stop{ .at = at };
        try std.testing.expectError(error.Canceled, history.snapshotAt(std.testing.allocator, &replay, 4, 4, .{ .budget = .{ .context = &stop, .checkpoint = Stop.checkpoint } }));
    }
    var after_delivery = Stop{ .at = 11 };
    var delivered = try history.snapshotAt(std.testing.allocator, &replay, 4, 4, .{ .budget = .{ .context = &after_delivery, .checkpoint = Stop.checkpoint } });
    defer delivered.deinit();
    try std.testing.expectEqual(@as(usize, 10), after_delivery.calls);
    try std.testing.expectEqualStrings("original", delivered.get("document").?);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, reconstruct, .{&replay});
    var initial = try history.snapshotAt(std.testing.allocator, &replay, 1, 0, .{});
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 0), initial.count());
}
test "bounded journal capture refuses before allocation and validates complete corruption" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "journal", options.journal);
    defer journal.close();
    _ = try journal.append(.transaction, "payload");
    var fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    journal.allocator = fail.allocator();
    try std.testing.expectError(error.LogLimitExceeded, journal.replayBounded(rural.journal.file_header_size));
    try std.testing.expectEqual(@as(usize, 0), fail.allocations);
    journal.allocator = std.testing.allocator;
    var normal = try journal.replay();
    normal.deinit();
    try journal.file.writePositionalAll(std.testing.io, "X", journal.size - 1);
    try std.testing.expectError(error.RecoveryRequired, journal.replayBounded(options.journal.max_log_bytes));
}
test "bounded capture refuses truncated live log without prefix reconstruction" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try fixture(&db);
    try db.backend.wal.journal.file.setLength(std.testing.io, db.backend.wal.journal.size - 1);
    try std.testing.expectError(error.RecoveryRequired, db.captureLogBounded(options.journal.max_log_bytes));
}
fn captureAllocations(a: std.mem.Allocator, db: *Database) !void {
    const original = db.backend.wal.journal.allocator;
    db.backend.wal.journal.allocator = a;
    defer db.backend.wal.journal.allocator = original;
    var replay = try db.captureLogBounded(options.journal.max_log_bytes);
    defer replay.deinit();
    try std.testing.expectEqual(@as(u64, 5), replay.last_sequence);
}
test "capture allocation failure releases gates and unhealthy owners reject" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try fixture(&db);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, captureAllocations, .{&db});
    var replay = try db.captureLog();
    defer replay.deinit();
    db.recovery_required = true;
    try std.testing.expectError(error.RecoveryRequired, db.captureLogBounded(options.journal.max_log_bytes));
    db.recovery_required = false;
    db.closed = true;
    try std.testing.expectError(error.Closed, db.captureLogBounded(options.journal.max_log_bytes));
    db.closed = false;
    var again = try db.captureLog();
    defer again.deinit();
    try std.testing.expectEqual(replay.last_sequence, again.last_sequence);
}

test "merge_base pin retains parent root across drop while descendant stays readable" {
    // After fixture parent drop (branch 3 deleted, grandchild 4 live): retain a
    // merge_base pin on the deleted parent's root. Pins are independent of
    // Database.drop wiring; balances must stay exact until each owner releases.
    const pins = rural.branch_pins;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try fixture(&db);
    // fixture: main→fork 3→fork 4; drop 3. Re-open lineage via fresh forks for pin root.
    // Use heads from fixture: parent branch 3 at head 2 before drop; after fixture drop 3 is deleted.
    var retained = try pins.Pins.init(std.testing.allocator, 4);
    defer retained.deinit();
    const parent_root: pins.Root = .{ .branch_id = 3, .head = 2 };
    const merge: pins.Key = .{ .root = parent_root, .kind = .merge_base, .owner = .{8} ** 16 };
    const cursor: pins.Key = .{ .root = parent_root, .kind = .cursor, .owner = .{7} ** 16 };
    try retained.retain(merge);
    try retained.retain(cursor);
    try std.testing.expectEqual(@as(u32, 2), retained.values.count());
    try std.testing.expect(retained.retains(parent_root));
    // Descendant branch 4 remains after parent 3 drop in fixture.
    var grandchild = try db.snapshot(4, (try db.status()).context);
    defer grandchild.deinit();
    try std.testing.expectEqualStrings("original", grandchild.get("document").?);
    try std.testing.expect(retained.retains(parent_root));
    try retained.release(cursor);
    try std.testing.expectEqual(@as(u32, 1), retained.values.count());
    try std.testing.expect(retained.retains(parent_root));
    try retained.release(merge);
    try std.testing.expectEqual(@as(u32, 0), retained.values.count());
    try std.testing.expect(!retained.retains(parent_root));
    try std.testing.expectError(error.UnknownPin, retained.release(merge));
    // Live grandchild still readable after pin reclaim.
    var again = try db.snapshot(4, (try db.status()).context);
    defer again.deinit();
    try std.testing.expectEqualStrings("original", again.get("document").?);
}

// Independent expected historical values under the unchanged production cap.
test "production historical prefix fits four MiB without changing capture or live limits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const production: rural.database.Options = .{
        .state = .{ .max_mutations = 128 },
        .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    };
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "production", production);
    defer db.close();
    try fixture(&db);
    var replay = try db.captureLog();
    defer replay.deinit();
    _ = try replay.next();
    const position = replay.position;
    const bytes = try std.testing.allocator.dupe(u8, replay.bytes);
    defer std.testing.allocator.free(bytes);
    const buffer = try std.testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer std.testing.allocator.free(buffer);
    var bounded = std.heap.FixedBufferAllocator.init(buffer);
    var past = try history.snapshotAt(bounded.allocator(), &replay, 3, 2, .{ .state = db.options.state });
    defer past.deinit();
    try std.testing.expectEqual(@as(u64, 3), past.branch_id);
    try std.testing.expectEqual(@as(u64, 2), past.head);
    try std.testing.expectEqualStrings("original", past.get("document").?);
    try std.testing.expectEqual(position, replay.position);
    try std.testing.expectEqualSlices(u8, bytes, replay.bytes);
    try std.testing.expectEqual(@as(usize, 100_000), db.options.state.max_receipts);
}

const historical_result_prefix = "__rural/intake-request/";
fn historicalResultKey(n: u8) [historical_result_prefix.len + 32]u8 {
    var key: [historical_result_prefix.len + 32]u8 = undefined;
    @memcpy(key[0..historical_result_prefix.len], historical_result_prefix);
    @memset(key[historical_result_prefix.len..], '0');
    key[key.len - 1] = '0' + n;
    return key;
}

test "historical sizing preserves multi result batches fork replacements and tombstones" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "side", options);
    defer db.close();
    const first = historicalResultKey(1);
    const second = historicalResultKey(2);
    const third = historicalResultKey(3);
    try commit(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = &first, .value = "parent-a" } },
        .{ .create = .{ .key = &second, .value = "parent-b" } },
        .{ .create = .{ .key = &third, .value = "parent-c" } },
    } } });
    try commit(&db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
    try commit(&db, 3, .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{
        .{ .put = .{ .key = &first, .value = "child-a" } },
        .{ .delete = &second },
    } } });
    var replay = try db.captureLog();
    defer replay.deinit();
    var parent = try history.snapshotAt(std.testing.allocator, &replay, 1, 1, .{});
    defer parent.deinit();
    try std.testing.expectEqualStrings("parent-a", parent.get(&first).?);
    try std.testing.expectEqualStrings("parent-b", parent.get(&second).?);
    try std.testing.expectEqualStrings("parent-c", parent.get(&third).?);
    var child = try history.snapshotAt(std.testing.allocator, &replay, 2, 3, .{});
    defer child.deinit();
    try std.testing.expectEqualStrings("child-a", child.get(&first).?);
    try std.testing.expect(child.get(&second) == null);
    try std.testing.expectEqualStrings("parent-c", child.get(&third).?);
    try std.testing.expectError(error.RecordLimit, history.snapshotAt(std.testing.allocator, &replay, 1, 1, .{ .state = .{ .max_receipts = 2 } }));
    try std.testing.expectError(error.ReceiptCapacity, history.snapshotAt(std.testing.allocator, &replay, 2, 3, .{ .state = .{ .max_receipts = 0 } }));
    try std.testing.expectError(error.InvalidLimits, history.snapshotAt(std.testing.allocator, &replay, 1, 0, .{ .state = .{ .max_receipts = @as(usize, std.math.maxInt(u32)) + 1 } }));
}

fn appendHistoricalIntent(log: *rural.journal.Journal, id: u8, head: u64) !void {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{
        .{ .put = .{ .key = "ordered", .value = "value" } },
    } } };
    const payload = try rural.intent_codec.encode(std.testing.allocator, .{
        .receipt_epoch = 1,
        .context = .{ .authorization_epoch = 1, .catalog_version = 1 },
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    }, .{
        .max_encoded_bytes = options.journal.max_payload,
        .max_mutations = options.state.max_mutations,
        .max_key_bytes = options.state.max_key_bytes,
        .max_value_bytes = options.state.max_value_bytes,
    });
    defer std.testing.allocator.free(payload);
    _ = try log.append(.transaction, payload);
}

test "history preserves earlier receipt refusal before later malformed intent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "ordered", options.journal);
    defer log.close();
    try appendHistoricalIntent(&log, 1, 0);
    try appendHistoricalIntent(&log, 2, 1);
    // The journal frame and checksum are valid; its transaction payload is
    // shorter than the intent codec's 120-byte header (exact error: Incomplete).
    _ = try log.append(.transaction, "short");
    var replay = try log.replay();
    defer replay.deinit();
    try std.testing.expectEqual(@as(u64, 3), replay.last_sequence);
    const position = replay.position;
    try std.testing.expectError(error.ReceiptCapacity, history.snapshotAt(std.testing.allocator, &replay, 1, 3, .{ .state = .{ .max_receipts = 1 } }));
    try std.testing.expectError(error.Incomplete, history.snapshotAt(std.testing.allocator, &replay, 1, 3, .{}));
    try std.testing.expectEqual(position, replay.position);
}

test "history returns exact codec refusal for malformed first transaction" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "malformed-first", options.journal);
    defer log.close();
    _ = try log.append(.transaction, "short");
    var replay = try log.replay();
    defer replay.deinit();
    try std.testing.expectEqual(@as(u64, 1), replay.last_sequence);
    try std.testing.expectError(error.Incomplete, history.snapshotAt(std.testing.allocator, &replay, 1, 1, .{ .state = .{ .max_receipts = 0 } }));
}
