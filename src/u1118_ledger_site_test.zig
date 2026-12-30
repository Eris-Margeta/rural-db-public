const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const db = rural.database;
const state = rural.state_engine;
const numeric = rural.numeric_kv;

const branch = 1;
const min_balance = std.math.minInt(i64);
const max_balance = std.math.maxInt(i64);
const receipt_cap = 6;
const options: db.Options = .{
    .journal = .{ .max_payload = 4096, .max_log_bytes = 32 * 1024 },
    .state = .{ .max_receipts = 1024 },
};

fn openStore(dir: std.Io.Dir) !db.Database {
    return db.Database.open(testing.allocator, testing.io, dir, "store", options);
}

fn plan(store: *db.Database, operations: []const numeric.Operation) !numeric.Plan {
    var root = try store.snapshot(branch, (try store.status()).context);
    defer root.deinit();
    return numeric.lower(testing.allocator, &root, root.head, operations, options.state);
}

fn submit(store: *db.Database, id: u8, change: *const numeric.Plan) !db.CommitResult {
    const status = try store.status();
    return store.transact(status.store_id, .{
        .context = status.context,
        .receipt_epoch = status.receipt_epoch,
        .request_id = @splat(id),
        .request_hash = change.hash,
        .command = change.command,
    });
}

fn seed(store: *db.Database, a: i64, b: i64) !void {
    var opening = try plan(store, &.{
        .{ .create = .{ .key = "A", .value = .{ .signed = a } } },
        .{ .create = .{ .key = "B", .value = .{ .signed = b } } },
    });
    defer opening.deinit();
    const result = try submit(store, 1, &opening);
    try testing.expect(!result.replayed);
}

fn transferPlan(store: *db.Database, a: i64, b: i64, amount: i64) !numeric.Plan {
    return plan(store, &.{
        .{ .add = .{ .key = "A", .expected = .{ .signed = a }, .delta = .{ .signed = -amount } } },
        .{ .add = .{ .key = "B", .expected = .{ .signed = b }, .delta = .{ .signed = amount } } },
    });
}

fn expectBalances(store: *db.Database, head: u64, a: i64, b: i64) !void {
    var current = try store.snapshot(branch, (try store.status()).context);
    defer current.deinit();
    try testing.expectEqual(head, current.head);
    try testing.expectEqual(@as(usize, 2), current.count());
    try testing.expectEqual(@as(?numeric.Value, .{ .signed = a }), try numeric.get(&current, "A"));
    try testing.expectEqual(@as(?numeric.Value, .{ .signed = b }), try numeric.get(&current, "B"));
}

fn expectSameJournal(store: *db.Database, before: []const u8) !void {
    var after = try store.captureLog();
    defer after.deinit();
    try testing.expectEqualSlices(u8, before, after.bytes);
}

test "ledger site stores two exact signed i64 endpoints" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openStore(tmp.dir);
    defer store.close();
    try seed(&store, min_balance, max_balance);
    try expectBalances(&store, 1, min_balance, max_balance);
}

test "ledger site publishes both transfer legs at the signed endpoints" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openStore(tmp.dir);
    defer store.close();
    try seed(&store, min_balance + 1, max_balance - 1);
    var move = try transferPlan(&store, min_balance + 1, max_balance - 1, 1);
    defer move.deinit();
    const result = try submit(&store, 2, &move);
    try testing.expect(!result.replayed);
    try testing.expectEqual(@as(u64, 2), result.receipt.head);
    try expectBalances(&store, 2, min_balance, max_balance);
}

test "ledger site refuses credit overflow after planning a valid debit" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openStore(tmp.dir);
    defer store.close();
    try seed(&store, 5000, max_balance - 100);
    const before = try store.status();
    var journal = try store.captureLog();
    defer journal.deinit();

    try testing.expectError(error.Overflow, transferPlan(&store, 5000, max_balance - 100, 250));
    try expectBalances(&store, 1, 5000, max_balance - 100);
    try testing.expectEqualDeep(before, try store.status());
    try expectSameJournal(&store, journal.bytes);
}

test "ledger site refuses debit underflow without crediting the other balance" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openStore(tmp.dir);
    defer store.close();
    try seed(&store, min_balance, 1200);
    const before = try store.status();
    var journal = try store.captureLog();
    defer journal.deinit();

    try testing.expectError(error.Overflow, transferPlan(&store, min_balance, 1200, 1));
    try expectBalances(&store, 1, min_balance, 1200);
    try testing.expectEqualDeep(before, try store.status());
    try expectSameJournal(&store, journal.bytes);
}

fn kernelRequest(engine: *const state.Engine, id: u8, head: u64, mutations: []const state.Mutation) state.Request {
    const command: state.Command = .{ .batch = .{
        .branch_id = branch,
        .expected_head = head,
        .mutations = mutations,
    } };
    return .{
        .context = engine.currentContext(),
        .receipt_epoch = engine.receipt_epochs.active,
        .request_id = @splat(id),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

test "ledger site refuses a seventh data request and keeps all six original receipts" {
    var engine = try state.Engine.init(testing.allocator, .{ .max_receipts = receipt_cap });
    defer engine.deinit();

    const amounts = [_][]const u8{ "1", "2", "3", "4", "5", "6" };
    var mutations: [receipt_cap]state.Mutation = undefined;
    var requests: [receipt_cap]state.Request = undefined;
    var originals: [receipt_cap]state.Receipt = undefined;
    for (amounts, 0..) |amount, index| {
        mutations[index] = .{ .put = .{ .key = "balance", .value = amount } };
        requests[index] = kernelRequest(&engine, @intCast(index + 1), index, mutations[index..][0..1]);
        var prepared = try engine.prepare(requests[index]);
        defer prepared.deinit();
        try testing.expect(!prepared.isReplay());
        originals[index] = try engine.commit(&prepared);
        try testing.expectEqual(@as(u64, index + 1), originals[index].sequence);
    }
    try testing.expectEqual(@as(usize, receipt_cap), engine.receiptCount());

    const seventh = kernelRequest(&engine, 7, 6, &.{.{ .put = .{ .key = "balance", .value = "7" } }});
    try testing.expectError(error.ReceiptCapacity, engine.prepare(seventh));
    try testing.expectEqual(@as(?state.Receipt, null), try engine.receipt(seventh.receipt_epoch, seventh.request_id));

    for (requests, originals) |request, original| {
        var replay = try engine.prepare(request);
        defer replay.deinit();
        try testing.expect(replay.isReplay());
        try testing.expectEqualDeep(original, try engine.commit(&replay));
    }
    try testing.expectEqual(@as(usize, receipt_cap), engine.receiptCount());
    try testing.expectEqual(@as(u64, 6), engine.lastSequence());
    var current = try engine.snapshot(branch);
    defer current.deinit();
    try testing.expectEqual(@as(u64, 6), current.head);
    try testing.expectEqualStrings("6", current.get("balance") orelse return error.TestExpectedEqual);
}

test "ledger site six is below the durable store receipt limit range" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var demo_options = options;
    demo_options.state.max_receipts = receipt_cap;
    try testing.expectError(error.InvalidLimits, db.Database.open(testing.allocator, testing.io, tmp.dir, "store", demo_options));
}

test "ledger site replays the original transfer receipt after close and reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var move: numeric.Plan = undefined;
    const original = blk: {
        var store = try openStore(tmp.dir);
        defer store.close();
        try seed(&store, 5000, 1200);
        move = try transferPlan(&store, 5000, 1200, 250);
        errdefer move.deinit();
        const result = try submit(&store, 2, &move);
        try testing.expect(!result.replayed);
        var later = try transferPlan(&store, 4750, 1450, 5);
        defer later.deinit();
        _ = try submit(&store, 3, &later);
        break :blk result.receipt;
    };
    defer move.deinit();

    var reopened = try openStore(tmp.dir);
    defer reopened.close();
    const before = try reopened.status();
    try testing.expectEqual(@as(usize, 3), before.receipts);
    var journal = try reopened.captureLog();
    defer journal.deinit();
    const replay = try submit(&reopened, 2, &move);
    try testing.expect(replay.replayed);
    try testing.expectEqualDeep(original, replay.receipt);
    try testing.expectEqual(@as(u64, 2), replay.receipt.head);
    try expectBalances(&reopened, 3, 4745, 1455);
    try testing.expectEqualDeep(before, try reopened.status());
    try expectSameJournal(&reopened, journal.bytes);
}

test "ledger site refuses a changed request under an existing receipt identity" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try openStore(tmp.dir);
    defer store.close();
    try seed(&store, 5000, 1200);
    var first = try transferPlan(&store, 5000, 1200, 250);
    defer first.deinit();
    const original = try submit(&store, 2, &first);
    const before = try store.status();
    var journal = try store.captureLog();
    defer journal.deinit();

    var changed = try transferPlan(&store, 4750, 1450, 250);
    defer changed.deinit();
    try testing.expectError(error.IdempotencyConflict, submit(&store, 2, &changed));
    const replay = try submit(&store, 2, &first);
    try testing.expect(replay.replayed);
    try testing.expectEqualDeep(original.receipt, replay.receipt);
    try expectBalances(&store, 2, 4750, 1450);
    try testing.expectEqualDeep(before, try store.status());
    try expectSameJournal(&store, journal.bytes);
}
