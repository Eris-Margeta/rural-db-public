const std = @import("std");
const testing = std.testing;
const rural = @import("rural");
const Database = rural.database.Database;
const history = rural.engine_history;
const state = rural.state_engine;
const Replay = rural.journal.Replay;

const main = state.main_branch;
const child: state.BranchId = 7;
const ids = [_][]const u8{ "alpha", "child-only", "middle", "zulu" };
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
    .state = .{ .max_branches = 2, .max_receipts = rural.store_limits.min_max_receipts },
};

const commits = [_]struct { branch: state.BranchId, command: state.Command }{
    .{ .branch = main, .command = batch(main, 0, &.{
        .{ .create = .{ .key = "zulu", .value = "{\"rank\":3}" } },
        .{ .create = .{ .key = "alpha", .value = "{\"rank\":1}" } },
    }) },
    .{ .branch = main, .command = batch(main, 1, &.{
        .{ .put = .{ .key = "alpha", .value = "{\"rank\":2}" } },
        .{ .create = .{ .key = "middle", .value = "{}" } },
    }) },
    .{ .branch = child, .command = .{ .fork = .{
        .source_branch_id = main,
        .target_branch_id = child,
        .expected_source_head = 2,
    } } },
    .{ .branch = child, .command = batch(child, 3, &.{
        .{ .create = .{ .key = "child-only", .value = "{}" } },
        .{ .put = .{ .key = "alpha", .value = "{\"rank\":7}" } },
    }) },
    .{ .branch = main, .command = batch(main, 2, &.{.{ .delete = "zulu" }}) },
    .{ .branch = main, .command = batch(main, 5, &.{
        .{ .put = .{ .key = "alpha", .value = "{\"rank\":9}" } },
    }) },
};

fn batch(branch: state.BranchId, head: u64, mutations: []const state.Mutation) state.Command {
    return .{ .batch = .{ .branch_id = branch, .expected_head = head, .mutations = mutations } };
}

fn open(parent: std.Io.Dir) !Database {
    return Database.open(testing.allocator, testing.io, parent, "history", options);
}

fn commit(db: *Database, head: usize) !void {
    const step = commits[head - 1];
    const status = try db.status();
    const result = try db.transact(status.store_id, .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = .{@as(u8, @intCast(head))} ** 16,
        .request_hash = state.Engine.hashCommand(step.command),
        .command = step.command,
    });
    try testing.expect(!result.replayed);
    try testing.expectEqual(@as(u64, head), result.receipt.sequence);
    try testing.expectEqual(@as(u64, head), result.receipt.head);
    try testing.expectEqual(step.branch, result.receipt.branch_id);
}

fn writeBytes(writer: *std.Io.Writer, bytes: []const u8) !void {
    try writer.writeInt(u64, bytes.len, .little);
    try writer.writeAll(bytes);
}

// Copy the public observation, including absent point reads and ordered rows.
fn observe(allocator: std.mem.Allocator, snapshot: *const state.Snapshot) ![]const u8 {
    var encoded: std.Io.Writer.Allocating = .init(allocator);
    defer encoded.deinit();
    const writer = &encoded.writer;
    for ([_]u64{ snapshot.branch_id, snapshot.head, snapshot.observed_sequence, snapshot.authorization_epoch, snapshot.catalog_version }) |field| {
        try writer.writeInt(u64, field, .little);
    }
    for (ids) |id| {
        const value = snapshot.get(id);
        try writer.writeByte(@intFromBool(value != null));
        if (value) |bytes| try writeBytes(writer, bytes);
    }
    try writer.writeInt(u64, snapshot.count(), .little);
    var rows = snapshot.iterator();
    defer rows.deinit();
    while (rows.next()) |entry| {
        try writeBytes(writer, entry.key);
        try writeBytes(writer, entry.value);
    }
    return encoded.toOwnedSlice();
}

fn observeLive(db: *Database, allocator: std.mem.Allocator, branch: state.BranchId, head: usize) ![]const u8 {
    const status = try db.status();
    var snapshot = try db.snapshot(branch, status.context);
    defer snapshot.deinit();
    try testing.expectEqual(@as(u64, head), status.sequence);
    try testing.expectEqual(@as(u64, head), snapshot.head);
    return observe(allocator, &snapshot);
}

fn expectHistory(db: *Database, expected: *const [commits.len + 1][]const u8) !void {
    var replay = try db.captureLog();
    defer replay.deinit();
    try testing.expectEqual(@as(u64, commits.len), replay.last_sequence);
    for (expected, 0..) |live, head| {
        const branch = if (head == 0) main else commits[head - 1].branch;
        errdefer std.debug.print("history mismatch at head {d}, branch {d}\n", .{ head, branch });
        var snapshot = try history.snapshotAt(testing.allocator, &replay, branch, head, .{ .state = options.state });
        defer snapshot.deinit();
        const actual = try observe(testing.allocator, &snapshot);
        defer testing.allocator.free(actual);
        try testing.expectEqualSlices(u8, live, actual);
    }
}

test "as-of history matches every live head through checkpoint and reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var oracle = std.heap.ArenaAllocator.init(testing.allocator);
    defer oracle.deinit();
    var live: [commits.len + 1][]const u8 = undefined;
    const checkpoint_head = 4;
    {
        var db = try open(tmp.dir);
        defer db.close();
        live[0] = try observeLive(&db, oracle.allocator(), main, 0);
        for (commits, 1..) |step, head| {
            try commit(&db, head);
            live[head] = try observeLive(&db, oracle.allocator(), step.branch, head);
            if (head == checkpoint_head) {
                const published = try db.publishCheckpoint("asofhistory");
                try testing.expectEqual(@as(u64, checkpoint_head), published.identity.sequence);
            }
        }
        try expectHistory(&db, &live);
    }
    var reopened = try open(tmp.dir);
    defer reopened.close();
    try testing.expectEqual(@as(u64, commits.len), (try reopened.status()).sequence);
    try expectHistory(&reopened, &live);
}

test "as-of history is byte-identical on repeat and after later commits" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(tmp.dir);
    defer db.close();

    const limits: history.Limits = .{ .state = options.state };
    const old_head = 2;
    for (1..old_head + 1) |head| try commit(&db, head);
    var prefix = try db.captureLog();
    defer prefix.deinit();
    var first = try history.snapshotAt(testing.allocator, &prefix, main, old_head, limits);
    defer first.deinit();
    var second = try history.snapshotAt(testing.allocator, &prefix, main, old_head, limits);
    defer second.deinit();
    const before = try observe(testing.allocator, &first);
    defer testing.allocator.free(before);
    const repeated = try observe(testing.allocator, &second);
    defer testing.allocator.free(repeated);
    try testing.expectEqualSlices(u8, before, repeated);

    for (old_head + 1..commits.len + 1) |head| try commit(&db, head);
    const held = try observe(testing.allocator, &first);
    defer testing.allocator.free(held);
    try testing.expectEqualSlices(u8, before, held);

    var extended = try db.captureLog();
    defer extended.deinit();
    var old = try history.snapshotAt(testing.allocator, &extended, main, old_head, limits);
    defer old.deinit();
    const after = try observe(testing.allocator, &old);
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(u8, before, after);
}

test "as-of history refuses unavailable heads and incomplete or invalid limits" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(tmp.dir);
    defer db.close();
    for (1..commits.len + 1) |head| try commit(&db, head);
    var replay = try db.captureLog();
    defer replay.deinit();

    const a = testing.allocator;
    const last = replay.last_sequence;
    try testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(a, &replay, main, last + 1, .{ .state = options.state }));
    try testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(a, &replay, child, 0, .{ .state = options.state }));
    try testing.expectError(error.HistoryFrameLimit, history.snapshotAt(a, &replay, main, last, .{ .state = options.state, .max_frames = @intCast(last - 1) }));
    try testing.expectError(error.InvalidLimits, history.snapshotAt(a, &replay, main, 0, .{ .state = options.state, .max_frames = 0 }));
    var invalid = options.state;
    invalid.max_branches = 0;
    try testing.expectError(error.InvalidLimits, history.snapshotAt(a, &replay, main, 0, .{ .state = invalid }));

    var exact = try history.snapshotAt(a, &replay, main, last, .{ .state = options.state, .max_frames = @intCast(last) });
    defer exact.deinit();
    try testing.expectEqual(last, exact.head);
    try testing.expectEqual(null, exact.get("zulu"));
}

const Stop = struct {
    calls: usize = 0,
    at: ?usize = null,

    fn checkpoint(context: ?*anyopaque) anyerror!void {
        const self: *Stop = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        if (self.at == self.calls) return error.TestHistoryBudget;
    }

    fn limits(self: *Stop) history.Limits {
        return .{ .state = options.state, .budget = .{ .context = self, .checkpoint = checkpoint } };
    }
};

test "as-of history propagates budget failures and frees partial reconstruction" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(tmp.dir);
    defer db.close();
    for (1..commits.len + 1) |head| try commit(&db, head);
    var replay = try db.captureLog();
    defer replay.deinit();

    var count: Stop = .{};
    {
        var complete = try history.snapshotAt(testing.allocator, &replay, main, replay.last_sequence, count.limits());
        defer complete.deinit();
        try testing.expectEqual(replay.last_sequence, complete.head);
    }
    try testing.expect(count.calls > 2);
    // Refuse at each checkpoint, including during replay and before delivery.
    for (1..count.calls + 1) |at| {
        var stop: Stop = .{ .at = at };
        try testing.expectError(error.TestHistoryBudget, history.snapshotAt(testing.allocator, &replay, main, replay.last_sequence, stop.limits()));
        try testing.expectEqual(at, stop.calls);
    }
}
