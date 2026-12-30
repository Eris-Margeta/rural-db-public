const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(4), .max_replies = 128 };
const leaf = "transactions";

fn access(client: u8) tx.Access {
    return .{
        .scope = scope,
        .epoch = config.epoch,
        .client = @splat(client),
        .authority = config.authority,
        .read = true,
        .write = true,
        .maintain = true,
    };
}

fn waitFor(event: *std.Io.Event, seconds: i64) !void {
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    const deadline = start.addDuration(.{ .clock = .awake, .raw = .fromSeconds(seconds) });
    while (!event.isSet()) {
        event.waitTimeout(io, .{ .deadline = deadline }) catch |err| switch (err) {
            error.Timeout => if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0)
                return error.Timeout,
            else => return err,
        };
    }
}

// Stop can normally release a watch on failure. If even stop or a writer
// join deadlocks, fail the test instead of hanging or leaving a worker live.
const Watchdog = struct {
    finished: std.Io.Event = .unset,

    fn run(self: *Watchdog) void {
        waitFor(&self.finished, 30) catch @panic("transaction race did not finish within 30 seconds");
    }

    fn finish(self: *Watchdog, thread: std.Thread) void {
        self.finished.set(io);
        thread.join();
    }
};

const CommitWorker = struct {
    store: *tx.Store,
    caller: tx.Access,
    request: t.Commit,
    start: *std.Io.Event,
    ready: std.Io.Event = .unset,
    result: anyerror!tx.Result = error.NotStarted,

    fn run(self: *CommitWorker) void {
        self.ready.set(io);
        self.start.waitUncancelable(io);
        self.result = self.store.commit(self.caller, self.request);
    }

    fn deinit(self: *CommitWorker) void {
        if (self.result) |result| result.deinit(a) else |_| {}
    }
};

fn raceCommits(left: *CommitWorker, right: *CommitWorker) !void {
    std.debug.assert(left.start == right.start);
    const first = try std.Thread.spawn(.{}, CommitWorker.run, .{left});
    defer first.join();
    defer left.start.set(io);
    const second = try std.Thread.spawn(.{}, CommitWorker.run, .{right});
    defer {
        right.start.set(io);
        second.join();
    }
    try waitFor(&left.ready, 5);
    try waitFor(&right.ready, 5);
    left.start.set(io);
}

fn writeRequest(caller: tx.Access, serial: u64, expected: *const t.Expected, change: *const t.Write, reply: t.Hash) t.Commit {
    return .{
        .scope = scope,
        .client = caller.client,
        .serial = serial,
        .epoch = config.epoch,
        .expected = expected[0..1],
        .writes = change[0..1],
        .reply = reply,
    };
}

test "transaction race concurrent CAS admits one writer for the same head" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var guard: Watchdog = .{};
    const timer = try std.Thread.spawn(.{}, Watchdog.run, .{&guard});
    defer guard.finish(timer);

    const left_caller = access(5);
    const right_caller = access(6);
    const left_hash = try store.stage(left_caller, "left");
    const right_hash = try store.stage(right_caller, "right");
    const expected: t.Expected = .{ .key = "head", .generation = 0 };
    const left_change: t.Write = .{ .key = "head", .address = left_hash };
    const right_change: t.Write = .{ .key = "head", .address = right_hash };
    var start: std.Io.Event = .unset;
    var left: CommitWorker = .{
        .store = &store,
        .caller = left_caller,
        .request = writeRequest(left_caller, 1, &expected, &left_change, left_hash),
        .start = &start,
    };
    defer left.deinit();
    var right: CommitWorker = .{
        .store = &store,
        .caller = right_caller,
        .request = writeRequest(right_caller, 1, &expected, &right_change, right_hash),
        .start = &start,
    };
    defer right.deinit();
    try raceCommits(&left, &right);

    const winner = if (left.result) |_| &left else |_| &right;
    const loser = if (winner == &left) &right else &left;
    const accepted = try winner.result;
    try testing.expect(!accepted.replayed);
    try testing.expectError(error.CompareFailed, loser.result);

    const info = try store.describe(winner.caller, .{ .scope = scope });
    const page = try store.readAt(winner.caller, .{ .scope = scope, .generation = info.generation, .keys = &.{"head"}, .credit = 256 });
    defer page.deinit(a);
    try testing.expectEqual(@as(usize, 1), page.entries.len);
    try testing.expectEqual(accepted.generation, page.entries[0].value.generation);
    try testing.expectEqual(winner.request.writes[0].address, page.entries[0].value.address);

    const replay = try store.commit(winner.caller, winner.request);
    defer replay.deinit(a);
    try testing.expect(replay.replayed);
    try testing.expectEqual(accepted.generation, replay.generation);
    try testing.expectEqualSlices(u8, accepted.bytes, replay.bytes);
}

test "transaction race concurrent exact duplicate returns one durable outcome" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var guard: Watchdog = .{};
    const timer = try std.Thread.spawn(.{}, Watchdog.run, .{&guard});
    defer guard.finish(timer);

    const caller = access(5);
    const hash = try store.stage(caller, "identical");
    const other_hash = try store.stage(caller, "mutated");
    const expected: t.Expected = .{ .key = "head", .generation = 0 };
    const change: t.Write = .{ .key = "head", .address = hash };
    const request = writeRequest(caller, 1, &expected, &change, hash);
    var start: std.Io.Event = .unset;
    var left: CommitWorker = .{ .store = &store, .caller = caller, .request = request, .start = &start };
    defer left.deinit();
    var right: CommitWorker = .{ .store = &store, .caller = caller, .request = request, .start = &start };
    defer right.deinit();

    try raceCommits(&left, &right);
    const first = try left.result;
    const second = try right.result;
    try testing.expect(first.replayed != second.replayed);
    try testing.expectEqual(first.generation, second.generation);
    try testing.expectEqualSlices(u8, first.bytes, second.bytes);
    const info = try store.describe(caller, .{ .scope = scope });
    try testing.expectEqual(first.generation, info.generation);

    var changed = request;
    changed.reply = other_hash;
    const refusal = store.commit(caller, changed);
    if (refusal) |unexpected| unexpected.deinit(a) else |_| {}
    try testing.expectError(error.OperationConflict, refusal);
}

const WatchWorker = struct {
    store: *tx.Store,
    caller: tx.Access,
    request: t.Watch,
    entering: std.Io.Event = .unset,
    finished: std.Io.Event = .unset,
    result: anyerror!tx.Event = error.NotStarted,

    fn run(self: *WatchWorker) void {
        self.entering.set(io);
        self.result = self.store.watch(self.caller, self.request);
        self.finished.set(io);
    }

    fn stopOnFailure(self: *WatchWorker, thread: std.Thread) void {
        if (!self.finished.isSet()) self.store.stop();
        thread.join();
    }
};

// Observe the condition's real waiter registration without adding a test
// hook to the store or assuming an arbitrary sleep parks the threads.
fn waitForWatchers(store: *tx.Store, count: u16) !void {
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    const deadline = start.addDuration(.{ .clock = .awake, .raw = .fromSeconds(5) });
    while (store.changed.state.load(.acquire).waiters < count) {
        if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

fn expectAdvanced(event: tx.Event, generation: u64) !void {
    switch (event) {
        .advanced => |value| try testing.expectEqual(generation, value),
        else => return error.ExpectedAdvanced,
    }
}

test "transaction race watch observes publication across registration" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var guard: Watchdog = .{};
    const timer = try std.Thread.spawn(.{}, Watchdog.run, .{&guard});
    defer guard.finish(timer);

    const caller = access(5);
    const info = try store.describe(caller, .{ .scope = scope });
    var generation = info.generation;
    var previous: t.Expected = .{ .key = "head", .generation = 0 };
    for (1..9) |serial| {
        const payload: [1]u8 = .{@intCast(serial)};
        const hash = try store.stage(caller, &payload);
        const change: t.Write = .{ .key = "head", .address = hash };
        const watch_request: t.Watch = .{ .scope = scope, .life = info.life, .after = generation, .interests = &.{"head"}, .credit = 1 };
        var worker: WatchWorker = .{ .store = &store, .caller = caller, .request = watch_request };
        const thread = try std.Thread.spawn(.{}, WatchWorker.run, .{&worker});
        defer worker.stopOnFailure(thread);
        try waitFor(&worker.entering, 5);
        // Exercise both an unsequenced registration race and confirmed
        // waiter registration before the publisher begins.
        if (serial % 2 == 0) try waitForWatchers(&store, 1);

        const result = try store.commit(caller, writeRequest(caller, serial, &previous, &change, hash));
        defer result.deinit(a);
        try waitFor(&worker.finished, 5);
        try expectAdvanced(try worker.result, result.generation);
        const sampled = try store.describe(caller, .{ .scope = scope });
        try testing.expectEqual(result.generation, sampled.generation);

        // Watch started after publication must see the same generation even
        // if it never observed the notification.
        try expectAdvanced(try store.watch(caller, watch_request), result.generation);
        generation = result.generation;
        previous = .{ .key = "head", .generation = generation, .address = hash };
    }
}

test "transaction race stop wakes all watchers" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var guard: Watchdog = .{};
    const timer = try std.Thread.spawn(.{}, Watchdog.run, .{&guard});
    defer guard.finish(timer);

    const caller = access(5);
    const info = try store.describe(caller, .{ .scope = scope });
    const request: t.Watch = .{ .scope = scope, .life = info.life, .after = info.generation, .credit = 1 };
    var left: WatchWorker = .{ .store = &store, .caller = caller, .request = request };
    var right: WatchWorker = .{ .store = &store, .caller = caller, .request = request };
    const first = try std.Thread.spawn(.{}, WatchWorker.run, .{&left});
    defer left.stopOnFailure(first);
    const second = try std.Thread.spawn(.{}, WatchWorker.run, .{&right});
    defer right.stopOnFailure(second);
    try waitForWatchers(&store, 2);

    store.stop();
    try waitFor(&left.finished, 5);
    try waitFor(&right.finished, 5);
    try testing.expect((try left.result) == .closed);
    try testing.expect((try right.result) == .closed);
}

test "transaction race restart refreshes a watch carrying the old store life" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var guard: Watchdog = .{};
    const timer = try std.Thread.spawn(.{}, Watchdog.run, .{&guard});
    defer guard.finish(timer);

    const caller = access(5);
    const before = blk: {
        var original = try tx.open(a, io, tmp.dir, leaf, config);
        defer original.close();
        break :blk try original.describe(caller, .{ .scope = scope });
    };
    var reopened = try tx.open(a, io, tmp.dir, leaf, config);
    defer reopened.close();
    const after = try reopened.describe(caller, .{ .scope = scope });
    try testing.expect(!std.mem.eql(u8, &before.life, &after.life));
    try testing.expectEqual(before.generation, after.generation);

    const request: t.Watch = .{ .scope = scope, .life = before.life, .after = before.generation, .credit = 1 };
    const event = try reopened.watch(caller, request);
    switch (event) {
        .refresh => |generation| try testing.expectEqual(after.generation, generation),
        else => return error.ExpectedRefresh,
    }
}

/// Negative control: sample truthfully, then enroll on the real Store
/// condition at a separate step, without checking the generation again.
const CheckBeforeSubscribe = struct {
    store: *tx.Store,
    caller: tx.Access,
    after: u64,
    sampled: std.Io.Event = .unset,
    subscribe: std.Io.Event = .unset,
    finished: std.Io.Event = .unset,
    result: anyerror!tx.Event = error.NotStarted,

    fn run(self: *CheckBeforeSubscribe) void {
        self.result = self.observe();
        self.finished.set(io);
    }

    fn observe(self: *CheckBeforeSubscribe) !tx.Event {
        const before = try self.store.describe(self.caller, .{ .scope = scope });
        if (before.generation != self.after) return error.ControlSampleTooLate;
        self.sampled.set(io);
        self.subscribe.waitUncancelable(io);
        try self.store.mutex.lock(io);
        defer self.store.mutex.unlock(io);
        // Bug: trusts the stale sample after an intervening publication.
        if (!self.store.stopped) try self.store.changed.wait(io, &self.store.mutex);
        if (self.store.stopped) return .closed;
        return .{ .advanced = self.store.head.generation };
    }
};

test "transaction race watch detects a planted check-before-subscribe miss" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var guard: Watchdog = .{};
    const timer = try std.Thread.spawn(.{}, Watchdog.run, .{&guard});
    defer guard.finish(timer);

    const caller = access(5);
    const info = try store.describe(caller, .{ .scope = scope });
    const request: t.Watch = .{ .scope = scope, .life = info.life, .after = info.generation, .credit = 17 };
    var broken: CheckBeforeSubscribe = .{ .store = &store, .caller = caller, .after = request.after };
    const negative = try std.Thread.spawn(.{}, CheckBeforeSubscribe.run, .{&broken});
    defer {
        store.stop();
        broken.subscribe.set(io);
        negative.join();
    }
    try waitFor(&broken.sampled, 5);

    var correct: WatchWorker = .{ .store = &store, .caller = caller, .request = request };
    const positive = try std.Thread.spawn(.{}, WatchWorker.run, .{&correct});
    defer correct.stopOnFailure(positive);
    try waitForWatchers(&store, 1);
    const hash = try store.stage(caller, "last write");
    const base: t.Expected = .{ .key = "head", .generation = 0 };
    const change: t.Write = .{ .key = "head", .address = hash };
    const result = try store.commit(caller, writeRequest(caller, 1, &base, &change, hash));
    defer result.deinit(a);
    try waitFor(&correct.finished, 5);
    try expectAdvanced(try correct.result, result.generation);

    // The writer's one notification has already been consumed. Enroll the
    // broken watcher now and observe its actual parked state, not a timeout.
    broken.subscribe.set(io);
    try waitForWatchers(&store, 1);
    const condition = store.changed.state.load(.acquire);
    try testing.expectEqual(1, condition.waiters);
    try testing.expectEqual(0, condition.signals);
    try testing.expect(!broken.finished.isSet());
    try testing.expectEqual(result.generation, (try store.describe(caller, .{ .scope = scope })).generation);

    store.stop();
    try waitFor(&broken.finished, 5);
    try testing.expect((try broken.result) == .closed);
}
