//! Snapshot isolation and commit-group suite for the rural engine
//! (engine/state.zig roots, engine/retained.zig tables, engine/commit_group.zig,
//! engine/history.zig, engine/receipt_epochs.zig). Every view must read exactly
//! the committed state it was opened on: never a later write, never a partial
//! batch or group. Retained memory must return to baseline once every view
//! closes. It sits at src/ so the engine files' relative imports stay inside
//! the module path; it does not import "rural". To rerun, set the seed and duration
//! (RURAL_MVCC_SEED=<n>, RURAL_MVCC_STRESS_MS=<ms>).
const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const state = @import("engine/state.zig");
const retained = @import("engine/retained.zig");
const group = @import("engine/commit_group.zig");
const history = @import("engine/history.zig");
const epochs = @import("engine/receipt_epochs.zig");
const database = @import("engine/database.zig");
const Database = database.Database;
const Engine = state.Engine;
const Snapshot = state.Snapshot;

// ---------------------------------------------------------------- allocator

/// Counts every allocation and free on top of the leak-checking test
/// allocator. Thread-safe: retained tables are released lock-free.
const Counting = struct {
    parent: std.mem.Allocator,
    allocs: std.atomic.Value(usize) = .init(0),
    frees: std.atomic.Value(usize) = .init(0),
    live: std.atomic.Value(usize) = .init(0),

    fn init(parent: std.mem.Allocator) Counting {
        return .{ .parent = parent };
    }
    fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const bytes = self.parent.rawAlloc(len, alignment, ret) orelse return null;
        _ = self.allocs.fetchAdd(1, .monotonic);
        _ = self.live.fetchAdd(len, .monotonic);
        return bytes;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        if (!self.parent.rawResize(memory, alignment, len, ret)) return false;
        if (len >= memory.len) _ = self.live.fetchAdd(len - memory.len, .monotonic) else _ = self.live.fetchSub(memory.len - len, .monotonic);
        return true;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        _ = self.frees.fetchAdd(1, .monotonic);
        _ = self.live.fetchSub(memory.len, .monotonic);
        self.parent.rawFree(memory, alignment, ret);
    }
    fn outstanding(self: *const Counting) usize {
        return self.allocs.load(.acquire) - self.frees.load(.acquire);
    }
    fn liveBytes(self: *const Counting) usize {
        return self.live.load(.acquire);
    }
};

// ---------------------------------------------------------------- model

const plain_keys = [_][]const u8{ "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7" };
const result_prefix = "__rural/intake-request/";
const result_count = 4;
const max_branches = 5;
const test_limits: state.Limits = .{ .max_receipts = 2048, .max_branches = 16 };

fn resultKey(index: usize) [result_prefix.len + 32]u8 {
    var key: [result_prefix.len + 32]u8 = undefined;
    @memset(&key, 'r');
    @memcpy(key[0..result_prefix.len], result_prefix);
    key[key.len - 1] = @intCast('0' + index);
    return key;
}

/// One branch's whole logical state: plain records and intake results.
const BranchModel = struct {
    plain: [plain_keys.len]?u32 = @splat(null),
    result: [result_count]?u32 = @splat(null),
    head: u64 = 0,

    fn plainCount(self: *const BranchModel) usize {
        var n: usize = 0;
        for (self.plain) |v| n += @intFromBool(v != null);
        return n;
    }
};

const Model = struct {
    branches: [max_branches + 1]?BranchModel = @splat(null),
    sequence: u64 = 0,
};

fn valueText(buf: *[16]u8, value: u32) []const u8 {
    return std.fmt.bufPrint(buf, "v{d}", .{value}) catch unreachable;
}

/// A view must match its model copy for every plain key, every result key,
/// its record count and its head.
fn expectView(view: *const Snapshot, expected: *const BranchModel) !void {
    var buf: [16]u8 = undefined;
    for (plain_keys, expected.plain) |key, want| {
        const got = view.get(key);
        if (want) |value| {
            try testing.expect(got != null);
            try testing.expectEqualStrings(valueText(&buf, value), got.?);
        } else try testing.expect(got == null);
    }
    for (expected.result, 0..) |want, index| {
        const key = resultKey(index);
        const got = view.get(&key);
        if (want) |value| {
            try testing.expect(got != null);
            try testing.expectEqualStrings(valueText(&buf, value), got.?);
        } else try testing.expect(got == null);
    }
    try testing.expectEqual(expected.plainCount(), view.count());
    try testing.expectEqual(expected.head, view.head);
}

// ---------------------------------------------------------------- engine harness

const Harness = struct {
    engine: Engine,
    next_id: u64 = 1,

    fn init(allocator: std.mem.Allocator) !Harness {
        return .{ .engine = try Engine.init(allocator, test_limits) };
    }
    fn deinit(self: *Harness) void {
        self.engine.deinit();
    }
    fn request(self: *Harness, engine: *const Engine, command: state.Command) state.Request {
        var id: [16]u8 = @splat(0xEE);
        std.mem.writeInt(u64, id[0..8], self.next_id, .little);
        self.next_id += 1;
        return .{
            .receipt_epoch = engine.receipt_epochs.active,
            .context = engine.currentContext(),
            .request_id = id,
            .request_hash = Engine.hashCommand(command),
            .command = command,
        };
    }
    fn applyOn(self: *Harness, engine: *Engine, command: state.Command) !state.Receipt {
        var prepared = try engine.prepare(self.request(engine, command));
        defer prepared.deinit();
        return engine.commit(&prepared);
    }
    fn batch(self: *Harness, branch: u64, mutations: []const state.Mutation) !state.Receipt {
        return self.applyOn(&self.engine, .{ .batch = .{ .branch_id = branch, .expected_head = try self.engine.branchHead(branch), .mutations = mutations } });
    }
    fn put(self: *Harness, key: []const u8, value: []const u8) !state.Receipt {
        return self.batch(state.main_branch, &.{.{ .put = .{ .key = key, .value = value } }});
    }
};

// ================================================================ tests

test "mvcc: a view opened before a commit never sees it" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    _ = try h.put("a", "old");
    _ = try h.put("gone", "here");
    var before = try h.engine.snapshot(state.main_branch);
    defer before.deinit();
    _ = try h.batch(state.main_branch, &.{
        .{ .put = .{ .key = "a", .value = "new" } },
        .{ .create = .{ .key = "b", .value = "born" } },
        .{ .delete = "gone" },
    });
    try testing.expectEqualStrings("old", before.get("a").?);
    try testing.expect(before.get("b") == null);
    try testing.expectEqualStrings("here", before.get("gone").?);
    try testing.expectEqual(@as(u64, 2), before.head);
    try testing.expectEqual(@as(u64, 2), before.observed_sequence);
}

test "mvcc: a view opened after a commit sees the whole batch, never part of it" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    var values: [8][16]u8 = undefined;
    var mutations: [8]state.Mutation = undefined;
    for (&mutations, 0..) |*m, i| m.* = .{ .put = .{ .key = plain_keys[i], .value = valueText(&values[i], @intCast(i)) } };
    _ = try h.batch(state.main_branch, &mutations);
    var after = try h.engine.snapshot(state.main_branch);
    defer after.deinit();
    var expected: BranchModel = .{ .head = 1 };
    for (&expected.plain, 0..) |*v, i| v.* = @intCast(i);
    try expectView(&after, &expected);
}

test "mvcc: a prepared but unpublished batch is invisible to views opened before commit" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    var prepared = try h.engine.prepare(h.request(&h.engine, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "x", .value = "1" } }} } }));
    defer prepared.deinit();
    var between = try h.engine.snapshot(1);
    defer between.deinit();
    _ = try h.engine.commit(&prepared);
    var after = try h.engine.snapshot(1);
    defer after.deinit();
    try testing.expect(between.get("x") == null);
    try testing.expectEqualStrings("1", after.get("x").?);
}

test "mvcc: a failed intent inside a batch rolls back the whole batch" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    _ = try h.put("exists", "v");
    const rk = resultKey(0);
    const failing = [_]state.Mutation{
        .{ .put = .{ .key = "temp", .value = "must vanish" } },
        .{ .create = .{ .key = &rk, .value = "result" } },
        .{ .delete = "exists" },
        .{ .create = .{ .key = "exists", .value = "dup" } }, // deleted above: legal
        .{ .delete = "never-there" }, // fails: the whole batch must vanish
    };
    const receipts = h.engine.receiptCount();
    try testing.expectError(error.MissingRecord, h.engine.prepare(h.request(&h.engine, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &failing } })));
    var view = try h.engine.snapshot(1);
    defer view.deinit();
    try testing.expect(view.get("temp") == null);
    try testing.expect(view.get(&rk) == null);
    try testing.expectEqualStrings("v", view.get("exists").?);
    try testing.expectEqual(@as(u64, 1), h.engine.lastSequence());
    try testing.expectEqual(receipts, h.engine.receiptCount());
}

test "mvcc: N views at N sequences read N different correct values" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    const n = 24;
    var views: [n]Snapshot = undefined;
    var opened: usize = 0;
    defer for (views[0..opened]) |*v| v.deinit();
    const rk = resultKey(1);
    var buf: [16]u8 = undefined;
    for (0..n) |i| {
        const text = valueText(&buf, @intCast(i));
        if (i == 0) {
            _ = try h.batch(1, &.{ .{ .put = .{ .key = "k", .value = text } }, .{ .create = .{ .key = &rk, .value = text } } });
        } else {
            _ = try h.batch(1, &.{ .{ .put = .{ .key = "k", .value = text } }, .{ .put = .{ .key = &rk, .value = text } } });
        }
        views[i] = try h.engine.snapshot(1);
        opened += 1;
    }
    for (views[0..n], 0..) |*v, i| {
        const want = valueText(&buf, @intCast(i));
        try testing.expectEqualStrings(want, v.get("k").?);
        try testing.expectEqualStrings(want, v.get(&rk).?);
        try testing.expectEqual(@as(u64, i + 1), v.head);
    }
}

fn dropOrderCase(order: []const usize) !void {
    var counting = Counting.init(testing.allocator);
    {
        var h = try Harness.init(counting.allocator());
        defer h.deinit();
        _ = try h.put("seed", "0");
        const base_live = counting.liveBytes();
        const base_out = counting.outstanding();
        var views: [8]?Snapshot = @splat(null);
        var buf: [16]u8 = undefined;
        for (&views, 0..) |*v, i| {
            _ = try h.put(plain_keys[i], valueText(&buf, @intCast(i)));
            v.* = try h.engine.snapshot(1);
        }
        // Undo the commits so that only the views hold the old roots.
        for (0..8) |i| _ = try h.batch(1, &.{.{ .delete = plain_keys[i] }});
        const engine_live = counting.liveBytes();
        try testing.expect(engine_live > base_live);
        try testing.expectEqual(@as(usize, 9), h.engine.store.refs.load(.acquire));
        var frees_before = counting.frees.load(.acquire);
        for (order) |index| {
            var v = views[index].?;
            views[index] = null;
            v.deinit();
            const frees_now = counting.frees.load(.acquire);
            try testing.expect(frees_now >= frees_before);
            frees_before = frees_now;
        }
        for (views) |v| try testing.expect(v == null);
        try testing.expectEqual(@as(usize, 1), h.engine.store.refs.load(.acquire));
        // Receipts grow by the commits made after the baseline; data returns to it.
        var final = try h.engine.snapshot(1);
        defer final.deinit();
        try testing.expectEqual(@as(usize, 1), final.count());
        _ = base_out;
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
    try testing.expectEqual(@as(usize, 0), counting.liveBytes());
}

test "mvcc: dropping views oldest first frees each retained root exactly once" {
    try dropOrderCase(&.{ 0, 1, 2, 3, 4, 5, 6, 7 });
}

test "mvcc: dropping views newest first frees each retained root exactly once" {
    try dropOrderCase(&.{ 7, 6, 5, 4, 3, 2, 1, 0 });
}

test "mvcc: dropping views in shuffled orders frees each retained root exactly once" {
    for (0..16) |seed| {
        var order = [_]usize{ 0, 1, 2, 3, 4, 5, 6, 7 };
        var prng = std.Random.DefaultPrng.init(seed);
        prng.random().shuffle(usize, &order);
        try dropOrderCase(&order);
    }
}

test "mvcc: retained memory returns to baseline after all views close" {
    var counting = Counting.init(testing.allocator);
    var h = try Harness.init(counting.allocator());
    defer h.deinit();
    _ = try h.put("k", "first");
    // Warm one full cycle so lazily created engine buffers are in the baseline.
    {
        var warm = try h.engine.snapshot(1);
        warm.deinit();
    }
    const baseline_live = counting.liveBytes();
    const baseline_out = counting.outstanding();
    var views: [16]Snapshot = undefined;
    for (&views) |*v| v.* = try h.engine.snapshot(1);
    var clones: [16]Snapshot = undefined;
    for (&clones, &views) |*c, *v| c.* = v.clone();
    try testing.expectEqual(@as(usize, 33), h.engine.store.refs.load(.acquire));
    for (&views) |*v| v.deinit();
    for (&clones) |*c| {
        try testing.expectEqualStrings("first", c.get("k").?);
        c.deinit();
    }
    try testing.expectEqual(baseline_live, counting.liveBytes());
    try testing.expectEqual(baseline_out, counting.outstanding());
    try testing.expectEqual(@as(usize, 1), h.engine.store.refs.load(.acquire));
}

test "mvcc: retained results stay pinned at the view floor while the writer appends in place" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    const rk = resultKey(2);
    _ = try h.batch(1, &.{.{ .create = .{ .key = &rk, .value = "r1" } }});
    var first = try h.engine.snapshot(1);
    defer first.deinit();
    try testing.expectEqual(@as(usize, 1), h.engine.store.writerCount());
    _ = try h.batch(1, &.{.{ .put = .{ .key = &rk, .value = "r2" } }});
    var second = try h.engine.snapshot(1);
    defer second.deinit();
    _ = try h.batch(1, &.{.{ .delete = &rk }});
    var third = try h.engine.snapshot(1);
    defer third.deinit();
    try testing.expectEqualStrings("r1", first.get(&rk).?);
    try testing.expectEqualStrings("r2", second.get(&rk).?);
    try testing.expect(third.get(&rk) == null);
    try testing.expect(first.side_floor < second.side_floor);
}

test "mvcc: a staged writer stages into a private delta and only publication shows it" {
    var counting = Counting.init(testing.allocator);
    {
        var h = try Harness.init(counting.allocator());
        defer h.deinit();
        const rk = resultKey(3);
        _ = try h.batch(1, &.{.{ .create = .{ .key = &rk, .value = "base" } }});
        var old = try h.engine.snapshot(1);
        defer old.deinit();
        var staged = try h.engine.cloneForStaging(counting.allocator());
        try testing.expectEqual(@as(usize, 2), h.engine.store.writerCount());
        _ = try h.applyOn(&staged, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{ .{ .put = .{ .key = &rk, .value = "staged" } }, .{ .put = .{ .key = "p", .value = "q" } } } } });
        // The shared table did not move: the staged write lives in its delta.
        try testing.expectEqual(@as(usize, 1), staged.side_delta_len);
        var during = try h.engine.snapshot(1);
        defer during.deinit();
        try testing.expectEqualStrings("base", during.get(&rk).?);
        try testing.expect(during.get("p") == null);
        var staged_view = try staged.snapshot(1);
        defer staged_view.deinit();
        try testing.expectEqualStrings("staged", staged_view.get(&rk).?);
        std.mem.swap(Engine, &h.engine, &staged);
        staged.deinit();
        try testing.expectEqual(@as(usize, 1), h.engine.store.writerCount());
        // The next preparation folds the delta into the shared table in place.
        _ = try h.batch(1, &.{.{ .put = .{ .key = &rk, .value = "later" } }});
        try testing.expectEqual(@as(u8, 0), h.engine.side_delta_len);
        var latest = try h.engine.snapshot(1);
        defer latest.deinit();
        try testing.expectEqualStrings("base", old.get(&rk).?);
        try testing.expectEqualStrings("base", during.get(&rk).?);
        try testing.expectEqualStrings("staged", staged_view.get(&rk).?);
        try testing.expectEqualStrings("later", latest.get(&rk).?);
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}

test "mvcc: a discarded staged writer leaves no trace" {
    var counting = Counting.init(testing.allocator);
    {
        var h = try Harness.init(counting.allocator());
        defer h.deinit();
        _ = try h.put("k", "kept");
        var staged = try h.engine.cloneForStaging(counting.allocator());
        _ = try h.applyOn(&staged, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .put = .{ .key = "k", .value = "discarded" } }} } });
        staged.deinit();
        try testing.expectEqual(@as(usize, 1), h.engine.store.writerCount());
        try testing.expectEqual(@as(u64, 1), h.engine.lastSequence());
        var view = try h.engine.snapshot(1);
        defer view.deinit();
        try testing.expectEqualStrings("kept", view.get("k").?);
        // The discarded request id was never published, so it is not a replay.
        _ = try h.put("k", "next");
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}

test "mvcc: a forked branch reads the parent's results as of the fork and diverges after" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    const rk = resultKey(0);
    _ = try h.batch(1, &.{ .{ .create = .{ .key = &rk, .value = "parent" } }, .{ .put = .{ .key = "k", .value = "p" } } });
    _ = try h.applyOn(&h.engine, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
    _ = try h.batch(1, &.{.{ .put = .{ .key = &rk, .value = "parent2" } }});
    _ = try h.batch(2, &.{.{ .put = .{ .key = &rk, .value = "child" } }});
    var parent = try h.engine.snapshot(1);
    defer parent.deinit();
    var child = try h.engine.snapshot(2);
    defer child.deinit();
    try testing.expectEqualStrings("parent2", parent.get(&rk).?);
    try testing.expectEqualStrings("child", child.get(&rk).?);
    try testing.expectEqualStrings("p", child.get("k").?);
}

test "mvcc: a frozen view hides commits made after it" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    _ = try h.put("k", "a");
    var frozen = try h.engine.freeze(testing.allocator);
    defer frozen.deinit();
    _ = try h.put("k", "b");
    var view = try frozen.snapshot(1);
    defer view.deinit();
    try testing.expectEqualStrings("a", view.get("k").?);
    try testing.expectEqual(@as(u64, 1), frozen.lastSequence());
}

// ---------------------------------------------------------------- epochs and overflow

test "mvcc: sequence and receipt epoch counters refuse to overflow" {
    var h = try Harness.init(testing.allocator);
    defer h.deinit();
    _ = try h.put("k", "v");
    var view = try h.engine.snapshot(1);
    defer view.deinit();
    const saved = h.engine.sequence;
    h.engine.sequence = std.math.maxInt(u64);
    try testing.expectError(error.SequenceExhausted, h.engine.prepare(h.request(&h.engine, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .put = .{ .key = "k", .value = "w" } }} } })));
    h.engine.sequence = saved;
    try testing.expectEqualStrings("v", view.get("k").?);
    const top: epochs.State = .{ .active = std.math.maxInt(u64), .floor = std.math.maxInt(u64) - 1 };
    try testing.expectError(error.EpochExhausted, epochs.prepareRotate(top, top.active, top.active, false));
    try testing.expectError(error.InvalidState, epochs.validate(.{ .active = 0 }));
    try testing.expectError(error.InvalidState, epochs.validate(.{ .active = 5, .floor = 1, .max_sealed = 2 }));
}

test "mvcc: receipt epoch admission orders floor, active, conflict and capacity" {
    const s: epochs.State = .{ .active = 3, .floor = 2 };
    try testing.expectError(error.ReceiptExpired, epochs.admit(s, 1, .absent, true));
    try testing.expectError(error.FutureEpoch, epochs.admit(s, 4, .absent, true));
    try testing.expectError(error.RequestConflict, epochs.admit(s, 2, .conflict, true));
    try testing.expectEqual(epochs.Admission.replay, try epochs.admit(s, 2, .matching, false));
    try testing.expectError(error.SealedEpoch, epochs.admit(s, 2, .absent, true));
    try testing.expectError(error.ReceiptCapacity, epochs.admit(s, 3, .absent, false));
    try testing.expectEqual(epochs.Admission.new_identity, try epochs.admit(s, 3, .absent, true));
    try testing.expectError(error.PinsBusy, epochs.prepareRotate(s, 3, 2, true));
    try testing.expectError(error.WrongEpoch, epochs.prepareRotate(s, 2, 2, false));
    const next = try epochs.prepareRotate(s, 3, 2, false);
    try testing.expectEqual(@as(u64, 4), next.active);
    try epochs.validate(next);
}

test "mvcc: group work estimates and uncertainty marking are overflow-safe and count once" {
    try group.admitCowWork(0, 0, 0);
    try testing.expectError(error.GroupCowBudget, group.admitCowWork(std.math.maxInt(usize), 1, 0));
    try testing.expectError(error.GroupCowBudget, group.admitCowWork(1, 1, std.math.maxInt(usize)));
    try testing.expectError(error.GroupCowBudget, group.admitCowWork(0, 0, group.max_cow_estimate_bytes + 1));
    try group.admitCowWork(group.max_total_mutations, group.max_members, group.max_encoded_intents);

    const receipt = struct {
        fn at(sequence: u64) state.Receipt {
            return .{ .receipt_epoch = 1, .sequence = sequence, .branch_id = 1, .head = sequence, .kind = .batch, .request_id = @splat(0), .request_hash = @splat(0) };
        }
    }.at;
    var outcomes = [_]group.Outcome{
        .{ .committed = receipt(11) },
        .{ .replayed = receipt(4) }, // older than the group: stays known
        .{ .replayed = receipt(11) }, // same-group replay: becomes unknown
        .{ .rejected = error.HeadConflict },
        .{ .unknown = null },
    };
    var result: group.Result = .{ .allocator = testing.allocator, .outcomes = &outcomes, .stats = .{ .members = 5, .replayed = 2 } };
    group.markUncertain(&result, 10, error.AppendOutcomeUnknown);
    try testing.expect(outcomes[0] == .unknown);
    try testing.expect(outcomes[1] == .replayed);
    try testing.expect(outcomes[2] == .unknown);
    try testing.expect(outcomes[3] == .rejected);
    try testing.expectEqual(@as(usize, 1), result.stats.replayed);
    try testing.expectEqual(@as(usize, 3), result.stats.unknown);
    try testing.expectEqual(@as(usize, 1), group.mutationCount(.{ .complete_profile = @splat(0) }));
}

test "mvcc: retained reader count never underflows while writers come and go" {
    const store = try retained.Store.create(testing.allocator, 4);
    defer store.releaseWriter();
    const Toggle = struct {
        fn run(s: *retained.Store, stop: *std.atomic.Value(bool)) void {
            while (!stop.load(.acquire)) {
                s.retainWriter();
                s.releaseWriter();
            }
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    const thread = try std.Thread.spawn(.{}, Toggle.run, .{ store, &stop });
    var max_seen: usize = 0;
    for (0..2_000_000) |_| max_seen = @max(max_seen, store.readerCount());
    stop.store(true, .release);
    thread.join();
    // Only writers exist: a reader count above zero is a torn read.
    try testing.expectEqual(@as(usize, 0), max_seen);
    try testing.expectEqual(@as(usize, 0), store.readerCount());
}

// ---------------------------------------------------------------- database groups and history

const db_options: database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 64 * 1024 * 1024 }, .state = test_limits };

const Change = struct { id: u8, branch: u64, key: []const u8, stale: bool = false, fail: ?anyerror = null, fixed_head: ?u64 = null };

fn prepareChange(ctx: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    const change: *const Change = @ptrCast(@alignCast(ctx.?));
    if (change.fail) |err| return err;
    const mutations = try allocator.alloc(state.Mutation, 1);
    mutations[0] = .{ .put = .{ .key = change.key, .value = payload } };
    const head = change.fixed_head orelse try engine.branchHead(change.branch);
    const command: state.Command = .{ .batch = .{ .branch_id = change.branch, .expected_head = if (change.stale) head +% 7 else head, .mutations = mutations } };
    return .{ .request = .{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{change.id} ** 16, .request_hash = Engine.hashCommand(command), .command = command } };
}

const HookPeek = struct {
    db: *Database,
    keys: []const []const u8,
    seen_any: bool = false,
    ran: bool = false,
    failed: bool = false,
    fn run(ctx: *anyopaque) void {
        const self: *HookPeek = @ptrCast(@alignCast(ctx));
        self.ran = true;
        const status = self.db.status() catch {
            self.failed = true;
            return;
        };
        var view = self.db.snapshot(1, status.context) catch {
            self.failed = true;
            return;
        };
        defer view.deinit();
        for (self.keys) |key| if (view.get(key) != null) {
            self.seen_any = true;
        };
    }
};

fn openDb(tmp: *testing.TmpDir) !Database {
    return Database.open(testing.allocator, testing.io, tmp.dir, "db", db_options);
}

test "mvcc group: zero members is refused and changes nothing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    const before = (try db.status()).sequence;
    try testing.expectError(error.InvalidGroupSize, db.transactGroup((try db.status()).store_id, &.{}));
    var too_many: [group.max_members + 1]group.Member = undefined;
    var change: Change = .{ .id = 1, .branch = 1, .key = "x" };
    for (&too_many) |*m| m.* = .{ .payload = "v", .context = &change, .prepare = prepareChange };
    try testing.expectError(error.InvalidGroupSize, db.transactGroup((try db.status()).store_id, &too_many));
    try testing.expectEqual(before, (try db.status()).sequence);
}

test "mvcc group: one member commits and becomes visible" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    var change: Change = .{ .id = 1, .branch = 1, .key = "one" };
    const members = [_]group.Member{.{ .payload = "v1", .context = &change, .prepare = prepareChange }};
    var result = try db.transactGroup((try db.status()).store_id, &members);
    defer result.deinit();
    try testing.expectEqual(@as(usize, 1), result.stats.accepted);
    try testing.expect(result.outcomes[0] == .committed);
    const status = try db.status();
    try testing.expectEqual(@as(u64, 1), status.sequence);
    var view = try db.snapshot(1, status.context);
    defer view.deinit();
    try testing.expectEqualStrings("v1", view.get("one").?);
}

test "mvcc group: many members publish atomically, never partially" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    var changes: [8]Change = undefined;
    var members: [8]group.Member = undefined;
    for (&changes, &members, 0..) |*c, *m, i| {
        c.* = .{ .id = @intCast(i + 1), .branch = 1, .key = plain_keys[i] };
        m.* = .{ .payload = "g", .context = c, .prepare = prepareChange };
    }
    var peek: HookPeek = .{ .db = &db, .keys = &plain_keys };
    var before = try db.snapshot(1, (try db.status()).context);
    defer before.deinit();
    var result = try db.transactGroupWithHook((try db.status()).store_id, &members, .{ .context = &peek, .run = HookPeek.run });
    defer result.deinit();
    try testing.expect(peek.ran and !peek.failed);
    try testing.expect(!peek.seen_any);
    try testing.expectEqual(@as(usize, 8), result.stats.accepted);
    try testing.expectEqual(@as(usize, 1), result.stats.syncs);
    for (result.outcomes, 1..) |o, seq| try testing.expectEqual(@as(u64, seq), o.committed.sequence);
    var after = try db.snapshot(1, (try db.status()).context);
    defer after.deinit();
    for (plain_keys) |key| {
        try testing.expect(before.get(key) == null);
        try testing.expectEqualStrings("g", after.get(key).?);
    }
    try testing.expectEqual(@as(u64, 8), after.head);
}

test "mvcc group: an admission failure in any member rolls back the whole group" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    var changes = [_]Change{
        .{ .id = 1, .branch = 1, .key = "a" },
        .{ .id = 2, .branch = 1, .key = "b" },
        .{ .id = 3, .branch = 1, .key = "c", .fail = error.Canceled },
        .{ .id = 4, .branch = 1, .key = "d" },
    };
    var members: [4]group.Member = undefined;
    for (&changes, &members) |*c, *m| m.* = .{ .payload = "x", .context = c, .prepare = prepareChange };
    try testing.expectError(error.Canceled, db.transactGroup((try db.status()).store_id, &members));
    const status = try db.status();
    try testing.expectEqual(@as(u64, 0), status.sequence);
    var view = try db.snapshot(1, status.context);
    defer view.deinit();
    for ([_][]const u8{ "a", "b", "c", "d" }) |key| try testing.expect(view.get(key) == null);
    // The same request ids are still fresh: nothing was durably recorded.
    changes[2].fail = null;
    var retry = try db.transactGroup(status.store_id, &members);
    defer retry.deinit();
    try testing.expectEqual(@as(usize, 4), retry.stats.accepted);
}

test "mvcc group: a domain conflict rejects one member and replays stay single" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    var changes = [_]Change{
        .{ .id = 1, .branch = 1, .key = "a" },
        .{ .id = 2, .branch = 1, .key = "b", .stale = true },
        .{ .id = 3, .branch = 1, .key = "c" },
    };
    var members: [3]group.Member = undefined;
    for (&changes, &members) |*c, *m| m.* = .{ .payload = "y", .context = c, .prepare = prepareChange };
    var first = try db.transactGroup((try db.status()).store_id, &members);
    defer first.deinit();
    try testing.expectEqual(@as(usize, 2), first.stats.accepted);
    try testing.expectEqual(@as(usize, 1), first.stats.rejected);
    try testing.expect(first.outcomes[1] == .rejected);
    try testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
    // Replaying member 1 alone (same command, same id) appends nothing.
    changes[0].fixed_head = 0;
    var again = try db.transactGroup((try db.status()).store_id, members[0..1]);
    defer again.deinit();
    try testing.expectEqual(@as(usize, 1), again.stats.replayed);
    try testing.expectEqual(@as(usize, 0), again.stats.frames);
    try testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

test "mvcc history: the walk is ordered and every head reproduces its own state" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    const n = 20;
    var buf: [16]u8 = undefined;
    for (1..n + 1) |i| {
        const status = try db.status();
        const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = i - 1, .mutations = &.{.{ .put = .{ .key = "k", .value = valueText(&buf, @intCast(i)) } }} } };
        _ = try db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{@as(u8, @intCast(i))} ** 16, .request_hash = Engine.hashCommand(command), .command = command });
    }
    var replay = try db.captureLog();
    defer replay.deinit();
    var empty = try history.snapshotAt(testing.allocator, &replay, 1, 0, .{ .state = test_limits });
    defer empty.deinit();
    try testing.expect(empty.get("k") == null);
    var previous: u64 = 0;
    for (1..n + 1) |i| {
        var view = try history.snapshotAt(testing.allocator, &replay, 1, i, .{ .state = test_limits });
        defer view.deinit();
        try testing.expectEqualStrings(valueText(&buf, @intCast(i)), view.get("k").?);
        try testing.expect(view.head > previous);
        previous = view.head;
    }
    try testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(testing.allocator, &replay, 1, n + 1, .{ .state = test_limits }));
    try testing.expectError(error.HistoricalHeadUnavailable, history.snapshotAt(testing.allocator, &replay, 2, 0, .{ .state = test_limits }));
}

test "mvcc history: the walk is bounded by frames and by the caller's budget" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    for (1..11) |i| {
        const status = try db.status();
        const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = i - 1, .mutations = &.{.{ .put = .{ .key = "k", .value = "v" } }} } };
        _ = try db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{@as(u8, @intCast(i))} ** 16, .request_hash = Engine.hashCommand(command), .command = command });
    }
    var replay = try db.captureLog();
    defer replay.deinit();
    try testing.expectError(error.HistoryFrameLimit, history.snapshotAt(testing.allocator, &replay, 1, 10, .{ .state = test_limits, .max_frames = 5 }));
    try testing.expectError(error.InvalidLimits, history.snapshotAt(testing.allocator, &replay, 1, 1, .{ .state = test_limits, .max_frames = 0 }));
    const Budget = struct {
        left: usize,
        fn checkpoint(ctx: ?*anyopaque) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.left == 0) return error.Canceled;
            self.left -= 1;
        }
    };
    var budget: Budget = .{ .left = 6 };
    try testing.expectError(error.Canceled, history.snapshotAt(testing.allocator, &replay, 1, 10, .{ .state = test_limits, .budget = .{ .context = &budget, .checkpoint = Budget.checkpoint } }));
    var exact = try history.snapshotAt(testing.allocator, &replay, 1, 10, .{ .state = test_limits, .max_frames = 10 });
    exact.deinit();
}

// ---------------------------------------------------------------- seeded interleavings

const seeds = 32;
const steps = 300;

const OpenView = struct { view: Snapshot, model: BranchModel };

const Interleaving = struct {
    allocator: std.mem.Allocator,
    h: Harness,
    model: Model = .{},
    views: std.ArrayList(OpenView) = .empty,
    rng: std.Random,
    next_value: u32 = 1,
    branch_ids: [max_branches]u64 = @splat(0),
    branch_len: usize = 1,

    fn init(allocator: std.mem.Allocator, rng: std.Random) !Interleaving {
        var self: Interleaving = .{ .allocator = allocator, .h = try Harness.init(allocator), .rng = rng };
        self.model.branches[1] = .{};
        self.branch_ids[0] = 1;
        return self;
    }
    fn deinit(self: *Interleaving) void {
        for (self.views.items) |*v| v.view.deinit();
        self.views.deinit(self.allocator);
        self.h.deinit();
    }
    fn pickBranch(self: *Interleaving) u64 {
        return self.branch_ids[self.rng.uintLessThan(usize, self.branch_len)];
    }

    /// Builds one batch; with low probability its last intent is illegal, so
    /// the whole batch must vanish.
    fn commitBatch(self: *Interleaving, engine: *Engine, model: *Model) !void {
        const branch = self.pickBranch();
        var next = model.branches[branch].?;
        var mutations: [6]state.Mutation = undefined;
        var texts: [6][16]u8 = undefined;
        var keys: [6][result_prefix.len + 32]u8 = undefined;
        const len = 1 + self.rng.uintLessThan(usize, 5);
        const poison = self.rng.uintLessThan(u8, 12) == 0;
        for (0..len) |i| {
            const value = self.next_value;
            self.next_value += 1;
            const text = valueText(&texts[i], value);
            const last = i + 1 == len;
            if (self.rng.boolean()) {
                const k = self.rng.uintLessThan(usize, plain_keys.len);
                const key = plain_keys[k];
                if (last and poison) {
                    mutations[i] = if (next.plain[k] != null) .{ .create = .{ .key = key, .value = text } } else .{ .delete = key };
                } else if (next.plain[k] != null and self.rng.uintLessThan(u8, 3) == 0) {
                    mutations[i] = .{ .delete = key };
                    next.plain[k] = null;
                } else {
                    mutations[i] = .{ .put = .{ .key = key, .value = text } };
                    next.plain[k] = value;
                }
            } else {
                const k = self.rng.uintLessThan(usize, result_count);
                keys[i] = resultKey(k);
                const key: []const u8 = &keys[i];
                if (last and poison) {
                    mutations[i] = if (next.result[k] != null) .{ .create = .{ .key = key, .value = text } } else .{ .put = .{ .key = key, .value = text } };
                } else if (next.result[k] == null) {
                    mutations[i] = .{ .create = .{ .key = key, .value = text } };
                    next.result[k] = value;
                } else if (self.rng.uintLessThan(u8, 3) == 0) {
                    mutations[i] = .{ .delete = key };
                    next.result[k] = null;
                } else {
                    mutations[i] = .{ .put = .{ .key = key, .value = text } };
                    next.result[k] = value;
                }
            }
        }
        const command: state.Command = .{ .batch = .{ .branch_id = branch, .expected_head = model.branches[branch].?.head, .mutations = mutations[0..len] } };
        if (poison) {
            const sequence = engine.lastSequence();
            if (self.h.applyOn(engine, command)) |_| return error.PoisonedBatchCommitted else |_| {}
            try testing.expectEqual(sequence, engine.lastSequence());
            return;
        }
        const receipt = try self.h.applyOn(engine, command);
        model.sequence += 1;
        try testing.expectEqual(model.sequence, receipt.sequence);
        next.head = receipt.sequence;
        model.branches[branch] = next;
    }

    fn fork(self: *Interleaving) !void {
        if (self.branch_len == max_branches) return;
        const source = self.pickBranch();
        const target: u64 = self.branch_len + 1;
        _ = try self.h.applyOn(&self.h.engine, .{ .fork = .{ .source_branch_id = source, .target_branch_id = target, .expected_source_head = self.model.branches[source].?.head } });
        self.model.sequence += 1;
        var child = self.model.branches[source].?;
        child.head = try self.h.engine.branchHead(target);
        self.model.branches[target] = child;
        self.branch_ids[self.branch_len] = target;
        self.branch_len += 1;
    }

    /// Stage on a private writer like a database group, then publish or discard.
    fn staged(self: *Interleaving) !void {
        var clone = try self.h.engine.cloneForStaging(self.allocator);
        var staged_model = self.model;
        const n = 1 + self.rng.uintLessThan(usize, 3);
        for (0..n) |_| {
            self.commitBatch(&clone, &staged_model) catch |err| {
                clone.deinit();
                return err;
            };
            // Readers of the published engine still see the old state.
            if (self.rng.boolean()) try self.openView();
        }
        if (self.rng.uintLessThan(u8, 4) == 0) {
            clone.deinit();
            return;
        }
        std.mem.swap(Engine, &self.h.engine, &clone);
        clone.deinit();
        self.model = staged_model;
    }

    fn openView(self: *Interleaving) !void {
        if (self.views.items.len >= 40) return self.closeView();
        const branch = self.pickBranch();
        const view = try self.h.engine.snapshot(branch);
        try self.views.append(self.allocator, .{ .view = view, .model = self.model.branches[branch].? });
    }
    fn cloneView(self: *Interleaving) !void {
        if (self.views.items.len == 0 or self.views.items.len >= 40) return;
        const source = &self.views.items[self.rng.uintLessThan(usize, self.views.items.len)];
        const copy: OpenView = .{ .view = source.view.clone(), .model = source.model };
        try self.views.append(self.allocator, copy);
    }
    fn closeView(self: *Interleaving) void {
        if (self.views.items.len == 0) return;
        var gone = self.views.swapRemove(self.rng.uintLessThan(usize, self.views.items.len));
        gone.view.deinit();
    }
    fn readView(self: *Interleaving) !void {
        if (self.views.items.len == 0) return;
        const v = &self.views.items[self.rng.uintLessThan(usize, self.views.items.len)];
        try expectView(&v.view, &v.model);
    }

    fn step(self: *Interleaving) !void {
        switch (self.rng.uintLessThan(u8, 20)) {
            0...5 => try self.commitBatch(&self.h.engine, &self.model),
            6 => try self.fork(),
            7, 8 => try self.staged(),
            9...11 => try self.openView(),
            12 => try self.cloneView(),
            13...15 => self.closeView(),
            else => try self.readView(),
        }
    }

    fn finish(self: *Interleaving) !void {
        for (self.views.items) |*v| try expectView(&v.view, &v.model);
        for (self.branch_ids[0..self.branch_len]) |branch| {
            var latest = try self.h.engine.snapshot(branch);
            defer latest.deinit();
            try expectView(&latest, &self.model.branches[branch].?);
        }
        try testing.expectEqual(self.model.sequence, self.h.engine.lastSequence());
        while (self.views.items.len != 0) self.closeView();
        try testing.expectEqual(@as(usize, 1), self.h.engine.store.refs.load(.acquire));
        try testing.expectEqual(@as(usize, 1), self.h.engine.store.writerCount());
    }
};

fn runSeed(seed: u64) !void {
    var counting = Counting.init(testing.allocator);
    {
        var prng = std.Random.DefaultPrng.init(seed);
        var run = try Interleaving.init(counting.allocator(), prng.random());
        defer run.deinit();
        for (0..steps) |_| try run.step();
        try run.finish();
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
    try testing.expectEqual(@as(usize, 0), counting.liveBytes());
}

fn envNumber(name: []const u8) ?u64 {
    const text = testing.environ.getAlloc(testing.allocator, name) catch return null;
    defer testing.allocator.free(text);
    return std.fmt.parseInt(u64, text, 10) catch null;
}

test "mvcc: 32 seeded interleavings of open, commit, stage, read and close match the model" {
    if (envNumber("RURAL_MVCC_SEED")) |seed| return runSeed(seed);
    for (0..seeds) |seed| {
        runSeed(seed) catch |err| {
            std.debug.print("\nengine mvcc interleaving FAILED: seed={d} err={s}\nrerun: RURAL_MVCC_SEED={d}\n", .{ seed, @errorName(err), seed });
            return err;
        };
    }
}

// ---------------------------------------------------------------- threads

const Stress = struct {
    db: *Database,
    stop: std.atomic.Value(bool) = .init(false),
    commits: std.atomic.Value(u64) = .init(0),
    reads: std.atomic.Value(u64) = .init(0),
    failure: std.atomic.Value(u32) = .init(0),

    fn fail(self: *Stress, code: u32) void {
        _ = self.failure.cmpxchgStrong(0, code, .acq_rel, .acquire);
        self.stop.store(true, .release);
    }

    /// Every commit writes the same counter to a plain pair and a retained
    /// result, so any torn view shows a mismatch.
    fn writer(self: *Stress) void {
        const rk = resultKey(0);
        var buf: [16]u8 = undefined;
        var i: u32 = 1;
        while (!self.stop.load(.acquire)) : (i += 1) {
            const status = self.db.status() catch return self.fail(1);
            const text = valueText(&buf, i);
            const result_op: state.Mutation = if (i == 1) .{ .create = .{ .key = &rk, .value = text } } else .{ .put = .{ .key = &rk, .value = text } };
            const mutations = [_]state.Mutation{ .{ .put = .{ .key = "a", .value = text } }, result_op, .{ .put = .{ .key = "b", .value = text } } };
            const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = i - 1, .mutations = &mutations } };
            var id: [16]u8 = @splat(0x5A);
            std.mem.writeInt(u32, id[0..4], i, .little);
            _ = self.db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = id, .request_hash = Engine.hashCommand(command), .command = command }) catch return self.fail(2);
            _ = self.commits.fetchAdd(1, .release);
        }
    }

    fn reader(self: *Stress) void {
        const rk = resultKey(0);
        var last_head: u64 = 0;
        var held: ?Snapshot = null;
        defer if (held) |*h| h.deinit();
        while (!self.stop.load(.acquire)) {
            const status = self.db.status() catch return self.fail(3);
            var view = self.db.snapshot(1, status.context) catch return self.fail(4);
            if (view.head < last_head) {
                view.deinit();
                return self.fail(5);
            }
            last_head = view.head;
            const a = view.get("a");
            const b = view.get("b");
            const r = view.get(&rk);
            const ok = if (view.head == 0) a == null and b == null and r == null else blk: {
                var buf: [16]u8 = undefined;
                const want = valueText(&buf, @intCast(view.head));
                break :blk a != null and b != null and r != null and std.mem.eql(u8, a.?, want) and std.mem.eql(u8, b.?, want) and std.mem.eql(u8, r.?, want);
            };
            if (!ok) {
                view.deinit();
                return self.fail(6);
            }
            // Keep one older view alive across writer folds, then recheck it.
            if (held) |*old| {
                const old_head = old.head;
                if (old_head != 0) {
                    var buf: [16]u8 = undefined;
                    const want = valueText(&buf, @intCast(old_head));
                    const old_r = old.get(&rk) orelse {
                        view.deinit();
                        return self.fail(7);
                    };
                    if (!std.mem.eql(u8, old_r, want)) {
                        view.deinit();
                        return self.fail(8);
                    }
                }
                old.deinit();
            }
            held = view;
            _ = self.reads.fetchAdd(1, .release);
        }
    }
};

test "mvcc stress: one writer and three readers for two seconds never see a torn or later write" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openDb(&tmp);
    defer db.close();
    var stress: Stress = .{ .db = &db };
    const ms = envNumber("RURAL_MVCC_STRESS_MS") orelse 2000;
    var threads: [4]std.Thread = undefined;
    threads[0] = try std.Thread.spawn(.{}, Stress.writer, .{&stress});
    for (threads[1..]) |*t| t.* = try std.Thread.spawn(.{}, Stress.reader, .{&stress});
    const started = Io.Clock.Timestamp.now(testing.io, .awake);
    while (!stress.stop.load(.acquire)) {
        const elapsed = started.durationTo(Io.Clock.Timestamp.now(testing.io, .awake)).raw.nanoseconds;
        if (elapsed >= @as(i96, ms) * std.time.ns_per_ms) break;
        try Io.sleep(testing.io, .fromMilliseconds(5), .awake);
    }
    stress.stop.store(true, .release);
    for (&threads) |*t| t.join();
    try testing.expectEqual(@as(u32, 0), stress.failure.load(.acquire));
    const commits = stress.commits.load(.acquire);
    try testing.expect(commits > 0);
    try testing.expect(stress.reads.load(.acquire) > 0);
    // Final model check: the published state is exactly the last commit.
    const status = try db.status();
    try testing.expectEqual(commits, status.sequence);
    var view = try db.snapshot(1, status.context);
    defer view.deinit();
    var buf: [16]u8 = undefined;
    const want = valueText(&buf, @intCast(commits));
    const rk = resultKey(0);
    try testing.expectEqualStrings(want, view.get("a").?);
    try testing.expectEqualStrings(want, view.get("b").?);
    try testing.expectEqualStrings(want, view.get(&rk).?);
}
