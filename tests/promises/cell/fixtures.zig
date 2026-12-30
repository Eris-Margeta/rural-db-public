const std = @import("std");
const cell = @import("cell");
const c = @cImport({
    @cInclude("sys/stat.h");
    @cInclude("unistd.h");
    @cInclude("rural_grove.h");
});
const a = std.testing.allocator;
const eq = std.testing.expectEqual;
const expect = std.testing.expect;
var serial: u64 = 0;
fn path() ![:0]u8 {
    serial += 1;
    const p = try std.fmt.allocPrintSentinel(a, "store-{d}", .{serial}, 0);
    errdefer a.free(p);
    try eq(@as(c_int, 0), c.mkdir(p, 0o755));
    return p;
}
fn request(s: *cell.Cell, branch: []const u8, id: u8, epoch: u64, expected: ?cell.Hash, op: cell.Operation, ms: []const cell.Mutation) !cell.Request {
    var r = cell.Request{ .branch = branch, .principal = @splat(1), .epoch = epoch, .id = @splat(id), .expected = expected, .operation = op, .intent_hash = undefined };
    r.intent_hash = try cell.intentHash(a, s.identity(), r, ms);
    return r;
}
fn boot(s: *cell.Cell, branch: []const u8) !void {
    const r = try request(s, branch, 0, 1, null, .{ .bootstrap = null }, &.{});
    var o = try s.commit(r, &.{});
    defer o.deinit();
    try expect(o == .committed);
}
fn read(s: *cell.Cell, snap: cell.Snapshot, key: []const u8, bytes: []const u8, revision: u64) !void {
    var v = (try s.readAt(snap, key, a)).?;
    defer v.deinit();
    try std.testing.expectEqualStrings(bytes, v.bytes);
    try eq(revision, v.revision);
}
const pair = [_]cell.Mutation{ .{ .key = "a", .value = "one" }, .{ .key = "b", .value = "two" } };

test "two-key atomicity; exact complete retry after later writes and cold reopen; immutable pin" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    try boot(&s, "main");
    var old = try s.snapshot("main");
    const r = try request(&s, "main", 1, 1, old.descriptor, .write, &pair);
    var o = try s.commit(r, &pair);
    defer o.deinit();
    try expect(o == .committed);
    const original = try a.dupe(u8, o.committed.bytes);
    defer a.free(original);
    try expect((try s.readAt(old, "a", a)) == null);
    try expect((try s.readAt(old, "b", a)) == null);
    var snap = try s.snapshot("main");
    try read(&s, snap, "a", "one", 2);
    try read(&s, snap, "b", "two", 2);
    const changes = [_]cell.Mutation{.{ .key = "a", .value = "later" }};
    const r2 = try request(&s, "main", 2, 1, snap.descriptor, .write, &changes);
    var later = try s.commit(r2, &changes);
    defer later.deinit();
    try expect(later == .committed);
    try read(&s, snap, "a", "one", 2);
    var replay = try s.commit(r, &pair);
    defer replay.deinit();
    try expect(replay == .replay);
    try std.testing.expectEqualSlices(u8, original, replay.replay.bytes);
    try std.testing.expectError(error.SnapshotsActive, s.close());
    try old.release();
    try snap.release();
    try s.close();
    s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    var retry = try s.commit(r, &pair);
    defer retry.deinit();
    try expect(retry == .replay);
    try std.testing.expectEqualSlices(u8, original, retry.replay.bytes);
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    try eq(@as(u64, 3), now.sequence);
    try read(&s, now, "a", "later", 3);
    try read(&s, now, "b", "two", 2);
}

test "canonical intent refuses forged digest and changed intent; stale head" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    var r = try request(&s, "main", 1, 1, snap.descriptor, .write, &pair);
    r.intent_hash = @splat(0);
    var bad = try s.commit(r, &pair);
    defer bad.deinit();
    try eq(cell.Conflict.altered_intent, bad.conflict);
    r.intent_hash = try cell.intentHash(a, s.identity(), r, &pair);
    var o = try s.commit(r, &pair);
    defer o.deinit();
    try expect(o == .committed);
    const changed = [_]cell.Mutation{ .{ .key = "a", .value = "evil" }, pair[1] };
    var same_hash = try s.commit(r, &changed);
    defer same_hash.deinit();
    try eq(cell.Conflict.altered_intent, same_hash.conflict);
    r.intent_hash = try cell.intentHash(a, s.identity(), r, &changed);
    var altered = try s.commit(r, &changed);
    defer altered.deinit();
    try eq(cell.Conflict.altered_intent, altered.conflict);
    r.id = @splat(9);
    r.intent_hash = try cell.intentHash(a, s.identity(), r, &changed);
    var stale = try s.commit(r, &changed);
    defer stale.deinit();
    try eq(cell.Conflict.stale_head, stale.conflict);
}

test "branch clone shares sealed data but isolates receipts; principal and store scopes" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var initial = try s.snapshot("main");
    defer initial.release() catch unreachable;
    const r = try request(&s, "main", 1, 1, initial.descriptor, .write, &pair);
    var written = try s.commit(r, &pair);
    defer written.deinit();
    var source = try s.snapshot("main");
    defer source.release() catch unreachable;
    const clone = try request(&s, "fork", 1, 1, null, .{ .bootstrap = source.seed() }, &.{});
    var cloned = try s.commit(clone, &.{});
    defer cloned.deinit();
    try expect(cloned == .committed);
    var fork = try s.snapshot("fork");
    defer fork.release() catch unreachable;
    try std.testing.expectEqualSlices(u8, &source.data_root, &fork.data_root);
    try eq(source.sequence + 1, fork.sequence);
    try read(&s, fork, "a", "one", 2);
    var own = try request(&s, "fork", 1, 1, fork.descriptor, .write, &pair);
    // Same id as branch creation conflicts within its principal's receipt domain.
    var collision = try s.commit(own, &pair);
    defer collision.deinit();
    try expect(collision == .conflict);
    own.principal = @splat(2);
    own.intent_hash = try cell.intentHash(a, s.identity(), own, &pair);
    var independent = try s.commit(own, &pair);
    defer independent.deinit();
    try expect(independent == .committed);
    var repeat = try s.commit(clone, &.{});
    defer repeat.deinit();
    try expect(repeat == .replay);
    const p2 = try path();
    defer a.free(p2);
    var other = try cell.Cell.open(a, p2, "cell-fixture", .{});
    defer other.close() catch unreachable;
    try expect(!std.mem.eql(u8, &s.identity(), &other.identity()));
    const foreign = try request(&other, "foreign", 1, 1, null, .{ .bootstrap = source.seed() }, &.{});
    var denied = try other.commit(foreign, &.{});
    defer denied.deinit();
    try eq(cell.Refusal.foreign_store, denied.refused);
    try std.testing.expectError(error.InvalidSnapshot, other.readAt(source, "a", a));
    var replay_elsewhere = try other.commit(r, &pair);
    defer replay_elsewhere.deinit();
    try eq(cell.Conflict.altered_intent, replay_elsewhere.conflict);
}

test "bounded scan pages complete ordered data and accounts full list work" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var initial = try s.snapshot("main");
    defer initial.release() catch unreachable;
    const rows = [_]cell.Mutation{ .{ .key = "p/1", .value = "1" }, .{ .key = "p/2", .value = "2" }, .{ .key = "q", .value = "3" } };
    const r = try request(&s, "main", 1, 1, initial.descriptor, .write, &rows);
    var o = try s.commit(r, &rows);
    defer o.deinit();
    try expect(o == .committed);
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    var page = try s.scanAt(snap, "p/", null, 1, a);
    defer page.deinit();
    try eq(@as(usize, 1), page.rows.len);
    try expect(page.more);
    try eq(@as(u64, 3), page.work_entries);
    try std.testing.expectEqualStrings("p/1", page.rows[0].key);
    var next = try s.scanAt(snap, "p/", page.rows[0].key, 1, a);
    defer next.deinit();
    try eq(@as(usize, 1), next.rows.len);
    try expect(!next.more);
    try eq(@as(u64, 3), next.work_entries);
    try std.testing.expectEqualStrings("p/2", next.rows[0].key);
    try std.testing.expectError(error.Budget, s.scanAt(snap, "", null, 0, a));
    var forged = snap;
    forged.data_root = initial.data_root;
    try std.testing.expectError(error.InvalidSnapshot, s.readAt(forged, "p/1", a));
}

test "scan work and output refusal are explicit; pins expire" {
    const p = try path();
    defer a.free(p);
    const limits = cell.Limits{ .scan_work = 1, .snapshots = 1 };
    var s = try cell.Cell.open(a, p, "cell-fixture", limits);
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var snap = try s.snapshot("main");
    try std.testing.expectError(error.SnapshotBudget, s.snapshot("main"));
    const r = try request(&s, "main", 1, 1, snap.descriptor, .write, &pair);
    var o = try s.commit(r, &pair);
    defer o.deinit();
    const stale_copy = snap;
    try snap.release();
    try std.testing.expectError(error.InvalidSnapshot, s.readAt(stale_copy, "a", a));
    snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    try std.testing.expectError(error.Budget, s.scanAt(snap, "a", null, 1, a));
}

test "admission rejects duplicate overlap zero epoch and finite budgets before publication" {
    const p = try path();
    defer a.free(p);
    const limits = cell.Limits{ .map_entries = 1, .branches = 1, .mutations = 2, .key_bytes = 8, .value_bytes = 8 };
    var s = try cell.Cell.open(a, p, "cell-fixture", limits);
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    const duplicate = [_]cell.Mutation{ pair[0], pair[0] };
    const overlap = [_]cell.Mutation{ pair[0], .{ .key = "a/b", .value = "x" } };
    for ([_][]const cell.Mutation{ &duplicate, &overlap, &pair, &.{.{ .key = "123456789", .value = "x" }}, &.{.{ .key = "a", .value = "123456789" }} }) |ms| {
        const r = try request(&s, "main", 1, 1, snap.descriptor, .write, ms);
        var o = try s.commit(r, ms);
        defer o.deinit();
        try expect(o == .refused);
    }
    var zero = try request(&s, "main", 1, 0, snap.descriptor, .write, &.{});
    var no_epoch = try s.commit(zero, &.{});
    defer no_epoch.deinit();
    try expect(no_epoch == .refused);
    zero = try request(&s, "second", 1, 1, null, .{ .bootstrap = null }, &.{});
    var extra = try s.commit(zero, &.{});
    defer extra.deinit();
    try eq(cell.Refusal.budget, extra.refused);
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    try std.testing.expectEqualSlices(u8, &snap.descriptor, &now.descriptor);
    try expect((try s.readAt(now, "a", a)) == null);
}

fn unknownBefore(stage: cell.Stage) bool {
    return stage == .before_publish;
}
fn unknownAfter(stage: cell.Stage) bool {
    return stage == .after_publish;
}
test "unknown before and after durable publication fences all mutation until deliberate reopen" {
    for ([_]*const fn (cell.Stage) bool{ unknownBefore, unknownAfter }, 0..) |hook, i| {
        const p = try path();
        defer a.free(p);
        var s = try cell.Cell.open(a, p, "cell-fixture", .{});
        try boot(&s, "main");
        var snap = try s.snapshot("main");
        const r = try request(&s, "main", 1, 1, snap.descriptor, .write, &pair);
        s.setFixtureHook(hook);
        var o = try s.commit(r, &pair);
        defer o.deinit();
        try expect(o == .uncertain);
        var fenced = try s.commit(r, &pair);
        defer fenced.deinit();
        try eq(cell.Refusal.fenced, fenced.refused);
        var fresh = r;
        fresh.id = @splat(8);
        fresh.intent_hash = try cell.intentHash(a, s.identity(), fresh, &pair);
        var fresh_fenced = try s.commit(fresh, &pair);
        defer fresh_fenced.deinit();
        try eq(cell.Refusal.fenced, fresh_fenced.refused);
        try std.testing.expectError(error.Fenced, s.snapshot("main"));
        try snap.release();
        try s.close();
        s = try cell.Cell.open(a, p, "cell-fixture", .{});
        defer s.close() catch unreachable;
        var reconciled = try s.commit(r, &pair);
        defer reconciled.deinit();
        try expect(if (i == 0) reconciled == .committed else reconciled == .replay);
        var now = try s.snapshot("main");
        defer now.release() catch unreachable;
        try eq(@as(u64, 2), now.sequence);
        try read(&s, now, "a", "one", 2);
        try read(&s, now, "b", "two", 2);
    }
}

test "epoch rotation seals absent identities; retirement expires old retries and frees capacity" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{ .receipts = 3 });
    try boot(&s, "main");
    var start = try s.snapshot("main");
    const original = try request(&s, "main", 1, 1, start.descriptor, .write, &pair);
    var o = try s.commit(original, &pair);
    defer o.deinit();
    try expect(o == .committed);
    try start.release();
    start = try s.snapshot("main");
    const rotation = try request(&s, "main", 2, 1, start.descriptor, .{ .rotate = 2 }, &.{});
    var rotated = try s.commit(rotation, &.{});
    defer rotated.deinit();
    try expect(rotated == .committed);
    var retry = try s.commit(original, &pair);
    defer retry.deinit();
    try expect(retry == .replay);
    try std.testing.expectEqualSlices(u8, o.committed.bytes, retry.replay.bytes);
    const sealed = try request(&s, "main", 9, 1, start.descriptor, .write, &pair);
    var absent = try s.commit(sealed, &pair);
    defer absent.deinit();
    try eq(cell.Refusal.epoch, absent.refused);
    try start.release();
    start = try s.snapshot("main");
    const full = try request(&s, "main", 3, 2, start.descriptor, .write, &pair);
    var capacity = try s.commit(full, &pair);
    defer capacity.deinit();
    try eq(cell.Refusal.budget, capacity.refused);
    const retirement = try request(&s, "main", 4, 2, start.descriptor, .{ .retire = 2 }, &.{});
    var retired = try s.commit(retirement, &.{});
    defer retired.deinit();
    try expect(retired == .committed);
    try start.release();
    try s.close();
    s = try cell.Cell.open(a, p, "cell-fixture", .{ .receipts = 3 });
    defer s.close() catch unreachable;
    var expired = try s.commit(original, &pair);
    defer expired.deinit();
    try eq(cell.Refusal.epoch, expired.refused);
    var retired_retry = try s.commit(retirement, &.{});
    defer retired_retry.deinit();
    try expect(retired_retry == .replay);
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    try eq(@as(u64, 2), now.epoch);
    try eq(@as(u64, 2), now.floor);
    try read(&s, now, "a", "one", 2);
}

fn allocationTrial(allocator: std.mem.Allocator) !void {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(allocator, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    const bootstrap = try request(&s, "main", 0, 1, null, .{ .bootstrap = null }, &.{});
    var b = try s.commit(bootstrap, &.{});
    defer b.deinit();
    try expect(b == .committed);
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    const r = try request(&s, "main", 1, 1, snap.descriptor, .write, &pair);
    var o = s.commit(r, &pair) catch |err| {
        if (err == error.OutOfMemory) {
            // Failure before durable publication must preserve BOTH old values.
            try expect((try s.readAt(snap, "a", a)) == null);
            try expect((try s.readAt(snap, "b", a)) == null);
            // Observe the CURRENT authoritative head with an independent allocator.
            const saved = s.fixtureState().allocator;
            s.fixtureState().allocator = a;
            defer s.fixtureState().allocator = saved;
            var current = try s.snapshot("main");
            defer current.release() catch unreachable;
            try eq(@as(u64, 1), current.sequence);
            try expect((try s.readAt(current, "a", a)) == null);
            try expect((try s.readAt(current, "b", a)) == null);
        }
        return err;
    };
    defer o.deinit();
    try expect(o == .committed);
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    var v = (try s.readAt(now, "a", allocator)).?;
    defer v.deinit();
    var page = try s.scanAt(now, "", null, 2, allocator);
    defer page.deinit();
    var replay = try s.commit(r, &pair);
    defer replay.deinit();
    try expect(replay == .replay);
}
test "all adapter allocation failure points unwind maps buffers and pins" {
    const before = serial;
    try std.testing.checkAllAllocationFailures(a, allocationTrial, .{});
    std.debug.print("transaction allocation failure points: {d}\n", .{serial - before - 1});
}

test "output budget refuses complete oversized pages without returning a partial success" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{ .output_bytes = 600 });
    defer s.close() catch unreachable;
    try boot(&s, "main");
    for (0..12) |i| {
        var snap = try s.snapshot("main");
        defer snap.release() catch unreachable;
        const key = [_]u8{@as(u8, @intCast(i)) + 'a'};
        const ms = [_]cell.Mutation{.{ .key = &key, .value = "v" }};
        const r = try request(&s, "main", @intCast(i + 1), 1, snap.descriptor, .write, &ms);
        var o = try s.commit(r, &ms);
        defer o.deinit();
        try expect(o == .committed);
    }
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    try std.testing.expectError(error.Budget, s.scanAt(snap, "", null, 12, a));
    var page = try s.scanAt(snap, "", null, 1, a);
    defer page.deinit();
    try expect(page.more);
    try eq(@as(u64, 12), page.work_entries);
}

const Worker = struct {
    s: *cell.Cell,
    r: cell.Request,
    outcome: ?cell.Outcome = null,
    failure: ?anyerror = null,
    fn run(w: *Worker) void {
        w.outcome = w.s.commit(w.r, &pair) catch |err| {
            w.failure = err;
            return;
        };
    }
};
test "concurrent submissions under one owner yield exactly one commit and one stale head" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try std.testing.expectError(error.RootUnknown, cell.Cell.open(a, p, "cell-fixture", .{}));
    try boot(&s, "main");
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    var left = Worker{ .s = &s, .r = try request(&s, "main", 1, 1, snap.descriptor, .write, &pair) };
    var right = Worker{ .s = &s, .r = try request(&s, "main", 2, 1, snap.descriptor, .write, &pair) };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{&left});
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{&right});
    t1.join();
    t2.join();
    if (left.failure) |err| return err;
    if (right.failure) |err| return err;
    defer left.outcome.?.deinit();
    defer right.outcome.?.deinit();
    try expect((left.outcome.? == .committed and right.outcome.? == .conflict) or
        (right.outcome.? == .committed and left.outcome.? == .conflict));
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    try eq(@as(u64, 2), now.sequence);
    try read(&s, now, "a", "one", 2);
    try read(&s, now, "b", "two", 2);
}

test "epoch exhaustion invalid limits and limits mismatch cannot become new work" {
    const p = try path();
    defer a.free(p);
    try std.testing.expectError(error.InvalidLimits, cell.Cell.open(a, p, "cell-fixture", .{ .branch_bytes = 249 }));
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    const max = std.math.maxInt(u64);
    const bootstrap = try request(&s, "last", 0, max, null, .{ .bootstrap = null }, &.{});
    var b = try s.commit(bootstrap, &.{});
    defer b.deinit();
    try expect(b == .committed);
    var snap = try s.snapshot("last");
    const rotation = try request(&s, "last", 1, max, snap.descriptor, .{ .rotate = 1 }, &.{});
    var o = try s.commit(rotation, &.{});
    defer o.deinit();
    try eq(cell.Refusal.exhausted, o.refused);
    try snap.release();
    try s.close();
    try std.testing.expectError(error.LimitsMismatch, cell.Cell.open(a, p, "cell-fixture", .{ .receipts = 7 }));
    try std.testing.expectError(error.WrongNode, cell.Cell.open(a, p, "another-node", .{}));
    s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    var replay = try s.commit(bootstrap, &.{});
    defer replay.deinit();
    try expect(replay == .replay);
}

test "canonical intent matches independently encoded SHA-256 vector" {
    const ms = [_]cell.Mutation{ .{ .key = "a", .value = "one" }, .{ .key = "b", .value = null } };
    const r = cell.Request{ .branch = "main", .principal = @splat(1), .epoch = 7, .id = @splat(9), .expected = @as(cell.Hash, @splat(4)), .intent_hash = @splat(0) };
    const bytes = try cell.canonicalIntent(a, @splat(3), r, &ms);
    defer a.free(bytes);
    try eq(@as(usize, 227), bytes.len);
    const h = try cell.intentHash(a, @splat(3), r, &ms);
    var expected: cell.Identity = undefined;
    _ = try std.fmt.hexToBytes(&expected, "53377944bc33ddd0a638c0c968d150559ee963f984c19325dab1209a5c3924cd");
    try std.testing.expectEqualSlices(u8, &expected, &h);
    var changed = r;
    changed.expected = null;
    const h2 = try cell.intentHash(a, @splat(3), changed, &ms);
    try expect(!std.mem.eql(u8, &h, &h2));
}

fn lifecycleAllocationTrial(allocator: std.mem.Allocator) !void {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(allocator, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    const clone = try request(&s, "fork", 1, 1, null, .{ .bootstrap = snap.seed() }, &.{});
    var cloned = try s.commit(clone, &.{});
    defer cloned.deinit();
    try expect(cloned == .committed);
    const rotate = try request(&s, "main", 2, 1, snap.descriptor, .{ .rotate = 2 }, &.{});
    var rotated = try s.commit(rotate, &.{});
    defer rotated.deinit();
    try expect(rotated == .committed);
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    const retire = try request(&s, "main", 3, 2, now.descriptor, .{ .retire = 2 }, &.{});
    var retired = try s.commit(retire, &.{});
    defer retired.deinit();
    try expect(retired == .committed);
}
test "allocation failures unwind bootstrap clone rotation and retirement" {
    const before = serial;
    try std.testing.checkAllAllocationFailures(a, lifecycleAllocationTrial, .{});
    std.debug.print("lifecycle allocation failure points: {d}\n", .{serial - before - 1});
}

test "delete and empty value are distinct atomic mutations on retained roots" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var first = try s.snapshot("main");
    defer first.release() catch unreachable;
    const r = try request(&s, "main", 1, 1, first.descriptor, .write, &pair);
    var o = try s.commit(r, &pair);
    defer o.deinit();
    var old = try s.snapshot("main");
    defer old.release() catch unreachable;
    const ms = [_]cell.Mutation{ .{ .key = "a", .value = null }, .{ .key = "b", .value = "" } };
    const r2 = try request(&s, "main", 2, 1, old.descriptor, .write, &ms);
    var removed = try s.commit(r2, &ms);
    defer removed.deinit();
    try expect(removed == .committed);
    var now = try s.snapshot("main");
    defer now.release() catch unreachable;
    try expect((try s.readAt(now, "a", a)) == null);
    try read(&s, now, "b", "", 3);
    try read(&s, old, "a", "one", 2);
    try read(&s, old, "b", "two", 2);
    var replay = try s.commit(r2, &ms);
    defer replay.deinit();
    try expect(replay == .replay);
    try std.testing.expectEqualSlices(u8, removed.committed.bytes, replay.replay.bytes);
}

test "sequence exhaustion refuses before preparing and leaves exact descriptor unchanged" {
    const p = try path();
    defer a.free(p);
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    defer s.close() catch unreachable;
    try boot(&s, "main");
    var original = try s.snapshot("main");
    defer original.release() catch unreachable;
    // Owned fixture creates an extremal descriptor using the REAL Root ABI.
    // This is test setup, never a production publication API.
    const e: *c.rural_grove_engine = @ptrCast(s.fixtureState().engine);
    var bytes: c.rural_grove_buf = .{ .ptr = null, .len = 0 };
    try eq(@as(i32, 0), c.rural_grove_arena_get(e, &original.descriptor, 1, 0, 0, &bytes));
    defer c.rural_grove_buf_free(bytes);
    std.mem.writeInt(u64, bytes.ptr[bytes.len - 24 ..][0..8], std.math.maxInt(u64), .little);
    var h: cell.Hash = undefined;
    try eq(@as(i32, 0), c.rural_grove_arena_put(e, bytes.ptr, bytes.len, &h));
    const key = "cell/v1/branch/6d61696e";
    const op = c.rural_grove_cas_op{ .key = key, .key_len = key.len, .has_expected = 1, .expected = original.descriptor, .has_new = 1, .new_value = h };
    var mismatch: u64 = 0;
    var found: i32 = 0;
    var current: cell.Hash = undefined;
    try eq(@as(i32, 0), c.rural_grove_cas_all(e, &op, 1, &mismatch, &found, &current));
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    const r = try request(&s, "main", 1, 1, snap.descriptor, .write, &pair);
    var refused = try s.commit(r, &pair);
    defer refused.deinit();
    try eq(cell.Refusal.exhausted, refused.refused);
    var after = try s.snapshot("main");
    defer after.release() catch unreachable;
    try std.testing.expectEqualSlices(u8, &snap.descriptor, &after.descriptor);
    try expect((try s.readAt(after, "a", a)) == null);
    try expect((try s.readAt(after, "b", a)) == null);
}

test "open refuses a library whose ABI version word differs from the header and leaves the store untouched" {
    try eq(@as(u32, c.RURAL_GROVE_ABI_VERSION_FULL), c.rural_grove_abi_version());
    const p = try path();
    defer a.free(p);
    const header: u32 = c.RURAL_GROVE_ABI_VERSION_FULL;
    for ([_]u32{ header + 1, header - 1, header ^ 0x00010000, 0 }) |word| {
        cell.setFixtureLibraryAbi(word);
        defer cell.setFixtureLibraryAbi(null);
        try std.testing.expectError(error.AbiMismatch, cell.Cell.open(a, p, "cell-fixture", .{}));
    }
    // rmdir succeeds only on an empty directory: the refused opens wrote nothing.
    try eq(@as(c_int, 0), c.rmdir(p));
    try eq(@as(c_int, 0), c.mkdir(p, 0o755));
    var s = try cell.Cell.open(a, p, "cell-fixture", .{});
    try boot(&s, "main");
    try s.close();
}
