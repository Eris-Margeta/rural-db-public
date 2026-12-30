//! Tests for src/kv/write.zig (design note KV-0 4.3, 5, 6).
//! Faults use the kernel's own fault seam (src/storage/grove_fault_io.zig `State` on the Arena and the
//! ReceiptLog): `.crash` is a real SIGKILL of a forked child, `.sync_failure` a failed fsync in-process.
//! After every fault the store is reopened and read with the KV-2 reader (`View`): the state must be exactly
//! the old committed state or exactly the new one, never a mix.
const std = @import("std");
const builtin = @import("builtin");
const read = @import("read.zig");
const write = @import("write.zig");
const faultio = @import("../storage/grove_fault_io.zig");
const testing = std.testing;
const Io = std.Io;

const Store = write.Store;
const at: [20]u8 = "2026-12-04T00:00:00Z".*;
const opts: write.Options = .{ .at = at };

fn openStore(dir: Io.Dir) !Store {
    return Store.open(testing.allocator, testing.io, dir, "store", opts);
}

fn expectValue(s: *Store, ns: []const u8, key: []const u8, payload: ?[]const u8, version: u64) !void {
    const v = try s.view(ns);
    const got = try v.get(key);
    if (payload) |p| {
        const g = got orelse return error.TestExpectedValue;
        defer g.deinit(testing.allocator);
        try testing.expectEqualStrings(p, g.payload);
        try testing.expectEqual(version, g.key_version);
    } else {
        if (got) |g| {
            g.deinit(testing.allocator);
            return error.TestUnexpectedValue;
        }
    }
}

test "kv write: put then get, overwrite, delete removes only the named key" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var s = try openStore(tmp.dir);
    defer s.close();
    try testing.expectEqual(@as(u64, 0), (try s.view("ns")).version);
    try testing.expectEqual(@as(u64, 1), try s.put("ns", "alpha", "one"));
    try testing.expectEqual(@as(u64, 2), try s.put("ns", "beta", "two"));
    try testing.expectEqual(@as(u64, 3), try s.put("ns", &.{ 0x00, 0xff }, ""));
    try expectValue(&s, "ns", "alpha", "one", 1);
    try expectValue(&s, "ns", "beta", "two", 2);
    try expectValue(&s, "ns", &.{ 0x00, 0xff }, "", 3);
    try testing.expectEqual(@as(u64, 3), (try s.view("ns")).version);
    // Overwrite: new payload, new key version.
    try testing.expectEqual(@as(u64, 4), try s.put("ns", "alpha", "uno"));
    try expectValue(&s, "ns", "alpha", "uno", 4);
    // Delete removes only the named key.
    const before = try s.view("ns");
    try testing.expectEqual(@as(u64, 5), try s.delete("ns", "alpha"));
    try expectValue(&s, "ns", "alpha", null, 0);
    try expectValue(&s, "ns", "beta", "two", 2);
    try expectValue(&s, "ns", &.{ 0x00, 0xff }, "", 3);
    // A snapshot taken before the delete still sees the key (K6).
    const old = (try before.get("alpha")).?;
    defer old.deinit(testing.allocator);
    try testing.expectEqualStrings("uno", old.payload);
    // Deleting an absent key commits and changes nothing else.
    try testing.expectEqual(@as(u64, 6), try s.delete("ns", "missing"));
    const page = try (try s.view("ns")).scan(.{});
    defer page.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), page.rows.len);
    // Namespaces are independent; values survive reopen.
    try testing.expectEqual(@as(u64, 1), try s.put("other", "alpha", "x"));
    s.close();
    s = try openStore(tmp.dir);
    try expectValue(&s, "ns", "beta", "two", 2);
    try expectValue(&s, "other", "alpha", "x", 1);
    try testing.expectEqual(@as(u64, 7), try s.put("ns", "gamma", "three"));
}

test "kv write: cas wins on the current version and loses on a stale one" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var s = try openStore(tmp.dir);
    defer s.close();
    // Absent (0) expected: create wins once, then loses.
    try testing.expectEqual(write.Result{ .committed = 1 }, try s.cas("ns", "k", 0, "a"));
    try testing.expectEqualDeep(write.Result{ .mismatch = .{ .index = 0, .current = 1 } }, try s.cas("ns", "k", 0, "b"));
    // Current version wins; the stale one never overwrites the newer value (K3).
    try testing.expectEqual(write.Result{ .committed = 2 }, try s.cas("ns", "k", 1, "b"));
    try testing.expectEqualDeep(write.Result{ .mismatch = .{ .index = 0, .current = 2 } }, try s.cas("ns", "k", 1, "c"));
    try expectValue(&s, "ns", "k", "b", 2);
    // A lost cas writes nothing: the version did not move.
    try testing.expectEqual(@as(u64, 2), (try s.view("ns")).version);
    // cas delete, then the key is absent again.
    try testing.expectEqual(write.Result{ .committed = 3 }, try s.cas("ns", "k", 2, null));
    try expectValue(&s, "ns", "k", null, 0);
    try testing.expectEqualDeep(write.Result{ .mismatch = .{ .index = 0, .current = 0 } }, try s.cas("ns", "k", 3, "d"));
    // In a batch the mismatch index names the stale guard; nothing of the batch is written.
    try testing.expectEqualDeep(write.Result{ .mismatch = .{ .index = 1, .current = 0 } }, try s.batch("ns", &.{
        .{ .key = "x", .value = "1" },
        .{ .key = "k", .value = "2", .guard = .{ .version = 9 } },
    }));
    try expectValue(&s, "ns", "x", null, 0);
    try testing.expectEqual(@as(u64, 3), (try s.view("ns")).version);
}

const Watch = struct {
    store: *Store,
    keys: *const [16][2]u8,
    steps: usize = 0,
    fn call(ctx: *anyopaque, st: write.Step) void {
        const w: *Watch = @ptrCast(@alignCast(ctx));
        w.steps += 1;
        // Before the head swap of step 5 a reader sees none of the batch.
        if (@intFromEnum(st) > @intFromEnum(write.Step.publish_head)) return;
        w.count(0) catch @panic("batch partly visible before its head swap");
    }
    fn count(w: *Watch, want: usize) !void {
        const v = try w.store.view("ns");
        var n: usize = 0;
        for (w.keys) |*k| if (try v.get(k)) |g| {
            g.deinit(testing.allocator);
            n += 1;
        };
        try testing.expectEqual(want, n);
    }
};

test "kv write: batch of 16 is visible at once, all or nothing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var s = try openStore(tmp.dir);
    defer s.close();
    _ = try s.put("ns", "keep", "k");
    var keys: [16][2]u8 = undefined;
    var ops: [16]write.Op = undefined;
    for (&keys, &ops, 0..) |*k, *op, i| {
        k.* = .{ 'b', @intCast(i) };
        op.* = .{ .key = k, .value = k };
    }
    var w: Watch = .{ .store = &s, .keys = &keys };
    s.observer = .{ .context = &w, .call = Watch.call };
    try testing.expectEqual(write.Result{ .committed = 2 }, try s.batch("ns", &ops));
    s.observer = null;
    try testing.expectEqual(@as(usize, 6), w.steps);
    try w.count(16);
    const page = try (try s.view("ns")).scan(.{});
    defer page.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 17), page.rows.len);
    for (page.rows[0..16]) |r| try testing.expectEqual(@as(u64, 2), r.key_version);
    // A failed guard anywhere in a 16-op batch writes none of it.
    ops[15].guard = .{ .version = 1 };
    for (&ops) |*op| op.value = "changed";
    try testing.expectEqualDeep(write.Result{ .mismatch = .{ .index = 15, .current = 2 } }, try s.batch("ns", &ops));
    try expectValue(&s, "ns", &keys[0], &keys[0], 2);
    // Limits are refused before any write (spec section 6 case 10).
    var seventeen: [17]write.Op = undefined;
    for (&seventeen, 0..) |*op, i| op.* = .{ .key = if (i < 16) &keys[i] else "z", .value = "v" };
    try testing.expectError(error.Capacity, s.batch("ns", &seventeen));
    try testing.expectError(error.Capacity, s.batch("ns", &.{}));
    try testing.expectError(error.InvalidKey, s.batch("ns", &.{ .{ .key = "a", .value = "1" }, .{ .key = "a", .value = null } }));
    try testing.expectError(error.InvalidKey, s.put("ns", "", "v"));
    try testing.expectError(error.InvalidKey, s.put("ns", &([_]u8{1} ** 1025), "v"));
    try testing.expectError(error.InvalidNamespace, s.put("bad/ns", "a", "v"));
    try testing.expectEqual(@as(u64, 2), (try s.view("ns")).version);
}

test "kv write: a second writer on one store is refused by the store LOCK" {
    // Kernel rule relied on: one writer per store, enforced by an exclusive non-blocking flock on the
    // store's LOCK inode; a competing open in the same or another process is refused
    // (docs/storage.md, src/grove_abi.zig storeLock; RURAL_GROVE_ADAPTER 8 at the ABI).
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var s = try openStore(tmp.dir);
    _ = try s.put("ns", "a", "1");
    try testing.expectError(error.LockUnavailable, openStore(tmp.dir));
    // Another process is refused too.
    const linux = std.os.linux;
    const pid = linux.fork();
    try testing.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        var threaded: Io.Threaded = .init_single_threaded;
        const rc: u8 = if (Store.open(std.heap.page_allocator, threaded.io(), tmp.dir, "store", opts)) |_| 1 else |err| if (err == error.LockUnavailable) 0 else 2;
        linux.exit_group(rc);
    }
    try testing.expectEqual(@as(u32, 0), try waitExit(pid));
    // The refused opens changed nothing; once the writer closes, the next one may open.
    s.close();
    s = try openStore(tmp.dir);
    defer s.close();
    try expectValue(&s, "ns", "a", "1", 1);
}

// ---- fault matrix --------------------------------------------------------------------------------

const fns = "faults";
const base_keys = [_][]const u8{ "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7" };
const base_vals = [_][]const u8{ "old-0", "old-1", "old-2", "old-3", "old-4", "old-5", "old-6", "old-7" };

/// The commit under fault: update k0, delete k1, guarded update k2, insert k8.
const faulted_ops = [_]write.Op{
    .{ .key = "k0", .value = "new-0" },
    .{ .key = "k1", .value = null },
    .{ .key = "k2", .value = "new-2", .guard = .{ .version = 1 } },
    .{ .key = "k8", .value = "new-8" },
};
const Row = struct { key: []const u8, val: []const u8, version: u64 };
const old_rows = [_]Row{
    .{ .key = "k0", .val = "old-0", .version = 1 }, .{ .key = "k1", .val = "old-1", .version = 1 },
    .{ .key = "k2", .val = "old-2", .version = 1 }, .{ .key = "k3", .val = "old-3", .version = 1 },
    .{ .key = "k4", .val = "old-4", .version = 1 }, .{ .key = "k5", .val = "old-5", .version = 1 },
    .{ .key = "k6", .val = "old-6", .version = 1 }, .{ .key = "k7", .val = "old-7", .version = 1 },
};
const new_rows = [_]Row{
    .{ .key = "k0", .val = "new-0", .version = 2 }, .{ .key = "k2", .val = "new-2", .version = 2 },
    .{ .key = "k3", .val = "old-3", .version = 1 }, .{ .key = "k4", .val = "old-4", .version = 1 },
    .{ .key = "k5", .val = "old-5", .version = 1 }, .{ .key = "k6", .val = "old-6", .version = 1 },
    .{ .key = "k7", .val = "old-7", .version = 1 }, .{ .key = "k8", .val = "new-8", .version = 2 },
};

fn setupBase(parent: Io.Dir, name: []const u8) !void {
    var s = try Store.open(testing.allocator, testing.io, parent, name, opts);
    defer s.close();
    var ops: [base_keys.len]write.Op = undefined;
    for (&ops, base_keys, base_vals) |*op, k, v| op.* = .{ .key = k, .value = v };
    try testing.expectEqual(write.Result{ .committed = 1 }, try s.batch(fns, &ops));
}

const Observed = enum { old, new };

fn matches(page: read.Page, want: []const Row) bool {
    if (page.rows.len != want.len) return false;
    for (page.rows, want) |r, w| if (!std.mem.eql(u8, r.key, w.key) or r.key_version != w.version) return false;
    return true;
}

/// Reopens the store and reads it with the KV-2 reader; old or new exactly, else the test fails (mixed).
fn observe(parent: Io.Dir, name: []const u8) !struct { state: Observed, pending: bool } {
    var s = try Store.open(testing.allocator, testing.io, parent, name, opts);
    defer s.close();
    const v = try s.view(fns);
    const page = try v.scan(.{});
    defer page.deinit(testing.allocator);
    const state: Observed = if (matches(page, &old_rows)) .old else if (matches(page, &new_rows)) .new else return error.MixedState;
    const want: []const Row = if (state == .old) &old_rows else &new_rows;
    try testing.expectEqual(@as(u64, if (state == .old) 1 else 2), v.version);
    for (want) |w| try expectValue(&s, fns, w.key, w.val, w.version);
    if (state == .new) try expectValue(&s, fns, "k1", null, 0);
    try expectValue(&s, fns, "k8", if (state == .new) "new-8" else null, if (state == .new) 2 else 0);
    // A logged but unpublished commit (spec case 2) is visible to the writer: new commits are refused
    // until recovery (KV-4) rolls it forward; reads keep serving the complete old state.
    const pending = (try s.log.head(fns)) != v.version;
    if (pending) try testing.expectError(error.RecoveryRequired, s.put(fns, "k9", "x"));
    return .{ .state = state, .pending = pending };
}

const Target = union(enum) { none, io: usize, step: write.Step };
const max_visits = 256;

/// One global plan per process (the forked child inherits its copy).
const Plan = struct {
    target: Target = .none,
    action: faultio.Action = .crash,
    visits: usize = 0,
    current: write.Step = .read_head,
    steps: [max_visits]write.Step = undefined,
    points: [max_visits]faultio.Point = undefined,
    fired: bool = false,

    fn visit(ctx: *const anyopaque, point: faultio.Point, _: u64) faultio.Action {
        const p: *Plan = @ptrCast(@alignCast(@constCast(ctx)));
        if (p.visits == max_visits) @panic("raise max_visits");
        p.steps[p.visits] = p.current;
        p.points[p.visits] = point;
        p.visits += 1;
        if (p.target == .io and p.target.io == p.visits) {
            p.fired = true;
            return p.action;
        }
        return .proceed;
    }
    fn onStep(ctx: *anyopaque, st: write.Step) void {
        const p: *Plan = @ptrCast(@alignCast(ctx));
        p.current = st;
        if (p.target == .step and p.target.step == st) {
            p.fired = true;
            faultio.killProcess();
        }
    }
    fn attach(p: *Plan, s: *Store) void {
        s.arena.fault = .{ .context = p, .callback = visit };
        s.log.fault = .{ .context = p, .callback = visit };
        s.observer = .{ .context = p, .call = onStep };
    }
};

fn isSync(point: faultio.Point) bool {
    return std.mem.indexOf(u8, @tagName(point), "sync") != null;
}

fn waitExit(pid: usize) !u32 {
    const linux = std.os.linux;
    var status: u32 = 0;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (std.posix.errno(waited) == .INTR) continue;
        try testing.expectEqual(pid, waited);
        break;
    }
    if (linux.W.IFSIGNALED(status)) return 1000 + @as(u32, @intFromEnum(linux.W.TERMSIG(status)));
    return linux.W.EXITSTATUS(status);
}

/// Runs the faulted commit in a forked child that is SIGKILLed at `target`.
fn crashChild(parent: Io.Dir, name: []const u8, target: Target) !void {
    const linux = std.os.linux;
    const pid = linux.fork();
    try testing.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        var threaded: Io.Threaded = .init_single_threaded;
        var s = Store.open(std.heap.page_allocator, threaded.io(), parent, name, opts) catch linux.exit_group(90);
        var plan: Plan = .{ .target = target, .action = .crash };
        plan.attach(&s);
        _ = s.batch(fns, &faulted_ops) catch linux.exit_group(91);
        linux.exit_group(92); // the cut was missed
    }
    try testing.expectEqual(@as(u32, 1000 + @as(u32, @intFromEnum(linux.SIG.KILL))), try waitExit(pid));
}

const Tally = struct {
    // [step-1][action: 0 crash, 1 sync_failure][observed: 0 old, 1 new]
    cells: [6][2][2]usize = std.mem.zeroes([6][2][2]usize),
    pending: [6][2]usize = std.mem.zeroes([6][2]usize),
    fn add(t: *Tally, st: write.Step, action: usize, o: Observed, pending: bool) void {
        t.cells[@intFromEnum(st) - 1][action][@intFromEnum(o)] += 1;
        if (pending) t.pending[@intFromEnum(st) - 1][action] += 1;
    }
    fn total(t: *const Tally) usize {
        var n: usize = 0;
        for (t.cells) |s| for (s) |a| for (a) |c| {
            n += c;
        };
        return n;
    }
};

test "kv write: batch under a crash and a sync failure at every commit-sequence step is old or new, never mixed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // SIGKILL cuts are Linux-only (grove_fault_io.killProcess)
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var name_buf: [32]u8 = undefined;

    // Trace the fault-free commit: every kernel fault visit, tagged with its commit step.
    var trace: Plan = .{};
    {
        try setupBase(tmp.dir, "trace");
        var s = try Store.open(testing.allocator, testing.io, tmp.dir, "trace", opts);
        defer s.close();
        trace.attach(&s);
        try testing.expectEqual(write.Result{ .committed = 2 }, try s.batch(fns, &faulted_ops));
    }
    try testing.expectEqual(Observed.new, (try observe(tmp.dir, "trace")).state);
    const n = trace.visits;
    try testing.expect(n > 0);

    var tally: Tally = .{};
    var case: usize = 0;
    var steps_with_sync = std.EnumSet(write.Step).initEmpty();

    // Crash (SIGKILL) at each step boundary and at every kernel I/O visit.
    var targets: std.ArrayList(Target) = .empty;
    defer targets.deinit(testing.allocator);
    for (std.enums.values(write.Step)) |st| try targets.append(testing.allocator, .{ .step = st });
    for (1..n + 1) |k| try targets.append(testing.allocator, .{ .io = k });
    for (targets.items) |target| {
        case += 1;
        const name = try std.fmt.bufPrint(&name_buf, "c{d}", .{case});
        try setupBase(tmp.dir, name);
        try crashChild(tmp.dir, name, target);
        const st: write.Step = switch (target) {
            .step => |s| s,
            .io => |k| trace.steps[k - 1],
            .none => unreachable,
        };
        const o = observe(tmp.dir, name) catch |err| {
            std.debug.print("crash target={any} step={s}: {s}\n", .{ target, @tagName(st), @errorName(err) });
            return err;
        };
        // Before the head CAS nothing is visible; after step 5 returned the commit is present.
        switch (st) {
            .read_head, .check_guards, .store_objects, .append_receipt => try testing.expectEqual(Observed.old, o.state),
            .publish_head => {},
            .done => try testing.expectEqual(Observed.new, o.state),
        }
        tally.add(st, 0, o.state, o.pending);
    }

    // Sync failure at every sync visit, in-process: the error propagates (no false success).
    for (1..n + 1) |k| {
        if (!isSync(trace.points[k - 1])) continue;
        const st = trace.steps[k - 1];
        steps_with_sync.insert(st);
        case += 1;
        const name = try std.fmt.bufPrint(&name_buf, "s{d}", .{case});
        try setupBase(tmp.dir, name);
        var outcome_unknown = false;
        {
            var s = try Store.open(testing.allocator, testing.io, tmp.dir, name, opts);
            defer s.close();
            var plan: Plan = .{ .target = .{ .io = k }, .action = .sync_failure };
            plan.attach(&s);
            if (s.batch(fns, &faulted_ops)) |r| {
                std.debug.print("sync failure at visit {d} ({s}) returned success {any}\n", .{ k, @tagName(trace.points[k - 1]), r });
                return error.FalseSuccess;
            } else |err| {
                try testing.expect(plan.fired);
                outcome_unknown = err == error.OutcomeUnknown;
                // A fenced handle refuses every later mutation (K5).
                if (outcome_unknown) try testing.expectError(error.OutcomeUnknown, s.put(fns, "k9", "x"));
            }
        }
        const o = try observe(tmp.dir, name);
        if (@intFromEnum(st) < @intFromEnum(write.Step.publish_head) or !outcome_unknown)
            try testing.expectEqual(Observed.old, o.state);
        tally.add(st, 1, o.state, o.pending);
    }

    // The fault table (step x fault -> observed state after reopen).
    std.debug.print("\nKV-3 fault table (visits traced={d})\nstep              | crash old/new (pending) | sync_failure old/new (pending)\n", .{n});
    for (std.enums.values(write.Step), 0..) |st, i| {
        const c = tally.cells[i];
        if (steps_with_sync.contains(st)) {
            std.debug.print("{d} {s:<15} | {d:>3} / {d:<3} ({d})        | {d:>3} / {d:<3} ({d})\n", .{ i + 1, @tagName(st), c[0][0], c[0][1], tally.pending[i][0], c[1][0], c[1][1], tally.pending[i][1] });
        } else std.debug.print("{d} {s:<15} | {d:>3} / {d:<3} ({d})        | n/a (no sync in this step)\n", .{ i + 1, @tagName(st), c[0][0], c[0][1], tally.pending[i][0] });
    }
    std.debug.print("fault_cases={d} mixed_states=0\n", .{tally.total()});
    try testing.expectEqual(case, tally.total());
    // Every step got a crash; every step that syncs got a sync failure.
    for (0..6) |i| try testing.expect(tally.cells[i][0][0] + tally.cells[i][0][1] > 0);
    for (&[_]write.Step{ .store_objects, .append_receipt, .publish_head }) |st| try testing.expect(steps_with_sync.contains(st));
}

// ---- RK-03a grouped object sync ------------------------------------------------------------------

const Entry = struct { path: []u8, bytes: []u8 };

fn lessEntry(_: void, x: Entry, y: Entry) bool {
    return std.mem.order(u8, x.path, y.path) == .lt;
}

/// Every file under `name` (relative path and exact bytes), sorted by path. Directories are implied.
fn treeSnapshot(parent: Io.Dir, name: []const u8) !std.ArrayList(Entry) {
    const a = testing.allocator;
    var out: std.ArrayList(Entry) = .empty;
    errdefer freeSnapshot(&out);
    const root = try parent.openDir(testing.io, name, .{ .iterate = true });
    defer root.close(testing.io);
    var walker = try root.walk(a);
    defer walker.deinit();
    while (try walker.next(testing.io)) |e| {
        if (e.kind == .directory) continue;
        try testing.expectEqual(Io.File.Kind.file, e.kind);
        const path = try a.dupe(u8, e.path);
        errdefer a.free(path);
        const bytes = try root.readFileAlloc(testing.io, e.path, a, .limited(1 << 24));
        errdefer a.free(bytes);
        try out.append(a, .{ .path = path, .bytes = bytes });
    }
    std.mem.sort(Entry, out.items, {}, lessEntry);
    return out;
}

fn freeSnapshot(list: *std.ArrayList(Entry)) void {
    for (list.items) |e| {
        testing.allocator.free(e.path);
        testing.allocator.free(e.bytes);
    }
    list.deinit(testing.allocator);
}

/// A seeded workload of puts, overwrites, deletes, batches (up to 16 ops, repeated payloads) and
/// guarded cas over two namespaces.
fn seededWorkload(s: *Store, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    var key_buf: [16][8]u8 = undefined;
    var val_buf: [16][96]u8 = undefined;
    for (0..60) |_| {
        const ns = if (r.boolean()) "rk03" else "other";
        const n = r.intRangeAtMost(usize, 1, 16);
        var ops: [16]write.Op = undefined;
        var chosen: [16]u8 = undefined;
        var count: usize = 0;
        while (count < n) {
            const k = r.intRangeLessThan(u8, 0, 40);
            if (std.mem.indexOfScalar(u8, chosen[0..count], k) != null) continue;
            chosen[count] = k;
            const key = std.fmt.bufPrint(&key_buf[count], "k{d:0>2}", .{k}) catch unreachable;
            const value: ?[]const u8 = switch (r.intRangeLessThan(u8, 0, 8)) {
                0 => null,
                1 => "same-payload",
                else => blk: {
                    const len = r.intRangeAtMost(usize, 1, val_buf[count].len);
                    r.bytes(val_buf[count][0..len]);
                    break :blk val_buf[count][0..len];
                },
            };
            ops[count] = .{ .key = key, .value = value };
            count += 1;
        }
        _ = try s.batch(ns, ops[0..count]);
    }
    // A guarded cas that wins and one that loses.
    const v = try s.view("rk03");
    const cur = if (try v.get("k00")) |g| blk: {
        defer g.deinit(testing.allocator);
        break :blk g.key_version;
    } else 0;
    try testing.expect((try s.cas("rk03", "k00", cur, "cas-won")) == .committed);
    try testing.expect((try s.cas("rk03", "k00", cur, "cas-lost")) == .mismatch);
}

test "kv write: RK-03a stored bytes are identical for io_uring groups, sequential groups and ungrouped puts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const Variant = struct { name: []const u8, o: write.Options };
    const variants = [_]Variant{
        .{ .name = "uring", .o = .{ .at = at, .group_sync = .uring } },
        .{ .name = "sequential", .o = .{ .at = at, .group_sync = .sequential } },
        .{ .name = "ungrouped", .o = .{ .at = at, .group_objects = false } },
    };
    var snaps: [variants.len]std.ArrayList(Entry) = undefined;
    var taken: usize = 0;
    defer for (snaps[0..taken]) |*snap| freeSnapshot(snap);
    for (variants) |variant| {
        {
            var s = try Store.open(testing.allocator, testing.io, tmp.dir, variant.name, variant.o);
            defer s.close();
            try seededWorkload(&s, 0x5eed_0003);
            const st = s.arena.syncer.stats;
            if (builtin.os.tag == .linux and std.mem.eql(u8, variant.name, "uring")) {
                // The io_uring path really ran: every grouped sync completed on a CQE, none fell back.
                try testing.expect(st.uring_batches > 0 and st.uring_ops > 0);
                try testing.expectEqual(@as(u64, 0), st.fallbacks);
                try testing.expectEqual(@as(u64, 0), st.sequential_ops);
            } else if (variant.o.group_objects) {
                // Non-Linux hosts also exercise the forced-uring request.
                // Every handle must complete through the portable fallback.
                try testing.expectEqual(@as(u64, 0), st.uring_batches);
                try testing.expectEqual(@as(u64, 0), st.uring_ops);
                try testing.expect(st.sequential_ops > 0);
            } else {
                try testing.expectEqual(uring_sync_zero, st);
            }
        }
        snaps[taken] = try treeSnapshot(tmp.dir, variant.name);
        taken += 1;
    }
    for (snaps[1..]) |snap| {
        try testing.expectEqual(snaps[0].items.len, snap.items.len);
        for (snaps[0].items, snap.items) |x, y| {
            try testing.expectEqualStrings(x.path, y.path);
            try testing.expectEqualSlices(u8, x.bytes, y.bytes);
        }
    }
    var arena_files: usize = 0;
    for (snaps[0].items) |e| {
        if (std.mem.startsWith(u8, e.path, "arena/")) arena_files += 1;
        try testing.expect(std.mem.indexOf(u8, e.path, "tmp-") == null); // no temp left behind
    }
    try testing.expect(arena_files > 100);
    std.debug.print("\nRK-03a byte-identical: files={d} arena_files={d} ({s} = sequential = ungrouped)\n", .{ snaps[0].items.len, arena_files, if (builtin.os.tag == .linux) "uring" else "portable fallback" });
}

const uring_sync_zero: write.garena.uring_sync.Stats = .{};

test "kv write: RK-03a a failed grouped fsync is returned, nothing is logged and the store stays old on both paths" {
    for ([_]write.garena.uring_sync.Mode{ .uring, .sequential }) |mode| {
        for ([_]faultio.Point{ .file_sync, .directory_sync }) |point| {
            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            const o: write.Options = .{ .at = at, .group_sync = mode };
            var s = try Store.open(testing.allocator, testing.io, tmp.dir, "store", o);
            _ = try s.put("ns", "a", "old");
            const Fail = struct {
                point: faultio.Point,
                fired: bool = false,
                fn visit(ctx: *const anyopaque, p: faultio.Point, _: u64) faultio.Action {
                    const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
                    if (p != self.point or self.fired) return .proceed;
                    self.fired = true;
                    return .sync_failure;
                }
            };
            var fail = Fail{ .point = point };
            s.arena.fault = .{ .context = &fail, .callback = Fail.visit };
            try testing.expectError(error.InputOutput, s.batch("ns", &.{ .{ .key = "a", .value = "new" }, .{ .key = "b", .value = "added" } }));
            try testing.expect(fail.fired);
            try testing.expectEqual(@as(u64, 1), try s.log.head("ns"));
            s.arena.fault = .{};
            try expectValue(&s, "ns", "a", "old", 1);
            try expectValue(&s, "ns", "b", null, 0);
            // The same handle commits next (step 3 failures do not fence) and the store reopens clean.
            try testing.expectEqual(@as(u64, 2), try s.put("ns", "a", "new"));
            s.close();
            var again = try Store.open(testing.allocator, testing.io, tmp.dir, "store", o);
            defer again.close();
            try expectValue(&again, "ns", "a", "new", 2);
        }
    }
}

// ---- RK-06b: the one-append commit (design note ONE-APPEND) ------------------------------

test "kv write: RK-06b pack mode writes the same log, heads and roots as the file path, and serves every blob" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const Variant = struct { name: []const u8, o: write.Options };
    const variants = [_]Variant{
        .{ .name = "files", .o = .{ .at = at } },
        .{ .name = "pack-each", .o = .{ .at = at, .pack_objects = true } },
        .{ .name = "pack-deferred", .o = .{ .at = at, .pack_objects = true, .head_sync = .deferred } },
        // A tiny segment bound: every frame rolls a new segment.
        .{ .name = "pack-rolls", .o = .{ .at = at, .pack_objects = true, .head_sync = .deferred, .pack_segment_bytes = 512 } },
    };
    var snaps: [variants.len]std.ArrayList(Entry) = undefined;
    var taken: usize = 0;
    defer for (snaps[0..taken]) |*snap| freeSnapshot(snap);
    for (variants) |variant| {
        {
            var s = try Store.open(testing.allocator, testing.io, tmp.dir, variant.name, variant.o);
            defer s.close();
            try seededWorkload(&s, 0x5eed_0006);
        }
        snaps[taken] = try treeSnapshot(tmp.dir, variant.name);
        taken += 1;
    }
    // K7: roots do not depend on where blobs live. Receipts name every root, so equal logs (and
    // equal heads) mean equal commits; the heads journal differs only in when it was synced.
    var logs: [variants.len]usize = @splat(0);
    for (snaps, 0..) |snap, i| {
        for (snap.items) |e| if (std.mem.startsWith(u8, e.path, "log/")) {
            logs[i] += 1;
        };
    }
    for (snaps[1..], logs[1..]) |snap, n| {
        try testing.expectEqual(logs[0], n);
        var j: usize = 0;
        for (snap.items) |e| {
            if (!std.mem.startsWith(u8, e.path, "log/")) continue;
            while (!std.mem.startsWith(u8, snaps[0].items[j].path, "log/")) j += 1;
            try testing.expectEqualStrings(snaps[0].items[j].path, e.path);
            try testing.expectEqualSlices(u8, snaps[0].items[j].bytes, e.bytes);
            j += 1;
        }
    }
    // Every blob the file path stored is served by each pack store (loose or packed); the pack
    // stores keep only the empty tree as a loose file.
    for (variants[1..], snaps[1..]) |variant, snap| {
        var loose: usize = 0;
        var packs: usize = 0;
        for (snap.items) |e| {
            if (std.mem.startsWith(u8, e.path, "arena/packs/")) packs += 1 else if (std.mem.startsWith(u8, e.path, "arena/")) loose += 1;
        }
        try testing.expectEqual(@as(usize, 1), loose);
        try testing.expect(packs >= 1);
        var s = try Store.open(testing.allocator, testing.io, tmp.dir, variant.name, variant.o);
        defer s.close();
        var served: usize = 0;
        for (snaps[0].items) |e| {
            if (!std.mem.startsWith(u8, e.path, "arena/") or e.path.len != "arena/".len + 71) continue;
            var hash: write.Hash = undefined;
            _ = try std.fmt.hexToBytes(&hash, e.path["arena/".len + 3 ..]);
            const got = try s.arena.get(testing.allocator, hash, null);
            defer testing.allocator.free(got);
            try testing.expectEqualSlices(u8, e.bytes, got);
            served += 1;
        }
        try testing.expect(served > 100);
        std.debug.print("\nRK-06b same log as file path: {s} log_files={d} pack_files={d} blobs_served={d}\n", .{ variant.name, logs[0], packs, served });
    }
}

test "kv write: RK-06b packed writes sync their head on each put or at the deferred bound" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cadence = 256;
    for ([_]write.HeadSync{ .each, .deferred }) |mode| {
        var s = try Store.open(testing.allocator, testing.io, tmp.dir, @tagName(mode), .{
            .at = at,
            .pack_objects = true,
            .head_sync = mode,
        });
        defer s.close();

        // Create the pack and heads journal, then start with every head record durable.
        try testing.expectEqual(@as(u64, 1), try s.put("ns", "key", "initial"));
        try s.log.syncHeads();
        var sink: faultio.Sink = .{};
        const previous_sink = faultio.active;
        faultio.active = &sink;
        defer faultio.active = previous_sink;

        const puts: u64 = if (mode == .deferred) cadence + 1 else 2;
        for (1..puts + 1) |put_number| {
            sink = .{};
            try testing.expectEqual(@as(u64, put_number + 1), try s.put("ns", "key", "updated"));
            const head_synced = mode == .each or put_number == cadence;
            const expected_syncs: u64 = if (head_synced) 3 else 2;
            const expected_lag: u64 = if (head_synced) 0 else put_number % cadence;
            try testing.expectEqual(expected_syncs, sink.file_syncs);
            try testing.expectEqual(@as(u64, 0), sink.dir_syncs);
            try testing.expectEqual(expected_lag, s.log.heads_unsynced);
        }
    }
}

test "kv write: RK-06c sealed nodes cached after commit, never on failed commit" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var s = try Store.open(testing.allocator, testing.io, tmp.dir, "cache", .{
        .at = at,
        .pack_objects = true,
        .head_sync = .deferred,
        .node_cache_bytes = 16 * 1024 * 1024,
    });
    defer s.close();

    var kbuf: [16]u8 = undefined;
    for (0..6) |i| {
        const key = std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i}) catch unreachable;
        try testing.expectEqual(@as(u64, i + 1), try s.put("bench", key, "payload"));
    }
    try testing.expect(s.node_cache.hits > 0);
    const head = (try s.log.getKey("kv/bench/head")).?;
    const entry = s.node_cache.acquire(head) orelse return error.TestExpectedCacheHit;
    s.node_cache.release(entry);
    try testing.expect(s.last_classified != null);
    try testing.expectEqual(@as(u64, 6), s.last_classified.?.seq);

    // Inject S1 sync failure: commit fails and fences, and neither the node cache nor
    // the classification memo may absorb any uncommitted state.
    const Fail = struct {
        fired: bool = false,
        fn visit(ctx: *const anyopaque, p: faultio.Point, _: u64) faultio.Action {
            const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
            if (p != .file_sync or self.fired) return .proceed;
            self.fired = true;
            return .sync_failure;
        }
    };
    const entries_before = s.node_cache.entryCount();
    const classified_before = s.last_classified;
    var fail: Fail = .{};
    s.arena.fault = .{ .context = &fail, .callback = Fail.visit };
    try testing.expectError(error.OutcomeUnknown, s.put("bench", "k-fail", "uncommitted"));
    try testing.expect(fail.fired);
    try testing.expect(s.fenced);
    try testing.expectEqual(entries_before, s.node_cache.entryCount());
    try testing.expect(std.meta.eql(classified_before, s.last_classified));
}
