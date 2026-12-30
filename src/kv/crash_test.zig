//! Crash and recovery tests for src/kv/recover.zig (design note KV-0 4.3 recovery rule, sections 5, 6, 9;
//! step KV-4). One named test per failure case of section 6 that a crash, a fault or a damaged store can
//! produce, the I/O-failure matrix of recovery itself, and the seeded model test `kv crash: seed ...`.
//! Faults use the kernel's fault seam (src/storage/grove_fault_io.zig `State` on the Arena and the
//! ReceiptLog): `.crash` is a real SIGKILL of a forked child; the other actions fail the I/O in-process.
//! Results: design note KV-4.
const std = @import("std");
const builtin = @import("builtin");
const codec = @import("codec.zig");
const read = @import("read.zig");
const write = @import("write.zig");
const recover = @import("recover.zig");
const faultio = @import("../storage/grove_fault_io.zig");
const testing = std.testing;
const Io = std.Io;
const linux = std.os.linux;

const Store = write.Store;
const journal = @import("../storage/journal.zig");
const pack = write.garena.pack;
const Hash = codec.Hash;
const at: [20]u8 = "2026-12-04T00:00:00Z".*;
const opts: write.Options = .{ .at = at };
const ns = "crash";
/// Options of every store the helpers open (RK-03a matrix tests select the grouped sync path).
var active_opts: write.Options = opts;

// ---- helpers ------------------------------------------------------------------------------------------

fn openRaw(parent: Io.Dir, name: []const u8) !Store {
    return Store.open(testing.allocator, testing.io, parent, name, active_opts);
}

fn openRecovered(parent: Io.Dir, name: []const u8) !Store {
    return recover.open(testing.allocator, testing.io, parent, name, active_opts);
}

const Row = struct { key: []const u8, val: ?[]const u8, version: u64 };

/// Every row of `want` reads back exactly (value and key version) and the scan holds exactly the present rows.
fn expectRows(s: *Store, want: []const Row, version: u64) !void {
    const v = try s.view(ns);
    try testing.expectEqual(version, v.version);
    const page = try v.scan(.{});
    defer page.deinit(testing.allocator);
    var present: usize = 0;
    for (want) |w| {
        const got = try v.get(w.key);
        if (w.val) |p| {
            present += 1;
            const g = got orelse return error.TestExpectedValue;
            defer g.deinit(testing.allocator);
            try testing.expectEqualStrings(p, g.payload);
            try testing.expectEqual(w.version, g.key_version);
        } else if (got) |g| {
            g.deinit(testing.allocator);
            return error.TestUnexpectedValue;
        }
    }
    try testing.expectEqual(present, page.rows.len);
}

/// The log head of ns equals the published version: nothing is pending.
fn expectSettled(s: *Store) !u64 {
    const v = try s.view(ns);
    try testing.expectEqual(try s.log.head(ns), v.version);
    return v.version;
}

fn headOf(s: *Store) !?Hash {
    var kbuf: [64]u8 = undefined;
    return s.log.getKey(try read.headKey(&kbuf, ns));
}

fn blobPath(hash: Hash) [71]u8 {
    const hex = write.garena.hexName(hash);
    var path: [71]u8 = undefined;
    path[0..2].* = hex[4..6].*;
    path[2] = '/';
    path[3..].* = hex;
    return path;
}

fn arenaFiles(parent: Io.Dir, name: []const u8) !usize {
    var buf: [64]u8 = undefined;
    var dir = try parent.openDir(testing.io, try std.fmt.bufPrint(&buf, "{s}/arena", .{name}), .{ .iterate = true });
    defer dir.close(testing.io);
    var walker = try dir.walk(testing.allocator);
    defer walker.deinit();
    var n: usize = 0;
    while (try walker.next(testing.io)) |e| {
        if (e.kind == .file) n += 1;
    }
    return n;
}

fn segmentFile(parent: Io.Dir, name: []const u8) !Io.File {
    var buf: [96]u8 = undefined;
    return parent.openFile(testing.io, try std.fmt.bufPrint(&buf, "{s}/log/{s}/seg-000001.log", .{ name, ns }), .{ .mode = .read_write });
}

fn waitExit(pid: usize) !u32 {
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
const killed: u32 = 1000 + @as(u32, @intFromEnum(linux.SIG.KILL));

fn isSync(point: faultio.Point) bool {
    return std.mem.indexOf(u8, @tagName(point), "sync") != null;
}

/// The failure an in-process fault injects at `point` (the actions grove_fault_io accepts there); null for
/// the observation points (`acknowledge`, `memory_publish`), where only a crash is a fault.
fn failureFor(point: faultio.Point) ?faultio.Action {
    if (point == .acknowledge or point == .memory_publish) return null;
    if (point == .reserve) return .out_of_memory;
    if (isSync(point)) return .sync_failure;
    if (std.mem.indexOf(u8, @tagName(point), "rename") != null) return .rename_failure;
    return .no_space;
}

const Target = union(enum) { none, io: usize, wstep: write.Step, rstep: recover.Step };
const max_visits = 512;

/// Fault plan: counts every kernel fault visit and fires `action` at visit `target.io`, or SIGKILLs at a
/// write or recovery step boundary.
const Plan = struct {
    target: Target = .none,
    action: faultio.Action = .crash,
    visits: usize = 0,
    points: [max_visits]faultio.Point = undefined,
    wsteps: [max_visits]?write.Step = undefined,
    wcurrent: ?write.Step = null,
    fired: bool = false,

    fn visit(ctx: *const anyopaque, point: faultio.Point, _: u64) faultio.Action {
        const p: *Plan = @ptrCast(@alignCast(@constCast(ctx)));
        if (p.visits == max_visits) @panic("raise max_visits");
        p.points[p.visits] = point;
        p.wsteps[p.visits] = p.wcurrent;
        p.visits += 1;
        if (p.target == .io and p.target.io == p.visits) {
            p.fired = true;
            return p.action;
        }
        return .proceed;
    }
    fn onWrite(ctx: *anyopaque, st: write.Step) void {
        const p: *Plan = @ptrCast(@alignCast(ctx));
        p.wcurrent = st;
        if (p.target == .wstep and p.target.wstep == st) faultio.killProcess();
    }
    fn onRecover(ctx: *anyopaque, st: recover.Step) void {
        const p: *Plan = @ptrCast(@alignCast(ctx));
        if (p.target == .rstep and p.target.rstep == st) faultio.killProcess();
    }
    fn attach(p: *Plan, s: *Store) void {
        s.arena.fault = .{ .context = p, .callback = visit };
        s.log.fault = .{ .context = p, .callback = visit };
        s.observer = .{ .context = p, .call = onWrite };
    }
    fn observer(p: *Plan) recover.Observer {
        return .{ .context = p, .call = onRecover };
    }
};

/// In a forked child: open raw, attach `target`, recover ns, then run `ops`. Exit 0 = committed,
/// 1 = guard mismatch, SIGKILL = the cut fired; anything else fails the test.
fn child(parent: Io.Dir, name: []const u8, target: Target, ops: []const write.Op) !u32 {
    const pid = linux.fork();
    try testing.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        var threaded: Io.Threaded = .init_single_threaded;
        var s = Store.open(std.heap.page_allocator, threaded.io(), parent, name, active_opts) catch linux.exit_group(90);
        var plan: Plan = .{ .target = target, .action = .crash };
        plan.attach(&s);
        _ = recover.recoverObserved(&s, ns, plan.observer()) catch linux.exit_group(93);
        const r = s.batch(ns, ops) catch linux.exit_group(91);
        linux.exit_group(if (r == .committed) 0 else 1);
    }
    return waitExit(pid);
}

fn crashAt(parent: Io.Dir, name: []const u8, target: Target, ops: []const write.Op) !void {
    try testing.expectEqual(killed, try child(parent, name, target, ops));
}

// ---- the fixed scenario: base commit v1, faulted commit v2 -------------------------------------------

const base_ops = [_]write.Op{
    .{ .key = "k0", .value = "old-0" }, .{ .key = "k1", .value = "old-1" },
    .{ .key = "k2", .value = "old-2" }, .{ .key = "k3", .value = "old-3" },
};
/// Update k0, delete k1, guarded update k2, insert k8.
const next_ops = [_]write.Op{
    .{ .key = "k0", .value = "new-0" },
    .{ .key = "k1", .value = null },
    .{ .key = "k2", .value = "new-2", .guard = .{ .version = 1 } },
    .{ .key = "k8", .value = "new-8" },
};
const old_rows = [_]Row{
    .{ .key = "k0", .val = "old-0", .version = 1 }, .{ .key = "k1", .val = "old-1", .version = 1 },
    .{ .key = "k2", .val = "old-2", .version = 1 }, .{ .key = "k3", .val = "old-3", .version = 1 },
    .{ .key = "k8", .val = null, .version = 0 },
};
const new_rows = [_]Row{
    .{ .key = "k0", .val = "new-0", .version = 2 }, .{ .key = "k1", .val = null, .version = 0 },
    .{ .key = "k2", .val = "new-2", .version = 2 }, .{ .key = "k3", .val = "old-3", .version = 1 },
    .{ .key = "k8", .val = "new-8", .version = 2 },
};

/// RK-06b: options of the base commit when they differ from the cut commit (first use of packs).
var setup_opts: ?write.Options = null;

fn setupBase(parent: Io.Dir, name: []const u8) !void {
    var s = try Store.open(testing.allocator, testing.io, parent, name, setup_opts orelse active_opts);
    defer s.close();
    try testing.expectEqual(write.Result{ .committed = 1 }, try s.batch(ns, &base_ops));
}

/// Base v1, then v2 SIGKILLed at the start of step 5: the receipt of v2 is logged, the head is still v1.
fn setupPending(parent: Io.Dir, name: []const u8) !void {
    try setupBase(parent, name);
    try crashAt(parent, name, .{ .wstep = .publish_head }, &next_ops);
    var s = try openRaw(parent, name);
    defer s.close();
    try testing.expectEqual(@as(u64, 2), try s.log.head(ns));
    try expectRows(&s, &old_rows, 1);
}

const Seen = enum { old, new };

/// Reopens through recovery: the state is exactly old (v1) or exactly new (v2), nothing is pending, and the
/// next commit gets the next version.
fn observeRecovered(parent: Io.Dir, name: []const u8) !Seen {
    var s = try openRecovered(parent, name);
    defer s.close();
    const v = try expectSettled(&s);
    switch (v) {
        1 => try expectRows(&s, &old_rows, 1),
        2 => try expectRows(&s, &new_rows, 2),
        else => return error.TestUnexpectedVersion,
    }
    try testing.expectEqual(v + 1, try s.put(ns, "k9", "after"));
    return if (v == 1) .old else .new;
}

fn envelopeHash(version: u64, payload: []const u8) Hash {
    var buf: [64]u8 = undefined;
    const env = codec.encodeEnvelope(&buf, version, payload) catch unreachable;
    return write.garena.blake3Multihash(env);
}

// ---- one test per failure case of section 6 ----------------------------------------------------------

test "kv crash: case 1 crash after the objects, before the receipt: nothing visible, leftovers kept" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    try crashAt(tmp.dir, "s", .{ .wstep = .append_receipt }, &next_ops);
    const leftover = envelopeHash(2, "new-8");
    const files_before = try arenaFiles(tmp.dir, "s");
    {
        var s = try openRaw(tmp.dir, "s");
        defer s.close();
        try testing.expect(try s.arena.has(leftover)); // step 3 ran: the unreferenced value blob exists
        try testing.expectEqual(@as(u64, 1), try s.log.head(ns)); // no receipt for v2
        try testing.expectEqual(recover.Report{ .outcome = .consistent, .version = 1 }, try recover.recover(&s, ns));
        try expectRows(&s, &old_rows, 1);
        try testing.expect(try s.arena.has(leftover)); // recovery deletes nothing (spec case 1: RS-05 only)
    }
    try testing.expectEqual(files_before, try arenaFiles(tmp.dir, "s"));
    try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, "s"));
}

const Tally = struct { old: usize = 0, new: usize = 0, rolled: usize = 0 };

const MatrixResult = struct { tally: Tally, cuts: usize, visits: usize, trace: Plan };

/// Base v1, then v2 SIGKILLed at every write-step boundary and at every kernel fault visit of the
/// fault-free trace; each recovered store is exactly old or new, never torn, and passes `arenaFsck`.
fn commitCutMatrix(tmp: Io.Dir, prefix: []const u8) !MatrixResult {
    var name_buf: [32]u8 = undefined;

    // Trace the fault-free commit.
    var trace: Plan = .{};
    var n: usize = 0;
    {
        const name = try std.fmt.bufPrint(&name_buf, "{s}trace", .{prefix});
        try setupBase(tmp, name);
        var s = try openRaw(tmp, name);
        defer s.close();
        trace.attach(&s);
        try testing.expectEqual(write.Result{ .committed = 2 }, try s.batch(ns, &next_ops));
        n = trace.visits; // the commit only (RK-06b stage B: close syncs the heads journal)
    }
    try testing.expect(n > 0);

    var targets: std.ArrayList(Target) = .empty;
    defer targets.deinit(testing.allocator);
    for (std.enums.values(write.Step)) |st| try targets.append(testing.allocator, .{ .wstep = st });
    for (1..n + 1) |k| try targets.append(testing.allocator, .{ .io = k });

    var tally: Tally = .{};
    for (targets.items, 0..) |target, i| {
        const name = try std.fmt.bufPrint(&name_buf, "{s}c{d}", .{ prefix, i });
        try setupBase(tmp, name);
        try crashAt(tmp, name, target, &next_ops);
        const st: write.Step = switch (target) {
            .wstep => |x| x,
            .io => |k| trace.wsteps[k - 1].?,
            else => unreachable,
        };
        var pending = false;
        {
            var s = try openRaw(tmp, name);
            defer s.close();
            try testing.expectEqual(@as(usize, 0), try tempFiles(tmp, name)); // swept by this open
            pending = (try s.log.head(ns)) == 2 and (try s.view(ns)).version == 1;
            const logged = try s.log.head(ns);
            const rep = try recover.recover(&s, ns);
            try testing.expectEqual(logged, rep.version);
            try testing.expectEqual(pending, rep.outcome == .rolled_forward);
        }
        try arenaFsck(tmp, name);
        const seen = try observeRecovered(tmp, name);
        if (pending) {
            tally.rolled += 1;
            try testing.expectEqual(Seen.new, seen); // a logged commit is never lost
        }
        // Before the receipt nothing is logged; from step 5 on the receipt is durable.
        switch (st) {
            .read_head, .check_guards, .store_objects => try testing.expectEqual(Seen.old, seen),
            .publish_head, .done => try testing.expectEqual(Seen.new, seen),
            .append_receipt => {},
        }
        if (seen == .old) tally.old += 1 else tally.new += 1;
    }
    try testing.expect(tally.rolled > 0);
    return .{ .tally = tally, .cuts = targets.items.len, .visits = n, .trace = trace };
}

/// Offline arena check of a closed store (grove fsck covers format-2 stores; a KV store is the
/// kernel arena + chain-v1 log): after the owner sweep of interrupted temps, every blob file sits in
/// its shard, authenticates against its BLAKE3 name, and nothing else is left in the arena tree.
/// RK-06b (design note 3.4): `packs/` is checked by `packFsck` (every segment header, every frame
/// fully valid, seq contiguous, torn tails reported) and cross-checked against the receipts of `ns`.
fn arenaFsck(parent: Io.Dir, name: []const u8) !void {
    _ = try packFsck(parent, name);
}

const PackFsck = struct { frames: usize = 0, segments: u32 = 0, torn_tails: usize = 0, matched_receipts: usize = 0, loose: usize = 0 };

fn packFsck(parent: Io.Dir, name: []const u8) !PackFsck {
    const blobs = try looseFsck(parent, name);
    var out: PackFsck = .{ .loose = blobs };
    var buf: [64]u8 = undefined;
    const arena_dir = try parent.openDir(testing.io, try std.fmt.bufPrint(&buf, "{s}/arena", .{name}), .{});
    defer arena_dir.close(testing.io);
    var rep = try pack.check(testing.allocator, testing.io, arena_dir);
    defer rep.deinit(testing.allocator);
    if (rep.failure) |f| {
        std.debug.print("pack fsck: segment {d} offset {d}: {s}\n", .{ f.segment, f.offset, f.invariant });
        return error.PackCorrupt;
    }
    out.frames = rep.frames.items.len;
    out.segments = rep.segments;
    out.torn_tails = rep.torn_tails.items.len;
    try testing.expect(blobs + rep.blobs > 0);
    // Receipts: every root resolves; a frame whose owner/version/root equals a receipt is matched;
    // a torn frame named by a receipt whose root resolves nowhere is damaged acknowledged data.
    var s = try openRaw(parent, name);
    defer s.close();
    const seq = try s.log.head(ns);
    if (seq == 0) return out;
    const rs = try s.log.read(testing.allocator, ns, 1, seq);
    defer write.receipts.freeReceipts(testing.allocator, rs);
    for (rs) |r| {
        const b = try write.parseBody(testing.allocator, r.body);
        const got = try s.arena.get(testing.allocator, b.root, null); // authenticates
        testing.allocator.free(got);
        for (rep.frames.items) |*f| {
            if (std.mem.eql(u8, f.owner(), ns) and f.version == r.seq and std.mem.eql(u8, &f.root, &b.root)) {
                out.matched_receipts += 1;
                break;
            }
        }
        for (rep.torn_headers.items) |*t| {
            if (std.mem.eql(u8, t.owner(), ns) and t.version == r.seq and std.mem.eql(u8, &t.root, &b.root) and !try s.arena.has(b.root)) return error.PackCorrupt;
        }
    }
    return out;
}

/// The loose-file part of `arenaFsck`; returns the number of loose blobs.
fn looseFsck(parent: Io.Dir, name: []const u8) !usize {
    var buf: [64]u8 = undefined;
    var arena = try write.Arena.open(testing.allocator, testing.io, parent, try std.fmt.bufPrint(&buf, "{s}/arena", .{name}), .{});
    defer arena.close();
    _ = try arena.removeOrphanTemps();
    const root = try arena.dir.openDir(testing.io, ".", .{ .iterate = true });
    defer root.close(testing.io);
    var it = root.iterate();
    var blobs: usize = 0;
    while (try it.next(testing.io)) |entry| {
        try testing.expectEqual(Io.File.Kind.directory, entry.kind);
        if (std.mem.eql(u8, entry.name, pack.dir_name)) continue;
        try testing.expectEqual(@as(usize, 2), entry.name.len);
        const shard = try root.openDir(testing.io, entry.name, .{ .iterate = true });
        defer shard.close(testing.io);
        var files = shard.iterate();
        while (try files.next(testing.io)) |item| {
            try testing.expectEqual(Io.File.Kind.file, item.kind);
            try testing.expectEqual(@as(usize, 68), item.name.len);
            var hash: Hash = undefined;
            _ = try std.fmt.hexToBytes(&hash, item.name);
            try testing.expectEqualStrings(entry.name, item.name[4..6]);
            const bytes = try arena.get(testing.allocator, hash, null); // authenticates
            testing.allocator.free(bytes);
            blobs += 1;
        }
    }
    return blobs;
}

test "kv crash: case 2 crash between receipt and head is rolled forward at open, at every cut of the commit" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const r = try commitCutMatrix(tmp.dir, "");
    std.debug.print("\nKV-4 case 2: cuts={d} (io visits={d}, step boundaries=6) old={d} new={d} rolled_forward={d}\n", .{ r.cuts, r.visits, r.tally.old, r.tally.new, r.tally.rolled });
}

test "kv crash: RK-03a grouped store_objects cut at every group step on io_uring and sequential paths is old or new" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer active_opts = opts;
    var file_syncs: [2]usize = undefined;
    for ([_]write.garena.uring_sync.Mode{ .uring, .sequential }, 0..) |mode, m| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        active_opts = .{ .at = at, .group_sync = mode };
        const r = try commitCutMatrix(tmp.dir, @tagName(mode));
        // The traced step 3 is one group: every temp write precedes every grouped file sync, every
        // file sync precedes every rename, and every rename precedes the grouped dir syncs.
        var last: [4]?usize = @splat(null);
        var first: [4]?usize = @splat(null);
        for (r.trace.points[0..r.visits], r.trace.wsteps[0..r.visits], 0..) |point, st, i| {
            if (st != .store_objects) continue;
            const phase: ?usize = switch (point) {
                .metadata_write => 0,
                .file_sync => 1,
                .metadata_rename => 2,
                .directory_sync => 3,
                else => null,
            };
            const ph = phase orelse continue;
            if (first[ph] == null) first[ph] = i;
            last[ph] = i;
        }
        for (0..4) |ph| try testing.expect(first[ph] != null);
        for (0..3) |ph| try testing.expect(last[ph].? < first[ph + 1].?);
        var fs: usize = 0;
        for (r.trace.points[0..r.visits], r.trace.wsteps[0..r.visits]) |point, st| {
            if (st == .store_objects and point == .file_sync) fs += 1;
        }
        try testing.expect(fs >= 3); // three new value envelopes plus the changed map nodes
        file_syncs[m] = fs;
        std.debug.print("\nRK-03a cut matrix {s}: cuts={d} io_visits={d} grouped_file_syncs={d} old={d} new={d} rolled_forward={d}\n", .{ @tagName(mode), r.cuts, r.visits, fs, r.tally.old, r.tally.new, r.tally.rolled });
    }
    // Same fault boundaries on both paths: the cut matrix is the same matrix.
    try testing.expectEqual(file_syncs[0], file_syncs[1]);
}

const Interloper = struct {
    s: *Store,
    fn call(ctx: *anyopaque, st: write.Step) void {
        if (st != .publish_head) return;
        const self: *Interloper = @ptrCast(@alignCast(ctx));
        const head = headOf(self.s) catch @panic("head");
        var kbuf: [64]u8 = undefined;
        const hk = read.headKey(&kbuf, ns) catch unreachable;
        _ = self.s.log.cas(hk, head, self.s.empty) catch @panic("cas");
    }
};

test "kv crash: case 3 the head moved under step 5: open reports Corrupt and does not roll forward" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    {
        var s = try openRaw(tmp.dir, "s");
        defer s.close();
        var il: Interloper = .{ .s = &s };
        s.observer = .{ .context = &il, .call = Interloper.call };
        try testing.expectError(error.OutcomeUnknown, s.batch(ns, &next_ops));
        try testing.expect(s.fenced);
        try testing.expectError(error.OutcomeUnknown, recover.recover(&s, ns));
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "s"));
    var s = try openRaw(tmp.dir, "s");
    defer s.close();
    try testing.expectError(error.Corrupt, recover.recover(&s, ns));
    try testing.expectEqualSlices(u8, &s.empty, &(try headOf(&s)).?); // the moved head is left as found
    try testing.expectEqual(@as(u64, 2), try s.log.head(ns));
}

test "kv crash: case 4 a stale guard after a roll-forward is a mismatch on the recovered version" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupPending(tmp.dir, "s");
    var s = try openRecovered(tmp.dir, "s");
    defer s.close();
    const r = try s.cas(ns, "k2", 1, "stale");
    try testing.expectEqual(write.Result{ .mismatch = .{ .index = 0, .current = 2 } }, r);
    try testing.expectEqual(write.Result{ .committed = 3 }, try s.cas(ns, "k2", 2, "fresh"));
    try testing.expectEqual(write.Result{ .committed = 4 }, try s.cas(ns, "k1", 0, "back"));
}

test "kv crash: case 5 outcome unknown fences the handle; the reopen decides old or new" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var name_buf: [32]u8 = undefined;
    var trace: Plan = .{};
    {
        try setupBase(tmp.dir, "trace");
        var s = try openRaw(tmp.dir, "trace");
        defer s.close();
        trace.attach(&s);
        _ = try s.batch(ns, &next_ops);
    }
    var cases: usize = 0;
    var fenced: usize = 0;
    var publish_failures: usize = 0;
    var tally: Tally = .{};
    for (1..trace.visits + 1) |k| {
        const point = trace.points[k - 1];
        const step = trace.wsteps[k - 1].?;
        const action: faultio.Action = if (isSync(point))
            .sync_failure
        else if (step == .publish_head and point == .metadata_write)
            .short_write
        else
            continue;
        if (step == .publish_head) publish_failures += 1;
        cases += 1;
        const name = try std.fmt.bufPrint(&name_buf, "u{d}", .{k});
        var was_fenced = false;
        try setupBase(tmp.dir, name);
        {
            var s = try openRaw(tmp.dir, name);
            defer s.close();
            var plan: Plan = .{ .target = .{ .io = k }, .action = action };
            plan.attach(&s);
            if (s.batch(ns, &next_ops)) |_| return error.FalseSuccess else |err| {
                try testing.expect(plan.fired);
                was_fenced = err == error.OutcomeUnknown;
                try testing.expectEqual(was_fenced, s.fenced);
                if (err == error.OutcomeUnknown) {
                    fenced += 1;
                    // K5: the fenced handle neither writes nor recovers; only a reopen does.
                    try testing.expectError(error.OutcomeUnknown, s.put(ns, "k9", "x"));
                    try testing.expectError(error.OutcomeUnknown, recover.recover(&s, ns));
                }
            }
        }
        const seen = try observeRecovered(tmp.dir, name);
        if (seen == .old) tally.old += 1 else tally.new += 1;
        if (step == .publish_head) try testing.expectEqual(Seen.new, seen);
        if (seen == .new and !was_fenced) {
            std.debug.print("KV-4 case 5: unfenced error then new at visit {d} ({s}, step {s})\n", .{ k, @tagName(point), @tagName(step) });
            return error.UnfencedCommit;
        }
    }
    std.debug.print("\nKV-4 case 5: I/O failures={d} fenced={d} old={d} new={d}\n", .{ cases, fenced, tally.old, tally.new });
    try testing.expect(fenced > 0);
    try testing.expect(publish_failures >= 2); // short write and sync failure at head publication
}

test "kv crash: case 6 torn receipt tail: an unpublished torn commit is cut, a published one is Corrupt, damage before the tail is Corrupt" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // (a) the receipt of v2 is torn and the head never moved: the kernel cuts the tail (RS-08), v1 stands.
    try setupPending(tmp.dir, "a");
    {
        const f = try segmentFile(tmp.dir, "a");
        defer f.close(testing.io);
        try f.setLength(testing.io, (try f.stat(testing.io)).size - 3);
    }
    {
        var s = try openRaw(tmp.dir, "a");
        defer s.close();
        try testing.expectEqual(recover.Report{ .outcome = .consistent, .version = 1 }, try recover.recover(&s, ns));
        try testing.expectEqual(@as(u64, 1), s.log.repairedTails());
        try expectRows(&s, &old_rows, 1);
    }
    try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, "a"));

    // (b) v2 was published, then its receipt was torn: the head names a root no receipt explains.
    try setupBase(tmp.dir, "b");
    {
        var s = try openRaw(tmp.dir, "b");
        defer s.close();
        _ = try s.batch(ns, &next_ops);
    }
    {
        const f = try segmentFile(tmp.dir, "b");
        defer f.close(testing.io);
        try f.setLength(testing.io, (try f.stat(testing.io)).size - 3);
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "b"));

    // (c) a damaged byte in the first of two receipts: no repair, Corrupt.
    try setupBase(tmp.dir, "c");
    {
        var s = try openRaw(tmp.dir, "c");
        defer s.close();
        _ = try s.batch(ns, &next_ops);
    }
    {
        const f = try segmentFile(tmp.dir, "c");
        defer f.close(testing.io);
        var b: [1]u8 = undefined;
        _ = try f.readPositionalAll(testing.io, &b, 40);
        b[0] ^= 0xff;
        try f.writePositionalAll(testing.io, &b, 40);
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "c"));
}

test "kv crash: case 7 log and head disagree, or the head moved without its map: Corrupt, nothing changed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var kbuf: [64]u8 = undefined;
    const hk = try read.headKey(&kbuf, ns);

    // (a) a head and no receipt at all.
    {
        var s = try openRaw(tmp.dir, "a");
        defer s.close();
        _ = try s.log.cas(hk, null, s.empty);
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "a"));

    // (b) a head that is neither the last receipt's root nor its base.
    try setupBase(tmp.dir, "b");
    {
        var s = try openRaw(tmp.dir, "b");
        defer s.close();
        _ = try s.batch(ns, &next_ops);
        _ = try s.log.cas(hk, try headOf(&s), s.empty);
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "b"));

    // (c) a published head whose map root is gone.
    try setupBase(tmp.dir, "c");
    {
        var s = try openRaw(tmp.dir, "c");
        defer s.close();
        const root = (try headOf(&s)).?;
        try testing.expect(try s.arena.has(root));
        try s.arena.dir.deleteFile(testing.io, &blobPath(root));
        try testing.expect(!try s.arena.has(root));
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "c"));

    // (d) a logged commit whose map root is gone: never rolled forward, the head stays at the base.
    try setupPending(tmp.dir, "d");
    var base_d: Hash = undefined;
    {
        var s = try openRaw(tmp.dir, "d");
        defer s.close();
        base_d = (try headOf(&s)).?;
        const rs = try s.log.read(testing.allocator, ns, 2, 1);
        defer write.receipts.freeReceipts(testing.allocator, rs);
        const c = try recover.parseCommit(testing.allocator, rs[0].body);
        defer c.deinit(testing.allocator);
        try s.arena.dir.deleteFile(testing.io, &blobPath(c.root));
        try testing.expectError(error.Corrupt, recover.recover(&s, ns));
        try testing.expectEqualSlices(u8, &base_d, &(try headOf(&s)).?);
    }

    // (e) a logged commit whose value blob is gone: never rolled forward.
    try setupPending(tmp.dir, "e");
    {
        var s = try openRaw(tmp.dir, "e");
        defer s.close();
        const base = (try headOf(&s)).?;
        try s.arena.dir.deleteFile(testing.io, &blobPath(envelopeHash(2, "new-8")));
        try testing.expectError(error.Corrupt, recover.recover(&s, ns));
        try testing.expectEqualSlices(u8, &base, &(try headOf(&s)).?);
    }

    // (f) the last receipt of the namespace is not a kvcommit.
    try setupBase(tmp.dir, "f");
    {
        var s = try openRaw(tmp.dir, "f");
        defer s.close();
        write.receipts.freeReceipt(testing.allocator, try s.log.append(ns, "other", &at, "{}"));
    }
    try testing.expectError(error.Corrupt, openRecovered(tmp.dir, "f"));
}

test "kv crash: case 8 recovery deletes nothing and every committed root stays readable" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    // v2 crashes after its objects (leftovers), then v2 is logged and crashed before publish.
    try crashAt(tmp.dir, "s", .{ .wstep = .append_receipt }, &.{.{ .key = "k5", .value = "lost" }});
    try crashAt(tmp.dir, "s", .{ .wstep = .publish_head }, &next_ops);
    const leftover = envelopeHash(2, "lost");
    const before = try arenaFiles(tmp.dir, "s");
    {
        var s = try openRecovered(tmp.dir, "s");
        defer s.close();
        try testing.expect(try s.arena.has(leftover));
        try testing.expectEqual(@as(u64, 2), try expectSettled(&s));
        // Every receipt's root (v1, v2) still reads back.
        for ([_]u64{ 1, 2 }) |v| {
            const rs = try s.log.read(testing.allocator, ns, v, 1);
            defer write.receipts.freeReceipts(testing.allocator, rs);
            const root = try read.rootFromReceiptBody(testing.allocator, rs[0].body);
            const view = write.View.open(testing.allocator, &s.arena, root, v);
            const page = try view.scan(.{});
            defer page.deinit(testing.allocator);
            try testing.expectEqual(@as(usize, 4), page.rows.len);
        }
    }
    try testing.expectEqual(before, try arenaFiles(tmp.dir, "s"));
}

test "kv crash: case 10 an over-limit batch writes nothing and the store stays consistent" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    const before = try arenaFiles(tmp.dir, "s");
    {
        var s = try openRecovered(tmp.dir, "s");
        defer s.close();
        var ops: [write.max_batch_ops + 1]write.Op = undefined;
        var names: [write.max_batch_ops + 1][4]u8 = undefined;
        for (&ops, &names, 0..) |*op, *nm, i| {
            nm.* = .{ 'b', @intCast('a' + i / 10), @intCast('0' + i % 10), 0 };
            op.* = .{ .key = nm[0..3], .value = "v" };
        }
        try testing.expectError(error.Capacity, s.batch(ns, &ops));
        const long = [_]u8{'x'} ** (codec.max_key_bytes + 1);
        try testing.expectError(error.InvalidKey, s.put(ns, &long, "v"));
        try testing.expectEqual(@as(u64, 1), try s.log.head(ns));
    }
    try testing.expectEqual(before, try arenaFiles(tmp.dir, "s"));
    try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, "s"));
}

// ---- recovery under faults (DATASAFE P2) and crashes inside recovery ---------------------------------

test "kv crash: an I/O failure at every recovery write fails the open; a crash there is finished by the next open" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var name_buf: [32]u8 = undefined;

    var trace: Plan = .{};
    {
        try setupPending(tmp.dir, "trace");
        var s = try openRaw(tmp.dir, "trace");
        defer s.close();
        trace.attach(&s);
        try testing.expectEqual(recover.Outcome.rolled_forward, (try recover.recover(&s, ns)).outcome);
    }
    const n = trace.visits;
    try testing.expect(n > 0);

    var failed: usize = 0;
    var observation_points: usize = 0;
    for (1..n + 1) |k| {
        const action = failureFor(trace.points[k - 1]) orelse {
            observation_points += 1;
            continue;
        };
        const name = try std.fmt.bufPrint(&name_buf, "f{d}", .{k});
        try setupPending(tmp.dir, name);
        {
            var s = try openRaw(tmp.dir, name);
            defer s.close();
            var plan: Plan = .{ .target = .{ .io = k }, .action = action };
            plan.attach(&s);
            if (recover.recover(&s, ns)) |rep| {
                std.debug.print("recovery fault at visit {d} ({s}) returned success {any}\n", .{ k, @tagName(trace.points[k - 1]), rep });
                return error.FalseSuccess;
            } else |_| try testing.expect(plan.fired);
            failed += 1;
            // The handle that failed recovery commits nothing on top of the unresolved commit.
            if (s.put(ns, "k9", "x")) |_| return error.FalseSuccess else |err| try testing.expect(err == error.RecoveryRequired or err == error.OutcomeUnknown);
        }
        try testing.expectEqual(Seen.new, try observeRecovered(tmp.dir, name));
    }

    // SIGKILL at every recovery visit and every recovery step boundary: the next open finishes the roll-forward.
    var crashes: usize = 0;
    var targets: std.ArrayList(Target) = .empty;
    defer targets.deinit(testing.allocator);
    for (std.enums.values(recover.Step)) |st| try targets.append(testing.allocator, .{ .rstep = st });
    for (1..n + 1) |k| try targets.append(testing.allocator, .{ .io = k });
    for (targets.items, 0..) |target, i| {
        const name = try std.fmt.bufPrint(&name_buf, "k{d}", .{i});
        try setupPending(tmp.dir, name);
        try crashAt(tmp.dir, name, target, &.{.{ .key = "k9", .value = "never" }});
        crashes += 1;
        try testing.expectEqual(Seen.new, try observeRecovered(tmp.dir, name));
    }
    std.debug.print("\nKV-4 recovery faults: visits={d} failed_opens={d} observation_points={d} (crash only) crashes={d} all_finished_by_reopen\n", .{ n, failed, observation_points, crashes });
    try testing.expectEqual(n, failed + observation_points);
}

// ---- seeded model test -------------------------------------------------------------------------------

const seed_list = [_]u64{ 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597 };
const ops_per_seed = 24;
const key_count = 8;
const key_names = [key_count][]const u8{ "m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7" };

/// The model: the version that last wrote each key (0 = absent); the value is derived from (version, key).
const Model = struct {
    keys: [key_count]u64 = @splat(0),
    version: u64 = 0,
};

fn valueOf(buf: *[32]u8, version: u64, key: usize) []const u8 {
    return std.fmt.bufPrint(buf, "val-{d}-{d}", .{ version, key }) catch unreachable;
}

fn modelRows(m: Model, bufs: *[key_count][32]u8, out: *[key_count]Row) []const Row {
    for (out, 0..) |*r, i| r.* = .{
        .key = key_names[i],
        .val = if (m.keys[i] == 0) null else valueOf(&bufs[i], m.keys[i], i),
        .version = m.keys[i],
    };
    return out;
}

fn sameAs(s: *Store, m: Model) !bool {
    const v = try s.view(ns);
    if (v.version != m.version) return false;
    for (0..key_count) |i| {
        const got = try v.get(key_names[i]);
        defer if (got) |g| g.deinit(testing.allocator);
        if (m.keys[i] == 0) {
            if (got != null) return false;
        } else {
            const g = got orelse return false;
            var buf: [32]u8 = undefined;
            if (g.key_version != m.keys[i] or !std.mem.eql(u8, g.payload, valueOf(&buf, m.keys[i], i))) return false;
        }
    }
    return true;
}

test "kv crash: seed list of puts, deletes, batches and guarded cas with crashes at random cuts matches the model" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try seededModel("KV-4");
}

/// The seeded model run of KV-4 on the store options in `active_opts`.
fn seededModel(label: []const u8) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var name_buf: [32]u8 = undefined;
    var stats: struct { seeds: usize = 0, ops: usize = 0, crashes: usize = 0, kept_old: usize = 0, took_new: usize = 0, pending: usize = 0, recovery_cuts: usize = 0, mismatches: usize = 0 } = .{};

    for (seed_list) |seed| {
        stats.seeds += 1;
        var prng = std.Random.DefaultPrng.init(seed);
        const rnd = prng.random();
        const name = try std.fmt.bufPrint(&name_buf, "seed{d}", .{seed});
        var m: Model = .{};
        // While the last commit of `m` is logged but not yet published: the published state before it.
        var prior: ?Model = null;
        for (0..ops_per_seed) |_| {
            stats.ops += 1;
            // Build the op list.
            var ops_buf: [5]write.Op = undefined;
            var vbufs: [5][32]u8 = undefined;
            var used = std.StaticBitSet(key_count).initEmpty();
            const nops: usize = if (rnd.uintLessThan(u8, 3) == 0) 1 + rnd.uintLessThan(usize, 5) else 1;
            const next_v = m.version + 1;
            for (0..nops) |j| {
                var ki = rnd.uintLessThan(usize, key_count);
                while (used.isSet(ki)) ki = (ki + 1) % key_count;
                used.set(ki);
                const del = rnd.uintLessThan(u8, 4) == 0;
                const guard: write.Guard = switch (rnd.uintLessThan(u8, 4)) {
                    0 => .{ .version = m.keys[ki] }, // a guard that holds
                    1 => .{ .version = m.keys[ki] + 1 + rnd.uintLessThan(u64, 3) }, // a stale guard
                    else => .none,
                };
                ops_buf[j] = .{ .key = key_names[ki], .value = if (del) null else valueOf(&vbufs[j], next_v, ki), .guard = guard };
            }
            const ops = ops_buf[0..nops];
            var after = m;
            var stale = false;
            for (ops) |op| {
                const ki = for (key_names, 0..) |k, i| {
                    if (std.mem.eql(u8, k, op.key)) break i;
                } else unreachable;
                if (op.guard == .version and op.guard.version != m.keys[ki]) stale = true;
                after.keys[ki] = if (op.value == null) 0 else next_v;
            }
            after.version = next_v;
            if (stale) after = m;

            // Run it in a child, cut (or not) at a random point of recovery + commit.
            const target: Target = switch (rnd.uintLessThan(u8, 4)) {
                0 => .none,
                1 => .{ .wstep = std.enums.values(write.Step)[rnd.uintLessThan(usize, 6)] },
                else => .{ .io = 1 + rnd.uintLessThan(usize, 40) },
            };
            const code = try child(tmp.dir, name, target, ops);
            var s = try openRaw(tmp.dir, name);
            defer s.close();
            switch (code) {
                0 => {
                    try testing.expect(!stale);
                    try testing.expect(try sameAs(&s, after));
                    m = after;
                    prior = null;
                },
                1 => {
                    try testing.expect(stale);
                    stats.mismatches += 1;
                    try testing.expect(try sameAs(&s, m));
                    prior = null;
                },
                killed => {
                    stats.crashes += 1;
                    const pending = (try s.log.head(ns)) != (try s.view(ns)).version;
                    if (prior != null and try sameAs(&s, prior.?)) {
                        // Cut inside the child's recovery: the earlier commit is still logged, unpublished.
                        try testing.expect(pending);
                        try testing.expectEqual(m.version, try s.log.head(ns));
                        stats.recovery_cuts += 1;
                    } else if (try sameAs(&s, m)) {
                        if (pending) {
                            // Logged, not published: the next open must roll it forward.
                            try testing.expect(!stale);
                            try testing.expectEqual(after.version, try s.log.head(ns));
                            stats.pending += 1;
                            prior = m;
                            m = after;
                        } else {
                            stats.kept_old += 1;
                            prior = null;
                        }
                    } else if (try sameAs(&s, after)) {
                        try testing.expect(!pending);
                        stats.took_new += 1;
                        m = after;
                        prior = null;
                    } else {
                        std.debug.print("seed {d}: published state is neither the old nor the new model\n", .{seed});
                        return error.MixedState;
                    }
                },
                else => {
                    std.debug.print("seed {d}: child exit {d}\n", .{ seed, code });
                    return error.ChildFailed;
                },
            }
        }
        // Final open through recovery: exactly the model, then one more commit gets the next version.
        var s = try openRecovered(tmp.dir, name);
        defer s.close();
        try testing.expectEqual(m.version, try expectSettled(&s));
        var bufs: [key_count][32]u8 = undefined;
        var rows: [key_count]Row = undefined;
        try expectRows(&s, modelRows(m, &bufs, &rows), m.version);
        try testing.expectEqual(m.version + 1, try s.put(ns, "m0", "final"));
    }
    std.debug.print("\n{s} seeds={d} ops={d} crashes={d} kept_old={d} took_new={d} rolled_forward_pending={d} recovery_cuts={d} guard_mismatches={d}\n", .{ label, stats.seeds, stats.ops, stats.crashes, stats.kept_old, stats.took_new, stats.pending, stats.recovery_cuts, stats.mismatches });
    try testing.expectEqual(seed_list.len, stats.seeds);
}

// ---- RK-06b: the one-append commit (design note ONE-APPEND section 4.1, M1-M9) ----------

const pack_each: write.Options = .{ .at = at, .pack_objects = true };
const pack_deferred: write.Options = .{ .at = at, .pack_objects = true, .head_sync = .deferred };

fn resetOpts() void {
    active_opts = opts;
    setup_opts = null;
}

/// sha256 over every file path and its bytes under `parent/name` (sorted): "nothing changed" checks.
fn treeDigest(parent: Io.Dir, name: []const u8) ![32]u8 {
    const a = testing.allocator;
    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| a.free(n);
        names.deinit(a);
    }
    const root = try parent.openDir(testing.io, name, .{});
    defer root.close(testing.io);
    try collectFiles(a, root, "", &names);
    std.mem.sort([]u8, names.items, {}, struct {
        fn lt(_: void, x: []u8, y: []u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    for (names.items) |n| {
        if (std.mem.eql(u8, n, "LOCK")) continue;
        h.update(n);
        h.update(&.{0});
        const bytes = try root.readFileAlloc(testing.io, n, a, .unlimited);
        defer a.free(bytes);
        h.update(bytes);
    }
    return h.finalResult();
}

fn collectFiles(a: std.mem.Allocator, root: Io.Dir, prefix: []const u8, out: *std.ArrayList([]u8)) !void {
    const dir = if (prefix.len == 0) try root.openDir(testing.io, ".", .{ .iterate = true }) else try root.openDir(testing.io, prefix, .{ .iterate = true });
    defer dir.close(testing.io);
    var it = dir.iterate();
    while (try it.next(testing.io)) |e| {
        const path = if (prefix.len == 0) try a.dupe(u8, e.name) else try std.fmt.allocPrint(a, "{s}/{s}", .{ prefix, e.name });
        if (e.kind == .directory) {
            defer a.free(path);
            try collectFiles(a, root, path, out);
        } else try out.append(a, path);
    }
}

fn segPath(buf: []u8, name: []const u8, number: u32) ![]const u8 {
    return std.fmt.bufPrint(buf, "{s}/arena/packs/{d:0>6}.pack", .{ name, number });
}

fn readAllFile(parent: Io.Dir, path: []const u8) ![]u8 {
    return parent.readFileAlloc(testing.io, path, testing.allocator, .unlimited);
}

test "kv crash: RK-06b M1+M4 every cut of a pack commit, stage A and stage A+B, first use and roll, is old or new" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    const Case = struct { label: []const u8, setup: ?write.Options, cut: write.Options };
    const cases = [_]Case{
        .{ .label = "pack-each", .setup = null, .cut = pack_each },
        .{ .label = "pack-deferred", .setup = null, .cut = pack_deferred },
        // R1-R4: the cut commit is the first frame of a store written by the file path.
        .{ .label = "first-use-each", .setup = opts, .cut = pack_each },
        .{ .label = "first-use-deferred", .setup = opts, .cut = pack_deferred },
        // R2-R4: a tiny segment bound, so the cut commit rolls a new segment first.
        .{ .label = "roll-each", .setup = null, .cut = .{ .at = at, .pack_objects = true, .pack_segment_bytes = 256 } },
        .{ .label = "roll-deferred", .setup = null, .cut = .{ .at = at, .pack_objects = true, .head_sync = .deferred, .pack_segment_bytes = 256 } },
    };
    for (cases) |c| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        active_opts = c.cut;
        setup_opts = c.setup;
        const r = try commitCutMatrix(tmp.dir, "m");
        var frame_writes: usize = 0;
        var store_syncs: usize = 0;
        var dir_syncs: usize = 0;
        var meta_writes: usize = 0;
        for (r.trace.points[0..r.visits], r.trace.wsteps[0..r.visits]) |point, st| {
            if (st != .store_objects) continue;
            switch (point) {
                .frame_write => frame_writes += 1,
                .file_sync => store_syncs += 1,
                .directory_sync => dir_syncs += 1,
                .metadata_write => meta_writes += 1,
                else => {},
            }
        }
        // Step 3 is one frame write and one frame sync (plus R1/roll steps on first use and roll).
        try testing.expectEqual(@as(usize, 1), frame_writes);
        try testing.expectEqual(@as(usize, 1), store_syncs);
        if (std.mem.startsWith(u8, c.label, "pack-")) {
            try testing.expectEqual(@as(usize, 0), dir_syncs);
            try testing.expectEqual(@as(usize, 0), meta_writes);
        } else try testing.expect(meta_writes == 1 and dir_syncs >= 1);
        std.debug.print("\nRK-06b M1 {s}: cuts={d} io_visits={d} old={d} new={d} rolled_forward={d} mixed_states=0\n", .{ c.label, r.cuts, r.visits, r.tally.old, r.tally.new, r.tally.rolled });
    }
}

/// Base v1 in pack mode, then v2 SIGKILLed after its frame is durable (before the receipt); returns
/// the offset of v2's frame and its length in the last segment.
fn setupDurableFrame(parent: Io.Dir, name: []const u8) !struct { segment: u32, offset: u64, len: u64 } {
    try setupBase(parent, name);
    try crashAt(parent, name, .{ .wstep = .append_receipt }, &next_ops);
    var buf: [64]u8 = undefined;
    const arena_dir = try parent.openDir(testing.io, try std.fmt.bufPrint(&buf, "{s}/arena", .{name}), .{});
    defer arena_dir.close(testing.io);
    var rep = try pack.check(testing.allocator, testing.io, arena_dir);
    defer rep.deinit(testing.allocator);
    const last = rep.frames.items[rep.frames.items.len - 1];
    try testing.expectEqual(@as(u64, 2), last.version);
    const seg = try readAllFile(parent, try segPath(&buf, name, last.segment));
    defer testing.allocator.free(seg);
    return .{ .segment = last.segment, .offset = last.offset, .len = seg.len - last.offset };
}

test "kv crash: RK-06b M2 a frame torn at every 128-byte boundary reopens old, the writer rolls, the torn segment is unchanged" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    active_opts = pack_each;
    var name_buf: [32]u8 = undefined;
    const probe = try setupDurableFrame(tmp.dir, "probe");
    var cuts: usize = 0;
    var zero_filled: usize = 0;
    var cut: u64 = 1;
    while (cut < probe.len) : (cut = if (cut == 1) 128 else cut + 128) {
        for ([_]bool{ false, true }) |zeros| {
            if (zeros and cut % 512 != 0) continue;
            const name = try std.fmt.bufPrint(&name_buf, "t{d}{s}", .{ cut, if (zeros) "z" else "" });
            const f = try setupDurableFrame(tmp.dir, name);
            var pbuf: [64]u8 = undefined;
            const path = try segPath(&pbuf, name, f.segment);
            {
                // C2-C5: the frame's first `cut` bytes reached the file; power loss may keep the length
                // with zeros instead of the rest (zero-filled variant).
                const file = try tmp.dir.openFile(testing.io, path, .{ .mode = .read_write });
                defer file.close(testing.io);
                try file.setLength(testing.io, f.offset + cut);
                if (zeros) try file.setLength(testing.io, f.offset + f.len);
                try file.sync(testing.io);
            }
            const torn = try readAllFile(tmp.dir, path);
            defer testing.allocator.free(torn);
            try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, name));
            // The torn segment is byte-identical; the next frame went into a new segment.
            const after = try readAllFile(tmp.dir, path);
            defer testing.allocator.free(after);
            try testing.expectEqualSlices(u8, torn, after);
            const fsck = try packFsck(tmp.dir, name);
            try testing.expectEqual(@as(usize, 1), fsck.torn_tails);
            try testing.expectEqual(f.segment + 2, fsck.segments);
            cuts += 1;
            if (zeros) zero_filled += 1;
        }
    }
    try testing.expect(cuts >= 4);
    std.debug.print("\nRK-06b M2 torn frame: frame_bytes={d} cuts={d} zero_filled={d} all_old=yes torn_segment_unchanged=yes writer_rolled=yes\n", .{ probe.len, cuts, zero_filled });
}

/// Trace one fault-free v2 commit and return the 1-based visit index of the `nth` visit of `point`
/// during `step`.
fn visitIndex(parent: Io.Dir, name: []const u8, point: faultio.Point, step_: write.Step, nth: usize) !usize {
    try setupBase(parent, name);
    var trace: Plan = .{};
    var s = try openRaw(parent, name);
    defer s.close();
    trace.attach(&s);
    _ = try s.batch(ns, &next_ops);
    var seen: usize = 0;
    for (trace.points[0..trace.visits], trace.wsteps[0..trace.visits], 1..) |p, st, i| {
        if (p == point and st == step_) {
            seen += 1;
            if (seen == nth) return i;
        }
    }
    return error.TestPointNotVisited;
}

test "kv crash: RK-06b M3 sync failure at S1, S2, S3 and ENOSPC or a short write at W1 follow the rc rule, never acknowledged" {
    defer resetOpts();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const Case = struct { label: []const u8, o: write.Options, point: faultio.Point, step: write.Step, action: faultio.Action, fenced: bool, want: ?Seen };
    const deferred_each_sync: write.Options = .{ .at = at, .pack_objects = true, .head_sync = .deferred, .head_sync_bound = 1 };
    const cases = [_]Case{
        .{ .label = "W1 enospc", .o = pack_each, .point = .frame_write, .step = .store_objects, .action = .no_space, .fenced = false, .want = .old },
        .{ .label = "W1 short write", .o = pack_each, .point = .frame_write, .step = .store_objects, .action = .short_write, .fenced = false, .want = .old },
        .{ .label = "S1 sync failure", .o = pack_each, .point = .file_sync, .step = .store_objects, .action = .sync_failure, .fenced = true, .want = .old },
        .{ .label = "S2 sync failure", .o = pack_each, .point = .file_sync, .step = .append_receipt, .action = .sync_failure, .fenced = true, .want = null },
        .{ .label = "S3 sync failure each", .o = pack_each, .point = .metadata_sync, .step = .publish_head, .action = .sync_failure, .fenced = true, .want = .new },
        .{ .label = "S3 sync failure deferred", .o = deferred_each_sync, .point = .metadata_sync, .step = .publish_head, .action = .sync_failure, .fenced = true, .want = .new },
    };
    var name_buf: [32]u8 = undefined;
    for (cases, 0..) |c, ci| {
        active_opts = c.o;
        const k = try visitIndex(tmp.dir, try std.fmt.bufPrint(&name_buf, "trace{d}", .{ci}), c.point, c.step, 1);
        const name = try std.fmt.bufPrint(&name_buf, "case{d}", .{ci});
        try setupBase(tmp.dir, name);
        {
            var s = try openRaw(tmp.dir, name);
            defer s.close();
            var plan: Plan = .{ .target = .{ .io = k }, .action = c.action };
            plan.attach(&s);
            const r = s.batch(ns, &next_ops);
            try testing.expect(plan.fired);
            if (r) |_| return error.TestAcknowledgedAfterFault else |err| {
                try testing.expectEqual(c.fenced, err == error.OutcomeUnknown);
            }
            try testing.expectEqual(c.fenced, s.fenced);
            if (c.fenced) {
                try testing.expectError(error.OutcomeUnknown, s.put(ns, "k9", "x"));
            } else if (c.want == .old) {
                // Not fenced: the next append writes at the acknowledged end again and commits.
                s.arena.fault = .{};
                s.log.fault = .{};
                s.observer = null;
                try testing.expectEqual(write.Result{ .committed = 2 }, try s.batch(ns, &next_ops));
            }
        }
        const fsck = try packFsck(tmp.dir, name);
        var s = try openRecovered(tmp.dir, name);
        const v = try expectSettled(&s);
        s.close();
        const seen: Seen = if (v == 1) .old else .new;
        if (c.want) |w| {
            if (!c.fenced and w == .old) try testing.expectEqual(Seen.new, seen) // the retried commit
            else try testing.expectEqual(w, seen);
        }
        std.debug.print("\nRK-06b M3 {s}: visit={d} fenced={} reopened={s} frames={d} torn_tails={d}\n", .{ c.label, k, c.fenced, @tagName(seen), fsck.frames, fsck.torn_tails });
    }
}

const OpenCrash = struct {
    state: faultio.State = .{},
    fn visit(_: *const anyopaque, point: faultio.Point, _: u64) faultio.Action {
        return if (point == .file_sync) .crash else .proceed;
    }
};

test "kv crash: RK-06b M5 a cut in the writer open settle, a staging segment and an empty segment: the next open finishes" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    active_opts = pack_each;
    // O1: SIGKILL in the settle sync of the active segment.
    try setupBase(tmp.dir, "o1");
    const before = try treeDigest(tmp.dir, "o1");
    {
        const pid = linux.fork();
        try testing.expectEqual(.SUCCESS, std.posix.errno(pid));
        if (pid == 0) {
            var threaded: Io.Threaded = .init_single_threaded;
            var oc: OpenCrash = .{};
            oc.state = .{ .context = &oc, .callback = OpenCrash.visit };
            pack.open_fault = &oc.state;
            _ = Store.open(std.heap.page_allocator, threaded.io(), tmp.dir, "o1", active_opts) catch linux.exit_group(90);
            linux.exit_group(0);
        }
        try testing.expectEqual(killed, try waitExit(pid));
    }
    try testing.expectEqualSlices(u8, &before, &try treeDigest(tmp.dir, "o1"));
    try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, "o1"));
    _ = try packFsck(tmp.dir, "o1");

    // R2: a staging segment (shorter than its header, invalid) is ignored by a read-only open and
    // removed by the writer open; R3/R4: a complete header with no frame is reused.
    try setupBase(tmp.dir, "r2");
    var pbuf: [64]u8 = undefined;
    try tmp.dir.writeFile(testing.io, .{ .sub_path = try segPath(&pbuf, "r2", 1), .data = "RPKS00" });
    {
        var ro = try write.Arena.openReadOnly(testing.allocator, testing.io, tmp.dir, "r2/arena", .{});
        defer ro.close();
        try testing.expect(try ro.has(envelopeHash(1, "old-3")));
    }
    _ = try tmp.dir.statFile(testing.io, try segPath(&pbuf, "r2", 1), .{});
    try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, "r2"));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, try segPath(&pbuf, "r2", 1), .{}));

    try setupBase(tmp.dir, "r3");
    const empty_header = pack.encodeSegmentHeader(1, 2);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = try segPath(&pbuf, "r3", 1), .data = &empty_header });
    try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, "r3"));
    const fsck = try packFsck(tmp.dir, "r3");
    try testing.expectEqual(@as(u32, 2), fsck.segments);
    try testing.expectEqual(@as(usize, 0), fsck.torn_tails);
    std.debug.print("\nRK-06b M5 open: settle_cut_unchanged=yes staging_removed=yes empty_segment_reused=yes\n", .{});
}

test "kv crash: RK-06b M6 stage B: k acknowledged commits with their head records dropped are all present after reopen; lag 257 is Corrupt" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var name_buf: [32]u8 = undefined;
    for ([_]u64{ 1, 2, 255, 256, 257 }) |k| {
        for ([_]bool{ false, true }) |cut_roll_forward| {
            if (cut_roll_forward and k != 2) continue;
            const name = try std.fmt.bufPrint(&name_buf, "lag{d}{s}", .{ k, if (cut_roll_forward) "c" else "" });
            active_opts = pack_each;
            try setupBase(tmp.dir, name);
            var jbuf: [64]u8 = undefined;
            const jpath = try std.fmt.bufPrint(&jbuf, "{s}/log/heads.journal", .{name});
            const synced_end = (try tmp.dir.statFile(testing.io, jpath, .{})).size;
            // The child commits k times with the stage B sync bound out of reach, then dies.
            const lagging: write.Options = .{ .at = at, .pack_objects = true, .head_sync = .deferred, .head_sync_bound = 1000 };
            const pid = linux.fork();
            try testing.expectEqual(.SUCCESS, std.posix.errno(pid));
            if (pid == 0) {
                var threaded: Io.Threaded = .init_single_threaded;
                var s = Store.open(std.heap.page_allocator, threaded.io(), tmp.dir, name, lagging) catch linux.exit_group(90);
                var kb: [16]u8 = undefined;
                for (0..k) |i| _ = s.put(ns, std.fmt.bufPrint(&kb, "lag{d}", .{i}) catch unreachable, "v") catch linux.exit_group(91);
                if (s.log.heads_unsynced != k) linux.exit_group(92);
                faultio.killProcess();
            }
            try testing.expectEqual(killed, try waitExit(pid));
            // Power loss: the unsynced head records are gone.
            {
                const jf = try tmp.dir.openFile(testing.io, jpath, .{ .mode = .read_write });
                defer jf.close(testing.io);
                try testing.expect((try jf.stat(testing.io)).size > synced_end);
                try jf.setLength(testing.io, synced_end);
                try jf.sync(testing.io);
            }
            {
                var s = try openRaw(tmp.dir, name);
                defer s.close();
                try testing.expectEqual(1 + k, try s.log.head(ns));
                if (k == 257) {
                    try testing.expectError(error.Corrupt, s.view(ns));
                    continue;
                }
                try testing.expectEqual(@as(u64, 1), (try s.view(ns)).version);
                try testing.expectError(error.RecoveryRequired, s.put(ns, "k9", "refused"));
            }
            if (cut_roll_forward) {
                try testing.expectEqual(killed, try child(tmp.dir, name, .{ .rstep = .roll_forward }, &next_ops));
            }
            var s = try openRecovered(tmp.dir, name);
            defer s.close();
            try testing.expectEqual(1 + k, try expectSettled(&s));
            const v = try s.view(ns);
            var kb: [16]u8 = undefined;
            for (0..k) |i| {
                const got = (try v.get(std.fmt.bufPrint(&kb, "lag{d}", .{i}) catch unreachable)) orelse return error.TestCommitLost;
                defer got.deinit(testing.allocator);
                try testing.expectEqual(@as(u64, 2 + i), got.key_version);
            }
        }
        if (k == 257) {
            // Rule c: nothing changed by the refused open.
            const name = "lag257";
            const before = try treeDigest(tmp.dir, name);
            try testing.expectError(error.Corrupt, openRecovered(tmp.dir, name));
            try testing.expectEqualSlices(u8, &before, &try treeDigest(tmp.dir, name));
        }
    }
    std.debug.print("\nRK-06b M6 stage B: lags 1,2,255,256 rolled forward (2 also cut in the roll-forward CAS), all acknowledged commits present; lag 257 Corrupt, nothing changed\n", .{});
}

test "kv crash: RK-06b M7 damage in a sealed frame, the last acknowledged frame, a segment header or a missing segment is Corrupt, nothing changed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Every frame in its own segment: v1 sealed in 000000, v2 in 000001, v3 in 000002.
    active_opts = .{ .at = at, .pack_objects = true, .pack_segment_bytes = 256 };
    const Damage = enum { sealed_frame, last_frame, segment_header, middle_segment };
    var name_buf: [32]u8 = undefined;
    for (std.enums.values(Damage)) |d| {
        const name = try std.fmt.bufPrint(&name_buf, "{s}", .{@tagName(d)});
        try setupBase(tmp.dir, name);
        {
            var s = try openRaw(tmp.dir, name);
            defer s.close();
            _ = try s.batch(ns, &next_ops);
            _ = try s.put(ns, "k3", "three-3");
        }
        var pbuf: [64]u8 = undefined;
        switch (d) {
            .sealed_frame, .last_frame => {
                const seg: u32 = if (d == .sealed_frame) 0 else 2;
                const path = try segPath(&pbuf, name, seg);
                const bytes = try readAllFile(tmp.dir, path);
                defer testing.allocator.free(bytes);
                bytes[bytes.len - 40] ^= 0x01; // inside the last blob of the frame
                try tmp.dir.writeFile(testing.io, .{ .sub_path = path, .data = bytes });
            },
            .segment_header => {
                const path = try segPath(&pbuf, name, 1);
                const file = try tmp.dir.openFile(testing.io, path, .{ .mode = .read_write });
                defer file.close(testing.io);
                try file.writePositionalAll(testing.io, "X", 3);
            },
            .middle_segment => try tmp.dir.deleteFile(testing.io, try segPath(&pbuf, name, 1)),
        }
        const before = try treeDigest(tmp.dir, name);
        switch (d) {
            .sealed_frame => {
                // Frames of sealed segments are not hashed at open; the read authenticates.
                var s = try openRecovered(tmp.dir, name);
                defer s.close();
                var corrupt: usize = 0;
                var buf: [64]u8 = undefined;
                const arena_dir = try tmp.dir.openDir(testing.io, try std.fmt.bufPrint(&buf, "{s}/arena", .{name}), .{});
                defer arena_dir.close(testing.io);
                var rep = try pack.check(testing.allocator, testing.io, arena_dir);
                defer rep.deinit(testing.allocator);
                // fsck names the damaged acknowledged frame (its successor segment acknowledges it).
                try testing.expectEqualStrings("acknowledged frame valid (rules 3-4)", rep.failure.?.invariant);
                try testing.expectEqual(@as(u32, 0), rep.failure.?.segment);
                for ([_][]const u8{ "old-0", "old-1", "old-2", "old-3" }) |val| {
                    if (s.arena.get(testing.allocator, envelopeHash(1, val), null)) |got| testing.allocator.free(got) else |err| {
                        try testing.expectEqual(error.Corrupt, err);
                        corrupt += 1;
                    }
                }
                _ = &corrupt;
                var any_corrupt = corrupt > 0;
                if (!any_corrupt) {
                    // The flipped blob is a map node of v1: the v1 tree no longer reads.
                    const v1_root = blk: {
                        const rs = try s.log.read(testing.allocator, ns, 1, 1);
                        defer write.receipts.freeReceipts(testing.allocator, rs);
                        break :blk (try write.parseBody(testing.allocator, rs[0].body)).root;
                    };
                    var tree = write.Tree{ .allocator = testing.allocator, .source = &s.arena, .root = v1_root, .cache = null };
                    var path_buf: [16]u8 = undefined;
                    const path = path_buf[0..codec.pathLen(2)];
                    _ = try codec.encodePath(path, "k3");
                    if (tree.get(path)) |leaf| {
                        _ = leaf;
                    } else |err| {
                        try testing.expectEqual(error.Corrupt, err);
                        any_corrupt = true;
                    }
                }
                try testing.expect(any_corrupt);
            },
            .last_frame => {
                // The last acknowledged frame fails rule 3: the blobs it carried are absent, and the
                // receipt that names them makes recovery refuse.
                try testing.expectError(error.Corrupt, openRecovered(tmp.dir, name));
            },
            .segment_header, .middle_segment => try testing.expectError(error.Corrupt, openRaw(tmp.dir, name)),
        }
        try testing.expectEqualSlices(u8, &before, &try treeDigest(tmp.dir, name));
    }
    std.debug.print("\nRK-06b M7 damage: sealed_frame=Corrupt on read, last_frame=Corrupt at recovery, segment_header=Corrupt at open, middle_segment=Corrupt at open; nothing changed\n", .{});
}

/// The store written by an earlier version (file path, before RK-06b): `RK06BFX1`, file count,
/// then per file `u16 path len, path, u32 size, bytes`. Stored as wrapped hex; sha256 verified on unpack.
const old_store_fixture_hex = @embedFile("rk06b_old_store.hex");
const old_store_fixture_sha256 = "79d0945ddbbd5d0641327b5a64a0a9d4b959bc849e477e6e7da032718c539702";

fn decodeOldStoreFixture(alloc: std.mem.Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var hi: ?u4 = null;
    for (old_store_fixture_hex) |c| {
        if (c == '\n' or c == '\r' or c == ' ') continue;
        const nib = try std.fmt.charToDigit(c, 16);
        if (hi) |h| {
            try out.append(alloc, (@as(u8, h) << 4) | nib);
            hi = null;
        } else {
            hi = @intCast(nib);
        }
    }
    try testing.expect(hi == null);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(out.items, &digest, .{});
    const hex_digest = std.fmt.bytesToHex(digest, .lower);
    try testing.expectEqualStrings(old_store_fixture_sha256, &hex_digest);
    return out.toOwnedSlice(alloc);
}

fn unpackFixture(parent: Io.Dir, name: []const u8) !usize {
    const f = try decodeOldStoreFixture(testing.allocator);
    defer testing.allocator.free(f);
    try testing.expectEqualStrings("RK06BFX1", f[0..8]);
    const count = std.mem.readInt(u32, f[8..12], .little);
    var at_: usize = 12;
    var buf: [256]u8 = undefined;
    for (0..count) |_| {
        const plen = std.mem.readInt(u16, f[at_..][0..2], .little);
        const path = f[at_ + 2 ..][0..plen];
        at_ += 2 + plen;
        const size = std.mem.readInt(u32, f[at_..][0..4], .little);
        at_ += 4;
        const full = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ name, path });
        if (std.fs.path.dirname(full)) |d| try parent.createDirPath(testing.io, d);
        try parent.writeFile(testing.io, .{ .sub_path = full, .data = f[at_..][0..size] });
        at_ += size;
    }
    try testing.expectEqual(f.len, at_);
    return count;
}

const FixtureRow = struct { ns: []const u8, key: []const u8, val: ?[]const u8 };
fn fixtureRows(big: *const [4096]u8) [8]FixtureRow {
    return .{
        .{ .ns = "alpha", .key = "k1", .val = "value one, v5" },  .{ .ns = "alpha", .key = "k2", .val = null },
        .{ .ns = "alpha", .key = "k3", .val = "three" },          .{ .ns = "alpha", .key = "k4", .val = "four" },
        .{ .ns = "alpha", .key = "k5", .val = "five" },           .{ .ns = "alpha", .key = "big", .val = big },
        .{ .ns = "beta", .key = "only", .val = "in beta again" }, .{ .ns = "beta", .key = "never", .val = null },
    };
}

fn expectFixture(s: *Store, extra: bool) !void {
    var big: [4096]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @intCast(i % 253);
    for (fixtureRows(&big)) |r| {
        const v = try s.view(r.ns);
        const got = try v.get(r.key);
        defer if (got) |g| g.deinit(testing.allocator);
        if (r.val) |want| try testing.expectEqualSlices(u8, want, got.?.payload) else try testing.expect(got == null);
    }
    const v = try s.view("alpha");
    try testing.expectEqual(@as(u64, if (extra) 8 else 6), v.version);
}

test "kv crash: RK-06b M8 a store written by the old path opens, reads and fscks; pack commits mix in; file mode again; old files never rewritten" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files = try unpackFixture(tmp.dir, "old");
    var arena_before: std.ArrayList([]u8) = .empty;
    defer {
        for (arena_before.items) |n| testing.allocator.free(n);
        arena_before.deinit(testing.allocator);
    }
    const old_root = try tmp.dir.openDir(testing.io, "old", .{});
    defer old_root.close(testing.io);
    try collectFiles(testing.allocator, old_root, "", &arena_before);
    var snapshots: std.ArrayList([]u8) = .empty;
    defer {
        for (snapshots.items) |b| testing.allocator.free(b);
        snapshots.deinit(testing.allocator);
    }
    for (arena_before.items) |n| try snapshots.append(testing.allocator, try old_root.readFileAlloc(testing.io, n, testing.allocator, .unlimited));

    // The new binary, both write modes: open, read every key, fsck.
    for ([_]write.Options{ opts, pack_each, pack_deferred }) |o| {
        active_opts = o;
        var s = try openRecovered(tmp.dir, "old");
        defer s.close();
        try expectFixture(&s, false);
    }
    active_opts = opts;
    const f0 = try packFsck(tmp.dir, "old");
    try testing.expectEqual(@as(usize, 0), f0.frames);
    // A pack commit makes the store mixed, then file mode again.
    {
        active_opts = pack_deferred;
        var s = try openRecovered(tmp.dir, "old");
        defer s.close();
        _ = try s.put("alpha", "k6", "packed six");
    }
    {
        active_opts = opts;
        var s = try openRecovered(tmp.dir, "old");
        defer s.close();
        try testing.expect(s.arena.packs != null);
        _ = try s.put("alpha", "k7", "loose seven");
        try expectFixture(&s, true);
        const v = try s.view("alpha");
        for ([_][2][]const u8{ .{ "k6", "packed six" }, .{ "k7", "loose seven" } }) |kv| {
            const got = (try v.get(kv[0])).?;
            defer got.deinit(testing.allocator);
            try testing.expectEqualStrings(kv[1], got.payload);
        }
    }
    const f1 = try packFsck(tmp.dir, "old");
    try testing.expectEqual(@as(usize, 1), f1.frames);
    // No fixture file was rewritten: arena files byte-identical, log files only appended to.
    var rewritten: usize = 0;
    for (arena_before.items, snapshots.items) |n, old_bytes| {
        if (std.mem.eql(u8, n, "LOCK") or std.mem.startsWith(u8, n, "log/heads")) continue; // lock file; heads base and journal fold by design
        const now = try old_root.readFileAlloc(testing.io, n, testing.allocator, .unlimited);
        defer testing.allocator.free(now);
        if (std.mem.startsWith(u8, n, "arena/")) {
            if (!std.mem.eql(u8, now, old_bytes)) rewritten += 1;
        } else if (!std.mem.startsWith(u8, now, old_bytes)) rewritten += 1;
    }
    try testing.expectEqual(@as(usize, 0), rewritten);
    std.debug.print("\nRK-06b M8 old store: fixture_files={d} opened=files,pack-each,pack-deferred read=all fsck=green mixed_frames={d} rewritten=0\n", .{ files, f1.frames });
}

test "kv crash: RK-06b M9 the seeded model run in pack mode, stage A and stage A+B, matches the model" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    defer resetOpts();
    active_opts = pack_each;
    try seededModel("RK-06b M9 pack-each");
    active_opts = pack_deferred;
    try seededModel("RK-06b M9 pack-deferred");
}

// ---- the writer open removes the temp files an interrupted put left behind --------------

/// Files in the arena root named exactly `tmp-<16hex>`.
fn tempFiles(parent: Io.Dir, name: []const u8) !usize {
    var buf: [64]u8 = undefined;
    const dir = try parent.openDir(testing.io, try std.fmt.bufPrint(&buf, "{s}/arena", .{name}), .{ .iterate = true });
    defer dir.close(testing.io);
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next(testing.io)) |e| {
        if (e.kind == .file and write.Arena.isOrphanTempName(e.name)) n += 1;
    }
    return n;
}

const planted = [_][]const u8{ "tmp-0123456789abcdef", "tmp-fedcba9876543210", "tmp-00112233aabbccdd" };

fn plantTemps(parent: Io.Dir, name: []const u8) !void {
    var buf: [96]u8 = undefined;
    for (planted) |t| try parent.writeFile(testing.io, .{ .sub_path = try std.fmt.bufPrint(&buf, "{s}/arena/{s}", .{ name, t }), .data = "torn" });
}

/// The given Io, except that after `let` deletes of `tmp-<16hex>` files the next one is refused, or the
/// process is killed in its place. The kernel fault seam has no delete point, so the Io is the only place to cut.
const TempDeletes = struct {
    const Cut = enum { refuse, kill };
    var vtable: Io.VTable = undefined;
    var inner: *const fn (?*anyopaque, Io.Dir, []const u8) Io.Dir.DeleteFileError!void = undefined;
    var cut: Cut = .refuse;
    var let: usize = 0;

    fn wrap(base: Io, what: Cut, let_through: usize) Io {
        inner = base.vtable.dirDeleteFile;
        vtable = base.vtable.*;
        vtable.dirDeleteFile = deleteFile;
        cut = what;
        let = let_through;
        return .{ .userdata = base.userdata, .vtable = &vtable };
    }
    fn deleteFile(userdata: ?*anyopaque, dir: Io.Dir, sub_path: []const u8) Io.Dir.DeleteFileError!void {
        if (write.Arena.isOrphanTempName(sub_path)) {
            if (let == 0) switch (cut) {
                .refuse => return error.AccessDenied,
                .kill => faultio.killProcess(),
            };
            let -= 1;
        }
        return inner(userdata, dir, sub_path);
    }
};

test "kv crash: RUSWEEP temp files of a commit killed at every cut of store_objects are gone after the next open" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var trace: Plan = .{};
    try setupBase(tmp.dir, "trace");
    {
        var s = try openRaw(tmp.dir, "trace");
        defer s.close();
        trace.attach(&s);
        try testing.expectEqual(write.Result{ .committed = 2 }, try s.batch(ns, &next_ops));
    }
    var cuts: usize = 0;
    var with_temps: usize = 0;
    var most: usize = 0;
    for (trace.wsteps[0..trace.visits], trace.points[0..trace.visits], 1..) |st, point, k| {
        if (st != .store_objects) continue;
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "c{d}", .{k});
        try setupBase(tmp.dir, name);
        try crashAt(tmp.dir, name, .{ .io = k }, &next_ops);
        const left = try tempFiles(tmp.dir, name);
        // Between write and rename every blob of the group is still a temp file.
        if (point == .file_sync or point == .metadata_rename) try testing.expect(left > 0);
        cuts += 1;
        if (left > 0) with_temps += 1;
        most = @max(most, left);
        {
            var s = try openRaw(tmp.dir, name);
            defer s.close();
            try testing.expectEqual(@as(usize, 0), try tempFiles(tmp.dir, name));
            try expectRows(&s, &old_rows, 1);
        }
        try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, name));
    }
    try testing.expect(with_temps > 0);
    std.debug.print("\nRUSWEEP store_objects cuts={d} with_temps={d} most_temps={d} left_after_open=0\n", .{ cuts, with_temps, most });
}

test "kv crash: RUSWEEP a temp file whose rename and delete both failed is gone after the next open" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var trace: Plan = .{};
    {
        try setupBase(tmp.dir, "trace");
        var s = try openRaw(tmp.dir, "trace");
        defer s.close();
        trace.attach(&s);
        _ = try s.batch(ns, &next_ops);
    }
    // The two deletes whose error the arena drops: `putGrouped` (failed write), `release` (failed rename).
    const Case = struct { name: []const u8, point: faultio.Point, action: faultio.Action, err: anyerror };
    for ([_]Case{
        .{ .name = "write", .point = .metadata_write, .action = .short_write, .err = error.InputOutput },
        .{ .name = "rename", .point = .metadata_rename, .action = .rename_failure, .err = error.AccessDenied },
    }) |c| {
        const visit = for (trace.points[0..trace.visits], trace.wsteps[0..trace.visits], 1..) |point, st, k| {
            if (st == .store_objects and point == c.point) break k;
        } else return error.TestNoSuchPoint;
        try setupBase(tmp.dir, c.name);
        {
            var s = try Store.open(testing.allocator, TempDeletes.wrap(testing.io, .refuse, 0), tmp.dir, c.name, active_opts);
            defer s.close();
            var plan: Plan = .{ .target = .{ .io = visit }, .action = c.action };
            plan.attach(&s);
            try testing.expectError(c.err, s.batch(ns, &next_ops));
            try testing.expect(plan.fired);
            s.arena.fault = .{};
            s.log.fault = .{};
            s.observer = null;
        }
        try testing.expect(try tempFiles(tmp.dir, c.name) > 0);
        {
            var s = try openRaw(tmp.dir, c.name);
            defer s.close();
            try testing.expectEqual(@as(usize, 0), try tempFiles(tmp.dir, c.name));
            try expectRows(&s, &old_rows, 1);
        }
        try testing.expectEqual(Seen.old, try observeRecovered(tmp.dir, c.name));
    }
}

test "kv crash: RUSWEEP a failed sweep fails the open with its error, and the next open finishes it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    const clean = try treeDigest(tmp.dir, "s/arena");
    try plantTemps(tmp.dir, "s");
    for (0..planted.len) |let| {
        // Each refused open removes at most `let` files before it reports the error.
        const before = try tempFiles(tmp.dir, "s");
        if (before <= let) break;
        try testing.expectError(error.AccessDenied, Store.open(testing.allocator, TempDeletes.wrap(testing.io, .refuse, let), tmp.dir, "s", active_opts));
        try testing.expectEqual(before - let, try tempFiles(tmp.dir, "s"));
    }
    try testing.expect(try tempFiles(tmp.dir, "s") > 0);
    {
        var s = try openRaw(tmp.dir, "s"); // the refused opens released LOCK
        defer s.close();
        try testing.expectEqual(@as(usize, 0), try tempFiles(tmp.dir, "s"));
        try expectRows(&s, &old_rows, 1);
    }
    try testing.expectEqualSlices(u8, &clean, &try treeDigest(tmp.dir, "s/arena"));
}

test "kv crash: RUSWEEP a kill at every delete of the sweep loses nothing and the next open finishes it" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    const clean = try treeDigest(tmp.dir, "s/arena");
    for (0..planted.len) |let| {
        try plantTemps(tmp.dir, "s");
        const pid = linux.fork();
        try testing.expectEqual(.SUCCESS, std.posix.errno(pid));
        if (pid == 0) {
            var threaded: Io.Threaded = .init_single_threaded;
            _ = Store.open(std.heap.page_allocator, TempDeletes.wrap(threaded.io(), .kill, let), tmp.dir, "s", active_opts) catch linux.exit_group(90);
            linux.exit_group(0);
        }
        try testing.expectEqual(killed, try waitExit(pid));
        try testing.expectEqual(planted.len - let, try tempFiles(tmp.dir, "s"));
        {
            var s = try openRaw(tmp.dir, "s");
            defer s.close();
            try testing.expectEqual(@as(usize, 0), try tempFiles(tmp.dir, "s"));
            try expectRows(&s, &old_rows, 1);
        }
        try testing.expectEqualSlices(u8, &clean, &try treeDigest(tmp.dir, "s/arena"));
    }
}

test "kv crash: RUSWEEP an open never deletes the temp files of a live writer" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    // A writer of the store LOCK, stopped between write and rename.
    const h1, const h2 = blk: {
        var s = try openRaw(tmp.dir, "s");
        defer s.close();
        try s.arena.beginGroup();
        const h1 = try s.arena.put("live-1");
        const h2 = try s.arena.put("live-2");
        try testing.expectEqual(@as(usize, 2), try tempFiles(tmp.dir, "s"));
        try testing.expectError(error.LockUnavailable, openRaw(tmp.dir, "s"));
        try testing.expectError(error.LockUnavailable, openRecovered(tmp.dir, "s"));
        try testing.expectEqual(@as(usize, 2), try tempFiles(tmp.dir, "s"));
        try s.arena.commitGroup();
        break :blk .{ h1, h2 };
    };
    // An ABI 1.0 handle does not take LOCK, it holds `owner.lock` (docs/storage.md).
    const dir = try tmp.dir.openDir(testing.io, "s", .{});
    defer dir.close(testing.io);
    try plantTemps(tmp.dir, "s");
    {
        const owner = try journal.acquireOwnerLock(dir, testing.io);
        defer {
            owner.unlock(testing.io);
            owner.close(testing.io);
        }
        try testing.expectError(error.LockUnavailable, openRaw(tmp.dir, "s"));
        try testing.expectEqual(planted.len, try tempFiles(tmp.dir, "s"));
    }
    var s = try openRaw(tmp.dir, "s");
    defer s.close();
    try testing.expectEqual(@as(usize, 0), try tempFiles(tmp.dir, "s"));
    try testing.expect(try s.arena.has(h1) and try s.arena.has(h2)); // renamed blobs stay
    try expectRows(&s, &old_rows, 1);
}

test "kv crash: RUSWEEP the sweep removes only tmp-<16hex> files, never a renamed blob or a similar name" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    const arena_dir = try tmp.dir.openDir(testing.io, "s/arena", .{});
    defer arena_dir.close(testing.io);
    const blob = blobPath(envelopeHash(1, "old-3"));
    // Keep an uppercase hex decoy, but never alias the planted lowercase
    // file on a case-insensitive volume. Planting it would overwrite "keep".
    const decoys = [_][]const u8{ "tmp-x", "tmpfoo", "tmp-1123456789ABCDEF", "tmp-0123456789abcde", "tmp-0123456789abcdef0", "xtmp-0123456789abcde" };
    for (decoys) |d| try arena_dir.writeFile(testing.io, .{ .sub_path = d, .data = "keep" });
    // The exact name, but a directory, and a file of that name inside a shard.
    try arena_dir.createDirPath(testing.io, "tmp-aaaaaaaaaaaaaaaa");
    var buf: [64]u8 = undefined;
    const in_shard = try std.fmt.bufPrint(&buf, "{s}/tmp-0123456789abcdef", .{blob[0..2]});
    try arena_dir.writeFile(testing.io, .{ .sub_path = in_shard, .data = "keep" });
    const before = try treeDigest(tmp.dir, "s/arena");
    try plantTemps(tmp.dir, "s");
    {
        var s = try openRaw(tmp.dir, "s");
        defer s.close();
        try testing.expectEqual(@as(usize, 0), try tempFiles(tmp.dir, "s"));
        try expectRows(&s, &old_rows, 1);
    }
    try testing.expectEqualSlices(u8, &before, &try treeDigest(tmp.dir, "s/arena"));
    _ = try arena_dir.statFile(testing.io, &blob, .{});
    (try arena_dir.openDir(testing.io, "tmp-aaaaaaaaaaaaaaaa", .{})).close(testing.io);
}

test "kv crash: RUSWEEP a read-only open deletes nothing, beside a live writer and on a closed store" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try setupBase(tmp.dir, "s");
    const readOnly = struct {
        fn check(parent: Io.Dir) !void {
            const before = try treeDigest(parent, "s/arena");
            var ro = try write.Arena.openReadOnly(testing.allocator, testing.io, parent, "s/arena", .{});
            defer ro.close();
            const got = try ro.get(testing.allocator, envelopeHash(1, "old-3"), null);
            testing.allocator.free(got);
            try testing.expectEqualSlices(u8, &before, &try treeDigest(parent, "s/arena"));
        }
    }.check;
    {
        var s = try openRaw(tmp.dir, "s");
        defer s.close();
        try s.arena.beginGroup();
        const h = try s.arena.put("live");
        try readOnly(tmp.dir);
        try testing.expectEqual(@as(usize, 1), try tempFiles(tmp.dir, "s"));
        try s.arena.commitGroup();
        try testing.expect(try s.arena.has(h));
    }
    try plantTemps(tmp.dir, "s");
    try readOnly(tmp.dir);
    try testing.expectEqual(planted.len, try tempFiles(tmp.dir, "s"));
}
