//! ABI 1.8 rebind (docs/c-interface.md).
//! Storage-level proof on `grove_rebind.zig` with the durable log (`Format2`): the write order
//! W1..W4, a kill after every write step, a failure of every syscall, the refusals and PLAN.
//! "Opens under node N" here is the writer admission `Log.open` with the identity
//! (`store_id`, N). The C ABI side (`rural_rebind`, `open_v1` codes 0/11, snapshot, fsck, the
//! error codes) is proven by the tests named "ABI 1.8 rebind: C ABI ..." in src/grove_abi.zig;
//! both run in step `test-abi18`.
const std = @import("std");
const f = @import("grove_format.zig");
const receipts = @import("receipt_log.zig");
const faultio = @import("grove_fault_io.zig");
const rebind = @import("grove_rebind.zig");
const R = rebind.Rebind(f);
const Log = receipts.Format2(f);
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;

const store_id: [16]u8 = @splat(7);
const owner: f.Format = .{ .store_id = store_id, .node = "own" };
const at = "2026-12-05T00:00:00Z";
const staging = receipts.follower_mark_path[0 .. receipts.follower_mark_path.len - "/imported".len] ++ "/" ++ rebind.temp_dir;

fn writeFile(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

/// A closed copy of an owner store: local node "own" with an empty log (the owner never wrote
/// it), log "a" with three records, an arena object file, and the LOCK an opened store has.
fn fixture(dir: Io.Dir) !void {
    const marker = try f.encodeFormat(a, owner);
    defer a.free(marker);
    try writeFile(dir, "FORMAT", marker);
    try writeFile(dir, "LOCK", "");
    try dir.createDirPath(io, "arena/ab");
    try writeFile(dir, "arena/ab/object", "blob bytes");
    try dir.createDirPath(io, "log/own");
    try writeFile(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const commit = try f.encodeCommitSlot(a, .{ .store_id = store_id, .node = "own", .generation = 1, .head = .{}, .index = .{} });
    defer a.free(commit);
    try writeFile(dir, "log/own/COMMIT.A", commit);
    var log = try Log.open(a, io, dir, owner, .{});
    defer log.close();
    for (0..3) |_| receipts.freeReceipt(a, try log.append("a", "t", at, "{}"));
}

/// `n` chained records of node `node`, as the owner ships them.
fn chain(node: []const u8, out: []receipts.Receipt) !void {
    var prev = receipts.genesis;
    for (out, 0..) |*r, i| {
        r.* = .{ .seq = i + 1, .prev = prev, .hash = try receipts.v1.chainHash(a, node, i + 1, prev, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
        prev = r.hash;
    }
}

fn exists(dir: Io.Dir, path: []const u8) !bool {
    _ = dir.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

/// Names, kinds and bytes of a whole directory tree (XOR of per-entry hashes: order-free).
fn digest(dir: Io.Dir, sub: []const u8) ![32]u8 {
    const scan = try dir.openDir(io, sub, .{ .iterate = true });
    defer scan.close(io);
    var result: [32]u8 = @splat(0);
    var it = scan.iterate();
    while (try it.next(io)) |entry| {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(entry.name);
        if (entry.kind == .directory) {
            hasher.update("directory");
            hasher.update(&try digest(scan, entry.name));
        } else {
            const file = try scan.openFile(io, entry.name, .{});
            defer file.close(io);
            hasher.update("file");
            var offset: u64 = 0;
            var bytes: [4096]u8 = undefined;
            while (true) {
                const count = try file.readPositionalAll(io, &bytes, offset);
                hasher.update(bytes[0..count]);
                offset += count;
                if (count < bytes.len) break;
            }
        }
        const hash = hasher.finalResult();
        for (&result, hash) |*x, y| x.* ^= y;
    }
    return result;
}

/// Everything a rebind must leave as it was: both copied logs, the heads file and the arena.
const Records = struct {
    own: [32]u8,
    log_a: [32]u8,
    arena: [32]u8,
    heads: [40]u8,
    fn of(dir: Io.Dir) !Records {
        var heads: [40]u8 = undefined;
        try t.expectEqual(@as(usize, 40), (try dir.readFile(io, "log/heads.bin", &heads)).len);
        return .{ .own = try digest(dir, "log/own"), .log_a = try digest(dir, "log/a"), .arena = try digest(dir, "arena"), .heads = heads };
    }
    fn expectEqual(self: Records, dir: Io.Dir) !void {
        const now = try of(dir);
        try t.expectEqualSlices(u8, &self.own, &now.own);
        try t.expectEqualSlices(u8, &self.log_a, &now.log_a);
        try t.expectEqualSlices(u8, &self.arena, &now.arena);
        try t.expectEqualSlices(u8, &self.heads, &now.heads);
    }
};

fn formatOf(dir: Io.Dir) !f.Format {
    var buffer: [512]u8 = undefined;
    return f.decodeFormat(a, try dir.readFile(io, "FORMAT", &buffer));
}

/// True when the store admits a writer under (`store_id`, node); false on an identity refusal.
fn opensAs(dir: Io.Dir, node: []const u8) !bool {
    var log = Log.open(a, io, dir, .{ .store_id = store_id, .node = node }, .{}) catch |err| switch (err) {
        error.IdentityMismatch => return false,
        else => return err,
    };
    defer log.close();
    try t.expectEqual(@as(u64, 3), try log.head("a"));
    return true;
}

/// The identity the store has: exactly one of "own" (false) and "f1" (true).
fn isNew(dir: Io.Dir) !bool {
    const old_ok = try opensAs(dir, "own");
    const new_ok = try opensAs(dir, "f1");
    try t.expect(old_ok != new_ok);
    const marker = try formatOf(dir);
    defer marker.deinit(a);
    try t.expectEqualSlices(u8, &store_id, &marker.store_id);
    try t.expectEqualStrings(if (new_ok) "f1" else "own", marker.node);
    return new_ok;
}

/// The state every completed rebind to "f1" has.
fn expectRebound(dir: Io.Dir, before: Records) !void {
    try t.expect(try isNew(dir));
    try before.expectEqual(dir);
    try t.expect(!try exists(dir, "FORMAT.next"));
    try t.expect(!try exists(dir, staging));
    try t.expect(try receipts.followerMarked(io, dir, "own"));
    try t.expect(try receipts.followerMarked(io, dir, "a"));
    try t.expect(!try receipts.followerMarked(io, dir, "f1"));
    var names: usize = 0;
    const imported = try dir.openDir(io, receipts.follower_mark_path, .{ .iterate = true });
    defer imported.close(io);
    var it = imported.iterate();
    while (try it.next(io)) |entry| {
        try t.expect(entry.kind == .file);
        names += 1;
    }
    try t.expectEqual(@as(usize, 2), names);
    var log = try Log.open(a, io, dir, .{ .store_id = store_id, .node = "f1" }, .{});
    defer log.close();
    try t.expectEqual(@as(u64, 0), try log.head("f1"));
    try t.expectError(error.FollowerNode, log.append("own", "t", at, "{}"));
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try before.expectEqual(dir);
    receipts.freeReceipt(a, try log.append("f1", "t", at, "{}"));
    try t.expectEqual(@as(u64, 1), try log.head("f1"));
}

fn run(dir: Io.Dir, node: []const u8, flags: u32, options: R.Options) !void {
    const report = try R.run(a, io, dir, node, flags, options);
    report.deinit(a);
}

test "ABI 1.8 rebind: R-5: rebind marks every copied log including the owner's empty log; log_import of the owner's tail then succeeds" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const before = try Records.of(tmp.dir);
    {
        const report = try R.run(a, io, tmp.dir, "f1", 0, .{});
        defer report.deinit(a);
        try t.expectEqualStrings("own", report.old_node);
        try t.expectEqualStrings("f1", report.new_node);
        try t.expectEqualSlices(u8, &store_id, &report.store_id);
        try t.expect(!report.plan);
        try t.expectEqual(@as(usize, 2), report.marked_nodes.len);
        try t.expectEqualStrings("a", report.marked_nodes[0]);
        try t.expectEqualStrings("own", report.marked_nodes[1]);
        const json = try report.json(a);
        defer a.free(json);
        try t.expectEqualStrings("{\"old_node\":\"own\",\"new_node\":\"f1\",\"store_id\":\"07070707070707070707070707070707\",\"marked_nodes\":[\"a\",\"own\"],\"plan\":false}", json);
    }
    // W1: the new node's log exists with the bootstrap slot before the first open.
    const slot = try f.encodeCommitSlot(a, .{ .store_id = store_id, .node = "f1", .generation = 1, .head = .{}, .index = .{} });
    defer a.free(slot);
    var buffer: [512]u8 = undefined;
    try t.expectEqualSlices(u8, slot, try tmp.dir.readFile(io, "log/f1/COMMIT.A", &buffer));
    // The marks are empty regular files (G5).
    for ([_][]const u8{ receipts.follower_mark_path ++ "/own", receipts.follower_mark_path ++ "/a" }) |path| {
        const stat = try tmp.dir.statFile(io, path, .{ .follow_symlinks = false });
        try t.expect(stat.kind == .file and stat.size == 0);
    }
    try expectRebound(tmp.dir, before);
    // The follower pulls the owner's tail on the copied log, and on the owner's own log.
    var rs: [4]receipts.Receipt = undefined;
    try chain("a", &rs);
    var own: [1]receipts.Receipt = undefined;
    try chain("own", &own);
    var log = try Log.open(a, io, tmp.dir, .{ .store_id = store_id, .node = "f1" }, .{});
    defer log.close();
    try t.expectEqual(@as(u64, 4), try log.importSegment("a", rs[3..]));
    try t.expectEqual(@as(u64, 1), try log.importSegment("own", &own));
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try t.expectError(error.FollowerNode, log.append("own", "t", at, "{}"));
}

test "ABI 1.8 rebind: R-5: records appended under two rebound nodes with equal kind, at and body have different hashes" {
    var hashes: [2]receipts.Hash = undefined;
    for ([_][]const u8{ "f1", "f2" }, &hashes) |node, *hash| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        // Two byte-equal copies of one owner store (the fixture is deterministic).
        try fixture(tmp.dir);
        try run(tmp.dir, node, 0, .{});
        const marker = try formatOf(tmp.dir);
        defer marker.deinit(a);
        try t.expectEqualSlices(u8, &store_id, &marker.store_id);
        var log = try Log.open(a, io, tmp.dir, .{ .store_id = store_id, .node = node }, .{});
        defer log.close();
        // Neither copy can fork the copied log.
        try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
        const r = try log.append(node, "t", at, "{}");
        defer receipts.freeReceipt(a, r);
        try t.expectEqual(@as(u64, 1), r.seq);
        try t.expectEqualSlices(u8, &receipts.genesis, &r.prev);
        hash.* = r.hash;
    }
    try t.expect(!std.mem.eql(u8, &hashes[0], &hashes[1]));
}

test "ABI 1.8 rebind: R-5: rebind refuses same node, a marked or non-empty target node, held LOCK, recovery history, bad flags; PLAN writes nothing" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const before = try digest(tmp.dir, ".");
    for ([_]u32{ 0, rebind.flag_plan }) |flags| {
        // 3: a flag bit other than PLAN, an empty or invalid node id.
        try t.expectError(error.InvalidFlags, run(tmp.dir, "f1", flags | 2, .{}));
        try t.expectError(error.InvalidFlags, run(tmp.dir, "f1", flags | 0x8000_0000, .{}));
        try t.expectError(error.InvalidNode, run(tmp.dir, "", flags, .{}));
        try t.expectError(error.InvalidNode, run(tmp.dir, "f 1", flags, .{}));
        try t.expectError(error.InvalidNode, run(tmp.dir, "x" ** 33, flags, .{}));
        // 11: the current node; B7: a node that already holds a copied log.
        try t.expectError(error.WrongLocalNode, run(tmp.dir, "own", flags, .{}));
        try t.expectError(error.FollowerNode, run(tmp.dir, "a", flags, .{}));
        // 8: LOCK held by an open owner.
        {
            const held = try tmp.dir.openFile(io, "LOCK", .{ .mode = .read_write, .lock = .exclusive, .lock_nonblocking = true });
            defer {
                held.unlock(io);
                held.close(io);
            }
            try t.expectError(error.LockUnavailable, run(tmp.dir, "f1", flags, .{}));
        }
        try t.expectEqualSlices(u8, &before, &(try digest(tmp.dir, ".")));
    }
    // B7: a marked target (the mark alone, no log).
    try tmp.dir.createDirPath(io, receipts.follower_mark_path);
    try writeFile(tmp.dir, receipts.follower_mark_path ++ "/f1", "");
    try t.expectError(error.FollowerNode, run(tmp.dir, "f1", 0, .{}));
    try t.expectError(error.FollowerNode, run(tmp.dir, "f1", rebind.flag_plan, .{}));
    try tmp.dir.deleteTree(io, ".embedder");
    // B7: an existing log/<new>/ that is not exactly the W1 bootstrap.
    const slot = try f.encodeCommitSlot(a, .{ .store_id = store_id, .node = "f1", .generation = 1, .head = .{}, .index = .{} });
    defer a.free(slot);
    try tmp.dir.createDirPath(io, "log/f1");
    try writeFile(tmp.dir, "log/f1/COMMIT.A", slot);
    try writeFile(tmp.dir, "log/f1/seg-00000001.log", "");
    try t.expectError(error.FollowerNode, run(tmp.dir, "f1", 0, .{}));
    try tmp.dir.deleteTree(io, "log/f1");
    // B6 (2): any recovery history refuses; an empty recovery/ is no history.
    try tmp.dir.createDir(io, "recovery", .default_dir);
    try run(tmp.dir, "f1", rebind.flag_plan, .{});
    try writeFile(tmp.dir, "recovery/plan.intent", "history bound to (store_id, own)");
    const with_history = try digest(tmp.dir, ".");
    try t.expectError(error.Immutable, run(tmp.dir, "f1", 0, .{}));
    try t.expectError(error.Immutable, run(tmp.dir, "f1", rebind.flag_plan, .{}));
    try t.expectEqualSlices(u8, &with_history, &(try digest(tmp.dir, ".")));
    try tmp.dir.deleteTree(io, "recovery");
    try t.expectEqualSlices(u8, &before, &(try digest(tmp.dir, ".")));
    // 1: not a store. 10: FORMAT corrupt.
    {
        var empty = t.tmpDir(.{ .iterate = true });
        defer empty.cleanup();
        try t.expectError(error.NotFound, run(empty.dir, "f1", 0, .{}));
        try t.expectError(error.NotFound, run(empty.dir, "f1", rebind.flag_plan, .{}));
        var it = empty.dir.iterate();
        try t.expect(try it.next(io) == null);
        try fixture(empty.dir);
        try writeFile(empty.dir, "FORMAT", "not a format envelope");
        try t.expectError(error.Corrupt, run(empty.dir, "f1", 0, .{}));
        try t.expect(!try exists(empty.dir, ".embedder"));
    }
    // PLAN: the full report, and not one byte or name changes.
    {
        const report = try R.run(a, io, tmp.dir, "f1", rebind.flag_plan, .{});
        defer report.deinit(a);
        try t.expect(report.plan);
        try t.expectEqualStrings("own", report.old_node);
        try t.expectEqualStrings("f1", report.new_node);
        try t.expectEqual(@as(usize, 2), report.marked_nodes.len);
    }
    try t.expectEqualSlices(u8, &before, &(try digest(tmp.dir, ".")));
    try t.expect(!try isNew(tmp.dir));
    // PLAN on a copy without LOCK (a plain directory copy) creates no LOCK either.
    try tmp.dir.deleteFile(io, "LOCK");
    const lockless = try digest(tmp.dir, ".");
    try run(tmp.dir, "f1", rebind.flag_plan, .{});
    try t.expectEqualSlices(u8, &lockless, &(try digest(tmp.dir, ".")));
    // The real call takes (creates) the fence and completes.
    const records = try Records.of(tmp.dir);
    try run(tmp.dir, "f1", 0, .{});
    try t.expect(try exists(tmp.dir, "LOCK"));
    try expectRebound(tmp.dir, records);
    // Rebinding back onto the owner's node is refused: that log is a follower log now.
    try t.expectError(error.FollowerNode, run(tmp.dir, "own", 0, .{}));
    try t.expectError(error.WrongLocalNode, run(tmp.dir, "f1", 0, .{}));
}

test "ABI 1.8 rebind: R-5: fault cut at every write of rebind (W1..W4) leaves a store that opens under exactly one identity, and a rerun completes" {
    var cut: usize = 0;
    var old_states: usize = 0;
    var new_states: usize = 0;
    var completed = false;
    var saw = struct { staging: bool = false, slot: bool = false, mark_temp: bool = false, marked_old: bool = false, intent: bool = false, torn_intent: bool = false }{};
    while (!completed) : (cut += 1) {
        try t.expect(cut < 64);
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try fixture(tmp.dir);
        const before = try Records.of(tmp.dir);
        var cuts: rebind.Cuts = .{ .cut = cut };
        // The call is abandoned at the cut as a killed process leaves it: nothing is cleaned up.
        if (R.run(a, io, tmp.dir, "f1", 0, .{ .cuts = &cuts })) |report| {
            report.deinit(a);
            completed = true;
        } else |err| try t.expectEqual(error.RebindInterrupted, err);
        // Wholly the old or wholly the new identity, never both, never none; every record,
        // head and blob equal to before.
        const new = try isNew(tmp.dir);
        try before.expectEqual(tmp.dir);
        // log/f1/ is absent or complete: no cut leaves a node directory without its slot.
        if (try exists(tmp.dir, "log/f1")) {
            try t.expect(try exists(tmp.dir, "log/f1/COMMIT.A"));
            saw.slot = true;
        }
        if (new) {
            new_states += 1;
            // The switch never precedes W1 and W2.
            try t.expect(try exists(tmp.dir, "log/f1/COMMIT.A"));
            try t.expect(try receipts.followerMarked(io, tmp.dir, "own") and try receipts.followerMarked(io, tmp.dir, "a"));
            try t.expect(!try exists(tmp.dir, "FORMAT.next"));
            // A rerun on the switched store has nothing to do (11).
            try t.expectError(error.WrongLocalNode, run(tmp.dir, "f1", 0, .{}));
        } else {
            // The identity never goes back: once a cut point is past the switch, all later ones are.
            try t.expectEqual(@as(usize, 0), new_states);
            old_states += 1;
            saw.staging = saw.staging or try exists(tmp.dir, staging);
            saw.mark_temp = saw.mark_temp or try exists(tmp.dir, receipts.follower_mark_path ++ "/a.tmp");
            if (try exists(tmp.dir, "FORMAT.next")) {
                saw.intent = true;
                if ((try tmp.dir.statFile(io, "FORMAT.next", .{})).size == 0) saw.torn_intent = true;
            }
            if (try receipts.followerMarked(io, tmp.dir, "own")) {
                // From W2 on the old identity still opens but can no longer append on its copied logs.
                saw.marked_old = true;
                var log = try Log.open(a, io, tmp.dir, owner, .{});
                defer log.close();
                try t.expectError(error.FollowerNode, log.append("own", "t", at, "{}"));
            }
            // PLAN on the interrupted store still writes nothing; the rerun completes.
            const interrupted = try digest(tmp.dir, ".");
            try run(tmp.dir, "f1", rebind.flag_plan, .{});
            try t.expectEqualSlices(u8, &interrupted, &(try digest(tmp.dir, ".")));
            try run(tmp.dir, "f1", 0, .{});
        }
        try expectRebound(tmp.dir, before);
    }
    // Every intermediate state of the write order was really cut into.
    try t.expect(saw.staging and saw.slot and saw.mark_temp and saw.marked_old and saw.intent and saw.torn_intent);
    // 17 cut points: 15 before the FORMAT rename (old identity), 2 after it; plus the uncut run.
    try t.expectEqual(@as(usize, 18), cut);
    try t.expectEqual(@as(usize, 15), old_states);
    try t.expectEqual(@as(usize, 3), new_states);
    std.debug.print("ABI 1.8 rebind crash order: crash_steps={d} old_identity={d} new_identity={d}\n", .{ cut - 1, old_states, new_states - 1 });
}

/// Fails the `target`-th fault point of one rebind with the failure a real syscall reports.
const Fail = struct {
    target: usize,
    torn: bool,
    visits: usize = 0,
    fired: ?f.FaultPoint = null,
    fn failure(self: *const Fail, point: f.FaultPoint) f.FaultAction {
        return switch (point) {
            .parent_create => .no_space,
            .metadata_write, .intent_write => if (self.torn) .short_write else .no_space,
            .metadata_sync, .directory_sync, .publication_sync, .parent_sync, .intent_sync, .intent_directory_sync => .sync_failure,
            .metadata_rename => .rename_failure,
            else => unreachable,
        };
    }
    fn visit(ctx: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
        const self: *Fail = @ptrCast(@alignCast(ctx));
        defer self.visits += 1;
        if (self.visits != self.target) return .proceed;
        self.fired = point;
        return self.failure(point);
    }
};

test "ABI 1.8 rebind: IO error: a failure of every syscall of rebind returns an error and no report, leaves one whole identity and every record, and a rerun completes" {
    var steps: usize = 0;
    var switched: usize = 0;
    var torn_writes: usize = 0;
    for ([_]bool{ false, true }) |torn| {
        var target: usize = 0;
        while (true) : (target += 1) {
            try t.expect(target < 64);
            var tmp = t.tmpDir(.{ .iterate = true });
            defer tmp.cleanup();
            try fixture(tmp.dir);
            const before = try Records.of(tmp.dir);
            var fail: Fail = .{ .target = target, .torn = torn };
            var hook: f.FaultHook = .{ .context = &fail, .visit = Fail.visit };
            var state: faultio.State = .{};
            state.attach(f, &hook);
            const outcome = R.run(a, io, tmp.dir, "f1", 0, .{ .fault = faultio.link(&state) });
            const point = fail.fired orelse {
                // Past the last fault point: the unfailed call.
                const report = try outcome;
                report.deinit(a);
                try expectRebound(tmp.dir, before);
                if (!torn) steps = target;
                break;
            };
            // Never OK, and no report.
            if (outcome) |report| {
                report.deinit(a);
                return error.TestUnexpectedResult;
            } else |err| try t.expect(err == error.NoSpaceLeft or err == error.InputOutput or err == error.AccessDenied);
            if (torn and point != .metadata_write and point != .intent_write) continue;
            if (torn) torn_writes += 1;
            const new = try isNew(tmp.dir);
            try before.expectEqual(tmp.dir);
            // An I/O error leaves no staging directory and never a slotless node directory.
            try t.expect(!try exists(tmp.dir, staging));
            if (try exists(tmp.dir, "log/f1")) try t.expect(try exists(tmp.dir, "log/f1/COMMIT.A"));
            if (new) {
                // Only the directory fsync after the FORMAT rename can fail past the switch: the
                // call reports the failure, the store has the new identity whole (the next open
                // makes the name durable, H-01), and a rerun has nothing to do.
                switched += 1;
                try t.expectEqual(f.FaultPoint.publication_sync, point);
                try t.expectEqual(fail.visits - 1, target);
                try t.expectError(error.WrongLocalNode, run(tmp.dir, "f1", 0, .{}));
            } else try run(tmp.dir, "f1", 0, .{});
            try expectRebound(tmp.dir, before);
        }
    }
    try t.expect(steps >= 20);
    try t.expectEqual(@as(usize, 1), switched);
    try t.expectEqual(@as(usize, 2), torn_writes);
    std.debug.print("ABI 1.8 rebind IO errors: fault_points={d} torn_writes={d} switched_after_rename={d}\n", .{ steps, torn_writes, switched });
}

test "ABI 1.8 rebind: a staging directory, a mark temp and a FORMAT.next left by a killed rebind to another node are replaced, and the abandoned node becomes a follower log" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const before = try Records.of(tmp.dir);
    // A rebind to "f9" killed right before the switch: log/f9 bootstrap, marks, FORMAT.next(f9).
    var total: usize = 0;
    {
        var cuts: rebind.Cuts = .{};
        try run(tmp.dir, "f9", rebind.flag_plan, .{ .cuts = &cuts });
        try t.expectEqual(@as(usize, 0), cuts.step);
        var probe = t.tmpDir(.{ .iterate = true });
        defer probe.cleanup();
        try fixture(probe.dir);
        try run(probe.dir, "f9", 0, .{ .cuts = &cuts });
        total = cuts.step;
    }
    var cuts: rebind.Cuts = .{ .cut = total - 3 };
    try t.expectError(error.RebindInterrupted, run(tmp.dir, "f9", 0, .{ .cuts = &cuts }));
    try t.expect(try exists(tmp.dir, "FORMAT.next") and try exists(tmp.dir, "log/f9/COMMIT.A"));
    // Plus the leftovers of an earlier kill inside W1 and W2.
    try tmp.dir.createDirPath(io, staging);
    try writeFile(tmp.dir, staging ++ "/COMMIT.A", "torn");
    try writeFile(tmp.dir, receipts.follower_mark_path ++ "/f9.tmp", "");
    try t.expect(!try isNew(tmp.dir));
    try run(tmp.dir, "f1", 0, .{});
    try expectRebound2(tmp.dir, before);
}

/// As `expectRebound`, for the store that also holds the abandoned bootstrap log "f9".
fn expectRebound2(dir: Io.Dir, before: Records) !void {
    try t.expect(try isNew(dir));
    try before.expectEqual(dir);
    try t.expect(!try exists(dir, "FORMAT.next"));
    try t.expect(!try exists(dir, staging));
    try t.expect(!try exists(dir, receipts.follower_mark_path ++ "/f9.tmp"));
    for ([_][]const u8{ "own", "a", "f9" }) |node| try t.expect(try receipts.followerMarked(io, dir, node));
    var log = try Log.open(a, io, dir, .{ .store_id = store_id, .node = "f1" }, .{});
    defer log.close();
    try t.expectError(error.FollowerNode, log.append("f9", "t", at, "{}"));
    receipts.freeReceipt(a, try log.append("f1", "t", at, "{}"));
}
