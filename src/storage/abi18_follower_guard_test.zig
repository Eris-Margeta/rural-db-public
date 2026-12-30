//! ABI 1.8 follower guard (docs/c-interface.md).
//! Storage-level proof on the durable log (`Format2`): the mark `.embedder/.rural/imported/<N>`
//! is durable before the import's first persistent write, an append on a marked node is refused
//! and writes nothing, nothing unmarks, and every I/O error on the mark fails the import.
//! The C ABI side (code 11, `last_error`, snapshot, upgrade_copy, fsck) is proven by the tests
//! named "ABI 1.8 follower guard: C ABI ..." in src/grove_abi.zig; both run in step `test-abi18`.
const std = @import("std");
const f = @import("grove_format.zig");
const receipts = @import("receipt_log.zig");
const Log = receipts.Format2(f);
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;

const identity: f.Format = .{ .store_id = @splat(1), .node = "local" };
const at = "2026-12-05T00:00:00Z";
const mark_a = receipts.follower_mark_path ++ "/a";

fn writeFile(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

/// A minimal format-2 store whose local node is "local" (generation 1, no record).
fn fixture(dir: Io.Dir) !void {
    const marker = try f.encodeFormat(a, identity);
    defer a.free(marker);
    try writeFile(dir, "FORMAT", marker);
    try dir.createDirPath(io, "log/local");
    try writeFile(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const commit = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
    defer a.free(commit);
    try writeFile(dir, "log/local/COMMIT.A", commit);
}

/// `n` chained records of node `node`, as an owner store would ship them.
fn chain(node: []const u8, out: []receipts.Receipt) !void {
    var prev = receipts.genesis;
    for (out, 0..) |*r, i| {
        r.* = .{ .seq = i + 1, .prev = prev, .hash = try receipts.v1.chainHash(a, node, i + 1, prev, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
        prev = r.hash;
    }
}

fn append(log: *Log, node: []const u8) !void {
    const r = try log.append(node, "t", at, "{}");
    receipts.freeReceipt(a, r);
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
        } else if (entry.kind == .sym_link) {
            var target: [4096]u8 = undefined;
            hasher.update("symlink");
            hasher.update(target[0..try scan.readLink(io, entry.name, &target)]);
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

/// The committed head of `node` as a fresh read-only view sees it (never repairs, never writes).
fn committedHead(dir: Io.Dir, node: []const u8) !u64 {
    var view = try Log.openReadOnly(a, io, dir, identity);
    defer view.close();
    return view.head(node);
}

test "ABI 1.8 follower guard: R-4: log_append on a node that received records by log_import returns WRONG_NODE and writes nothing" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var rs: [3]receipts.Receipt = undefined;
    try chain("a", &rs);
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    // Not marked yet: the node is free. (Kept at head 0 here; an append is tried in another test.)
    try t.expect(!try receipts.followerMarked(io, tmp.dir, "a"));
    try t.expectEqual(@as(u64, 2), try log.importSegment("a", rs[0..2]));
    try t.expect(try receipts.followerMarked(io, tmp.dir, "a"));
    const stat = try tmp.dir.statFile(io, mark_a, .{ .follow_symlinks = false });
    try t.expectEqual(Io.File.Kind.file, stat.kind);
    try t.expectEqual(@as(u64, 0), stat.size);

    const before = try digest(tmp.dir, ".");
    const acknowledged = log.acknowledgements;
    const frames = log.frame_writes;
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try t.expectEqualSlices(u8, &before, &(try digest(tmp.dir, ".")));
    try t.expectEqual(acknowledged, log.acknowledgements);
    try t.expectEqual(frames, log.frame_writes);
    try t.expect(!log.base.poisoned);
    try t.expectEqual(@as(u64, 2), try log.head("a"));
    // The same refusal from a fresh handle, which has no in-memory knowledge of the mark.
    log.close();
    log = try Log.open(a, io, tmp.dir, identity, .{});
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try t.expectEqualSlices(u8, &before, &(try digest(tmp.dir, ".")));
    // The follower still takes the owner's next record.
    try t.expectEqual(@as(u64, 3), try log.importSegment("a", rs[2..3]));
}

test "ABI 1.8 follower guard: R-4: an import that adds no record does not mark the node" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    // Empty segment on an unknown node and on the local node.
    try t.expectEqual(@as(u64, 0), try log.importSegment("a", &.{}));
    try t.expectEqual(@as(u64, 0), try log.importSegment("local", &.{}));
    // Idempotent repeat: the store's own records imported back add nothing.
    try append(&log, "local");
    try append(&log, "local");
    const own = try log.read(a, "local", 1, 2);
    defer receipts.freeReceipts(a, own);
    try t.expectEqual(@as(u64, 2), try log.importSegment("local", own));
    // Failed imports: broken chain (5), invalid record field, sequence gap.
    var rs: [3]receipts.Receipt = undefined;
    try chain("a", &rs);
    var bad = rs[0];
    bad.hash[5] ^= 1;
    try t.expectError(error.ChainBroken, log.importSegment("a", &.{bad}));
    try t.expectError(error.ChainBroken, log.importSegment("a", rs[1..3]));
    try t.expectError(error.InvalidNode, log.importSegment("a/b", rs[0..1]));
    try t.expect(!try exists(tmp.dir, ".embedder"));
    try t.expect(!try receipts.followerMarked(io, tmp.dir, "a"));
    try t.expect(!try receipts.followerMarked(io, tmp.dir, "local"));
    // Neither node is a follower: both still accept local appends.
    try append(&log, "local");
    try append(&log, "a");
    try t.expectEqual(@as(u64, 3), try log.head("local"));
    try t.expectEqual(@as(u64, 1), try log.head("a"));
    try t.expect(!try exists(tmp.dir, ".embedder"));
}

test "ABI 1.8 follower guard: R-4: the imported mark survives close and reopen, and no call unmarks the node" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var rs: [4]receipts.Receipt = undefined;
    try chain("a", &rs);
    {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        try t.expectEqual(@as(u64, 2), try log.importSegment("a", rs[0..2]));
    }
    for (0..2) |_| {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        try t.expect(try receipts.followerMarked(io, tmp.dir, "a"));
        try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
        // G3: every mutating and reading call of the durable log; none clears the mark.
        try t.expectEqual(@as(u64, 2), try log.importSegment("a", rs[0..2]));
        try t.expectEqual(@as(u64, 2), try log.importSegment("a", &.{}));
        try append(&log, "local");
        const digest_value = @import("arena.zig").blake3Multihash("v");
        _ = try log.cas("k", null, digest_value);
        _ = try log.casAll(&.{.{ .key = "k", .expected = digest_value, .new = null }});
        try log.checkpoint();
        const read = try log.read(a, "a", 1, 10);
        receipts.freeReceipts(a, read);
        const nodes = try log.scanNodes(a, "", 10);
        nodes.deinit(a);
        _ = try log.head("a");
        try t.expect(try receipts.followerMarked(io, tmp.dir, "a"));
        try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    }
    // A later import on a fresh handle keeps the mark (and the guard) in place.
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    try t.expectEqual(@as(u64, 4), try log.importSegment("a", rs[2..4]));
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try t.expect(try receipts.followerMarked(io, tmp.dir, "a"));
    try t.expectEqual(@as(u64, 4), try log.head("a"));
}

test "ABI 1.8 follower guard: R-4: append on another node of the same follower store still succeeds" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var rs: [2]receipts.Receipt = undefined;
    try chain("a", &rs);
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    try append(&log, "local");
    try t.expectEqual(@as(u64, 2), try log.importSegment("a", &rs));
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try append(&log, "local");
    try append(&log, "b");
    try append(&log, "a-2");
    try t.expectEqual(@as(u64, 2), try log.head("local"));
    try t.expectEqual(@as(u64, 1), try log.head("b"));
    try t.expectEqual(@as(u64, 1), try log.head("a-2"));
    try t.expectEqual(@as(u64, 2), try log.head("a"));
    try t.expect(!try receipts.followerMarked(io, tmp.dir, "local"));
    try t.expect(!try receipts.followerMarked(io, tmp.dir, "b"));
    try t.expect(!try receipts.followerMarked(io, tmp.dir, "a-2"));
}

test "ABI 1.8 follower guard: R-4: the mark lives only under .embedder/.rural/ and leaves other .embedder entries untouched" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    try tmp.dir.createDirPath(io, ".embedder/grove");
    try writeFile(tmp.dir, ".embedder/grove/place.json", "{\"place\":1}");
    try writeFile(tmp.dir, ".embedder/note", "embedder-owned");
    const embedder_before = try digest(tmp.dir, ".embedder");
    const grove_before = try digest(tmp.dir, ".embedder/grove");
    var rs: [2]receipts.Receipt = undefined;
    try chain("a", &rs);
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    try t.expectEqual(@as(u64, 2), try log.importSegment("a", &rs));
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    // Exactly one new entry in `.embedder/`: `.rural`, holding only `imported/a`.
    try t.expectEqualSlices(u8, &grove_before, &(try digest(tmp.dir, ".embedder/grove")));
    try t.expectEqualStrings("embedder-owned", blk: {
        var buffer: [32]u8 = undefined;
        break :blk try tmp.dir.readFile(io, ".embedder/note", &buffer);
    });
    var names: usize = 0;
    inline for (.{ .{ ".embedder", &[_][]const u8{ ".rural", "grove", "note" } }, .{ ".embedder/.rural", &[_][]const u8{"imported"} }, .{ receipts.follower_mark_path, &[_][]const u8{"a"} } }) |level| {
        const dir = try tmp.dir.openDir(io, level[0], .{ .iterate = true });
        defer dir.close(io);
        var it = dir.iterate();
        var count: usize = 0;
        while (try it.next(io)) |entry| {
            var known = false;
            for (level[1]) |name| known = known or std.mem.eql(u8, name, entry.name);
            try t.expect(known);
            count += 1;
        }
        try t.expectEqual(level[1].len, count);
        names += count;
    }
    try t.expectEqual(@as(usize, 5), names);
    // No mark-shaped file anywhere else in the store.
    try t.expect(!try exists(tmp.dir, "log/a/IMPORTED"));
    try t.expect(!try exists(tmp.dir, "imported"));
    // Removing the kernel's subtree gives back the embedder's bytes exactly.
    try tmp.dir.deleteTree(io, ".embedder/.rural");
    try t.expectEqualSlices(u8, &embedder_before, &(try digest(tmp.dir, ".embedder")));
}

const Obstacle = enum { embedder_symlink, embedder_file, rural_symlink, rural_file, imported_symlink, imported_file, mark_symlink, mark_directory };

test "ABI 1.8 follower guard: R-4: a symlink or non-directory on the mark path fails the marking import with ADAPTER and imports nothing" {
    for (std.enums.values(Obstacle)) |obstacle| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fixture(tmp.dir);
        try tmp.dir.createDirPath(io, "elsewhere/.rural/imported");
        switch (obstacle) {
            .embedder_symlink => try tmp.dir.symLink(io, "elsewhere", ".embedder", .{ .is_directory = true }),
            .embedder_file => try writeFile(tmp.dir, ".embedder", "x"),
            .rural_symlink => {
                try tmp.dir.createDir(io, ".embedder", .default_dir);
                try tmp.dir.symLink(io, "../elsewhere/.rural", ".embedder/.rural", .{ .is_directory = true });
            },
            .rural_file => {
                try tmp.dir.createDir(io, ".embedder", .default_dir);
                try writeFile(tmp.dir, ".embedder/.rural", "x");
            },
            .imported_symlink => {
                try tmp.dir.createDirPath(io, ".embedder/.rural");
                try tmp.dir.symLink(io, "../../elsewhere/.rural/imported", ".embedder/.rural/imported", .{ .is_directory = true });
            },
            .imported_file => {
                try tmp.dir.createDirPath(io, ".embedder/.rural");
                try writeFile(tmp.dir, ".embedder/.rural/imported", "x");
            },
            .mark_symlink => {
                try tmp.dir.createDirPath(io, receipts.follower_mark_path);
                try writeFile(tmp.dir, "elsewhere/target", "");
                try tmp.dir.symLink(io, "../../../elsewhere/target", mark_a, .{});
            },
            .mark_directory => try tmp.dir.createDirPath(io, mark_a),
        }
        var rs: [2]receipts.Receipt = undefined;
        try chain("a", &rs);
        const before = try digest(tmp.dir, ".");
        {
            var log = try Log.open(a, io, tmp.dir, identity, .{});
            defer log.close();
            // FollowerMarkFailed and FollowerMarkUnreadable map to 8 ADAPTER in the C ABI.
            try t.expectError(error.FollowerMarkFailed, log.importSegment("a", &rs));
            try t.expect(!log.base.poisoned);
            try t.expectEqual(@as(u64, 0), try log.head("a"));
            // Fail closed: the mark cannot be read, so the append is refused too.
            try t.expectError(error.FollowerMarkUnreadable, log.append("a", "t", at, "{}"));
        }
        try t.expectEqualSlices(u8, &before, &(try digest(tmp.dir, ".")));
        try t.expectEqual(@as(u64, 0), try committedHead(tmp.dir, "a"));
        // Nothing was written through the symlink either.
        try t.expect(!try exists(tmp.dir, "elsewhere/.rural/imported/a"));
        try t.expect(!try exists(tmp.dir, "elsewhere/.rural/imported/a.tmp"));
    }
}

/// True when `path` holds a decodable COMMIT slot (a published head of its node).
fn validSlot(dir: Io.Dir, path: []const u8) !bool {
    var buffer: [512]u8 = undefined;
    const bytes = dir.readFile(io, path, &buffer) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    const value = f.decodeCommitSlot(a, bytes) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return false,
    };
    value.deinit(a);
    return true;
}

const Step = union(enum) { io: f.FaultPoint, publication: f.PublicationStep };

/// Counts every fault point and publication step of one operation and fails the one at `target`.
const Cut = struct {
    target: ?usize = null,
    visits: usize = 0,
    fired: bool = false,
    trace: [96]Step = undefined,

    /// The failure a real syscall can report at this point; null for pure observations.
    fn failure(point: f.FaultPoint) ?f.FaultAction {
        return switch (point) {
            .reserve => .out_of_memory,
            .parent_create, .frame_write, .page_write, .metadata_write => .no_space,
            .file_sync, .directory_sync, .metadata_sync, .publication_sync, .parent_sync => .sync_failure,
            .metadata_rename => .rename_failure,
            else => null,
        };
    }
    fn record(self: *Cut, step: Step) bool {
        self.trace[self.visits] = step;
        defer self.visits += 1;
        return self.target == self.visits;
    }
    fn visitIo(ctx: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
        const self: *Cut = @ptrCast(@alignCast(ctx));
        if (!self.record(.{ .io = point })) return .proceed;
        const action = failure(point) orelse return .proceed;
        self.fired = true;
        return action;
    }
    fn visitPublication(ctx: *anyopaque, step: f.PublicationStep) anyerror!void {
        const self: *Cut = @ptrCast(@alignCast(ctx));
        if (!self.record(.{ .publication = step })) return;
        self.fired = true;
        return error.InjectedCut;
    }
    fn attach(self: *Cut, log: *Log, hook: *f.FaultHook) void {
        hook.* = .{ .context = self, .visit = visitIo };
        log.fault.attach(f, hook);
        log.hook = .{ .context = self, .visit = visitPublication };
    }
};

/// The ten steps of one first marking, in the G5 order: three directory creates, the temp
/// create, the temp fsync, the rename, then fsync of imported/, .rural/, .embedder/ and the root.
const mark_steps = [_]f.FaultPoint{ .parent_create, .parent_create, .parent_create, .parent_create, .metadata_sync, .metadata_rename, .publication_sync, .parent_sync, .parent_sync, .parent_sync };
const rename_step = 5;

/// Index in `trace` of the first mark step (the visit after the `.reserve` publication cut).
fn markStart(cut: *const Cut) !usize {
    for (cut.trace[0..cut.visits], 0..) |step, i| {
        if (step == .publication and step.publication == .reserve) return i + 1;
    }
    return error.NoReserveStep;
}

fn expectMarkTrace(cut: *const Cut, start: usize, expected: []const f.FaultPoint) !void {
    try t.expect(cut.visits >= start + expected.len);
    for (expected, cut.trace[start..][0..expected.len]) |want, got| {
        try t.expect(got == .io);
        try t.expectEqual(want, got.io);
    }
}

test "ABI 1.8 follower guard: crash order: a cut at every step of a marking import never leaves records imported on an unmarked node" {
    var rs: [3]receipts.Receipt = undefined;
    try chain("a", &rs);
    // Dry run: the full step list of one marking import (two segment rolls, one checkpoint).
    var total: usize = 0;
    var start: usize = 0;
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fixture(tmp.dir);
        var log = try Log.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200, .suffix_receipts = 1 });
        defer log.close();
        var cut: Cut = .{};
        var hook: f.FaultHook = undefined;
        cut.attach(&log, &hook);
        try t.expectEqual(@as(u64, 3), try log.importSegment("a", &rs));
        total = cut.visits;
        start = try markStart(&cut);
        try expectMarkTrace(&cut, start, &mark_steps);
        // G5: no log write, sync or publication step happens before the mark is complete.
        for (cut.trace[0..start]) |step| try t.expect(step == .io and step.io == .reserve or step == .publication and step.publication == .reserve);
        try t.expect(total > start + mark_steps.len + 8);
    }
    var fired: usize = 0;
    var unopenable: usize = 0;
    var states = [_]usize{0} ** 3; // (not imported, not marked), (not imported, marked), (imported, marked)
    for (0..total) |target| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fixture(tmp.dir);
        const log_before = try digest(tmp.dir, "log");
        var cut: Cut = .{ .target = target };
        {
            var log = try Log.open(a, io, tmp.dir, identity, .{ .segment_bytes = 200, .suffix_receipts = 1 });
            defer log.close();
            var hook: f.FaultHook = undefined;
            cut.attach(&log, &hook);
            const outcome = log.importSegment("a", &rs);
            if (cut.fired) {
                // A cut is never reported as OK, also when the records are already published.
                try t.expect(std.meta.isError(outcome));
            } else try t.expectEqual(@as(u64, 3), try outcome);
            // The handle is abandoned here as a killed process would leave it: nothing is cleaned up.
        }
        if (cut.fired) fired += 1;
        const marked = try receipts.followerMarked(io, tmp.dir, "a");
        // A cut after `log/a/` was created and before its first COMMIT slot is complete leaves
        // a node directory that no open admits (error.Corrupt; the same in ABI 1.7, not part
        // of the guard). Nothing is published for the node then: head 0.
        const slotless = try exists(tmp.dir, "log/a") and !try validSlot(tmp.dir, "log/a/COMMIT.A") and !try validSlot(tmp.dir, "log/a/COMMIT.B");
        if (slotless) unopenable += 1;
        const head = if (slotless) 0 else try committedHead(tmp.dir, "a");
        try t.expect(head == 0 or head == 3);
        // The invariant: records imported implies marked.
        if (head != 0) try t.expect(marked);
        if (cut.fired) {
            // The mark appears exactly at its rename and never later.
            try t.expectEqual(target > start + rename_step, marked);
            if (target <= start + rename_step) try t.expectEqual(@as(u64, 0), head);
            // Before the mark is complete nothing under log/ was touched.
            if (target >= start and target < start + mark_steps.len) try t.expectEqualSlices(u8, &log_before, &(try digest(tmp.dir, "log")));
        }
        states[if (head != 0) 2 else if (marked) 1 else 0] += 1;
        // A fresh writer either refuses to serve (unsettled tail: recovery first) or enforces the guard.
        if (Log.open(a, io, tmp.dir, identity, .{})) |opened| {
            var reopened = opened;
            defer reopened.close();
            if (marked) {
                try t.expectError(error.FollowerNode, reopened.append("a", "t", at, "{}"));
                // The follower re-pulls: the same segment imports (or is already there).
                try t.expectEqual(@as(u64, 3), try reopened.importSegment("a", &rs));
            }
        } else |err| try t.expectEqual(if (slotless) error.Corrupt else error.RecoveryRequired, err);
    }
    // Every one of the ten mark steps was cut, and all three legal states were seen.
    try t.expect(fired >= mark_steps.len + 8);
    for (states) |count| try t.expect(count != 0);
    std.debug.print("ABI 1.8 follower guard crash order: steps={d} cut={d} mark_steps={d} states(not imported+not marked, not imported+marked, imported+marked)={any} slotless_node_dir={d}\n", .{ total, fired, mark_steps.len, states, unopenable });
}

test "ABI 1.8 follower guard: R-4: fault cut between the imported mark and COMMIT leaves the node marked and the log unchanged" {
    var rs: [3]receipts.Receipt = undefined;
    try chain("a", &rs);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        try append(&log, "local");
    }
    const log_before = try digest(tmp.dir, "log");
    {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        // Reserve + ten mark steps, then the first step of the log write is cut.
        var cut: Cut = .{ .target = 1 + 1 + mark_steps.len };
        var hook: f.FaultHook = undefined;
        cut.attach(&log, &hook);
        try t.expectError(error.AppendOutcomeUnknown, log.importSegment("a", &rs));
        try t.expect(cut.fired);
        try t.expectEqual(try markStart(&cut) + mark_steps.len, cut.visits - 1);
        try t.expect(cut.trace[cut.visits - 1] == .io and cut.trace[cut.visits - 1].io == .parent_create);
    }
    try t.expect(try receipts.followerMarked(io, tmp.dir, "a"));
    try t.expectEqualSlices(u8, &log_before, &(try digest(tmp.dir, "log")));
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    try t.expectEqual(@as(u64, 0), try log.head("a"));
    try t.expectEqual(@as(u64, 1), try log.head("local"));
    // Marked with nothing imported is safe: appends are refused, the follower re-pulls.
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    try t.expectEqualSlices(u8, &log_before, &(try digest(tmp.dir, "log")));
    try t.expectEqual(@as(u64, 3), try log.importSegment("a", &rs));
    try append(&log, "local");
}

/// Fails the `nth` (1-based) visit of `point` inside one marking import and checks: the import
/// returns an error, never OK; nothing is imported; a later import on a fresh handle succeeds,
/// marks the node and the guard holds.
fn ioErrorCase(point: f.FaultPoint, nth: usize, expect_poisoned: bool) !void {
    const Probe = struct {
        point: f.FaultPoint,
        nth: usize,
        seen: usize = 0,
        fired: bool = false,
        fn visit(ctx: *anyopaque, p: f.FaultPoint, _: u64) f.FaultAction {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (p != self.point) return .proceed;
            self.seen += 1;
            if (self.seen != self.nth) return .proceed;
            self.fired = true;
            return Cut.failure(p).?;
        }
    };
    var rs: [2]receipts.Receipt = undefined;
    try chain("a", &rs);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const log_before = try digest(tmp.dir, "log");
    {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        var probe: Probe = .{ .point = point, .nth = nth };
        var hook: f.FaultHook = .{ .context = &probe, .visit = Probe.visit };
        log.fault.attach(f, &hook);
        try t.expectError(error.FollowerMarkFailed, log.importSegment("a", &rs));
        try t.expect(probe.fired);
        try t.expectEqual(@as(u64, 0), log.acknowledgements);
        try t.expectEqual(@as(u64, 0), log.frame_writes);
        try t.expectEqual(expect_poisoned, log.base.poisoned);
        if (expect_poisoned) {
            // A failed sync or rename leaves the mark's durability unknown: the handle stops.
            try t.expectError(error.AppendOutcomeUnknown, log.importSegment("a", &rs));
            try t.expectError(error.AppendOutcomeUnknown, log.append("a", "t", at, "{}"));
        } else try t.expectEqual(@as(u64, 0), try log.head("a"));
    }
    try t.expectEqualSlices(u8, &log_before, &(try digest(tmp.dir, "log")));
    try t.expectEqual(@as(u64, 0), try committedHead(tmp.dir, "a"));
    // Fresh handle: the import replaces any leftover temp, syncs the whole mark path again and commits.
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    var cut: Cut = .{};
    var hook: f.FaultHook = undefined;
    cut.attach(&log, &hook);
    try t.expectEqual(@as(u64, 2), try log.importSegment("a", &rs));
    const start = try markStart(&cut);
    const tail = mark_steps[mark_steps.len - 4 ..];
    if (try markedBeforeRetry(point)) {
        // The mark file was already published by the failed call: only the four directory syncs run.
        try expectMarkTrace(&cut, start, mark_steps[0..3]);
        try expectMarkTrace(&cut, start + 3, tail);
    } else try expectMarkTrace(&cut, start, &mark_steps);
    try t.expect(try receipts.followerMarked(io, tmp.dir, "a"));
    try t.expect(!try exists(tmp.dir, mark_a ++ ".tmp"));
    try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
}
fn markedBeforeRetry(point: f.FaultPoint) !bool {
    return point == .publication_sync or point == .parent_sync;
}

test "ABI 1.8 follower guard: IO error: a failed create on the mark path fails the import, never OK" {
    // The three directories and the temp file.
    for (1..5) |nth| try ioErrorCase(.parent_create, nth, false);
}

test "ABI 1.8 follower guard: IO error: a failed fsync of the mark temp fails the import, never OK" {
    try ioErrorCase(.metadata_sync, 1, true);
}

test "ABI 1.8 follower guard: IO error: a failed rename of the mark fails the import, never OK" {
    try ioErrorCase(.metadata_rename, 1, true);
}

test "ABI 1.8 follower guard: IO error: a failed directory fsync of the mark path fails the import, never OK" {
    // imported/, then .rural/, .embedder/ and the store root.
    try ioErrorCase(.publication_sync, 1, true);
    for (1..4) |nth| try ioErrorCase(.parent_sync, nth, true);
}

test "ABI 1.8 follower guard: G5: a handle syncs the mark path once per node and again after reopen" {
    var rs: [4]receipts.Receipt = undefined;
    try chain("a", &rs);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const tail = mark_steps[mark_steps.len - 4 ..];
    {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        var cut: Cut = .{};
        var hook: f.FaultHook = undefined;
        cut.attach(&log, &hook);
        try t.expectEqual(@as(u64, 1), try log.importSegment("a", rs[0..1]));
        try expectMarkTrace(&cut, try markStart(&cut), &mark_steps);
        // Second import on the same handle: the mark is known durable, no mark step runs.
        cut = .{};
        try t.expectEqual(@as(u64, 2), try log.importSegment("a", rs[1..2]));
        try t.expect(cut.visits != 0);
        for (cut.trace[0..cut.visits]) |step| {
            if (step == .io) try t.expect(step.io != .metadata_rename and step.io != .parent_sync);
        }
        try t.expectError(error.FollowerNode, log.append("a", "t", at, "{}"));
    }
    // A new handle cannot know whether an earlier process was killed before its directory
    // syncs: it runs the four syncs again before it commits an import. No temp, no rename.
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();
    var cut: Cut = .{};
    var hook: f.FaultHook = undefined;
    cut.attach(&log, &hook);
    try t.expectEqual(@as(u64, 3), try log.importSegment("a", rs[2..3]));
    const start = try markStart(&cut);
    try expectMarkTrace(&cut, start, mark_steps[0..3]);
    try expectMarkTrace(&cut, start + 3, tail);
    for (cut.trace[0..cut.visits]) |step| {
        if (step == .io) try t.expect(step.io != .metadata_rename);
    }
}
