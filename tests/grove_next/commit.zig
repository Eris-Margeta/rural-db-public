//! Format-2 publisher and actual receipt-log commit integration.
const std = @import("std");
const s = @import("subject");
const f = @import("grove_format");
const R = s.receipt_log;
const Log = R.Format2(f);
const own = f.Format{ .store_id = .{1} ** 16, .node = "local" };
const at = "2026-10-24T00:00:00Z";
const small = Log.Config{ .segment_bytes = 200, .suffix_receipts = 1 };

// These checks live here, not beside the publisher: the expectations follow the promises in docs/
// (copied logs, the key journal) and use the public storage interface only.
fn put(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(std.testing.io, name, .{});
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, bytes, 0);
    try file.sync(std.testing.io);
}
fn emptyStore(dir: std.Io.Dir) !void {
    const a = std.testing.allocator;
    const marker = try f.encodeFormat(a, own);
    defer a.free(marker);
    try put(dir, "FORMAT", marker);
    try dir.createDirPath(std.testing.io, "log/local");
    try put(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const slot = try f.encodeCommitSlot(a, .{ .store_id = own.store_id, .node = own.node, .generation = 1, .head = .{}, .index = .{} });
    defer a.free(slot);
    try put(dir, "log/local/COMMIT.A", slot);
}
fn chain(node: []const u8, out: []R.Receipt) !void {
    var prev = R.genesis;
    for (out, 1..) |*r, seq| {
        r.* = .{ .seq = seq, .prev = prev, .hash = try R.v1.chainHash(std.testing.allocator, node, seq, prev, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
        prev = r.hash;
    }
}
/// Every name, kind and byte below `dir`, in sorted order.
fn treeDigest(dir: std.Io.Dir) ![32]u8 {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const root = try dir.openDir(io, ".", .{ .iterate = true });
    defer root.close(io);
    var walker = try root.walk(a);
    defer walker.deinit();
    var lines: std.ArrayList([]u8) = .empty;
    defer {
        for (lines.items) |line| a.free(line);
        lines.deinit(a);
    }
    while (try walker.next(io)) |entry| {
        var content: [32]u8 = @splat(0);
        if (entry.kind == .file) {
            const bytes = try root.readFileAlloc(io, entry.path, a, .limited(1 << 20));
            defer a.free(bytes);
            std.crypto.hash.sha2.Sha256.hash(bytes, &content, .{});
        } else if (entry.kind != .directory) return error.UnexpectedKind;
        const line = try std.fmt.allocPrint(a, "{s} {s} {x}\n", .{ entry.path, @tagName(entry.kind), content });
        errdefer a.free(line);
        try lines.append(a, line);
    }
    std.mem.sort([]u8, lines.items, {}, struct {
        fn less(_: void, x: []u8, y: []u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.less);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (lines.items) |line| hasher.update(line);
    return hasher.finalResult();
}
fn logDigest(store: std.Io.Dir) ![32]u8 {
    const log = try store.openDir(std.testing.io, "log", .{});
    defer log.close(std.testing.io);
    return treeDigest(log);
}
/// A log filled by import publishes once, reads back, and is a follower: this store never appends to it
/// (docs/c-interface.md, "New in 1.8"). A log of this store's own receipts still continues after a reopen.
fn importAndAppend() !void {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    var rs: [3]R.Receipt = undefined;
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try emptyStore(tmp.dir);
        try chain("local", &rs);
        {
            var log = try Log.open(a, io, tmp.dir, own, small);
            defer log.close();
            try t.expect(!try R.followerMarked(io, tmp.dir, "local"));
            try t.expectEqual(@as(u64, 3), try log.importSegment("local", &rs));
            try t.expectEqual(@as(u64, 1), log.commit_replacements);
            try t.expectEqual(@as(u64, 1), log.acknowledgements);
            const snap = try Log.inspect(a, io, tmp.dir, own);
            defer snap.deinit(a);
            try t.expectEqual(@as(u32, 3), snap.commit.head.segment);
            try t.expectEqual(@as(u64, 3), snap.commit.index.boundary.seq);
            const got = try log.read(a, "local", 1, 10);
            defer R.freeReceipts(a, got);
            try t.expectEqualDeep(rs[0..], got);
        }
        try t.expect(try R.followerMarked(io, tmp.dir, "local"));
        var reopened = try Log.open(a, io, tmp.dir, own, .{});
        defer reopened.close();
        try t.expectEqual(@as(u64, 3), try reopened.head("local"));
        const before = try treeDigest(tmp.dir);
        try t.expectError(error.FollowerNode, reopened.append("local", "t", at, "{}"));
        try t.expectEqual(@as(u64, 3), try reopened.head("local"));
        try t.expectEqual(@as(u64, 0), reopened.frame_writes);
        try t.expectEqualSlices(u8, &before, &try treeDigest(tmp.dir));
    }
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try emptyStore(tmp.dir);
    {
        var log = try Log.open(a, io, tmp.dir, own, small);
        defer log.close();
        // Following a peer does not stop this store's own log.
        try chain("peer", &rs);
        try t.expectEqual(@as(u64, 3), try log.importSegment("peer", &rs));
        for (1..4) |seq| {
            const r = try log.append("local", "t", at, "{}");
            defer R.freeReceipt(a, r);
            try t.expectEqual(seq, r.seq);
        }
    }
    var reopened = try Log.open(a, io, tmp.dir, own, .{});
    defer reopened.close();
    const r = try reopened.append("local", "t", at, "{}");
    defer R.freeReceipt(a, r);
    try t.expectEqual(@as(u64, 4), r.seq);
    const got = try reopened.read(a, "local", 1, 10);
    defer R.freeReceipts(a, got);
    try t.expectEqual(@as(usize, 4), got.len);
    try t.expectEqualDeep(r, got[3]);
    try t.expectEqualDeep(got[2].hash, got[3].prev);
    try t.expectError(error.FollowerNode, reopened.append("peer", "t", at, "{}"));
    try t.expectEqual(@as(u64, 3), try reopened.head("peer"));
}
/// Memory running out at any allocation of an import leaves log/ byte-equal. Only the follower mark, which is
/// written before the import (ABI-1.8 3.2 G5), may exist outside it, and the same store accepts the retry.
const ImportMemory = struct {
    var failures: usize = 0;
    var marked: usize = 0;
    fn import(a: std.mem.Allocator, dir: std.Io.Dir, rs: []const R.Receipt) !void {
        var log = try Log.open(a, std.testing.io, dir, own, small);
        defer log.close();
        try std.testing.expectEqual(@as(u64, 3), try log.importSegment("local", rs));
        try std.testing.expectEqual(@as(u64, 1), log.commit_replacements);
    }
    /// Counts what lies beside FORMAT and log/: nothing, or the empty mark and its directories.
    fn onlyMark(dir: std.Io.Dir) !bool {
        const t = std.testing;
        const root = try dir.openDir(t.io, ".", .{ .iterate = true });
        defer root.close(t.io);
        var walker = try root.walk(t.allocator);
        defer walker.deinit();
        var present = false;
        while (try walker.next(t.io)) |entry| {
            if (std.mem.eql(u8, entry.path, "FORMAT") or std.mem.eql(u8, entry.path, "log") or std.mem.startsWith(u8, entry.path, "log/")) continue;
            if (entry.kind == .directory) {
                try t.expect(std.mem.startsWith(u8, R.follower_mark_path, entry.path));
                continue;
            }
            try t.expectEqualStrings(R.follower_mark_path ++ "/local", entry.path);
            try t.expectEqual(std.Io.File.Kind.file, entry.kind);
            try t.expectEqual(@as(u64, 0), (try root.statFile(t.io, entry.path, .{ .follow_symlinks = false })).size);
            present = true;
        }
        return present;
    }
    fn run(a: std.mem.Allocator) !void {
        const t = std.testing;
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try emptyStore(tmp.dir);
        var rs: [3]R.Receipt = undefined;
        try chain("local", &rs);
        const marker = try tmp.dir.readFileAlloc(t.io, "FORMAT", t.allocator, .limited(4096));
        defer t.allocator.free(marker);
        const before = try logDigest(tmp.dir);
        import(a, tmp.dir, &rs) catch |err| {
            try t.expectEqual(error.OutOfMemory, err);
            failures += 1;
            try t.expectEqualSlices(u8, &before, &try logDigest(tmp.dir));
            const now = try tmp.dir.readFileAlloc(t.io, "FORMAT", t.allocator, .limited(4096));
            defer t.allocator.free(now);
            try t.expectEqualSlices(u8, marker, now);
            if (try onlyMark(tmp.dir)) marked += 1;
            try import(t.allocator, tmp.dir, &rs);
            return err;
        };
        try t.expect(try onlyMark(tmp.dir));
    }
};
test "real format-2 append import and publication fault oracle" {
    const a = std.testing.allocator;
    if (std.testing.environ.getAlloc(a, "R06_CRASH_STORE")) |path| {
        defer a.free(path);
        const mode = try std.testing.environ.getAlloc(a, "R06_CRASH_MODE");
        defer a.free(mode);
        const cut = try std.testing.environ.getAlloc(a, "R06_CRASH_CUT");
        defer a.free(cut);
        try s.receipt_log.commitProcessIntegration(f, path, mode, try std.fmt.parseInt(usize, cut, 10));
    } else |_| try importAndAppend();
}
test "read-only metadata helpers reject missing and unmarked stores" {
    const c = s.Codec(f);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    try std.testing.expectError(error.Corrupt, c.loadFormat(std.testing.allocator, std.testing.io, tmp.dir, identity));
    try std.testing.expectError(error.Corrupt, c.load(std.testing.allocator, std.testing.io, tmp.dir, identity));
}
test "all R-01 cuts and deliberately broken import and early-ack controls" {
    try s.receipt_log.commitFaultIntegration(f);
}
test "allocation failures reserve before any persistent staging" {
    ImportMemory.failures = 0;
    ImportMemory.marked = 0;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, ImportMemory.run, .{});
    try std.testing.expect(ImportMemory.failures > 0);
    std.debug.print("R-02b allocation: {d} exhaustive failures, log/ unchanged, {d} with the follower mark, all retried\n", .{ ImportMemory.failures, ImportMemory.marked });
}
test "invalid imports do not write; duplicate and repeat imports publish once" {
    try s.receipt_log.commitInvalidIntegration(f);
}
test "committed damage and absent metadata never truncate or fall back" {
    try s.receipt_log.commitCorruptionIntegration(f);
}
test "explicit format-2 admission validates FORMAT identity and refuses legacy" {
    try s.receipt_log.commitAdmissionIntegration(f);
}
test "default receipt and byte suffix thresholds advance within the one commit" {
    try s.receipt_log.commitThresholdIntegration(f);
}
test "stale candidate cannot roll back a newer COMMIT generation" {
    try s.receipt_log.commitStaleIntegration(f);
}
test "append exercises every publication cut including empty rolls" {
    try s.receipt_log.commitAppendFaultIntegration(f);
}
test "peer commits bind node identity and the owned heads decoder survives input release" {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try emptyStore(tmp.dir);
    var log = try Log.open(a, io, tmp.dir, own, .{ .suffix_receipts = 0 });
    var live = true;
    defer if (live) log.close();
    var rs: [3]R.Receipt = undefined;
    try chain("peer", &rs);
    try t.expectEqual(@as(u64, 3), try log.importSegment("peer", &rs));
    try t.expectEqual(@as(u64, 1), log.commit_replacements);
    try t.expectEqual(@as(u64, 0), try log.head("local"));
    try t.expectEqual(@as(u64, 0), try log.head("missing"));
    {
        var reopened = try Log.open(a, io, tmp.dir, own, .{});
        defer reopened.close();
        try t.expectEqual(@as(u64, 3), try reopened.head("peer"));
        const got = try reopened.read(a, "peer", 1, 10);
        defer R.freeReceipts(a, got);
        try t.expectEqualDeep(rs[0..], got);
    }
    // Suffix location tables stay bound to their peer node; local hashes
    // cannot be replayed under a different envelope node.
    try t.expectError(error.ChainBroken, log.importSegment("other", &rs));
    const key_hash = rs[0].hash;
    try t.expectEqual(R.CasResult.swapped, try log.cas("views/a", null, key_hash));
    // RS-02: the change is one journal record; the base image does not hold it yet.
    try t.expectEqual(null, try baseKey(log.base.dir, "views/a"));
    {
        var heads = try R.heads_journal.load(a, io, log.base.dir);
        defer heads.deinit();
        try t.expectEqualDeep(key_hash, heads.keys.get("views/a").?);
    }
    // A fold moves it into the base image, which the owned decoder reads.
    try log.base.foldHeads();
    try t.expectEqualDeep(key_hash, (try baseKey(log.base.dir, "views/a")).?);
    try t.expectEqual(R.CasResult.swapped, try log.cas("views/a", key_hash, rs[1].hash));
    log.close();
    live = false;
    var reopened = try Log.open(a, io, tmp.dir, own, .{});
    defer reopened.close();
    try t.expectEqualDeep(rs[1].hash, (try reopened.getKey("views/a")).?);
}
/// The key's value in heads.bin alone, decoded and then read after the input is gone.
fn baseKey(dir: std.Io.Dir, key: []const u8) !?R.Hash {
    const a = std.testing.allocator;
    const bytes = try dir.readFileAlloc(std.testing.io, "heads.bin", a, .limited(1 << 20));
    var heads = R.decodeHeads(a, bytes) catch |err| {
        a.free(bytes);
        return err;
    };
    a.free(bytes);
    defer heads.deinit();
    return heads.keys.get(key);
}
test "slot pair selection torn overwrites and CURRENT-slot negative control" {
    try s.receipt_log.commitSlotIntegration(f);
}
test "kind 11 payload equals kind 2 and retains version 2" {
    const a = std.testing.allocator;
    const value = f.Commit{ .store_id = .{1} ** 16, .node = "local", .generation = 1, .head = .{}, .index = .{} };
    const legacy = try f.encodeCommit(a, value);
    defer a.free(legacy);
    const slot = try f.encodeCommitSlot(a, value);
    defer a.free(slot);
    try std.testing.expectEqual(@as(u16, 11), std.mem.readInt(u16, slot[10..12], .little));
    try std.testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, slot[8..10], .little));
    try std.testing.expectEqualSlices(u8, try f.decodeEnvelope(legacy, .commit), try f.decodeEnvelope(slot, f.Kind.commit_slot));
    const decoded = try f.decodeCommitSlot(a, slot);
    defer decoded.deinit(a);
    try std.testing.expectEqualDeep(value, decoded);
    try std.testing.expectError(error.Corrupt, f.decodeCommit(a, slot));
    try std.testing.expectError(error.Corrupt, f.decodeCommitSlot(a, legacy));
}
test "fresh A then alternate slots preserve inodes and follow swapped generations" {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const c = s.Codec(f);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var value = f.Commit{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} };
    for (1..4) |generation| {
        value.generation = generation;
        const bytes = try f.encodeCommitSlot(a, value);
        defer a.free(bytes);
        try c.publish(io, tmp.dir, bytes, null);
        const current = try c.load(a, io, tmp.dir, identity);
        defer current.deinit(a);
        try t.expectEqual(generation, current.generation);
        if (generation == 1) try t.expectError(error.FileNotFound, tmp.dir.openFile(io, "COMMIT.B", .{}));
    }
    const slot_a = try c.read(a, io, tmp.dir, "COMMIT.A");
    defer a.free(slot_a);
    const slot_b = try c.read(a, io, tmp.dir, "COMMIT.B");
    defer a.free(slot_b);
    // Hold both inodes open while swapping their contents and publishing again.
    const af = try tmp.dir.openFile(io, "COMMIT.A", .{ .mode = .read_write });
    defer af.close(io);
    const bf = try tmp.dir.openFile(io, "COMMIT.B", .{ .mode = .read_write });
    defer bf.close(io);
    try af.writePositionalAll(io, slot_b, 0);
    try bf.writePositionalAll(io, slot_a, 0);
    value.generation = 4;
    const next = try f.encodeCommitSlot(a, value);
    defer a.free(next);
    try c.publish(io, tmp.dir, next, null);
    const actual = try c.read(a, io, tmp.dir, "COMMIT.A");
    defer a.free(actual);
    try t.expectEqualSlices(u8, next, actual);
    var held: [247]u8 = undefined;
    try t.expectEqual(next.len, try af.readPositionalAll(io, held[0..next.len], 0));
    try t.expectEqualSlices(u8, next, held[0..next.len]);
    try t.expectEqual(slot_a.len, try bf.readPositionalAll(io, held[0..slot_a.len], 0));
    try t.expectEqualSlices(u8, slot_a, held[0..slot_a.len]);
    try t.expectError(error.FileNotFound, tmp.dir.openFile(io, "COMMIT", .{}));
    std.debug.print("R-02c fresh/alternation: A1 B2 A3; swapped A2 B3 -> A4; CURRENT B3 unchanged; inode retained; legacy absent\n", .{});
}
test "unknown slot version refuses even alongside a valid predecessor" {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const c = s.Codec(f);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const value = f.Commit{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} };
    const bytes = try f.encodeCommitSlot(a, value);
    defer a.free(bytes);
    try c.publish(io, tmp.dir, bytes, null);
    std.mem.writeInt(u16, bytes[8..10], 3, .little);
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
    const file = try tmp.dir.createFile(io, "COMMIT.B", .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try t.expectError(error.UnsupportedVersion, c.load(a, io, tmp.dir, identity));
}
test "operation publication fails stop on ENOSPC and sync errors and preflights limits" {
    try s.receipt_log.commitLimitFailureIntegration(f);
}
test "stamped best effort frames bind local placement and leave durable and peer writes unchanged" {
    try s.receipt_log.bestEffortIntegration(f);
}
// H-02 (spec/README.md; TLA+ RuralCommitCrash_FsyncLies.cfg ServedNeverLost).
// Linux fsync-error semantics ("fsyncgate"): after a failed writeback the kernel may mark the
// unwritten pages clean and keep them cached. A later open reads the never-durable slot from the
// cache, and a plain fsync() returns 0 because nothing is dirty. The page cache cannot be told
// apart from the disk in user space, so confirm() must write the selected bytes again and sync
// them: the generation it serves is then durable, or the open fails. The RS-11 sink observes the
// rewrite at the one place where the kernel performs writes and syncs.
test "H-02 confirm rewrites the selected slot before serving it (fsyncgate)" {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const c = s.Codec(f);
    const fio = s.faultio;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var value = f.Commit{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} };
    for (1..3) |generation| {
        value.generation = generation;
        const bytes = try f.encodeCommitSlot(a, value);
        defer a.free(bytes);
        try c.publish(io, tmp.dir, bytes, null);
    }
    const selected = (try c.select(a, io, tmp.dir, identity)).?;
    defer selected.value.deinit(a);
    try t.expectEqualStrings("COMMIT.B", selected.name);
    const before = try c.read(a, io, tmp.dir, "COMMIT.B");
    defer a.free(before);
    var sink: fio.Sink = .{};
    fio.active = &sink;
    defer fio.active = null;
    try c.confirm(io, tmp.dir, selected);
    try t.expectEqual(@as(u64, before.len), sink.written[@intFromEnum(fio.IoClass.heads)]);
    try t.expectEqual(@as(u64, before.len), sink.totalWritten());
    try t.expectEqual(@as(u64, 1), sink.file_syncs);
    try t.expectEqual(@as(u64, 1), sink.dir_syncs);
    const after = try c.read(a, io, tmp.dir, "COMMIT.B");
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    // The bytes rewritten are the generation selected, never whatever the slot holds by then.
    value.generation = 4;
    const other = try f.encodeCommitSlot(a, value);
    defer a.free(other);
    const file = try tmp.dir.openFile(io, "COMMIT.B", .{ .mode = .read_write });
    defer file.close(io);
    try file.writePositionalAll(io, other, 0);
    sink = .{};
    try t.expectError(error.Corrupt, c.confirm(io, tmp.dir, selected));
    try t.expectEqual(@as(u64, 0), sink.totalWritten());
}
// H-03 (spec/README.md; TLA+ RuralCommitCrash_SubSector.cfg, Lean
// fsck_mixed_beside_valid_is_corrupt, Bend2 sub_sector). fsck calls an undecodable slot beside a
// valid sibling corruption; that is right only if a slot write (<= 247 bytes at offset 0) is atomic
// at device-sector granularity, so a torn overwrite yields old or new bytes, never a mix. The
// requirement is checked at open:
// a writer refuses a filesystem whose reported logical block (statx DIOALIGN offset alignment)
// is smaller than one slot. Zero = not reported (no direct I/O, e.g. tmpfs): nothing to check.
test "H-03 sector-atomic slot requirement is checked at open" {
    const t = std.testing;
    const c = s.Codec(f);
    try t.expect(@hasDecl(c, "slotFitsSector"));
    try t.expect(@hasDecl(c, "requireSlotSector"));
    if (comptime !@hasDecl(c, "slotFitsSector") or !@hasDecl(c, "requireSlotSector")) return;
    try t.expectEqual(@as(usize, 247), c.max_slot_bytes);
    try t.expect(c.slotFitsSector(0));
    try t.expect(c.slotFitsSector(512));
    try t.expect(c.slotFitsSector(4096));
    try t.expect(c.slotFitsSector(c.max_slot_bytes));
    try t.expect(!c.slotFitsSector(c.max_slot_bytes - 1));
    try t.expect(!c.slotFitsSector(128));
    // The largest slot the encoder can produce (255-byte node is refused; 32-byte node) fits.
    const node = "n" ** 32;
    const value = f.Commit{ .store_id = .{1} ** 16, .node = node, .generation = std.math.maxInt(u64), .head = .{}, .index = .{} };
    const bytes = try f.encodeCommitSlot(t.allocator, value);
    defer t.allocator.free(bytes);
    try t.expect(bytes.len <= c.max_slot_bytes);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const probe = try tmp.dir.createFile(t.io, "heads.bin", .{});
    probe.close(t.io);
    try c.requireSlotSector(t.io, tmp.dir, "heads.bin");
    try c.requireSlotSector(t.io, tmp.dir, "absent.bin");
}

// The durable mark of a shared sync (formal/RuralDurableMark.tla).
const Soft = R.SoftTest(f);
test "soft: sixteen writers on a slow disk find every awaited row after a kill" {
    try Soft.killRuns();
}
test "soft: one sync covers a group, and the mark moves only after it" {
    try Soft.oneSync();
}
test "soft: a group over several files syncs each before the COMMIT" {
    try Soft.severalFiles();
}
test "soft: at the bound the append syncs by itself, and a checkpoint settles" {
    try Soft.bound();
}
test "soft: a failed sync refuses every waiter and the handle" {
    try Soft.failedSync();
}
test "soft: a head swap waits for the rows it may depend on" {
    try Soft.swap();
}
test "soft: recovery cuts at every byte above the mark and at none below it" {
    try Soft.everyByte();
}
test "soft: a power cut at every step keeps the mark's rows, and the group whole or not at all" {
    try Soft.powerCuts();
}
