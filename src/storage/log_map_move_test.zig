//! The map of node states moves when it grows. root-2.5 read a snapshot through its old
//! address after such a move (`stage`) and died at 204 nodes, where the old block is big
//! enough to go back to the system. Smaller maps hid the same read: their old block stays mapped.
//!
//! Here freed memory is closed for reading at once, so a late read ends the test at the first growth (six
//! nodes) with the file and line of the read. Every call is also compared with a model that holds only
//! the head and the kind (own or imported) of each node, and the store is opened again at the end.
const std = @import("std");
const builtin = @import("builtin");
const f = @import("grove_format.zig");
const receipts = @import("receipt_log.zig");
const Log = receipts.Format2(f);
const t = std.testing;
const io = t.io;
const Io = std.Io;

const identity: f.Format = .{ .store_id = @splat(1), .node = "local" };
const at = "2026-12-26T00:00:00Z";
/// Past the growths of the map at 6, 12, 25 and 51 nodes (80 % of 8, 16, 32 and 64).
const max_nodes = 60;

/// Every allocation has pages of its own; a freed one is never used again and cannot be read.
const Closed = struct {
    var live: usize = 0;
    const allocator: std.mem.Allocator = .{ .ptr = undefined, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p = std.heap.page_allocator.rawAlloc(len, alignment, ra) orelse return null;
        live += 1;
        return p;
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        live -= 1;
        if (builtin.os.tag != .linux) return std.heap.page_allocator.rawFree(memory, alignment, ra);
        const linux = std.os.linux;
        const len = std.mem.alignForward(usize, memory.len, std.heap.pageSize());
        _ = linux.madvise(memory.ptr, len, linux.MADV.DONTNEED);
        if (linux.errno(linux.mprotect(memory.ptr, len, .{})) != .SUCCESS) @panic("mprotect");
    }
};
const a = Closed.allocator;

fn writeFile(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}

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

const Model = struct { imported: bool, head: u64 = 0, hash: receipts.Hash = receipts.genesis };

const World = struct {
    log: Log,
    model: [max_nodes]Model = undefined,
    count: usize = 0,

    fn name(buffer: *[8]u8, i: usize) []const u8 {
        return std.fmt.bufPrint(buffer, "n{d}", .{i}) catch unreachable;
    }
    /// The first record of a new node.
    fn add(w: *World, imported: bool, records: usize, soft: bool) !void {
        w.model[w.count] = .{ .imported = imported };
        w.count += 1;
        try w.extend(w.count - 1, records, soft);
    }
    /// `records` more on node `i`: imported in one call, or appended one by one.
    fn extend(w: *World, i: usize, records: usize, soft: bool) !void {
        var buffer: [8]u8 = undefined;
        const node = name(&buffer, i);
        const m = &w.model[i];
        if (m.imported) {
            var rs: [4]receipts.Receipt = undefined;
            for (rs[0..records]) |*r| {
                r.* = .{ .seq = m.head + 1, .prev = m.hash, .hash = try receipts.v1.chainHash(a, node, m.head + 1, m.hash, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
                m.head += 1;
                m.hash = r.hash;
            }
            try t.expectEqual(m.head, try w.log.importSegment(node, rs[0..records]));
            try t.expectError(error.FollowerNode, w.log.append(node, "t", at, "{}"));
        } else for (0..records) |_| {
            const r = if (soft) try w.log.appendSoft(node, "t", at, "{}") else try w.log.append(node, "t", at, "{}");
            defer receipts.freeReceipt(a, r);
            if (soft) try w.log.wait(node, r.seq);
            try t.expectEqual(m.head + 1, r.seq);
            try t.expectEqualSlices(u8, &m.hash, &r.prev);
            m.head = r.seq;
            m.hash = r.hash;
        }
        try t.expectEqual(m.head, try w.log.head(node));
    }
    /// Close, open, and compare every head and kind with the model.
    fn reopen(w: *World, dir: Io.Dir) !void {
        w.log.close();
        w.log = try Log.open(a, io, dir, identity, .{});
        for (w.model[0..w.count], 0..) |m, i| {
            var buffer: [8]u8 = undefined;
            const node = name(&buffer, i);
            const got = try w.log.read(a, node, m.head, 1);
            defer receipts.freeReceipts(a, got);
            try t.expectEqual(@as(usize, 1), got.len);
            try t.expectEqualSlices(u8, &m.hash, &got[0].hash);
            try t.expectEqual(m.head, try w.log.head(node));
            var path: [64]u8 = undefined;
            const mark = try std.fmt.bufPrint(&path, "{s}/{s}", .{ receipts.follower_mark_path, node });
            const marked = if (dir.statFile(io, mark, .{ .follow_symlinks = false })) |_| true else |err| if (err == error.FileNotFound) false else return err;
            try t.expectEqual(m.imported, marked);
        }
    }
};

test "log map move: after every new node a write to a known node, for every node count" {
    const before = Closed.live;
    for ([_]struct { imported: bool, soft: bool }{ .{ .imported = false, .soft = false }, .{ .imported = false, .soft = true }, .{ .imported = true, .soft = false } }) |way| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fixture(tmp.dir);
        var w: World = .{ .log = try Log.open(a, io, tmp.dir, identity, .{}) };
        defer w.log.close();
        for (0..max_nodes) |i| {
            try w.add(way.imported, 1, way.soft);
            try w.extend(i / 2, 1, way.soft);
        }
        try w.reopen(tmp.dir);
    }
    try t.expectEqual(before, Closed.live);
}

test "log map move: random orders and sizes agree with the model, also after an open at any node count" {
    const before = Closed.live;
    for (0..8) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var prng = std.Random.DefaultPrng.init(0x1226 + seed);
        const random = prng.random();
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fixture(tmp.dir);
        var w: World = .{ .log = try Log.open(a, io, tmp.dir, identity, .{}) };
        defer w.log.close();
        const nodes = random.intRangeAtMost(usize, 1, max_nodes);
        while (w.count < nodes) {
            const records = random.intRangeAtMost(usize, 1, 4);
            const soft = random.boolean();
            if (w.count == 0 or random.boolean()) try w.add(random.boolean(), records, soft) else try w.extend(random.uintLessThan(usize, w.count), records, soft);
            if (random.uintLessThan(usize, 16) == 0) try w.reopen(tmp.dir);
        }
        try w.reopen(tmp.dir);
        try w.extend(random.uintLessThan(usize, w.count), 1, false);
    }
    try t.expectEqual(before, Closed.live);
}
