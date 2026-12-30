//! Barrier store: crash at every write, fsync and rename step through the
//! frozen fault seam (store, arena, log, and recovery itself), optionally
//! followed by a simulated power loss of everything still SOFT. After
//! recovery the state must equal some barrier state or later, never a mix.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const ts = @import("storage/tiered_store.zig");
const format = @import("storage/grove_format.zig");
const rlog = @import("storage/receipt_log.zig");
const arena_mod = @import("storage/arena.zig");

const Hash = ts.Hash;
const io = testing.io;

// ---------------------------------------------------------------- helpers

const Counting = struct {
    parent: Allocator,
    allocs: u64 = 0,
    frees: u64 = 0,
    live: i64 = 0,
    fn allocator(self: *Counting) Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }
    const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const p = self.parent.rawAlloc(len, alignment, ra) orelse return null;
        self.allocs += 1;
        self.live += @intCast(len);
        return p;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        if (!self.parent.rawResize(memory, alignment, new_len, ra)) return false;
        self.live += @as(i64, @intCast(new_len)) - @as(i64, @intCast(memory.len));
        return true;
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const p = self.parent.rawRemap(memory, alignment, new_len, ra) orelse return null;
        self.live += @as(i64, @intCast(new_len)) - @as(i64, @intCast(memory.len));
        return p;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ra);
        self.frees += 1;
        self.live -= @intCast(memory.len);
    }
    fn expectClean(self: *const Counting) !void {
        try testing.expectEqual(self.allocs, self.frees);
        try testing.expectEqual(@as(i64, 0), self.live);
    }
};

/// Fails the `at`-th counted step with the action that point allows. A failed
/// step is a crash: the caller abandons the handle and writes nothing more.
const Crasher = struct {
    at: u64 = std.math.maxInt(u64),
    steps: u64 = 0,
    fired: bool = false,
    fn visit(ctx: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        const self: *Crasher = @ptrCast(@alignCast(ctx));
        const action: format.FaultAction = switch (point) {
            .metadata_write, .intent_write, .settled_write => .short_write,
            .parent_create, .page_write, .frame_write, .truncate, .roll_remove => .no_space,
            .file_sync, .directory_sync, .metadata_sync, .publication_sync, .parent_sync, .intent_sync, .intent_directory_sync, .truncate_sync, .roll_directory_sync, .settled_sync, .settled_directory_sync => .sync_failure,
            .metadata_rename => .rename_failure,
            else => return .proceed,
        };
        if (self.fired) return .proceed;
        self.steps += 1;
        if (self.steps == self.at) {
            self.fired = true;
            return action;
        }
        return .proceed;
    }
    fn hook(self: *Crasher) format.FaultHook {
        return .{ .context = self, .visit = visit };
    }
};

const nodes = [_][]const u8{ "n0", "n1" };
const keys = [_][]const u8{ "k0", "k1", "k2" };

const Op = union(enum) { put: u32, swap: u32, append: u32, barrier };

fn buildOps(buf: []Op, rounds: u32, every: u32) []Op {
    var n: usize = 0;
    for (0..rounds) |r| {
        const i: u32 = @intCast(r);
        buf[n] = .{ .put = i };
        buf[n + 1] = .{ .swap = i };
        buf[n + 2] = .{ .append = i };
        n += 3;
        if ((i + 1) % every == 0) {
            buf[n] = .barrier;
            n += 1;
        }
    }
    return buf[0..n];
}

fn blobBytes(buf: *[512]u8, i: u32) []u8 {
    const len: usize = 24 + (@as(usize, i) * 37) % 300;
    for (buf[0..len], 0..) |*b, j| b.* = @truncate(i *% 131 +% @as(u32, @intCast(j)) *% 7 +% 3);
    _ = std.fmt.bufPrint(buf[0..16], "blob-{d:0>10}", .{i}) catch unreachable;
    return buf[0..len];
}
fn blobHash(i: u32) Hash {
    var buf: [512]u8 = undefined;
    return arena_mod.blake3Multihash(blobBytes(&buf, i));
}

const State = struct { heads: [keys.len]?Hash = .{null} ** keys.len, lens: [nodes.len]u64 = .{0} ** nodes.len };

const Reference = struct {
    ops: []const Op,
    states: []State,
    /// op index of barrier w (1-based barrier numbers at [w-1]).
    barrier_op: []usize,
    /// op index of each put.
    blob_op: []usize,
    receipts: [nodes.len][]Hash,
    steps: u64,
    fn deinit(self: *Reference, a: Allocator) void {
        a.free(self.states);
        a.free(self.barrier_op);
        a.free(self.blob_op);
        for (self.receipts) |r| a.free(r);
    }
    fn stateOfBarrier(self: *const Reference, w: u64) usize {
        return if (w == 0) 0 else self.barrier_op[@intCast(w - 1)] + 1;
    }
    fn blobSoft(self: *const Reference, i: usize, w: u64) bool {
        return w == 0 or self.blob_op[i] > self.barrier_op[@intCast(w - 1)];
    }
};

const Progress = struct { completed: usize = 0, barriers: u64 = 0 };

fn runOps(store: *ts.TieredStore, ops: []const Op, states: ?[]const State, progress: *Progress) !void {
    var current: State = .{};
    for (ops, 0..) |op, index| {
        const before = if (states) |s| s[index] else current;
        switch (op) {
            .put => |i| {
                var buf: [512]u8 = undefined;
                _ = try store.put(blobBytes(&buf, i));
            },
            .swap => |i| {
                const k = i % keys.len;
                switch (try store.swap(keys[k], before.heads[k], blobHash(i))) {
                    .swapped => {},
                    .mismatch => return error.TestUnexpectedResult,
                }
                current.heads[k] = blobHash(i);
            },
            .append => |i| {
                const n = i % nodes.len;
                var body: [96]u8 = undefined;
                const hex = arena_mod.hexName(blobHash(i));
                const text = try std.fmt.bufPrint(&body, "landing {d} {s}", .{ i, hex[0..16] });
                _ = try store.append(nodes[n], "land", "t", text);
                current.lens[n] += 1;
            },
            .barrier => {
                _ = try store.barrier();
                progress.barriers += 1;
            },
        }
        progress.completed = index + 1;
    }
}

fn buildReference(a: Allocator, dir: Io.Dir, ops: []const Op, options: ts.Options) !Reference {
    var store = try ts.TieredStore.open(a, io, dir, "ref", options);
    defer store.close();
    var crasher: Crasher = .{};
    const hook = crasher.hook();
    store.attachFaults(format, &hook);
    var states = try a.alloc(State, ops.len + 1);
    errdefer a.free(states);
    var barrier_op: std.ArrayList(usize) = .empty;
    errdefer barrier_op.deinit(a);
    var blob_op: std.ArrayList(usize) = .empty;
    errdefer blob_op.deinit(a);
    states[0] = .{};
    var progress: Progress = .{};
    for (ops, 0..) |op, index| {
        states[index + 1] = states[index];
        try runOps(&store, ops[index .. index + 1], states[index .. index + 1], &progress);
        switch (op) {
            .put => try blob_op.append(a, index),
            .swap => |i| states[index + 1].heads[i % keys.len] = blobHash(i),
            .append => |i| states[index + 1].lens[i % nodes.len] += 1,
            .barrier => try barrier_op.append(a, index),
        }
    }
    try testing.expect(!crasher.fired);
    var receipts: [nodes.len][]Hash = undefined;
    var filled: usize = 0;
    errdefer for (receipts[0..filled]) |r| a.free(r);
    for (nodes, 0..) |node, n| {
        const rs = try store.read(a, node, 1, std.math.maxInt(u32));
        defer rlog.freeReceipts(a, rs);
        receipts[n] = try a.alloc(Hash, rs.len);
        filled += 1;
        for (rs, 0..) |r, j| receipts[n][j] = r.hash;
        try testing.expectEqual(states[ops.len].lens[n], rs.len);
    }
    return .{ .ops = ops, .states = states, .barrier_op = try barrier_op.toOwnedSlice(a), .blob_op = try blob_op.toOwnedSlice(a), .receipts = receipts, .steps = crasher.steps };
}

/// Full arena scan: every blob file must hash to its name.
fn scanArena(a: Allocator, root: Io.Dir) !u64 {
    _ = a;
    const arena = try root.openDir(io, "arena", .{ .iterate = true });
    defer arena.close(io);
    var count: u64 = 0;
    var it = arena.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory or entry.name.len != 2) continue;
        const shard = try arena.openDir(io, entry.name, .{ .iterate = true });
        defer shard.close(io);
        var blobs = shard.iterate();
        while (try blobs.next(io)) |blob| {
            if (blob.kind != .file or blob.name.len != 68) continue;
            const file = try shard.openFile(io, blob.name, .{});
            defer file.close(io);
            const size = (try file.stat(io)).size;
            var buf: [4096]u8 = undefined;
            try testing.expect(size <= buf.len);
            try testing.expectEqual(size, try file.readPositionalAll(io, buf[0..@intCast(size)], 0));
            const got = arena_mod.hexName(arena_mod.blake3Multihash(buf[0..@intCast(size)]));
            try testing.expectEqualStrings(blob.name, &got);
            count += 1;
        }
    }
    return count;
}

const Mode = enum { process, power };

/// Simulated power loss: everything above the on-disk watermark may be
/// lost or torn; nothing at or below it is touched.
fn powerLoss(a: Allocator, root: Io.Dir, ref: *const Reference, progress: Progress, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    var wm = try ts.readWatermark(a, io, root);
    defer wm.deinit(a);
    if (root.openDir(io, "log", .{})) |log| {
        defer log.close(io);
        for (nodes) |name| {
            const node = log.openDir(io, name, .{}) catch continue;
            defer node.close(io);
            const e = wm.find(name);
            const ws: u32 = if (e) |x| x.segment else 1;
            const wo: u64 = if (e) |x| x.offset else 0;
            var highest: u32 = ws;
            while (true) {
                var buf: [14]u8 = undefined;
                const next = std.fmt.bufPrint(&buf, "seg-{d:0>6}.log", .{highest + 1}) catch unreachable;
                _ = node.statFile(io, next, .{}) catch break;
                highest += 1;
            }
            const mode = rng.uintLessThan(u8, 5);
            if (mode == 0) continue;
            const s: u32 = if (mode == 1 or mode == 4) highest else ws + rng.uintLessThan(u32, highest - ws + 1);
            var buf: [14]u8 = undefined;
            const seg = std.fmt.bufPrint(&buf, "seg-{d:0>6}.log", .{s}) catch unreachable;
            const file = node.openFile(io, seg, .{ .mode = .read_write }) catch continue;
            defer file.close(io);
            const size = (try file.stat(io)).size;
            const floor: u64 = if (s == ws) wo else 0;
            if (size > floor) try file.setLength(io, floor + rng.uintLessThan(u64, size - floor + 1));
            if (mode == 4) {
                var junk: [97]u8 = undefined;
                rng.bytes(&junk);
                const len = (try file.stat(io)).size;
                try file.writePositionalAll(io, junk[0 .. 1 + rng.uintLessThan(usize, junk.len)], len);
            }
            if (mode == 3) {
                var t = s + 1;
                while (t <= highest) : (t += 1) {
                    var b2: [14]u8 = undefined;
                    node.deleteFile(io, std.fmt.bufPrint(&b2, "seg-{d:0>6}.log", .{t}) catch unreachable) catch {};
                }
            }
        }
    } else |_| {}
    if (root.openDir(io, "arena", .{})) |arena| {
        defer arena.close(io);
        for (ref.blob_op, 0..) |op_index, i| {
            if (op_index >= progress.completed + 1) break;
            if (!ref.blobSoft(i, wm.barrier)) continue;
            const hex = arena_mod.hexName(blobHash(@intCast(i)));
            var path: [71]u8 = undefined;
            path[0..2].* = hex[4..6].*;
            path[2] = '/';
            path[3..].* = hex;
            switch (rng.uintLessThan(u8, 5)) {
                0 => {},
                1 => arena.deleteFile(io, &path) catch {},
                2, 3, 4 => |m| {
                    const file = arena.openFile(io, &path, .{ .mode = .read_write }) catch continue;
                    defer file.close(io);
                    const size = (try file.stat(io)).size;
                    if (m == 2) try file.setLength(io, 0) else if (m == 3) try file.setLength(io, size / 2) else if (size > 0) {
                        const at = rng.uintLessThan(u64, size);
                        var byte: [1]u8 = undefined;
                        _ = try file.readPositionalAll(io, &byte, at);
                        byte[0] ^= 0x5a;
                        try file.writePositionalAll(io, &byte, at);
                    }
                },
                else => unreachable,
            }
        }
        try arena.writeFile(io, .{ .sub_path = "tmp-0123456789abcdef", .data = "torn temp" });
    } else |_| {}
    try root.writeFile(io, .{ .sub_path = ts.watermark_temp, .data = "RTIERWM1 torn" });
    if (root.openDir(io, "log", .{})) |log| {
        defer log.close(io);
        try log.writeFile(io, .{ .sub_path = "heads.bin.tmp", .data = "RHEADS02 torn" });
    } else |_| {}
}

/// The recovered state is a barrier state or later, never a mix.
fn verify(a: Allocator, store: *ts.TieredStore, root: Io.Dir, ref: *const Reference, progress: Progress) !void {
    const wm = store.hardBarrier();
    const in_flight_barrier = progress.completed < ref.ops.len and ref.ops[progress.completed] == .barrier;
    try testing.expect(wm >= progress.barriers);
    try testing.expect(wm <= progress.barriers + @intFromBool(in_flight_barrier));
    const lo = ref.stateOfBarrier(wm);
    const hi = @min(progress.completed + 1, ref.ops.len);
    for (nodes, 0..) |node, n| {
        const len = try store.head(node);
        try testing.expect(len >= ref.states[lo].lens[n]);
        try testing.expect(len <= ref.states[hi].lens[n]);
        if (len == 0) continue;
        const rs = try store.read(a, node, 1, len);
        defer rlog.freeReceipts(a, rs);
        try testing.expectEqual(len, rs.len);
        for (rs, 0..) |r, j| try testing.expectEqualSlices(u8, &ref.receipts[n][j], &r.hash);
    }
    var heads: [keys.len]?Hash = undefined;
    for (keys, 0..) |k, i| heads[i] = try store.getHead(k);
    var matched = false;
    for (ref.states[lo .. hi + 1]) |s| {
        var same = true;
        for (s.heads, heads) |x, y| {
            if ((x == null) != (y == null)) same = false else if (x) |xv| same = same and std.mem.eql(u8, &xv, &y.?);
        }
        matched = matched or same;
    }
    try testing.expect(matched);
    for (heads) |h| if (h) |hash| {
        const bytes = try store.get(a, hash);
        defer a.free(bytes);
        try testing.expectEqualSlices(u8, &hash, &arena_mod.blake3Multihash(bytes));
    };
    for (ref.blob_op, 0..) |_, i| {
        if (ref.blobSoft(i, wm)) continue;
        const bytes = try store.get(a, blobHash(@intCast(i)));
        a.free(bytes);
    }
    _ = try scanArena(a, root);
    // The reopened store keeps working and can HARD-land again.
    var buf: [512]u8 = undefined;
    const extra = try store.put(blobBytes(&buf, 100_000));
    _ = try store.append("n0", "land", "t", "after recovery");
    _ = try store.swap("k0", heads[0], extra);
    try testing.expectEqual(wm + 1, try store.barrier());
}

const Totals = struct { runs: u64 = 0, cut_bytes: u64 = 0, segments_removed: u64 = 0, blobs_removed: u64 = 0, heads_restored: u64 = 0, soft_kept: u64 = 0, hard_above_barrier: u64 = 0 };

fn crashMatrix(name: []const u8, rounds: u32, every: u32, options: ts.Options, mode: Mode, stride: u64) !Totals {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    var totals: Totals = .{};
    {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var op_buf: [256]Op = undefined;
        const ops = buildOps(&op_buf, rounds, every);
        var ref = try buildReference(a, tmp.dir, ops, options);
        defer ref.deinit(a);
        var k: u64 = 1;
        while (k <= ref.steps) : (k += stride) {
            var run_name: [32]u8 = undefined;
            const sub = try std.fmt.bufPrint(&run_name, "run-{d}", .{k});
            var crasher: Crasher = .{ .at = k };
            var progress: Progress = .{};
            {
                var store = try ts.TieredStore.open(a, io, tmp.dir, sub, options);
                defer store.close();
                const hook = crasher.hook();
                store.attachFaults(format, &hook);
                if (runOps(&store, ops, ref.states, &progress)) |_| return error.TestUnexpectedResult else |_| {}
                try testing.expect(crasher.fired);
                try testing.expectError(error.Poisoned, store.put("refused after a crash"));
            }
            const root = try tmp.dir.openDir(io, sub, .{});
            defer root.close(io);
            if (mode == .power) try powerLoss(a, root, &ref, progress, k *% 0x9e3779b97f4a7c15 +% rounds);
            var store = try ts.TieredStore.open(a, io, tmp.dir, sub, options);
            defer store.close();
            const r = store.recovery;
            totals.runs += 1;
            totals.cut_bytes += r.bytes_cut;
            totals.segments_removed += r.segments_removed;
            totals.blobs_removed += r.blobs_removed;
            totals.heads_restored += @intFromBool(r.heads_restored);
            totals.soft_kept += r.receipts_kept;
            totals.hard_above_barrier += @intFromBool(store.hardBarrier() > progress.barriers);
            try verify(a, &store, root, &ref, progress);
            try tmp.dir.deleteTree(io, sub);
        }
        std.debug.print("barrier {s} {s}: steps={d} runs={d} cut_bytes={d} segments_removed={d} blobs_removed={d} heads_restored={d} soft_receipts_kept={d} watermark_ahead={d}\n", .{ name, @tagName(mode), ref.steps, totals.runs, totals.cut_bytes, totals.segments_removed, totals.blobs_removed, totals.heads_restored, totals.soft_kept, totals.hard_above_barrier });
    }
    try counting.expectClean();
    std.debug.print("barrier {s} {s}: allocations={d} frees={d} leaks=0\n", .{ name, @tagName(mode), counting.allocs, counting.frees });
    return totals;
}

const small_segments: ts.Options = .{ .segment_bytes = 600 };

// ---------------------------------------------------------------- watermark codec

fn sampleWatermark(a: Allocator) !ts.Watermark {
    var entries = try a.alloc(ts.Entry, 2);
    entries[0] = .{ .node = try a.dupe(u8, "alpha"), .segment = 3, .offset = 77, .seq = 9, .hash = arena_mod.blake3Multihash("a") };
    entries[1] = .{ .node = try a.dupe(u8, "beta"), .segment = 1, .offset = 5, .seq = 1, .hash = arena_mod.blake3Multihash("b") };
    var heads: [8 + 2 + 2 + 34 + 32]u8 = undefined;
    @memcpy(heads[0..8], "RHEADS02");
    std.mem.writeInt(u16, heads[8..10], 2, .little);
    @memcpy(heads[10..12], "k0");
    heads[12..46].* = arena_mod.blake3Multihash("x");
    std.crypto.hash.sha2.Sha256.hash(heads[0..46], heads[46..78], .{});
    return .{ .barrier = 42, .started_ns = 1234, .entries = entries, .heads = try a.dupe(u8, &heads) };
}

test "watermark round trip" {
    const a = testing.allocator;
    var wm = try sampleWatermark(a);
    defer wm.deinit(a);
    const bytes = try ts.encodeWatermark(a, wm);
    defer a.free(bytes);
    var back = try ts.decodeWatermark(a, bytes);
    defer back.deinit(a);
    try testing.expectEqual(@as(u64, 42), back.barrier);
    try testing.expectEqual(@as(i64, 1234), back.started_ns);
    try testing.expectEqual(@as(usize, 2), back.entries.len);
    try testing.expectEqualStrings("alpha", back.entries[0].node);
    try testing.expectEqual(@as(u64, 77), back.entries[0].offset);
    try testing.expectEqualSlices(u8, wm.heads, back.heads);
    try testing.expect(back.find("beta") != null and back.find("gamma") == null);
}

test "watermark rejects every truncation" {
    const a = testing.allocator;
    var wm = try sampleWatermark(a);
    defer wm.deinit(a);
    const bytes = try ts.encodeWatermark(a, wm);
    defer a.free(bytes);
    for (0..bytes.len) |len| try testing.expectError(error.Corrupt, ts.decodeWatermark(a, bytes[0..len]));
}

test "watermark rejects every single bit flip" {
    const a = testing.allocator;
    var wm = try sampleWatermark(a);
    defer wm.deinit(a);
    const bytes = try ts.encodeWatermark(a, wm);
    defer a.free(bytes);
    for (0..bytes.len) |i| {
        bytes[i] ^= 0x10;
        try testing.expectError(error.Corrupt, ts.decodeWatermark(a, bytes));
        bytes[i] ^= 0x10;
    }
}

fn resealed(a: Allocator, wm: ts.Watermark) ![]u8 {
    return ts.encodeWatermark(a, wm);
}

test "watermark rejects hostile but well sealed records" {
    const a = testing.allocator;
    var wm = try sampleWatermark(a);
    defer wm.deinit(a);
    // Unsorted entries.
    std.mem.swap(ts.Entry, &wm.entries[0], &wm.entries[1]);
    var bytes = try resealed(a, wm);
    try testing.expectError(error.Corrupt, ts.decodeWatermark(a, bytes));
    a.free(bytes);
    std.mem.swap(ts.Entry, &wm.entries[0], &wm.entries[1]);
    // Zero segment, zero offset, zero seq, invalid node name.
    const saved = wm.entries[0];
    for (0..4) |case| {
        wm.entries[0] = saved;
        switch (case) {
            0 => wm.entries[0].segment = 0,
            1 => wm.entries[0].offset = 0,
            2 => wm.entries[0].seq = 0,
            else => wm.entries[0].node[0] = '/',
        }
        bytes = try resealed(a, wm);
        defer a.free(bytes);
        try testing.expectError(error.Corrupt, ts.decodeWatermark(a, bytes));
    }
    wm.entries[0].node[0] = 'a';
    wm.entries[0] = saved;
    // Heads snapshot that is not RHEADS02.
    wm.heads[0] = 'X';
    bytes = try resealed(a, wm);
    defer a.free(bytes);
    try testing.expectError(error.Corrupt, ts.decodeWatermark(a, bytes));
}

test "watermark rejects a huge entry count without allocating it" {
    const a = testing.allocator;
    var bytes: [8 + 8 + 8 + 4 + 4 + 32 + 32]u8 = @splat(0);
    @memcpy(bytes[0..8], ts.watermark_magic);
    std.mem.writeInt(u32, bytes[24..28], std.math.maxInt(u32), .little);
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
    try testing.expectError(error.Corrupt, ts.decodeWatermark(a, &bytes));
}

// ---------------------------------------------------------------- store behaviour

test "fresh store recovers to the empty watermark" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try ts.TieredStore.open(testing.allocator, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 0), store.hardBarrier());
    try testing.expectEqual(@as(u64, 0), try store.head("n0"));
    try testing.expectEqual(@as(?Hash, null), try store.getHead("k0"));
}

test "barrier makes landings HARD and reopen sees them" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    const h = blk: {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        const h = try store.put("hello");
        _ = try store.append("n0", "land", "t", "one");
        try testing.expect((try store.swap("k0", null, h)) == .swapped);
        try testing.expectEqual(@as(u64, 1), try store.barrier());
        break :blk h;
    };
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 1), store.hardBarrier());
    try testing.expectEqual(@as(u64, 1), try store.head("n0"));
    try testing.expectEqualSlices(u8, &h, &(try store.getHead("k0")).?);
    var wm = try ts.readWatermark(a, io, store.root);
    defer wm.deinit(a);
    try testing.expectEqual(@as(u64, 1), wm.find("n0").?.seq);
    try testing.expect(wm.heads.len > 0);
}

test "SOFT landings survive a process crash (clean reopen keeps the valid chain)" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        _ = try store.append("n0", "land", "t", "hard");
        _ = try store.barrier();
        _ = try store.append("n0", "land", "t", "soft 1");
        _ = try store.append("n0", "land", "t", "soft 2");
        _ = try store.put("soft blob");
    }
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 3), try store.head("n0"));
    try testing.expectEqual(@as(u64, 2), store.recovery.receipts_kept);
    try testing.expectEqual(@as(u64, 0), store.recovery.bytes_cut);
    try testing.expectEqual(@as(u64, 0), store.recovery.blobs_removed);
}

test "barrier with nothing dirty still publishes the next watermark" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try ts.TieredStore.open(testing.allocator, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 1), try store.barrier());
    try testing.expectEqual(@as(u64, 2), try store.barrier());
    _ = try store.append("n1", "land", "t", "x");
    try testing.expectEqual(@as(u64, 3), try store.barrier());
    try testing.expectEqual(@as(u64, 4), try store.barrier());
    try testing.expectEqual(@as(u64, 1), store.watermark.find("n1").?.seq);
}

fn segPath(buf: *[32]u8, node: []const u8, n: u32) []const u8 {
    return std.fmt.bufPrint(buf, "s/log/{s}/seg-{d:0>6}.log", .{ node, n }) catch unreachable;
}

test "recovery cuts a torn tail and removes later segments" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", small_segments);
        defer store.close();
        _ = try store.append("n0", "land", "t", "hard");
        _ = try store.barrier();
        for (0..12) |_| _ = try store.append("n0", "land", "t", "soft receipt body");
    }
    var buf: [32]u8 = undefined;
    // Tear segment 2 in the middle of a frame; segments 3+ stay behind it.
    const file = try tmp.dir.openFile(io, segPath(&buf, "n0", 2), .{ .mode = .read_write });
    const size = (try file.stat(io)).size;
    try file.setLength(io, size - 7);
    file.close(io);
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", small_segments);
    defer store.close();
    try testing.expect(store.recovery.bytes_cut > 0);
    try testing.expect(store.recovery.segments_removed >= 1);
    const head = try store.head("n0");
    try testing.expect(head >= 1 and head < 13);
    _ = tmp.dir.statFile(io, segPath(&buf, "n0", 3), .{}) catch |err| {
        try testing.expectEqual(error.FileNotFound, err);
        return;
    };
    return error.TestUnexpectedResult;
}

test "recovery cuts garbage appended after the last frame" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        _ = try store.append("n0", "land", "t", "one");
        _ = try store.barrier();
        _ = try store.append("n0", "land", "t", "two");
    }
    var buf: [32]u8 = undefined;
    const file = try tmp.dir.openFile(io, segPath(&buf, "n0", 1), .{ .mode = .read_write });
    const size = (try file.stat(io)).size;
    try file.writePositionalAll(io, "RURALWAL garbage that is not a frame" ** 3, size);
    file.close(io);
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 2), try store.head("n0"));
    try testing.expectEqual(@as(u64, 36 * 3), store.recovery.bytes_cut);
}

test "recovery deletes a SOFT blob whose BLAKE3 fails and keeps HARD ones" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var hard: Hash = undefined;
    var soft: Hash = undefined;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        hard = try store.put("hard blob");
        _ = try store.barrier();
        soft = try store.put("soft blob");
    }
    const hex = arena_mod.hexName(soft);
    var path: [80]u8 = undefined;
    const p = try std.fmt.bufPrint(&path, "s/arena/{s}/{s}", .{ hex[4..6], &hex });
    try tmp.dir.writeFile(io, .{ .sub_path = p, .data = "torn" });
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 1), store.recovery.blobs_removed);
    try testing.expect(!try store.arena.has(soft));
    const bytes = try store.get(a, hard);
    defer a.free(bytes);
    try testing.expectEqualStrings("hard blob", bytes);
}

test "recovery restores the heads snapshot when heads name a missing object" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var first: Hash = undefined;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        first = try store.put("first");
        _ = try store.swap("k0", null, first);
        _ = try store.barrier();
        const second = try store.put("second");
        _ = try store.swap("k0", first, second);
        const hex = arena_mod.hexName(second);
        var path: [80]u8 = undefined;
        try tmp.dir.deleteFile(io, try std.fmt.bufPrint(&path, "s/arena/{s}/{s}", .{ hex[4..6], &hex }));
    }
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expect(store.recovery.heads_restored);
    try testing.expectEqualSlices(u8, &first, &(try store.getHead("k0")).?);
}

test "recovery restores heads when the heads file is damaged" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var first: Hash = undefined;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        first = try store.put("first");
        _ = try store.swap("k0", null, first);
        _ = try store.barrier();
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "s/log/heads.bin", .data = "RHEADS02 damaged" });
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expect(store.recovery.heads_restored);
    try testing.expectEqualSlices(u8, &first, &(try store.getHead("k0")).?);
}

test "recovery folds an unreadable journal's generation into the restored base (RS-02)" {
    const hj = rlog.heads_journal;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var first: Hash = undefined;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        first = try store.put("first");
        _ = try store.swap("k0", null, first);
        _ = try store.barrier();
    }
    var old_gen: u64 = 0;
    {
        const base = try tmp.dir.readFileAlloc(io, "s/log/heads.bin", a, .limited(hj.max_base_bytes));
        defer a.free(base);
        if (std.mem.eql(u8, base[0..8], hj.base_v3_magic)) old_gen = std.mem.readInt(u64, base[8..16], .little);
    }
    // A journal one generation ahead (sealed header + a record removing k0), made
    // unreadable by an oversize tail; the base is damaged so recovery must restore.
    const jgen = old_gen + 1;
    const ops = [_]hj.Op{.{ .key = "k0", .new = null }};
    var journal: [hj.header_bytes + 4 + 9 + 2 + 2 + 1 + 34 + 32]u8 = undefined;
    journal[0..hj.header_bytes].* = hj.encodeHeader(jgen);
    hj.encodeRecord(journal[hj.header_bytes..], 1, &ops);
    try tmp.dir.writeFile(io, .{ .sub_path = "s/log/heads.journal", .data = &journal });
    {
        const f = try tmp.dir.openFile(io, "s/log/heads.journal", .{ .mode = .read_write });
        defer f.close(io);
        try f.setLength(io, hj.max_journal_bytes + 1);
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "s/log/heads.bin", .data = "RHEADS02 damaged" });
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        try testing.expect(store.recovery.heads_restored);
        try testing.expectEqualSlices(u8, &first, &(try store.getHead("k0")).?);
    }
    const base = try tmp.dir.readFileAlloc(io, "s/log/heads.bin", a, .limited(hj.max_base_bytes));
    defer a.free(base);
    try testing.expect(std.mem.readInt(u64, base[8..16], .little) > jgen);
    // Crash before the journal delete, with the journal readable again: it is stale and
    // must not replay over the restored heads.
    try tmp.dir.writeFile(io, .{ .sub_path = "s/log/heads.journal", .data = &journal });
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqualSlices(u8, &first, &(try store.getHead("k0")).?);
}

test "recovery removes temp leftovers" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        _ = try store.swap("k0", null, try store.put("x"));
        _ = try store.barrier();
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "s/WATERMARK.tmp", .data = "x" });
    try tmp.dir.writeFile(io, .{ .sub_path = "s/log/heads.bin.tmp", .data = "x" });
    try tmp.dir.writeFile(io, .{ .sub_path = "s/arena/tmp-00112233aabbccdd", .data = "x" });
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    try testing.expectEqual(@as(u64, 3), store.recovery.temps_removed);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "s/WATERMARK.tmp", .{}));
}

test "recovery is idempotent" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", small_segments);
        defer store.close();
        _ = try store.append("n0", "land", "t", "hard");
        _ = try store.barrier();
        for (0..9) |_| _ = try store.append("n0", "land", "t", "soft receipt body");
    }
    var buf: [32]u8 = undefined;
    const file = try tmp.dir.openFile(io, segPath(&buf, "n0", 2), .{ .mode = .read_write });
    try file.setLength(io, 70);
    file.close(io);
    const root = try tmp.dir.openDir(io, "s", .{});
    defer root.close(io);
    const first = try ts.recover(a, io, root, small_segments);
    const second = try ts.recover(a, io, root, small_segments);
    try testing.expect(first.bytes_cut > 0);
    try testing.expectEqual(@as(u64, 0), second.bytes_cut);
    try testing.expectEqual(@as(u64, 0), second.segments_removed);
    try testing.expectEqual(first.receipts_kept, second.receipts_kept);
}

test "lost HARD bytes are an error, never a silent reset" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        _ = try store.append("n0", "land", "t", "one");
        _ = try store.append("n0", "land", "t", "two");
        _ = try store.barrier();
    }
    var buf: [32]u8 = undefined;
    const file = try tmp.dir.openFile(io, segPath(&buf, "n0", 1), .{ .mode = .read_write });
    try file.setLength(io, 10);
    file.close(io);
    try testing.expectError(error.HardLandingLost, ts.TieredStore.open(a, io, tmp.dir, "s", .{}));
    try tmp.dir.deleteTree(io, "s/log/n0");
    try testing.expectError(error.HardLandingLost, ts.TieredStore.open(a, io, tmp.dir, "s", .{}));
}

test "a damaged watermark is an error, never a silent reset" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    {
        var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
        defer store.close();
        _ = try store.barrier();
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "s/WATERMARK", .data = "RTIERWM1 damaged" });
    try testing.expectError(error.Corrupt, ts.TieredStore.open(a, io, tmp.dir, "s", .{}));
}

test "a failed step poisons the handle until reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var store = try ts.TieredStore.open(a, io, tmp.dir, "s", .{});
    defer store.close();
    var crasher: Crasher = .{ .at = 1 };
    const hook = crasher.hook();
    store.attachFaults(format, &hook);
    try testing.expectError(error.NoSpaceLeft, store.append("n0", "land", "t", "x"));
    try testing.expectError(error.Poisoned, store.barrier());
    try testing.expectError(error.Poisoned, store.head("n0"));
}

// ---------------------------------------------------------------- crash matrices

test "crash matrix: every step, process crash, one segment" {
    const t = try crashMatrix("one-segment", 7, 2, .{}, .process, 1);
    try testing.expect(t.runs >= 100);
    try testing.expectEqual(@as(u64, 0), t.blobs_removed);
}

test "crash matrix: every step, power loss, one segment" {
    const t = try crashMatrix("one-segment", 7, 2, .{}, .power, 1);
    try testing.expect(t.runs >= 100);
    try testing.expect(t.blobs_removed > 0 and t.cut_bytes > 0 and t.heads_restored > 0);
}

test "crash matrix: every step, process crash, rolling segments" {
    const t = try crashMatrix("rolling", 8, 3, small_segments, .process, 1);
    try testing.expect(t.runs >= 100);
}

test "crash matrix: every step, power loss, rolling segments" {
    const t = try crashMatrix("rolling", 8, 3, small_segments, .power, 1);
    try testing.expect(t.runs >= 100);
    try testing.expect(t.segments_removed > 0);
}

test "crash matrix: barrier every round, power loss" {
    const t = try crashMatrix("every-round", 5, 1, small_segments, .power, 1);
    try testing.expect(t.runs >= 60);
}

test "crash inside recovery, then recover again" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    var crashes: u64 = 0;
    {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var op_buf: [64]Op = undefined;
        const ops = buildOps(&op_buf, 6, 2);
        var ref = try buildReference(a, tmp.dir, ops, small_segments);
        defer ref.deinit(a);
        var k: u64 = 3;
        while (k <= ref.steps) : (k += 11) {
            var r: u64 = 1;
            while (true) : (r += 1) {
                var run_name: [32]u8 = undefined;
                const sub = try std.fmt.bufPrint(&run_name, "rec-{d}-{d}", .{ k, r });
                var progress: Progress = .{};
                {
                    var crasher: Crasher = .{ .at = k };
                    var store = try ts.TieredStore.open(a, io, tmp.dir, sub, small_segments);
                    defer store.close();
                    const hook = crasher.hook();
                    store.attachFaults(format, &hook);
                    if (runOps(&store, ops, ref.states, &progress)) |_| return error.TestUnexpectedResult else |_| {}
                }
                const root = try tmp.dir.openDir(io, sub, .{});
                defer root.close(io);
                try powerLoss(a, root, &ref, progress, k);
                var rc: Crasher = .{ .at = r };
                const rhook = rc.hook();
                _ = ts.recoverWithFaults(a, io, root, small_segments, format, &rhook) catch {};
                var store = try ts.TieredStore.open(a, io, tmp.dir, sub, small_segments);
                defer store.close();
                try verify(a, &store, root, &ref, progress);
                try tmp.dir.deleteTree(io, sub);
                if (!rc.fired) break;
                crashes += 1;
            }
        }
    }
    try counting.expectClean();
    std.debug.print("barrier recovery-crash: crashes_inside_recovery={d} leaks=0\n", .{crashes});
    try testing.expect(crashes > 10);
}
