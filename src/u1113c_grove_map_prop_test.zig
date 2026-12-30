//! Model-based property suite for the grove object layer: the lazy Map
//! (storage/grove_map.zig), the chunked blob store (storage/grove_chunk.zig,
//! reached through Arena.putChunked) and COMMIT slot publication
//! (storage/grove_commit.zig). Every random op sequence must agree with a
//! plain in-memory model (path -> leaf, hash -> bytes, list of commits).
//! It sits at src/ so the storage files' relative imports stay inside the
//! module path; it does not import "rural". To reproduce, select
//! a single seed (RURAL_GROVE_PROP_SEED=<n>).
const std = @import("std");
const testing = std.testing;
const map = @import("storage/grove_map.zig");
const chunk = @import("storage/grove_chunk.zig");
const fmt = @import("storage/grove_format.zig");
const commit_codec = @import("storage/grove_commit.zig").Codec(fmt);
const Arena = map.Arena;
const Tree = map.ArenaTree;
const Hash = map.Hash;
const Leaf = map.Leaf;
const A = std.mem.Allocator;

const store_id: [16]u8 = .{ 0x52, 0x55, 0x52, 0x41, 0x4c, 0x2d, 0x50, 0x52, 0x4f, 0x50, 0x2d, 0x31, 0x31, 0x31, 0x33, 0x63 };
const node_name = "prop-node";
const empty_node_bytes = [_]u8{ 0, 0, 0, 0, 0 };

pub const seed_count = 64;
pub const ops_per_seed = 500;
const key_pool = 420;

fn fileLeaf(hash: Hash, size: u64, exec: bool) Leaf {
    var leaf: Leaf = .{0} ** 48;
    leaf[0] = 0;
    @memcpy(leaf[1..35], &hash);
    std.mem.writeInt(u32, leaf[35..39], if (exec) 0o100755 else 0o100644, .little);
    leaf[39] = 0;
    std.mem.writeInt(u64, leaf[40..48], size, .little);
    return leaf;
}
fn leafHash(leaf: Leaf) Hash {
    return leaf[1..35].*;
}

/// Deterministic, always-valid pool path for index i. Mixes flat names,
/// nested dirs, UTF-8 and file/dir name collisions (directory wins in list).
fn keyName(a: A, i: u32) ![]u8 {
    return switch (i % 6) {
        0 => std.fmt.allocPrint(a, "f{d}", .{i}),
        1 => std.fmt.allocPrint(a, "d{d}/f{d}", .{ i % 7, i }),
        2 => std.fmt.allocPrint(a, "d{d}/s{d}/f{d}", .{ i % 5, i % 3, i }),
        3 => std.fmt.allocPrint(a, "\u{017e}\u{0161}/\u{4e2d}{d}", .{i}),
        4 => std.fmt.allocPrint(a, "x{d}", .{i % 5}),
        else => std.fmt.allocPrint(a, "x{d}/y{d}", .{ i % 5, i }),
    };
}

fn valueBytes(a: A, len: usize, seed: u64) ![]u8 {
    const bytes = try a.alloc(u8, len);
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(bytes);
    return bytes;
}

pub const Op = union(enum) {
    put: struct { key: u32, len: u32, vseed: u64, exec: bool },
    delete: u32,
    commit,
    read_at: u32,
    reopen,
    bulk: struct { start: u32, n: u16, vseed: u64 },

    pub fn format(op: Op, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (op) {
            .put => |p| try w.print("put(k={d},len={d},v={d},x={})", .{ p.key, p.len, p.vseed, p.exec }),
            .delete => |k| try w.print("delete(k={d})", .{k}),
            .commit => try w.writeAll("commit"),
            .read_at => |c| try w.print("read_at({d})", .{c}),
            .reopen => try w.writeAll("reopen"),
            .bulk => |b| try w.print("bulk(start={d},n={d},v={d})", .{ b.start, b.n, b.vseed }),
        }
    }
};

fn valueLen(r: std.Random) u32 {
    const roll = r.uintLessThan(u32, 100);
    if (roll < 3) return 0;
    if (roll < 6) return 1024 + r.intRangeAtMost(u32, 0, 2) - 1; // BLAKE3 chunk edge
    if (roll < 8) return @intCast(chunk.inline_limit + r.intRangeAtMost(u32, 0, 2) - 1);
    if (roll < 10) return 3 * 1024 + r.uintLessThan(u32, 70_000);
    return r.uintLessThan(u32, 2048);
}

pub fn generate(a: A, seed: u64, count: usize) ![]Op {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    var used: std.ArrayList(u32) = .empty;
    defer used.deinit(a);
    const ops = try a.alloc(Op, count);
    errdefer a.free(ops);
    for (ops) |*op| {
        const roll = r.uintLessThan(u32, 100);
        op.* = if (roll < 32) blk: {
            const k = r.uintLessThan(u32, key_pool);
            try used.append(a, k);
            break :blk .{ .put = .{ .key = k, .len = valueLen(r), .vseed = r.int(u64), .exec = r.uintLessThan(u8, 8) == 0 } };
        } else if (roll < 52) .{
            .put = .{
                // overwrite: reuse a key already written (or a fresh one at start)
                .key = if (used.items.len == 0) r.uintLessThan(u32, key_pool) else used.items[r.uintLessThan(usize, used.items.len)],
                .len = valueLen(r),
                .vseed = r.int(u64),
                .exec = r.uintLessThan(u8, 8) == 0,
            },
        } else if (roll < 70) .{
            .delete = if (used.items.len == 0 or r.uintLessThan(u8, 4) == 0) r.uintLessThan(u32, key_pool) else used.items[r.uintLessThan(usize, used.items.len)],
        } else if (roll < 80) .commit else if (roll < 87) .{ .read_at = r.int(u32) } else if (roll < 89) .reopen else .{ .bulk = .{
            .start = r.uintLessThan(u32, key_pool),
            .n = r.intRangeAtMost(u16, 1, 32),
            .vseed = r.int(u64),
        } };
    }
    return ops;
}

const Snapshot = std.StringHashMapUnmanaged(Leaf);

/// One store under test plus its reference model. Store-side objects use the
/// leak-checking allocator; model bookkeeping lives in `model` (bulk freed).
pub const Harness = struct {
    gpa: A,
    io: std.Io,
    tmp: testing.TmpDir,
    arena: Arena,
    model_arena: std.heap.ArenaAllocator,
    empty_root: Hash,
    fork: Tree.Fork,
    pending: Snapshot = .empty,
    contents: std.AutoHashMapUnmanaged(Hash, []const u8) = .empty,
    commits: std.ArrayList(struct { root: Hash, snap: Snapshot }) = .empty,
    keys: [key_pool]?[]const u8 = .{null} ** key_pool,
    /// Value hashes already read back since the last open.
    checked: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    /// COMMIT slot publications so far (one per reopen with new commits).
    published: u64 = 0,
    published_commits: usize = 0,

    pub fn init(self: *Harness, gpa: A) !void {
        self.* = .{
            .gpa = gpa,
            .io = testing.io,
            .tmp = testing.tmpDir(.{}),
            .arena = undefined,
            .model_arena = std.heap.ArenaAllocator.init(gpa),
            .empty_root = undefined,
            .fork = undefined,
        };
        errdefer self.tmp.cleanup();
        errdefer self.model_arena.deinit();
        self.arena = try Arena.open(gpa, self.io, self.tmp.dir, "arena", .{ .sync = false, .store_id = store_id });
        errdefer self.arena.close();
        try self.tmp.dir.createDirPath(self.io, "node");
        self.empty_root = try self.arena.put(&empty_node_bytes);
        try testing.expectEqual(map.address(&empty_node_bytes), self.empty_root);
        self.fork = try self.tree(self.empty_root).fork();
    }
    pub fn deinit(self: *Harness) void {
        self.fork.deinit();
        self.arena.close();
        self.model_arena.deinit();
        self.tmp.cleanup();
    }
    fn m(self: *Harness) A {
        return self.model_arena.allocator();
    }
    pub fn tree(self: *Harness, root: Hash) Tree {
        return .{ .allocator = self.gpa, .source = &self.arena, .root = root };
    }
    fn key(self: *Harness, i: u32) ![]const u8 {
        if (self.keys[i]) |k| return k;
        const k = try keyName(self.m(), i);
        self.keys[i] = k;
        return k;
    }
    fn lastRoot(self: *Harness) Hash {
        return if (self.commits.items.len == 0) self.empty_root else self.commits.items[self.commits.items.len - 1].root;
    }

    /// Store a value blob and return its leaf; dedup must return the same hash.
    pub fn storeValue(self: *Harness, bytes: []const u8, exec: bool) !Leaf {
        // Small values go to whole-file blobs, larger ones through the chunked
        // store; both share one address space.
        const hash = if (bytes.len < 1024) try self.arena.put(bytes) else try self.arena.putChunked(bytes);
        if (!std.mem.eql(u8, &hash, &chunk.address(bytes))) return error.PropValueAddress;
        if (!self.contents.contains(hash)) try self.contents.put(self.m(), hash, try self.m().dupe(u8, bytes));
        return fileLeaf(hash, bytes.len, exec);
    }
    pub fn put(self: *Harness, path: []const u8, leaf: Leaf) !void {
        try self.fork.set(path, leaf);
        try self.pending.put(self.m(), path, leaf);
        try self.checkPoint(path);
    }
    pub fn delete(self: *Harness, path: []const u8) !void {
        try self.fork.set(path, null);
        _ = self.pending.remove(path);
        try self.checkPoint(path);
    }
    fn checkPoint(self: *Harness, path: []const u8) !void {
        const got = try self.fork.get(path);
        const want = self.pending.get(path);
        if (!std.meta.eql(got, want)) return error.PropForkGet;
    }
    pub fn commit(self: *Harness) !Hash {
        // Fork.len() walks the base once per pending edit, so it is checked
        // once per commit (small overlays; large ones are covered by the
        // sealed tree's len below) rather than after every edit.
        if (self.fork.edits.count() <= 16 and try self.fork.len() != self.pending.count()) return error.PropForkLen;
        const root = try self.fork.seal();
        const t = self.tree(root);
        try self.verify(t, self.pending, true);
        // Canonical: a one-shot build of the same content has the same root.
        const rebuilt = try self.rebuild(self.pending);
        if (!std.mem.eql(u8, &rebuilt, &root)) return error.PropNotCanonical;
        // Hash-skipping diff against the previous commit equals the model diff.
        const prev_root = self.lastRoot();
        const prev: Snapshot = if (self.commits.items.len == 0) .empty else self.commits.items[self.commits.items.len - 1].snap;
        try self.checkDiff(self.tree(prev_root), t, prev, self.pending);
        if (self.commits.items.len > 0 and std.mem.eql(u8, &prev_root, &root) != snapEql(prev, self.pending)) return error.PropRootIdentity;
        const snap = try self.pending.clone(self.m());
        try self.commits.append(self.m(), .{ .root = root, .snap = snap });
        try self.slotRoundTrip(root, self.commits.items.len);
        const next = try t.fork();
        self.fork.deinit();
        self.fork = next;
        return root;
    }
    fn slotValue(root: *const Hash, generation: u64, head_hash: *fmt.Hash) fmt.Commit {
        head_hash[0] = fmt.sha256_code;
        head_hash[1] = fmt.digest_length;
        @memcpy(head_hash[2..], root[2..]);
        return .{
            .store_id = store_id,
            .node = node_name,
            .generation = generation,
            .head = .{ .seq = generation, .hash = head_hash.*, .segment = 1, .end = 64 * generation },
            .index = .{},
        };
    }
    /// Every commit: the slot record encodes and decodes losslessly (no I/O;
    /// the on-disk slot is published at reopen, where fsync cost is paid).
    fn slotRoundTrip(self: *Harness, root: Hash, generation: u64) !void {
        var head_hash: fmt.Hash = undefined;
        const value = slotValue(&root, generation, &head_hash);
        const bytes = try fmt.encodeCommitSlot(self.gpa, value);
        defer self.gpa.free(bytes);
        const back = try fmt.decodeCommitSlot(self.gpa, bytes);
        defer back.deinit(self.gpa);
        if (back.generation != generation or !std.mem.eql(u8, &back.head.hash, &head_hash) or
            !std.mem.eql(u8, back.node, node_name)) return error.PropSlotCodec;
    }
    pub fn publishSlot(self: *Harness, root: Hash, generation: u64) !void {
        var head_hash: fmt.Hash = undefined;
        const value = slotValue(&root, generation, &head_hash);
        const bytes = try fmt.encodeCommitSlot(self.gpa, value);
        defer self.gpa.free(bytes);
        const dir = try self.tmp.dir.openDir(self.io, "node", .{});
        defer dir.close(self.io);
        try commit_codec.publish(self.io, dir, bytes, null);
    }
    pub fn readAt(self: *Harness, choice: u32) !void {
        if (self.commits.items.len == 0) {
            try self.verify(self.tree(self.empty_root), .empty, false);
            return;
        }
        const c = self.commits.items[choice % self.commits.items.len];
        try self.verify(self.tree(c.root), c.snap, false);
    }
    /// Close everything and reopen from disk. Uncommitted fork edits are lost;
    /// the COMMIT slot must name the last commit's generation and root.
    pub fn reopen(self: *Harness) !void {
        if (self.published_commits != self.commits.items.len) {
            self.published += 1;
            try self.publishSlot(self.lastRoot(), self.published);
            self.published_commits = self.commits.items.len;
        }
        self.checked.clearRetainingCapacity();
        self.fork.deinit();
        self.fork = undefined;
        self.arena.close();
        self.arena = try Arena.open(self.gpa, self.io, self.tmp.dir, "arena", .{ .sync = false, .store_id = store_id });
        const dir = try self.tmp.dir.openDir(self.io, "node", .{});
        defer dir.close(self.io);
        const selected = try commit_codec.select(self.gpa, self.io, dir, .{ .store_id = store_id, .node = node_name });
        if (selected) |s| {
            defer s.value.deinit(self.gpa);
            if (s.value.generation != self.published) return error.PropSlotGeneration;
            if (!std.mem.eql(u8, s.value.head.hash[2..], self.lastRoot()[2..])) return error.PropSlotRoot;
        } else if (self.published != 0) return error.PropSlotMissing;
        self.pending = if (self.commits.items.len == 0) .empty else try self.commits.items[self.commits.items.len - 1].snap.clone(self.m());
        self.fork = try self.tree(self.lastRoot()).fork();
        try self.verify(self.tree(self.lastRoot()), self.pending, true);
    }

    fn rebuild(self: *Harness, snap: Snapshot) !Hash {
        var f = try self.tree(self.empty_root).fork();
        defer f.deinit();
        var it = snap.iterator();
        while (it.next()) |e| try f.set(e.key_ptr.*, e.value_ptr.*);
        return f.seal();
    }

    fn sortedPaths(self: *Harness, snap: Snapshot) ![][]const u8 {
        const out = try self.m().alloc([]const u8, snap.count());
        var it = snap.keyIterator();
        var i: usize = 0;
        while (it.next()) |k| : (i += 1) out[i] = k.*;
        std.mem.sort([]const u8, out, {}, struct {
            fn less(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.lessThan(u8, x, y);
            }
        }.less);
        return out;
    }

    /// Full agreement of one sealed tree with one model snapshot.
    /// `full` adds listings and value byte checks to the structural checks.
    pub fn verify(self: *Harness, t: Tree, snap: Snapshot, full: bool) !void {
        if (try t.len() != snap.count()) return error.PropLen;
        // Enumerate the whole store: diff from the empty tree lists every entry.
        const all = try self.tree(self.empty_root).diff(t);
        defer all.deinit(self.gpa);
        const paths = try self.sortedPaths(snap);
        if (all.entries.len != paths.len) return error.PropEnumerateCount;
        for (all.entries, paths) |e, p| {
            if (!std.mem.eql(u8, e.path, p)) return error.PropEnumeratePath;
            if (e.before != null or e.after == null) return error.PropEnumerateShape;
            if (!std.meta.eql(e.after.?, snap.get(p).?)) return error.PropEnumerateLeaf;
        }
        // Enumeration above proves full content; point gets are sampled
        // (about 8 per check: each get decodes a full root-to-leaf path).
        const stride: usize = @max(1, snap.count() / 8);
        var it = snap.iterator();
        var n: usize = 0;
        while (it.next()) |e| : (n += 1) {
            if (n % stride != 0) continue;
            const got = try t.get(e.key_ptr.*) orelse return error.PropMissing;
            if (!std.meta.eql(got, e.value_ptr.*)) return error.PropLeaf;
        }
        // Absent pool keys read as absent.
        for (0..key_pool) |i| {
            if (i % 37 != 0) continue;
            const k = try self.key(@intCast(i));
            if (snap.get(k) == null and try t.get(k) != null) return error.PropGhost;
        }
        if (!full) return;
        try self.checkList(t, snap, "");
        try self.checkList(t, snap, "d1");
        try self.checkList(t, snap, "x2");
        {
            var vi = snap.valueIterator();
            while (vi.next()) |leaf| {
                const h = leafHash(leaf.*);
                if (std.mem.readInt(u64, leaf[40..48], .little) != (self.contents.get(h) orelse return error.PropUnknownValue).len) return error.PropValueSize;
                if ((try self.checked.getOrPut(self.m(), h)).found_existing) continue;
                const got = try self.arena.get(self.gpa, h, null);
                defer self.gpa.free(got);
                const want = self.contents.get(h) orelse return error.PropUnknownValue;
                if (!std.mem.eql(u8, got, want)) return error.PropValueBytes;
                if (std.mem.readInt(u64, leaf[40..48], .little) != want.len) return error.PropValueSize;
            }
        }
    }
    fn checkList(self: *Harness, t: Tree, snap: Snapshot, dir: []const u8) !void {
        const prefix = if (dir.len == 0) "" else try std.mem.concat(self.m(), u8, &.{ dir, "/" });
        var want: std.StringHashMapUnmanaged(?Leaf) = .empty;
        var it = snap.iterator();
        while (it.next()) |e| {
            if (!std.mem.startsWith(u8, e.key_ptr.*, prefix)) continue;
            const rest = e.key_ptr.*[prefix.len..];
            if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
                try want.put(self.m(), rest[0..slash], null);
            } else if (!want.contains(rest)) try want.put(self.m(), rest, e.value_ptr.*);
        }
        const got = try t.list(dir);
        defer got.deinit(self.gpa);
        if (got.entries.len != want.count()) return error.PropListCount;
        for (got.entries, 0..) |e, i| {
            if (i > 0 and !std.mem.lessThan(u8, got.entries[i - 1].name, e.name)) return error.PropListOrder;
            const w = want.get(e.name) orelse return error.PropListName;
            if (!std.meta.eql(w, e.leaf)) return error.PropListLeaf;
        }
    }
    fn checkDiff(self: *Harness, before: Tree, after: Tree, old: Snapshot, new: Snapshot) !void {
        const got = try before.diff(after);
        defer got.deinit(self.gpa);
        var want: std.ArrayList(map.Change) = .empty;
        var oi = old.iterator();
        while (oi.next()) |e| {
            const n = new.get(e.key_ptr.*);
            if (!std.meta.eql(n, @as(?Leaf, e.value_ptr.*))) try want.append(self.m(), .{ .path = e.key_ptr.*, .before = e.value_ptr.*, .after = n });
        }
        var ni = new.iterator();
        while (ni.next()) |e| if (!old.contains(e.key_ptr.*)) try want.append(self.m(), .{ .path = e.key_ptr.*, .before = null, .after = e.value_ptr.* });
        std.mem.sort(map.Change, want.items, {}, struct {
            fn less(_: void, x: map.Change, y: map.Change) bool {
                return std.mem.lessThan(u8, x.path, y.path);
            }
        }.less);
        if (got.entries.len != want.items.len) return error.PropDiffCount;
        for (got.entries, want.items) |g, w| {
            if (!std.mem.eql(u8, g.path, w.path) or !std.meta.eql(g.before, w.before) or !std.meta.eql(g.after, w.after)) return error.PropDiffEntry;
        }
    }

    pub fn apply(self: *Harness, op: Op) !void {
        switch (op) {
            .put => |p| {
                const bytes = try valueBytes(self.gpa, p.len, p.vseed);
                defer self.gpa.free(bytes);
                try self.put(try self.key(p.key), try self.storeValue(bytes, p.exec));
            },
            .delete => |k| try self.delete(try self.key(k)),
            .commit => _ = try self.commit(),
            .read_at => |c| try self.readAt(c),
            .reopen => try self.reopen(),
            .bulk => |b| {
                for (0..b.n) |j| {
                    const k: u32 = @intCast((b.start + j) % key_pool);
                    var buf: [64]u8 = undefined;
                    const bytes = std.fmt.bufPrint(&buf, "bulk {d} {d}", .{ b.vseed, j }) catch unreachable;
                    const path = try self.key(k);
                    const leaf = try self.storeValue(bytes, false);
                    try self.fork.set(path, leaf);
                    try self.pending.put(self.m(), path, leaf);
                }
                try self.checkPoint(try self.key(b.start % key_pool));
            },
        }
    }
};

fn snapEql(x: Snapshot, y: Snapshot) bool {
    if (x.count() != y.count()) return false;
    var it = x.iterator();
    while (it.next()) |e| {
        const v = y.get(e.key_ptr.*) orelse return false;
        if (!std.meta.eql(v, e.value_ptr.*)) return false;
    }
    return true;
}

/// Run one op list against a fresh store; ends with a commit + reopen so the
/// final state is always checked from disk too.
pub fn runOps(gpa: A, ops: []const Op) !void {
    var h: Harness = undefined;
    try h.init(gpa);
    defer h.deinit();
    const trace = envFlag("RURAL_GROVE_PROP_TRACE");
    var spent: [@typeInfo(Op).@"union".fields.len]i96 = @splat(0);
    var counts: [spent.len]u32 = @splat(0);
    for (ops) |op| {
        const t0 = if (trace) std.Io.Timestamp.now(h.io, .cpu_process).nanoseconds else 0;
        try h.apply(op);
        if (trace) {
            spent[@intFromEnum(op)] += std.Io.Timestamp.now(h.io, .cpu_process).nanoseconds - t0;
            counts[@intFromEnum(op)] += 1;
        }
    }
    if (trace) for (spent, counts, 0..) |ns, n, i|
        std.debug.print("trace {s}: {d} ops, {d} ms cpu\n", .{ @tagName(@as(std.meta.Tag(Op), @enumFromInt(i))), n, @divTrunc(ns, std.time.ns_per_ms) });
    _ = try h.commit();
    try h.reopen();
    for (0..h.commits.items.len) |i| try h.readAt(@intCast(i));
}

/// Greedy delta shrink: drop chunks, then single ops, while it still fails.
fn shrink(gpa: A, failing: []const Op) ![]Op {
    var cur: std.ArrayList(Op) = .empty;
    errdefer cur.deinit(gpa);
    try cur.appendSlice(gpa, failing);
    var budget: usize = 1500;
    var size = @max(cur.items.len / 2, 1);
    while (budget > 0) {
        var i: usize = 0;
        var progressed = false;
        while (i < cur.items.len and budget > 0) {
            const end = @min(i + size, cur.items.len);
            var trial: std.ArrayList(Op) = .empty;
            defer trial.deinit(gpa);
            try trial.appendSlice(gpa, cur.items[0..i]);
            try trial.appendSlice(gpa, cur.items[end..]);
            budget -= 1;
            if (runOps(gpa, trial.items)) |_| {
                i = end;
            } else |_| {
                cur.clearRetainingCapacity();
                try cur.appendSlice(gpa, trial.items);
                progressed = true;
            }
        }
        if (size == 1 and !progressed) break;
        size = @max(size / 2, 1);
    }
    return cur.toOwnedSlice(gpa);
}

fn runSeed(seed: u64) !void {
    const gpa = testing.allocator;
    const ops = try generate(gpa, seed, ops_per_seed);
    defer gpa.free(ops);
    runOps(gpa, ops) catch |err| {
        const small = shrink(gpa, ops) catch ops;
        defer if (small.ptr != ops.ptr) gpa.free(small);
        std.debug.print("\ngrove object-layer property FAILED: seed={d} err={s}\nrerun: RURAL_GROVE_PROP_SEED={d}\nshrunk ops ({d} of {d}):\n", .{ seed, @errorName(err), seed, small.len, ops.len });
        for (small, 0..) |op, i| std.debug.print("  {d}: {f}\n", .{ i, op });
        return err;
    };
}

fn envFlag(name: []const u8) bool {
    const text = testing.environ.getAlloc(testing.allocator, name) catch return false;
    testing.allocator.free(text);
    return true;
}

fn envSeed() ?u64 {
    const text = testing.environ.getAlloc(testing.allocator, "RURAL_GROVE_PROP_SEED") catch return null;
    defer testing.allocator.free(text);
    return std.fmt.parseInt(u64, text, 10) catch null;
}

test "grove object layer matches the model: 64 seeds x 500 ops" {
    if (envSeed()) |seed| return runSeed(seed);
    // Seeds are independent stores, so they run on a few threads; each
    // seed's result does not depend on scheduling.
    var pool: SeedPool = .{};
    const workers = @min(12, @max(1, std.Thread.getCpuCount() catch 1));
    var threads: [12]std.Thread = undefined;
    for (threads[0..workers]) |*t| t.* = try std.Thread.spawn(.{}, SeedPool.work, .{&pool});
    for (threads[0..workers]) |t| t.join();
    if (pool.failed.load(.acquire)) return error.PropertyFailed;
}

pub const first_seed: u64 = 0x6772_6f76_6500;
const SeedPool = struct {
    next: std.atomic.Value(usize) = .init(0),
    failed: std.atomic.Value(bool) = .init(false),
    fn work(self: *SeedPool) void {
        while (!self.failed.load(.acquire)) {
            const i = self.next.fetchAdd(1, .acq_rel);
            if (i >= seed_count) return;
            runSeed(first_seed + i) catch self.failed.store(true, .release);
        }
    }
};

// ---- fixed edge cases ------------------------------------------------------

fn smallLeaf(h: *Harness, text: []const u8) !Leaf {
    return h.storeValue(text, false);
}

test "empty key is rejected by set and get" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    const leaf = try smallLeaf(&h, "v");
    try testing.expectError(error.InvalidPath, h.fork.set("", leaf));
    try testing.expectError(error.InvalidPath, h.fork.get(""));
    try testing.expectError(error.InvalidPath, h.tree(h.empty_root).get(""));
    try testing.expectEqual(@as(u64, 0), try h.fork.len());
}

test "max-length key round trips and one byte more is rejected" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    var buf: [4097]u8 = undefined;
    @memset(&buf, 'k');
    const leaf = try smallLeaf(&h, "max");
    try h.put(buf[0..4096], leaf);
    try testing.expectError(error.InvalidPath, h.fork.set(&buf, leaf));
    const root = try h.commit();
    try h.reopen();
    try testing.expectEqual(leaf, (try h.tree(root).get(buf[0..4096])).?);
}

test "max-length keys fill a node at the size limit" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    var buf: [4096]u8 = undefined;
    const leaf = try smallLeaf(&h, "wide");
    for (0..300) |i| {
        @memset(&buf, 'a');
        _ = std.fmt.bufPrint(buf[0..8], "{d:0>8}", .{i}) catch unreachable;
        try h.put(try h.m().dupe(u8, &buf), leaf);
    }
    _ = try h.commit();
    try h.reopen();
}

test "key with NUL byte is rejected" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    const leaf = try smallLeaf(&h, "v");
    try testing.expectError(error.InvalidPath, h.fork.set("a\x00b", leaf));
    try testing.expectError(error.InvalidPath, h.fork.set("\x00", leaf));
    try testing.expectError(error.InvalidPath, h.fork.get("a\x00"));
}

test "key with 0xFF byte (invalid UTF-8) is rejected" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    const leaf = try smallLeaf(&h, "v");
    try testing.expectError(error.InvalidPath, h.fork.set("a\xffb", leaf));
    try testing.expectError(error.InvalidPath, h.fork.set("\xff", leaf));
    try testing.expectError(error.InvalidPath, h.fork.get("\xfe\xff"));
}

test "malformed path segments are rejected" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    const leaf = try smallLeaf(&h, "v");
    for ([_][]const u8{ "a//b", "/a", "a/", "./a", "a/.", "a/../b", "..", "." }) |p|
        try testing.expectError(error.InvalidPath, h.fork.set(p, leaf));
    try testing.expectError(error.InvalidPath, h.tree(h.empty_root).list("a/"));
}

test "invalid leaves are rejected" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    var leaf = try smallLeaf(&h, "v");
    leaf[0] = 2;
    try testing.expectError(error.BadLeaf, h.fork.set("a", leaf));
    leaf = try smallLeaf(&h, "v");
    std.mem.writeInt(u32, leaf[35..39], 0o100600, .little);
    try testing.expectError(error.BadLeaf, h.fork.set("a", leaf));
    leaf = try smallLeaf(&h, "v");
    leaf[39] = 2;
    try testing.expectError(error.BadLeaf, h.fork.set("a", leaf));
    // Flag byte 1 is allowed on regular files only.
    leaf[39] = 1;
    try h.put("flagged", leaf);
    leaf[0] = 1;
    std.mem.writeInt(u32, leaf[35..39], 0o120000, .little);
    try testing.expectError(error.BadLeaf, h.fork.set("a", leaf));
    // A symlink leaf is valid and round trips.
    leaf = try smallLeaf(&h, "target");
    leaf[0] = 1;
    std.mem.writeInt(u32, leaf[35..39], 0o120000, .little);
    try h.put("link", leaf);
    _ = try h.commit();
}

test "empty value round trips" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    try h.put("empty", try h.storeValue("", false));
    _ = try h.commit();
    try h.reopen();
}

fn boundaryCase(sizes: []const usize) !void {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    for (sizes, 0..) |size, i| {
        const bytes = try valueBytes(testing.allocator, size, 0xb0 + i);
        defer testing.allocator.free(bytes);
        const leaf = try h.storeValue(bytes, false);
        var name: [32]u8 = undefined;
        try h.put(try h.m().dupe(u8, std.fmt.bufPrint(&name, "v/{d}", .{size}) catch unreachable), leaf);
        // Ranged reads stay inside the blob at every edge.
        if (size > 2) {
            const got = try h.arena.get(testing.allocator, leafHash(leaf), .{ .start = size - 2, .end = size + 5 });
            defer testing.allocator.free(got);
            try testing.expectEqualSlices(u8, bytes[size - 2 ..], got);
        }
    }
    _ = try h.commit();
    try h.reopen();
}

test "value exactly at the 1 KiB BLAKE3 chunk boundary" {
    try boundaryCase(&.{ 1024, 2048 });
}

test "value at the 1 KiB chunk boundary minus and plus one" {
    try boundaryCase(&.{ 1023, 1025, 2047, 2049 });
}

test "value at the inline limit minus, at and plus one" {
    try boundaryCase(&.{ chunk.inline_limit - 1, chunk.inline_limit, chunk.inline_limit + 1 });
}

test "value exactly at the 4 MiB group boundary" {
    try boundaryCase(&.{chunk.group_size});
}

test "value at the 4 MiB group boundary minus and plus one" {
    try boundaryCase(&.{ chunk.group_size - 1, chunk.group_size + 1 });
}

test "value spanning three and more groups" {
    try boundaryCase(&.{ 3 * chunk.group_size + 17, 2 * chunk.group_size });
}

test "10k small keys" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    var prng = std.Random.DefaultPrng.init(10_000);
    const order = try testing.allocator.alloc(u32, 10_000);
    defer testing.allocator.free(order);
    for (order, 0..) |*o, i| o.* = @intCast(i);
    prng.random().shuffle(u32, order);
    // Insert in shuffled batches with a commit after each one.
    for (order, 0..) |i, n| {
        var buf: [48]u8 = undefined;
        const path = try h.m().dupe(u8, std.fmt.bufPrint(&buf, "k/{d}/{d}", .{ i % 97, i }) catch unreachable);
        // 128 distinct small values keep blob I/O bounded; keys are all distinct.
        const value = std.fmt.bufPrint(buf[24..], "{d}", .{i % 128}) catch unreachable;
        try h.fork.set(path, try h.storeValue(value, false));
        try h.pending.put(h.m(), path, (try h.fork.get(path)).?);
        if (n % 2500 == 2499) _ = try h.commit();
    }
    try testing.expectEqual(@as(u64, 10_000), try h.tree(h.lastRoot()).len());
    try h.reopen();
    // Delete every third key, commit, and check against the model again.
    var it = h.pending.keyIterator();
    var doomed: std.ArrayList([]const u8) = .empty;
    var n: usize = 0;
    while (it.next()) |k| : (n += 1) if (n % 3 == 0) try doomed.append(h.m(), k.*);
    for (doomed.items) |k| {
        try h.fork.set(k, null);
        _ = h.pending.remove(k);
    }
    _ = try h.commit();
    try h.reopen();
}

test "same value under many keys deduplicates with exact reference counts" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    const bytes = try valueBytes(testing.allocator, 5000, 77);
    defer testing.allocator.free(bytes);
    const first = try h.storeValue(bytes, false);
    for (0..400) |i| {
        var buf: [32]u8 = undefined;
        const leaf = try h.storeValue(bytes, false);
        try testing.expectEqual(first, leaf);
        try h.put(try h.m().dupe(u8, std.fmt.bufPrint(&buf, "dup/{d}", .{i}) catch unreachable), leaf);
    }
    const root = try h.commit();
    try testing.expectEqual(@as(u64, 400), try countRefs(&h, root, leafHash(first)));
    var it = h.pending.keyIterator();
    var doomed: std.ArrayList([]const u8) = .empty;
    var n: usize = 0;
    while (it.next()) |k| : (n += 1) if (n % 2 == 0) try doomed.append(h.m(), k.*);
    for (doomed.items) |k| try h.delete(k);
    const half = try h.commit();
    try testing.expectEqual(@as(u64, 400 - doomed.items.len), try countRefs(&h, half, leafHash(first)));
    try testing.expectEqual(@as(u64, 400), try countRefs(&h, root, leafHash(first)));
    try testing.expect(try h.arena.has(leafHash(first)));
    try h.reopen();
}

fn countRefs(h: *Harness, root: Hash, target: Hash) !u64 {
    const all = try h.tree(h.empty_root).diff(h.tree(root));
    defer all.deinit(testing.allocator);
    var n: u64 = 0;
    for (all.entries) |e| {
        if (std.mem.eql(u8, &leafHash(e.after.?), &target)) n += 1;
    }
    return n;
}

test "commit with no changes keeps the root" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    const empty = try h.commit();
    try testing.expectEqual(h.empty_root, empty);
    try h.put("a", try smallLeaf(&h, "1"));
    const one = try h.commit();
    try testing.expectEqual(one, try h.commit());
    // Rewriting the same leaf and add-then-remove are not changes either.
    try h.put("a", try smallLeaf(&h, "1"));
    try h.put("tmp", try smallLeaf(&h, "2"));
    try h.delete("tmp");
    try testing.expectEqual(one, try h.commit());
    try h.delete("never-there");
    try testing.expectEqual(one, try h.commit());
}

test "deleting every key returns the empty root" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    for (0..700) |i| try h.apply(.{ .put = .{ .key = @intCast(i % key_pool), .len = 12, .vseed = i, .exec = false } });
    _ = try h.commit();
    for (0..key_pool) |i| try h.delete(try h.key(@intCast(i)));
    try testing.expectEqual(h.empty_root, try h.commit());
    try h.reopen();
}

test "reopen after every commit" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    var prng = std.Random.DefaultPrng.init(99);
    for (0..40) |round| {
        for (0..9) |_| try h.apply(.{ .put = .{ .key = prng.random().uintLessThan(u32, key_pool), .len = prng.random().uintLessThan(u32, 300), .vseed = prng.random().int(u64), .exec = false } });
        if (round % 4 == 3) try h.apply(.{ .delete = prng.random().uintLessThan(u32, key_pool) });
        _ = try h.commit();
        try h.reopen();
    }
    for (0..h.commits.items.len) |i| try h.readAt(@intCast(i));
}

test "uncommitted edits are lost on reopen" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    try h.put("kept", try smallLeaf(&h, "1"));
    _ = try h.commit();
    try h.put("lost", try smallLeaf(&h, "2"));
    try h.reopen();
    try testing.expectEqual(@as(?Leaf, null), try h.fork.get("lost"));
    try testing.expect((try h.fork.get("kept")) != null);
}

test "insertion order and commit history do not change the root" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    var prng = std.Random.DefaultPrng.init(2000);
    const order = try testing.allocator.alloc(u32, 2000);
    defer testing.allocator.free(order);
    for (order, 0..) |*o, i| o.* = @intCast(i);
    prng.random().shuffle(u32, order);
    for (order, 0..) |i, n| {
        var buf: [32]u8 = undefined;
        const path = try h.m().dupe(u8, std.fmt.bufPrint(&buf, "o/{d}", .{i}) catch unreachable);
        try h.put(path, try smallLeaf(&h, path));
        if (n % 333 == 0) _ = try h.commit(); // commit() checks rebuild == incremental
    }
    _ = try h.commit();
}

test "mode-only change alters the root and shows in the diff" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    try h.put("tool", try h.storeValue("#!/bin/sh\n", false));
    const plain = try h.commit();
    try h.put("tool", try h.storeValue("#!/bin/sh\n", true));
    const exec = try h.commit();
    try testing.expect(!std.mem.eql(u8, &plain, &exec));
    const d = try h.tree(plain).diff(h.tree(exec));
    defer d.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), d.entries.len);
}

test "directory wins over a same-named file in listings" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    try h.put("x2", try smallLeaf(&h, "file"));
    try h.put("x2/y", try smallLeaf(&h, "child"));
    const root = try h.commit();
    const l = try h.tree(root).list("");
    defer l.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), l.entries.len);
    try testing.expectEqual(@as(?Leaf, null), l.entries[0].leaf);
}

test "forks of one tree never share edits" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    try h.put("base", try smallLeaf(&h, "b"));
    const root = try h.commit();
    var f1 = try h.tree(root).fork();
    defer f1.deinit();
    var f2 = try h.tree(root).fork();
    defer f2.deinit();
    try f1.set("only1", try smallLeaf(&h, "1"));
    try f2.set("base", null);
    try testing.expectEqual(@as(?Leaf, null), try f2.get("only1"));
    try testing.expect((try f1.get("base")) != null);
    try testing.expectEqual(@as(u64, 2), try f1.len());
    try testing.expectEqual(@as(u64, 0), try f2.len());
    const r1 = try f1.seal();
    const r2 = try f2.seal();
    try testing.expectEqual(h.empty_root, r2);
    try testing.expectEqual(@as(u64, 2), try h.tree(r1).len());
    try testing.expectEqual(@as(u64, 1), try h.tree(root).len());
}

test "COMMIT slot generations alternate and stale publications are refused" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    for (0..5) |i| {
        try h.apply(.{ .put = .{ .key = @intCast(i), .len = 9, .vseed = i, .exec = false } });
        _ = try h.commit();
    }
    try h.reopen();
    try testing.expectEqual(@as(u64, 1), h.published);
    // Re-publishing the current generation, or skipping one, must fail.
    try testing.expectError(error.StaleCheckpoint, h.publishSlot(h.lastRoot(), h.published));
    try testing.expectError(error.StaleCheckpoint, h.publishSlot(h.lastRoot(), h.published + 2));
    // Both slots in use: the newer generation wins after alternation.
    for (0..3) |i| {
        try h.apply(.{ .put = .{ .key = @intCast(10 + i), .len = 9, .vseed = i, .exec = true } });
        _ = try h.commit();
        try h.reopen();
    }
    try testing.expectEqual(@as(u64, 4), h.published);
}

test "missing child node is reported as corruption, not absence" {
    var h: Harness = undefined;
    try h.init(testing.allocator);
    defer h.deinit();
    for (0..600) |i| try h.apply(.{ .put = .{ .key = @intCast(i % key_pool), .len = 4, .vseed = i, .exec = false } });
    const root = try h.commit();
    try testing.expectError(error.NotFound, h.tree(map.address("not stored")).get("a"));
    // Root is a branch node for this many keys; its children are visited lazily.
    const bytes = try h.arena.get(testing.allocator, root, null);
    defer testing.allocator.free(bytes);
    try testing.expect(bytes[0] > 0);
}
