//! KV recovery on open (design note KV-0 4.3 "Recovery rule", section 5 K1/K2/K5, section 6).
//! What open does after a crash, per namespace `ns`, before any read or write is served:
//!   1 read the receipt log of ns   (`ReceiptLog.head` loads the node; a torn LAST frame is cut by the kernel,
//!                                   RS-08, a damaged earlier frame is `Corrupt`; the last receipt must be a
//!                                   well-formed `kvcommit`)
//!   2 read the head                (`getKey(kv/<ns>/head)`)
//!   3 classify                     (a) head = receipt.root: consistent
//!                                  (b) head = receipt.base (unset head = the empty tree): logged, not published
//!                                  (c) anything else, or a head with no receipt: `Corrupt`, nothing is changed
//!   4 verify the objects           the receipt's root and, for every op of that receipt, the path in that root
//!                                  resolves to exactly the logged value hash (null = absent). Missing or
//!                                  different objects: `Corrupt` (a head is never published, or accepted, over a
//!                                  map that is not there)
//!   5 roll forward (case b only)   `cas(head, expected = base or unset, new = root)`; a mismatch is `Corrupt`
//! Every error of every step propagates to the caller (no false success, K5). Recovery is idempotent: a crash
//! inside it leaves (a) or (b), and the next open finishes it.
//! Recovery deletes nothing; the temp files of interrupted puts were already removed by `Store.open`. Objects of
//! an unfinished write (spec case 1) stay in the arena unreferenced; spec case 1 and case 8 say space is reclaimed
//! only by RS-05, which must keep every root a kept receipt names.
const std = @import("std");
const codec = @import("codec.zig");
const read = @import("read.zig");
const write = @import("write.zig");

const Io = std.Io;
const Store = write.Store;
const Hash = codec.Hash;
const receipts = write.receipts;

pub const Error = error{
    /// Receipt log and head disagree beyond rule b (spec 4.3 rule c, section 6 cases 3 and 7), the last receipt
    /// is not a well-formed `kvcommit`, or the objects it names are missing or differ.
    Corrupt,
    InvalidNamespace,
};

pub const Outcome = enum {
    /// No receipt and no head: the namespace was never committed.
    empty,
    /// Rule a: the head is the root of the last receipt.
    consistent,
    /// Rule b: the last receipt was logged but not published; its root is now the head.
    rolled_forward,
};

pub const Report = struct {
    outcome: Outcome,
    /// The namespace version after recovery (= the receipt seq of the last commit, 0 = empty).
    version: u64,
};

/// Recovery steps, for the test seam (`Observer`).
pub const Step = enum(u8) { read_log = 1, read_head = 2, classify = 3, verify_objects = 4, roll_forward = 5, done = 6 };

/// Test seam: called at the start of each recovery step (no effect when null).
pub const Observer = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque, Step) void,
};

/// Recovers namespace `ns` of an open store (spec `kv_open(store, ns)`).
pub fn recover(s: *Store, ns: []const u8) !Report {
    return recoverObserved(s, ns, null);
}

pub fn recoverObserved(s: *Store, ns: []const u8, observer: ?Observer) !Report {
    receipts.validateNode(ns) catch return error.InvalidNamespace;
    try s.mutex.lock(s.io);
    defer s.mutex.unlock(s.io);
    if (s.fenced) return error.OutcomeUnknown;
    return recoverLocked(s, ns, observer) catch |err| switch (err) {
        // The log is poisoned (K5): fence the handle like a write does; the caller reopens.
        error.AppendOutcomeUnknown => {
            s.fenced = true;
            return error.OutcomeUnknown;
        },
        else => return err,
    };
}

fn recoverLocked(s: *Store, ns: []const u8, observer: ?Observer) !Report {
    const a = s.allocator;
    const at = struct {
        fn step(o: ?Observer, st: Step) void {
            if (o) |x| x.call(x.context, st);
        }
    };

    // 1. The receipt log of ns.
    at.step(observer, .read_log);
    const seq = try s.log.head(ns);

    // 2. The head.
    at.step(observer, .read_head);
    var kbuf: [64]u8 = undefined;
    const hk = read.headKey(&kbuf, ns) catch return error.InvalidNamespace;
    const head = try s.log.getKey(hk);

    // 3. Classify (spec 4.3 rules a/b/c).
    at.step(observer, .classify);
    if (seq == 0) {
        if (head != null) return error.Corrupt; // a head no receipt explains (case 7)
        at.step(observer, .done);
        return .{ .outcome = .empty, .version = 0 };
    }
    const rs = try s.log.read(a, ns, seq, 1);
    defer receipts.freeReceipts(a, rs);
    if (rs.len != 1 or rs[0].seq != seq or !std.mem.eql(u8, rs[0].kind, write.commit_kind)) return error.Corrupt;
    const body = try parseCommit(a, rs[0].body);
    defer body.deinit(a);
    const h0 = head orelse s.empty;
    var lagged = false;
    const pending = if (head != null and std.mem.eql(u8, &body.root, &h0))
        false
    else if (std.mem.eql(u8, &body.base, &h0))
        true
    else blk: {
        // RK-06b widened rule b (design note ONE-APPEND 3.3): a deferred head record
        // lagging the durable receipt chain by 2..256 commits; anything else stays rule c.
        if (try s.headLag(ns, seq, head, false) == null) return error.Corrupt;
        lagged = true;
        break :blk true;
    };

    // 4. The objects the receipt names must be there and say what the receipt says.
    at.step(observer, .verify_objects);
    try verifyObjects(s, body);
    // Widened: every root between the head and receipt v must exist too.
    if (lagged and try s.headLag(ns, seq, head, true) == null) return error.Corrupt;

    // 5. Roll forward a logged, unpublished commit.
    if (pending) {
        at.step(observer, .roll_forward);
        switch (try s.log.cas(hk, head, body.root)) {
            .swapped => {},
            .mismatch => return error.Corrupt,
        }
    }
    at.step(observer, .done);
    return .{ .outcome = if (pending) .rolled_forward else .consistent, .version = seq };
}

/// Opens store `name` under `parent` as its single writer and recovers every namespace it holds: every receipt
/// node of the log and every `kv/<ns>/head` key. The first namespace that cannot be recovered fails the open.
pub fn open(a: std.mem.Allocator, io: Io, parent: Io.Dir, name: []const u8, options: write.Options) !Store {
    var s = try Store.open(a, io, parent, name, options);
    errdefer s.close();
    var names = try namespaces(&s);
    defer freeNames(a, &names);
    for (names.items) |ns| _ = try recover(&s, ns);
    return s;
}

/// Every namespace of the store, sorted, without duplicates: log node directories plus `kv/<ns>/head` keys.
pub fn namespaces(s: *Store) !std.ArrayList([]u8) {
    const a = s.allocator;
    var out: std.ArrayList([]u8) = .empty;
    errdefer freeNames(a, &out);
    if (s.dir.openDir(s.io, "log", .{ .iterate = true })) |dir| {
        defer dir.close(s.io);
        var it = dir.iterate();
        while (try it.next(s.io)) |entry| {
            if (entry.kind != .directory) continue;
            receipts.validateNode(entry.name) catch continue;
            try appendName(a, &out, entry.name);
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    var after: std.ArrayList(u8) = .empty;
    defer after.deinit(a);
    while (true) {
        const page = try s.log.scanCas(a, after.items, 1024);
        defer page.deinit(a);
        for (page.rows) |row| {
            const k = row.key;
            if (!std.mem.startsWith(u8, k, "kv/") or !std.mem.endsWith(u8, k, "/head") or k.len <= "kv//head".len) continue;
            const ns = k["kv/".len .. k.len - "/head".len];
            receipts.validateNode(ns) catch continue;
            try appendName(a, &out, ns);
        }
        if (!page.more or page.rows.len == 0) break;
        after.clearRetainingCapacity();
        try after.appendSlice(a, page.rows[page.rows.len - 1].key);
    }
    std.mem.sort([]u8, out.items, {}, struct {
        fn lt(_: void, x: []u8, y: []u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    return out;
}

pub fn freeNames(a: std.mem.Allocator, names: *std.ArrayList([]u8)) void {
    for (names.items) |n| a.free(n);
    names.deinit(a);
}

fn appendName(a: std.mem.Allocator, out: *std.ArrayList([]u8), ns: []const u8) !void {
    for (out.items) |n| if (std.mem.eql(u8, n, ns)) return;
    const copy = try a.dupe(u8, ns);
    errdefer a.free(copy);
    try out.append(a, copy);
}

// ---- the kvcommit body ------------------------------------------------------------------------------

pub const CommitOp = struct { key: []u8, hash: ?Hash };

pub const Commit = struct {
    base: Hash,
    root: Hash,
    ops: []CommitOp,
    pub fn deinit(self: Commit, a: std.mem.Allocator) void {
        for (self.ops) |op| a.free(op.key);
        a.free(self.ops);
    }
};

fn hexHash(s: []const u8) !Hash {
    var h: Hash = undefined;
    if (s.len != h.len * 2) return error.Corrupt;
    _ = std.fmt.hexToBytes(&h, s) catch return error.Corrupt;
    return h;
}

/// The full body of a `kvcommit` receipt (spec 4.3 step 4): base, root and the ops (decoded key, value hash).
pub fn parseCommit(a: std.mem.Allocator, body: []const u8) !Commit {
    const RawOp = struct { k: []const u8, h: ?[]const u8 };
    const Raw = struct { base: []const u8, root: []const u8, ops: []const RawOp };
    const parsed = std.json.parseFromSlice(Raw, a, body, .{}) catch return error.Corrupt;
    defer parsed.deinit();
    const raw = parsed.value;
    if (raw.ops.len == 0 or raw.ops.len > write.max_batch_ops) return error.Corrupt;
    const ops = try a.alloc(CommitOp, raw.ops.len);
    var n: usize = 0;
    errdefer {
        for (ops[0..n]) |op| a.free(op.key);
        a.free(ops);
    }
    for (raw.ops) |r| {
        if (r.k.len == 0 or r.k.len % 2 != 0 or r.k.len / 2 > codec.max_key_bytes) return error.Corrupt;
        const key = try a.alloc(u8, r.k.len / 2);
        _ = std.fmt.hexToBytes(key, r.k) catch {
            a.free(key);
            return error.Corrupt;
        };
        ops[n] = .{ .key = key, .hash = if (r.h) |h| hexHash(h) catch {
            a.free(key);
            return error.Corrupt;
        } else null };
        n += 1;
    }
    return .{ .base = try hexHash(raw.base), .root = try hexHash(raw.root), .ops = ops };
}

/// Step 4: the root is present and every logged op resolves in that root to its logged value hash (null =
/// absent), and that value blob is present. A missing or different object is `Corrupt`, never a published head.
fn verifyObjects(s: *Store, c: Commit) !void {
    const a = s.allocator;
    if (!try s.arena.has(c.root)) return error.Corrupt;
    const tree = write.Tree{ .allocator = a, .source = &s.arena, .root = c.root };
    for (c.ops) |op| {
        const path = try a.alloc(u8, codec.pathLen(op.key.len));
        defer a.free(path);
        _ = codec.encodePath(path, op.key) catch return error.Corrupt;
        const leaf = tree.get(path) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return error.Corrupt,
        };
        if (op.hash) |want| {
            const l = leaf orelse return error.Corrupt;
            const d = codec.decodeLeaf(l) catch return error.Corrupt;
            if (!std.mem.eql(u8, &d.hash, &want)) return error.Corrupt;
            if (!try s.arena.has(want)) return error.Corrupt;
        } else if (leaf != null) return error.Corrupt;
    }
}

test "kv recover: commit body parse keeps base, root and every op" {
    const a = std.testing.allocator;
    const h0 = write.garena.blake3Multihash("a");
    const h1 = write.garena.blake3Multihash("b");
    const vh = write.garena.blake3Multihash("c");
    const body = try write.encodeBody(a, h0, h1, &.{ .{ .key = "\x01\xff", .value = "x" }, .{ .key = "k", .value = null } }, &.{ vh, null });
    defer a.free(body);
    const c = try parseCommit(a, body);
    defer c.deinit(a);
    try std.testing.expectEqualSlices(u8, &h0, &c.base);
    try std.testing.expectEqualSlices(u8, &h1, &c.root);
    try std.testing.expectEqual(@as(usize, 2), c.ops.len);
    try std.testing.expectEqualSlices(u8, "\x01\xff", c.ops[0].key);
    try std.testing.expectEqualSlices(u8, &vh, &c.ops[0].hash.?);
    try std.testing.expectEqualSlices(u8, "k", c.ops[1].key);
    try std.testing.expect(c.ops[1].hash == null);
    try std.testing.expectError(error.Corrupt, parseCommit(a, "{\"base\":\"00\",\"root\":\"00\",\"ops\":[]}"));
}
