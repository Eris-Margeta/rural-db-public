//! KV write path (design note KV-0 sections 4.3, 5, 6): put, delete, cas, batch.
//! Every mutation is exactly the commit sequence of section 4.3 on the kernel's blobs, maps and heads:
//!   1 read head H0            (heads `getKey`; unset = the empty tree)
//!   2 check guards on H0      (stale guard -> `mismatch`, nothing written)
//!   3 store objects           (`Arena.put` per value envelope, `fork`/`set`/`seal` -> H1; durable, unreferenced)
//!                             (RK-03a: one arena group; `commitGroup` makes every blob durable before step 4)
//!   4 append receipt          (`ReceiptLog.append(ns, "kvcommit", at, body)`; its seq is the version v)
//!   5 publish head            (`ReceiptLog.cas(kv/<ns>/head, H0 or null, H1)`: the one visible instant, K1)
//!   6 return v
//! A crash between 4 and 5 leaves a receipt whose root is not the head (spec case 2). Roll-forward is the
//! recovery step (KV-4); this file only classifies that state: reads serve the published head (the complete
//! old state), and writes refuse with `RecoveryRequired` so no commit is ever stacked on an unresolved one.
//! Single writer per store: the store `LOCK` (exclusive, non-blocking flock on the same inode the grove
//! kernel fences with, `src/grove_abi.zig` `storeLock`, `docs/storage.md`), plus a handle mutex.
const std = @import("std");
const codec = @import("codec.zig");
const read = @import("read.zig");

pub const garena = read.garena;
pub const gmap = read.gmap;
pub const receipts = @import("../storage/receipt_log.zig");
const journal = @import("../storage/journal.zig");
pub const Arena = garena.Arena;
pub const Tree = gmap.ArenaTree;
pub const View = read.View(Arena);
pub const Hash = codec.Hash;
const Io = std.Io;

/// `batch` is capped at 16 ops (spec 4.3 step 4, same bound as `cas_all`).
pub const max_batch_ops: usize = 16;
/// Receipt body bound (`receipt_log.v1.max_body_bytes`, spec section 6 case 10).
pub const max_body_bytes: usize = 16_384;
pub const commit_kind = "kvcommit";
/// RK-06b stage B: the head record may lag the receipt chain by at most this many commits
/// (design note ONE-APPEND 3.3). The writer syncs the heads journal at this count.
pub const max_head_lag: u64 = 256;

/// RK-06b: when the head record of a commit is synced.
pub const HeadSync = enum {
    /// Today: the head CAS is synced before the commit returns.
    each,
    /// Stage B: the head record is written at every commit, synced every `max_head_lag` commits,
    /// at fold and at close; the durable receipt decides the commit, recovery rolls the head forward.
    deferred,
};

pub const Error = error{
    /// The store LOCK is held by another handle (kernel rule: one writer per store, ADAPTER 8).
    LockUnavailable,
    /// Bad namespace (receipt node rules: 1..32 of [A-Za-z0-9_-]).
    InvalidNamespace,
    /// Empty key, key over 1024 bytes, or the same key twice in one batch.
    InvalidKey,
    /// 0 or more than 16 ops, or the receipt body over 16 KiB.
    Capacity,
    /// A durable step's outcome is unknown; the handle is fenced (K5). Reopen.
    OutcomeUnknown,
    /// The last `kvcommit` receipt is logged but its root is not the head (spec 4.3 rule b): KV-4 recovery
    /// must roll it forward before any new commit.
    RecoveryRequired,
    /// Receipt log and head disagree beyond rule b (spec 4.3 rule c), or a stored record is malformed.
    Corrupt,
    /// Internal publication failure: the head changed despite LOCK and the handle mutex.
    HeadMoved,
};

pub const Step = enum(u8) { read_head = 1, check_guards = 2, store_objects = 3, append_receipt = 4, publish_head = 5, done = 6 };

/// Test seam: called at the start of each commit step (no effect when null).
pub const Observer = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque, Step) void,
};

pub const Guard = union(enum) {
    none,
    /// The key's version at the commit base must equal this; 0 = the key must be absent (K3).
    version: u64,
};

pub const Op = struct {
    key: []const u8,
    /// null deletes the key.
    value: ?[]const u8,
    guard: Guard = .none,
};

pub const Result = union(enum) {
    committed: u64,
    /// Op `index` had a stale guard; `current` is that key's version at H0 (0 = absent). Nothing was written.
    mismatch: struct { index: usize, current: u64 },
};

pub const Options = struct {
    /// Kernel durability: every durable step syncs before return (SPEC section 2). Tests may not turn it off
    /// for fault cases.
    sync: bool = true,
    /// Receipt `at` (RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`); null = the real clock at commit.
    at: ?[20]u8 = null,
    /// Bounded decoded-node cache in bytes (0 = disabled).
    node_cache_bytes: usize = 64 * 1024 * 1024,
    /// RK-03a: step 3 stores its objects in one arena group (grouped fsync). false = one durable
    /// `Arena.put` each (the pre-RK-03 path; tests compare the stored bytes of both).
    group_objects: bool = true,
    /// Grouped fsync path: io_uring with sequential fallback (auto/uring) or sequential only.
    group_sync: garena.uring_sync.Mode = .auto,
    /// RK-06b stage A: step 3 appends its new blobs as one pack frame (one write + one sync).
    /// false = the RK-03a grouped file path. Reads always handle both layouts.
    pack_objects: bool = false,
    /// RK-06b stage B. `.each` = today's synced head CAS.
    head_sync: HeadSync = .each,
    /// Pack segment roll threshold (tests lower it; the format constant is 64 MiB).
    pack_segment_bytes: u64 = garena.pack.segment_limit,
    /// Test seam: unsynced head records that trigger the stage B sync (never above `max_head_lag`).
    head_sync_bound: u64 = max_head_lag,
};

pub const Store = struct {
    allocator: std.mem.Allocator,
    io: Io,
    dir: Io.Dir,
    lock: Io.File,
    arena: Arena,
    log: receipts.ReceiptLog,
    /// The empty tree (`map_empty`), H0 of a namespace whose head is unset.
    empty: Hash,
    options: Options,
    node_cache: gmap.NodeCache,
    /// Last verified `(ns, seq, head) -> State` classification (immutable receipt memo, active when cache is on).
    classify_lock: std.atomic.Value(bool) = .init(false),
    last_classified: ?Classified = null,
    mutex: Io.Mutex = .init,
    /// Set when a step returned an unknown outcome; every later mutation is refused (K5).
    fenced: bool = false,
    observer: ?Observer = null,

    /// Opens (creating if missing) the store directory `name` under `parent` as its single writer.
    /// Under LOCK it first removes the temp files of interrupted puts (`sweepTemps`). A failed sweep fails
    /// the open with its error: no handle is returned and LOCK is released. Committed data is not touched,
    /// and the next open starts the sweep again.
    pub fn open(a: std.mem.Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !Store {
        try parent.createDirPath(io, name);
        const dir = try parent.openDir(io, name, .{});
        errdefer dir.close(io);
        const lock = dir.createFile(io, "LOCK", .{ .read = true, .truncate = false, .lock = .exclusive, .lock_nonblocking = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
            error.WouldBlock => return error.LockUnavailable,
            else => return err,
        };
        errdefer {
            lock.unlock(io);
            lock.close(io);
        }
        if (options.sync) try lock.sync(io);
        var log = try receipts.ReceiptLog.open(a, io, dir, "log", .{ .chain_v1 = true, .sync = options.sync });
        errdefer log.close();
        var arena = try Arena.open(a, io, dir, "arena", .{ .sync = options.sync, .group_sync = options.group_sync, .pack = options.pack_objects, .pack_segment_bytes = options.pack_segment_bytes });
        errdefer arena.close();
        try sweepTemps(io, dir, &arena);
        const empty = try arena.put(&.{ 0, 0, 0, 0, 0 });
        return .{
            .allocator = a,
            .io = io,
            .dir = dir,
            .lock = lock,
            .arena = arena,
            .log = log,
            .empty = empty,
            .options = options,
            .node_cache = gmap.NodeCache.init(a, options.node_cache_bytes),
        };
    }

    /// Removes what a put left behind when its process died, or its delete failed, before the rename. The
    /// caller holds LOCK, so no KV writer and no contract 1.0.0 grove handle can own any of it. An ABI 1.0
    /// grove handle holds `owner.lock` and not LOCK: where that file exists it must be free, and it stays
    /// held for the sweep (the rule `src/grove_abi.zig` `open` follows for unmarked stores).
    fn sweepTemps(io: Io, dir: Io.Dir, arena: *Arena) !void {
        const owner: ?Io.File = if (dir.access(io, journal.lock_name, .{ .follow_symlinks = false }))
            journal.acquireOwnerLock(dir, io) catch |err| switch (err) {
                error.WouldBlock => return error.LockUnavailable,
                else => return err,
            }
        else |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        defer if (owner) |file| {
            file.unlock(io);
            file.close(io);
        };
        _ = try arena.removeOrphanTemps();
    }

    pub fn close(self: *Store) void {
        // Stage B step 5d at close. A failure changes nothing decided: every acknowledged commit
        // has its durable receipt, and the next open rolls the head forward.
        if (!self.fenced) self.log.syncHeads() catch {};
        self.node_cache.deinit();
        self.arena.close();
        self.log.close();
        self.lock.unlock(self.io);
        self.lock.close(self.io);
        self.dir.close(self.io);
        self.* = undefined;
    }

    // ---- public mutators -------------------------------------------------------------------------

    /// Sets `key` to `value`; returns the commit version.
    pub fn put(self: *Store, ns: []const u8, key: []const u8, value: []const u8) !u64 {
        return committed(try self.batch(ns, &.{.{ .key = key, .value = value }}));
    }

    /// Removes `key` (and only `key`); returns the commit version. Deleting an absent key is a commit too.
    pub fn delete(self: *Store, ns: []const u8, key: []const u8) !u64 {
        return committed(try self.batch(ns, &.{.{ .key = key, .value = null }}));
    }

    /// Compare-and-swap on the key's version (K3): commits `value` (null = delete) only if the key's version
    /// at the commit base equals `expected_version` (0 = absent).
    pub fn cas(self: *Store, ns: []const u8, key: []const u8, expected_version: u64, value: ?[]const u8) !Result {
        return self.batch(ns, &.{.{ .key = key, .value = value, .guard = .{ .version = expected_version } }});
    }

    /// All or nothing: 1..16 ops on distinct keys become visible at one instant, or none does.
    pub fn batch(self: *Store, ns: []const u8, ops: []const Op) !Result {
        try validate(ns, ops);
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.fenced) return error.OutcomeUnknown;
        return self.commit(ns, ops) catch |err| {
            if (self.fenced or err == error.AppendOutcomeUnknown) {
                self.fenced = true;
                return error.OutcomeUnknown;
            }
            return err;
        };
    }

    // ---- reads -----------------------------------------------------------------------------------

    /// The reader (KV-2 `View`) over the published head of `ns`. Its version is the receipt that named
    /// that head: equal to the log head when consistent, one less while a logged commit awaits roll-forward.
    pub fn view(self: *Store, ns: []const u8) !View {
        receipts.validateNode(ns) catch return error.InvalidNamespace;
        var kbuf: [64]u8 = undefined;
        const hk = read.headKey(&kbuf, ns) catch return error.InvalidNamespace;
        const head = try self.log.getKey(hk);
        const state = try self.classify(ns, head);
        const cache: ?*gmap.NodeCache = if (self.node_cache.max_bytes > 0) &self.node_cache else null;
        return View.openCached(self.allocator, &self.arena, head, state.version, cache);
    }

    // ---- the commit sequence ---------------------------------------------------------------------

    fn committed(r: Result) u64 {
        return switch (r) {
            .committed => |v| v,
            .mismatch => unreachable, // no guards
        };
    }

    fn step(self: *Store, s: Step) void {
        if (self.observer) |o| o.call(o.context, s);
    }

    fn validate(ns: []const u8, ops: []const Op) Error!void {
        receipts.validateNode(ns) catch return error.InvalidNamespace;
        if (ops.len == 0 or ops.len > max_batch_ops) return error.Capacity;
        for (ops, 0..) |op, i| {
            if (op.key.len == 0 or op.key.len > codec.max_key_bytes) return error.InvalidKey;
            for (ops[0..i]) |prior| if (std.mem.eql(u8, prior.key, op.key)) return error.InvalidKey;
        }
    }

    const State = struct { version: u64, pending: bool };
    const Classified = struct {
        ns_buf: [32]u8,
        ns_len: u8,
        seq: u64,
        head: ?Hash,
        state: State,
    };

    /// Spec 4.3 recovery rule, classification only: (a) consistent, (b) logged but unpublished, (c) Corrupt.
    fn classify(self: *Store, ns: []const u8, head: ?Hash) !State {
        const seq = try self.log.head(ns);
        if (seq == 0) {
            if (head != null) return error.Corrupt; // a head no receipt explains
            return .{ .version = 0, .pending = false };
        }
        if (self.node_cache.max_bytes > 0 and ns.len <= 32) {
            while (self.classify_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
            defer self.classify_lock.store(false, .release);
            if (self.last_classified) |c| {
                if (c.seq == seq and c.ns_len == ns.len and std.mem.eql(u8, c.ns_buf[0..c.ns_len], ns) and std.meta.eql(c.head, head)) {
                    return c.state;
                }
            }
        }
        const rs = try self.log.read(self.allocator, ns, seq, 1);
        defer receipts.freeReceipts(self.allocator, rs);
        if (rs.len != 1 or rs[0].seq != seq or !std.mem.eql(u8, rs[0].kind, commit_kind)) return error.Corrupt;
        const b = try parseBody(self.allocator, rs[0].body);
        const h0 = head orelse self.empty;
        const state: State = if (head != null and std.mem.eql(u8, &b.root, &h0))
            .{ .version = seq, .pending = false }
        else if (std.mem.eql(u8, &b.base, &h0))
            .{ .version = seq - 1, .pending = true }
        else if (try self.headLag(ns, seq, head, false)) |j|
            .{ .version = j, .pending = true }
        else
            return error.Corrupt;
        if (self.node_cache.max_bytes > 0 and ns.len <= 32) {
            var ns_buf: [32]u8 = undefined;
            @memcpy(ns_buf[0..ns.len], ns);
            while (self.classify_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
            self.last_classified = .{ .ns_buf = ns_buf, .ns_len = @intCast(ns.len), .seq = seq, .head = head, .state = state };
            self.classify_lock.store(false, .release);
        }
        return state;
    }

    /// RK-06b widened rule b (design note 3.3): the head `h` is the root of receipt `j` with
    /// `seq - 256 <= j < seq - 1` (an unset head is the empty tree, `j` = 0), every receipt `j+1..seq`
    /// is a well-formed `kvcommit` and `base(i)` = `root(i-1)` for each. Returns `j`, or null when
    /// the walk finds no such `j` (rule c). With `verify_roots` every `root(i)`, `j < i < seq`, must
    /// exist in the arena. Lag 1 is the unwidened rule b and is decided by the caller.
    pub fn headLag(self: *Store, ns: []const u8, seq: u64, head: ?Hash, verify_roots: bool) !?u64 {
        if (seq < 2) return null;
        const a = self.allocator;
        const from = if (seq > max_head_lag) seq - max_head_lag else 1;
        const rs = try self.log.read(a, ns, from, seq - from + 1);
        defer receipts.freeReceipts(a, rs);
        if (rs.len != seq - from + 1) return error.Corrupt;
        const bodies = try a.alloc(Body, rs.len);
        defer a.free(bodies);
        for (rs, bodies, 0..) |r, *b, k| {
            if (r.seq != from + k or !std.mem.eql(u8, r.kind, commit_kind)) return error.Corrupt;
            b.* = try parseBody(a, r.body);
        }
        // i walks down from seq; the candidate j is i - 1.
        var i = seq;
        while (i >= from) : (i -= 1) {
            const bi = bodies[@intCast(i - from)];
            if (i == 1) {
                if (head == null and std.mem.eql(u8, &bi.base, &self.empty)) return if (i == seq) null else 0;
                return null;
            }
            if (i - 1 < from) return null;
            const prev = bodies[@intCast(i - 1 - from)];
            if (!std.mem.eql(u8, &bi.base, &prev.root)) return null;
            if (head) |h| if (std.mem.eql(u8, &prev.root, &h)) {
                if (i == seq) return null; // lag 1: the caller's rule b
                if (verify_roots) {
                    var k = i;
                    while (k < seq) : (k += 1) {
                        if (!try self.arena.has(bodies[@intCast(k - from)].root)) return error.Corrupt;
                    }
                }
                return i - 1;
            };
        }
        return null;
    }

    fn keyVersion(self: *Store, tree: Tree, path: []const u8) !u64 {
        const leaf = (try tree.get(path)) orelse return 0;
        const d = codec.decodeLeaf(leaf) catch return error.Corrupt;
        const hdr = try self.arena.get(self.allocator, d.hash, .{ .start = 0, .end = codec.envelope_header_len });
        defer self.allocator.free(hdr);
        const e = codec.decodeEnvelope(hdr) catch return error.Corrupt;
        return e.key_version;
    }

    fn commit(self: *Store, ns: []const u8, ops: []const Op) !Result {
        const a = self.allocator;
        var kbuf: [64]u8 = undefined;
        const hk = read.headKey(&kbuf, ns) catch return error.InvalidNamespace;
        var paths: [max_batch_ops][]u8 = undefined;
        var npaths: usize = 0;
        defer for (paths[0..npaths]) |p| a.free(p);
        for (ops) |op| {
            const p = try a.alloc(u8, codec.pathLen(op.key.len));
            paths[npaths] = p;
            npaths += 1;
            _ = codec.encodePath(p, op.key) catch return error.InvalidKey;
        }

        // 1. Read head H0.
        self.step(.read_head);
        const head = try self.log.getKey(hk);
        const state = try self.classify(ns, head);
        if (state.pending) return error.RecoveryRequired;
        const h0 = head orelse self.empty;
        const v = state.version + 1;
        const cache: ?*gmap.NodeCache = if (self.node_cache.max_bytes > 0) &self.node_cache else null;
        const base = Tree{ .allocator = a, .source = &self.arena, .root = h0, .cache = cache };

        // 2. Guards against H0: any stale guard -> mismatch, nothing written.
        self.step(.check_guards);
        for (ops, paths[0..npaths], 0..) |op, path, i| switch (op.guard) {
            .none => {},
            .version => |want| {
                const current = try self.keyVersion(base, path);
                if (current != want) return .{ .mismatch = .{ .index = i, .current = current } };
            },
        };

        // 3. Value envelopes into the arena, fork/set/seal -> H1 (durable, unreferenced until step 5).
        //    RK-03a: all of them in one arena group; commitGroup returns only after every blob of the
        //    group is file-synced, renamed and dir-synced (shards + arena), i.e. before step 4 starts,
        //    so a receipt never names a node that is not durable.
        self.step(.store_objects);
        var hashes: [max_batch_ops]?Hash = @splat(null);
        var fork = try base.fork();
        defer fork.deinit();
        var grouped = self.options.group_objects or self.options.pack_objects;
        if (grouped) try self.arena.beginGroup();
        defer if (grouped) self.arena.abortGroup();
        for (ops, paths[0..npaths], 0..) |op, path, i| {
            if (op.value) |payload| {
                const buf = try a.alloc(u8, codec.envelope_header_len + payload.len);
                defer a.free(buf);
                const blob = codec.encodeEnvelope(buf, v, payload) catch return error.Corrupt;
                const h = try self.arena.put(blob);
                hashes[i] = h;
                try fork.set(path, codec.buildLeaf(h, payload.len) catch return error.Capacity);
            } else try fork.set(path, null);
        }
        var sealed_nodes: std.ArrayList(gmap.PublishedNode) = .empty;
        defer {
            for (sealed_nodes.items) |sn| sn.node.deinit(self.node_cache.allocator);
            sealed_nodes.deinit(self.node_cache.allocator);
        }
        const h1 = if (self.node_cache.max_bytes > 0)
            try fork.sealCapturing(self.node_cache.allocator, &sealed_nodes)
        else
            try fork.seal();
        if (grouped) {
            grouped = false; // commitGroup closes the group on success and on error
            // RK-06b: in pack mode the new blobs become one frame carrying (ns, v, H0, H1); it is
            // durable (S1 returned) before step 4 writes the receipt.
            try self.arena.commitGroupFramed(.{ .owner = ns, .version = v, .base = h0, .root = h1 });
        }

        // 4. Receipt: its seq is the commit version.
        self.step(.append_receipt);
        const body = try encodeBody(a, h0, h1, ops, hashes[0..ops.len]);
        defer a.free(body);
        if (body.len > max_body_bytes) return error.Capacity;
        var at: [20]u8 = self.options.at orelse nowRfc3339(self.io);
        const r = try self.log.append(ns, commit_kind, &at, body);
        defer receipts.freeReceipt(a, r);
        // Recovery can publish this receipt even if the head CAS rolls back
        // its own write. Every subsequent failure requires a reopen.
        errdefer self.fenced = true;
        if (r.seq != v) return error.Corrupt;

        // 5. Publish: the one instant the commit becomes visible (K1).
        self.step(.publish_head);
        const published = switch (self.options.head_sync) {
            .each => try self.log.cas(hk, head, h1),
            .deferred => try self.log.casDeferred(hk, head, h1),
        };
        switch (published) {
            .swapped => {},
            // Unreachable while LOCK and the mutex are held; no retry, since step 4 already logged v.
            .mismatch => return error.HeadMoved,
        }
        // Stage B step 5d: bound the head lag (a failure fences; this commit is already decided).
        if (self.options.head_sync == .deferred and self.log.heads_unsynced >= self.options.head_sync_bound) try self.log.syncHeads();

        // Populate cache and immutable classification memo only after durability and publication succeed.
        if (self.node_cache.max_bytes > 0) {
            if (ns.len <= 32) {
                var ns_buf: [32]u8 = undefined;
                @memcpy(ns_buf[0..ns.len], ns);
                while (self.classify_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
                self.last_classified = .{ .ns_buf = ns_buf, .ns_len = @intCast(ns.len), .seq = v, .head = h1, .state = .{ .version = v, .pending = false } };
                self.classify_lock.store(false, .release);
            }
            for (sealed_nodes.items) |sn| self.node_cache.insertNode(sn.hash, sn.node);
            sealed_nodes.clearRetainingCapacity();
            for (ops, hashes[0..ops.len]) |op, maybe_h| {
                const payload = op.value orelse continue;
                const h = maybe_h orelse continue;
                const env_len = codec.envelope_header_len + payload.len;
                if (env_len > gmap.NodeCache.max_cached_blob_bytes) continue;
                if (a.alloc(u8, env_len)) |buf| {
                    defer a.free(buf);
                    if (codec.encodeEnvelope(buf, v, payload)) |blob| {
                        self.node_cache.insertBlobCopy(h, blob);
                    } else |_| {}
                } else |_| {}
            }
        }

        // 6. Return v.
        self.step(.done);
        return .{ .committed = v };
    }
};

const Body = struct { base: Hash, root: Hash };

fn hexHash(s: []const u8) !Hash {
    var h: Hash = undefined;
    if (s.len != h.len * 2) return error.Corrupt;
    _ = std.fmt.hexToBytes(&h, s) catch return error.Corrupt;
    return h;
}

/// `base` and `root` of a `kvcommit` body.
pub fn parseBody(a: std.mem.Allocator, body: []const u8) !Body {
    const Raw = struct { base: []const u8, root: []const u8 };
    const parsed = std.json.parseFromSlice(Raw, a, body, .{ .ignore_unknown_fields = true }) catch return error.Corrupt;
    defer parsed.deinit();
    return .{ .base = try hexHash(parsed.value.base), .root = try hexHash(parsed.value.root) };
}

/// `{"base":"<H0 hex>","root":"<H1 hex>","ops":[{"k":"<hexkey>","h":"<value hash hex>"|null}...]}` (spec 4.3 step 4).
pub fn encodeBody(a: std.mem.Allocator, h0: Hash, h1: Hash, ops: []const Op, hashes: []const ?Hash) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.print(a, "{{\"base\":\"{x}\",\"root\":\"{x}\",\"ops\":[", .{ &h0, &h1 });
    for (ops, hashes, 0..) |op, h, i| {
        if (i != 0) try out.append(a, ',');
        try out.print(a, "{{\"k\":\"{x}\",\"h\":", .{op.key});
        if (h) |hash| try out.print(a, "\"{x}\"}}", .{&hash}) else try out.appendSlice(a, "null}");
    }
    try out.appendSlice(a, "]}");
    return out.toOwnedSlice(a);
}

fn nowRfc3339(io: Io) [20]u8 {
    const now = Io.Clock.Timestamp.now(io, .real);
    const secs: u64 = @intCast(@max(0, now.raw.toSeconds()));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    var out: [20]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{ yd.year, md.month.numeric(), @as(u8, md.day_index) + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute() }) catch unreachable;
    return out;
}

test "kv write: body encoding round-trips base and root" {
    const a = std.testing.allocator;
    const h0 = garena.blake3Multihash("a");
    const h1 = garena.blake3Multihash("b");
    const vh = garena.blake3Multihash("c");
    const body = try encodeBody(a, h0, h1, &.{ .{ .key = "\x01\xff", .value = "x" }, .{ .key = "k", .value = null } }, &.{ vh, null });
    defer a.free(body);
    const b = try parseBody(a, body);
    try std.testing.expectEqualSlices(u8, &h0, &b.base);
    try std.testing.expectEqualSlices(u8, &h1, &b.root);
    try std.testing.expect(std.mem.indexOf(u8, body, "{\"k\":\"01ff\",\"h\":\"") != null);
    try std.testing.expect(std.mem.endsWith(u8, body, "{\"k\":\"6b\",\"h\":null}]}"));
    const at = nowRfc3339(std.testing.io);
    try std.testing.expectEqual(@as(u8, 'T'), at[10]);
}
