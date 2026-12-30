//! GROVE C ABI engine and arena, per GROVE SPEC sections 1, 2 and 8.
//! Depends on std and storage APIs; returned buffers belong to the caller.
const std = @import("std");
const grove_v1 = @import("grove_build").grove_v1;
const store_client = @hasDecl(@import("grove_build"), "store_client") and @import("grove_build").store_client;
const socket_client = @import("server/legacy_native.zig");
comptime {
    if (store_client) {
        @export(&socket_client.connect, .{ .name = "rural_connect" });
        @export(&socket_client.reconnect, .{ .name = "rural_resume" });
    }
    const opts = @import("grove_build");
    if (@hasDecl(opts, "transactions") and opts.transactions) _ = @import("transaction_abi.zig");
}
const journal = @import("storage/journal.zig");
const receipt_log = @import("storage/receipt_log.zig");
const hj = receipt_log.heads_journal;
const arena = @import("storage/arena.zig");
pub const NativeReadView = @import("storage/grove_read_view.zig").Root;

/// Source-internal bridge only: does not enter the serialized C ABI. The owner
/// must be alive at entry; acknowledged sealed hashes only, never fork handles.
/// Existing leases keep the engine's arena, owner lock and Io runtime alive.
pub fn retainReadView(e: *Engine, store_id: [16]u8, hash: [34]u8, scratch: []u8) !NativeReadView {
    if (!grove_v1) return error.UnsupportedVersion;
    if (store_client and e.remote != null) return error.NotOverSocket;
    return NativeReadView.capture(&e.arena, store_id, hash, scratch);
}
const tree_seal = @import("storage/tree_seal.zig");
const format = @import("storage/grove_format.zig");
const substrate_probe = @import("storage/substrate_probe.zig");
pub const maintenance = @import("storage/grove_maintenance.zig");
const publication = @import("storage/grove_commit.zig").Codec(format);
const DurableLog = receipt_log.Format2(format);
const Scan = @import("storage/grove_scan.zig").Scan(format);
const canonicalBody = @import("storage/grove_fsck.zig").canonicalBody;
const LazyTree = @import("storage/grove_map.zig").ArenaTree;
const Fork = if (grove_v1) LazyTree.Fork else Map;
const Map = @import("storage/persistent_map.zig").Map;
const Tree = struct { map: Map, sealed: tree_seal.Sealed };
const Io = std.Io;
const gpa = std.heap.smp_allocator;
const Buf = extern struct { ptr: ?[*]u8 = null, len: usize = 0 };

/// Source-only bridge for a serialized RUR1 server. The engine owns LOCK and
/// the directory for the lifetime of the handle. These names add no C exports.
pub const legacy_server = struct {
    pub const Handle = Engine;
    pub fn storedIdentity(io: Io, root: Io.Dir) ![16]u8 {
        const marker = try publication.read(gpa, io, root, "FORMAT");
        defer gpa.free(marker);
        const identity_record = try format.decodeFormat(gpa, marker);
        defer identity_record.deinit(gpa);
        return identity_record.store_id;
    }
    pub const Buffer = Buf;
    pub const close = rural_grove_close;
    pub fn abandon(engine: *Handle) void {
        if (store_client and engine.remote != null) return socket_client.close(engine);
        releaseEngine(engine, false);
    }
    pub const lastError = rural_grove_last_error;
    pub const freeBuffer = rural_grove_buf_free;
    pub const logHead = rural_grove_log_head;
    pub const getKey = rural_grove_get_key;
    pub const arenaHas = rural_grove_arena_has;
    pub const arenaPut = rural_grove_arena_put;
    pub const arenaGet = rural_grove_arena_get;
    pub const barrier = rural_grove_barrier;
    pub const Stream = PutStream;
    pub const putBegin = rural_grove_arena_put_begin;
    pub const putChunk = rural_grove_arena_put_chunk;
    pub const putFinish = rural_grove_arena_put_finish;
    pub const putAbort = rural_grove_arena_put_abort;
    pub const mapEmpty = rural_grove_map_empty;
    pub const mapFork = rural_grove_map_fork;
    pub const mapGet = rural_grove_map_get;
    pub const mapSet = rural_grove_map_set;
    pub const mapSeal = rural_grove_map_seal;
    pub const mapDrop = rural_grove_map_drop;
    pub const mapList = rural_grove_map_list;
    pub const mapListEntries = rural_grove_map_list_entries;
    pub const mapGetSealed = rural_grove_map_get_sealed;
    pub const mapLen = rural_grove_map_len;
    pub const arenaPutSealed = rural_grove_arena_put_sealed;
    pub const arenaSealedMeta = rural_grove_arena_sealed_meta;
    pub const arenaRedact = rural_grove_arena_redact;
    pub const arenaImportRedaction = rural_grove_arena_import_redaction;
    pub const arenaCollected = rural_grove_arena_collected;
    pub const mapDiff = rural_grove_map_diff;
    pub const syncMode = rural_grove_sync_mode;
    pub const openReadHandle = rural_grove_open_read;
    pub const scan = rural_grove_scan;
    pub const reclaimPlan = rural_grove_reclaim_plan;
    pub const reclaimApply = rural_grove_reclaim_apply;
    pub const forgetPlan = reclaimForget;
    pub const SnapshotCut = struct {
        context: *anyopaque,
        release: *const fn (*anyopaque) void,
    };

    pub fn copySnapshot(engine: *Handle, dest: []const u8, base: ?[]const u8) !Buffer {
        return copySnapshotAfterCut(engine, dest, base, null);
    }

    /// The caller can release its writer turn once the metadata cut is fixed.
    /// Keep failures on this thread instead of modifying shared last_error.
    pub fn copySnapshotAfterCut(engine: *Handle, dest: []const u8, base: ?[]const u8, cut: ?SnapshotCut) !Buffer {
        var result: Buffer = .{};
        try snapshot(engine, dest, base, &result, cut);
        return result;
    }
    pub const logImport = rural_grove_log_import;
    pub const Swap = CasOp;
    pub const cas = rural_grove_cas;
    pub const casAll = rural_grove_cas_all;
    pub const appendSoft = rural_log_append_soft;
    pub const logWait = rural_log_wait;
    pub const logDurable = rural_log_durable;
    pub const logRead = rural_grove_log_read;
    pub const refresh = rural_grove_refresh;
    pub const isReadOnly = rural_grove_is_read_only;
    pub const stats = rural_grove_stats;
    pub const openReport = rural_grove_open_report;
    pub const checkpoint = rural_grove_checkpoint;

    pub fn openV1(path: []const u8, node: []const u8) !*Handle {
        if (!grove_v1) return error.UnsupportedVersion;
        try receipt_log.validateNode(node);
        return openEngine(path.ptr, path.len, node);
    }

    pub fn status(err: anyerror) u32 {
        return @intCast(code(err));
    }

    /// Compute the exact next soft receipt without placing it. Only the server
    /// owning this engine may append between this check and journaled placement.
    pub fn planAppend(a: std.mem.Allocator, engine: *Handle, node: []const u8, kind: []const u8, at: []const u8, body: []const u8) !receipt_log.Receipt {
        return planNext(a, engine, node, kind, at, body, null);
    }

    /// The caller holds the writer turn. A non-null predecessor must be the
    /// last successful prediction for this node in this unplaced group.
    pub fn planNext(a: std.mem.Allocator, engine: *Handle, node: []const u8, kind: []const u8, at: []const u8, body: []const u8, prior: ?receipt_log.Receipt) !receipt_log.Receipt {
        if (store_client and engine.remote != null) return error.NotOverSocket;
        const io = engine.threaded.io();
        engine.mutex.lockUncancelable(io);
        defer engine.mutex.unlock(io);
        if (engine.read_only) return error.Immutable;
        const log = if (engine.durable) |*log| log else return error.Format2Required;
        _ = try engine.appendBody(body.ptr, body.len);
        if (engine.generation == std.math.maxInt(u64)) return error.GenerationExhausted;
        // Use the receipt codec for the same field checks as appendSoft before
        // consulting the node, including its legacy InvalidRecord status.
        const fields = try receipt_log.v1.hashedText(a, node, 1, receipt_log.genesis, kind, at, body);
        a.free(fields);
        const previous = try log.head(node);
        const node_state = log.states.get(node);
        if (node_state) |s| if (s.follower_marked) return error.FollowerNode;
        if (receipt_log.followerMarked(io, engine.root, node) catch return error.FollowerMarkUnreadable) return error.FollowerNode;
        // The socket host commits one group before admitting the next.
        // An existing unjournaled soft row or flight is an ownership violation.
        if (log.flight != null) return error.AppendOutcomeUnknown;
        if (log.soft.get(node)) |soft| if (soft.items.items.len != 0) return error.AppendOutcomeUnknown;
        const base = if (prior) |predicted| predicted.seq else previous;
        if (prior != null and base <= previous) return error.AppendOutcomeUnknown;
        const sequence = std.math.add(u64, base, 1) catch return error.LogLimitExceeded;
        if (sequence > format.max_json_integer) return error.LogLimitExceeded;
        const prev = if (prior) |predicted| predicted.hash else if (node_state) |s| s.commit.head.hash else receipt_log.genesis;
        const hash = try receipt_log.v1.chainHash(a, node, sequence, prev, kind, at, body);
        return .{ .seq = sequence, .prev = prev, .hash = hash, .kind = kind, .at = at, .body = body };
    }

    pub fn identity(engine: *Handle) [16]u8 {
        if (store_client) if (engine.remote) |remote| return remote.client.slot.store;
        return engine.durable.?.identity.store_id;
    }

    pub fn dir(engine: *Handle) Io.Dir {
        return engine.root;
    }

    pub fn engineIo(engine: *Handle) Io {
        return engine.threaded.io();
    }

    pub fn mutationGeneration(engine: *Handle) u64 {
        const io = engineIo(engine);
        engine.mutex.lockUncancelable(io);
        defer engine.mutex.unlock(io);
        return engine.generation;
    }
};
pub const test_api = if (@import("builtin").is_test) struct {
    pub const Handle = Engine;
    pub const Buffer = Buf;
    pub const open = rural_grove_open;
    pub const openV1 = rural_grove_open_v1;
    pub const close = rural_grove_close;
    pub const lastError = rural_grove_last_error;
    pub const free = rural_grove_buf_free;
    pub const append = rural_grove_log_append;
    pub const appendSoft = rural_log_append_soft;
    pub const read = rural_grove_log_read;
    pub const head = rural_grove_log_head;
    pub const import = rural_grove_log_import;
    pub const cas = rural_grove_cas;
    pub const casAll = rural_grove_cas_all;
    pub const get = rural_grove_get_key;
    // ABI 1.6 surfaces for the trinity property tests (spec/bend2/abi16).
    pub const v1 = grove_v1;
    pub const openRead = rural_grove_open_read;
    pub const refresh = rural_grove_refresh;
    pub const notifyDrain = rural_grove_notify_drain;
    pub const openReport = rural_grove_open_report;
    pub const stats = rural_grove_stats;
    pub const barrier = rural_grove_barrier;
    pub const checkpoint = rural_grove_checkpoint;
    // ABI 1.7 (src/u1203_trinity_abi17_test.zig)
    pub const Put = PutStream;
    pub const arenaPut = rural_grove_arena_put;
    pub const arenaGet = rural_grove_arena_get;
    pub const putBegin = rural_grove_arena_put_begin;
    pub const putChunk = rural_grove_arena_put_chunk;
    pub const putFinish = rural_grove_arena_put_finish;
    pub const putAbort = rural_grove_arena_put_abort;
    pub const reclaimPlan = rural_grove_reclaim_plan;
    pub const reclaimApply = rural_grove_reclaim_apply;
    pub const arenaCollected = rural_grove_arena_collected;
    pub const snapshot = rural_grove_snapshot;
    pub const upgradeCopy = rural_grove_upgrade_copy;
} else struct {};
/// Per-handle call counters (RS-11). Each is incremented once at the ABI entry
/// point, under the engine mutex; `stats` itself counts nothing.
const faultio = @import("storage/grove_fault_io.zig");
/// RS-11 call counters. Fields are in sorted key order: writeStats emits them in declaration order.
const Calls = struct {
    arena_collected: u64 = 0,
    arena_get: u64 = 0,
    arena_put: u64 = 0,
    arena_put_abort: u64 = 0,
    arena_put_begin: u64 = 0,
    arena_put_chunk: u64 = 0,
    arena_put_finish: u64 = 0,
    barrier: u64 = 0,
    cas: u64 = 0,
    cas_all: u64 = 0,
    checkpoint: u64 = 0,
    log_append: u64 = 0,
    map_seal: u64 = 0,
    notify_drain: u64 = 0,
    notify_fd: u64 = 0,
    reclaim_apply: u64 = 0,
    reclaim_plan: u64 = 0,
    refresh: u64 = 0,
    scan: u64 = 0,
};
const Engine = struct {
    remote: if (store_client) ?*socket_client.Remote else void = if (store_client) null else {},
    threaded: Io.Threaded,
    mutex: Io.Mutex = .init,
    root: Io.Dir,
    lock: Io.File = undefined,
    legacy_lock: ?Io.File = null,
    arena: arena.Arena,
    log: receipt_log.ReceiptLog,
    durable: ?DurableLog = null,
    generation: u64 = 1,
    forks: std.AutoHashMap(u64, Fork),
    next_fork: u64 = 1,
    trees: std.AutoHashMap([34]u8, Tree),
    empty_tree: [34]u8 = undefined,
    last_error: [512]u8 = undefined,
    last_error_len: usize = 0,
    // RS-03: a read handle holds no LOCK, only a shared lock on READERS.
    read_only: bool = false,
    readers: ?Io.File = null,
    // RS-04: NOTIFY generation file (writer: read_write; reader: opened lazily).
    notify: ?Io.File = null,
    notify_generation: u64 = 0,
    notify_dirty: bool = false,
    notify_failures: u64 = 0,
    /// H-06: the last NOTIFY pwrite failed; the next bump retries it.
    notify_owed: bool = false,
    notify_watch: i32 = -1,
    darwin_watch: if (builtin_os == .macos) @import("storage/darwin_notify.zig").Watch else void =
        if (builtin_os == .macos) .{} else {},
    calls: Calls = .{},
    /// RS-11 kernel I/O counters, active for the duration of each ABI call.
    sink: faultio.Sink = .{},
    max_cas_bytes: u64 = 0,
    outcome_unknown: u64 = 0,
    /// RS-08: tails repaired by this handle's open on a format-2 store (from the recovery plan).
    repairs: std.ArrayList(receipt_log.RepairedTail) = .empty,
    put_streams: [max_open_streams]?*PutStream = @splat(null),
    /// RS-06 snapshots copying the arena; RS-05 reclamation refuses while > 0.
    snapshots: u32 = 0,
    /// ABI 1.9: this handle appended without a sync at least once. While false, `settle` does
    /// nothing at all, so a client of the older calls sees the same writes and syncs as before.
    soft_used: bool = false,
    /// ABI 1.9: group commits NOTIFY has announced.
    groups_announced: u64 = 0,

    fn tree(self: *Engine, hash: [34]u8) LazyTree {
        return .{ .allocator = gpa, .source = &self.arena, .root = hash };
    }
    // Invalidate before a storage call: uncertain outcomes must invalidate too.
    fn mutate(self: *Engine) !void {
        if (self.read_only) return error.Immutable;
        if (self.durable) |*log| try log.requireServing();
        self.notify_dirty = true;
        self.generation = std.math.add(u64, self.generation, 1) catch return error.GenerationExhausted;
    }
    /// RS-04 NT-3: one pwrite, no sync, never fails the operation.
    /// Runs (deferred) before the mutex is released, so before the caller
    /// sees the acknowledgement. Failed or uncertain mutations bump too
    /// (a spurious wake-up is allowed, a missing one is not).
    /// H-06: a failed pwrite is counted (stats notify_failures) and owed: the
    /// writer's next bump (any mutation, or close) writes it again, so the
    /// wake-up and the H-05 committed end reach readers late, never not at all.
    fn notifyBump(self: *Engine) void {
        if (!self.notify_dirty and !self.notify_owed) return;
        const file = self.notify orelse {
            self.notify_dirty = false;
            return;
        };
        if (self.notify_dirty) self.notify_generation +|= 1;
        self.notify_dirty = false;
        const word = notifyWord(self.notify_generation, self.headsCommitted());
        file.writePositionalAll(self.threaded.io(), &word, 0) catch {
            self.notify_failures +|= 1;
            self.notify_owed = true;
            return;
        };
        self.sink.wrote(.notify, word.len); // RS-11 bytes_written.notify
        self.notify_owed = false;
    }
    /// ABI 1.9: NOTIFY announces the durable mark, never a soft append: a reader sees no row
    /// above the mark. One bump per group commit; every call that learns of a commit comes here
    /// before it returns, so no waiter returns before its row was announced (NT-1).
    /// Caller holds the engine mutex.
    fn announceMark(self: *Engine) void {
        const log = if (self.durable) |*d| d else return;
        log.base.mutex.lockUncancelable(log.base.io);
        const groups = log.group_commits;
        log.base.mutex.unlock(log.base.io);
        if (groups == self.groups_announced) return;
        self.groups_announced = groups;
        self.notify_dirty = true;
        self.notifyBump();
    }
    /// An uncertain commit may be on disk: wake readers, a spurious wake-up is allowed.
    fn announceUnknown(self: *Engine) void {
        self.notify_dirty = true;
        self.notifyBump();
    }
    /// ABI 1.9: make every soft row durable. The caller holds the engine mutex, so no soft row
    /// can be added meanwhile: until it lets go, no group commit is under way or can start and
    /// the log's files stand still.
    fn settle(self: *Engine) !void {
        if (!self.soft_used) return;
        const log = if (self.durable) |*d| d else return;
        const outer = faultio.active;
        faultio.active = &self.sink;
        defer faultio.active = outer;
        log.settleSoft() catch |err| {
            self.announceUnknown();
            return err;
        };
        self.announceMark();
    }
    /// H-05: the heads journal end this writer has fsynced (journal_end only moves after the
    /// fsync; a failed append leaves it unchanged). Published in NOTIFY for read handles.
    fn headsCommitted(self: *Engine) hj.Committed {
        const log = if (self.durable) |*d| &d.base else return .{ .generation = 0, .end = hj.header_bytes };
        return .{ .generation = log.heads_gen, .end = if (log.journal_live) log.journal_end else hj.header_bytes };
    }
    /// RS-08: copy this open's repaired tails out of the (just settled) recovery plan.
    fn recordRepairs(self: *Engine) !void {
        const raw = try publication.read(gpa, self.threaded.io(), self.root, "recovery/plan.intent");
        defer gpa.free(raw);
        const plan = try format.decodeRepairPlan(gpa, raw);
        defer plan.deinit(gpa);
        for (plan.entries) |entry| {
            const ev = entry.intent.event;
            const node = try gpa.dupe(u8, ev.node);
            errdefer gpa.free(node);
            try self.repairs.append(gpa, .{ .node = node, .segment = ev.segment, .valid_bytes = ev.last_good.end, .dropped_bytes = ev.bytes_dropped, .last_seq = ev.last_good.seq });
        }
    }
    /// The body of an append, by the checker's own rule: what rural-grove-fsck would call corrupt
    /// is refused as InvalidRecord. Call it before `mutate`, whose bump writes NOTIFY, so that a
    /// refusal writes nothing. An import does not ask: an existing history must stay readable.
    /// The phase-1 encodings have opaque bodies and no checker.
    fn appendBody(self: *Engine, ptr: ?[*]const u8, len: usize) ![]const u8 {
        if (self.read_only) return error.Immutable;
        if (self.durable) |*log| try log.requireServing();
        const body = try bytes(ptr, len);
        if (body.len > receipt_log.max_field_bytes) return error.FieldTooLarge;
        if (grove_v1 and !canonicalBody(body)) return error.InvalidRecord;
        return body;
    }
    fn repairedTails(self: *const Engine) []const receipt_log.RepairedTail {
        return if (self.durable != null) self.repairs.items else self.log.repairedTailDetails();
    }
    fn fail(self: *Engine, e: anyerror) i32 {
        const name = @errorName(e);
        self.last_error_len = @min(name.len, self.last_error.len);
        @memcpy(self.last_error[0..self.last_error_len], name[0..self.last_error_len]);
        if (e == error.AppendOutcomeUnknown) self.outcome_unknown += 1;
        return code(e);
    }
};
fn code(e: anytype) i32 {
    return switch (@as(anyerror, e)) {
        error.NotFound => 1,
        // ABI 1.8 G2: an append on an imported (follower) log is the wrong node for a local write.
        error.WrongLocalNode, error.FollowerNode => 11,
        error.AppendOutcomeUnknown => 12,
        error.Redacted => if (grove_v1) 9 else 8,
        error.Immutable => 2,
        error.InvalidRecord, error.InvalidPath, error.InvalidNode, error.InvalidKey, error.InvalidLeaf, error.InvalidSealedMeta => 3,
        error.UnknownFork => 4,
        error.ChainBroken => 5,
        error.Corrupt, error.IdentityMismatch, error.UnsupportedVersion, error.LengthOverflow => if (grove_v1) 10 else 8,
        error.InvalidScan, error.InvalidFlags, error.SoftModeUnsupported => 3,
        error.CasMismatch => 6,
        error.FieldTooLarge, error.BlobTooLarge, error.OutOfMemory, error.NoSpaceLeft, error.SegmentLimitExceeded, error.LogLimitExceeded, error.LimitExceeded => 7,
        else => 8,
    };
}
fn bytes(ptr: ?[*]const u8, len: usize) ![]const u8 {
    if (len == 0) return &.{};
    return (ptr orelse return error.InvalidPath)[0..len];
}
export fn rural_grove_abi_version() callconv(.c) u32 {
    return if (grove_v1) 0x00010009 else 0x00010000;
}
export fn rural_grove_open(dir: ?[*]const u8, dir_len: usize, out: *?*Engine) callconv(.c) i32 {
    return openHandle(dir, dir_len, null, out);
}
fn rural_grove_open_v1(dir: ?[*]const u8, dir_len: usize, local_node: ?[*]const u8, local_node_len: usize, out: *?*Engine) callconv(.c) i32 {
    var out_l: ?*Engine = null;
    defer out.* = out_l;
    const node = bytes(local_node, local_node_len) catch |err| return code(err);
    receipt_log.validateNode(node) catch |err| return code(err);
    return openHandle(dir, dir_len, node, &out_l);
}
fn openHandle(dir: ?[*]const u8, dir_len: usize, node: ?[]const u8, out: *?*Engine) i32 {
    var out_l: ?*Engine = null;
    defer out.* = out_l;
    out_l = openEngine(dir, dir_len, node) catch |err| return code(err);
    return 0;
}
fn openEngine(dir: ?[*]const u8, dir_len: usize, node: ?[]const u8) !*Engine {
    const e = try gpa.create(Engine);
    errdefer gpa.destroy(e);
    e.* = .{ .threaded = Io.Threaded.init(gpa, .{}), .root = undefined, .arena = undefined, .log = undefined, .forks = std.AutoHashMap(u64, Fork).init(gpa), .trees = std.AutoHashMap([34]u8, Tree).init(gpa) };
    errdefer {
        e.forks.deinit();
        e.trees.deinit();
        e.threaded.deinit();
    }
    try open(e, dir, dir_len, node);
    return e;
}
fn exists(root: Io.Dir, io: Io, path: []const u8) !bool {
    _ = root.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}
// Creation-shape checks live in storage/grove_bootstrap.zig so fsck runs the same ones.
const bootstrap = @import("storage/grove_bootstrap.zig");
fn emptyRoot(root: Io.Dir, io: Io, pending: bool) !void {
    return bootstrap.emptyRoot(root, io, pending, null);
}
fn bootstrapShape(root: Io.Dir, io: Io, node: []const u8) !void {
    return bootstrap.bootstrapShape(root, io, node, null);
}
fn bootstrapWrite(io: Io, dir: Io.Dir, path: []const u8, data: []const u8) !void {
    const file = try dir.createFile(io, path, .{ .read = true, .truncate = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.nlink != 1) return error.Corrupt;
    try file.setLength(io, 0);
    try file.writePositionalAll(io, data, 0);
    try file.sync(io);
}
const Bootstrap = struct {
    // Internal deterministic process-interruption seam; production never cuts.
    cut: ?usize = null,
    step: usize = 0,
    fn next(self: *Bootstrap) !void {
        defer self.step += 1;
        if (self.cut == self.step) return error.BootstrapInterrupted;
    }
};
// FORMAT.next is a synced intent BEFORE any directories are created. FORMAT is
// published last. Re-entry under LOCK resumes only the bounded bootstrap shape.
fn initialize(e: *Engine, node: ?[]const u8, cuts: *Bootstrap) !void {
    const io = e.threaded.io();
    var marker: []u8 = undefined;
    var write_intent = false;
    if (try exists(e.root, io, "FORMAT.next")) {
        marker = try publication.read(gpa, io, e.root, "FORMAT.next");
        if (format.decodeFormat(gpa, marker)) |identity| {
            identity.deinit(gpa);
        } else |err| {
            gpa.free(marker);
            if (err != error.Corrupt) return err;
            // A torn intent can precede directories, never follow them.
            try emptyRoot(e.root, io, true);
            const n = node orelse return error.Corrupt;
            var uuid: [16]u8 = undefined;
            io.random(&uuid);
            marker = try format.encodeFormat(gpa, .{ .store_id = uuid, .node = n });
            write_intent = true;
        }
    } else {
        try emptyRoot(e.root, io, false);
        const n = node orelse return error.Corrupt;
        var uuid: [16]u8 = undefined;
        io.random(&uuid);
        marker = try format.encodeFormat(gpa, .{ .store_id = uuid, .node = n });
        write_intent = true;
    }
    defer gpa.free(marker);
    const identity = try format.decodeFormat(gpa, marker);
    defer identity.deinit(gpa);
    if (node) |n| if (!std.mem.eql(u8, n, identity.node)) return error.WrongLocalNode;
    try bootstrapShape(e.root, io, identity.node);
    if (write_intent) {
        try bootstrapWrite(io, e.root, "FORMAT.next", marker);
    } else {
        // A prior write may have completed before its sync failed. Retry the
        // sync without truncating the only durable bootstrap identity.
        const intent = try e.root.openFile(io, "FORMAT.next", .{ .mode = .read_write, .follow_symlinks = false });
        defer intent.close(io);
        if ((try intent.stat(io)).nlink != 1) return error.Corrupt;
        try intent.sync(io);
    }
    try publication.syncDir(io, e.root);
    try cuts.next();
    e.root.createDir(io, "arena", .default_dir) catch |err| if (err != error.PathAlreadyExists) return err;
    try cuts.next();
    const blobs = try e.root.openDir(io, "arena", .{});
    defer blobs.close(io);
    try publication.syncDir(io, blobs);
    try cuts.next();
    e.root.createDir(io, "log", .default_dir) catch |err| if (err != error.PathAlreadyExists) return err;
    try cuts.next();
    const log = try e.root.openDir(io, "log", .{});
    defer log.close(io);
    try bootstrapWrite(io, log, "heads.bin", &format.legacyRefusalSentinel());
    if (@import("builtin").is_test) try BootstrapFenceCut.afterHeadsSync(e);
    try cuts.next();
    log.createDir(io, identity.node, .default_dir) catch |err| if (err != error.PathAlreadyExists) return err;
    try cuts.next();
    const local = try log.openDir(io, identity.node, .{});
    defer local.close(io);
    const commit = try format.encodeCommitSlot(gpa, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
    defer gpa.free(commit);
    try bootstrapWrite(io, local, "COMMIT.A", commit);
    try cuts.next();
    try publication.syncDir(io, local);
    try cuts.next();
    try publication.syncDir(io, log);
    try cuts.next();
    try publication.syncDir(io, e.root);
    try cuts.next();
    try e.root.rename("FORMAT.next", e.root, "FORMAT", io);
    try cuts.next();
    try publication.syncDir(io, e.root);
    try cuts.next();
}
// Unlock the open file description before close: forked copies must not extend
// the owning handle's lifetime. Applies to successful opens and every unwind.
fn releaseLock(file: Io.File, io: Io) void {
    file.unlock(io);
    file.close(io);
}
// Format-2's shared fence is the same existing LOCK inode used by fsck.
fn storeLock(root: Io.Dir, io: Io, create: bool) !Io.File {
    const file = if (create) root.createFile(io, "LOCK", .{ .read = true, .truncate = false, .exclusive = true, .lock = .exclusive, .lock_nonblocking = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
        error.PathAlreadyExists => root.openFile(io, "LOCK", .{ .mode = .read_write, .follow_symlinks = false, .lock = .exclusive, .lock_nonblocking = true }) catch |open_err| switch (open_err) {
            error.WouldBlock => return error.StoreOwned,
            else => return open_err,
        },
        error.WouldBlock => return error.StoreOwned,
        else => return error.LockUnavailable,
    } else root.openFile(io, "LOCK", .{ .mode = .read_write, .follow_symlinks = false, .lock = .exclusive, .lock_nonblocking = true }) catch |err| switch (err) {
        error.WouldBlock => return error.StoreOwned,
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
        else => return error.LockUnavailable,
    };
    errdefer releaseLock(file, io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.nlink != 1) return error.Corrupt;
    if (create) {
        try file.sync(io);
        try publication.syncDir(io, root);
    }
    return file;
}
// A refusal must not add a fence to somebody else's unmarked data. This is
// only permission to CREATE LOCK, never permission to open the store itself.
fn mayCreateStoreLock(root: Io.Dir, io: Io) !bool {
    if (try exists(root, io, "FORMAT")) return true;
    var it = root.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .directory and std.mem.eql(u8, entry.name, ".embedder")) continue;
        return false;
    }
    return true;
}
fn acquireStoreLock(root: Io.Dir, io: Io) !Io.File {
    if (try exists(root, io, "LOCK")) return storeLock(root, io, false);
    // A bootstrap may create LOCK and then publish files during this read-only
    // classification. Even after a negative result, try the existing fence:
    // its holder must yield busy, not a premature Corrupt diagnosis.
    return storeLock(root, io, try mayCreateStoreLock(root, io));
}
fn productionRoot(io: Io, path: []const u8) !Io.Dir {
    var dir = try Io.Dir.cwd().openDir(io, if (std.fs.path.isAbsolute(path)) "/" else ".", .{ .iterate = true });
    errdefer dir.close(io);
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        dir.createDir(io, part, .default_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        // Includes each newly created child's directory entry in its parent.
        try publication.syncDir(io, dir);
        const next = try dir.openDir(io, part, .{ .iterate = true, .follow_symlinks = false });
        dir.close(io);
        dir = next;
    }
    return dir;
}
fn open(e: *Engine, dir: ?[*]const u8, len: usize, node: ?[]const u8) !void {
    if (len == 0 or len > 4096) return error.InvalidPath;
    const path = try bytes(dir, len);
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    const io = e.threaded.io();
    if (node != null) e.root = try productionRoot(io, path) else {
        try Io.Dir.cwd().createDirPath(io, path);
        e.root = try Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    }
    errdefer e.root.close(io);
    // Neither legacy profile owns the transaction directory. Refuse even
    // when a FORMAT file is missing, before creating any legacy lock or log.
    if (try exists(e.root, io, "TXN-SLOT-0") or try exists(e.root, io, "TXN-SLOT-1"))
        return error.ReadOnlyUnsupported;
    // Take any existing fence before admission/recovery. Only empty or marked
    // roots may create one; retain owner.lock for supported legacy callers.
    e.lock = if (grove_v1) try acquireStoreLock(e.root, io) else journal.acquireOwnerLock(e.root, io) catch return error.LockUnavailable;
    errdefer releaseLock(e.lock, io);
    var marked = grove_v1 and try exists(e.root, io, "FORMAT");
    if (grove_v1 and !marked) {
        const pending = try exists(e.root, io, "FORMAT.next");
        if (node != null or pending) {
            var cuts: Bootstrap = .{};
            try initialize(e, node, &cuts);
            marked = true;
        } else {
            // Missing FORMAT cannot downgrade a former production store.
            if (!try exists(e.root, io, "owner.lock")) try emptyRoot(e.root, io, false);
            e.legacy_lock = journal.acquireOwnerLock(e.root, io) catch return error.LockUnavailable;
        }
    }
    errdefer if (e.legacy_lock) |lock| releaseLock(lock, io);
    if (grove_v1) {
        if (marked or node != null) {
            const arena_stat = e.root.statFile(io, "arena", .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return error.Corrupt,
                else => return err,
            };
            if (arena_stat.kind != .directory) return error.Corrupt;
            const raw = try publication.read(gpa, io, e.root, "FORMAT");
            defer gpa.free(raw);
            const identity = try format.decodeFormat(gpa, raw);
            defer identity.deinit(gpa);
            if (node) |n| if (!std.mem.eql(u8, n, identity.node)) return error.WrongLocalNode;
            // H-01: a creation killed between rename(FORMAT.next,
            // FORMAT) and its root fsync leaves a FORMAT name only the page cache
            // holds. Make the name durable before serving anything under it, so a
            // later power loss cannot turn a served store back into FORMAT.next.
            try publication.syncDir(io, e.root);
            // The frozen ABI selects explicit durable configuration. There is
            // no verified law-datum input/lookup API in this closure. Never
            // manufacture a signed destroyed-slot rebuild confirmation.
            var recovery = receipt_log.Recovery2(format){ .a = gpa, .io = io, .store = e.root, .expected = identity, .fence = .writer_and_txlog_held };
            e.durable = DurableLog.open(gpa, io, e.root, identity, .{}) catch |err| switch (err) {
                error.RecoveryRequired => blk: {
                    const opened = try recovery.recoverAndOpen();
                    try e.recordRepairs();
                    break :blk opened;
                },
                else => return err,
            };
        }
    }
    if (e.durable == null) e.log = try receipt_log.ReceiptLog.open(gpa, io, e.root, "log", .{ .chain_v1 = grove_v1 });
    errdefer if (e.durable) |*log| log.close() else e.log.close();
    e.arena = try arena.Arena.open(gpa, io, e.root, "arena", .{ .redaction = grove_v1, .store_id = if (e.durable) |log| log.identity.store_id else null });
    errdefer e.arena.close();
    _ = try e.arena.removeOrphanTemps();
    if (grove_v1) {
        e.empty_tree = try e.arena.put(&.{ 0, 0, 0, 0, 0 });
    } else {
        var map = Map.init(gpa);
        errdefer map.deinit();
        var sealed = try tree_seal.seal(gpa, &map);
        errdefer sealed.deinit(gpa);
        try e.trees.put(sealed.root, .{ .map = map, .sealed = sealed });
        e.empty_tree = sealed.root;
    }
    if (e.durable != null) openSignals(e);
}
export fn rural_grove_close(e: ?*Engine) callconv(.c) void {
    const engine = e orelse return;
    if (store_client and engine.remote != null) return socket_client.close(engine);
    releaseEngine(engine, true);
}
fn releaseEngine(engine: *Engine, settle: bool) void {
    // ABI 1.9: rows nobody waited for are not dropped. close cannot report an error; a caller
    // that must know calls rural_log_wait or rural_barrier first.
    if (settle) {
        engine.mutex.lockUncancelable(engine.threaded.io());
        defer engine.mutex.unlock(engine.threaded.io());
        engine.settle() catch {};
    }
    // H-06: last chance to deliver an owed NOTIFY bump (wake-up + H-05 committed end).
    if (settle and engine.notify_owed and !engine.read_only) engine.notifyBump();
    for (engine.put_streams) |slot| if (slot) |p| releaseStream(p);
    if (grove_v1) reclaimForget(engine);
    engine.arena.drainReaders();
    var forks = engine.forks.valueIterator();
    while (forks.next()) |map| map.deinit();
    engine.forks.deinit();
    var trees = engine.trees.valueIterator();
    while (trees.next()) |tree| {
        tree.sealed.deinit(gpa);
        tree.map.deinit();
    }
    engine.trees.deinit();
    if (engine.durable) |*log| log.close() else engine.log.close();
    for (engine.repairs.items) |r| gpa.free(r.node);
    engine.repairs.deinit(gpa);
    engine.arena.close();
    if (builtin_os == .linux and engine.notify_watch >= 0) _ = std.os.linux.close(engine.notify_watch);
    if (builtin_os == .macos) engine.darwin_watch.close();
    if (engine.notify) |file| file.close(engine.threaded.io());
    if (engine.readers) |file| releaseLock(file, engine.threaded.io());
    if (engine.legacy_lock) |lock| releaseLock(lock, engine.threaded.io());
    if (!engine.read_only) releaseLock(engine.lock, engine.threaded.io());
    engine.root.close(engine.threaded.io());
    engine.threaded.deinit();
    gpa.destroy(engine);
}
export fn rural_grove_last_error(e: *Engine, buf: ?[*]u8, cap: usize) callconv(.c) usize {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    if (buf) |ptr| @memcpy(ptr[0..@min(cap, e.last_error_len)], e.last_error[0..@min(cap, e.last_error_len)]);
    return e.last_error_len;
}
export fn rural_grove_buf_free(buf: Buf) callconv(.c) void {
    if (buf.ptr) |ptr| gpa.free(ptr[0..buf.len]);
}
export fn rural_grove_arena_put(e: *Engine, ptr: ?[*]const u8, len: usize, out: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.put(e, ptr, len, out);
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.arena_put += 1;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    if (len > e.arena.options.max_blob_bytes) return e.fail(error.BlobTooLarge);
    const data = bytes(ptr, len) catch |err| return e.fail(err);
    out.* = e.arena.put(data) catch |err| return e.fail(err);
    reclaimRevoke(e, out.*);
    return 0;
}
export fn rural_grove_arena_get(e: *Engine, hash: *const [34]u8, whole: i32, start: u64, end: u64, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_get, .{ hash, whole, start, end, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.arena_get += 1;
    var out_l: Buf = .{};
    defer out.* = out_l;
    const data = e.arena.get(gpa, hash.*, if (whole != 0) null else .{ .start = start, .end = end }) catch |err| {
        if (err == error.InvalidRange) return 0;
        return e.fail(err);
    };
    out_l = .{ .ptr = data.ptr, .len = data.len };
    return 0;
}
export fn rural_grove_arena_has(e: *Engine, hash: *const [34]u8, out: *i32) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_has, .{ hash, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: i32 = 0;
    defer out.* = out_l;
    out_l = @intFromBool(e.arena.has(hash.*) catch |err| return e.fail(err));
    return 0;
}
export fn rural_grove_arena_put_sealed(e: *Engine, ct: ?[*]const u8, len: usize, key: ?[*]const u8, key_len: usize, size: u64, out: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_put_sealed, .{ ct, len, key, key_len, size, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    if (len > e.arena.options.max_blob_bytes) return e.fail(error.BlobTooLarge);
    if (key_len == 0 or key_len > 255) return e.fail(error.InvalidSealedMeta);
    const data = bytes(ct, len) catch |err| return e.fail(err);
    const key_id = bytes(key, key_len) catch |err| return e.fail(err);
    out.* = e.arena.putSealed(data, .{ .key_id = key_id, .bucketed_size = size }) catch |err| return e.fail(err);
    reclaimRevoke(e, out.*);
    return 0;
}
export fn rural_grove_arena_sealed_meta(e: *Engine, hash: *const [34]u8, found: *i32, size: *u64, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_sealed_meta, .{ hash, found, size, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var found_l: i32 = 0;
    var size_l: u64 = 0;
    var out_l: Buf = .{};
    defer {
        found.* = found_l;
        size.* = size_l;
        out.* = out_l;
    }
    const meta = (e.arena.sealedMeta(gpa, hash.*) catch |err| return e.fail(err)) orelse return 0;
    found_l = 1;
    size_l = meta.bucketed_size;
    out_l = .{ .ptr = @constCast(meta.key_id.ptr), .len = meta.key_id.len };
    return 0;
}

pub const CasOp = extern struct {
    key: ?[*]const u8,
    key_len: usize,
    has_expected: i32,
    expected: [34]u8,
    has_new: i32,
    new: [34]u8,
};
// ABI 1.8 (docs/c-interface.md): every function is ONE fn exported under its neutral name
// `rural_<x>` and under the 1.7 alias `rural_grove_<x>` (same address). The 26 functions declared with
// `export fn rural_grove_<x>` get their neutral name here; the -Dgrove-v1 functions get both names below.
comptime {
    @export(&rural_grove_abi_version, .{ .name = "rural_abi_version" });
    @export(&rural_grove_arena_get, .{ .name = "rural_arena_get" });
    @export(&rural_grove_arena_has, .{ .name = "rural_arena_has" });
    @export(&rural_grove_arena_put, .{ .name = "rural_arena_put" });
    @export(&rural_grove_arena_put_sealed, .{ .name = "rural_arena_put_sealed" });
    @export(&rural_grove_arena_sealed_meta, .{ .name = "rural_arena_sealed_meta" });
    @export(&rural_grove_buf_free, .{ .name = "rural_buf_free" });
    @export(&rural_grove_cas, .{ .name = "rural_cas" });
    @export(&rural_grove_close, .{ .name = "rural_close" });
    @export(&rural_grove_get_key, .{ .name = "rural_get_key" });
    @export(&rural_grove_last_error, .{ .name = "rural_last_error" });
    @export(&rural_grove_log_append, .{ .name = "rural_log_append" });
    @export(&rural_grove_log_head, .{ .name = "rural_log_head" });
    @export(&rural_grove_log_import, .{ .name = "rural_log_import" });
    @export(&rural_grove_log_read, .{ .name = "rural_log_read" });
    @export(&rural_grove_map_diff, .{ .name = "rural_map_diff" });
    @export(&rural_grove_map_drop, .{ .name = "rural_map_drop" });
    @export(&rural_grove_map_empty, .{ .name = "rural_map_empty" });
    @export(&rural_grove_map_fork, .{ .name = "rural_map_fork" });
    @export(&rural_grove_map_get, .{ .name = "rural_map_get" });
    @export(&rural_grove_map_get_sealed, .{ .name = "rural_map_get_sealed" });
    @export(&rural_grove_map_len, .{ .name = "rural_map_len" });
    @export(&rural_grove_map_list, .{ .name = "rural_map_list" });
    @export(&rural_grove_map_seal, .{ .name = "rural_map_seal" });
    @export(&rural_grove_map_set, .{ .name = "rural_map_set" });
    @export(&rural_grove_open, .{ .name = "rural_open" });
}
comptime {
    if (grove_v1) {
        @export(&rural_grove_open_v1, .{ .name = "rural_grove_open_v1" });
        @export(&rural_grove_open_v1, .{ .name = "rural_open_v1" });
        @export(&rural_grove_checkpoint, .{ .name = "rural_grove_checkpoint" });
        @export(&rural_grove_checkpoint, .{ .name = "rural_checkpoint" });
        @export(&rural_grove_fsck, .{ .name = "rural_grove_fsck" });
        @export(&rural_grove_fsck, .{ .name = "rural_fsck" });
        @export(&rural_grove_scan, .{ .name = "rural_grove_scan" });
        @export(&rural_grove_scan, .{ .name = "rural_scan" });
        @export(&rural_grove_arena_import_redaction, .{ .name = "rural_grove_arena_import_redaction" });
        @export(&rural_grove_arena_import_redaction, .{ .name = "rural_arena_import_redaction" });
        @export(&rural_grove_arena_redact, .{ .name = "rural_grove_arena_redact" });
        @export(&rural_grove_arena_redact, .{ .name = "rural_arena_redact" });
        @export(&rural_grove_cas_all, .{ .name = "rural_grove_cas_all" });
        @export(&rural_grove_cas_all, .{ .name = "rural_cas_all" });
        @export(&rural_grove_map_list_entries, .{ .name = "rural_grove_map_list_entries" });
        @export(&rural_grove_map_list_entries, .{ .name = "rural_map_list_entries" });
        // ABI 1.5 (additive, root-2.2): storage tier query and durability barrier.
        @export(&rural_grove_substrate_tier, .{ .name = "rural_grove_substrate_tier" });
        @export(&rural_grove_substrate_tier, .{ .name = "rural_substrate_tier" });
        @export(&rural_grove_barrier, .{ .name = "rural_grove_barrier" });
        @export(&rural_grove_barrier, .{ .name = "rural_barrier" });
        @export(&rural_grove_sync_mode, .{ .name = "rural_grove_sync_mode" });
        @export(&rural_grove_sync_mode, .{ .name = "rural_sync_mode" });
        // ABI 1.6 (additive): RS-03 shared read-only open, RS-04 change notification.
        @export(&rural_grove_open_read, .{ .name = "rural_grove_open_read" });
        @export(&rural_grove_open_read, .{ .name = "rural_open_read" });
        @export(&rural_grove_refresh, .{ .name = "rural_grove_refresh" });
        @export(&rural_grove_refresh, .{ .name = "rural_refresh" });
        @export(&rural_grove_is_read_only, .{ .name = "rural_grove_is_read_only" });
        @export(&rural_grove_is_read_only, .{ .name = "rural_is_read_only" });
        @export(&rural_grove_notify_fd, .{ .name = "rural_grove_notify_fd" });
        @export(&rural_grove_notify_fd, .{ .name = "rural_notify_fd" });
        @export(&rural_grove_notify_drain, .{ .name = "rural_grove_notify_drain" });
        @export(&rural_grove_notify_drain, .{ .name = "rural_notify_drain" });
        // ABI 1.6 (additive): RS-08 open report, RS-11 statistics.
        @export(&rural_grove_open_report, .{ .name = "rural_grove_open_report" });
        @export(&rural_grove_open_report, .{ .name = "rural_open_report" });
        @export(&rural_grove_stats, .{ .name = "rural_grove_stats" });
        @export(&rural_grove_stats, .{ .name = "rural_stats" });
        // ABI 1.7 (additive, root-2.4): RS-07 streaming blob put.
        @export(&rural_grove_arena_put_begin, .{ .name = "rural_grove_arena_put_begin" });
        @export(&rural_grove_arena_put_begin, .{ .name = "rural_arena_put_begin" });
        @export(&rural_grove_arena_put_chunk, .{ .name = "rural_grove_arena_put_chunk" });
        @export(&rural_grove_arena_put_chunk, .{ .name = "rural_arena_put_chunk" });
        @export(&rural_grove_arena_put_finish, .{ .name = "rural_grove_arena_put_finish" });
        @export(&rural_grove_arena_put_finish, .{ .name = "rural_arena_put_finish" });
        @export(&rural_grove_arena_put_abort, .{ .name = "rural_grove_arena_put_abort" });
        @export(&rural_grove_arena_put_abort, .{ .name = "rural_arena_put_abort" });
        // ABI 1.7 RS-09 upgrade-copy.
        @export(&rural_grove_upgrade_copy, .{ .name = "rural_grove_upgrade_copy" });
        @export(&rural_grove_upgrade_copy, .{ .name = "rural_upgrade_copy" });
        // ABI 1.7 RS-06 online snapshot.
        @export(&rural_grove_snapshot, .{ .name = "rural_grove_snapshot" });
        @export(&rural_grove_snapshot, .{ .name = "rural_snapshot" });
        // ABI 1.7 RS-05 space reclamation.
        @export(&rural_grove_reclaim_plan, .{ .name = "rural_grove_reclaim_plan" });
        @export(&rural_grove_reclaim_plan, .{ .name = "rural_reclaim_plan" });
        @export(&rural_grove_reclaim_apply, .{ .name = "rural_grove_reclaim_apply" });
        @export(&rural_grove_reclaim_apply, .{ .name = "rural_reclaim_apply" });
        @export(&rural_grove_arena_collected, .{ .name = "rural_grove_arena_collected" });
        @export(&rural_grove_arena_collected, .{ .name = "rural_arena_collected" });
        // ABI 1.8 R-5 rebind: neutral name only (N3), no rural_grove_ alias.
        @export(&rural_rebind, .{ .name = "rural_rebind" });
        // ABI 1.9 group append: neutral names only (N3).
        @export(&rural_log_append_soft, .{ .name = "rural_log_append_soft" });
        @export(&rural_log_wait, .{ .name = "rural_log_wait" });
        @export(&rural_log_durable, .{ .name = "rural_log_durable" });
    }
}
// ABI 1.6 (additive): RS-03 shared read-only open and RS-04 change notification.
// See docs/c-interface.md and design notes RS-03, RS-04.
const builtin_os = @import("builtin").os.tag;
/// Writer side: called at the end of a durable open. READERS is the shared
/// reader fence; NOTIFY carries the advisory change generation. Neither may
/// fail an open (NT-3, NT-4): failures are counted and ignored.
fn openSignals(e: *Engine) void {
    const io = e.threaded.io();
    e.readers = e.root.createFile(io, "READERS", .{ .read = true, .truncate = false }) catch null;
    const file = e.root.createFile(io, "NOTIFY", .{ .read = true, .truncate = false }) catch {
        e.notify_failures +|= 1;
        return;
    };
    e.notify = file;
    var word: [8]u8 = @splat(0);
    const n = file.readPositionalAll(io, &word, 0) catch 0;
    e.notify_generation = if (n == 8) std.mem.readInt(u64, &word, .little) else 0;
    e.notify_dirty = true;
    e.notifyBump();
}
/// RS-03 RO-4 seam for maintenance that unlinks or renames files a reader may
/// hold (RS-02 fold, RS-05 reclamation): true when no read handle exists. Never
/// waits; a false answer means "defer to the next checkpoint".
pub fn readersAbsent(e: *Engine) bool {
    const file = e.readers orelse return false;
    const io = e.threaded.io();
    if (!(file.tryLock(io, .exclusive) catch false)) return false;
    file.unlock(io);
    return true;
}
/// NOTIFY layout (ABI 1.6 + H-05, additive): generation:u64le, then the writer's committed
/// heads journal (generation:u64le, end:u64le) and a check word over the first 24 bytes.
/// A 1.6 reader reads only the first 8 bytes. A 1.6 writer rewrites only those 8, which
/// breaks the check: the reader then falls back to the 1.6 rule (replay the whole journal).
const notify_bytes = 32;
const notify_seed: u64 = 0x5255_5241_4c48_3035; // "RURALH05"
fn notifyWord(generation: u64, committed: hj.Committed) [notify_bytes]u8 {
    var word: [notify_bytes]u8 = undefined;
    std.mem.writeInt(u64, word[0..8], generation, .little);
    std.mem.writeInt(u64, word[8..16], committed.generation, .little);
    std.mem.writeInt(u64, word[16..24], committed.end, .little);
    std.mem.writeInt(u64, word[24..32], std.hash.Wyhash.hash(notify_seed, word[0..24]), .little);
    return word;
}
const NotifyView = struct { generation: u64, committed: ?hj.Committed = null };
/// Newest generation this handle knows: a writer's own counter, or for a read
/// handle the NOTIFY word (clamped monotone per handle; advisory only), plus the
/// committed heads journal end the writer published with it (H-05).
fn readNotifyView(e: *Engine) NotifyView {
    if (!e.read_only) return .{ .generation = e.notify_generation };
    const io = e.threaded.io();
    if (e.notify == null) e.notify = e.root.openFile(io, "NOTIFY", .{ .mode = .read_only, .follow_symlinks = false }) catch return .{ .generation = e.notify_generation };
    var word: [notify_bytes]u8 = undefined;
    // A concurrent 32-byte pwrite may be seen torn: re-read until the check holds.
    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        const n = e.notify.?.readPositionalAll(io, &word, 0) catch return .{ .generation = e.notify_generation };
        e.sink.readBytes(.notify, n); // RS-11 bytes_read.notify
        if (n < 8) return .{ .generation = e.notify_generation };
        const generation = @max(e.notify_generation, std.mem.readInt(u64, word[0..8], .little));
        if (n == notify_bytes and std.mem.readInt(u64, word[24..32], .little) == std.hash.Wyhash.hash(notify_seed, word[0..24]))
            return .{ .generation = generation, .committed = .{ .generation = std.mem.readInt(u64, word[8..16], .little), .end = std.mem.readInt(u64, word[16..24], .little) } };
        // 8 bytes (1.6 writer) or a check a 1.6 writer broke: the 1.6 rule.
        if (n != notify_bytes or attempt >= 16) return .{ .generation = generation };
    }
}
fn readNotify(e: *Engine) u64 {
    return readNotifyView(e).generation;
}
fn rural_grove_open_read(dir: ?[*]const u8, dir_len: usize, out: *?*Engine) callconv(.c) i32 {
    var out_l: ?*Engine = null;
    defer out.* = out_l;
    const e = gpa.create(Engine) catch |err| return code(err);
    e.* = .{ .threaded = Io.Threaded.init(gpa, .{}), .root = undefined, .arena = undefined, .log = undefined, .forks = std.AutoHashMap(u64, Fork).init(gpa), .trees = std.AutoHashMap([34]u8, Tree).init(gpa), .read_only = true };
    if (openRead(e, dir, dir_len)) |_| {
        out_l = e;
        return 0;
    } else |err| {
        e.forks.deinit();
        e.trees.deinit();
        e.threaded.deinit();
        gpa.destroy(e);
        return code(err);
    }
}
fn loadReadView(e: *Engine, committed: ?hj.Committed) !DurableLog {
    const io = e.threaded.io();
    const raw = try publication.read(gpa, io, e.root, "FORMAT");
    defer gpa.free(raw);
    const identity = try format.decodeFormat(gpa, raw);
    defer identity.deinit(gpa);
    return DurableLog.openReadOnlyCommitted(gpa, io, e.root, identity, committed);
}
fn openRead(e: *Engine, dir: ?[*]const u8, len: usize) !void {
    if (!grove_v1) return error.ReadOnlyUnsupported;
    if (len == 0 or len > 4096) return error.InvalidPath;
    const path = try bytes(dir, len);
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    const io = e.threaded.io();
    e.root = Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch |err| return switch (err) {
        error.FileNotFound => error.NotFound,
        else => err,
    };
    errdefer e.root.close(io);
    // Phase-1, legacy and never-1.6-opened stores have no READERS: ADAPTER.
    if (!try exists(e.root, io, "FORMAT")) return error.ReadOnlyUnsupported;
    const readers = e.root.openFile(io, "READERS", .{ .mode = .read_only, .follow_symlinks = false }) catch |err| return switch (err) {
        error.FileNotFound => error.ReadOnlyUnsupported,
        else => err,
    };
    errdefer readers.close(io);
    try readers.lock(io, .shared);
    errdefer readers.unlock(io);
    errdefer if (e.notify) |file| file.close(io);
    // Generation first: the view loaded after it contains at least those acks, and
    // (H-05) no journal record past the committed end published with it.
    const view = readNotifyView(e);
    const generation = view.generation;
    e.durable = try loadReadView(e, view.committed);
    errdefer if (e.durable) |*log| log.close();
    e.arena = try arena.Arena.openReadOnly(gpa, io, e.root, "arena", .{ .redaction = true, .store_id = e.durable.?.identity.store_id });
    e.empty_tree = arena.blake3Multihash(&.{ 0, 0, 0, 0, 0 });
    e.readers = readers;
    e.notify_generation = generation;
}
fn rural_grove_refresh(e: *Engine, out_generation: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .refresh, .{out_generation});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.refresh += 1;
    var out_l: u64 = 0;
    defer out_generation.* = out_l;
    // A writer's view is always its newest acknowledged state.
    if (e.read_only) {
        const view = readNotifyView(e);
        const generation = view.generation;
        const next = loadReadView(e, view.committed) catch |err| return e.fail(err);
        if (e.durable) |*log| log.close();
        e.durable = next;
        e.notify_generation = generation;
        e.generation = std.math.add(u64, e.generation, 1) catch return e.fail(error.GenerationExhausted);
    }
    out_l = e.notify_generation;
    return 0;
}
fn rural_grove_is_read_only(e: *Engine, out: *i32) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .is_read_only, .{out});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = @intFromBool(e.read_only);
    return 0;
}
fn rural_grove_notify_fd(e: *Engine, out_fd: *i32) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.noNotify(e, out_fd);
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.notify_fd += 1;
    var out_l: i32 = -1;
    defer out_fd.* = out_l;
    out_l = notifyFd(e) catch |err| return e.fail(err);
    return 0;
}
fn notifyFd(e: *Engine) !i32 {
    switch (builtin_os) {
        .linux => {
            const linux = std.os.linux;
            if (e.notify_watch < 0) {
                _ = readNotify(e); // opens NOTIFY on a read handle
                const file = e.notify orelse return error.NotFound;
                const rc = linux.inotify_init1(linux.IN.NONBLOCK | linux.IN.CLOEXEC);
                if (linux.errno(rc) != .SUCCESS) return error.NotifyUnavailable;
                const fd: i32 = @intCast(rc);
                errdefer _ = linux.close(fd);
                var path: [48]u8 = undefined;
                const p = try std.fmt.bufPrintZ(&path, "/proc/self/fd/{d}", .{file.handle});
                const w = linux.inotify_add_watch(fd, p.ptr, linux.IN.MODIFY | linux.IN.ATTRIB | linux.IN.DELETE_SELF | linux.IN.MOVE_SELF);
                if (linux.errno(w) != .SUCCESS) return error.NotifyUnavailable;
                e.notify_watch = fd;
            }
            // The caller's descriptor shares the open file description:
            // draining the engine's copy clears the caller's readiness.
            const d = linux.fcntl(e.notify_watch, linux.F.DUPFD_CLOEXEC, 0);
            if (linux.errno(d) != .SUCCESS) return error.NotifyUnavailable;
            return @intCast(d);
        },
        .macos => {
            if (e.notify == null) _ = readNotify(e);
            const file = e.notify orelse return error.NotFound;
            return e.darwin_watch.duplicate(file.handle);
        },
        else => return error.NotifyUnsupported,
    }
}
fn rural_grove_notify_drain(e: *Engine, out_generation: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.noNotify(e, out_generation);
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.notify_drain += 1;
    var out_l: u64 = 0;
    defer out_generation.* = out_l;
    // NT-1: drain first, then read; a bump after the read leaves an event.
    if (builtin_os == .linux and e.notify_watch >= 0) {
        const linux = std.os.linux;
        var buf: [4096]u8 align(@alignOf(linux.inotify_event)) = undefined;
        while (true) {
            const rc = linux.read(e.notify_watch, &buf, buf.len);
            if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        }
    }
    if (builtin_os == .macos) e.darwin_watch.drain() catch |err| return e.fail(err);
    e.notify_generation = readNotify(e);
    out_l = e.notify_generation;
    return 0;
}
pub const tier_cold: i32 = 0;
pub const tier_hot: i32 = 1;
pub const tier_unknown: i32 = 2;
pub const sync_hard: u32 = 0;
pub const sync_soft: u32 = 1;
const substrate_tier_probe_supported = @import("builtin").os.tag == .linux and @sizeOf(usize) == 8;
/// Tier of the filesystem holding `dir` (an existing directory): hot when it
/// keeps data only in memory (tmpfs, ramfs), cold otherwise, unknown where the
/// platform has no probe. Read-only; opens no store and takes no lock.
fn rural_grove_substrate_tier(dir: ?[*]const u8, dir_len: usize, out_tier: *i32) callconv(.c) i32 {
    return substrateTier(substrate_tier_probe_supported, dir, dir_len, out_tier);
}
fn substrateTier(comptime probe_supported: bool, dir: ?[*]const u8, dir_len: usize, out_tier: *i32) i32 {
    out_tier.* = tier_unknown;
    if (dir_len == 0 or dir_len > 4096) return code(error.InvalidPath);
    const path = bytes(dir, dir_len) catch |err| return code(err);
    if (std.mem.indexOfScalar(u8, path, 0) != null) return code(error.InvalidPath);
    var threaded = Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const root = Io.Dir.cwd().openDir(io, path, .{}) catch |err| return code(switch (err) {
        error.FileNotFound => error.NotFound,
        error.NotDir, error.NameTooLong, error.BadPathName, error.SymLinkLoop => error.InvalidPath,
        else => err,
    });
    defer root.close(io);
    if (!probe_supported) return 0;
    var fs = substrate_probe.Filesystem.init(io, root) catch |err| return code(err);
    defer fs.deinit();
    const facts = fs.facts() catch |err| return code(err);
    out_tier.* = switch (facts.tier()) {
        .hot => tier_hot,
        .cold => tier_cold,
    };
    return 0;
}
/// Durability barrier: on OK, every write this handle acknowledged before the
/// call is on stable storage (a HARD point). In sync mode HARD, writes are
/// already durable on return; the barrier re-checks the handle and syncs the
/// store root directory once.
fn rural_grove_barrier(e: *Engine) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .barrier, .{});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.barrier += 1;
    if (e.read_only) return e.fail(error.Immutable);
    barrier(e) catch |err| return e.fail(err);
    return 0;
}
fn barrier(e: *Engine) !void {
    const io = e.threaded.io();
    if (e.durable) |*log| try log.requireServing();
    try e.settle(); // ABI 1.9
    const file = try e.root.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
    e.sink.synced(true);
}
/// Durability mode of this handle. HARD (0, the default) makes every write
/// durable before it returns. SOFT (1) is reserved for barrier mode, where
/// writes become durable only at rural_grove_barrier; this build does not
/// implement it and refuses with INVALID_PATH (3) without changing the handle.
fn rural_grove_sync_mode(e: *Engine, mode: u32) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .sync_mode, .{mode});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    if (e.read_only) return e.fail(error.Immutable);
    return switch (mode) {
        sync_hard => 0,
        sync_soft => e.fail(error.SoftModeUnsupported),
        else => e.fail(error.InvalidFlags),
    };
}
/// RS-08: facts about how this handle's open went, as canonical JSON (keys sorted).
/// Describes this handle only; nothing is persisted. Never fails a good handle.
fn rural_grove_open_report(e: *Engine, out_json: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .open_report, .{out_json});
    var out_l: Buf = .{};
    defer out_json.* = out_l;
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var w: std.Io.Writer.Allocating = .init(gpa);
    errdefer w.deinit();
    writeOpenReport(e, &w.writer) catch return e.fail(error.OutOfMemory);
    const json = w.toOwnedSlice() catch return e.fail(error.OutOfMemory);
    out_l = .{ .ptr = json.ptr, .len = json.len };
    return 0;
}
fn writeJsonString(w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    for (text) |c| switch (c) {
        '"', '\\' => try w.print("\\{c}", .{c}),
        0...0x1f => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}
/// RS-08 / HJ-5 (H-07): torn heads-journal bytes this writer open found (cut before its first
/// append). A read handle repairs nothing: 0.
fn headsJournalTruncated(e: *const Engine) u64 {
    if (e.read_only) return 0;
    const log = if (e.durable) |*d| d else return 0;
    return log.base.heads_journal_torn;
}
/// RS-08 (H-08): only a read handle can need recovery; a writer open has repaired.
fn needsRecovery(e: *const Engine) bool {
    if (!e.read_only) return false;
    const log = if (e.durable) |*d| d else return false;
    return log.needsRecovery();
}
fn writeOpenReport(e: *Engine, w: *std.Io.Writer) !void {
    const repairs = e.repairedTails();
    try w.print("{{\"abi\":{d},\"deferred_maintenance\":0,\"format\":{d},\"heads_journal_truncated_bytes\":{d},\"needs_recovery\":{s},\"read_only\":{s},\"recovered_publications\":0,\"repaired_tails\":[", .{ rural_grove_abi_version(), @as(u32, if (e.durable != null) 2 else 1), headsJournalTruncated(e), if (needsRecovery(e)) "true" else "false", if (e.read_only) "true" else "false" });
    for (repairs, 0..) |r, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"dropped_bytes\":");
        try w.print("{d},\"last_seq\":{d},\"node\":", .{ r.dropped_bytes, r.last_seq });
        try writeJsonString(w, r.node);
        try w.print(",\"segment\":{d},\"valid_bytes\":{d}}}", .{ r.segment, r.valid_bytes });
    }
    try w.writeAll("],\"swept_temporary_files\":0}");
}
/// RS-11: per-handle statistics, canonical JSON (keys sorted). flags 0 = counters
/// (constant time); flags 1 = also space (walks log/ and arena/). Reads only; counts nothing.
fn rural_grove_stats(e: *Engine, flags: u32, out_json: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .stats, .{ flags, out_json });
    var out_l: Buf = .{};
    defer out_json.* = out_l;
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    if (flags > 1) return e.fail(error.InvalidFlags);
    var w: std.Io.Writer.Allocating = .init(gpa);
    errdefer w.deinit();
    writeStats(e, flags, &w.writer) catch |err| return e.fail(if (err == error.WriteFailed) error.OutOfMemory else err);
    const json = w.toOwnedSlice() catch return e.fail(error.OutOfMemory);
    out_l = .{ .ptr = json.ptr, .len = json.len };
    return 0;
}
/// RS-11 space classes (flag 1). SC-2: the *_bytes classes sum to every file under the store root
/// except the lock files (LOCK, READERS) and the embedder namespace (.embedder).
/// Fields are in sorted key order (emitted in declaration order).
const Space = struct {
    arena_bytes: u64 = 0, // arena objects (arena/xx/...)
    arena_objects: u64 = 0,
    collected_objects: u64 = 0, // addresses in COLLECTED that are absent now (arena_collected = 1)
    heads_bytes: u64 = 0, // heads.bin*
    index_bytes: u64 = 0, // receipt index pages (log/<node>/index/*.page)
    ledger_bytes: u64 = 0, // COLLECTED
    log_bytes: u64 = 0, // log frames, segments, receipts
    other_bytes: u64 = 0, // FORMAT, COMMIT.*, NOTIFY and any other kernel file at or under the root
    retired_bytes: u64 = 0, // retired segments: this kernel retires none (reclaim reports 0)
    temporary_bytes: u64 = 0, // *.tmp files and open put-stream temps
    temporary_files: u64 = 0,
};
const SpaceClass = enum { log, arena, other };
fn walkSpace(e: *Engine, dir: Io.Dir, class: SpaceClass, depth: u32, sp: *Space) !void {
    const io = e.threaded.io();
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .directory) {
            var sub = try dir.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false });
            defer sub.close(io);
            try walkSpace(e, sub, class, depth + 1, sp);
            continue;
        }
        if (entry.kind != .file) continue;
        const size = (dir.statFile(io, entry.name, .{ .follow_symlinks = false }) catch continue).size;
        if (std.mem.endsWith(u8, entry.name, ".tmp") or (class == .arena and std.mem.startsWith(u8, entry.name, "tmp-"))) {
            sp.temporary_bytes += size;
            sp.temporary_files += 1;
        } else if (std.mem.startsWith(u8, entry.name, "heads.bin")) {
            sp.heads_bytes += size;
        } else if (class == .log and std.mem.endsWith(u8, entry.name, ".page")) {
            sp.index_bytes += size;
        } else switch (class) {
            .log => sp.log_bytes += size,
            .arena => {
                sp.arena_bytes += size;
                if (depth > 0) sp.arena_objects += 1;
            },
            .other => sp.other_bytes += size,
        }
    }
}
fn walkStore(e: *Engine, sp: *Space) !void {
    const io = e.threaded.io();
    var root = try e.root.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer root.close(io);
    var it = root.iterate();
    while (try it.next(io)) |entry| {
        const name = entry.name;
        if (std.mem.eql(u8, name, "LOCK") or std.mem.eql(u8, name, "READERS") or std.mem.eql(u8, name, ".embedder")) continue;
        if (entry.kind == .directory) {
            const class: SpaceClass = if (std.mem.eql(u8, name, "log")) .log else if (std.mem.eql(u8, name, "arena")) .arena else .other;
            var d = try root.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
            defer d.close(io);
            try walkSpace(e, d, class, 0, sp);
            continue;
        }
        if (entry.kind != .file) continue;
        const size = (root.statFile(io, name, .{ .follow_symlinks = false }) catch continue).size;
        if (std.mem.eql(u8, name, collected_ledger)) {
            sp.ledger_bytes += size;
        } else if (std.mem.endsWith(u8, name, ".tmp")) {
            sp.temporary_bytes += size;
            sp.temporary_files += 1;
        } else if (std.mem.startsWith(u8, name, "heads.bin")) {
            sp.heads_bytes += size;
        } else sp.other_bytes += size;
    }
    // collected_objects: distinct ledger addresses that are absent now.
    const raw = e.root.readFileAlloc(io, collected_ledger, gpa, .limited(1 << 30)) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer gpa.free(raw);
    var seen = std.AutoHashMap([34]u8, void).init(gpa);
    defer seen.deinit();
    var i: usize = 0;
    while (i + 42 <= raw.len) : (i += 42) {
        const h = raw[i..][0..34].*;
        if ((try seen.getOrPut(h)).found_existing) continue;
        if (!(try e.arena.has(h))) sp.collected_objects += 1;
    }
}
fn writeStats(e: *Engine, flags: u32, w: *std.Io.Writer) !void {
    const c = e.calls;
    const repaired: u64 = e.repairedTails().len;
    const k = &e.sink;
    try w.print("{{\"since_open\":{{\"bytes_read\":{{\"arena\":{d},\"heads\":{d},\"log\":{d},\"notify\":{d}}},\"bytes_written\":{{\"arena\":{d},\"heads\":{d},\"index\":{d},\"log\":{d},\"notify\":{d}}},", .{ k.read[2], k.read[1], k.read[0], k.read[4], k.written[2], k.written[1], k.written[3], k.written[0], k.written[4] });
    try w.writeAll("\"calls\":{");
    inline for (std.meta.fields(Calls), 0..) |f, i| {
        try w.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", f.name, @field(c, f.name) });
    }
    try w.print("}},\"deferred_maintenance\":0,\"max_bytes_written_one_cas\":{d},\"notify_failures\":{d},\"outcome_unknown\":{d},\"repaired_tails\":{d},\"syncs\":{{\"directory\":{d},\"file\":{d}}}}},", .{ e.max_cas_bytes, e.notify_failures, e.outcome_unknown, repaired, k.dir_syncs, k.file_syncs });
    if (flags == 1) {
        var sp: Space = .{};
        try walkStore(e, &sp);
        try w.writeAll("\"space\":{");
        inline for (std.meta.fields(Space), 0..) |f, i| {
            try w.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", f.name, @field(sp, f.name) });
        }
        try w.writeAll("},");
    }
    try w.writeAll("\"state\":{");
    if (e.durable == null) try w.print("\"cas_keys\":{d},", .{e.log.keys.count()});
    var open_streams: u64 = 0;
    for (e.put_streams) |slot| open_streams += @intFromBool(slot != null);
    try w.print("\"generation\":{d},\"open_put_streams\":{d}", .{ e.generation, open_streams });
    if (e.durable == null) {
        try w.writeAll(",\"receipts\":{");
        var names: std.ArrayList([]const u8) = .empty;
        defer names.deinit(gpa);
        var it = e.log.nodes.iterator();
        while (it.next()) |entry| try names.append(gpa, entry.key_ptr.*);
        std.mem.sort([]const u8, names.items, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.lessThan(u8, x, y);
            }
        }.lt);
        for (names.items, 0..) |name, i| {
            if (i != 0) try w.writeByte(',');
            try writeJsonString(w, name);
            try w.print(":{d}", .{e.log.nodes.get(name).?.seq});
        }
        try w.writeByte('}');
    }
    try w.writeAll("}}");
}
fn rural_grove_arena_redact(e: *Engine, address: *const [34]u8, ciphertext: *const [34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_redact, .{ address, ciphertext });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    e.arena.redact(address.*, ciphertext.*) catch |err| return e.fail(err);
    return 0;
}
fn rural_grove_cas_all(e: *Engine, ops: [*]const CasOp, n: usize, mismatch_index: *u64, has_current: *i32, current: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .cas_all, .{ ops, n, mismatch_index, has_current, current });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.cas_all += 1;
    const settled = e.settle(); // ABI 1.9: before w0, so the swap is not charged with the rows
    const w0 = e.sink.totalWritten();
    defer e.max_cas_bytes = @max(e.max_cas_bytes, e.sink.totalWritten() - w0);
    // Outputs are stored by the defer after all op inputs are consumed (callers may alias them).
    var index_l: u64 = 0;
    var has_l: i32 = 0;
    var current_l: [34]u8 = @splat(0);
    defer {
        mismatch_index.* = index_l;
        has_current.* = has_l;
        current.* = current_l;
    }
    settled catch |err| return e.fail(err);
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    if (n == 0 or n > 16) return e.fail(error.InvalidRecord);
    var batch: [16]receipt_log.ReceiptLog.CasOp = undefined;
    for (ops[0..n], 0..) |op, i| {
        if (op.key_len == 0 or op.key_len > 512) return e.fail(error.InvalidKey);
        batch[i] = .{
            .key = bytes(op.key, op.key_len) catch |err| return e.fail(err),
            .expected = if (op.has_expected != 0) op.expected else null,
            .new = if (op.has_new != 0) op.new else null,
        };
    }
    const result = (if (e.durable) |*log| log.casAll(batch[0..n]) else e.log.casAll(batch[0..n])) catch |err| return e.fail(err);
    switch (result) {
        .swapped => return 0,
        .mismatch => |mismatch| {
            index_l = @intCast(mismatch.index);
            if (mismatch.current) |value| {
                has_l = 1;
                current_l = value;
            }
            return e.fail(error.CasMismatch);
        },
    }
}

fn mapPath(ptr: ?[*]const u8, len: usize, root: bool) error{InvalidPath}![]const u8 {
    if (len == 0 and root) return "";
    if (len == 0 or len > 4096) return error.InvalidPath;
    const path = try bytes(ptr, len);
    if (!std.unicode.utf8ValidateSlice(path)) return error.InvalidPath;
    var segments = std.mem.splitScalar(u8, path, '/');
    // At most len + 1 segments.
    for (0..len + 1) |_| {
        const segment = segments.next() orelse break;
        if (segment.len == 0 or std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return error.InvalidPath;
    }
    return path;
}
fn mapGet(map: *const Map, path: []const u8, found: *i32, leaf: *[48]u8) void {
    found.* = 0;
    leaf.* = @splat(0);
    if (map.get(path)) |value| {
        leaf.* = value[0..48].*;
        found.* = 1;
    }
}
fn appendName(out: *std.ArrayList(u8), name: []const u8) !void {
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(name.len), .little);
    try out.appendSlice(gpa, &prefix);
    try out.appendSlice(gpa, name);
}
fn ownedBuf(out: *std.ArrayList(u8)) !Buf {
    const data = try out.toOwnedSlice(gpa);
    return .{ .ptr = data.ptr, .len = data.len };
}
export fn rural_grove_map_empty(e: *Engine, out: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_empty, .{out});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    out.* = e.empty_tree;
    return 0;
}
export fn rural_grove_map_fork(e: *Engine, base: *const [34]u8, out: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_fork, .{ base, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: u64 = 0;
    defer out.* = out_l;
    if (e.read_only) return e.fail(error.Immutable);
    if (e.next_fork == std.math.maxInt(u64)) return e.fail(error.LimitExceeded);
    var map = if (grove_v1) e.tree(base.*).fork() catch |err| return e.fail(err) else blk: {
        const tree = loadTree(e, base.*) catch |err| return e.fail(err);
        break :blk tree.map.clone();
    };
    e.forks.put(e.next_fork, map) catch |err| {
        map.deinit();
        return e.fail(err);
    };
    out_l = e.next_fork;
    e.next_fork += 1;
    return 0;
}
export fn rural_grove_map_get(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, found: *i32, leaf: *[48]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_get, .{ fork, ptr, len, found, leaf });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var found_l: i32 = 0;
    var leaf_l: [48]u8 = @splat(0);
    defer {
        found.* = found_l;
        leaf.* = leaf_l;
    }
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const path = mapPath(ptr, len, false) catch |err| return e.fail(err);
    if (grove_v1) {
        if (map.get(path) catch |err| return e.fail(err)) |value| {
            found_l = 1;
            leaf_l = value;
        }
    } else mapGet(map, path, &found_l, &leaf_l);
    return 0;
}
export fn rural_grove_map_get_sealed(e: *Engine, hash: *const [34]u8, ptr: ?[*]const u8, len: usize, found: *i32, leaf: *[48]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_get_sealed, .{ hash, ptr, len, found, leaf });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var found_l: i32 = 0;
    var leaf_l: [48]u8 = @splat(0);
    defer {
        found.* = found_l;
        leaf.* = leaf_l;
    }
    const path = mapPath(ptr, len, false) catch |err| return e.fail(err);
    if (grove_v1) {
        if (e.tree(hash.*).get(path) catch |err| return e.fail(err)) |value| {
            found_l = 1;
            leaf_l = value;
        }
    } else {
        const tree = loadTree(e, hash.*) catch |err| return e.fail(err);
        mapGet(&tree.map, path, &found_l, &leaf_l);
    }
    return 0;
}
fn loadTree(e: *Engine, hash: [34]u8) !*Tree {
    return e.trees.getPtr(hash) orelse error.NotFound;
}

fn validateV1Leaf(leaf: *const [48]u8) !void {
    const mode = std.mem.readInt(u32, leaf[35..39], .little);
    const valid_mode = switch (leaf[0]) {
        0 => mode == 0o100644 or mode == 0o100755,
        1 => mode == 0o120000,
        2 => mode == 0,
        3 => mode == 0o160000,
        else => false,
    };
    if (!valid_mode or leaf[39] > 1 or (leaf[39] != 0 and leaf[0] != 0)) return error.InvalidLeaf;
    if (leaf[0] == 2) {
        if (!std.mem.allEqual(u8, leaf[1..35], 0)) return error.InvalidLeaf;
    } else {
        if ((leaf[1] != 0x1e and leaf[1] != 0x12) or leaf[2] != 0x20) return error.InvalidLeaf;
        if (leaf[0] == 3 and std.mem.readInt(u64, leaf[40..48], .little) != 40) return error.InvalidLeaf;
    }
}
export fn rural_grove_map_set(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, leaf: *const [48]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_set, .{ fork, ptr, len, leaf });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    if (e.read_only) return e.fail(error.Immutable);
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const path = mapPath(ptr, len, false) catch |err| return e.fail(err);
    if (grove_v1) {
        validateV1Leaf(leaf) catch |err| return e.fail(err);
    } else {
        if (leaf[0] > 2 or leaf[39] > 1) return e.fail(error.InvalidLeaf);
        if (leaf[0] != 2 and !std.mem.allEqual(u8, leaf[1..35], 0) and
            !((leaf[1] == 0x1e or leaf[1] == 0x12) and leaf[2] == 0x20))
            return e.fail(error.InvalidLeaf);
    }
    if (grove_v1) {
        map.set(path, if (leaf[0] == 2) null else leaf.*) catch |err| return e.fail(err);
        return 0;
    }
    const next = (if (leaf[0] == 2) map.remove(path) else map.put(path, leaf)) catch |err| return e.fail(err);
    map.deinit();
    map.* = next;
    return 0;
}
export fn rural_grove_map_seal(e: *Engine, fork: u64, out: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_seal, .{ fork, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.map_seal += 1;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    if (grove_v1) {
        const hash = map.seal() catch |err| return e.fail(err);
        var removed = e.forks.fetchRemove(fork).?.value;
        removed.deinit();
        out.* = hash;
        return 0;
    }
    var sealed = tree_seal.seal(gpa, map) catch |err| return e.fail(err);
    const hash = sealed.root;
    if (e.trees.contains(hash)) {
        sealed.deinit(gpa);
        var removed = e.forks.fetchRemove(fork).?.value;
        removed.deinit();
    } else {
        e.trees.put(hash, .{ .map = map.*, .sealed = sealed }) catch |err| {
            sealed.deinit(gpa);
            return e.fail(err);
        };
        _ = e.forks.remove(fork);
    }
    out.* = hash;
    return 0;
}
export fn rural_grove_map_drop(e: *Engine, fork: u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_drop, .{fork});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    if (e.read_only) return e.fail(error.Immutable);
    var removed = e.forks.fetchRemove(fork) orelse return e.fail(error.UnknownFork);
    removed.value.deinit();
    return 0;
}
export fn rural_grove_map_len(e: *Engine, hash: *const [34]u8, out: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_len, .{ hash, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: u64 = 0;
    defer out.* = out_l;
    if (grove_v1) out_l = e.tree(hash.*).len() catch |err| return e.fail(err) else {
        const tree = loadTree(e, hash.*) catch |err| return e.fail(err);
        out_l = @intCast(tree.map.count());
    }
    return 0;
}
export fn rural_grove_map_list(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_list, .{ fork, ptr, len, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: Buf = .{};
    defer out.* = out_l;
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const dir = mapPath(ptr, len, true) catch |err| return e.fail(err);
    if (grove_v1) {
        out_l = lazyList(map, dir, false) catch |err| return e.fail(err);
        return 0;
    }
    var prefix_buf: [4097]u8 = undefined;
    @memcpy(prefix_buf[0..dir.len], dir);
    prefix_buf[dir.len] = '/';
    const prefix = prefix_buf[0..if (dir.len == 0) 0 else dir.len + 1];
    var it = map.iteratorFrom(prefix);
    defer it.deinit();
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    for (0..map.count()) |_| {
        const entry = it.next() orelse break;
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        const name = entry.key[prefix.len..];
        if (std.mem.indexOfScalar(u8, name, '/') != null) continue;
        appendName(&encoded, name) catch |err| return e.fail(err);
        encoded.appendSlice(gpa, entry.value) catch |err| return e.fail(err);
    }
    out_l = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}
fn lazyList(map: *LazyTree.Fork, dir: []const u8, directories: bool) !Buf {
    const listing = try map.list(dir);
    defer listing.deinit(gpa);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    for (listing.entries) |child| {
        // Preserve ABI direct-leaf precedence when a path has descendants.
        const path = if (dir.len == 0) try gpa.dupe(u8, child.name) else try std.mem.concat(gpa, u8, &.{ dir, "/", child.name });
        defer gpa.free(path);
        const value = if (child.leaf) |leaf| leaf else try map.get(path);
        if (!directories and value == null) continue;
        if (directories) try encoded.append(gpa, @intFromBool(value == null));
        try appendName(&encoded, child.name);
        if (value) |leaf| try encoded.appendSlice(gpa, &leaf);
    }
    return ownedBuf(&encoded);
}
const ListEntry = struct {
    name: []const u8,
    leaf: ?[]const u8,

    fn lessThan(_: void, a: ListEntry, b: ListEntry) bool {
        return switch (std.mem.order(u8, a.name, b.name)) {
            .lt => true,
            .gt => false,
            // A direct leaf wins if the map also contains descendants of it.
            .eq => a.leaf != null and b.leaf == null,
        };
    }
};

fn rural_grove_map_list_entries(e: *Engine, fork: u64, ptr: ?[*]const u8, len: usize, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_list_entries, .{ fork, ptr, len, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: Buf = .{};
    defer out.* = out_l;
    const map = e.forks.getPtr(fork) orelse return e.fail(error.UnknownFork);
    const dir = mapPath(ptr, len, true) catch |err| return e.fail(err);
    if (grove_v1) {
        out_l = lazyList(map, dir, true) catch |err| return e.fail(err);
        return 0;
    }
    var prefix_buf: [4097]u8 = undefined;
    @memcpy(prefix_buf[0..dir.len], dir);
    prefix_buf[dir.len] = '/';
    const prefix = prefix_buf[0..if (dir.len == 0) 0 else dir.len + 1];
    var it = map.iteratorFrom(prefix);
    defer it.deinit();
    var children: std.ArrayList(ListEntry) = .empty;
    defer children.deinit(gpa);
    var previous_dir: ?[]const u8 = null;
    for (0..map.count()) |_| {
        const entry = it.next() orelse break;
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        const rest = entry.key[prefix.len..];
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            const name = rest[0..slash];
            if (previous_dir) |previous| {
                if (std.mem.eql(u8, previous, name)) continue;
            }
            children.append(gpa, .{ .name = name, .leaf = null }) catch |err| return e.fail(err);
            previous_dir = name;
        } else {
            children.append(gpa, .{ .name = rest, .leaf = entry.value }) catch |err| return e.fail(err);
        }
    }
    // Full path order differs from child name order around the slash byte.
    std.mem.sort(ListEntry, children.items, {}, ListEntry.lessThan);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    var previous_name: ?[]const u8 = null;
    for (children.items) |child| {
        if (previous_name) |previous| {
            if (std.mem.eql(u8, previous, child.name)) continue;
        }
        encoded.append(gpa, @intFromBool(child.leaf == null)) catch |err| return e.fail(err);
        appendName(&encoded, child.name) catch |err| return e.fail(err);
        if (child.leaf) |leaf| encoded.appendSlice(gpa, leaf) catch |err| return e.fail(err);
        previous_name = child.name;
    }
    out_l = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}

export fn rural_grove_map_diff(e: *Engine, a: *const [34]u8, b: *const [34]u8, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .map_diff, .{ a, b, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: Buf = .{};
    defer out.* = out_l;
    if (grove_v1) {
        const changes = e.tree(a.*).diff(e.tree(b.*)) catch |err| return e.fail(err);
        defer changes.deinit(gpa);
        var encoded: std.ArrayList(u8) = .empty;
        defer encoded.deinit(gpa);
        const zeros: [48]u8 = @splat(0);
        for (changes.entries) |change| {
            appendName(&encoded, change.path) catch |err| return e.fail(err);
            for ([_]?[48]u8{ change.before, change.after }) |value| {
                encoded.append(gpa, @intFromBool(value != null)) catch |err| return e.fail(err);
                encoded.appendSlice(gpa, if (value) |*v| v else &zeros) catch |err| return e.fail(err);
            }
        }
        out_l = ownedBuf(&encoded) catch |err| return e.fail(err);
        return 0;
    }
    _ = loadTree(e, a.*) catch |err| return e.fail(err);
    _ = loadTree(e, b.*) catch |err| return e.fail(err);
    // Loading b may grow the cache and invalidate pointers acquired for a.
    const ta = e.trees.getPtr(a.*) orelse return e.fail(error.NotFound);
    const tb = e.trees.getPtr(b.*) orelse return e.fail(error.NotFound);
    var changes: std.ArrayList(tree_seal.Change) = .empty;
    defer changes.deinit(gpa);
    _ = tree_seal.diff(gpa, &ta.map, &ta.sealed, &tb.map, &tb.sealed, &changes) catch |err| return e.fail(err);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    const zeros = [_]u8{0} ** 48;
    for (changes.items) |change| {
        appendName(&encoded, change.key) catch |err| return e.fail(err);
        for ([_]?[]const u8{ change.before, change.after }) |value| {
            encoded.append(gpa, @intFromBool(value != null)) catch |err| return e.fail(err);
            encoded.appendSlice(gpa, value orelse &zeros) catch |err| return e.fail(err);
        }
    }
    out_l = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}

export fn rural_grove_log_append(e: *Engine, node: ?[*]const u8, node_len: usize, kind: ?[*]const u8, kind_len: usize, at: ?[*]const u8, at_len: usize, body: ?[*]const u8, body_len: usize, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_append, .{ node, node_len, kind, kind_len, at, at_len, body, body_len, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.log_append += 1;
    var out_l: Buf = .{};
    defer out.* = out_l;
    const b = e.appendBody(body, body_len) catch |err| return e.fail(err);
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    const k = bytes(kind, kind_len) catch |err| return e.fail(err);
    const a = bytes(at, at_len) catch |err| return e.fail(err);
    // Reserve the caller's receipt before storage can commit the append.
    const data = receipt_log.allocEncoding(gpa, k, a, b) catch |err| return e.fail(err);
    const r = (if (e.durable) |*log| log.append(n, k, a, b) else e.log.append(n, k, a, b)) catch |err| {
        gpa.free(data);
        return e.fail(err);
    };
    defer receipt_log.freeReceipt(gpa, r);
    receipt_log.encodeInto(data, r);
    out_l = .{ .ptr = data.ptr, .len = data.len };
    return 0;
}
// ABI 1.9 (additive): append without waiting, wait until durable (docs/rural/ABI-1.9.md).
/// Appends without a sync. The number is not a promise: only rural_log_wait makes it one.
fn rural_log_append_soft(e: *Engine, node: ?[*]const u8, node_len: usize, kind: ?[*]const u8, kind_len: usize, at: ?[*]const u8, at_len: usize, body: ?[*]const u8, body_len: usize, out: *Buf, out_seq: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_append_soft, .{ node, node_len, kind, kind_len, at, at_len, body, body_len, out, out_seq });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: Buf = .{};
    var seq_l: u64 = 0;
    defer {
        out.* = out_l;
        out_seq.* = seq_l;
    }
    if (e.read_only) return e.fail(error.Immutable);
    const log = if (e.durable) |*log| log else return e.fail(error.Format2Required);
    const b = e.appendBody(body, body_len) catch |err| return e.fail(err);
    // Not `mutate`: that marks NOTIFY dirty, and only the mark is announced.
    e.generation = std.math.add(u64, e.generation, 1) catch return e.fail(error.GenerationExhausted);
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    const k = bytes(kind, kind_len) catch |err| return e.fail(err);
    const a = bytes(at, at_len) catch |err| return e.fail(err);
    const data = receipt_log.allocEncoding(gpa, k, a, b) catch |err| return e.fail(err);
    e.soft_used = true;
    const r = log.appendSoft(n, k, a, b) catch |err| {
        gpa.free(data);
        if (err == error.AppendOutcomeUnknown) e.announceUnknown();
        return e.fail(err);
    };
    defer receipt_log.freeReceipt(gpa, r);
    e.announceMark(); // at the bound the append committed the rows before it
    receipt_log.encodeInto(data, r);
    out_l = .{ .ptr = data.ptr, .len = data.len };
    seq_l = r.seq;
    return 0;
}
/// Returns 0 only when row `seq` of `node` and all before it are durable. The engine mutex is
/// free while it waits: with it held, one writer at a time could be here and no sync be shared.
fn rural_log_wait(e: *Engine, node: ?[*]const u8, node_len: usize, seq: u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_wait, .{ node, node_len, seq });
    const io = e.threaded.io();
    const n = bytes(node, node_len) catch |err| {
        e.mutex.lockUncancelable(io);
        defer e.mutex.unlock(io);
        return e.fail(err);
    };
    const log = blk: {
        e.mutex.lockUncancelable(io);
        defer e.mutex.unlock(io);
        if (e.read_only) return e.fail(error.Immutable);
        if (seq == 0) return e.fail(error.InvalidRecord); // never given out
        break :blk if (e.durable) |*log| log else return e.fail(error.Format2Required);
    };
    // The handle's counters belong to the mutex: count apart and add afterwards.
    var sink: faultio.Sink = .{};
    faultio.active = &sink;
    const waited = log.wait(n, seq);
    faultio.active = null;
    e.mutex.lockUncancelable(io);
    defer e.mutex.unlock(io);
    for (&e.sink.written, sink.written) |*total, more| total.* += more;
    for (&e.sink.read, sink.read) |*total, more| total.* += more;
    e.sink.file_syncs += sink.file_syncs;
    e.sink.dir_syncs += sink.dir_syncs;
    waited catch |err| {
        if (err == error.AppendOutcomeUnknown) e.announceUnknown();
        return e.fail(err);
    };
    e.announceMark();
    return 0;
}
/// The durable mark of `node`: the newest number a crash cannot take back. 0 = none.
fn rural_log_durable(e: *Engine, node: ?[*]const u8, node_len: usize, out_seq: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_durable, .{ node, node_len, out_seq });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: u64 = 0;
    defer out_seq.* = out_l;
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    const log = if (e.durable) |*log| log else return e.fail(error.Format2Required);
    out_l = log.durable(n) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_log_read(e: *Engine, node: ?[*]const u8, node_len: usize, from: u64, limit: u64, out: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_read, .{ node, node_len, from, limit, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: Buf = .{};
    defer out.* = out_l;
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    const records = (if (e.durable) |*log| log.read(gpa, n, from, limit) else e.log.read(gpa, n, from, limit)) catch |err| return e.fail(err);
    defer receipt_log.freeReceipts(gpa, records);
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    for (records) |r| {
        const data = receipt_log.encode(gpa, r) catch |err| return e.fail(err);
        defer gpa.free(data);
        encoded.appendSlice(gpa, data) catch |err| return e.fail(err);
    }
    out_l = ownedBuf(&encoded) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_log_head(e: *Engine, node: ?[*]const u8, node_len: usize, out: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_head, .{ node, node_len, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: u64 = 0;
    defer out.* = out_l;
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    out_l = (if (e.durable) |*log| log.head(n) else e.log.head(n)) catch |err| return e.fail(err);
    return 0;
}
export fn rural_grove_log_import(e: *Engine, node: ?[*]const u8, node_len: usize, ptr: ?[*]const u8, len: usize, out: *u64) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .log_import, .{ node, node_len, ptr, len, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var out_l: u64 = 0;
    defer out.* = out_l;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    const n = bytes(node, node_len) catch |err| return e.fail(err);
    receipt_log.validateNode(n) catch |err| return e.fail(err);
    const data = bytes(ptr, len) catch |err| return e.fail(err);
    var records: std.ArrayList(receipt_log.Receipt) = .empty;
    defer records.deinit(gpa);
    var offset: usize = 0;
    // Each decode consumes at least 88 bytes; storage is bounded by len / 88.
    while (offset < data.len) {
        const decoded = receipt_log.decode(data[offset..]) catch return e.fail(if (grove_v1) error.ChainBroken else error.InvalidRecord);
        records.append(gpa, decoded.receipt) catch |err| return e.fail(err);
        offset += decoded.consumed;
    }
    out_l = (if (e.durable) |*log| log.importSegment(n, records.items) else e.log.importSegment(n, records.items)) catch |err| return e.fail(switch (err) {
        error.InvalidRecord => error.ChainBroken,
        else => err,
    });
    return 0;
}
export fn rural_grove_cas(e: *Engine, key: ?[*]const u8, key_len: usize, expected: ?*const [34]u8, new: *const [34]u8, has_current: *i32, current: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .cas, .{ key, key_len, expected, new, has_current, current });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.cas += 1;
    const settled = e.settle(); // ABI 1.9: before w0, so the swap is not charged with the rows
    const w0 = e.sink.totalWritten();
    defer e.max_cas_bytes = @max(e.max_cas_bytes, e.sink.totalWritten() - w0);
    // Read every input before any output is written: the caller may alias
    // expected/new/key with current/has_current. Outputs are stored by the
    // defer below, after the inputs have been consumed.
    var has_l: i32 = 0;
    var current_l: [34]u8 = @splat(0);
    defer {
        has_current.* = has_l;
        current.* = current_l;
    }
    settled catch |err| return e.fail(err);
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    const expected_copy: ?[34]u8 = if (expected) |v| v.* else null;
    const new_copy: [34]u8 = new.*;
    const k = bytes(key, key_len) catch |err| return e.fail(err);
    const result = (if (e.durable) |*log| log.cas(k, expected_copy, new_copy) else e.log.cas(k, expected_copy, new_copy)) catch |err| return e.fail(err);
    switch (result) {
        .swapped => return 0,
        .mismatch => |value| {
            if (value) |v| {
                has_l = 1;
                current_l = v;
            }
            return e.fail(error.CasMismatch);
        },
    }
}
export fn rural_grove_get_key(e: *Engine, key: ?[*]const u8, key_len: usize, found: *i32, out: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .get_key, .{ key, key_len, found, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    var found_l: i32 = 0;
    var out_l: [34]u8 = @splat(0);
    defer {
        found.* = found_l;
        out.* = out_l;
    }
    const k = bytes(key, key_len) catch |err| return e.fail(err);
    if ((if (e.durable) |*log| log.getKey(k) else e.log.getKey(k)) catch |err| return e.fail(err)) |v| {
        found_l = 1;
        out_l = v;
    }
    return 0;
}

fn rural_grove_checkpoint(e: *Engine) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .checkpoint, .{});
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.checkpoint += 1;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    if (e.durable) |*log| {
        log.checkpoint() catch |err| return e.fail(err);
        // RS-02: fold the heads journal into a new base image.
        log.base.foldHeads() catch |err| return e.fail(err);
        return 0;
    }
    return e.fail(error.Format2Required);
}
pub fn fsckCode(report: *const maintenance.fsck.Report) i32 {
    // Derive ABI results from the tool's single verdict map so they cannot drift.
    return switch (maintenance.checkExit(report)) {
        0 => 0,
        3 => 8,
        6 => 10,
        else => unreachable,
    };
}
fn rural_grove_fsck(dir: ?[*]const u8, dir_len: usize, flags: u32, out_report: *Buf) callconv(.c) i32 {
    var out_l: Buf = .{};
    defer out_report.* = out_l;
    if (flags != 0) return code(error.InvalidFlags);
    const path = bytes(dir, dir_len) catch |err| return code(err);
    if (path.len == 0 or path.len > 4096 or std.mem.indexOfScalar(u8, path, 0) != null) return code(error.InvalidPath);
    var threaded = Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const root = Io.Dir.cwd().openDir(io, path, .{ .iterate = true, .follow_symlinks = false }) catch |err| return code(err);
    defer root.close(io);
    var report = @import("storage/grove_fsck.zig").Codec(format).check(gpa, io, root, .{}) catch |err| return code(err);
    defer report.deinit();
    const json = report.json(gpa) catch |err| return code(err);
    out_l = .{ .ptr = json.ptr, .len = json.len };
    return fsckCode(&report);
}
fn rural_grove_scan(e: *Engine, kind: u32, after: ?[*]const u8, after_len: usize, limit: u32, inout_generation: *u64, out_records: *Buf, out_more: *i32) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .scan, .{ kind, after, after_len, limit, inout_generation, out_records, out_more });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.calls.scan += 1;
    var records: Buf = .{};
    var more: i32 = 0;
    var generation = inout_generation.*;
    defer {
        out_records.* = records;
        out_more.* = more;
        inout_generation.* = generation;
    }
    const cursor = bytes(after, after_len) catch |err| return e.fail(err);
    const log = if (e.durable) |*log| log else return e.fail(error.Format2Required);
    // ABI 1.9: a commit between two pages would change the rows under one generation.
    e.settle() catch |err| return e.fail(err);
    const source = Scan.StorageSource{ .blobs = &e.arena, .log = log, .generation = e.generation };
    const page = source.scan(gpa, kind, cursor, limit, &generation) catch |err| return e.fail(err);
    records = .{ .ptr = page.records.ptr, .len = page.records.len };
    more = @intFromBool(page.more);
    return 0;
}
fn rural_grove_arena_import_redaction(e: *Engine, address: *const [34]u8, ciphertext: *const [34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_import_redaction, .{ address, ciphertext });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink;
    defer faultio.active = null;
    e.mutate() catch |err| return e.fail(err);
    defer e.notifyBump();
    e.arena.importRedaction(address.*, ciphertext.*) catch |err| return e.fail(err);
    return 0;
}

const MapTest = struct {
    tmp: std.testing.TmpDir,
    e: *Engine,
    empty: [34]u8,
    fn init() !MapTest {
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        var path: [4096]u8 = undefined;
        const len = try tmp.dir.realPath(std.testing.io, &path);
        var handle: ?*Engine = null;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
        var result = MapTest{ .tmp = tmp, .e = handle.?, .empty = undefined };
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_empty(result.e, &result.empty));
        return result;
    }
    fn deinit(self: *MapTest) void {
        rural_grove_close(self.e);
        self.tmp.cleanup();
    }
    fn fork(self: *MapTest, hash: *const [34]u8) !u64 {
        var id: u64 = 0;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_fork(self.e, hash, &id));
        return id;
    }
    fn set(self: *MapTest, id: u64, path: []const u8, value: u8) !void {
        const leaf = testLeaf(value);
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_set(self.e, id, path.ptr, path.len, &leaf));
    }
    fn remove(self: *MapTest, id: u64, path: []const u8) !void {
        var leaf = [_]u8{0} ** 48;
        leaf[0] = 2;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_set(self.e, id, path.ptr, path.len, &leaf));
    }
    fn seal(self: *MapTest, id: u64) ![34]u8 {
        var hash: [34]u8 = undefined;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_map_seal(self.e, id, &hash));
        return hash;
    }
};

fn testLeaf(value: u8) [48]u8 {
    var leaf = [_]u8{value} ** 48;
    leaf[0] = 0;
    @memset(leaf[1..35], 0);
    leaf[39] = 0;
    if (grove_v1) {
        leaf[1] = 0x1e;
        leaf[2] = 0x20;
        std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    }
    return leaf;
}

// ABI 1.8 (docs/c-interface.md): every 1.7 name `rural_grove_<x>` is an alias of `rural_<x>`.
// The linker resolves both names; equal addresses prove an alias can never run other code than its neutral name.
test "C ABI 1.8 names: every rural_grove_ alias and its rural_ name are the same function" {
    const F = *const fn () callconv(.c) void;
    // (name without prefix, exported only in the -Dgrove-v1 build).
    const rows = [_]struct { []const u8, bool }{
        .{ "abi_version", false },
        .{ "arena_collected", true },
        .{ "arena_get", false },
        .{ "arena_has", false },
        .{ "arena_import_redaction", true },
        .{ "arena_put", false },
        .{ "arena_put_abort", true },
        .{ "arena_put_begin", true },
        .{ "arena_put_chunk", true },
        .{ "arena_put_finish", true },
        .{ "arena_put_sealed", false },
        .{ "arena_redact", true },
        .{ "arena_sealed_meta", false },
        .{ "barrier", true },
        .{ "buf_free", false },
        .{ "cas", false },
        .{ "cas_all", true },
        .{ "checkpoint", true },
        .{ "close", false },
        .{ "fsck", true },
        .{ "get_key", false },
        .{ "is_read_only", true },
        .{ "last_error", false },
        .{ "log_append", false },
        .{ "log_head", false },
        .{ "log_import", false },
        .{ "log_read", false },
        .{ "map_diff", false },
        .{ "map_drop", false },
        .{ "map_empty", false },
        .{ "map_fork", false },
        .{ "map_get", false },
        .{ "map_get_sealed", false },
        .{ "map_len", false },
        .{ "map_list", false },
        .{ "map_list_entries", true },
        .{ "map_seal", false },
        .{ "map_set", false },
        .{ "notify_drain", true },
        .{ "notify_fd", true },
        .{ "open", false },
        .{ "open_read", true },
        .{ "open_report", true },
        .{ "open_v1", true },
        .{ "reclaim_apply", true },
        .{ "reclaim_plan", true },
        .{ "refresh", true },
        .{ "scan", true },
        .{ "snapshot", true },
        .{ "stats", true },
        .{ "substrate_tier", true },
        .{ "sync_mode", true },
        .{ "upgrade_copy", true },
    };
    comptime std.debug.assert(rows.len == 53);
    var checked: usize = 0;
    inline for (rows) |row| {
        if (!row[1] or grove_v1) {
            const alias = @extern(F, .{ .name = "rural_grove_" ++ row[0] });
            const neutral = @extern(F, .{ .name = "rural_" ++ row[0] });
            const body = &@field(@This(), "rural_grove_" ++ row[0]);
            try std.testing.expectEqual(@intFromPtr(neutral), @intFromPtr(alias));
            try std.testing.expectEqual(@intFromPtr(body), @intFromPtr(neutral));
            checked += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, if (grove_v1) 53 else 26), checked);
}

test "C ABI engine and arena round trip" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const root_len = try tmp.dir.realPath(t.io, &path_buf);
    const path = try std.fmt.allocPrint(t.allocator, "{s}/engine", .{path_buf[0..root_len]});
    defer t.allocator.free(path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(u32, if (grove_v1) 0x00010009 else 0x00010000), rural_grove_abi_version());
    try t.expectEqual(@as(i32, 0), rural_grove_open(path.ptr, path.len, &handle));
    const e = handle.?;
    defer rural_grove_close(e);
    rural_grove_close(null);
    rural_grove_buf_free(.{});
    var data: [10_000]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i);
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, &data, data.len, &hash));
    var present: i32 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_has(e, &hash, &present));
    try t.expectEqual(@as(i32, 1), present);
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 1, 9, 0, &buf));
    try t.expectEqualSlices(u8, &data, buf.ptr.?[0..buf.len]);
    rural_grove_buf_free(buf);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 0, 9990, 20000, &buf));
    try t.expectEqualSlices(u8, data[9990..], buf.ptr.?[0..buf.len]);
    rural_grove_buf_free(buf);
    var found: i32 = 1;
    var size: u64 = 1;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_sealed_meta(e, &hash, &found, &size, &buf));
    try t.expectEqual(@as(i32, 0), found);
    try t.expectEqual(@as(usize, 0), buf.len);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_sealed(e, &data, data.len, "k1", 2, 16384, &hash));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_sealed_meta(e, &hash, &found, &size, &buf));
    defer rural_grove_buf_free(buf);
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqual(@as(u64, 16384), size);
    try t.expectEqualStrings("k1", buf.ptr.?[0..buf.len]);
    const missing = arena.blake3Multihash("missing");
    var absent: Buf = .{};
    try t.expectEqual(@as(i32, 1), rural_grove_arena_get(e, &missing, 1, 0, 0, &absent));
    var message: [4]u8 = undefined;
    try t.expectEqual(@as(usize, 8), rural_grove_last_error(e, &message, message.len));
    try t.expectEqualStrings("NotF", &message);
    try t.expectEqual(@as(usize, 8), rural_grove_last_error(e, null, 0));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, null, 0, &hash));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 1, 0, 0, &absent));
    rural_grove_buf_free(absent);
    var invalid: ?*Engine = e;
    try t.expectEqual(@as(i32, 3), rural_grove_open(null, 0, &invalid));
    try t.expectEqual(null, invalid);
}

test "retained chunk ABI range" {
    if (!grove_v1) return error.SkipZigTest;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const path_len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, path_len, "local", 5, &handle));
    defer rural_grove_close(handle);
    const e = handle.?;

    const boundary = arena.chunked.group_size;
    const payload = try t.allocator.alloc(u8, boundary + 4);
    defer t.allocator.free(payload);
    @memset(payload, 'a');
    @memcpy(payload[boundary - 1 ..], "\n\x1b\"xy");
    const hash = try e.arena.putChunked(payload);
    const io = e.arena.io;
    const chunks = try e.arena.dir.openDir(io, &arena.chunked.path(hash), .{});
    defer chunks.close(io);
    const raw = try chunks.readFileAlloc(io, "root", t.allocator, .limited(65585));
    defer t.allocator.free(raw);
    const root = try arena.chunked.decodeRoot(raw, e.durable.?.identity.store_id, hash);
    try t.expectEqual(@as(u8, 0), root.mode);

    var marker = [_]u8{0xcc};
    const sentinel = Buf{ .ptr = &marker, .len = marker.len };
    const eof = payload.len;
    const Read = struct { whole: i32 = 0, start: u64, end: u64, expected: []const u8 };
    for ([_]Read{
        .{ .whole = 1, .start = 1, .end = 0, .expected = payload },
        .{ .start = boundary + 1, .end = boundary + 2, .expected = "\"" },
        .{ .start = boundary - 1, .end = boundary + 2, .expected = "\n\x1b\"" },
        .{ .start = eof - 2, .end = eof + 1, .expected = "xy" },
        .{ .start = eof, .end = eof, .expected = "" },
    }) |read| {
        var buf = sentinel;
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, read.whole, read.start, read.end, &buf));
        try t.expect(buf.ptr != null and buf.ptr != sentinel.ptr);
        defer rural_grove_buf_free(buf);
        try t.expectEqual(read.expected.len, buf.len);
        try t.expect(std.mem.eql(u8, read.expected, buf.ptr.?[0..buf.len]));
    }

    for ([_]arena.Range{ .{ .start = eof + 1, .end = eof + 2 }, .{ .start = 2, .end = 1 } }) |range| {
        var buf = sentinel;
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &hash, 0, range.start, range.end, &buf));
        try t.expectEqual(null, buf.ptr);
        try t.expectEqual(@as(usize, 0), buf.len);
        rural_grove_buf_free(buf);
    }

    const cipher = try e.arena.putSealed("ciphertext", .{ .key_id = "key", .bucketed_size = 16 });
    try e.arena.redactChunkGroup(hash, 0, cipher);
    var buf = sentinel;
    try t.expectEqual(@as(i32, 9), rural_grove_arena_get(e, &hash, 0, 0, 1, &buf));
    try t.expectEqual(null, buf.ptr);
    try t.expectEqual(@as(usize, 0), buf.len);

    const tail = try chunks.openFile(io, &(try arena.chunked.groupName(1)), .{ .mode = .read_write });
    defer tail.close(io);
    try tail.writePositionalAll(io, "!", 0);
    buf = sentinel;
    try t.expectEqual(@as(i32, 10), rural_grove_arena_get(e, &hash, 0, eof, eof, &buf));
    try t.expectEqual(null, buf.ptr);
    try t.expectEqual(@as(usize, 0), buf.len);
}

test "C ABI map fork isolation and validation" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const a = try f.fork(&f.empty);
    const b = try f.fork(&f.empty);
    try f.set(a, "p", 7);
    var found: i32 = 0;
    var leaf: [48]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_map_get(f.e, b, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 0), found);
    const hash = try f.seal(a);
    try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &hash, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqual(@as(u8, if (grove_v1) 0xa4 else 7), leaf[35]);
    try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &f.empty, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 0), found);
    for ([_][]const u8{ "", "/a", "a/", "a//b", ".", "a/../b", "a/./b", "\xff" }) |path| {
        try t.expectEqual(@as(i32, 3), rural_grove_map_get(f.e, b, path.ptr, path.len, &found, &leaf));
    }
    leaf = @splat(0);
    leaf[0] = 3;
    try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, b, "p", 1, &leaf));
    try f.remove(b, "absent");
    try t.expectEqual(@as(i32, 0), rural_grove_map_drop(f.e, b));
    try t.expectEqual(@as(i32, 4), rural_grove_map_get(f.e, b, "p", 1, &found, &leaf));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 4), rural_grove_map_list(f.e, b, null, 0, &buf));
    try t.expectEqual(@as(i32, 4), rural_grove_map_set(f.e, b, "p", 1, &leaf));
    var root: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 4), rural_grove_map_seal(f.e, b, &root));
    try t.expectEqual(@as(i32, 4), rural_grove_map_drop(f.e, b));
    const missing = [_]u8{0} ** 34;
    var id: u64 = 0;
    var len: u64 = 0;
    try t.expectEqual(@as(i32, 1), rural_grove_map_fork(f.e, &missing, &id));
    try t.expectEqual(@as(i32, 1), rural_grove_map_len(f.e, &missing, &len));
    try t.expectEqual(@as(i32, 1), rural_grove_map_get_sealed(f.e, &missing, "p", 1, &found, &leaf));
    try t.expectEqual(@as(i32, 1), rural_grove_map_diff(f.e, &f.empty, &missing, &buf));
}

test "C ABI map history independence" {
    var f = try MapTest.init();
    defer f.deinit();
    const a = try f.fork(&f.empty);
    const b = try f.fork(&f.empty);
    for (0..32) |i| {
        var key: [16]u8 = undefined;
        const path = try std.fmt.bufPrint(&key, "p{d:0>2}", .{i});
        try f.set(a, path, 9);
    }
    for (0..32) |i| {
        var key: [16]u8 = undefined;
        const path = try std.fmt.bufPrint(&key, "p{d:0>2}", .{31 - i});
        try f.set(b, path, 4);
        try f.remove(b, path);
        try f.set(b, path, 8);
        try f.set(b, path, 9);
    }
    const ra = try f.seal(a);
    const rb = try f.seal(b);
    try std.testing.expectEqual(ra, rb);
    var len: u64 = 0;
    try std.testing.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &ra, &len));
    try std.testing.expectEqual(@as(u64, 32), len);
}

test "C ABI map diff encoding" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const a = try f.fork(&f.empty);
    for ([_][]const u8{ "a.txt", "b/c.txt", "b/d.txt" }) |path| try f.set(a, path, 7);
    const ra = try f.seal(a);
    const b = try f.fork(&ra);
    try f.remove(b, "a.txt");
    try f.set(b, "b/c.txt", 8);
    try f.set(b, "e.txt", 8);
    const rb = try f.seal(b);
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &ra, &rb, &buf));
    defer rural_grove_buf_free(buf);
    const data = buf.ptr.?[0..buf.len];
    var offset: usize = 0;
    for ([_][]const u8{ "a.txt", "b/c.txt", "e.txt" }, 0..) |path, i| {
        const len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;
        try t.expectEqualStrings(path, data[offset..][0..len]);
        offset += len;
        for (0..2) |side| {
            const present = if (side == 0) i != 2 else i != 0;
            try t.expectEqual(@as(u8, @intFromBool(present)), data[offset]);
            offset += 1;
            const expected = if (present) testLeaf(if (side == 0) 7 else 8) else [_]u8{0} ** 48;
            try t.expectEqualSlices(u8, &expected, data[offset..][0..48]);
            offset += 48;
        }
    }
    try t.expectEqual(data.len, offset);
}

test "C ABI map direct children listing" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for ([_][]const u8{ "x/1", "x/2", "x/y/3", "z" }) |path| try f.set(id, path, 6);
    for ([_][]const u8{ "x", "" }, 0..) |dir, i| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_list(f.e, id, dir.ptr, dir.len, &buf));
        defer rural_grove_buf_free(buf);
        const names: []const []const u8 = if (i == 0) &.{ "1", "2" } else &.{"z"};
        const data = buf.ptr.?[0..buf.len];
        var offset: usize = 0;
        for (names) |name| {
            const len = std.mem.readInt(u32, data[offset..][0..4], .little);
            offset += 4;
            try t.expectEqualStrings(name, data[offset..][0..len]);
            offset += len;
            const expected = testLeaf(6);
            try t.expectEqualSlices(u8, &expected, data[offset..][0..48]);
            offset += 48;
        }
        try t.expectEqual(data.len, offset);
    }
}

test "C ABI log chain import and CAS conformance" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const at = if (grove_v1) "2026-10-24T19:14:07Z" else "at";
    const body = if (grove_v1) "{\"x\":0}" else "body";
    var prev = receipt_log.genesis;
    for (0..5) |i| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_log_append(f.e, "conf-src", 8, "kind", 4, at.ptr, at.len, body.ptr, body.len, &buf));
        defer rural_grove_buf_free(buf);
        const r = try receipt_log.decode(buf.ptr.?[0..buf.len]);
        try t.expectEqual(@as(u64, i + 1), r.receipt.seq);
        try t.expect((if (grove_v1) receipt_log.v1.verifyNext("conf-src", i, prev, r.receipt) else receipt_log.verifyNext(i, prev, r.receipt)));
        prev = r.receipt.hash;
    }
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(f.e, "conf-src", 8, 1, 10, &buf));
    defer rural_grove_buf_free(buf);
    const data = buf.ptr.?[0..buf.len];
    var offset: usize = 0;
    var third: usize = 0;
    prev = receipt_log.genesis;
    for (0..5) |i| {
        if (i == 2) third = offset;
        const r = try receipt_log.decode(data[offset..]);
        try t.expect((if (grove_v1) receipt_log.v1.verifyNext("conf-src", i, prev, r.receipt) else receipt_log.verifyNext(i, prev, r.receipt)));
        prev = r.receipt.hash;
        offset += r.consumed;
    }
    try t.expectEqual(data.len, offset);
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_import(f.e, "conf-src", 8, data.ptr, data.len, &head));
    try t.expectEqual(@as(u64, 5), head);
    try t.expectEqual(@as(i32, 5), rural_grove_log_import(f.e, "conf-gap", 8, data[third..].ptr, data.len - third, &head));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(f.e, "conf-gap", 8, &head));
    try t.expectEqual(@as(u64, 0), head);
    const changed = try t.allocator.dupe(u8, data);
    defer t.allocator.free(changed);
    changed[changed.len - (if (grove_v1) @as(usize, 2) else 1)] ^= 1;
    try t.expectEqual(@as(i32, 5), rural_grove_log_import(f.e, "conf-dst", 8, changed.ptr, changed.len, &head));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(f.e, "conf-dst", 8, &head));
    try t.expectEqual(@as(u64, 0), head);
    try t.expectEqual(@as(i32, if (grove_v1) 5 else 3), rural_grove_log_import(f.e, "conf-dst", 8, data.ptr, data.len - 1, &head));
    var empty: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(f.e, "conf-src", 8, 6, 10, &empty));
    defer rural_grove_buf_free(empty);
    try t.expectEqual(@as(usize, 0), empty.len);
    const r1 = arena.sha256Multihash("r1");
    const r2a = arena.sha256Multihash("r2a");
    const r2b = arena.sha256Multihash("r2b");
    var has: i32 = 9;
    var current: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(f.e, "key", 3, null, &r1, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 0), rural_grove_cas(f.e, "key", 3, &r1, &r2a, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 6), rural_grove_cas(f.e, "key", 3, &r1, &r2b, &has, &current));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(r2a, current);
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(f.e, "key", 3, &has, &current));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(r2a, current);
    try t.expectEqual(@as(i32, 6), rural_grove_cas(f.e, "key", 3, null, &r2b, &has, &current));
    try t.expectEqual(r2a, current);
    try t.expectEqual(@as(i32, 6), rural_grove_cas(f.e, "unset", 5, &r1, &r2b, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(f.e, "unset", 5, &has, &current));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 3), rural_grove_get_key(f.e, null, 0, &has, &current));
    try t.expectEqual(@as(i32, 3), rural_grove_cas(f.e, null, 0, null, &r1, &has, &current));
    try t.expectEqual(@as(i32, 3), rural_grove_log_head(f.e, "bad/node", 8, &head));
    var invalid: Buf = .{};
    try t.expectEqual(@as(i32, 3), rural_grove_log_append(f.e, "bad/node", 8, null, 0, null, 0, null, 0, &invalid));
    try t.expectEqual(@as(i32, 3), rural_grove_log_read(f.e, "bad/node", 8, 1, 1, &invalid));
    try t.expectEqual(@as(i32, 3), rural_grove_log_import(f.e, "bad/node", 8, null, 0, &head));
}

test "C ABI review range leaf and receipt limits" {
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(f.e, "0123456789", 10, &hash));
    for ([_][2]u64{ .{ 50, 60 }, .{ 5, 3 } }) |range| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &hash, 0, range[0], range[1], &buf));
        defer rural_grove_buf_free(buf);
        try t.expectEqual(@as(usize, 0), buf.len);
    }
    const id = try f.fork(&f.empty);
    var leaf = [_]u8{0} ** 48;
    leaf[39] = 7;
    try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
    leaf[39] = 0;
    leaf[1] = 7;
    try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
    if (grove_v1) leaf = @splat(0);
    leaf[0] = 2;
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, "p", 1, &leaf));
    const body = try t.allocator.alloc(u8, 2 * 1024 * 1024);
    defer t.allocator.free(body);
    @memset(body, 'x');
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 7), rural_grove_log_append(f.e, "node", 4, "kind", 4, "at", 2, body.ptr, body.len, &buf));
    try t.expectEqual(@as(usize, 0), buf.len);
}

test "transaction profile refuses legacy mutation before legacy ownership" {
    const tx = @import("storage/transaction_commit.zig");
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const config: tx.Config = .{
        .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
        .epoch = 1,
        .authority = @splat(4),
        .max_replies = 8,
    };
    try tx.create(t.allocator, t.io, tmp.dir, "new", config, &.{});
    const root = try tmp.dir.openDir(t.io, "new", .{});
    defer root.close(t.io);
    var path: [4096]u8 = undefined;
    const len = try root.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expect(rural_grove_open(&path, len, &handle) != 0);
    try t.expectEqual(null, handle);
    try t.expect(!try exists(root, t.io, "owner.lock"));
    try t.expect(!try exists(root, t.io, "log"));
    var store = try tx.open(t.allocator, t.io, tmp.dir, "new", config);
    defer store.close();
}

test "C ABI directory lock lasts until close" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var first: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &first));
    defer rural_grove_close(first);
    var second: ?*Engine = null;
    try t.expectEqual(@as(i32, 8), rural_grove_open(&path, len, &second));
    try t.expectEqual(null, second);
    rural_grove_close(first);
    first = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &second));
    defer rural_grove_close(second);
}

test "C ABI open removes orphan arena temp files only" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "survivor", 8, &hash));
    rural_grove_close(handle);
    handle = null;
    const names = [_][]const u8{ "tmp-0123456789abcdef", "tmp-x", "tmpfoo" };
    inline for (names) |name| {
        const file = try tmp.dir.createFile(t.io, "arena/" ++ name, .{});
        file.close(t.io);
    }
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    defer rural_grove_close(handle);
    try t.expectError(error.FileNotFound, tmp.dir.openFile(t.io, "arena/tmp-0123456789abcdef", .{}));
    (try tmp.dir.openFile(t.io, "arena/tmp-x", .{})).close(t.io);
    (try tmp.dir.openFile(t.io, "arena/tmpfoo", .{})).close(t.io);
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(handle.?, &hash, 1, 0, 0, &buf));
    defer rural_grove_buf_free(buf);
    try t.expectEqualStrings("survivor", buf.ptr.?[0..buf.len]);
}

test "C ABI v1 V-3 roots and every node stored in arena" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    try t.expectEqualStrings("1e20cdc96eca844d7912acdbb3dca677757d0db5747a1df61166339cfc7156d4880f", &std.fmt.bytesToHex(f.empty, .lower));
    var empty: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &f.empty, 1, 0, 0, &empty));
    defer rural_grove_buf_free(empty);
    try t.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0 }, empty.ptr.?[0..empty.len]);
    const id = try f.fork(&f.empty);
    for (0..300) |i| {
        var buffer: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&buffer, "d/f{d:0>3}.rs", .{i});
        var leaf = [_]u8{0} ** 48;
        leaf[1..35].* = arena.blake3Multihash(path);
        std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
        std.mem.writeInt(u64, leaf[40..48], @intCast(path.len), .little);
        try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, path.ptr, path.len, &leaf));
    }
    const root = try f.seal(id);
    try t.expectEqualStrings("1e202d6b9c74e2152bb6377e4bf7987bce8f2936db26e5f64ca6c902582518550c07", &std.fmt.bytesToHex(root, .lower));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &root, 1, 0, 0, &buf));
    defer rural_grove_buf_free(buf);
    const data = buf.ptr.?[0..buf.len];
    try t.expectEqual(root, arena.blake3Multihash(data));
    try t.expectEqual(@as(u8, 1), data[0]);
    try t.expectEqual(@as(u32, 4), std.mem.readInt(u32, data[1..5], .little));
    var offset: usize = 5;
    for ([_]u32{ 256, 28, 14, 2 }) |count| {
        const len = std.mem.readInt(u16, data[offset..][0..2], .little);
        offset += 2 + len;
        const hash = data[offset..][0..34].*;
        offset += 34;
        try t.expectEqual(@as(u64, count), std.mem.readInt(u64, data[offset..][0..8], .little));
        offset += 8;
        var child: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(f.e, &hash, 1, 0, 0, &child));
        defer rural_grove_buf_free(child);
        const node = child.ptr.?[0..child.len];
        try t.expectEqual(hash, arena.blake3Multihash(node));
        try t.expectEqual(@as(u8, 0), node[0]);
        try t.expectEqual(count, std.mem.readInt(u32, node[1..5], .little));
    }
    try t.expectEqual(data.len, offset);
    const clone = try f.fork(&root);
    try t.expectEqual(root, try f.seal(clone));
}

test "C ABI v1 leaf kinds modes and invalid leaves leave map unchanged" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    const modes = [_]u32{ 0o100644, 0o100755, 0o120000, 0o160000, 0 };
    for (0..5) |kind| {
        for (modes) |mode| {
            var leaf = [_]u8{0} ** 48;
            leaf[0] = @intCast(kind);
            if (kind != 2) leaf[1..35].* = arena.blake3Multihash("blob");
            std.mem.writeInt(u32, leaf[35..39], mode, .little);
            std.mem.writeInt(u64, leaf[40..48], if (kind == 3) 40 else 0, .little);
            const valid = switch (kind) {
                0 => mode == 0o100644 or mode == 0o100755,
                1 => mode == 0o120000,
                2 => mode == 0,
                3 => mode == 0o160000,
                else => false,
            };
            try t.expectEqual(@as(i32, if (valid) 0 else 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
        }
    }
    var sealed = testLeaf(9);
    sealed[39] = 1;
    sealed[1..35].* = arena.sha256Multihash("sealed");
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, "p", 1, &sealed));
    const original = testLeaf(9);
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(f.e, id, "p", 1, &original));
    for (0..7) |case| {
        var leaf = original;
        switch (case) {
            0 => leaf[39] = 2,
            1 => leaf[1] = 7,
            2 => leaf[2] = 0,
            3 => @memset(leaf[1..35], 0),
            4 => {
                leaf[0] = 1;
                leaf[39] = 1;
                std.mem.writeInt(u32, leaf[35..39], 0o120000, .little);
            },
            5 => {
                leaf[0] = 3;
                std.mem.writeInt(u32, leaf[35..39], 0o160000, .little);
                std.mem.writeInt(u64, leaf[40..48], 39, .little);
            },
            6 => {
                leaf[0] = 2;
                std.mem.writeInt(u32, leaf[35..39], 0, .little);
            },
            else => unreachable,
        }
        try t.expectEqual(@as(i32, 3), rural_grove_map_set(f.e, id, "p", 1, &leaf));
        var found: i32 = 0;
        var actual: [48]u8 = undefined;
        try t.expectEqual(@as(i32, 0), rural_grove_map_get(f.e, id, "p", 1, &found, &actual));
        try t.expectEqual(@as(i32, 1), found);
        try t.expectEqual(original, actual);
    }
    try f.remove(id, "p");
    try t.expectEqual(f.empty, try f.seal(id));
}

test "C ABI v1 V-4 append read import head and reopen" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const at = "2026-10-24T19:14:07Z";
    const cases = [_]struct { kind: []const u8, body: []const u8, hash: []const u8 }{
        .{ .kind = "view_opened", .body = "{\"view\":\"view:core:H-64:1\"}", .hash = "37383fc66760eeee1cdab5236dd8813c7df37b2d10eb2706617b5ea42c7f043a" },
        .{ .kind = "view_edit", .body = "{\"path\":\"a.txt\",\"view\":\"view:core:H-64:1\"}", .hash = "ac976f38f0d360fa1545055055b9bd313d5da444d991b7d56e68a67144026598" },
        .{ .kind = "checkpoint", .body = "{\"key\":\"km:hub:1\",\"sig\":\"" ++ "0" ** 128 ++ "\"}", .hash = "61fa7df56166f105534afc88859af8da6770de22b7b0ecfb01c5b386f9d78041" },
    };
    var prev = receipt_log.genesis;
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(t.allocator);
    for (cases, 0..) |case, i| {
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_log_append(f.e, "hub", 3, case.kind.ptr, case.kind.len, at, at.len, case.body.ptr, case.body.len, &buf));
        defer rural_grove_buf_free(buf);
        const data = buf.ptr.?[0..buf.len];
        const decoded = try receipt_log.decode(data);
        try t.expectEqual(data.len, decoded.consumed);
        try t.expectEqual(@as(u64, i + 1), decoded.receipt.seq);
        try t.expectEqual(prev, decoded.receipt.prev);
        try t.expectEqualStrings("1220", &std.fmt.bytesToHex(decoded.receipt.hash[0..2].*, .lower));
        try t.expectEqualStrings(case.hash, &std.fmt.bytesToHex(decoded.receipt.hash[2..].*, .lower));
        prev = decoded.receipt.hash;
        try encoded.appendSlice(t.allocator, data);
    }
    var dst = try MapTest.init();
    var dst_open = true;
    defer {
        if (dst_open) rural_grove_close(dst.e);
        dst.tmp.cleanup();
    }
    var head: u64 = 0;
    for (0..2) |_| {
        try t.expectEqual(@as(i32, 0), rural_grove_log_import(dst.e, "hub", 3, encoded.items.ptr, encoded.items.len, &head));
        try t.expectEqual(@as(u64, 3), head);
    }
    var path: [4096]u8 = undefined;
    const len = try dst.tmp.dir.realPath(t.io, &path);
    rural_grove_close(dst.e);
    dst_open = false;
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    dst.e = handle.?;
    dst_open = true;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(dst.e, "hub", 3, &head));
    try t.expectEqual(@as(u64, 3), head);
    var read: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(dst.e, "hub", 3, 1, 3, &read));
    defer rural_grove_buf_free(read);
    try t.expectEqualSlices(u8, encoded.items, read.ptr.?[0..read.len]);
    try t.expectEqual(@as(i32, 5), rural_grove_log_import(dst.e, "other", 5, encoded.items.ptr, encoded.items.len, &head));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(dst.e, "other", 5, &head));
    try t.expectEqual(@as(u64, 0), head);
}

test "C ABI v1 redact removes plaintext durably and preserves ciphertext" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    defer rural_grove_close(handle);
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    var plain: [34]u8 = undefined;
    var sealed: [34]u8 = undefined;
    const absent = arena.blake3Multihash("absent");
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "rotated plaintext", 17, &plain));
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &plain, &absent));
    try t.expectEqual(@as(i32, 2), rural_grove_arena_redact(handle.?, &plain, &plain));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_sealed(handle.?, "ciphertext", 10, "key", 3, 16, &sealed));
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &absent, &sealed));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &plain, &sealed));
    for (0..2) |_| {
        try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &plain, &sealed));
        for ([_][3]u64{ .{ 1, 0, 0 }, .{ 0, 0, 1 }, .{ 0, 0, 0 }, .{ 0, 9, 3 } }) |range| {
            var buf: Buf = .{};
            try t.expectEqual(@as(i32, 9), rural_grove_arena_get(handle.?, &plain, @intCast(range[0]), range[1], range[2], &buf));
            try t.expectEqual(null, buf.ptr);
            try t.expectEqual(@as(usize, 0), buf.len);
        }
        var present: i32 = 0;
        try t.expectEqual(@as(i32, 0), rural_grove_arena_has(handle.?, &plain, &present));
        try t.expectEqual(@as(i32, 1), present);
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(handle.?, &sealed, 1, 0, 0, &buf));
        try t.expectEqualStrings("ciphertext", buf.ptr.?[0..buf.len]);
        rural_grove_buf_free(buf);
        // Inspect the old address's file: only the mark/link remains on disk.
        const hex = arena.hexName(plain);
        var blob_path: [71]u8 = undefined;
        blob_path[0..2].* = hex[4..6].*;
        blob_path[2] = '/';
        blob_path[3..].* = hex;
        const file = try handle.?.arena.dir.openFile(handle.?.threaded.io(), &blob_path, .{});
        var record: [arena.metadata.redaction_bytes]u8 = undefined;
        try t.expectEqual(@as(u64, record.len), (try file.stat(handle.?.threaded.io())).size);
        try t.expectEqual(record.len, try file.readPositionalAll(handle.?.threaded.io(), &record, 0));
        file.close(handle.?.threaded.io());
        const redaction = try arena.metadata.decodeRedaction(&record, plain);
        try t.expectEqual(plain, redaction.address);
        try t.expectEqual(sealed, redaction.ciphertext);
        try t.expectEqual(null, std.mem.indexOf(u8, &record, "rotated plaintext"));
        var duplicate: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 9), rural_grove_arena_put(handle.?, "rotated plaintext", 17, &duplicate));
        rural_grove_close(handle);
        handle = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    }
}

test "C ABI v1 cas_all validates before reads and swaps sixteen keys durably" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    defer rural_grove_close(handle);
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    const old = arena.blake3Multihash("old");
    const new = arena.blake3Multihash("new");
    var names: [16][2]u8 = undefined;
    var ops: [16]CasOp = undefined;
    for (&ops, 0..) |*op, i| {
        names[i] = .{ 'k', @as(u8, @intCast(i)) + 'a' };
        op.* = .{ .key = &names[i], .key_len = 2, .has_expected = 0, .expected = old, .has_new = 1, .new = old };
    }
    var index: u64 = 99;
    var has: i32 = 99;
    var current: [34]u8 = undefined;
    // Invalid arity must not dereference entries; the pointer covers only sixteen.
    for ([_]usize{ 0, 17 }) |n| try t.expectEqual(@as(i32, 3), rural_grove_cas_all(handle.?, &ops, n, &index, &has, &current));
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
    for (&ops) |*op| {
        op.has_expected = 1;
        op.new = new;
    }
    ops[1].has_expected = 0;
    try t.expectEqual(@as(i32, 6), rural_grove_cas_all(handle.?, &ops, 3, &index, &has, &current));
    try t.expectEqual(@as(u64, 1), index);
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(old, current);
    // A duplicate after a mismatching entry still refuses usage, even if poisoned.
    ops[2].key = ops[0].key;
    handle.?.log.poisoned = true;
    try t.expectEqual(@as(i32, 3), rural_grove_cas_all(handle.?, &ops, 3, &index, &has, &current));
    handle.?.log.poisoned = false;
    ops[2].key = &names[2];
    ops[1].has_expected = 1;
    for (0..16) |first| {
        ops[first].has_expected = 0;
        try t.expectEqual(@as(i32, 6), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
        try t.expectEqual(@as(u64, first), index);
        ops[first].has_expected = 1;
    }
    for (ops) |op| {
        try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
        try t.expectEqual(@as(i32, 1), has);
        try t.expectEqual(old, current);
    }
    // A crash during a temporary snapshot write leaves every committed key old.
    const pending = try handle.?.log.dir.createFile(handle.?.threaded.io(), "heads.bin.tmp", .{});
    try pending.writePositionalAll(handle.?.threaded.io(), "partial", 0);
    try pending.sync(handle.?.threaded.io());
    pending.close(handle.?.threaded.io());
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    for (ops) |op| {
        try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
        try t.expectEqual(old, current);
    }
    for (&ops, 0..) |*op, i| op.has_new = @intFromBool(i % 2 == 0);
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
    for (0..2) |_| {
        for (ops) |op| {
            try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
            try t.expectEqual(op.has_new, has);
            if (has != 0) try t.expectEqual(new, current);
        }
        rural_grove_close(handle);
        handle = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    }
    ops[1].has_expected = 1;
    try t.expectEqual(@as(i32, 6), rural_grove_cas_all(handle.?, ops[1..].ptr, 1, &index, &has, &current));
    try t.expectEqual(@as(u64, 0), index);
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual([_]u8{0} ** 34, current);
    // Removing the remaining keys commits an empty snapshot, including on reopen.
    for (&ops) |*op| {
        op.has_expected = op.has_new;
        op.expected = new;
        op.has_new = 0;
    }
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(handle.?, &ops, 16, &index, &has, &current));
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    for (ops) |op| {
        try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, op.key, op.key_len, &has, &current));
        try t.expectEqual(@as(i32, 0), has);
    }
}

fn expectListEntries(f: *MapTest, id: u64, dir: []const u8, names: []const []const u8, kinds: []const u8, value: u8) !void {
    const t = std.testing;
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_list_entries(f.e, id, dir.ptr, dir.len, &buf));
    defer rural_grove_buf_free(buf);
    const data = if (buf.ptr) |ptr| ptr[0..buf.len] else &.{};
    var offset: usize = 0;
    for (names, kinds) |name, kind| {
        try t.expect(data.len - offset >= 5);
        try t.expectEqual(kind, data[offset]);
        offset += 1;
        const len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;
        try t.expect(data.len - offset >= len);
        try t.expectEqualStrings(name, data[offset..][0..len]);
        offset += len;
        if (kind == 0) {
            try t.expect(data.len - offset >= 48);
            const expected = testLeaf(value);
            try t.expectEqualSlices(u8, &expected, data[offset..][0..48]);
            offset += 48;
        }
    }
    try t.expectEqual(data.len, offset);
}

test "C ABI v1 directory entries encoding and fork isolation" {
    if (!grove_v1) return;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    try expectListEntries(&f, id, "", &.{}, &.{}, 6);
    for ([_][]const u8{ "a/b", "a/c/d", "a/c/e", "e" }) |path| try f.set(id, path, 6);
    try expectListEntries(&f, id, "", &.{ "a", "e" }, &.{ 1, 0 }, 6);
    try expectListEntries(&f, id, "a", &.{ "b", "c" }, &.{ 0, 1 }, 6);
    try expectListEntries(&f, id, "a/c", &.{ "d", "e" }, &.{ 0, 0 }, 6);
    try expectListEntries(&f, id, "absent", &.{}, &.{}, 6);
    try expectListEntries(&f, id, "a/b", &.{}, &.{}, 6);
    const hash = try f.seal(id);
    const first = try f.fork(&hash);
    const second = try f.fork(&hash);
    try f.remove(second, "a/c/d");
    try f.remove(second, "a/c/e");
    try f.set(second, "a/f/g", 6);
    try expectListEntries(&f, first, "a", &.{ "b", "c" }, &.{ 0, 1 }, 6);
    try expectListEntries(&f, second, "a", &.{ "b", "f" }, &.{ 0, 1 }, 6);
    var buf: Buf = .{};
    try std.testing.expectEqual(@as(i32, 4), rural_grove_map_list_entries(f.e, id, null, 0, &buf));
    try std.testing.expectEqual(null, buf.ptr);
    try std.testing.expectEqual(@as(usize, 0), buf.len);
    for ([_][]const u8{ "/a", "a/", "a//b", ".", "a/../b", "\xff" }) |path| {
        try std.testing.expectEqual(@as(i32, 3), rural_grove_map_list_entries(f.e, first, path.ptr, path.len, &buf));
        try std.testing.expectEqual(null, buf.ptr);
        try std.testing.expectEqual(@as(usize, 0), buf.len);
    }
    try std.testing.expectEqual(@as(i32, 3), rural_grove_map_list_entries(f.e, first, null, 1, &buf));
}

test "C ABI v1 child byte order and direct leaf precedence" {
    if (!grove_v1) return;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for ([_][]const u8{ "a/x", "a/y", "a-", "a.", "a0", "z/x", "z" }) |path| try f.set(id, path, 7);
    try expectListEntries(&f, id, "", &.{ "a", "a-", "a.", "a0", "z" }, &.{ 1, 0, 0, 0, 0 }, 7);
}

fn reopenMapTest(f: *MapTest) !void {
    var path: [4096]u8 = undefined;
    const len = try f.tmp.dir.realPath(std.testing.io, &path);
    var handle: ?*Engine = null;
    rural_grove_close(f.e);
    const status = rural_grove_open(&path, len, &handle);
    f.e = handle orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 0), status);
}

test "C ABI v1 recovers 1000 entries through every sealed root consumer" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for (0..1000) |i| {
        var key: [32]u8 = undefined;
        try f.set(id, try std.fmt.bufPrint(&key, "d/f{d:0>4}", .{i}), @truncate(i));
    }
    const root = try f.seal(id);
    const changed = try f.fork(&root);
    try f.set(changed, "d/f0000", 99);
    const other = try f.seal(changed);
    var expected_diff: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &root, &other, &expected_diff));
    defer rural_grove_buf_free(expected_diff);
    const before = try f.fork(&root);
    var expected_list: Buf = .{};
    var expected_entries: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_map_list(f.e, before, "d", 1, &expected_list));
    defer rural_grove_buf_free(expected_list);
    try t.expectEqual(@as(i32, 0), rural_grove_map_list_entries(f.e, before, "d", 1, &expected_entries));
    defer rural_grove_buf_free(expected_entries);
    // Each consumer must independently recover on a cold cache.
    for (0..4) |first| {
        try reopenMapTest(&f);
        try t.expect(!f.e.trees.contains(root));
        var count: u64 = 0;
        var found: i32 = 0;
        var leaf: [48]u8 = undefined;
        var cold_diff: Buf = .{};
        defer rural_grove_buf_free(cold_diff);
        switch (first) {
            0 => _ = try f.fork(&root),
            1 => try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &root, "d/f0000", 7, &found, &leaf)),
            2 => try t.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &root, &count)),
            3 => try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &root, &other, &cold_diff)),
            else => unreachable,
        }
        try t.expect(!f.e.trees.contains(root)); // v1 stays lazy, never materializes the full map
        try t.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &root, &count));
        try t.expectEqual(@as(u64, 1000), count);
        const fork = try f.fork(&root);
        for (0..1000) |i| {
            var key: [32]u8 = undefined;
            const path = try std.fmt.bufPrint(&key, "d/f{d:0>4}", .{i});
            try t.expectEqual(@as(i32, 0), rural_grove_map_get(f.e, fork, path.ptr, path.len, &found, &leaf));
            try t.expectEqual(@as(i32, 1), found);
            try t.expectEqual(testLeaf(@truncate(i)), leaf);
            try t.expectEqual(@as(i32, 0), rural_grove_map_get_sealed(f.e, &root, path.ptr, path.len, &found, &leaf));
            try t.expectEqual(@as(i32, 1), found);
            try t.expectEqual(testLeaf(@truncate(i)), leaf);
        }
        var list: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_list(f.e, fork, "d", 1, &list));
        defer rural_grove_buf_free(list);
        try t.expectEqualSlices(u8, expected_list.ptr.?[0..expected_list.len], list.ptr.?[0..list.len]);
        var entries: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_list_entries(f.e, fork, "d", 1, &entries));
        defer rural_grove_buf_free(entries);
        try t.expectEqualSlices(u8, expected_entries.ptr.?[0..expected_entries.len], entries.ptr.?[0..entries.len]);
        var diff: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_map_diff(f.e, &root, &other, &diff));
        defer rural_grove_buf_free(diff);
        try t.expectEqualSlices(u8, expected_diff.ptr.?[0..expected_diff.len], diff.ptr.?[0..diff.len]);
        try t.expectEqual(root, try f.seal(fork));
    }
}

fn nodeBlobPath(hash: [34]u8) [71]u8 {
    const hex = arena.hexName(hash);
    var path: [71]u8 = undefined;
    path[0..2].* = hex[4..6].*;
    path[2] = '/';
    path[3..].* = hex;
    return path;
}

test "C ABI v1 missing and corrupt node recovery never caches a partial tree" {
    if (!grove_v1) return;
    const t = std.testing;
    var f = try MapTest.init();
    defer f.deinit();
    const id = try f.fork(&f.empty);
    for (0..1000) |i| {
        var key: [32]u8 = undefined;
        try f.set(id, try std.fmt.bufPrint(&key, "d/f{d:0>4}", .{i}), 6);
    }
    const root = try f.seal(id);
    const data = try f.e.arena.get(gpa, root, null);
    defer gpa.free(data);
    try t.expect(data[0] > 0);
    const len = std.mem.readInt(u16, data[5..7], .little);
    const child = data[7 + len ..][0..34].*;
    const saved = try f.e.arena.get(gpa, child, null);
    defer gpa.free(saved);
    const path = nodeBlobPath(child);
    try f.e.arena.dir.deleteFile(f.e.threaded.io(), &path);
    try reopenMapTest(&f);
    var count: u64 = 99;
    try t.expectEqual(@as(i32, 0), rural_grove_map_len(f.e, &root, &count));
    try t.expectEqual(@as(u64, 1000), count); // authenticated root summary
    var found: i32 = 9;
    var leaf: [48]u8 = undefined;
    try t.expectEqual(@as(i32, 10), rural_grove_map_get_sealed(f.e, &root, "d/f0000", 7, &found, &leaf));
    try t.expectEqual(@as(i32, 0), found);
    try t.expect(!f.e.trees.contains(root));
    try t.expectEqual(child, try f.e.arena.put(saved));
    // Tamper with the node at its original content address.
    const file = try f.e.arena.dir.createFile(f.e.threaded.io(), &path, .{});
    try file.writePositionalAll(f.e.threaded.io(), "bad", 0);
    file.close(f.e.threaded.io());
    try reopenMapTest(&f);
    const corrupt_status = rural_grove_map_get_sealed(f.e, &root, "d/f0000", 7, &found, &leaf);
    try t.expectEqual(@as(i32, 10), corrupt_status);
    try t.expect(!f.e.trees.contains(root));
}

test "C ABI v1 malformed hash-valid node is corrupt" {
    if (!grove_v1) return;
    var f = try MapTest.init();
    defer f.deinit();
    for ([_][]const u8{ &.{}, &.{ 0, 1, 0, 0, 0 }, &.{ 1, 0, 0, 0, 0 }, &.{ 0, 0, 0, 0, 0, 1 } }) |data| {
        const hash = try f.e.arena.put(data);
        var count: u64 = 0;
        try std.testing.expectEqual(@as(i32, 10), rural_grove_map_len(f.e, &hash, &count));
        try std.testing.expect(!f.e.trees.contains(hash));
    }
}

test "C ABI hostile arguments return defined codes" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const root_len = try tmp.dir.realPath(t.io, &path_buf);
    const path = path_buf[0..root_len];
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(path.ptr, path.len, &handle));
    const e = handle.?;
    defer rural_grove_close(e);

    // rural_grove_open(null, 5, &out) -> rc != 0
    var out_handle: ?*Engine = null;
    var rc = rural_grove_open(null, 5, &out_handle);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);
    try t.expect(out_handle == null);

    // rural_grove_open(<valid ptr>, 0, &out) -> rc != 0
    out_handle = null;
    rc = rural_grove_open(path.ptr, 0, &out_handle);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);
    try t.expect(out_handle == null);

    // rural_grove_arena_put(e, null, 3, &h) -> rc != 0
    var hash: [34]u8 = undefined;
    rc = rural_grove_arena_put(e, null, 3, &hash);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);

    // rural_grove_arena_get(e, <34 zero bytes>, 1, 0, 0, &buf) -> rc == 1 (NOT_FOUND)
    var zero_hash: [34]u8 = @splat(0);
    var buf: Buf = .{};
    rc = rural_grove_arena_get(e, &zero_hash, 1, 0, 0, &buf);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expectEqual(@as(i32, 1), rc);
    if (rc == 0) rural_grove_buf_free(buf);

    // put a 10-byte blob
    var data: [10]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i);
    rc = rural_grove_arena_put(e, &data, data.len, &hash);
    try t.expectEqual(@as(i32, 0), rc);

    // rural_grove_arena_get(e, h, 0, 20, 5, &buf) -> defined(rc) only
    rc = rural_grove_arena_get(e, &hash, 0, 20, 5, &buf);
    try t.expect(rc >= 0 and rc <= 8);
    if (rc == 0) rural_grove_buf_free(buf);

    // rural_grove_arena_get(e, h, 0, 50, 60, &buf) -> defined(rc) only
    rc = rural_grove_arena_get(e, &hash, 0, 50, 60, &buf);
    try t.expect(rc >= 0 and rc <= 8);
    if (rc == 0) rural_grove_buf_free(buf);

    // rural_grove_map_get(e, 999999, "a", 1, &found, &leaf) -> rc == 4
    var found: i32 = 0;
    var leaf: [48]u8 = undefined;
    rc = rural_grove_map_get(e, 999999, "a", 1, &found, &leaf);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expectEqual(@as(i32, 4), rc);

    // rural_grove_map_drop(e, 999999) -> rc == 4
    rc = rural_grove_map_drop(e, 999999);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expectEqual(@as(i32, 4), rc);

    // rural_grove_map_empty + rural_grove_map_fork
    var empty_tree: [34]u8 = undefined;
    rc = rural_grove_map_empty(e, &empty_tree);
    try t.expectEqual(@as(i32, 0), rc);
    var fork: u64 = 0;
    rc = rural_grove_map_fork(e, &empty_tree, &fork);
    try t.expectEqual(@as(i32, 0), rc);

    // rural_grove_map_set(e, fork, null, 4, &leaf) -> rc != 0
    leaf = @splat(0);
    leaf[0] = 0;
    @memset(leaf[1..35], 0);
    leaf[39] = 0;
    if (grove_v1) {
        leaf[1] = 0x1e;
        leaf[2] = 0x20;
        std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    }
    rc = rural_grove_map_set(e, fork, null, 4, &leaf);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);

    // only when grove_v1 is true: rural_grove_map_set(e, fork, "a", 1, <48 bytes of 0xFF>) -> rc != 0
    if (grove_v1) {
        leaf = @splat(0xFF);
        rc = rural_grove_map_set(e, fork, "a", 1, &leaf);
        try t.expect(rc >= 0 and rc <= 8);
        try t.expect(rc != 0);
    }

    // rural_grove_log_append with node null/len 3 -> rc != 0
    var record_buf: Buf = .{};
    rc = rural_grove_log_append(e, null, 3, "k", 1, "a", 1, "b", 1, &record_buf);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);
    if (rc == 0) rural_grove_buf_free(record_buf);

    // rural_grove_log_append with node_len 0 -> rc != 0
    rc = rural_grove_log_append(e, "node", 0, "k", 1, "a", 1, "b", 1, &record_buf);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);
    if (rc == 0) rural_grove_buf_free(record_buf);

    // rural_grove_log_import(e, "n1", 2, <64 bytes from DefaultPrng(0x52500603)>, 64, &n) -> rc != 0
    var prng = std.Random.DefaultPrng.init(0x52500603);
    var rand_data: [64]u8 = undefined;
    for (&rand_data) |*b| b.* = prng.random().int(u8);
    var head: u64 = 0;
    rc = rural_grove_log_import(e, "n1", 2, &rand_data, rand_data.len, &head);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);

    // rural_grove_cas with key_len 0 -> rc != 0
    var has_current: i32 = 0;
    var current: [34]u8 = undefined;
    var new_val: [34]u8 = @splat(0);
    rc = rural_grove_cas(e, "key", 0, null, &new_val, &has_current, &current);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);

    // rural_grove_get_key with key null/len 2 -> rc != 0
    rc = rural_grove_get_key(e, null, 2, &found, &current);
    try t.expect(rc >= 0 and rc <= 8);
    try t.expect(rc != 0);

    // Engine still works: arena_put of "ok" and arena_get(whole=1) returns rc 0 and the same 2 bytes
    rc = rural_grove_arena_put(e, "ok", 2, &hash);
    try t.expectEqual(@as(i32, 0), rc);
    rc = rural_grove_arena_get(e, &hash, 1, 0, 0, &buf);
    try t.expectEqual(@as(i32, 0), rc);
    try t.expectEqualSlices(u8, "ok", buf.ptr.?[0..buf.len]);
    rural_grove_buf_free(buf);
}

test "C ABI closed store copy reopens identical" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const root_len = try tmp.dir.realPath(t.io, &path_buf);
    const src_path = try std.fmt.allocPrint(t.allocator, "{s}/src", .{path_buf[0..root_len]});
    defer t.allocator.free(src_path);
    const dst_path = try std.fmt.allocPrint(t.allocator, "{s}/dst", .{path_buf[0..root_len]});
    defer t.allocator.free(dst_path);
    const sizes = [_]usize{ 0, 100, 70_000 };
    var blobs: [3][]u8 = undefined;
    for (sizes, 0..) |size, b| {
        blobs[b] = try t.allocator.alloc(u8, size);
        for (blobs[b], 0..) |*byte, i| byte.* = @truncate(i * 7);
    }
    defer for (blobs) |blob| t.allocator.free(blob);
    var hashes: [3][34]u8 = undefined;
    var src_log: Buf = .{};
    defer rural_grove_buf_free(src_log);
    {
        var handle: ?*Engine = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open(src_path.ptr, src_path.len, &handle));
        defer rural_grove_close(handle);
        for (blobs, 0..) |blob, b| try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, blob.ptr, blob.len, &hashes[b]));
        for (0..5) |i| {
            var body_buf: [16]u8 = undefined;
            const body = try (if (grove_v1) std.fmt.bufPrint(&body_buf, "{{\"b\":{d}}}", .{i}) else std.fmt.bufPrint(&body_buf, "b{d}", .{i}));
            var receipt: Buf = .{};
            try t.expectEqual(@as(i32, 0), rural_grove_log_append(handle.?, "n", 1, "k", 1, "2026-10-30T00:00:00Z", 20, body.ptr, body.len, &receipt));
            rural_grove_buf_free(receipt);
        }
        var has: i32 = 1;
        var current: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), rural_grove_cas(handle.?, "key", 3, null, &hashes[2], &has, &current));
        try t.expectEqual(@as(i32, 0), rural_grove_log_read(handle.?, "n", 1, 1, 5, &src_log));
    }
    // Offline backup: copy every file of the closed store, keeping relative paths.
    {
        var src = try tmp.dir.openDir(t.io, "src", .{ .iterate = true });
        defer src.close(t.io);
        try tmp.dir.createDirPath(t.io, "dst");
        var dst = try tmp.dir.openDir(t.io, "dst", .{});
        defer dst.close(t.io);
        var walker = try src.walk(t.allocator);
        defer walker.deinit();
        var entries: usize = 0;
        while (try walker.next(t.io)) |entry| {
            entries += 1;
            if (entries > 10_000) return error.TestUnexpectedResult;
            switch (entry.kind) {
                .directory => try dst.createDirPath(t.io, entry.path),
                .file => try src.copyFile(entry.path, dst, entry.path, t.io, .{ .make_path = true }),
                else => return error.TestUnexpectedResult,
            }
        }
        try t.expect(entries > 0);
    }
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(dst_path.ptr, dst_path.len, &handle));
    defer rural_grove_close(handle);
    for (blobs, 0..) |blob, b| {
        var got: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(handle.?, &hashes[b], 1, 0, 0, &got));
        defer rural_grove_buf_free(got);
        const got_bytes: []const u8 = if (got.ptr) |ptr| ptr[0..got.len] else &.{};
        try t.expectEqualSlices(u8, blob, got_bytes);
    }
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(handle.?, "n", 1, &head));
    try t.expectEqual(@as(u64, 5), head);
    var dst_log: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(handle.?, "n", 1, 1, 5, &dst_log));
    defer rural_grove_buf_free(dst_log);
    try t.expect(src_log.len > 0);
    try t.expectEqualSlices(u8, src_log.ptr.?[0..src_log.len], dst_log.ptr.?[0..dst_log.len]);
    var found: i32 = 0;
    var value: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(handle.?, "key", 3, &found, &value));
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqualSlices(u8, &hashes[2], &value);
}

test "C ABI open close cycles leak no descriptors" {
    const t = std.testing;
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const Fds = struct {
        fn count() !usize {
            var dir = try std.Io.Dir.cwd().openDir(t.io, "/proc/self/fd", .{ .iterate = true });
            defer dir.close(t.io);
            var it = dir.iterate();
            var n: usize = 0;
            while (try it.next(t.io)) |_| {
                n += 1;
                if (n > 100_000) return error.TestUnexpectedResult;
            }
            return n;
        }
        fn cycle(path: []const u8, i: usize) !void {
            var handle: ?*Engine = null;
            try t.expectEqual(@as(i32, 0), rural_grove_open(path.ptr, path.len, &handle));
            defer rural_grove_close(handle);
            var body_buf: [32]u8 = undefined;
            const body = try (if (grove_v1) std.fmt.bufPrint(&body_buf, "{{\"b\":{d}}}", .{i}) else std.fmt.bufPrint(&body_buf, "b{d}", .{i}));
            var receipt: Buf = .{};
            try t.expectEqual(@as(i32, 0), rural_grove_log_append(handle.?, "n", 1, "k", 1, "2026-10-30T00:00:00Z", 20, body.ptr, body.len, &receipt));
            rural_grove_buf_free(receipt);
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path_buf);
    const path = path_buf[0..len];
    try Fds.cycle(path, 0);
    const before = try Fds.count();
    for (0..200) |i| try Fds.cycle(path, i + 1);
    const after = try Fds.count();
    try t.expectEqual(before, after);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(path.ptr, path.len, &handle));
    defer rural_grove_close(handle);
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(handle.?, "n", 1, &head));
    try t.expectEqual(@as(u64, 201), head);
}

test "C ABI concurrent calls on one engine lose nothing" {
    const t = std.testing;
    const thread_count = 4;
    const rounds = 50;
    const Worker = struct {
        const names = [thread_count][]const u8{ "t0", "t1", "t2", "t3" };
        const at = "2026-10-30T00:00:00Z";
        fn append(e: *Engine, node: []const u8, body: []const u8) bool {
            var receipt: Buf = .{};
            const rc = rural_grove_log_append(e, node.ptr, node.len, "k", 1, at.ptr, at.len, body.ptr, body.len, &receipt);
            rural_grove_buf_free(receipt);
            return rc == 0;
        }
        fn increment(e: *Engine) bool {
            for (0..1000) |_| {
                var found: i32 = 0;
                var seen: [34]u8 = undefined;
                if (rural_grove_get_key(e, "counter", 7, &found, &seen) != 0) return false;
                const counter: u64 = if (found == 1) std.mem.readInt(u64, seen[0..8], .little) else 0;
                var next: [34]u8 = @splat(0);
                std.mem.writeInt(u64, next[0..8], counter + 1, .little);
                var has_current: i32 = 0;
                var current: [34]u8 = undefined;
                const rc = rural_grove_cas(e, "counter", 7, if (found == 1) &seen else null, &next, &has_current, &current);
                if (rc == 0) return true;
                if (rc != 6) return false;
            }
            return false;
        }
        fn run(e: *Engine, id: usize, errors: *std.atomic.Value(u32)) void {
            for (0..rounds) |round| {
                var body_buf: [32]u8 = undefined;
                const body = (if (grove_v1) std.fmt.bufPrint(&body_buf, "{{\"b\":{d}}}", .{round}) else std.fmt.bufPrint(&body_buf, "b{d}", .{round})) catch {
                    _ = errors.fetchAdd(1, .monotonic);
                    return;
                };
                if (!append(e, names[id], body)) _ = errors.fetchAdd(1, .monotonic);
                if (!append(e, "shared", body)) _ = errors.fetchAdd(1, .monotonic);
                if (!increment(e)) _ = errors.fetchAdd(1, .monotonic);
            }
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path_buf);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(path_buf[0..len].ptr, len, &handle));
    defer rural_grove_close(handle);
    const e = handle.?;
    var errors = std.atomic.Value(u32).init(0);
    var threads: [thread_count]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (threads[0..spawned]) |thread| thread.join();
    for (0..thread_count) |id| {
        threads[id] = try std.Thread.spawn(.{}, Worker.run, .{ e, id, &errors });
        spawned += 1;
    }
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try t.expectEqual(@as(u32, 0), errors.load(.monotonic));
    for (Worker.names) |name| {
        var head: u64 = 0;
        try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, name.ptr, name.len, &head));
        try t.expectEqual(@as(u64, rounds), head);
    }
    var shared_head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "shared", 6, &shared_head));
    try t.expectEqual(@as(u64, thread_count * rounds), shared_head);
    var found: i32 = 0;
    var value: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(e, "counter", 7, &found, &value));
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqual(@as(u64, thread_count * rounds), std.mem.readInt(u64, value[0..8], .little));
}

test "C ABI mutation admission failures clear outputs without writing storage" {
    const t = std.testing;
    const Check = struct {
        fn refused(e: *Engine, expected: i32) !void {
            var sentinel: [34]u8 = @splat(0xa5);
            var record: Buf = .{ .ptr = &sentinel, .len = sentinel.len };
            try t.expectEqual(expected, rural_grove_log_append(e, "local", 5, "k", 1, "2026-11-07T00:00:00Z", 20, "{}", 2, &record));
            try t.expect(record.ptr == null);
            try t.expectEqual(@as(usize, 0), record.len);

            var head: u64 = 99;
            try t.expectEqual(expected, rural_grove_log_import(e, "local", 5, null, 0, &head));
            try t.expectEqual(@as(u64, 0), head);

            const value = arena.sha256Multihash("refused-value");
            var has: i32 = 99;
            var current: [34]u8 = @splat(0xa5);
            try t.expectEqual(expected, rural_grove_cas(e, "k", 1, null, &value, &has, &current));
            try t.expectEqual(@as(i32, 0), has);
            try t.expectEqual(@as([34]u8, @splat(0)), current);

            const ops = [_]CasOp{.{ .key = "k", .key_len = 1, .has_expected = 0, .expected = @splat(0), .has_new = 1, .new = value }};
            var index: u64 = 99;
            has = 99;
            current = @splat(0xa5);
            try t.expectEqual(expected, rural_grove_cas_all(e, &ops, ops.len, &index, &has, &current));
            try t.expectEqual(@as(u64, 0), index);
            try t.expectEqual(@as(i32, 0), has);
            try t.expectEqual(@as([34]u8, @splat(0)), current);
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), if (grove_v1) rural_grove_open_v1(&path, len, "local", 5, &handle) else rural_grove_open(&path, len, &handle));
    defer rural_grove_close(handle);
    const e = handle.?;

    if (grove_v1) {
        e.durable.?.base.poisoned = true;
        try Check.refused(e, 12);
        try t.expectEqual(@as(u64, 1), e.generation);
        e.durable.?.base.poisoned = false;
    }
    e.generation = std.math.maxInt(u64);
    try Check.refused(e, 8);
    try t.expectEqual(std.math.maxInt(u64), e.generation);
    e.generation = 1;
    var head: u64 = 99;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "local", 5, &head));
    try t.expectEqual(@as(u64, 0), head);
    var found: i32 = 99;
    var value: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(e, "k", 1, &found, &value));
    try t.expectEqual(@as(i32, 0), found);
}

test "C ABI CAS tolerates expected and current aliasing" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path_buf);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path_buf, len, &handle));
    defer rural_grove_close(handle);
    const e = handle.?;
    const a = arena.sha256Multihash("alias-a");
    const b = arena.sha256Multihash("alias-b");
    const c = arena.sha256Multihash("alias-c");
    const wrong = arena.sha256Multihash("alias-wrong");
    var has: i32 = 9;
    var out: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(e, "k", 1, null, &a, &has, &out));
    try t.expectEqual(@as(i32, 0), has);

    // expected aliases current: the correct value must be compared, not zeros.
    var buf = a;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(e, "k", 1, &buf, &b, &has, &buf));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(e, "k", 1, &has, &out));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(b, out);

    // expected aliases current and is wrong: mismatch reports the stored value.
    buf = wrong;
    has = 9;
    try t.expectEqual(@as(i32, 6), rural_grove_cas(e, "k", 1, &buf, &c, &has, &buf));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(b, buf);

    // new aliases current: the intended value must be swapped in, not zeros.
    buf = c;
    has = 9;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(e, "k", 1, &b, &buf, &has, &buf));
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(e, "k", 1, &has, &out));
    try t.expectEqual(@as(i32, 1), has);
    try t.expectEqual(c, out);

    // key aliases the output of get_key (34-byte key); reading must precede writing.
    var key_out: [34]u8 = @splat('q');
    var key_found: i32 = 9;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(e, &key_out, 34, null, &a, &has, &out));
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(e, &key_out, 34, &key_found, &key_out));
    try t.expectEqual(@as(i32, 1), key_found);
    try t.expectEqual(a, key_out);
}

comptime {
    // C client's assertions use the same frozen LP64 layout on both targets.
    std.debug.assert(@sizeOf(Buf) == 16 and @alignOf(Buf) == 8);
    std.debug.assert(@offsetOf(Buf, "ptr") == 0 and @offsetOf(Buf, "len") == 8);
    std.debug.assert(@sizeOf(CasOp) == 96 and @alignOf(CasOp) == 8);
    std.debug.assert(@offsetOf(CasOp, "key") == 0 and @offsetOf(CasOp, "key_len") == 8);
    std.debug.assert(@offsetOf(CasOp, "has_expected") == 16 and @offsetOf(CasOp, "expected") == 20);
    std.debug.assert(@offsetOf(CasOp, "has_new") == 56 and @offsetOf(CasOp, "new") == 60);
}

test "C ABI 1.4 recovers a torn tail, settles and scans its exact proof" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_append(handle.?, "local", 5, "t", 1, "2026-11-06T00:00:00Z", 20, "{}", 2, &buf));
    rural_grove_buf_free(buf);
    rural_grove_close(handle);
    handle = null;
    const tail = try tmp.dir.openFile(t.io, "log/local/seg-000001.log", .{ .mode = .read_write });
    try tail.writePositionalAll(t.io, "torn", (try tail.stat(t.io)).size);
    try tail.sync(t.io);
    tail.close(t.io);
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    defer rural_grove_close(handle);
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(handle.?, "local", 5, &head));
    try t.expectEqual(@as(u64, 2), head);
    var gen: u64 = 0;
    var more: i32 = 9;
    try t.expectEqual(@as(i32, 0), rural_grove_scan(handle.?, 4, null, 0, 1, &gen, &buf, &more));
    defer rural_grove_buf_free(buf);
    const rows = try Scan.decodeRows(t.allocator, .recovery, buf.ptr.?[0..buf.len]);
    defer rows.deinit(t.allocator);
    try t.expectEqual(@as(usize, 1), rows.items.len);
    try t.expectEqual(@as(u64, 2), std.mem.readInt(u64, rows.items[0].key[0..8], .big));
    const proof = try format.decodeRecoveryProof(t.allocator, rows.items[0].value);
    defer proof.deinit(t.allocator);
    const committed = try handle.?.durable.?.read(t.allocator, "local", 2, 1);
    defer receipt_log.freeReceipts(t.allocator, committed);
    try t.expectEqualStrings("torn_tail", committed[0].kind);
    const text = try receipt_log.v1.receiptText(t.allocator, "local", committed[0]);
    defer t.allocator.free(text);
    try t.expectEqualStrings(text, proof.receipt);
    try t.expectEqual(@as(i32, 0), more);
    // A second admission neither duplicates the audit nor loses the proof.
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(handle.?, "local", 5, &head));
    try t.expectEqual(@as(u64, 2), head);
}

test "C ABI 1.4 clean reopen is bounded and historic corruption refuses on read" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    defer rural_grove_close(handle);
    handle.?.durable.?.config.checkpoint_receipts = 2;
    var buf: Buf = .{};
    for (0..4) |_| {
        try t.expectEqual(@as(i32, 0), rural_grove_log_append(handle.?, "local", 5, "t", 1, "2026-11-06T00:00:00Z", 20, "{}", 2, &buf));
        rural_grove_buf_free(buf);
    }
    try t.expectEqual(@as(i32, 0), rural_grove_checkpoint(handle.?));
    rural_grove_close(handle);
    handle = null;
    const file = try tmp.dir.openFile(t.io, "log/local/seg-000001.log", .{ .mode = .read_write });
    try file.writePositionalAll(t.io, "bad", 0);
    try file.sync(t.io);
    file.close(t.io);
    // Published index + an empty suffix admit without scanning old frames.
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, len, &handle));
    try t.expect(handle.?.durable.?.counters.frame_reads <= format.suffix_receipts);
    try t.expectEqual(@as(i32, 10), rural_grove_log_read(handle.?, "local", 5, 1, 1, &buf));
    try t.expectEqual(null, buf.ptr);
    try t.expectEqual(@as(usize, 0), buf.len);
}

test "C ABI 1.4 bootstrap cuts retry through both open entries" {
    if (!grove_v1) return;
    const t = std.testing;
    // Each cut is after a creation/publication/sync, while holding LOCK.
    for (0..12) |cut| {
        for ([_]bool{ false, true }) |compat| {
            var tmp = t.tmpDir(.{ .iterate = true });
            defer tmp.cleanup();
            try tmp.dir.createDir(t.io, ".embedder", .default_dir);
            try bootstrapWrite(t.io, tmp.dir, ".embedder/arbitrary", "not a storage envelope");
            var e: Engine = undefined;
            e.threaded = Io.Threaded.init(gpa, .{});
            e.root = tmp.dir;
            const lock = try storeLock(e.root, e.threaded.io(), true);
            var cuts: Bootstrap = .{ .cut = cut };
            try t.expectError(error.BootstrapInterrupted, initialize(&e, "local", &cuts));
            var path: [4096]u8 = undefined;
            const len = try tmp.dir.realPath(t.io, &path);
            var handle: ?*Engine = null;
            // Both entry points must refuse as busy even before FORMAT exists.
            try t.expectEqual(@as(i32, 8), rural_grove_open(&path, len, &handle));
            try t.expect(handle == null);
            try t.expectEqual(@as(i32, 8), rural_grove_open_v1(&path, len, "local", 5, &handle));
            try t.expect(handle == null);
            releaseLock(lock, e.threaded.io());
            e.threaded.deinit();
            const rc = if (compat) rural_grove_open(&path, len, &handle) else rural_grove_open_v1(&path, len, "local", 5, &handle);
            try t.expectEqual(@as(i32, 0), rc);
            rural_grove_close(handle);
            var report: Buf = .{};
            try t.expectEqual(@as(i32, 0), rural_grove_fsck(&path, len, 0, &report));
            rural_grove_buf_free(report);
        }
    }
}

// H-01 (spec/README.md; TLA+ RuralCommitCrash.cfg OpensWithoutRepair).
// (a) Every creation cut before FORMAT exists: fsck names the pending creation precisely (an
//     unacknowledged FORMAT.next that open_v1 completes), not an "unmarked/legacy store".
// (b) The trinity repro image: a created and opened store whose FORMAT rename was lost while later
//     open steps persisted (READERS, NOTIFY, the empty-tree arena blob; reachable when the root
//     fsync after the rename lied, H-02 class). Nothing was acknowledged (log/local holds only the
//     generation-1 slot); open_v1 must complete the creation instead of CORRUPT forever.
test "C ABI H-01 interrupted store creation opens and fsck names it precisely" {
    if (!grove_v1) return;
    const t = std.testing;
    for (0..12) |cut| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var e: Engine = undefined;
        e.threaded = Io.Threaded.init(gpa, .{});
        e.root = tmp.dir;
        const lock = try storeLock(e.root, e.threaded.io(), true);
        var cuts: Bootstrap = .{ .cut = cut };
        try t.expectError(error.BootstrapInterrupted, initialize(&e, "local", &cuts));
        releaseLock(lock, e.threaded.io());
        e.threaded.deinit();
        if (try exists(tmp.dir, t.io, "FORMAT")) continue;
        var path: [4096]u8 = undefined;
        const len = try tmp.dir.realPath(t.io, &path);
        var report: Buf = .{};
        try t.expectEqual(@as(i32, 10), rural_grove_fsck(&path, len, 0, &report));
        defer rural_grove_buf_free(report);
        const text = report.ptr.?[0..report.len];
        try t.expect(std.mem.indexOf(u8, text, "\"verdict\":\"unacknowledged\"") != null);
        try t.expect(std.mem.indexOf(u8, text, "interrupted creation") != null);
    }
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    rural_grove_close(handle);
    handle = null;
    try tmp.dir.rename("FORMAT", tmp.dir, "FORMAT.next", t.io);
    var report: Buf = .{};
    try t.expectEqual(@as(i32, 10), rural_grove_fsck(&path, len, 0, &report));
    try t.expect(std.mem.indexOf(u8, report.ptr.?[0..report.len], "interrupted creation") != null);
    rural_grove_buf_free(report);
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    rural_grove_close(handle);
    handle = null;
    try t.expect(!try exists(tmp.dir, t.io, "FORMAT.next"));
    report = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_fsck(&path, len, 0, &report));
    rural_grove_buf_free(report);
    // Acknowledged data beside FORMAT.next is never adopted as a fresh creation.
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    var receipt: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_append(handle.?, "local", 5, "k", 1, "2026-12-03T00:00:00Z", 20, "{\"b\":1}", 7, &receipt));
    rural_grove_buf_free(receipt);
    rural_grove_close(handle);
    handle = null;
    try tmp.dir.rename("FORMAT", tmp.dir, "FORMAT.next", t.io);
    try t.expectEqual(@as(i32, 10), rural_grove_open_v1(&path, len, "local", 5, &handle));
    try t.expect(handle == null);
    // fsck runs open's own bootstrap-shape check. A receipt beside
    // FORMAT.next is acknowledged data: corruption, never "nothing acknowledged; open completes it".
    report = .{};
    // rc 10 covers both corrupt and unacknowledged (maintenance.checkExit); the verdict tells them apart.
    try t.expectEqual(@as(i32, 10), rural_grove_fsck(&path, len, 0, &report));
    const text = report.ptr.?[0..report.len];
    try t.expect(std.mem.indexOf(u8, text, "\"verdict\":\"corrupt\"") != null);
    try t.expect(std.mem.indexOf(u8, text, "acknowledged data beside FORMAT.next") != null);
    try t.expect(std.mem.indexOf(u8, text, "nothing acknowledged") == null);
    try t.expect(std.mem.indexOf(u8, text, "\"verdict\":\"unacknowledged\"") == null);
    rural_grove_buf_free(report);
}

// H-03 follow-up: the open path really refuses a sub-slot logical block (not only
// the pure slotFitsSector function). The statx DIOALIGN value is stood in by a test seam.
test "C ABI H-03 open refuses a logical block smaller than a COMMIT slot" {
    if (!grove_v1) return;
    const t = std.testing;
    const commit = @import("storage/grove_commit.zig");
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    rural_grove_close(handle);
    handle = null;
    defer commit.slot_sector_test_logical = null;
    commit.slot_sector_test_logical = 128;
    try t.expectEqual(@as(i32, 8), rural_grove_open_v1(&path, len, "local", 5, &handle));
    try t.expect(handle == null);
    commit.slot_sector_test_logical = 512;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    rural_grove_close(handle);
}

fn testFenceAvailable(root: Io.Dir) !bool {
    const io = std.testing.io;
    const probe = try root.openFile(io, "LOCK", .{ .mode = .read_write, .follow_symlinks = false });
    defer probe.close(io);
    return probe.tryLock(io, .exclusive);
}

const BootstrapFenceCut = struct {
    threadlocal var armed: ?*BootstrapFenceCut = null;
    duplicate: ?Io.File = null,

    fn afterHeadsSync(e: *Engine) !void {
        const cut = armed orelse return;
        // Check contention first so the later relock proves a transition.
        if (try testFenceAvailable(e.root)) return error.ExpectedHeldFence;
        var file = e.lock;
        file.handle = std.c.dup(e.lock.handle);
        if (file.handle < 0) return error.DupFailed;
        cut.duplicate = file;
        return error.BootstrapInterrupted;
    }
};

test "C ABI both opens release the fence on interrupted bootstrap" {
    if (!grove_v1) return;
    const t = std.testing;
    for ([_]bool{ false, true }) |pending| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.createDirPathOpen(t.io, "root\n\x1b\"", .{});
        defer root.close(t.io);
        if (pending) {
            try bootstrapWrite(t.io, root, "LOCK", "");
            const marker = try format.encodeFormat(gpa, .{ .store_id = @splat(1), .node = "local" });
            defer gpa.free(marker);
            try bootstrapWrite(t.io, root, "FORMAT.next", marker);
        }
        var path: [4096]u8 = undefined;
        const len = try root.realPath(t.io, &path);
        var sentinel: Engine = undefined;
        var handle: ?*Engine = &sentinel;
        var cut: BootstrapFenceCut = .{};
        defer if (cut.duplicate) |file| file.close(t.io);
        const rc = blk: {
            BootstrapFenceCut.armed = &cut;
            defer BootstrapFenceCut.armed = null;
            break :blk if (pending) rural_grove_open(&path, len, &handle) else rural_grove_open_v1(&path, len, "local", 5, &handle);
        };
        try t.expectEqual(@as(i32, 8), rc);
        try t.expect(handle == null);
        try t.expect(cut.duplicate != null);
        try t.expect(try testFenceAvailable(root));
        const retry = if (pending) rural_grove_open(&path, len, &handle) else rural_grove_open_v1(&path, len, "local", 5, &handle);
        try t.expectEqual(@as(i32, 0), retry);
        defer rural_grove_close(handle);
        try t.expect(handle.?.durable != null);
    }
}

test "C ABI 1.4 torn bootstrap writes retry and unknown bytes refuse" {
    if (!grove_v1) return;
    const t = std.testing;
    for (0..5) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var path: [4096]u8 = undefined;
        const len = try tmp.dir.realPath(t.io, &path);
        if (case == 0) {
            // A real interrupted bootstrap has already acquired its fence.
            try bootstrapWrite(t.io, tmp.dir, "LOCK", "");
            try bootstrapWrite(t.io, tmp.dir, "FORMAT.next", "torn");
        } else {
            var e: Engine = undefined;
            e.threaded = Io.Threaded.init(gpa, .{});
            e.root = tmp.dir;
            const lock = try storeLock(e.root, e.threaded.io(), true);
            var cuts: Bootstrap = .{ .cut = 6 };
            try t.expectError(error.BootstrapInterrupted, initialize(&e, "local", &cuts));
            releaseLock(lock, e.threaded.io());
            e.threaded.deinit();
            switch (case) {
                1 => try bootstrapWrite(t.io, tmp.dir, "log/heads.bin", "torn"),
                2 => try bootstrapWrite(t.io, tmp.dir, "log/local/COMMIT.A", "torn"),
                3 => try bootstrapWrite(t.io, tmp.dir, "log/local/seg-000001.log", "must retain"),
                4 => try bootstrapWrite(t.io, tmp.dir, "unknown", "must retain"),
                else => unreachable,
            }
        }
        var sentinel: Engine = undefined;
        var handle: ?*Engine = &sentinel;
        try t.expectEqual(@as(i32, if (case < 3) 0 else 10), rural_grove_open_v1(&path, len, "local", 5, &handle));
        if (case < 3) {
            rural_grove_close(handle);
        } else {
            try t.expect(handle == null);
            try t.expect(try testFenceAvailable(tmp.dir));
        }
    }
}

test "C ABI 1.4 embedder roots wrong identity and unmarked legacy codes" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try bootstrapWrite(t.io, tmp.dir, "LOCK", "");
    try tmp.dir.createDir(t.io, ".embedder", .default_dir);
    try bootstrapWrite(t.io, tmp.dir, ".embedder/metadata", "embedder-owned");
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 11), rural_grove_open_v1(&path, len, "other", 5, &handle));
    try t.expect(handle == null);
    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_fsck(&path, len, 0, &report));
    rural_grove_buf_free(report);
    try t.expectEqual(@as(i32, 11), code(error.WrongLocalNode));
    try t.expectEqual(@as(i32, 10), code(error.IdentityMismatch));
    var legacy = t.tmpDir(.{});
    defer legacy.cleanup();
    const legacy_len = try legacy.dir.realPath(t.io, &path);
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, legacy_len, &handle));
    rural_grove_close(handle);
    handle = null;
    try t.expectEqual(@as(i32, 10), rural_grove_open_v1(&path, legacy_len, "local", 5, &handle));
    try t.expect(handle == null);
    try t.expectEqual(@as(i32, 0), rural_grove_open(&path, legacy_len, &handle));
    rural_grove_close(handle);
}

test "C ABI 1.4 opaque embedder init fsck and unknown root admission" {
    if (!grove_v1) return;
    const t = std.testing;
    for (0..4) |case| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        switch (case) {
            0 => {
                try tmp.dir.createDir(t.io, ".embedder", .default_dir);
                try bootstrapWrite(t.io, tmp.dir, ".embedder/untrusted", "opaque");
                try tmp.dir.symLink(t.io, "/missing", ".embedder/link", .{});
            },
            1 => try bootstrapWrite(t.io, tmp.dir, "unknown-root", "retain"),
            2 => try bootstrapWrite(t.io, tmp.dir, ".embedder", "not a directory"),
            3 => try tmp.dir.symLink(t.io, "/missing", ".embedder", .{}),
            else => unreachable,
        }
        var path: [4096]u8 = undefined;
        const len = try tmp.dir.realPath(t.io, &path);
        var handle: ?*Engine = null;
        try t.expectEqual(@as(i32, if (case == 0) 0 else 10), rural_grove_open_v1(&path, len, "local", 5, &handle));
        rural_grove_close(handle);
        if (case != 0) {
            try t.expect(handle == null);
            continue;
        }
        var report: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_fsck(&path, len, 0, &report));
        defer rural_grove_buf_free(report);
        const json = report.ptr.?[0..report.len];
        try t.expect(std.mem.indexOf(u8, json, "embedder namespace: present, opaque") != null);
        try t.expect(std.mem.indexOf(u8, json, "\"clean\":true") != null);
        try t.expect(std.mem.indexOf(u8, json, "\"complete\":true") != null);
    }
}

test "C ABI v1 redaction refusal classes match reference targets" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    defer rural_grove_close(handle);
    var plain: [34]u8 = undefined;
    var ordinary: [34]u8 = undefined;
    var cipher: [34]u8 = undefined;
    var other: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "plain", 5, &plain));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "ordinary", 8, &ordinary));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_sealed(handle.?, "cipher", 6, "key", 3, 8, &cipher));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_sealed(handle.?, "other", 5, "key", 3, 8, &other));
    const absent = arena.blake3Multihash("absent");
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &absent, &cipher));
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &absent, &absent));
    try t.expectEqual(@as(i32, 1), rural_grove_arena_redact(handle.?, &plain, &absent));
    try t.expectEqual(@as(i32, 2), rural_grove_arena_redact(handle.?, &plain, &plain));
    try t.expectEqual(@as(i32, 2), rural_grove_arena_redact(handle.?, &plain, &ordinary));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &cipher, &other));
    try t.expectEqual(@as(i32, 9), rural_grove_arena_redact(handle.?, &plain, &cipher));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(handle.?, &plain, 1, 0, 0, &buf));
    defer rural_grove_buf_free(buf);
    try t.expectEqualStrings("plain", buf.ptr.?[0..buf.len]);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &plain, &other));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_redact(handle.?, &plain, &other));
    try t.expectEqual(@as(i32, 2), rural_grove_arena_redact(handle.?, &plain, &cipher));
    try t.expectEqual(@as(i32, 2), rural_grove_arena_redact(handle.?, &plain, &plain));
}

test "C ABI 1.5 substrate tier validates paths with and without a probe" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(t.io, "file", .{});
    file.close(t.io);
    var root_buf: [4096]u8 = undefined;
    const root_len = try tmp.dir.realPath(t.io, &root_buf);
    const root = root_buf[0..root_len];
    var missing_buf: [4096]u8 = undefined;
    var file_buf: [4096]u8 = undefined;
    const missing_path = try std.fmt.bufPrint(&missing_buf, "{s}" ++ std.fs.path.sep_str ++ "missing", .{root});
    const file_path = try std.fmt.bufPrint(&file_buf, "{s}" ++ std.fs.path.sep_str ++ "file", .{root});
    const long_path: [4097]u8 = @splat('a');
    const cases = [_]struct { path: ?[]const u8, status: i32 }{
        .{ .path = root, .status = 0 },
        .{ .path = missing_path, .status = 1 },
        .{ .path = file_path, .status = 3 },
        .{ .path = null, .status = 3 },
        .{ .path = "a\x00b", .status = 3 },
        .{ .path = &long_path, .status = 3 },
    };
    inline for (.{ true, false }) |native| {
        for (cases) |case| {
            const path = case.path orelse "";
            const ptr = if (case.path == null) null else path.ptr;
            var tier: i32 = -1;
            const status = if (native) rural_grove_substrate_tier(ptr, path.len, &tier) else substrateTier(false, ptr, path.len, &tier);
            try t.expectEqual(case.status, status);
            if (native and substrate_tier_probe_supported and status == 0) {
                try t.expect(tier == tier_cold or tier == tier_hot);
            } else {
                try t.expectEqual(tier_unknown, tier);
            }
        }
    }
}

test "C ABI 1.6 open report and stats: clean open, exact call counters, torn tail detail" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    var rec: Buf = .{};
    for (0..3) |_| {
        try t.expectEqual(@as(i32, 0), rural_grove_log_append(handle.?, "local", 5, "t", 1, "2026-11-06T00:00:00Z", 20, "{}", 2, &rec));
        rural_grove_buf_free(rec);
    }
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "x", 1, &hash));
    // OR-3: clean open reports empty lists and zeros; OR-2: identical bytes.
    var a: Buf = .{};
    var b: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_open_report(handle.?, &a));
    try t.expectEqual(@as(i32, 0), rural_grove_open_report(handle.?, &b));
    try t.expectEqualStrings(a.ptr.?[0..a.len], b.ptr.?[0..b.len]);
    try t.expect(std.mem.indexOf(u8, a.ptr.?[0..a.len], "\"repaired_tails\":[]") != null);
    rural_grove_buf_free(a);
    rural_grove_buf_free(b);
    // SC-3/exactness of call counters; stats does not count itself.
    var s1: Buf = .{};
    var s2: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_stats(handle.?, 1, &s1));
    try t.expectEqual(@as(i32, 0), rural_grove_stats(handle.?, 1, &s2));
    try t.expectEqualStrings(s1.ptr.?[0..s1.len], s2.ptr.?[0..s2.len]);
    try t.expect(std.mem.indexOf(u8, s1.ptr.?[0..s1.len], "\"arena_put\":1") != null);
    try t.expect(std.mem.indexOf(u8, s1.ptr.?[0..s1.len], "\"log_append\":3") != null);
    try t.expect(std.mem.indexOf(u8, s1.ptr.?[0..s1.len], "\"space\":{") != null);
    {
        // Byte/sync counters are exact against the file sizes: 3 appends + 1 arena put wrote bytes.
        var pj = try std.json.parseFromSlice(std.json.Value, t.allocator, s1.ptr.?[0..s1.len], .{});
        defer pj.deinit();
        const so = pj.value.object.get("since_open").?.object;
        const bw = so.get("bytes_written").?.object;
        try t.expect(bw.get("log").?.integer > 0);
        try t.expect(bw.get("arena").?.integer > 0);
        try t.expect(so.get("syncs").?.object.get("file").?.integer > 0);
        try t.expectEqual(@as(i64, 0), so.get("max_bytes_written_one_cas").?.integer);
        try t.expectEqual(@as(i64, 0), so.get("outcome_unknown").?.integer);
        // SC-2 (log class): the counted log bytes never exceed the log bytes on disk.
        const sp = pj.value.object.get("space").?.object;
        try t.expect(bw.get("log").?.integer <= sp.get("log_bytes").?.integer);
    }
    var parsed = try std.json.parseFromSlice(std.json.Value, t.allocator, s1.ptr.?[0..s1.len], .{});
    parsed.deinit();
    rural_grove_buf_free(s1);
    rural_grove_buf_free(s2);
    var s0: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_stats(handle.?, 0, &s0));
    try t.expect(std.mem.indexOf(u8, s0.ptr.?[0..s0.len], "\"space\"") == null);
    rural_grove_buf_free(s0);
    try t.expectEqual(@as(i32, 3), rural_grove_stats(handle.?, 2, &s0));
    rural_grove_close(handle);
    handle = null;
    // Torn tail: a dead writer left 5 unacknowledged bytes after the last frame.
    const seg = "log/local/seg-000001.log";
    const before = (try tmp.dir.statFile(t.io, seg, .{})).size;
    {
        const f = try tmp.dir.openFile(t.io, seg, .{ .mode = .read_write });
        defer f.close(t.io);
        try f.writePositionalAll(t.io, "\x01\x02\x03\x04\x05", before);
    }
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    defer rural_grove_close(handle);
    var seq: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(handle.?, "local", 5, &seq));
    try t.expectEqual(@as(u64, 4), seq); // 3 appends + the kernel torn_tail audit receipt
    var rep: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_open_report(handle.?, &rep));
    defer rural_grove_buf_free(rep);
    const text = rep.ptr.?[0..rep.len];
    try t.expect(std.mem.indexOf(u8, text, "\"dropped_bytes\":5,\"last_seq\":3,\"node\":\"local\",\"segment\":1") != null);
    var st: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_stats(handle.?, 0, &st));
    defer rural_grove_buf_free(st);
    try t.expect(std.mem.indexOf(u8, st.ptr.?[0..st.len], "\"repaired_tails\":1") != null);
}

test "C ABI 1.5 barrier and sync mode keep HARD semantics and refuse SOFT" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    try t.expectEqual(@as(i32, 0), rural_grove_barrier(handle.?));
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(handle.?, "barrier", 7, &hash));
    try t.expectEqual(@as(i32, 0), rural_grove_sync_mode(handle.?, sync_hard));
    try t.expectEqual(@as(i32, 3), rural_grove_sync_mode(handle.?, sync_soft));
    var msg: [64]u8 = undefined;
    const n = rural_grove_last_error(handle.?, &msg, msg.len);
    try t.expectEqualStrings("SoftModeUnsupported", msg[0..n]);
    try t.expectEqual(@as(i32, 3), rural_grove_sync_mode(handle.?, 7));
    // A refused mode change leaves the handle in HARD mode and serving.
    try t.expectEqual(@as(i32, 0), rural_grove_barrier(handle.?));
    var present: i32 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_has(handle.?, &hash, &present));
    try t.expectEqual(@as(i32, 1), present);
    rural_grove_close(handle);
    handle = null;
    // The acknowledged blob survives reopen after the barrier.
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, &handle));
    defer rural_grove_close(handle);
    present = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_has(handle.?, &hash, &present));
    try t.expectEqual(@as(i32, 1), present);
}

// Native-only qualification. The writer uses the actual format-2 engine and
// Arena's syscall fault seam. No concurrent C read call bypasses ABI 1.5.
test "readview retained root completes before real writer sync is released" {
    if (!grove_v1) return;
    const t = std.testing;
    const Gate = struct {
        io: Io,
        entered: Io.Event = .unset,
        release_sync: Io.Event = .unset,
        done: Io.Event = .unset,
        e: *Engine,
        fork: u64,
        root: [34]u8 = undefined,
        status: i32 = -1,
        fn visit(ctx: *const anyopaque, point: @import("storage/grove_fault_io.zig").Point, ordinal: u64) @import("storage/grove_fault_io.zig").Action {
            const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
            if (point == .file_sync and ordinal == 1) {
                self.entered.set(self.io);
                self.release_sync.waitUncancelable(self.io);
            }
            return .proceed;
        }
        fn write(self: *@This()) void {
            self.status = rural_grove_map_seal(self.e, self.fork, &self.root);
            self.done.set(self.io);
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const n = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, n, "local", 5, &handle));
    defer rural_grove_close(handle);
    const e = handle.?;
    try t.expect(e.durable != null);
    const uuid = e.arena.options.store_id.?;
    var scratch: [16384]u8 = undefined;
    var old_leaf = [_]u8{0} ** 48;
    old_leaf[1..35].* = arena.blake3Multihash("old payload");
    std.mem.writeInt(u32, old_leaf[35..39], 0o100644, .little);
    var initial_fork: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_map_fork(e, &e.empty_tree, &initial_fork));
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(e, initial_fork, "old", 3, &old_leaf));
    var initial_root: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_map_seal(e, initial_fork, &initial_root));
    var old = try retainReadView(e, uuid, initial_root, &scratch);
    defer old.release();
    var fork: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_map_fork(e, &initial_root, &fork));
    var leaf = old_leaf;
    leaf[1..35].* = arena.blake3Multihash("new payload");
    try t.expectEqual(@as(i32, 0), rural_grove_map_set(e, fork, "new", 3, &leaf));
    var gate = Gate{ .io = e.threaded.io(), .e = e, .fork = fork };
    e.arena.fault = .{ .context = &gate, .callback = Gate.visit };
    defer e.arena.fault = .{};
    const writer = try std.Thread.spawn(.{}, Gate.write, .{&gate});
    // Cleanup can always release the writer after an assertion failure. A
    // process supervisor bounds a deadlock; timeout is never a passing oracle.
    var joined = false;
    defer if (!joined) {
        gate.release_sync.set(gate.io);
        writer.join();
    };
    gate.entered.waitUncancelable(gate.io);
    try t.expect(!e.mutex.tryLock()); // the actual writer owns the ABI mutex
    var during = try retainReadView(e, uuid, old.hash, &scratch);
    defer during.release();
    try t.expectEqual(@as(u64, 1), try during.len(&scratch));
    try t.expectEqual(old_leaf, (try during.get(&scratch, "old")).?);
    try t.expectEqual(null, try during.get(&scratch, "new"));
    try t.expectEqual(null, try old.get(&scratch, "new"));
    try t.expect(!gate.done.isSet());
    try t.expect(!gate.release_sync.isSet()); // read completed before release, by construction
    gate.release_sync.set(gate.io);
    writer.join();
    joined = true;
    try t.expectEqual(@as(i32, 0), gate.status);
    var published = try retainReadView(e, uuid, gate.root, &scratch);
    defer published.release();
    try t.expectEqual(leaf, (try published.get(&scratch, "new")).?);
    try t.expectEqual(old_leaf, (try published.get(&scratch, "old")).?);
    try t.expectEqual(old_leaf, (try old.get(&scratch, "old")).?);
    try t.expectEqual(null, try old.get(&scratch, "new"));
    try t.expectEqual(null, try during.get(&scratch, "new"));
}

test "readview native lease keeps C engine and store lock alive through close" {
    if (!grove_v1) return;
    const t = std.testing;
    const Closer = struct {
        fn run(e: *Engine) void {
            rural_grove_close(e);
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const n = try tmp.dir.realPath(t.io, &path);
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, n, "local", 5, &handle));
    const e = handle.?;
    var scratch: [4096]u8 = undefined;
    var view = try retainReadView(e, e.arena.options.store_id.?, e.empty_tree, &scratch);
    var released = false;
    const closer = std.Thread.spawn(.{}, Closer.run, .{e}) catch |err| {
        view.release();
        rural_grove_close(e);
        return err;
    };
    defer closer.join();
    defer if (!released) view.release();
    const io = e.threaded.io();
    e.arena.read_gate.lockUncancelable(io);
    while (!e.arena.read_closing) e.arena.read_drained.waitUncancelable(io, &e.arena.read_gate);
    e.arena.read_gate.unlock(io);
    try t.expectEqual(@as(u64, 0), try view.len(&scratch));
    try t.expectError(error.Closed, retainReadView(e, e.arena.options.store_id.?, view.hash, &scratch));
    var other: ?*Engine = null;
    try t.expectEqual(@as(i32, 8), rural_grove_open_v1(&path, n, "local", 5, &other));
    try t.expectEqual(null, other);
    view.release();
    released = true;
}

// ---- ABI 1.7 RS-07 ---- streaming blob put.
const max_open_streams = 8;
const PutStream = struct {
    engine: *Engine,
    token: if (store_client) u64 else void = if (store_client) 0 else {},
    stream: arena.Arena.Stream,
    slot: usize,
};
/// True if an open stream of `e` owns the temporary file `name` (RS-05 class 4
/// must not collect it). The caller holds the engine mutex.
pub fn tempOwnedByOpenStream(e: *Engine, name: []const u8) bool {
    if (store_client and e.remote != null) return false;
    for (e.put_streams) |slot| {
        const p = slot orelse continue;
        if (p.stream.file != null and std.mem.eql(u8, &p.stream.temp, name)) return true;
    }
    return false;
}
fn releaseStream(p: *PutStream) void {
    p.engine.put_streams[p.slot] = null;
    p.stream.abort();
    gpa.destroy(p);
}
fn rural_grove_arena_put_begin(e: *Engine, out: *?*PutStream) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.beginStream(e, out);
    out.* = null;
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.arena_put_begin += 1;
    e.mutate() catch |err| return e.fail(err);
    var slot: usize = 0;
    while (slot < max_open_streams and e.put_streams[slot] != null) slot += 1;
    if (slot == max_open_streams) return e.fail(error.LimitExceeded);
    const p = gpa.create(PutStream) catch |err| return e.fail(err);
    p.* = .{ .engine = e, .stream = e.arena.beginStream() catch |err| {
        gpa.destroy(p);
        return e.fail(err);
    }, .slot = slot };
    e.put_streams[slot] = p;
    out.* = p;
    return 0;
}
fn rural_grove_arena_put_chunk(p: *PutStream, ptr: ?[*]const u8, len: usize) callconv(.c) i32 {
    const e = p.engine;
    if (store_client and e.remote != null) return socket_client.chunk(p, ptr, len);
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.arena_put_chunk += 1;
    const data = bytes(ptr, len) catch |err| return e.fail(err);
    p.stream.write(data) catch |err| return e.fail(err);
    return 0;
}
fn rural_grove_arena_put_finish(p: *PutStream, out: *[34]u8) callconv(.c) i32 {
    const e = p.engine;
    if (store_client and e.remote != null) return socket_client.finish(p, out);
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.arena_put_finish += 1;
    defer releaseStream(p);
    out.* = @splat(0);
    e.mutate() catch |err| return e.fail(err);
    out.* = p.stream.finish() catch |err| {
        out.* = @splat(0);
        return e.fail(err);
    };
    reclaimRevoke(e, out.*);
    return 0;
}
fn rural_grove_arena_put_abort(p: ?*PutStream) callconv(.c) void {
    const s = p orelse return;
    const e = s.engine;
    if (store_client and e.remote != null) return socket_client.abort(s);
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.arena_put_abort += 1;
    releaseStream(s);
}

fn countTemps(dir: Io.Dir, io: Io) !usize {
    var d = try dir.openDir(io, "arena", .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(io)) |entry| {
        if (std.mem.startsWith(u8, entry.name, "tmp-")) n += 1;
    }
    return n;
}
fn openStreamStore(tmp: *std.testing.TmpDir, handle: *?*Engine) !void {
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &path);
    try std.testing.expectEqual(@as(i32, 0), rural_grove_open_v1(&path, len, "local", 5, handle));
}
fn streamAll(e: *Engine, data: []const u8, rnd: std.Random, out: *[34]u8) !i32 {
    var p: ?*PutStream = null;
    var rc = rural_grove_arena_put_begin(e, &p);
    if (rc != 0) return rc;
    var off: usize = 0;
    while (off < data.len) {
        const n = rnd.uintAtMost(usize, @min(data.len - off, 3000));
        rc = rural_grove_arena_put_chunk(p.?, data.ptr + off, n);
        if (rc != 0) {
            rural_grove_arena_put_abort(p);
            return rc;
        }
        off += n;
        if (rnd.boolean()) _ = rural_grove_arena_put_chunk(p.?, null, 0);
    }
    return rural_grove_arena_put_finish(p.?, out);
}

test "C ABI RS-07 random splits equal whole put and are idempotent both ways" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var handle: ?*Engine = null;
    try openStreamStore(&tmp, &handle);
    defer rural_grove_close(handle);
    const e = handle.?;
    var prng = std.Random.DefaultPrng.init(0x52530701);
    const rnd = prng.random();
    const sizes = [_]usize{ 0, 1, 33, 1024, 4097, 9000, 70000 };
    for (sizes, 0..) |size, round| {
        const data = try t.allocator.alloc(u8, size);
        defer t.allocator.free(data);
        rnd.bytes(data);
        if (size > 0) data[0] = @intCast(round);
        var whole: [34]u8 = undefined;
        var streamed: [34]u8 = undefined;
        if (round % 2 == 0) {
            // stream first, then whole put finds the object
            try t.expectEqual(@as(i32, 0), try streamAll(e, data, rnd, &streamed));
            try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, data.ptr, data.len, &whole));
        } else {
            try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, data.ptr, data.len, &whole));
            try t.expectEqual(@as(i32, 0), try streamAll(e, data, rnd, &streamed));
        }
        try t.expectEqualSlices(u8, &whole, &streamed);
        var again: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), try streamAll(e, data, rnd, &again));
        try t.expectEqualSlices(u8, &whole, &again);
        var buf: Buf = .{};
        try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &streamed, 1, 0, 0, &buf));
        defer rural_grove_buf_free(buf);
        try t.expectEqualSlices(u8, data, if (buf.ptr) |ptr| ptr[0..buf.len] else &.{});
    }
    try t.expectEqual(@as(usize, 0), try countTemps(tmp.dir, t.io));
}

test "C ABI RS-07 limit crossing returns CAPACITY and removes the temp file" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var handle: ?*Engine = null;
    try openStreamStore(&tmp, &handle);
    defer rural_grove_close(handle);
    const e = handle.?;
    e.arena.options.max_blob_bytes = 100;
    var p: ?*PutStream = null;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &p));
    const block = [_]u8{7} ** 60;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(p.?, &block, block.len));
    try t.expectEqual(@as(usize, 1), try countTemps(tmp.dir, t.io));
    try t.expectEqual(@as(i32, 7), rural_grove_arena_put_chunk(p.?, &block, block.len));
    try t.expectEqual(@as(usize, 0), try countTemps(tmp.dir, t.io));
    try t.expectEqual(@as(i32, 7), rural_grove_arena_put_chunk(p.?, &block, 1));
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 7), rural_grove_arena_put_finish(p.?, &hash));
    // exactly the limit is accepted
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &p));
    const full = [_]u8{9} ** 100;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(p.?, &full, full.len));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_finish(p.?, &hash));
    try t.expectEqual(@as(usize, 0), try countTemps(tmp.dir, t.io));
}

test "C ABI RS-07 abort leaves no temp file and no blob; stream cap returns CAPACITY" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var handle: ?*Engine = null;
    try openStreamStore(&tmp, &handle);
    defer rural_grove_close(handle);
    const e = handle.?;
    var p: ?*PutStream = null;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &p));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(p.?, "never published", 15));
    rural_grove_arena_put_abort(p);
    rural_grove_arena_put_abort(null);
    try t.expectEqual(@as(usize, 0), try countTemps(tmp.dir, t.io));
    const addr = arena.blake3Multihash("never published");
    var present: i32 = 1;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_has(e, &addr, &present));
    try t.expectEqual(@as(i32, 0), present);

    var held: [max_open_streams]?*PutStream = @splat(null);
    for (&held) |*slot| try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, slot));
    var extra: ?*PutStream = null;
    try t.expectEqual(@as(i32, 7), rural_grove_arena_put_begin(e, &extra));
    try t.expectEqual(null, extra);
    rural_grove_arena_put_abort(held[3]);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &extra));
    rural_grove_arena_put_abort(extra);
    for (held, 0..) |slot, i| {
        if (i != 3) rural_grove_arena_put_abort(slot);
    }
    try t.expectEqual(@as(usize, 0), try countTemps(tmp.dir, t.io));
}

test "C ABI RS-07 streams interleave with each other and with arena_put" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var handle: ?*Engine = null;
    try openStreamStore(&tmp, &handle);
    defer rural_grove_close(handle);
    const e = handle.?;
    var a: ?*PutStream = null;
    var b: ?*PutStream = null;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &a));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &b));
    try t.expect(tempOwnedByOpenStream(e, &a.?.stream.temp));
    try t.expect(!tempOwnedByOpenStream(e, "tmp-0000000000000000"));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(a.?, "alpha-", 6));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(b.?, "beta-", 5));
    var mid: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, "middle", 6, &mid));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(b.?, "two", 3));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(a.?, "one", 3));
    var ha: [34]u8 = undefined;
    var hb: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_finish(b.?, &hb));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_finish(a.?, &ha));
    try t.expectEqualSlices(u8, &arena.blake3Multihash("alpha-one"), &ha);
    try t.expectEqualSlices(u8, &arena.blake3Multihash("beta-two"), &hb);
    try t.expectEqualSlices(u8, &arena.blake3Multihash("middle"), &mid);
}

test "C ABI RS-07 close with an open stream leaves no temp file" {
    if (!grove_v1) return;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var handle: ?*Engine = null;
    try openStreamStore(&tmp, &handle);
    var p: ?*PutStream = null;
    var q: ?*PutStream = null;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(handle.?, &p));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(handle.?, &q));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(p.?, "left open", 9));
    try t.expectEqual(@as(usize, 2), try countTemps(tmp.dir, t.io));
    rural_grove_close(handle);
    try t.expectEqual(@as(usize, 0), try countTemps(tmp.dir, t.io));
}

// ---- ABI 1.7 RS-09 ---- upgrade-copy (design note RS-09).
const Upgrade = maintenance.upgrade.Codec(format);
fn upgradePath(ptr: ?[*]const u8, len: usize) ![]const u8 {
    const path = try bytes(ptr, len);
    if (path.len == 0 or path.len > 4096 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    return path;
}
fn upgradeCopy(io: Io, src_path: []const u8, dst_path: []const u8, node: ?[]const u8, flags: u32, out: *Buf) !void {
    const M = maintenance.Codec(format);
    const src = M.openStore(io, src_path) catch |err| return if (err == error.FileNotFound) error.NotFound else err;
    defer src.close(io);
    const trimmed = std.mem.trimEnd(u8, dst_path, "/");
    if (trimmed.len == 0) return error.InvalidPath;
    const parent = M.openStore(io, std.fs.path.dirname(trimmed) orelse ".") catch |err| return if (err == error.FileNotFound) error.NotFound else err;
    defer parent.close(io);
    const report = try Upgrade.copy(gpa, io, src, parent, std.fs.path.basename(trimmed), .{ .local_node = node, .plan = flags & maintenance.upgrade.flag_plan != 0 });
    const json = try report.json(gpa);
    out.* = .{ .ptr = json.ptr, .len = json.len };
}
fn rural_grove_upgrade_copy(src: ?[*]const u8, src_len: usize, dst: ?[*]const u8, dst_len: usize, local_node: ?[*]const u8, local_node_len: usize, flags: u32, out_report: *Buf) callconv(.c) i32 {
    var out_l: Buf = .{};
    defer out_report.* = out_l;
    if (flags & ~maintenance.upgrade.flag_plan != 0) return code(error.InvalidFlags);
    const src_path = upgradePath(src, src_len) catch |err| return code(err);
    const dst_path = upgradePath(dst, dst_len) catch |err| return code(err);
    var node: ?[]const u8 = null;
    if (local_node != null or local_node_len != 0) {
        const n = bytes(local_node, local_node_len) catch |err| return code(err);
        receipt_log.validateNode(n) catch |err| return code(err);
        node = n;
    }
    var threaded = Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    upgradeCopy(threaded.io(), src_path, dst_path, node, flags, &out_l) catch |err| return code(err);
    return 0;
}

// ---- ABI 1.8 ---- rebind (docs/c-interface.md). This function has only the neutral name.
const Rebind = @import("storage/grove_rebind.zig").Rebind(format);
fn rebindStore(dir: ?[*]const u8, dir_len: usize, new_local_node: ?[*]const u8, new_local_node_len: usize, flags: u32) ![]u8 {
    if (flags & ~@import("storage/grove_rebind.zig").flag_plan != 0) return error.InvalidFlags;
    const path = try upgradePath(dir, dir_len);
    const node = try bytes(new_local_node, new_local_node_len);
    try receipt_log.validateNode(node);
    var threaded = Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Never created: a missing directory is not a store.
    const root = Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return error.NotFound,
        else => return err,
    };
    defer root.close(io);
    const report = try Rebind.run(gpa, io, root, node, flags, .{});
    defer report.deinit(gpa);
    return report.json(gpa);
}
/// Offline: gives a closed copy of a store its own writer identity. Changes only the node of
/// FORMAT, keeps store_id, marks every copied log as a follower log. The report is filled only on OK.
fn rural_rebind(dir: ?[*]const u8, dir_len: usize, new_local_node: ?[*]const u8, new_local_node_len: usize, flags: u32, out_report_json: *Buf) callconv(.c) i32 {
    var out_l: Buf = .{};
    defer out_report_json.* = out_l;
    const json = rebindStore(dir, dir_len, new_local_node, new_local_node_len, flags) catch |err| return code(err);
    out_l = .{ .ptr = json.ptr, .len = json.len };
    return 0;
}

/// Path-and-content digest of a directory tree (UC-1: source bit-identical).
fn treeDigest(io: Io, dir: Io.Dir, hasher: *std.crypto.hash.Blake3) !void {
    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    var it = dir.iterate();
    while (try it.next(io)) |entry| try names.append(gpa, try gpa.dupe(u8, entry.name));
    std.mem.sort([]u8, names.items, {}, struct {
        fn lt(_: void, a: []u8, b: []u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    for (names.items) |name| {
        hasher.update(name);
        hasher.update(&.{0});
        const stat = try dir.statFile(io, name, .{ .follow_symlinks = false });
        if (stat.kind == .directory) {
            const sub = try dir.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
            defer sub.close(io);
            hasher.update("D");
            try treeDigest(io, sub, hasher);
        } else {
            const data = try dir.readFileAlloc(io, name, gpa, .unlimited);
            defer gpa.free(data);
            hasher.update("F");
            hasher.update(data);
        }
    }
}
fn digestOf(io: Io, dir: Io.Dir, name: []const u8) ![32]u8 {
    const d = try dir.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
    defer d.close(io);
    var h = std.crypto.hash.Blake3.init(.{});
    try treeDigest(io, d, &h);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}
const UpgradeFixture = struct {
    tmp: std.testing.TmpDir,
    base: [4096]u8 = undefined,
    base_len: usize = 0,
    blob: [34]u8 = undefined,

    fn path(self: *UpgradeFixture, buf: []u8, name: []const u8) []const u8 {
        return std.fmt.bufPrint(buf, "{s}/{s}", .{ self.base[0..self.base_len], name }) catch unreachable;
    }
    fn init(self: *UpgradeFixture) !void {
        const t = std.testing;
        self.tmp = t.tmpDir(.{});
        self.base_len = try self.tmp.dir.realPath(t.io, &self.base);
        try self.tmp.dir.createDir(t.io, "src", .default_dir);
        var pb: [4200]u8 = undefined;
        const src = self.path(&pb, "src");
        var handle: ?*Engine = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open_v1(src.ptr, src.len, "local", 5, &handle));
        defer rural_grove_close(handle);
        const e = handle.?;
        for (0..3) |i| {
            var buf: Buf = .{};
            const body = [_]u8{ '{', '"', 'x', '"', ':', '0' + @as(u8, @intCast(i)), '}' };
            try t.expectEqual(@as(i32, 0), rural_grove_log_append(e, "local", 5, "kind", 4, "2026-12-02T22:00:00Z", 20, &body, body.len, &buf));
            rural_grove_buf_free(buf);
        }
        try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, "upgrade-copy blob", 17, &self.blob));
        var has: i32 = 0;
        var current: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), rural_grove_cas(e, "ring", 4, null, &self.blob, &has, &current));
        try t.expectEqual(@as(i32, 0), rural_grove_checkpoint(e));
        const store = try self.tmp.dir.openDir(t.io, "src", .{});
        defer store.close(t.io);
        try store.createDirPath(t.io, ".embedder/grove");
        try store.writeFile(t.io, .{ .sub_path = ".embedder/grove/place.json", .data = "{\"place\":1}" });
    }
    fn copy(self: *UpgradeFixture, dst: []const u8, node: ?[]const u8, flags: u32, report: *Buf) i32 {
        var a: [4200]u8 = undefined;
        var b: [4200]u8 = undefined;
        const s = self.path(&a, "src");
        const d = self.path(&b, dst);
        return rural_grove_upgrade_copy(s.ptr, s.len, d.ptr, d.len, if (node) |n| n.ptr else null, if (node) |n| n.len else 0, flags, report);
    }
};

test "C ABI RS-09 upgrade-copy of a current store keeps content (UC-1..UC-5) and plan writes nothing" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: UpgradeFixture = .{ .tmp = undefined };
    try f.init();
    defer f.tmp.cleanup();
    const before = try digestOf(t.io, f.tmp.dir, "src");

    var plan: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.copy("dst", "local", 1, &plan));
    defer rural_grove_buf_free(plan);
    try t.expect(std.mem.indexOf(u8, plan.ptr.?[0..plan.len], "\"operation_status\":\"planned\"") != null);
    try t.expectError(error.FileNotFound, f.tmp.dir.statFile(t.io, "dst", .{}));

    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.copy("dst", null, 0, &report));
    defer rural_grove_buf_free(report);
    const json = report.ptr.?[0..report.len];
    try t.expect(std.mem.indexOf(u8, json, "\"operation_status\":\"copied\"") != null);
    try t.expect(std.mem.indexOf(u8, json, "\"destination_clean\":true") != null);
    try t.expect(std.mem.indexOf(u8, json, "\"source_format\":\"RGRV0002\"") != null);
    try t.expect(std.mem.indexOf(u8, json, "\"class\":\"embedder\",\"items_read\":3,\"items_written\":3,\"bytes\":11") != null);
    // UC-1 source unchanged; UC-5 content equal (LOCK is empty on both sides).
    try t.expectEqualSlices(u8, &before, &(try digestOf(t.io, f.tmp.dir, "src")));
    try t.expectEqualSlices(u8, &before, &(try digestOf(t.io, f.tmp.dir, "dst")));

    var pa: [4200]u8 = undefined;
    var pb: [4200]u8 = undefined;
    const src = f.path(&pa, "src");
    const dst = f.path(&pb, "dst");
    var hs: ?*Engine = null;
    var hd: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(src.ptr, src.len, "local", 5, &hs));
    defer rural_grove_close(hs);
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(dst.ptr, dst.len, "local", 5, &hd));
    // UC-2 log bytes, UC-3 CAS and arena.
    var ls: Buf = .{};
    var ld: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(hs.?, "local", 5, 1, 100, &ls));
    defer rural_grove_buf_free(ls);
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(hd.?, "local", 5, 1, 100, &ld));
    defer rural_grove_buf_free(ld);
    try t.expect(ls.len > 0);
    try t.expectEqualSlices(u8, ls.ptr.?[0..ls.len], ld.ptr.?[0..ld.len]);
    var found: i32 = 0;
    var value: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(hd.?, "ring", 4, &found, &value));
    try t.expectEqual(@as(i32, 1), found);
    try t.expectEqualSlices(u8, &f.blob, &value);
    var blob: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(hd.?, &f.blob, 1, 0, 0, &blob));
    defer rural_grove_buf_free(blob);
    try t.expectEqualSlices(u8, "upgrade-copy blob", blob.ptr.?[0..blob.len]);
    rural_grove_close(hd);
    // UC-4 destination checks clean.
    var fsck_report: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_fsck(dst.ptr, dst.len, 0, &fsck_report));
    rural_grove_buf_free(fsck_report);
}

test "C ABI RS-09 upgrade-copy refusals write nothing" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: UpgradeFixture = .{ .tmp = undefined };
    try f.init();
    defer f.tmp.cleanup();
    var r: Buf = .{};
    // bad flags, bad node, wrong node, missing source, non-empty destination
    try t.expectEqual(@as(i32, 3), f.copy("dst", null, 2, &r));
    try t.expectEqual(@as(i32, 3), f.copy("dst", "bad/node", 0, &r));
    try t.expectEqual(@as(i32, 11), f.copy("dst", "other", 0, &r));
    try t.expectEqual(@as(i32, 3), rural_grove_upgrade_copy(null, 0, "x", 1, null, 0, 0, &r));
    var pm: [4200]u8 = undefined;
    var pd: [4200]u8 = undefined;
    const missing = f.path(&pm, "missing");
    const dst = f.path(&pd, "dst");
    try t.expectEqual(@as(i32, 1), rural_grove_upgrade_copy(missing.ptr, missing.len, dst.ptr, dst.len, null, 0, 0, &r));
    try f.tmp.dir.createDirPath(t.io, "full/x");
    try t.expectEqual(@as(i32, 8), f.copy("full", null, 0, &r));
    try t.expectEqual(@as(?[*]u8, null), r.ptr);
    // an empty existing destination is accepted
    try f.tmp.dir.createDir(t.io, "empty", .default_dir);
    try t.expectEqual(@as(i32, 0), f.copy("empty", null, 0, &r));
    rural_grove_buf_free(r);
    r = .{};
    // a live owner holds the source lock
    var ps: [4200]u8 = undefined;
    const src = f.path(&ps, "src");
    var handle: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(src.ptr, src.len, "local", 5, &handle));
    try t.expectEqual(@as(i32, 8), f.copy("dst", null, 0, &r));
    rural_grove_close(handle);
    try t.expectError(error.FileNotFound, f.tmp.dir.statFile(t.io, "dst", .{}));
    // a corrupt source refuses and the destination is never created
    const store = try f.tmp.dir.openDir(t.io, "src", .{});
    defer store.close(t.io);
    var name: [80]u8 = undefined;
    const hex = std.fmt.bytesToHex(f.blob, .lower);
    const blob_path = try std.fmt.bufPrint(&name, "arena/{s}/{s}", .{ hex[4..6], hex });
    try store.writeFile(t.io, .{ .sub_path = blob_path, .data = "tampered blob bytes" });
    try t.expectEqual(@as(i32, 10), f.copy("dst", null, 0, &r));
    try t.expectError(error.FileNotFound, f.tmp.dir.statFile(t.io, "dst", .{}));
}

test "C ABI RS-09 a copy without its FORMAT never opens (UC-6 shape)" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: UpgradeFixture = .{ .tmp = undefined };
    try f.init();
    defer f.tmp.cleanup();
    var r: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.copy("dst", null, 0, &r));
    rural_grove_buf_free(r);
    const dst_dir = try f.tmp.dir.openDir(t.io, "dst", .{});
    defer dst_dir.close(t.io);
    try dst_dir.rename("FORMAT", dst_dir, "FORMAT.upgrade", t.io);
    var pd: [4200]u8 = undefined;
    const dst = f.path(&pd, "dst");
    var handle: ?*Engine = null;
    try t.expect(rural_grove_open_v1(dst.ptr, dst.len, "local", 5, &handle) != 0);
    try t.expectEqual(@as(?*Engine, null), handle);
    try dst_dir.deleteFile(t.io, "FORMAT.upgrade");
    try t.expect(rural_grove_open_v1(dst.ptr, dst.len, "local", 5, &handle) != 0);
    try t.expectEqual(@as(?*Engine, null), handle);
}

// ---- ABI 1.7 RS-06 ---- online consistent snapshot (design note RS-06).
// Point: under the engine mutex a barrier runs, then all metadata (FORMAT,
// log/, recovery/) is copied; this is the only phase that excludes writers.
// The arena (immutable, hash-named; RS-05 reclamation is refused while
// `snapshots > 0`) and `.embedder/` are copied after the mutex is released;
// later objects are harmless extras. FORMAT is written next to last and the
// manifest `SNAPSHOT` (temp + rename + sync) last: a destination without it is
// not a snapshot. Incremental (flags 1) skips arena objects listed in the base
// manifest and lists them with "base":true; log segments are always copied.
pub const snapshot_manifest = "SNAPSHOT";
const SnapshotFile = struct { path: []const u8, size: u64, sha256: []const u8, base: bool = false };
const SnapshotManifest = struct {
    schema_version: u32 = 1,
    kind: []const u8 = "rural-grove-snapshot",
    abi_version: u32,
    format: []const u8 = format.magic,
    store_id: []const u8,
    node: []const u8,
    generation: u64,
    incremental: bool,
    files: []const SnapshotFile,
};
const SnapshotCopy = struct {
    io: Io,
    files: std.ArrayList(SnapshotFile) = .empty,
    base: ?std.StringHashMap([]const u8) = null,
    buffer: [64 * 1024]u8 = undefined,
    path: [4096]u8 = undefined,

    fn pathLess(_: void, a: SnapshotFile, b: SnapshotFile) bool {
        return std.mem.lessThan(u8, a.path, b.path);
    }
    fn deinit(self: *SnapshotCopy) void {
        for (self.files.items) |entry_file| {
            gpa.free(entry_file.path);
            gpa.free(entry_file.sha256);
        }
        self.files.deinit(gpa);
    }
    fn temporary(name: []const u8) bool {
        return std.mem.startsWith(u8, name, "tmp-") or std.mem.startsWith(u8, name, "private-") or std.mem.endsWith(u8, name, ".next") or std.mem.endsWith(u8, name, ".tmp");
    }
    /// Copies `src` into `dst` (created), recording every file. `prefix` is
    /// the store-relative path of `src` ("" for the root).
    fn tree(self: *SnapshotCopy, src: Io.Dir, dst: Io.Dir, prefix: []const u8, depth: usize, skip_root: []const []const u8) !void {
        if (depth > 64) return error.Corrupt;
        const io = self.io;
        // The folder's own order is the file system's (ext4 and ZFS differ):
        // read all names first and copy in byte order.
        const Name = struct {
            name: []u8,
            kind: Io.File.Kind,
            fn less(_: void, a: @This(), b: @This()) bool {
                return std.mem.lessThan(u8, a.name, b.name);
            }
        };
        var names: std.ArrayList(Name) = .empty;
        defer {
            for (names.items) |n| gpa.free(n.name);
            names.deinit(gpa);
        }
        var it = src.iterate();
        while (try it.next(io)) |found| {
            const name = try gpa.dupe(u8, found.name);
            errdefer gpa.free(name);
            try names.append(gpa, .{ .name = name, .kind = found.kind });
        }
        std.mem.sort(Name, names.items, {}, Name.less);
        for (names.items) |entry| {
            if (depth == 0) {
                var skip = false;
                for (skip_root) |name| skip = skip or std.mem.eql(u8, name, entry.name);
                if (skip) continue;
            }
            if (temporary(entry.name)) continue;
            const rel = if (prefix.len == 0) try gpa.dupe(u8, entry.name) else try std.fmt.allocPrint(gpa, "{s}/{s}", .{ prefix, entry.name });
            defer gpa.free(rel);
            switch (entry.kind) {
                .directory => {
                    const sub = try src.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false });
                    defer sub.close(io);
                    dst.createDir(io, entry.name, .default_dir) catch |err| if (err != error.PathAlreadyExists) return err;
                    const out = try dst.openDir(io, entry.name, .{ .follow_symlinks = false });
                    defer out.close(io);
                    try self.tree(sub, out, rel, depth + 1, &.{});
                    try publication.syncDir(io, out);
                },
                .file => try self.file(src, dst, entry.name, rel),
                else => return error.Corrupt,
            }
        }
    }
    fn file(self: *SnapshotCopy, src: Io.Dir, dst: Io.Dir, name: []const u8, rel: []const u8) !void {
        const io = self.io;
        if (self.base) |base| if (std.mem.startsWith(u8, rel, "arena/")) if (base.get(rel)) |sha| {
            const in = try src.openFile(io, name, .{ .follow_symlinks = false });
            defer in.close(io);
            const size = (try in.stat(io)).size;
            try self.files.append(gpa, .{ .path = try gpa.dupe(u8, rel), .size = size, .sha256 = try gpa.dupe(u8, sha), .base = true });
            return;
        };
        const in = src.openFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            // An arena temp may be renamed away between listing and open.
            error.FileNotFound => if (std.mem.startsWith(u8, rel, "arena/")) return else return err,
            else => return err,
        };
        defer in.close(io);
        const size = (try in.stat(io)).size;
        const out = try dst.createFile(io, name, .{ .exclusive = true });
        defer out.close(io);
        var sha = std.crypto.hash.sha2.Sha256.init(.{});
        var offset: u64 = 0;
        while (offset < size) {
            const n: usize = @intCast(@min(@as(u64, self.buffer.len), size - offset));
            if (try in.readPositionalAll(io, self.buffer[0..n], offset) != n) return error.Corrupt;
            try out.writePositionalAll(io, self.buffer[0..n], offset);
            sha.update(self.buffer[0..n]);
            offset += n;
        }
        try out.sync(io);
        var digest: [32]u8 = undefined;
        sha.final(&digest);
        const hex = std.fmt.bytesToHex(digest, .lower);
        try self.files.append(gpa, .{ .path = try gpa.dupe(u8, rel), .size = size, .sha256 = try gpa.dupe(u8, &hex) });
    }
};
fn snapshotWriteFile(io: Io, dir: Io.Dir, name: []const u8, data: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .exclusive = true });
    defer file.close(io);
    try file.writePositionalAll(io, data, 0);
    try file.sync(io);
}
const BaseManifest = struct { store_id: []const u8, files: []const SnapshotFile };
fn snapshot(e: *Engine, dest_path: []const u8, base_path: ?[]const u8, out: *Buf, cut: ?legacy_server.SnapshotCut) !void {
    const io = e.threaded.io();
    Io.Dir.cwd().createDir(io, dest_path, .default_dir) catch |err| if (err != error.PathAlreadyExists) return err;
    const dest = Io.Dir.cwd().openDir(io, dest_path, .{ .iterate = true, .follow_symlinks = false }) catch |err| return if (err == error.NotDir) error.InvalidPath else err;
    defer dest.close(io);
    {
        var it = dest.iterate();
        if (try it.next(io) != null) return error.InvalidPath; // dest must be absent or empty
    }
    var copy: SnapshotCopy = .{ .io = io };
    defer copy.deinit();
    var base_json: ?std.json.Parsed(BaseManifest) = null;
    defer if (base_json) |*p| p.deinit();
    var base_map = std.StringHashMap([]const u8).init(gpa);
    defer base_map.deinit();

    var marker: []u8 = &.{};
    defer gpa.free(marker);
    var identity_hex: [32]u8 = undefined;
    var node_buf: [256]u8 = undefined;
    var node_len: usize = 0;
    var generation: u64 = 0;
    {
        e.mutex.lockUncancelable(io);
        defer e.mutex.unlock(io);
        if (e.durable == null) return error.Format2Required;
        try barrier(e);
        marker = try publication.read(gpa, io, e.root, "FORMAT");
        const identity = try format.decodeFormat(gpa, marker);
        defer identity.deinit(gpa);
        identity_hex = std.fmt.bytesToHex(identity.store_id, .lower);
        node_len = @min(identity.node.len, node_buf.len);
        @memcpy(node_buf[0..node_len], identity.node[0..node_len]);
        generation = e.generation;
        if (base_path) |bp| {
            const base = Io.Dir.cwd().openDir(io, bp, .{ .follow_symlinks = false }) catch |err| return if (err == error.FileNotFound) error.InvalidPath else err;
            defer base.close(io);
            const raw = base.readFileAlloc(io, snapshot_manifest, gpa, .limited(256 << 20)) catch |err| return if (err == error.FileNotFound) error.InvalidPath else err;
            defer gpa.free(raw);
            base_json = std.json.parseFromSlice(BaseManifest, gpa, raw, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return error.InvalidPath;
            if (!std.mem.eql(u8, base_json.?.value.store_id, &identity_hex)) return error.IdentityMismatch;
            for (base_json.?.value.files) |f| try base_map.put(f.path, f.sha256);
            copy.base = base_map;
        }
        // Metadata at the point; the only writer-excluding step.
        // READERS/NOTIFY (ABI 1.6 RS-03/RS-04) are live coordination files, not data:
        // a writer open of the snapshot creates its own (NOTIFY holds a changing generation).
        try copy.tree(e.root, dest, "", 0, &.{ "LOCK", "FORMAT", snapshot_manifest, "arena", ".embedder", "READERS", "NOTIFY" });
        e.snapshots += 1;
    }
    defer {
        e.mutex.lockUncancelable(io);
        e.snapshots -= 1;
        e.mutex.unlock(io);
    }
    // Metadata and the barrier are complete. The snapshot pin now protects
    // the long copy and the engine mutex is free for other callers.
    if (cut) |release| release.release(release.context);
    inline for (.{ "arena", ".embedder" }) |name| {
        if (e.root.openDir(io, name, .{ .iterate = true, .follow_symlinks = false })) |src| {
            defer src.close(io);
            dest.createDir(io, name, .default_dir) catch |err| if (err != error.PathAlreadyExists) return err;
            const out_dir = try dest.openDir(io, name, .{ .follow_symlinks = false });
            defer out_dir.close(io);
            try copy.tree(src, out_dir, name, 1, &.{});
            try publication.syncDir(io, out_dir);
        } else |err| if (err != error.FileNotFound) return err;
    }
    try snapshotWriteFile(io, dest, "LOCK", "");
    try snapshotWriteFile(io, dest, "FORMAT", marker);
    try publication.syncDir(io, dest);
    // The manifest lists files in byte order of the whole path; the copy order
    // above (root, arena, .embedder; folder by folder) is not that order.
    std.mem.sort(SnapshotFile, copy.files.items, {}, SnapshotCopy.pathLess);
    const manifest: SnapshotManifest = .{ .abi_version = rural_grove_abi_version(), .store_id = &identity_hex, .node = node_buf[0..node_len], .generation = generation, .incremental = base_path != null, .files = copy.files.items };
    const json = try std.json.Stringify.valueAlloc(gpa, manifest, .{});
    errdefer gpa.free(json);
    try snapshotWriteFile(io, dest, snapshot_manifest ++ ".next", json);
    try dest.rename(snapshot_manifest ++ ".next", dest, snapshot_manifest, io);
    try publication.syncDir(io, dest);
    out.* = .{ .ptr = json.ptr, .len = json.len };
}
fn rural_grove_snapshot(e: *Engine, dest_dir: ?[*]const u8, dest_len: usize, base_dir: ?[*]const u8, base_len: usize, flags: u32, out_manifest_json: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.snapshot(e, dest_dir, dest_len, base_dir, base_len, flags, out_manifest_json);
    var out_l: Buf = .{};
    defer out_manifest_json.* = out_l;
    if (flags > 1) return e.fail(error.InvalidFlags);
    const dest = upgradePath(dest_dir, dest_len) catch |err| return e.fail(err);
    var base: ?[]const u8 = null;
    if (flags == 1) {
        base = upgradePath(base_dir, base_len) catch |err| return e.fail(err);
    } else if (base_dir != null or base_len != 0) return e.fail(error.InvalidFlags);
    snapshot(e, dest, base, &out_l, null) catch |err| return e.fail(err);
    return 0;
}

fn snapshotAppend(e: *Engine, i: u8) !void {
    var buf: Buf = .{};
    const body = [_]u8{ '{', '"', 's', '"', ':', '0' + i, '}' };
    try std.testing.expectEqual(@as(i32, 0), rural_grove_log_append(e, "local", 5, "kind", 4, "2026-12-02T23:00:00Z", 20, &body, body.len, &buf));
    rural_grove_buf_free(buf);
}
fn snapshotCount(e: *Engine) !usize {
    var buf: Buf = .{};
    try std.testing.expectEqual(@as(i32, 0), rural_grove_log_read(e, "local", 5, 1, 1000, &buf));
    defer rural_grove_buf_free(buf);
    return if (buf.ptr) |p| std.mem.count(u8, p[0..buf.len], "\"s\":") else 0;
}
const SnapshotFixture = struct {
    up: UpgradeFixture = .{ .tmp = undefined },
    e: *Engine = undefined,
    handle: ?*Engine = null,

    fn init(self: *SnapshotFixture) !void {
        try self.up.init();
        var pb: [4200]u8 = undefined;
        const src = self.up.path(&pb, "src");
        try std.testing.expectEqual(@as(i32, 0), rural_grove_open_v1(src.ptr, src.len, "local", 5, &self.handle));
        self.e = self.handle.?;
        for (0..3) |i| try snapshotAppend(self.e, @intCast(i));
    }
    fn deinit(self: *SnapshotFixture) void {
        rural_grove_close(self.handle);
        self.up.tmp.cleanup();
    }
    fn snap(self: *SnapshotFixture, dest: []const u8, base: ?[]const u8, flags: u32, out: *Buf) i32 {
        var a: [4200]u8 = undefined;
        var b: [4200]u8 = undefined;
        const d = self.up.path(&a, dest);
        const bp = if (base) |x| self.up.path(&b, x) else null;
        return rural_grove_snapshot(self.e, d.ptr, d.len, if (bp) |x| x.ptr else null, if (bp) |x| x.len else 0, flags, out);
    }
};

test "C ABI RS-06 full snapshot opens at the point and checks clean (SN-1, SN-2, SN-5, SN-6)" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: SnapshotFixture = .{};
    try f.init();
    defer f.deinit();
    var manifest: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.snap("snap", null, 0, &manifest));
    defer rural_grove_buf_free(manifest);
    const json = manifest.ptr.?[0..manifest.len];
    try t.expect(std.mem.indexOf(u8, json, "\"kind\":\"rural-grove-snapshot\"") != null);
    try t.expect(std.mem.indexOf(u8, json, "\"incremental\":false") != null);
    // writes after the point
    try snapshotAppend(f.e, 7);
    var later: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(f.e, "after the point", 15, &later));
    var has: i32 = 0;
    var cur: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(f.e, "ring", 4, &f.up.blob, &later, &has, &cur));
    try t.expectEqual(@as(usize, 4), try snapshotCount(f.e));

    var pb: [4200]u8 = undefined;
    const snap = f.up.path(&pb, "snap");
    var h: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(snap.ptr, snap.len, "local", 5, &h));
    // SN-1: receipts and CAS exactly at the point (3 "s" receipts, not the 4th).
    try t.expectEqual(@as(usize, 3), try snapshotCount(h.?));
    var found: i32 = 0;
    var value: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_get_key(h.?, "ring", 4, &found, &value));
    try t.expectEqualSlices(u8, &f.up.blob, &value);
    // SN-2: the arena object at the point verifies.
    var blob: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(h.?, &f.up.blob, 1, 0, 0, &blob));
    try t.expectEqualSlices(u8, "upgrade-copy blob", blob.ptr.?[0..blob.len]);
    rural_grove_buf_free(blob);
    // SN-6 shape: a snapshot of the opened snapshot lists the same files.
    var again: Buf = .{};
    var pa: [4200]u8 = undefined;
    const snap2 = f.up.path(&pa, "snap2");
    try t.expectEqual(@as(i32, 0), rural_grove_snapshot(h.?, snap2.ptr, snap2.len, null, 0, 0, &again));
    defer rural_grove_buf_free(again);
    const files_at = std.mem.indexOf(u8, json, "\"files\":").?;
    const files_again = std.mem.indexOf(u8, again.ptr.?[0..again.len], "\"files\":").?;
    try t.expectEqualStrings(json[files_at..], again.ptr.?[files_again..again.len]);
    rural_grove_close(h);
    // SN-5
    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_fsck(snap.ptr, snap.len, 0, &report));
    rural_grove_buf_free(report);
    try t.expectEqual(@as(u32, 0), f.e.snapshots);
}

fn expectRisingPaths(json: []const u8) !void {
    const Listed = struct { files: []const SnapshotFile };
    const parsed = try std.json.parseFromSlice(Listed, std.testing.allocator, json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const files = parsed.value.files;
    try std.testing.expect(files.len > 1);
    for (files[1..], files[0 .. files.len - 1]) |next, previous| {
        try std.testing.expect(std.mem.lessThan(u8, previous.path, next.path));
    }
}

test "C ABI RS-06 manifest paths strictly rise, full and incremental, on any file system" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: SnapshotFixture = .{};
    try f.init();
    defer f.deinit();
    // `.embedder` is copied after `arena` but sorts before it; "z.a" sorts before "z/y".
    try f.up.tmp.dir.createDirPath(t.io, "src/.embedder/z");
    for ([_][]const u8{ "src/.embedder/z/y", "src/.embedder/z.a", "src/.embedder/B", "src/.embedder/a" }) |name| {
        try f.up.tmp.dir.writeFile(t.io, .{ .sub_path = name, .data = name });
    }
    var full: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.snap("full", null, 0, &full));
    defer rural_grove_buf_free(full);
    try expectRisingPaths(full.ptr.?[0..full.len]);
    // A snapshot written before the fixed order: the same list, reversed. It
    // still opens and still serves as the base of an incremental one.
    {
        const Manifest = struct { files: []SnapshotFile, store_id: []const u8 };
        const parsed = try std.json.parseFromSlice(Manifest, t.allocator, full.ptr.?[0..full.len], .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        std.mem.reverse(SnapshotFile, parsed.value.files);
        const older = try std.json.Stringify.valueAlloc(t.allocator, parsed.value, .{});
        defer t.allocator.free(older);
        try f.up.tmp.dir.writeFile(t.io, .{ .sub_path = "full/" ++ snapshot_manifest, .data = older });
        var pb: [4200]u8 = undefined;
        const path = f.up.path(&pb, "full");
        var h: ?*Engine = null;
        try t.expectEqual(@as(i32, 0), rural_grove_open_v1(path.ptr, path.len, "local", 5, &h));
        defer rural_grove_close(h);
        try t.expectEqual(@as(usize, 3), try snapshotCount(h.?));
    }
    var second: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(f.e, "second object", 13, &second));
    var inc: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.snap("inc", "full", 1, &inc));
    defer rural_grove_buf_free(inc);
    try t.expect(std.mem.indexOf(u8, inc.ptr.?[0..inc.len], "\"base\":true") != null);
    try expectRisingPaths(inc.ptr.?[0..inc.len]);
}

test "C ABI RS-06 incremental snapshot skips base arena objects; refusals" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: SnapshotFixture = .{};
    try f.init();
    defer f.deinit();
    var m: Buf = .{};
    try t.expectEqual(@as(i32, 0), f.snap("full", null, 0, &m));
    rural_grove_buf_free(m);
    var second: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(f.e, "second object", 13, &second));
    try t.expectEqual(@as(i32, 0), f.snap("inc", "full", 1, &m));
    defer rural_grove_buf_free(m);
    const json = m.ptr.?[0..m.len];
    try t.expect(std.mem.indexOf(u8, json, "\"incremental\":true") != null);
    try t.expect(std.mem.indexOf(u8, json, "\"base\":true") != null);
    const hex1 = std.fmt.bytesToHex(f.up.blob, .lower);
    const hex2 = std.fmt.bytesToHex(second, .lower);
    var n1: [100]u8 = undefined;
    var n2: [100]u8 = undefined;
    const p1 = try std.fmt.bufPrint(&n1, "inc/arena/{s}/{s}", .{ hex1[4..6], hex1 });
    const p2 = try std.fmt.bufPrint(&n2, "inc/arena/{s}/{s}", .{ hex2[4..6], hex2 });
    try t.expectError(error.FileNotFound, f.up.tmp.dir.statFile(t.io, p1, .{}));
    _ = try f.up.tmp.dir.statFile(t.io, p2, .{});
    try t.expect(std.mem.indexOf(u8, json, p1[4..]) != null);

    var r: Buf = .{};
    try t.expectEqual(@as(i32, 3), f.snap("full", null, 0, &r)); // dest not empty
    try t.expectEqual(@as(i32, 3), f.snap("x1", null, 2, &r)); // unknown flag
    try t.expectEqual(@as(i32, 3), f.snap("x2", "full", 0, &r)); // base without flag
    try t.expectEqual(@as(i32, 3), f.snap("x3", null, 1, &r)); // flag without base
    try f.up.tmp.dir.createDir(t.io, "nomanifest", .default_dir);
    try t.expectEqual(@as(i32, 3), f.snap("x4", "nomanifest", 1, &r)); // not a snapshot
    try t.expectEqual(@as(?[*]u8, null), r.ptr);
}

// ---- ABI 1.7 RS-05 ---- space reclamation (design note RS-05).
// classes: 1 arena objects named by the embedder, 2 retired segments (format
// RGRV0002 keeps none: always 0), 4 orphan temporary files tmp-<16 hex> in
// arena/ not owned by an open RS-07 stream. The kernel refuses, per address,
// what it can see is live: any CAS value, any sealed root of this handle, any
// map node or leaf blob reachable from those, chunked objects and redaction
// stubs. Apply appends a collection record (address, bytes) to the root file
// COLLECTED and syncs it before each unlink (a new COLLECTED also gets a root fsync
// before the first unlink, H-11); arena_collected reads it.
// Not covered: recovery-proof references, RS-03 READERS exclusion.
pub const collected_ledger = "COLLECTED";
const grove_map = @import("storage/grove_map.zig");
const arena_meta = @import("storage/grove_arena_meta.zig");
const reclaim_classes: u32 = 1 | 2 | 4;
const reclaim_max_addresses = 65536;
const reclaim_max_nodes = 1 << 20;
const ReclaimRequest = struct { hash: [34]u8, classes: u32, addresses: [][34]u8 };
const ReclaimItem = struct { address: []const u8, bytes: u64 };
const ReclaimRefused = struct { address: []const u8, reason: []const u8 };
const ReclaimTemp = struct { name: []const u8, bytes: u64 };
const ReclaimPlan = struct {
    hexes: std.ArrayList([68]u8) = .empty,
    remove: std.ArrayList(ReclaimItem) = .empty,
    remove_raw: std.ArrayList([34]u8) = .empty,
    refused: std.ArrayList(ReclaimRefused) = .empty,
    absent: std.ArrayList([]const u8) = .empty,
    temps: std.ArrayList(ReclaimTemp) = .empty,
    temp_names: std.ArrayList([20]u8) = .empty,
    json: []u8 = &.{},
    hash: [34]u8 = undefined,

    fn deinit(self: *ReclaimPlan) void {
        self.hexes.deinit(gpa);
        self.remove.deinit(gpa);
        self.remove_raw.deinit(gpa);
        self.refused.deinit(gpa);
        self.absent.deinit(gpa);
        self.temps.deinit(gpa);
        self.temp_names.deinit(gpa);
        gpa.free(self.json);
    }
};
/// Test-only step trace of reclaimApply's durability order (H-11, TLA+ RuralReclaim PosixDirs).
pub const ReclaimStep = enum { ledger_created, ledger_sync, root_sync, unlink, shard_sync };
pub const ReclaimTrace = struct { steps: [64]ReclaimStep = undefined, len: usize = 0 };
pub var reclaim_test_trace: ?*ReclaimTrace = null;
fn reclaimStep(step: ReclaimStep) void {
    if (!@import("builtin").is_test) return;
    const tr = reclaim_test_trace orelse return;
    if (tr.len < tr.steps.len) {
        tr.steps[tr.len] = step;
        tr.len += 1;
    }
}
var reclaim_requests: std.AutoHashMap(*Engine, ReclaimRequest) = undefined;
var reclaim_requests_ready = false;
var reclaim_requests_mutex: std.atomic.Mutex = .unlocked;
fn reclaimRequestsLock() void {
    while (!reclaim_requests_mutex.tryLock()) std.atomic.spinLoopHint();
    if (!reclaim_requests_ready) {
        reclaim_requests = .init(gpa);
        reclaim_requests_ready = true;
    }
}
fn reclaimForget(e: *Engine) void {
    reclaimRequestsLock();
    defer reclaim_requests_mutex.unlock();
    if (reclaim_requests.fetchRemove(e)) |kv| gpa.free(kv.value.addresses);
}
/// H-10 (RS-05): an acknowledged put (whole, sealed, stream finish) of an address the pending
/// request names drops the request, so apply of that plan hash returns CAS_MISMATCH and the
/// embedder re-plans (TLA+ RuralReclaim_RePut_Revoke). A dedup put writes nothing and changes no
/// plan input, so apply's rebuilt plan alone cannot see it.
fn reclaimRevoke(e: *Engine, hash: [34]u8) void {
    reclaimRequestsLock();
    defer reclaim_requests_mutex.unlock();
    const request = reclaim_requests.get(e) orelse return;
    for (request.addresses) |planned| {
        if (std.mem.eql(u8, &planned, &hash)) {
            if (reclaim_requests.fetchRemove(e)) |kv| gpa.free(kv.value.addresses);
            return;
        }
    }
}
fn objectPath(buf: *[80]u8, hash: [34]u8) []const u8 {
    const hex = std.fmt.bytesToHex(hash, .lower);
    return std.fmt.bufPrint(buf, "arena/{s}/{s}", .{ hex[4..6], hex }) catch unreachable;
}
/// Kernel-visible live set: CAS values, sealed roots of this handle, and the
/// map nodes and leaf blobs reachable from them.
fn liveSet(e: *Engine, live: *std.AutoHashMap([34]u8, void)) !void {
    var stack: std.ArrayList([34]u8) = .empty;
    defer stack.deinit(gpa);
    if (e.durable) |*log| {
        try log.base.mutex.lock(log.base.io);
        defer log.base.mutex.unlock(log.base.io);
        var values = log.base.keys.valueIterator();
        while (values.next()) |v| try stack.append(gpa, v.*);
    }
    var roots = e.trees.keyIterator();
    while (roots.next()) |k| try stack.append(gpa, k.*);
    const io = e.threaded.io();
    var nodes: usize = 0;
    while (stack.pop()) |hash| {
        const seen = try live.getOrPut(hash);
        if (seen.found_existing) continue;
        var pbuf: [80]u8 = undefined;
        const stat = e.root.statFile(io, objectPath(&pbuf, hash), .{ .follow_symlinks = false }) catch continue;
        if (stat.size > grove_map.max_node_bytes) continue;
        nodes += 1;
        if (nodes > reclaim_max_nodes) return error.LimitExceeded;
        const raw = e.arena.get(gpa, hash, null) catch continue;
        defer gpa.free(raw);
        const node = grove_map.Node.decode(gpa, hash, raw) catch continue;
        defer node.deinit(gpa);
        for (node.entries) |entry| switch (entry.value) {
            .child => |child| try stack.append(gpa, child),
            .leaf => |leaf| try stack.append(gpa, leaf[1..35].*),
        };
    }
}
fn ledgerHas(e: *Engine, hash: [34]u8) !bool {
    const io = e.threaded.io();
    const raw = e.root.readFileAlloc(io, collected_ledger, gpa, .limited(1 << 30)) catch |err| return if (err == error.FileNotFound) false else err;
    e.sink.readBytes(.arena, raw.len); // RS-11
    defer gpa.free(raw);
    var i: usize = 0;
    while (i + 42 <= raw.len) : (i += 42) if (std.mem.eql(u8, raw[i .. i + 34], &hash)) return true;
    return false;
}
fn buildPlan(e: *Engine, classes: u32, addresses: []const [34]u8, plan: *ReclaimPlan) !void {
    const io = e.threaded.io();
    try plan.hexes.ensureTotalCapacity(gpa, addresses.len);
    if (classes & 1 != 0 and addresses.len > 0) {
        var live = std.AutoHashMap([34]u8, void).init(gpa);
        defer live.deinit();
        try liveSet(e, &live);
        var done = std.AutoHashMap([34]u8, void).init(gpa);
        defer done.deinit();
        for (addresses) |hash| {
            if ((try done.getOrPut(hash)).found_existing) continue;
            plan.hexes.appendAssumeCapacity(std.fmt.bytesToHex(hash, .lower));
            const hex: []const u8 = &plan.hexes.items[plan.hexes.items.len - 1];
            var pbuf: [80]u8 = undefined;
            const stat = e.root.statFile(io, objectPath(&pbuf, hash), .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => {
                    // Chunked objects live under another name and are not collectable.
                    if (try e.arena.has(hash)) try plan.refused.append(gpa, .{ .address = hex, .reason = "not_plain" }) else try plan.absent.append(gpa, hex);
                    continue;
                },
                else => return err,
            };
            if (stat.kind != .file) {
                try plan.refused.append(gpa, .{ .address = hex, .reason = "not_plain" });
            } else if (live.contains(hash)) {
                try plan.refused.append(gpa, .{ .address = hex, .reason = "live" });
            } else if (stat.size == arena_meta.redaction_bytes) {
                try plan.refused.append(gpa, .{ .address = hex, .reason = "redaction" });
            } else {
                try plan.remove.append(gpa, .{ .address = hex, .bytes = stat.size });
                try plan.remove_raw.append(gpa, hash);
            }
        }
    }
    if (classes & 4 != 0) {
        const dir = try e.root.openDir(io, "arena", .{ .iterate = true, .follow_symlinks = false });
        defer dir.close(io);
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            if (entry.kind != .file or entry.name.len != 20 or !std.mem.startsWith(u8, entry.name, "tmp-")) continue;
            var hex_ok = true;
            for (entry.name[4..]) |c| hex_ok = hex_ok and std.ascii.isHex(c) and !std.ascii.isUpper(c);
            if (!hex_ok or tempOwnedByOpenStream(e, entry.name)) continue;
            try plan.temp_names.append(gpa, entry.name[0..20].*);
        }
        std.mem.sort([20]u8, plan.temp_names.items, {}, struct {
            fn lt(_: void, a: [20]u8, b: [20]u8) bool {
                return std.mem.lessThan(u8, &a, &b);
            }
        }.lt);
        for (plan.temp_names.items) |*name| {
            const stat = try dir.statFile(io, name, .{ .follow_symlinks = false });
            try plan.temps.append(gpa, .{ .name = name, .bytes = stat.size });
        }
    }
    var total: u64 = 0;
    for (plan.remove.items) |item| total += item.bytes;
    for (plan.temps.items) |item| total += item.bytes;
    plan.json = try std.json.Stringify.valueAlloc(gpa, .{
        .schema_version = 1,
        .classes = classes,
        .arena = plan.remove.items,
        .refused = plan.refused.items,
        .absent = plan.absent.items,
        .retired_segments = 0,
        .temporary = plan.temps.items,
        .total_bytes = total,
    }, .{});
    plan.hash = arena.blake3Multihash(plan.json);
}
fn rural_grove_reclaim_plan(e: *Engine, classes: u32, addresses: ?[*]const u8, n: usize, out_plan_json: *Buf, out_plan_hash: *[34]u8) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .reclaim_plan, .{ classes, addresses, n, out_plan_json, out_plan_hash });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.reclaim_plan += 1;
    var out_l: Buf = .{};
    defer out_plan_json.* = out_l;
    out_plan_hash.* = @splat(0);
    if (classes == 0 or classes & ~reclaim_classes != 0) return e.fail(error.InvalidFlags);
    if (n > reclaim_max_addresses) return e.fail(error.LimitExceeded);
    if (n > 0 and addresses == null) return e.fail(error.InvalidPath);
    if (e.durable) |*log| log.requireServing() catch |err| return e.fail(err) else return e.fail(error.Format2Required);
    e.settle() catch |err| return e.fail(err); // ABI 1.9
    const list: []const [34]u8 = if (n == 0) &.{} else @as([*]const [34]u8, @ptrCast(addresses.?))[0..n];
    var plan: ReclaimPlan = .{};
    defer plan.deinit();
    buildPlan(e, classes, list, &plan) catch |err| return e.fail(err);
    const copy = gpa.dupe([34]u8, list) catch |err| return e.fail(err);
    {
        reclaimRequestsLock();
        defer reclaim_requests_mutex.unlock();
        const slot = reclaim_requests.getOrPut(e) catch |err| {
            gpa.free(copy);
            return e.fail(err);
        };
        if (slot.found_existing) gpa.free(slot.value_ptr.addresses);
        slot.value_ptr.* = .{ .hash = plan.hash, .classes = classes, .addresses = copy };
    }
    out_plan_hash.* = plan.hash;
    out_l = .{ .ptr = plan.json.ptr, .len = plan.json.len };
    plan.json = &.{};
    return 0;
}
fn reclaimApply(e: *Engine, plan_hash: [34]u8, out: *Buf) !void {
    const io = e.threaded.io();
    try e.mutate();
    if (e.snapshots > 0) return error.SnapshotInProgress;
    try e.settle(); // ABI 1.9
    var request: ReclaimRequest = undefined;
    {
        reclaimRequestsLock();
        defer reclaim_requests_mutex.unlock();
        request = (reclaim_requests.get(e) orelse return error.CasMismatch);
    }
    if (!std.mem.eql(u8, &request.hash, &plan_hash)) return error.CasMismatch;
    var plan: ReclaimPlan = .{};
    defer plan.deinit();
    try buildPlan(e, request.classes, request.addresses, &plan);
    if (!std.mem.eql(u8, &plan.hash, &plan_hash)) return error.CasMismatch;
    var removed_bytes: u64 = 0;
    if (plan.remove_raw.items.len > 0) {
        var ledger_created = true;
        const ledger = e.root.createFile(io, collected_ledger, .{ .truncate = false, .read = true, .exclusive = true }) catch |err| switch (err) {
            error.PathAlreadyExists => blk: {
                ledger_created = false;
                break :blk try e.root.createFile(io, collected_ledger, .{ .truncate = false, .read = true });
            },
            else => return err,
        };
        defer ledger.close(io);
        if (ledger_created) reclaimStep(.ledger_created);
        // H-11 (RS-05): fsync(COLLECTED) does not persist its new directory entry under POSIX;
        // make the entry durable before the first unlink, or a power loss can keep the unlink
        // and lose the ledger (arena_collected would answer 0 for a collected address).
        // Done on every apply, not only when this apply created the ledger: an earlier apply may
        // have created it and failed (or died) before its root fsync (H-11 follow-up).
        try ledger.sync(io);
        e.sink.synced(false);
        try publication.syncDir(io, e.root);
        e.sink.synced(true);
        reclaimStep(.root_sync);
        var end = (try ledger.stat(io)).size;
        end -= end % 42; // a torn tail record is overwritten
        for (plan.remove_raw.items, plan.remove.items) |hash, item| {
            var record: [42]u8 = undefined;
            record[0..34].* = hash;
            std.mem.writeInt(u64, record[34..42], item.bytes, .little);
            try ledger.writePositionalAll(io, &record, end);
            e.sink.wrote(.arena, record.len);
            try ledger.sync(io);
            e.sink.synced(false);
            reclaimStep(.ledger_sync);
            end += 42;
            var pbuf: [80]u8 = undefined;
            const path = objectPath(&pbuf, hash);
            e.root.deleteFile(io, path) catch |err| if (err != error.FileNotFound) return err;
            reclaimStep(.unlink);
            const shard = try e.root.openDir(io, path[0..8], .{});
            defer shard.close(io);
            try publication.syncDir(io, shard);
            e.sink.synced(true);
            reclaimStep(.shard_sync);
            removed_bytes += item.bytes;
        }
        try publication.syncDir(io, e.root);
        e.sink.synced(true);
        reclaimStep(.root_sync);
    }
    if (plan.temp_names.items.len > 0) {
        const dir = try e.root.openDir(io, "arena", .{});
        defer dir.close(io);
        for (plan.temp_names.items, plan.temps.items) |*name, item| {
            dir.deleteFile(io, name) catch |err| if (err != error.FileNotFound) return err;
            removed_bytes += item.bytes;
        }
        try publication.syncDir(io, dir);
        e.sink.synced(true);
    }
    reclaimForget(e);
    const json = try std.json.Stringify.valueAlloc(gpa, .{ .schema_version = 1, .operation_status = "applied", .arena_removed = plan.remove.items.len, .temporary_removed = plan.temps.items.len, .retired_segments_removed = 0, .bytes = removed_bytes }, .{});
    out.* = .{ .ptr = json.ptr, .len = json.len };
}
fn rural_grove_reclaim_apply(e: *Engine, plan_hash: *const [34]u8, out_report_json: *Buf) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .reclaim_apply, .{ plan_hash, out_report_json });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.reclaim_apply += 1;
    var out_l: Buf = .{};
    defer out_report_json.* = out_l;
    reclaimApply(e, plan_hash.*, &out_l) catch |err| return e.fail(err);
    return 0;
}
fn rural_grove_arena_collected(e: *Engine, address: *const [34]u8, out: *i32) callconv(.c) i32 {
    if (store_client and e.remote != null) return socket_client.invoke(e, .arena_collected, .{ address, out });
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    faultio.active = &e.sink; // RS-11
    defer faultio.active = null;
    e.calls.arena_collected += 1;
    out.* = 0;
    if (e.arena.has(address.*) catch |err| return e.fail(err)) return 0;
    out.* = @intFromBool(ledgerHas(e, address.*) catch |err| return e.fail(err));
    return 0;
}

test "C ABI RS-05 plan writes nothing; apply collects only dead listed objects (SR-2, SR-4, SR-5)" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: SnapshotFixture = .{};
    try f.init();
    defer f.up.tmp.cleanup();
    const e = f.e;
    var dead: [34]u8 = undefined;
    var keep: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, "dead object", 11, &dead));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, "kept object", 11, &keep));
    const never = arena.blake3Multihash("never stored");
    const before = try digestOf(t.io, f.up.tmp.dir, "src");
    var list: [4][34]u8 = .{ dead, f.up.blob, never, dead };
    var plan: Buf = .{};
    var hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_plan(e, 1, @ptrCast(&list), list.len, &plan, &hash));
    defer rural_grove_buf_free(plan);
    const json = plan.ptr.?[0..plan.len];
    const dead_hex = std.fmt.bytesToHex(dead, .lower);
    const live_hex = std.fmt.bytesToHex(f.up.blob, .lower);
    try t.expect(std.mem.indexOf(u8, json, &dead_hex) != null);
    try t.expect(std.mem.indexOf(u8, json, "\"reason\":\"live\"") != null);
    try t.expect(std.mem.indexOf(u8, json, &live_hex) != null);
    try t.expectEqual(@as(usize, 1), std.mem.count(u8, json, &dead_hex));
    try t.expectEqualSlices(u8, &arena.blake3Multihash(json), &hash);
    // SR-4: plan wrote nothing.
    try t.expectEqualSlices(u8, &before, &(try digestOf(t.io, f.up.tmp.dir, "src")));

    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_apply(e, &hash, &report));
    try t.expect(std.mem.indexOf(u8, report.ptr.?[0..report.len], "\"arena_removed\":1") != null);
    rural_grove_buf_free(report);
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 1), rural_grove_arena_get(e, &dead, 1, 0, 0, &buf));
    var collected: i32 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_collected(e, &dead, &collected));
    try t.expectEqual(@as(i32, 1), collected);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_collected(e, &never, &collected));
    try t.expectEqual(@as(i32, 0), collected);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_collected(e, &keep, &collected));
    try t.expectEqual(@as(i32, 0), collected);
    // SR-2: everything not removed reads as before.
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &keep, 1, 0, 0, &buf));
    try t.expectEqualSlices(u8, "kept object", buf.ptr.?[0..buf.len]);
    rural_grove_buf_free(buf);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &f.up.blob, 1, 0, 0, &buf));
    rural_grove_buf_free(buf);
    try t.expectEqual(@as(usize, 3), try snapshotCount(e));
    // the same plan hash is consumed
    try t.expectEqual(@as(i32, 6), rural_grove_reclaim_apply(e, &hash, &report));
    // a later put stores the bytes again
    var again: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, "dead object", 11, &again));
    try t.expectEqualSlices(u8, &dead, &again);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_collected(e, &dead, &collected));
    try t.expectEqual(@as(i32, 0), collected);
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &dead, 1, 0, 0, &buf));
    rural_grove_buf_free(buf);
    rural_grove_close(f.handle);
    f.handle = null;
    // SR-5: fsck clean after (ledger present), and the ledger survives reopen.
    var pb: [4200]u8 = undefined;
    const src = f.up.path(&pb, "src");
    var fsck_report: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_fsck(src.ptr, src.len, 0, &fsck_report));
    rural_grove_buf_free(fsck_report);
}

test "C ABI RS-05 stale plan, unknown hash, snapshot in progress, bad flags; temporary files" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: SnapshotFixture = .{};
    try f.init();
    defer f.deinit();
    const e = f.e;
    var dead: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put(e, "soon live", 9, &dead));
    var plan: Buf = .{};
    var hash: [34]u8 = undefined;
    var r: Buf = .{};
    try t.expectEqual(@as(i32, 3), rural_grove_reclaim_plan(e, 0, null, 0, &plan, &hash));
    try t.expectEqual(@as(i32, 3), rural_grove_reclaim_plan(e, 8, null, 0, &plan, &hash));
    try t.expectEqual(@as(i32, 3), rural_grove_reclaim_plan(e, 1, null, 1, &plan, &hash));
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_plan(e, 1, &dead, 1, &plan, &hash));
    rural_grove_buf_free(plan);
    // the store changes so that the plan would differ: the object becomes live
    var has: i32 = 0;
    var cur: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_cas(e, "other", 5, null, &dead, &has, &cur));
    try t.expectEqual(@as(i32, 6), rural_grove_reclaim_apply(e, &hash, &r));
    var unknown: [34]u8 = @splat(7);
    try t.expectEqual(@as(i32, 6), rural_grove_reclaim_apply(e, &unknown, &r));
    var buf: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_arena_get(e, &dead, 1, 0, 0, &buf));
    rural_grove_buf_free(buf);
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_plan(e, 1, &dead, 1, &plan, &hash));
    try t.expect(std.mem.indexOf(u8, plan.ptr.?[0..plan.len], "\"reason\":\"live\"") != null);
    rural_grove_buf_free(plan);

    // temporary files: an orphan is collected, an open stream's temp is not
    const store = try f.up.tmp.dir.openDir(t.io, "src", .{});
    defer store.close(t.io);
    try store.writeFile(t.io, .{ .sub_path = "arena/tmp-0123456789abcdef", .data = "orphan" });
    var stream: ?*PutStream = null;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_begin(e, &stream));
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_chunk(stream.?, "streaming", 9));
    try t.expectEqual(@as(usize, 2), try countTemps(store, t.io));
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_plan(e, 4, null, 0, &plan, &hash));
    try t.expect(std.mem.indexOf(u8, plan.ptr.?[0..plan.len], "tmp-0123456789abcdef") != null);
    try t.expect(std.mem.indexOf(u8, plan.ptr.?[0..plan.len], &stream.?.stream.temp) == null);
    rural_grove_buf_free(plan);
    e.snapshots = 1;
    try t.expectEqual(@as(i32, 8), rural_grove_reclaim_apply(e, &hash, &r));
    e.snapshots = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_apply(e, &hash, &r));
    try t.expect(std.mem.indexOf(u8, r.ptr.?[0..r.len], "\"temporary_removed\":1") != null);
    rural_grove_buf_free(r);
    try t.expectEqual(@as(usize, 1), try countTemps(store, t.io));
    var out: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), rural_grove_arena_put_finish(stream.?, &out));
    try t.expectEqualSlices(u8, &arena.blake3Multihash("streaming"), &out);
}

// ABI 1.8 follower guard at the C ABI (docs/c-interface.md). The storage half (crash
// order, I/O errors) is src/storage/abi18_follower_guard_test.zig; step `test-abi18` runs both.
const FollowerFixture = struct {
    tmp: std.testing.TmpDir,
    base: [4096]u8 = undefined,
    base_len: usize = 0,
    head: Buf = .{}, // owner records 1..2 of log "a"
    tail: Buf = .{}, // owner record 3
    follower: ?*Engine = null,

    fn path(self: *FollowerFixture, buf: []u8, name: []const u8) []const u8 {
        return std.fmt.bufPrint(buf, "{s}/{s}", .{ self.base[0..self.base_len], name }) catch unreachable;
    }
    fn append(e: *Engine, node: []const u8) i32 {
        var buf: Buf = .{};
        const rc = rural_grove_log_append(e, node.ptr, node.len, "note", 4, "2026-12-05T00:00:00Z", 20, "{\"i\":1}", 7, &buf);
        if (rc == 0) rural_grove_buf_free(buf) else std.debug.assert(buf.ptr == null and buf.len == 0);
        return rc;
    }
    fn lastError(e: *Engine, buf: []u8) []const u8 {
        return buf[0..rural_grove_last_error(e, buf.ptr, buf.len)];
    }
    fn open(self: *FollowerFixture, name: []const u8, node: []const u8) !*Engine {
        var pb: [4200]u8 = undefined;
        const p = self.path(&pb, name);
        var handle: ?*Engine = null;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_open_v1(p.ptr, p.len, node.ptr, node.len, &handle));
        return handle.?;
    }
    /// Owner store (local node "a", three records on log "a") and an open follower store
    /// (local node "b") that has one own record and nothing imported yet.
    fn init(self: *FollowerFixture) !void {
        const t = std.testing;
        self.tmp = t.tmpDir(.{ .iterate = true });
        errdefer self.tmp.cleanup();
        self.base_len = try self.tmp.dir.realPath(t.io, &self.base);
        try self.tmp.dir.createDir(t.io, "owner", .default_dir);
        try self.tmp.dir.createDir(t.io, "follower", .default_dir);
        const owner = try self.open("owner", "a");
        defer rural_grove_close(owner);
        for (0..3) |_| try t.expectEqual(@as(i32, 0), append(owner, "a"));
        try t.expectEqual(@as(i32, 0), rural_grove_log_read(owner, "a", 1, 1, 2, &self.head));
        try t.expectEqual(@as(i32, 0), rural_grove_log_read(owner, "a", 1, 3, 1, &self.tail));
        self.follower = try self.open("follower", "b");
        try t.expectEqual(@as(i32, 0), append(self.follower.?, "b"));
    }
    fn deinit(self: *FollowerFixture) void {
        if (self.follower) |e| rural_grove_close(e);
        rural_grove_buf_free(self.head);
        rural_grove_buf_free(self.tail);
        self.tmp.cleanup();
    }
    fn import(e: *Engine, node: []const u8, records: Buf, out: *u64) i32 {
        return rural_grove_log_import(e, node.ptr, node.len, records.ptr, records.len, out);
    }
    fn marked(self: *FollowerFixture, store: []const u8, node: []const u8) !bool {
        const dir = try self.tmp.dir.openDir(std.testing.io, store, .{});
        defer dir.close(std.testing.io);
        return receipt_log.followerMarked(std.testing.io, dir, node);
    }
    fn fsck(self: *FollowerFixture, store: []const u8, report: *Buf) i32 {
        var pb: [4200]u8 = undefined;
        const p = self.path(&pb, store);
        return rural_grove_fsck(p.ptr, p.len, 0, report);
    }
};

test "ABI 1.8 follower guard: C ABI log_append on an imported node returns WRONG_NODE (11), names FollowerNode and writes nothing" {
    // ABI 1.8 G1-G5 hold on the v1 encodings only (the default build is ABI 1.0, no follower mark).
    if (!grove_v1) return;
    const t = std.testing;
    var f: FollowerFixture = .{ .tmp = undefined };
    try f.init();
    defer f.deinit();
    const e = f.follower.?;
    var msg: [64]u8 = undefined;
    var head: u64 = 99;
    // G1: an empty import does not mark; the node stays free for a local append.
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "c", .{}, &head));
    try t.expectEqual(@as(u64, 0), head);
    try t.expect(!try f.marked("follower", "c"));
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "c"));
    // G1: a failed import (5 CHAIN_BROKEN: record 3 without 1..2) does not mark.
    try t.expectEqual(@as(i32, 5), FollowerFixture.import(e, "a", f.tail, &head));
    try t.expect(!try f.marked("follower", "a"));
    try t.expectError(error.FileNotFound, f.tmp.dir.statFile(t.io, "follower/.embedder", .{}));
    // G1: the first import that adds a record marks the node before it returns OK.
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "a", f.head, &head));
    try t.expectEqual(@as(u64, 2), head);
    try t.expect(try f.marked("follower", "a"));
    const mark = try f.tmp.dir.statFile(t.io, "follower/.embedder/.rural/imported/a", .{ .follow_symlinks = false });
    try t.expect(mark.kind == .file and mark.size == 0);
    // G2: 11, `last_error` FollowerNode, no receipt, log/ and .embedder/ byte-equal.
    const log_before = try digestOf(t.io, f.tmp.dir, "follower/log");
    const embedder_before = try digestOf(t.io, f.tmp.dir, "follower/.embedder");
    const appends = e.calls.log_append;
    try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
    try t.expectEqualStrings("FollowerNode", FollowerFixture.lastError(e, &msg));
    try t.expectEqual(@as(i32, 11), code(error.FollowerNode));
    try t.expectEqual(appends + 1, e.calls.log_append);
    try t.expectEqualSlices(u8, &log_before, &(try digestOf(t.io, f.tmp.dir, "follower/log")));
    try t.expectEqualSlices(u8, &embedder_before, &(try digestOf(t.io, f.tmp.dir, "follower/.embedder")));
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "a", 1, &head));
    try t.expectEqual(@as(u64, 2), head);
    // Other nodes of the same store are not affected; the handle is not poisoned.
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "b"));
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "c"));
    // The follower still takes the owner's tail, and stays a follower (G3) across reopen (G4).
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "a", f.tail, &head));
    try t.expectEqual(@as(u64, 3), head);
    try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
    rural_grove_close(e);
    f.follower = null;
    f.follower = try f.open("follower", "b");
    try t.expectEqual(@as(i32, 11), FollowerFixture.append(f.follower.?, "a"));
    try t.expectEqualStrings("FollowerNode", FollowerFixture.lastError(f.follower.?, &msg));
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(f.follower.?, "b"));
    // The -Dgrove-v1 word is ABI 1.8 since the release candidate.
    try t.expectEqual(@as(u32, if (grove_v1) 0x00010009 else 0x00010000), rural_grove_abi_version());
}

test "ABI 1.8 follower guard: C ABI snapshot and upgrade_copy carry the mark and fsck knows it" {
    // ABI 1.8 G1-G5 hold on the v1 encodings only (the default build is ABI 1.0, no follower mark).
    if (!grove_v1) return;
    const t = std.testing;
    var f: FollowerFixture = .{ .tmp = undefined };
    try f.init();
    defer f.deinit();
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(f.follower.?, "a", f.head, &head));
    var pa: [4200]u8 = undefined;
    var pb: [4200]u8 = undefined;
    var report: Buf = .{};
    // G4 snapshot: the copy holds the imported records and their mark, and refuses the append.
    const snap = f.path(&pa, "snap");
    try t.expectEqual(@as(i32, 0), rural_grove_snapshot(f.follower.?, snap.ptr, snap.len, null, 0, 0, &report));
    rural_grove_buf_free(report);
    report = .{};
    rural_grove_close(f.follower);
    f.follower = null;
    // G4 upgrade_copy (closed source).
    const src = f.path(&pa, "follower");
    const dst = f.path(&pb, "upgraded");
    try t.expectEqual(@as(i32, 0), rural_grove_upgrade_copy(src.ptr, src.len, dst.ptr, dst.len, null, 0, 0, &report));
    try t.expect(std.mem.indexOf(u8, report.ptr.?[0..report.len], "\"destination_clean\":true") != null);
    rural_grove_buf_free(report);
    report = .{};
    for ([_][]const u8{ "follower", "snap", "upgraded" }) |store| {
        try t.expect(try f.marked(store, "a"));
        // G4 fsck: a marked store is clean (no unknown-file finding).
        try t.expectEqual(@as(i32, 0), f.fsck(store, &report));
        const json = report.ptr.?[0..report.len];
        try t.expect(std.mem.indexOf(u8, json, "\"verdict\":\"clean\"") != null);
        try t.expect(std.mem.indexOf(u8, json, ".rural") == null);
        try t.expect(std.mem.indexOf(u8, json, "embedder namespace: present, opaque") != null);
        rural_grove_buf_free(report);
        report = .{};
        const e = try f.open(store, "b");
        defer rural_grove_close(e);
        try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "a", 1, &head));
        try t.expectEqual(@as(u64, 2), head);
        try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
        try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "b"));
        try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "a", f.tail, &head));
        try t.expectEqual(@as(u64, 3), head);
    }
    // fsck checks only `.embedder/.rural/`: every other entry there is reported, the rest of
    // `.embedder/` stays opaque.
    const store = try f.tmp.dir.openDir(t.io, "follower", .{});
    defer store.close(t.io);
    try store.createDirPath(t.io, ".embedder/grove/.rural/whatever");
    try store.writeFile(t.io, .{ .sub_path = ".embedder/anything.tmp", .data = "opaque" });
    try t.expectEqual(@as(i32, 0), f.fsck("follower", &report));
    rural_grove_buf_free(report);
    report = .{};
    const Bad = struct { path: []const u8, kind: enum { file, bytes, dir, link }, category: []const u8 };
    for ([_]Bad{
        .{ .path = ".embedder/.rural/imported/a.tmp", .kind = .file, .category = "unacknowledged" },
        .{ .path = ".embedder/.rural/private-stream-0123456789abcdef0123456789abcdef", .kind = .dir, .category = "unacknowledged" },
        .{ .path = ".embedder/.rural/private-stream-0123456789abcdef0123456789abcdeX", .kind = .dir, .category = "unsupported" },
        .{ .path = ".embedder/.rural/junk", .kind = .file, .category = "unsupported" },
        .{ .path = ".embedder/.rural/other", .kind = .dir, .category = "unsupported" },
        .{ .path = ".embedder/.rural/imported/not a node", .kind = .file, .category = "unsupported" },
        .{ .path = ".embedder/.rural/imported/c", .kind = .bytes, .category = "unsupported" },
        .{ .path = ".embedder/.rural/imported/d", .kind = .dir, .category = "unsupported" },
        .{ .path = ".embedder/.rural/imported/e", .kind = .link, .category = "corruption" },
    }) |bad| {
        switch (bad.kind) {
            .file => try store.writeFile(t.io, .{ .sub_path = bad.path, .data = "" }),
            .bytes => try store.writeFile(t.io, .{ .sub_path = bad.path, .data = "x" }),
            .dir => try store.createDir(t.io, bad.path, .default_dir),
            .link => try store.symLink(t.io, "a", bad.path, .{}),
        }
        try t.expect(f.fsck("follower", &report) != 0);
        const json = report.ptr.?[0..report.len];
        try t.expect(std.mem.indexOf(u8, json, bad.path) != null);
        try t.expect(std.mem.indexOf(u8, json, bad.category) != null);
        try t.expect(std.mem.indexOf(u8, json, "\"verdict\":\"clean\"") == null);
        rural_grove_buf_free(report);
        report = .{};
        if (bad.kind == .dir) try store.deleteDir(t.io, bad.path) else try store.deleteFile(t.io, bad.path);
        try t.expectEqual(@as(i32, 0), f.fsck("follower", &report));
        rural_grove_buf_free(report);
        report = .{};
    }
}

test "ABI 1.8 follower guard: C ABI an unreadable mark path fails log_import and log_append with ADAPTER (8) and imports nothing" {
    // ABI 1.8 G1-G5 hold on the v1 encodings only (the default build is ABI 1.0, no follower mark).
    if (!grove_v1) return;
    const t = std.testing;
    var f: FollowerFixture = .{ .tmp = undefined };
    try f.init();
    defer f.deinit();
    const e = f.follower.?;
    const store = try f.tmp.dir.openDir(t.io, "follower", .{});
    defer store.close(t.io);
    try store.createDir(t.io, ".embedder", .default_dir);
    try f.tmp.dir.createDir(t.io, "elsewhere", .default_dir);
    try store.symLink(t.io, "../../elsewhere", ".embedder/.rural", .{ .is_directory = true });
    const log_before = try digestOf(t.io, f.tmp.dir, "follower/log");
    var msg: [64]u8 = undefined;
    var head: u64 = 99;
    try t.expectEqual(@as(i32, 8), FollowerFixture.import(e, "a", f.head, &head));
    try t.expectEqualStrings("FollowerMarkFailed", FollowerFixture.lastError(e, &msg));
    try t.expectEqual(@as(u64, 0), head);
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "a", 1, &head));
    try t.expectEqual(@as(u64, 0), head);
    try t.expectEqual(@as(i32, 8), FollowerFixture.append(e, "a"));
    try t.expectEqualStrings("FollowerMarkUnreadable", FollowerFixture.lastError(e, &msg));
    try t.expectEqualSlices(u8, &log_before, &(try digestOf(t.io, f.tmp.dir, "follower/log")));
    // Nothing was created through the symlink.
    var it = (try f.tmp.dir.openDir(t.io, "elsewhere", .{ .iterate = true }));
    defer it.close(t.io);
    var walk = it.iterate();
    try t.expect(try walk.next(t.io) == null);
    // With the obstacle gone the same handle imports, marks and refuses.
    try store.deleteFile(t.io, ".embedder/.rural");
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "a", f.head, &head));
    try t.expectEqual(@as(u64, 2), head);
    try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
}

// ---- ABI 1.8 rebind, C ABI side (docs/c-interface.md). The write order, the kill at every
// step and the failure of every syscall are proven in src/storage/abi18_rebind_test.zig.
const RebindFixture = struct {
    f: FollowerFixture = .{ .tmp = undefined },
    tail: Buf = .{}, // owner record 4 of log "a", appended after the snapshots

    /// Owner store "owner" (node "a", records 1..3 on log "a") and `snaps` snapshots of it taken
    /// at one point; then the owner appends record 4 and closes.
    fn init(self: *RebindFixture, snaps: []const []const u8) !void {
        const t = std.testing;
        try self.f.init();
        errdefer self.f.deinit();
        const owner = try self.f.open("owner", "a");
        defer rural_grove_close(owner);
        for (snaps) |name| {
            var pb: [4200]u8 = undefined;
            const p = self.f.path(&pb, name);
            var manifest: Buf = .{};
            try t.expectEqual(@as(i32, 0), rural_grove_snapshot(owner, p.ptr, p.len, null, 0, 0, &manifest));
            rural_grove_buf_free(manifest);
        }
        try t.expectEqual(@as(i32, 0), FollowerFixture.append(owner, "a"));
        try t.expectEqual(@as(i32, 0), rural_grove_log_read(owner, "a", 1, 4, 1, &self.tail));
    }
    fn deinit(self: *RebindFixture) void {
        rural_grove_buf_free(self.tail);
        self.f.deinit();
    }
    fn rebind(self: *RebindFixture, store: []const u8, node: []const u8, flags: u32, report: *Buf) i32 {
        var pb: [4200]u8 = undefined;
        const p = self.f.path(&pb, store);
        return rural_rebind(p.ptr, p.len, node.ptr, node.len, flags, report);
    }
    /// A refused rebind: the code, an unfilled report, and (when `same`) a byte-equal store.
    fn refused(self: *RebindFixture, store: []const u8, node: []const u8, flags: u32, want: i32) !void {
        const t = std.testing;
        const before = try digestOf(t.io, self.f.tmp.dir, store);
        var report: Buf = .{ .ptr = @ptrFromInt(8), .len = 99 };
        try t.expectEqual(want, self.rebind(store, node, flags, &report));
        try t.expect(report.ptr == null and report.len == 0);
        try t.expectEqualSlices(u8, &before, &(try digestOf(t.io, self.f.tmp.dir, store)));
    }
    fn openCode(self: *RebindFixture, store: []const u8, node: []const u8) i32 {
        var pb: [4200]u8 = undefined;
        const p = self.f.path(&pb, store);
        var handle: ?*Engine = null;
        const rc = rural_grove_open_v1(p.ptr, p.len, node.ptr, node.len, &handle);
        rural_grove_close(handle);
        return rc;
    }
    /// `store_id` (hex) and node of the store's FORMAT, as `<hex>/<node>`.
    fn identity(self: *RebindFixture, store: []const u8, buf: []u8) ![]const u8 {
        const t = std.testing;
        const dir = try self.f.tmp.dir.openDir(t.io, store, .{});
        defer dir.close(t.io);
        const raw = try publication.read(t.allocator, t.io, dir, "FORMAT");
        defer t.allocator.free(raw);
        const marker = try format.decodeFormat(t.allocator, raw);
        defer marker.deinit(t.allocator);
        return std.fmt.bufPrint(buf, "{s}/{s}", .{ std.fmt.bytesToHex(marker.store_id, .lower), marker.node });
    }
    fn expectClean(self: *RebindFixture, store: []const u8) !void {
        const t = std.testing;
        var report: Buf = .{};
        defer rural_grove_buf_free(report);
        try t.expectEqual(@as(i32, 0), self.f.fsck(store, &report));
        try t.expect(std.mem.indexOf(u8, report.ptr.?[0..report.len], "\"verdict\":\"clean\"") != null);
    }
};

test "ABI 1.8 rebind: C ABI R-5: a snapshot rebound to its own node opens under that node and not under the owner's, store_id unchanged" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    var ib: [80]u8 = undefined;
    var ob: [80]u8 = undefined;
    const owner_identity = try x.identity("owner", &ob);
    try t.expectEqualStrings(owner_identity, try x.identity("snap", &ib));
    try t.expect(std.mem.endsWith(u8, owner_identity, "/a"));
    const store_id = owner_identity[0..32];
    // PLAN: the report, and not one byte or name changes.
    var want: [200]u8 = undefined;
    var report: Buf = .{};
    const before = try digestOf(t.io, x.f.tmp.dir, "snap");
    try t.expectEqual(@as(i32, 0), x.rebind("snap", "f1", 1, &report));
    try t.expectEqualStrings(try std.fmt.bufPrint(&want, "{{\"old_node\":\"a\",\"new_node\":\"f1\",\"store_id\":\"{s}\",\"marked_nodes\":[\"a\"],\"plan\":true}}", .{store_id}), report.ptr.?[0..report.len]);
    rural_grove_buf_free(report);
    report = .{};
    try t.expectEqualSlices(u8, &before, &(try digestOf(t.io, x.f.tmp.dir, "snap")));
    // As src/storage/repl_probe_test.zig shows (its answer 2): before the rebind the
    // copy opens only as the owner.
    try t.expectEqual(@as(i32, 11), x.openCode("snap", "f1"));
    // The rebind.
    try t.expectEqual(@as(i32, 0), x.rebind("snap", "f1", 0, &report));
    try t.expectEqualStrings(try std.fmt.bufPrint(&want, "{{\"old_node\":\"a\",\"new_node\":\"f1\",\"store_id\":\"{s}\",\"marked_nodes\":[\"a\"],\"plan\":false}}", .{store_id}), report.ptr.?[0..report.len]);
    rural_grove_buf_free(report);
    report = .{};
    // B2: only the node changed; the copied log and the arena are byte-equal to the origin snapshot point.
    try t.expectEqualStrings(try std.fmt.bufPrint(&want, "{s}/f1", .{store_id}), try x.identity("snap", &ib));
    try t.expect(try x.f.marked("snap", "a"));
    // B4: open_v1 under the new node is OK, under the owner's node 11.
    try t.expectEqual(@as(i32, 11), x.openCode("snap", "a"));
    {
        const e = try x.f.open("snap", "f1");
        defer rural_grove_close(e);
        var msg: [64]u8 = undefined;
        var head: u64 = 0;
        try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "a", 1, &head));
        try t.expectEqual(@as(u64, 3), head);
        // The follower appends on its own node; the copied owner log refuses (G2).
        try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "f1"));
        try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
        try t.expectEqualStrings("FollowerNode", FollowerFixture.lastError(e, &msg));
        // It still follows the owner: the tail imports.
        try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "a", x.tail, &head));
        try t.expectEqual(@as(u64, 4), head);
        try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
    }
    try t.expectEqual(@as(i32, 11), x.openCode("snap", "a"));
    try t.expectEqual(@as(i32, 0), x.openCode("snap", "f1"));
    // A second rebind to the same node is refused (11); the origin is untouched and still the owner.
    try x.refused("snap", "f1", 0, 11);
    try t.expectEqualStrings(owner_identity, try x.identity("owner", &ib));
    const owner = try x.f.open("owner", "a");
    defer rural_grove_close(owner);
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(owner, "a"));
    // The -Dgrove-v1 word is ABI 1.8 since the release candidate.
    try t.expectEqual(@as(u32, 0x00010009), rural_grove_abi_version());
}

test "ABI 1.8 rebind: C ABI R-5: two stores from one snapshot rebound to two nodes keep one store_id, refuse appends on copied logs and append on their own node" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    // Two copies of one snapshot point (same generation, same bytes).
    try x.init(&.{ "s1", "s2" });
    defer x.deinit();
    var ob: [80]u8 = undefined;
    const store_id = (try x.identity("owner", &ob))[0..32];
    var records: [2]Buf = .{ .{}, .{} };
    defer for (records) |r| rural_grove_buf_free(r);
    for ([_][]const u8{ "s1", "s2" }, [_][]const u8{ "f1", "f2" }, &records) |store, node, *record| {
        var report: Buf = .{};
        try t.expectEqual(@as(i32, 0), x.rebind(store, node, 0, &report));
        rural_grove_buf_free(report);
        var ib: [80]u8 = undefined;
        const identity = try x.identity(store, &ib);
        try t.expectEqualStrings(store_id, identity[0..32]);
        try t.expectEqualStrings(node, identity[33..]);
        const e = try x.f.open(store, node);
        defer rural_grove_close(e);
        // Counterexample 1 of REPL-0 is closed: neither copy can fork the owner's log.
        try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
        try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, node));
        try t.expectEqual(@as(i32, 0), rural_grove_log_read(e, node.ptr, node.len, 1, 1, record));
    }
    // "R-5: records appended under two rebound nodes with equal kind, at and body have different
    // hashes": seq 1, genesis prev, equal kind/at/body; the record hash binds the node.
    try t.expect(!std.mem.eql(u8, records[0].ptr.?[0..records[0].len], records[1].ptr.?[0..records[1].len]));
    try t.expectEqual(@as(i32, 11), x.openCode("s1", "f2"));
    try t.expectEqual(@as(i32, 11), x.openCode("s2", "f1"));
    // Provenance per log: a record of f1 does not verify as a record of f2.
    var head: u64 = 0;
    {
        const e = try x.f.open("s2", "f2");
        defer rural_grove_close(e);
        try t.expectEqual(@as(i32, 5), FollowerFixture.import(e, "x9", records[0], &head));
        // f2 can follow f1, and then cannot write f1.
        try t.expectEqual(@as(i32, 0), FollowerFixture.import(e, "f1", records[0], &head));
        try t.expectEqual(@as(u64, 1), head);
        try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "f1"));
    }
    // The origin pulls f1's log: it follows f1 and keeps writing its own node.
    const owner = try x.f.open("owner", "a");
    defer rural_grove_close(owner);
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(owner, "f1", records[0], &head));
    try t.expectEqual(@as(i32, 11), FollowerFixture.append(owner, "f1"));
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(owner, "a"));
}

test "ABI 1.8 rebind: C ABI R-5: a rebound store is fsck-clean before its first open, and a snapshot of it opens under the new identity" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), x.rebind("snap", "f1", 0, &report));
    rural_grove_buf_free(report);
    report = .{};
    // W1: without log/f1/COMMIT.A both fscks say "FORMAT local node missing" until the first append.
    try x.expectClean("snap");
    var ib: [80]u8 = undefined;
    var sb: [80]u8 = undefined;
    {
        const e = try x.f.open("snap", "f1");
        defer rural_grove_close(e);
        try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "f1"));
        var pb: [4200]u8 = undefined;
        const p = x.f.path(&pb, "snap2");
        try t.expectEqual(@as(i32, 0), rural_grove_snapshot(e, p.ptr, p.len, null, 0, 0, &report));
        // The manifest names the new identity.
        try t.expect(std.mem.indexOf(u8, report.ptr.?[0..report.len], "\"node\":\"f1\"") != null);
        rural_grove_buf_free(report);
        report = .{};
    }
    try x.expectClean("snap");
    // P4: the snapshot of the rebound store has the new identity, the mark, and is clean.
    try x.expectClean("snap2");
    try t.expectEqualStrings(try x.identity("snap", &ib), try x.identity("snap2", &sb));
    try t.expect(try x.f.marked("snap2", "a"));
    try t.expectEqual(@as(i32, 11), x.openCode("snap2", "a"));
    const e = try x.f.open("snap2", "f1");
    defer rural_grove_close(e);
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "f1", 2, &head));
    try t.expectEqual(@as(u64, 1), head);
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "f1"));
    try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, "a"));
}

test "ABI 1.8 rebind: C ABI code 3: a flag bit other than PLAN, an empty or invalid node, an empty path" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    for ([_]u32{ 2, 3, 4, 0x8000_0000, 0xffff_fffe }) |flags| try x.refused("snap", "f1", flags, 3);
    for ([_]u32{ 0, 1 }) |flags| {
        try x.refused("snap", "", flags, 3);
        try x.refused("snap", "f 1", flags, 3);
        try x.refused("snap", "f/1", flags, 3);
        try x.refused("snap", "n" ** 33, flags, 3);
        var report: Buf = .{ .ptr = @ptrFromInt(8), .len = 99 };
        try t.expectEqual(@as(i32, 3), rural_rebind(null, 0, "f1", 2, flags, &report));
        try t.expect(report.ptr == null and report.len == 0);
        try t.expectEqual(@as(i32, 3), rural_rebind("snap", 4, null, 2, flags, &report));
    }
    try t.expectEqual(@as(i32, 0), x.openCode("snap", "a"));
}

test "ABI 1.8 rebind: C ABI code 11: the current node, a marked target node, a target node that holds records" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    // The fixture's follower store: local node "b" (one record), log "c" (one local record),
    // log "a" imported from the owner (marked, two records).
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(x.f.follower.?, "c"));
    try t.expectEqual(@as(i32, 0), FollowerFixture.import(x.f.follower.?, "a", x.f.head, &head));
    rural_grove_close(x.f.follower);
    x.f.follower = null;
    for ([_]u32{ 0, 1 }) |flags| {
        try x.refused("follower", "b", flags, 11);
        try x.refused("follower", "a", flags, 11);
        try x.refused("follower", "c", flags, 11);
        try x.refused("snap", "a", flags, 11);
    }
    try t.expectEqual(@as(i32, 0), x.openCode("follower", "b"));
    // A node the copy never held is free: the same store rebinds to it and marks all three logs.
    var report: Buf = .{};
    defer rural_grove_buf_free(report);
    try t.expectEqual(@as(i32, 0), x.rebind("follower", "f1", 0, &report));
    try t.expect(std.mem.indexOf(u8, report.ptr.?[0..report.len], "\"marked_nodes\":[\"a\",\"b\",\"c\"]") != null);
    try x.expectClean("follower");
    const e = try x.f.open("follower", "f1");
    defer rural_grove_close(e);
    for ([_][]const u8{ "a", "b", "c" }) |node| try t.expectEqual(@as(i32, 11), FollowerFixture.append(e, node));
    try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "f1"));
}

test "ABI 1.8 rebind: C ABI code 2: a store with recovery history is refused and nothing is moved or removed" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    try x.f.tmp.dir.createDirPath(t.io, "snap/recovery/proof");
    try x.refused("snap", "f1", 0, 2);
    try x.refused("snap", "f1", 1, 2);
    try x.f.tmp.dir.deleteDir(t.io, "snap/recovery/proof");
    try x.f.tmp.dir.writeFile(t.io, .{ .sub_path = "snap/recovery/plan.intent", .data = "history bound to (store_id, a)" });
    try x.refused("snap", "f1", 0, 2);
    try x.refused("snap", "f1", 1, 2);
    try t.expectEqual(@as(usize, 30), (try x.f.tmp.dir.statFile(t.io, "snap/recovery/plan.intent", .{})).size);
}

test "ABI 1.8 rebind: C ABI code 1: a missing directory or a directory that is not a store, and nothing is created" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    try x.f.tmp.dir.createDir(t.io, "empty", .default_dir);
    try x.f.tmp.dir.createDir(t.io, "other", .default_dir);
    try x.f.tmp.dir.writeFile(t.io, .{ .sub_path = "other/data.txt", .data = "somebody's files" });
    for ([_]u32{ 0, 1 }) |flags| {
        var report: Buf = .{ .ptr = @ptrFromInt(8), .len = 99 };
        try t.expectEqual(@as(i32, 1), x.rebind("absent", "f1", flags, &report));
        try t.expect(report.ptr == null and report.len == 0);
        try t.expectError(error.FileNotFound, x.f.tmp.dir.statFile(t.io, "absent", .{}));
        try x.refused("empty", "f1", flags, 1);
        try x.refused("other", "f1", flags, 1);
        // A path through a regular file is not a store either.
        try t.expectEqual(@as(i32, 1), x.rebind("other/data.txt", "f1", flags, &report));
        try t.expect(report.ptr == null and report.len == 0);
    }
}

test "ABI 1.8 rebind: C ABI code 10: a corrupt FORMAT, heads file or COMMIT refuses and the store is unchanged" {
    if (!grove_v1) return;
    const t = std.testing;
    for ([_][]const u8{ "snap/FORMAT", "snap/log/heads.bin", "snap/log/a/COMMIT.A", "snap/log/a/COMMIT.B" }) |path| {
        var x: RebindFixture = .{};
        try x.init(&.{"snap"});
        defer x.deinit();
        var both = true;
        if (std.mem.startsWith(u8, path, "snap/log/a/")) {
            // A node keeps two slots; one valid slot is still a clean store. Break both.
            for ([_][]const u8{ "snap/log/a/COMMIT.A", "snap/log/a/COMMIT.B" }) |slot| {
                if (x.f.tmp.dir.statFile(t.io, slot, .{})) |_| {
                    try x.f.tmp.dir.writeFile(t.io, .{ .sub_path = slot, .data = "not a commit slot" });
                } else |_| both = false;
            }
            if (!std.mem.eql(u8, path, "snap/log/a/COMMIT.A") and !both) continue;
        } else try x.f.tmp.dir.writeFile(t.io, .{ .sub_path = path, .data = "not a store file" });
        try x.refused("snap", "f1", 0, 10);
        try x.refused("snap", "f1", 1, 10);
        try t.expectError(error.FileNotFound, x.f.tmp.dir.statFile(t.io, "snap/.embedder", .{}));
        try t.expectError(error.FileNotFound, x.f.tmp.dir.statFile(t.io, "snap/log/f1", .{}));
    }
}

test "ABI 1.8 rebind: C ABI code 8: LOCK held by an open handle refuses rebind and PLAN; after close it succeeds" {
    if (!grove_v1) return;
    const t = std.testing;
    var x: RebindFixture = .{};
    try x.init(&.{"snap"});
    defer x.deinit();
    {
        const e = try x.f.open("snap", "a");
        defer rural_grove_close(e);
        try x.refused("snap", "f1", 0, 8);
        try x.refused("snap", "f1", 1, 8);
        // The open owner handle is not disturbed.
        try t.expectEqual(@as(i32, 0), FollowerFixture.append(e, "a"));
    }
    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), x.rebind("snap", "f1", 1, &report));
    rural_grove_buf_free(report);
    report = .{};
    try t.expectEqual(@as(i32, 0), x.rebind("snap", "f1", 0, &report));
    rural_grove_buf_free(report);
    // And a rebound store that is open refuses the next rebind the same way.
    const e = try x.f.open("snap", "f1");
    defer rural_grove_close(e);
    try x.refused("snap", "f2", 0, 8);
}

// ---- ABI 1.9 ---- append without waiting, wait until durable (docs/rural/ABI-1.9.md).
const GroupFixture = struct {
    tmp: std.testing.TmpDir,
    path_buf: [4096]u8 = undefined,
    path_len: usize = 0,
    handle: ?*Engine = null,

    const at = "2026-12-26T00:00:00Z";
    fn init(self: *GroupFixture) !void {
        self.* = .{ .tmp = std.testing.tmpDir(.{}) };
        errdefer self.tmp.cleanup();
        self.path_len = try self.tmp.dir.realPath(std.testing.io, &self.path_buf);
        try self.open();
    }
    fn deinit(self: *GroupFixture) void {
        rural_grove_close(self.handle);
        self.tmp.cleanup();
    }
    fn open(self: *GroupFixture) !void {
        try std.testing.expectEqual(@as(i32, 0), rural_grove_open_v1(&self.path_buf, self.path_len, "local", 5, &self.handle));
    }
    fn close(self: *GroupFixture) void {
        rural_grove_close(self.handle);
        self.handle = null;
    }
    fn reopen(self: *GroupFixture) !void {
        self.close();
        try self.open();
    }
    fn soft(e: *Engine, seq: *u64) i32 {
        var receipt: Buf = .{};
        defer rural_grove_buf_free(receipt);
        const rc = rural_log_append_soft(e, "local", 5, "t", 1, at, at.len, "{\"soft\":1}", 10, &receipt, seq);
        if (rc != 0 and (receipt.len != 0 or seq.* != 0)) return -1;
        return rc;
    }
    /// `count` rows nobody waits for; the last number must be `last`.
    fn rows(e: *Engine, count: usize, last: u64) !void {
        var seq: u64 = 0;
        for (0..count) |_| try std.testing.expectEqual(@as(i32, 0), soft(e, &seq));
        try std.testing.expectEqual(last, seq);
    }
    fn mark(e: *Engine) !u64 {
        var seq: u64 = 99;
        try std.testing.expectEqual(@as(i32, 0), rural_log_durable(e, "local", 5, &seq));
        return seq;
    }
    fn refused(e: *Engine, rc: i32, want: i32, name: []const u8) !void {
        var buf: [64]u8 = undefined;
        const n = rural_grove_last_error(e, &buf, buf.len);
        try std.testing.expectEqual(want, rc);
        try std.testing.expectEqualStrings(name, buf[0..@min(n, buf.len)]);
    }
};

test "C ABI 1.9 append soft, wait, durable: the mark moves only with a wait, reads stop at it, refusals have names" {
    if (!grove_v1) return;
    const t = std.testing;
    const F = GroupFixture;
    var f: F = undefined;
    try f.init();
    defer f.deinit();
    const e = f.handle.?;
    const syncs = e.sink.file_syncs + e.sink.dir_syncs;
    try F.rows(e, 3, 3);
    try t.expectEqual(syncs, e.sink.file_syncs + e.sink.dir_syncs);
    try t.expectEqual(@as(u64, 0), try F.mark(e));
    var head: u64 = 9;
    try t.expectEqual(@as(i32, 0), rural_grove_log_head(e, "local", 5, &head));
    try t.expectEqual(@as(u64, 0), head);
    var above: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(e, "local", 5, 1, 10, &above));
    try t.expectEqual(@as(usize, 0), above.len);
    // One wait covers the rows before its number and those that were there with it.
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 2));
    try t.expectEqual(@as(u64, 3), try F.mark(e));
    try t.expect(e.sink.file_syncs + e.sink.dir_syncs > syncs); // the leader's syncs are counted
    const once = e.sink.file_syncs + e.sink.dir_syncs;
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 3));
    try t.expectEqual(once, e.sink.file_syncs + e.sink.dir_syncs);

    try F.refused(e, rural_log_wait(e, "local", 5, 4), 3, "InvalidRecord");
    try F.refused(e, rural_log_wait(e, "local", 5, 0), 3, "InvalidRecord");
    try F.refused(e, rural_log_wait(e, "other", 5, 1), 3, "InvalidRecord");
    try F.refused(e, rural_log_wait(e, "no/node", 7, 1), 3, "InvalidNode");
    try F.refused(e, rural_log_wait(e, null, 5, 1), 3, "InvalidPath");
    var seq: u64 = 7;
    var receipt: Buf = .{};
    try F.refused(e, rural_log_append_soft(e, "no/node", 7, "t", 1, F.at, F.at.len, "{}", 2, &receipt, &seq), 3, "InvalidRecord"); // as rural_log_append
    try t.expectEqual(@as(u64, 0), seq);
    try t.expectEqual(@as(usize, 0), receipt.len);
    seq = 7;
    try t.expectEqual(@as(i32, 3), rural_log_durable(e, "no/node", 7, &seq));
    try t.expectEqual(@as(u64, 0), seq);

    // A read handle sees the mark of its view and neither appends nor waits.
    try F.rows(e, 1, 4);
    var reader: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_read(&f.path_buf, f.path_len, &reader));
    defer rural_grove_close(reader);
    const r = reader.?;
    try t.expectEqual(@as(u64, 3), try F.mark(r));
    try F.refused(r, F.soft(r, &seq), 2, "Immutable");
    try F.refused(r, rural_log_wait(r, "local", 5, 1), 2, "Immutable");
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 4));
    try t.expectEqual(@as(u64, 3), try F.mark(r));
    var generation: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_refresh(r, &generation));
    try t.expectEqual(@as(u64, 4), try F.mark(r));

    // The default append is durable when it returns, also behind rows without a sync.
    try F.rows(e, 2, 6);
    try t.expectEqual(@as(i32, 0), rural_grove_log_append(e, "local", 5, "t", 1, F.at, F.at.len, "{}", 2, &receipt));
    rural_grove_buf_free(receipt);
    try t.expectEqual(@as(u64, 7), try F.mark(e));
}

test "C ABI 1.9 notify announces the mark, not the soft append" {
    if (!grove_v1 or builtin_os != .linux) return;
    const t = std.testing;
    const F = GroupFixture;
    var f: F = undefined;
    try f.init();
    defer f.deinit();
    const e = f.handle.?;
    var fd: i32 = -1;
    try t.expectEqual(@as(i32, 0), rural_grove_notify_fd(e, &fd));
    defer _ = std.os.linux.close(fd);
    const Ready = struct {
        fn now(d: i32) bool {
            var p = [1]std.os.linux.pollfd{.{ .fd = d, .events = std.os.linux.POLL.IN, .revents = 0 }};
            return std.os.linux.poll(&p, 1, 0) == 1;
        }
    };
    var before: u64 = 0;
    var after: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_notify_drain(e, &before));
    try F.rows(e, 2, 2);
    try t.expect(!Ready.now(fd));
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 2));
    try t.expect(Ready.now(fd));
    try t.expectEqual(@as(i32, 0), rural_grove_notify_drain(e, &after));
    try t.expectEqual(before + 1, after);
    // A second wait for a row already announced says nothing new.
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 1));
    try t.expect(!Ready.now(fd));
    // The commit an append makes itself, at the bound, is announced too.
    e.durable.?.config.soft_receipts = 1;
    try F.rows(e, 2, 4);
    try t.expectEqual(@as(u64, 3), try F.mark(e));
    try t.expect(Ready.now(fd));
}

/// Holds, or breaks, the first file sync of the next group.
const GroupGate = struct {
    io: Io,
    fail: bool,
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    fn visit(ctx: *const anyopaque, point: faultio.Point, ordinal: u64) faultio.Action {
        _ = ordinal;
        const self: *GroupGate = @ptrCast(@alignCast(@constCast(ctx)));
        if (point != .file_sync or self.entered.isSet()) return .proceed;
        self.entered.set(self.io);
        self.release.waitUncancelable(self.io);
        return if (self.fail) .sync_failure else .proceed;
    }
    fn waiter(e: *Engine, seq: u64, rc: *i32) void {
        rc.* = rural_log_wait(e, "local", 5, seq);
    }
};

test "C ABI 1.9 other calls go on while a wait is at the disk, and nothing is called durable before its sync" {
    if (!grove_v1) return;
    const t = std.testing;
    const F = GroupFixture;
    var f: F = undefined;
    try f.init();
    defer f.deinit();
    const e = f.handle.?;
    try F.rows(e, 2, 2);
    var gate = GroupGate{ .io = e.threaded.io(), .fail = false };
    e.durable.?.fault = .{ .context = &gate, .callback = GroupGate.visit };
    defer e.durable.?.fault = .{};
    var rc: i32 = -1;
    const thread = try std.Thread.spawn(.{}, GroupGate.waiter, .{ e, 2, &rc });
    var joined = false;
    defer if (!joined) {
        gate.release.set(gate.io);
        thread.join();
    };
    gate.entered.waitUncancelable(gate.io);
    try t.expect(e.mutex.tryLock());
    e.mutex.unlock(gate.io);
    try F.rows(e, 2, 4);
    try t.expectEqual(@as(u64, 0), try F.mark(e));
    try t.expect(!gate.release.isSet());
    gate.release.set(gate.io);
    thread.join();
    joined = true;
    try t.expectEqual(@as(i32, 0), rc);
    try t.expectEqual(@as(u64, 2), try F.mark(e));
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 4));
    try t.expectEqual(@as(u64, 4), try F.mark(e));
}

/// Native counterparts of AckBeforeMark, FailedSyncAcks and WakeWrongWriter.
const ReplayMarkControl = struct {
    const Case = enum { early_ack, failed_sync, wrong_wake };
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
    const target = 2;

    io: Io,
    scenario: Case,
    broken: bool,
    first_sync: Io.Event = .unset,
    release_first: Io.Event = .unset,
    parked_or_done: Io.Event = .unset,
    second_sync_or_done: Io.Event = .unset,
    release_second: Io.Event = .unset,
    done: Io.Event = .unset,
    rc: i32 = -1,

    fn node(scenario: Case) []const u8 {
        return if (scenario == .wrong_wake) "other" else "local";
    }

    fn fault(ctx: *const anyopaque, point: faultio.Point, ordinal: u64) faultio.Action {
        const self: *ReplayMarkControl = @ptrCast(@alignCast(@constCast(ctx)));
        // Both existing segments have room for a second row, so each flight's file
        // sync takes place after its frame write and before its published slot.
        if (point != .file_sync) return .proceed;
        if (ordinal == 1) {
            self.first_sync.set(self.io);
            self.release_first.waitUncancelable(self.io);
            if (self.scenario == .failed_sync) return .sync_failure;
        } else if (ordinal == 2) {
            self.second_sync_or_done.set(self.io);
            self.release_second.waitUncancelable(self.io);
        }
        return .proceed;
    }

    fn inject(ctx: *anyopaque, point: receipt_log.WaitTestPoint, name: []const u8, seq: u64) bool {
        const self: *ReplayMarkControl = @ptrCast(@alignCast(ctx));
        if (seq != target or !std.mem.eql(u8, name, node(self.scenario))) return false;
        switch (point) {
            .before_park => {
                if (self.broken and self.scenario == .early_ack and self.first_sync.isSet()) return true;
                self.parked_or_done.set(self.io);
            },
            .after_wake => return self.broken and self.scenario == .wrong_wake,
            .poisoned => return self.broken and self.scenario == .failed_sync,
        }
        return false;
    }

    fn competitor(self: *ReplayMarkControl, engine: *Engine) void {
        const name = node(self.scenario);
        self.rc = rural_log_wait(engine, name.ptr, name.len, target);
        self.done.set(self.io);
        self.parked_or_done.set(self.io);
        self.second_sync_or_done.set(self.io);
    }

    fn append(e: *Engine, name: []const u8, seq: u64) !void {
        var receipt: Buf = .{};
        defer rural_grove_buf_free(receipt);
        var assigned: u64 = 0;
        const at = GroupFixture.at;
        try std.testing.expectEqual(@as(i32, 0), rural_log_append_soft(e, name.ptr, name.len, "t", 1, at, at.len, "{}", 2, &receipt, &assigned));
        try std.testing.expectEqual(seq, assigned);
    }

    fn readMark(f: *GroupFixture, name: []const u8) !u64 {
        var reader: ?*Engine = null;
        try std.testing.expectEqual(@as(i32, 0), rural_grove_open_read(&f.path_buf, f.path_len, &reader));
        defer rural_grove_close(reader);
        var seq: u64 = 0;
        try std.testing.expectEqual(@as(i32, 0), rural_log_durable(reader.?, name.ptr, name.len, &seq));
        return seq;
    }

    fn run(scenario: Case, broken: bool) !void {
        const t = std.testing;
        var f: GroupFixture = undefined;
        try f.init();
        defer f.deinit();
        const e = f.handle.?;
        const name = node(scenario);
        try append(e, "local", 1);
        try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 1));
        if (scenario == .wrong_wake) {
            try append(e, name, 1);
            try t.expectEqual(@as(i32, 0), rural_log_wait(e, name.ptr, name.len, 1));
        }
        try append(e, "local", target);

        var control: ReplayMarkControl = .{ .io = e.threaded.io(), .scenario = scenario, .broken = broken };
        var early_rc: ?i32 = null;
        var leader_rc: i32 = -1;
        var cut: u64 = undefined;
        {
            e.durable.?.wait_test = .{ .context = &control, .ack = inject };
            e.durable.?.fault = .{ .context = &control, .callback = fault };
            defer {
                e.durable.?.wait_test = null;
                e.durable.?.fault = .{};
            }

            const leader = try std.Thread.spawn(.{}, GroupGate.waiter, .{ e, target, &leader_rc });
            var other: ?std.Thread = null;
            defer {
                control.release_first.set(control.io);
                control.release_second.set(control.io);
                leader.join();
                if (other) |thread| thread.join();
            }

            try control.first_sync.waitTimeout(control.io, timeout);
            if (scenario == .wrong_wake) try append(e, name, target);
            other = try std.Thread.spawn(.{}, competitor, .{ &control, e });
            try control.parked_or_done.waitTimeout(control.io, timeout);

            if (scenario != .early_ack) {
                // The competitor must be waiting when the leader broadcasts.
                try t.expect(!control.done.isSet());
                control.release_first.set(control.io);
                if (scenario == .wrong_wake) {
                    try control.second_sync_or_done.waitTimeout(control.io, timeout);
                    try t.expectEqual(@as(u64, target), try readMark(&f, "local"));
                } else {
                    try control.done.waitTimeout(control.io, timeout);
                }
            }
            cut = try readMark(&f, name);
            if (control.done.isSet()) early_rc = control.rc;
        }

        // Check the answer against the cut held at the time. Reopening a
        // poisoned writer can recover a complete row that nobody acknowledged.
        try t.expectEqual(@as(i32, if (scenario == .failed_sync) 12 else 0), leader_rc);
        try t.expectEqual(@as(u64, 1), cut);
        if (early_rc == 0 and target > cut) return error.AckAboveMark;
        if (scenario == .failed_sync) {
            try t.expectEqual(@as(?i32, 12), early_rc);
            try f.reopen();
            const recovered = try readMark(&f, name);
            try t.expect(recovered == cut or recovered == target);
        } else {
            try t.expectEqual(@as(?i32, null), early_rc);
            try t.expectEqual(@as(i32, 0), control.rc);
            try f.reopen();
            try t.expectEqual(@as(u64, target), try readMark(&f, name));
        }
    }
};

test "C ABI 1.9 replay mark controls reject acknowledgments for written but unsynced rows" {
    if (!grove_v1) return;
    try ReplayMarkControl.run(.early_ack, false);
    try std.testing.expectError(error.AckAboveMark, ReplayMarkControl.run(.early_ack, true));
}

test "C ABI 1.9 replay mark controls reject acknowledgments after a failed sync" {
    if (!grove_v1) return;
    try ReplayMarkControl.run(.failed_sync, false);
    try std.testing.expectError(error.AckAboveMark, ReplayMarkControl.run(.failed_sync, true));
}

test "C ABI 1.9 replay mark controls reject wakeups for another writer's flight" {
    if (!grove_v1) return;
    try ReplayMarkControl.run(.wrong_wake, false);
    try std.testing.expectError(error.AckAboveMark, ReplayMarkControl.run(.wrong_wake, true));
}

test "C ABI 1.9 sixteen independent writers share one durable barrier" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: GroupFixture = undefined;
    try f.init();
    defer f.deinit();
    const engine = f.handle.?;
    const io = engine.threaded.io();
    const Writer = struct {
        ready: Io.Event = .unset,
        seq: u64 = 0,
        mark: u64 = 0,
        result: i32 = -1,

        fn run(self: *@This(), e: *Engine, release: *Io.Event) void {
            const runtime = e.threaded.io();
            self.result = GroupFixture.soft(e, &self.seq);
            self.ready.set(runtime);
            release.waitUncancelable(runtime);
            if (self.result != 0) return;
            self.result = rural_log_wait(e, "local", 5, self.seq);
            if (self.result == 0) self.result = rural_log_durable(e, "local", 5, &self.mark);
        }
    };
    var writers: [16]Writer = @splat(.{});
    var release: Io.Event = .unset;
    var threads: [writers.len]std.Thread = undefined;
    var spawned: usize = 0;
    const before = engine.durable.?.group_commits;
    {
        defer {
            release.set(io);
            for (threads[0..spawned]) |thread| thread.join();
        }
        for (&writers) |*writer| {
            threads[spawned] = try std.Thread.spawn(.{}, Writer.run, .{ writer, engine, &release });
            spawned += 1;
        }
        for (&writers) |*writer| writer.ready.waitUncancelable(io);
        try t.expectEqual(@as(u64, 0), try GroupFixture.mark(engine));
    }
    var seen: [writers.len]bool = @splat(false);
    for (writers) |writer| {
        try t.expectEqual(@as(i32, 0), writer.result);
        try t.expect(writer.seq > 0 and writer.seq <= writers.len);
        const index: usize = @intCast(writer.seq - 1);
        try t.expect(!seen[index]);
        seen[index] = true;
        try t.expectEqual(@as(u64, writers.len), writer.mark);
    }
    try t.expectEqual(before + 1, engine.durable.?.group_commits);
    try f.reopen();
    try t.expectEqual(@as(u64, writers.len), try GroupFixture.mark(f.handle.?));
}

test "C ABI 1.9 a failed sync is an error for every waiter and the handle serves no more until it is opened again" {
    if (!grove_v1) return;
    const t = std.testing;
    const F = GroupFixture;
    var f: F = undefined;
    try f.init();
    defer f.deinit();
    const e = f.handle.?;
    try F.rows(e, 1, 1);
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 1));
    try F.rows(e, 16, 17);
    var gate = GroupGate{ .io = e.threaded.io(), .fail = true };
    e.durable.?.fault = .{ .context = &gate, .callback = GroupGate.visit };
    var rcs: [16]i32 = @splat(-1);
    var threads: [16]std.Thread = undefined;
    var spawned: usize = 0;
    {
        defer {
            gate.release.set(gate.io);
            for (threads[0..spawned]) |thread| thread.join();
        }
        for (&threads, &rcs, 0..) |*thread, *rc, i| {
            thread.* = try std.Thread.spawn(.{}, GroupGate.waiter, .{ e, 2 + i, rc });
            spawned += 1;
        }
        gate.entered.waitUncancelable(gate.io);
    }
    for (rcs) |rc| try t.expectEqual(@as(i32, 12), rc);
    try t.expect(e.outcome_unknown >= 16);
    var seq: u64 = 0;
    try F.refused(e, rural_log_wait(e, "local", 5, 1), 12, "AppendOutcomeUnknown"); // durable, but this handle says no more
    try F.refused(e, rural_log_durable(e, "local", 5, &seq), 12, "AppendOutcomeUnknown");
    try F.refused(e, F.soft(e, &seq), 12, "AppendOutcomeUnknown");
    try F.refused(e, rural_grove_barrier(e), 12, "AppendOutcomeUnknown");
    try f.reopen();
    // The one row somebody was told about is there; the others may be there or not.
    try t.expect(try F.mark(f.handle.?) >= 1);
    const next = try F.mark(f.handle.?) + 1;
    try F.rows(f.handle.?, 1, next);
    try t.expectEqual(@as(i32, 0), rural_log_wait(f.handle.?, "local", 5, next));
}

test "C ABI 1.9 close, barrier, checkpoint, cas, scan, snapshot and reclaim make waiting rows durable first" {
    if (!grove_v1) return;
    const t = std.testing;
    const F = GroupFixture;
    var f: F = undefined;
    try f.init();
    defer f.deinit();
    try F.rows(f.handle.?, 3, 3);
    try f.reopen(); // nobody waited, no error could be told: close loses none
    const e = f.handle.?;
    try t.expectEqual(@as(u64, 3), try F.mark(e));

    try F.rows(e, 1, 4);
    try t.expectEqual(@as(i32, 0), rural_grove_barrier(e));
    try t.expectEqual(@as(u64, 4), try F.mark(e));
    try F.rows(e, 1, 5);
    try t.expectEqual(@as(i32, 0), rural_grove_checkpoint(e));
    try t.expectEqual(@as(u64, 5), try F.mark(e));

    var value: [34]u8 = @splat(0);
    value[0..2].* = .{ 0x1e, 0x20 };
    var has: i32 = 0;
    var current: [34]u8 = undefined;
    try F.rows(e, 1, 6);
    try t.expectEqual(@as(i32, 0), rural_grove_cas(e, "k", 1, null, &value, &has, &current));
    try t.expectEqual(@as(u64, 6), try F.mark(e));
    const alone = e.max_cas_bytes; // the swap is not charged with the rows it waited for
    try F.rows(e, 100, 106);
    const op = CasOp{ .key = "m", .key_len = 1, .has_expected = 0, .expected = value, .has_new = 1, .new = value };
    var index: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_cas_all(e, @ptrCast(&op), 1, &index, &has, &current));
    try t.expectEqual(@as(u64, 106), try F.mark(e));
    try t.expect(e.max_cas_bytes < alone + 100 * 48);

    // A page taken before a soft append belongs to an older state than the next one.
    var generation: u64 = 0;
    var records: Buf = .{};
    var more: i32 = 0;
    try F.rows(e, 1, 107);
    try t.expectEqual(@as(i32, 0), rural_grove_scan(e, 2, null, 0, 1, &generation, &records, &more));
    rural_grove_buf_free(records);
    try t.expectEqual(@as(u64, 107), try F.mark(e));
    try F.rows(e, 1, 108);
    try F.refused(e, rural_grove_scan(e, 2, null, 0, 1, &generation, &records, &more), 8, "ScanChanged");

    var plan: Buf = .{};
    var hash: [34]u8 = undefined;
    var report: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_plan(e, 4, null, 0, &plan, &hash));
    rural_grove_buf_free(plan);
    try t.expectEqual(@as(u64, 108), try F.mark(e));
    try F.rows(e, 1, 109);
    try t.expectEqual(@as(i32, 0), rural_grove_reclaim_apply(e, &hash, &report));
    rural_grove_buf_free(report);
    try t.expectEqual(@as(u64, 109), try F.mark(e));

    // The copy holds the rows, opens and is clean.
    var other = t.tmpDir(.{});
    defer other.cleanup();
    var dest: [4096]u8 = undefined;
    const base = try other.dir.realPath(t.io, &dest);
    @memcpy(dest[base..][0..5], "/copy");
    try F.rows(e, 1, 110);
    try t.expectEqual(@as(i32, 0), rural_grove_snapshot(e, &dest, base + 5, null, 0, 0, &report));
    rural_grove_buf_free(report);
    try t.expectEqual(@as(u64, 110), try F.mark(e));
    try t.expectEqual(@as(i32, 0), rural_grove_fsck(&dest, base + 5, 0, &report));
    rural_grove_buf_free(report);
    var copy: ?*Engine = null;
    try t.expectEqual(@as(i32, 0), rural_grove_open_v1(&dest, base + 5, "local", 5, &copy));
    defer rural_grove_close(copy);
    try t.expectEqual(@as(u64, 110), try F.mark(copy.?));
}

test "C ABI 1.9 waits, appends, swaps, scans, snapshots and barriers beside each other lose nothing" {
    if (!grove_v1) return;
    const t = std.testing;
    const F = GroupFixture;
    var f: F = undefined;
    try f.init();
    defer f.deinit();
    const Worker = struct {
        const rounds = 40;
        fn write(e: *Engine, bad: *std.atomic.Value(u32)) void {
            for (0..rounds) |_| {
                var seq: u64 = 0;
                var mark: u64 = 0;
                if (F.soft(e, &seq) != 0 or rural_log_wait(e, "local", 5, seq) != 0 or
                    rural_log_durable(e, "local", 5, &mark) != 0 or mark < seq) _ = bad.fetchAdd(1, .monotonic);
            }
        }
        fn others(e: *Engine, dir: []const u8, bad: *std.atomic.Value(u32)) void {
            for (0..rounds / 4) |i| {
                var out: Buf = .{};
                if (rural_grove_log_append(e, "peer", 4, "t", 1, F.at, F.at.len, "{}", 2, &out) != 0) _ = bad.fetchAdd(1, .monotonic);
                rural_grove_buf_free(out);
                if (rural_grove_barrier(e) != 0) _ = bad.fetchAdd(1, .monotonic);
                var generation: u64 = 0;
                var more: i32 = 0;
                if (rural_grove_scan(e, 2, null, 0, 10, &generation, &out, &more) != 0) _ = bad.fetchAdd(1, .monotonic);
                rural_grove_buf_free(out);
                if (rural_grove_stats(e, 1, &out) != 0) _ = bad.fetchAdd(1, .monotonic);
                rural_grove_buf_free(out);
                if (i % 5 == 0) {
                    var path: [4200]u8 = undefined;
                    const dest = std.fmt.bufPrint(&path, "{s}/s{d}", .{ dir, i }) catch unreachable;
                    if (rural_grove_snapshot(e, dest.ptr, dest.len, null, 0, 0, &out) != 0) _ = bad.fetchAdd(1, .monotonic);
                    rural_grove_buf_free(out);
                    if (rural_grove_fsck(dest.ptr, dest.len, 0, &out) != 0) _ = bad.fetchAdd(1, .monotonic);
                    rural_grove_buf_free(out);
                }
            }
        }
    };
    var other = t.tmpDir(.{});
    defer other.cleanup();
    var dir: [4096]u8 = undefined;
    const n = try other.dir.realPath(t.io, &dir);
    var bad = std.atomic.Value(u32).init(0);
    var threads: [9]std.Thread = undefined;
    var spawned: usize = 0;
    {
        defer for (threads[0..spawned]) |thread| thread.join();
        for (0..8) |i| {
            threads[i] = try std.Thread.spawn(.{}, Worker.write, .{ f.handle.?, &bad });
            spawned += 1;
        }
        threads[8] = try std.Thread.spawn(.{}, Worker.others, .{ f.handle.?, dir[0..n], &bad });
        spawned += 1;
    }
    try t.expectEqual(@as(u32, 0), bad.load(.monotonic));
    try f.reopen();
    try t.expectEqual(@as(u64, 8 * Worker.rounds), try F.mark(f.handle.?));
}

// ---- The body of an append (docs/rural/ABI-1.9.md, "The body of a row") ----
const BodyDoor = struct {
    const Append = enum { hard, soft };
    fn append(e: *Engine, how: Append, body: []const u8) i32 {
        var receipt: Buf = .{};
        defer rural_grove_buf_free(receipt);
        var seq: u64 = 0;
        const at = GroupFixture.at;
        const rc = switch (how) {
            .hard => rural_grove_log_append(e, "local", 5, "t", 1, at, at.len, body.ptr, body.len, &receipt),
            .soft => rural_log_append_soft(e, "local", 5, "t", 1, at, at.len, body.ptr, body.len, &receipt, &seq),
        };
        // A refusal hands out neither a receipt nor a number.
        if (rc != 0 and (receipt.len != 0 or seq != 0)) return -1;
        return rc;
    }
    /// Names and bytes of every file in the store.
    fn image(dir: Io.Dir) ![32]u8 {
        const t = std.testing;
        var walker = try dir.walk(t.allocator);
        defer walker.deinit();
        var sum: [32]u8 = @splat(0);
        while (try walker.next(t.io)) |entry| {
            var hash = std.crypto.hash.sha2.Sha256.init(.{});
            hash.update(entry.path);
            if (entry.kind == .file) {
                const data = try dir.readFileAlloc(t.io, entry.path, t.allocator, .unlimited);
                defer t.allocator.free(data);
                hash.update(&.{0});
                hash.update(data);
            }
            var one: [32]u8 = undefined;
            hash.final(&one);
            for (&sum, one) |*x, y| x.* ^= y; // the order of a walk is not fixed
        }
        return sum;
    }
    fn check(path: []const u8) i32 {
        var report: Buf = .{};
        defer rural_grove_buf_free(report);
        return rural_grove_fsck(path.ptr, path.len, 0, &report);
    }
    fn nested(comptime depth: usize) []const u8 {
        return "{\"a\":" ++ "[" ** (depth - 1) ++ "]" ** (depth - 1) ++ "}";
    }
    const wrong = [_][]const u8{
        "{\"b\":1,\"a\":2}", // keys not sorted
        "{\"a\":{\"z\":0,\"b\":1}}", // the same, further in
        "{\"a\":1,\"a\":2}", // a key twice
        "{\"a\": 1}", // white space
        "{\"a\":1}\n",
        "{\"a\":\"\\x\"}", // a broken escape
        "{\"a\":\"\\u00\"}",
        nested(65),
    };
    const right = [_][]const u8{ "{}", "{\"a\":2,\"b\":1}", "{\"a\":\"a b\\n\"}", nested(64) };
    /// One record as another store would send it, encoded for rural_log_import.
    fn record(node: []const u8, body: []const u8) ![]u8 {
        const a = std.testing.allocator;
        const hash = try receipt_log.v1.chainHash(a, node, 1, receipt_log.genesis, "t", GroupFixture.at, body);
        return receipt_log.encode(a, .{ .seq = 1, .prev = receipt_log.genesis, .hash = hash, .kind = "t", .at = GroupFixture.at, .body = body });
    }
};

test "C ABI append body: what the checker calls corrupt is refused and leaves the store byte for byte" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: GroupFixture = undefined;
    try f.init();
    defer f.deinit();
    const path = f.path_buf[0..f.path_len];
    var dir = try f.tmp.dir.openDir(t.io, ".", .{ .iterate = true });
    defer dir.close(t.io);
    const e = f.handle.?;
    var rows: u64 = 0;
    for ([_]BodyDoor.Append{ .hard, .soft }) |how| {
        for (BodyDoor.right) |body| {
            try t.expectEqual(@as(i32, 0), BodyDoor.append(e, how, body));
            rows += 1;
        }
        try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, rows));
        const before = try BodyDoor.image(dir);
        const generation = e.generation;
        for (BodyDoor.wrong) |body| {
            try GroupFixture.refused(e, BodyDoor.append(e, how, body), 3, "InvalidRecord");
            try t.expectEqual(before, try BodyDoor.image(dir));
        }
        try t.expectEqual(generation, e.generation);
        try t.expectEqual(rows, try GroupFixture.mark(e));
        // The refused rows took no number: the next one follows the last good row.
        try t.expectEqual(@as(i32, 0), BodyDoor.append(e, how, "{}"));
        rows += 1;
        try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, rows));
        try t.expectEqual(rows, try GroupFixture.mark(e));
    }
    f.close();
    try t.expectEqual(@as(i32, 0), BodyDoor.check(path));
    try f.open();
    try t.expectEqual(rows, try GroupFixture.mark(f.handle.?));
}

test "C ABI append body: an existing history with such a body is imported, opened, read and continued" {
    if (!grove_v1) return;
    const t = std.testing;
    var f: GroupFixture = undefined;
    try f.init();
    defer f.deinit();
    const old = BodyDoor.wrong[0];
    // An older library let this row in: write it below the door.
    receipt_log.freeReceipt(gpa, try f.handle.?.durable.?.append("local", "t", GroupFixture.at, old));
    const sent = try BodyDoor.record("peer", old);
    defer t.allocator.free(sent);
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), rural_grove_log_import(f.handle.?, "peer", 4, sent.ptr, sent.len, &head));
    try t.expectEqual(@as(u64, 1), head);
    try f.reopen();
    const e = f.handle.?;
    var rows: Buf = .{};
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(e, "peer", 4, 1, 9, &rows));
    try t.expectEqualSlices(u8, sent, rows.ptr.?[0..rows.len]);
    rural_grove_buf_free(rows);
    try t.expectEqual(@as(i32, 0), rural_grove_log_read(e, "local", 5, 1, 9, &rows));
    try t.expectEqualStrings(old, (try receipt_log.decode(rows.ptr.?[0..rows.len])).receipt.body);
    rural_grove_buf_free(rows);
    try t.expectEqual(@as(i32, 0), BodyDoor.append(e, .hard, "{\"a\":2,\"b\":1}"));
    try t.expectEqual(@as(i32, 0), BodyDoor.append(e, .soft, "{}"));
    try t.expectEqual(@as(i32, 0), rural_log_wait(e, "local", 5, 3));
    f.close();
    // Readable, and still named by the checker.
    try t.expectEqual(@as(i32, 10), BodyDoor.check(f.path_buf[0..f.path_len]));
}

/// Seeded bodies: about half canonical, the others with one or more faults.
const BodyMaker = struct {
    r: std.Random,
    out: std.ArrayList(u8) = .empty,
    dirty: bool = false,
    const keys = [_][]const u8{ "a", "a1", "a_b", "b", "key", "z" };
    const good = [_][]const u8{ "", "x y", "\\n", "\\\"", "\\\\", "\\u0000", "\\u001f", "é", "/" };
    const bad = [_][]const u8{ "\\x", "\\/", "\\u00", "\\u001F", "\\u000a", "\\u0061", "\n", "\xff", "\\" };
    const good_numbers = [_][]const u8{ "0", "-1", "17", "9007199254740991", "true", "false", "null" };
    const bad_numbers = [_][]const u8{ "-0", "01", "1.0", "1e3", "9007199254740992", "+1", "True", "nul", "" };

    fn put(self: *BodyMaker, text: []const u8) !void {
        try self.out.appendSlice(std.testing.allocator, text);
    }
    fn fault(self: *BodyMaker) bool {
        return self.dirty and self.r.uintLessThan(u8, 8) == 0;
    }
    fn pick(self: *BodyMaker, from: []const []const u8) []const u8 {
        return from[self.r.uintLessThan(usize, from.len)];
    }
    fn gap(self: *BodyMaker) !void {
        if (self.fault()) try self.put(self.pick(&.{ " ", "\t", "\n" }));
    }
    fn object(self: *BodyMaker, depth: usize) anyerror!void {
        try self.put("{");
        var first = true;
        const shuffled = self.fault();
        for (0..keys.len) |i| {
            if (self.r.boolean()) continue;
            if (!first) try self.put(",");
            first = false;
            try self.gap();
            try self.put("\"");
            try self.put(if (self.fault()) self.pick(&.{ "A", "", "a-b", "1a" }) else if (shuffled) self.pick(&keys) else keys[i]);
            try self.put("\":");
            try self.value(depth + 1);
        }
        if (self.fault()) try self.put(",");
        try self.put("}");
    }
    fn value(self: *BodyMaker, depth: usize) anyerror!void {
        switch (self.r.uintLessThan(u8, if (depth > 3) 2 else 4)) {
            0 => try self.put(if (self.fault()) self.pick(&bad_numbers) else self.pick(&good_numbers)),
            1 => {
                try self.put("\"");
                try self.put(if (self.fault()) self.pick(&bad) else self.pick(&good));
                try self.put("\"");
            },
            2 => try self.object(depth),
            else => {
                try self.put("[");
                for (0..self.r.uintLessThan(usize, 3)) |i| {
                    if (i != 0) try self.put(",");
                    try self.value(depth + 1);
                }
                try self.put("]");
            },
        }
    }
    fn next(self: *BodyMaker) ![]const u8 {
        self.out.clearRetainingCapacity();
        self.dirty = self.r.boolean();
        if (self.r.uintLessThan(u8, 32) == 0) {
            const depth = self.r.intRangeAtMost(usize, 60, 68);
            try self.put("{\"a\":");
            try self.out.appendNTimes(std.testing.allocator, '[', depth - 1);
            try self.out.appendNTimes(std.testing.allocator, ']', depth - 1);
            try self.put("}");
        } else try self.object(0);
        if (self.dirty and self.r.uintLessThan(u8, 4) == 0) // one byte changed anywhere
            self.out.items[self.r.uintLessThan(usize, self.out.items.len)] = self.r.int(u8);
        return self.out.items;
    }
};

/// One chain of every body of a block that the format can hold, let in by import: the checker names
/// each row of it that is corrupt, and those must be the rows whose body the appends refused.
const BodyBlock = struct {
    const size = 1000; // a report of the checker holds at most 1024 findings
    chain: std.ArrayList(u8) = .empty,
    refused: std.AutoHashMapUnmanaged(u64, void) = .empty,
    prev: receipt_log.Hash = receipt_log.genesis,
    seq: u64 = 0,

    fn deinit(self: *BodyBlock) void {
        self.chain.deinit(std.testing.allocator);
        self.refused.deinit(std.testing.allocator);
    }
    fn add(self: *BodyBlock, body: []const u8, rc: i32) !void {
        const a = std.testing.allocator;
        const hash = try receipt_log.v1.chainHash(a, "peer", self.seq + 1, self.prev, "t", GroupFixture.at, body);
        self.seq += 1;
        if (rc != 0) try self.refused.put(a, self.seq, {});
        const row = try receipt_log.encode(a, .{ .seq = self.seq, .prev = self.prev, .hash = hash, .kind = "t", .at = GroupFixture.at, .body = body });
        defer a.free(row);
        try self.chain.appendSlice(a, row);
        self.prev = hash;
    }
    fn compare(self: *BodyBlock) !void {
        const t = std.testing;
        const a = t.allocator;
        var f: GroupFixture = undefined;
        try f.init();
        defer f.deinit();
        var head: u64 = 0;
        try t.expectEqual(@as(i32, 0), rural_grove_log_import(f.handle.?, "peer", 4, self.chain.items.ptr, self.chain.items.len, &head));
        try t.expectEqual(self.seq, head);
        f.close();
        var root = try f.tmp.dir.openDir(t.io, ".", .{ .iterate = true });
        defer root.close(t.io);
        var report = try @import("storage/grove_fsck.zig").Codec(format).check(a, t.io, root, .{ .report_limit = size });
        defer report.deinit();
        for (report.findings.items) |finding| {
            try t.expectEqualStrings("receipt sequence/hash/canonical payload", finding.invariant);
            const segment = try root.readFileAlloc(t.io, finding.path, a, .unlimited);
            defer a.free(segment);
            const row = (try receipt_log.decode(segment[@as(usize, @intCast(finding.offset.?)) + 64 ..])).receipt; // after the frame header
            errdefer std.debug.print("corrupt for the checker, accepted by the append: {s}\n", .{row.body});
            try t.expect(self.refused.remove(row.seq));
        }
        try t.expectEqual(@as(u32, 0), self.refused.count()); // refused, but clean for the checker
    }
};

test "C ABI append body: 10,000 seeded bodies are accepted if and only if the checker is clean" {
    if (!grove_v1) return;
    const t = std.testing;
    var door: GroupFixture = undefined; // gets the appends
    try door.init();
    defer door.deinit();
    const e = door.handle.?;
    var prng = std.Random.DefaultPrng.init(0x1226_04);
    var maker = BodyMaker{ .r = prng.random() };
    defer maker.out.deinit(t.allocator);
    var accepted: usize = 0;
    var corrupt: usize = 0;
    var unheld: usize = 0; // no row of the format: an import refuses them too
    for (0..10_000 / BodyBlock.size) |_| {
        var block = BodyBlock{};
        defer block.deinit();
        for (0..BodyBlock.size) |i| {
            const body = try maker.next();
            const rc = BodyDoor.append(e, .soft, body);
            errdefer std.debug.print("body rc={d}: {s}\n", .{ rc, body });
            try t.expect(rc == 0 or rc == 3);
            // Both appends give one answer. An accepted hard one costs its own sync: a part of them.
            if (rc != 0 or i % 200 == 0) try t.expectEqual(rc, BodyDoor.append(e, .hard, body));
            block.add(body, rc) catch |err| {
                try t.expectEqual(error.InvalidRecord, err);
                try t.expectEqual(@as(i32, 3), rc);
                unheld += 1;
                continue;
            };
            if (rc == 0) accepted += 1 else corrupt += 1;
        }
        try block.compare();
    }
    try t.expectEqual(@as(usize, 10_000), accepted + corrupt + unheld);
    try t.expect(accepted > 2500 and corrupt > 1250 and unheld > 0);
    door.close();
    try t.expectEqual(@as(i32, 0), BodyDoor.check(door.path_buf[0..door.path_len]));
}
