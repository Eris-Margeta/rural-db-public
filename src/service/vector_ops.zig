//! Canopy CV-08: the service operations over the vector store (master spec chapter 21 section 10,
//! section 7.1, 7.2, 7.5, 7.6, 7.8, section 8 item 4, section 11.2 items 5, 7, 8; RF-187, RF-188).
//!
//! Operations: `define_vector_space`, `define_vector_index`, `vector_put`, `vector_delete` (commands);
//! `vector_search` (class `exact` only), `vector_score`, `vector_status` (queries). `vector_proof`
//! and the bounded/approximate classes are not implemented; a request for another class
//! is the typed refusal `ClassUnsupported`, never served as exact (VEC-1 section 10: "a class is
//! never silently downgraded or upgraded").
//!
//! ## Step 1: how a command reaches the durable cut, and the publish port bound to it
//!
//! Trace through src/service/application.zig (line numbers of this revision):
//!   1. `Application.dispatch` -> `dispatchCore` -> `dispatchOwned` -> `handle`. `handle` refuses a
//!      command from a principal without `can_write` or that is neither the owner nor a fixture
//!      (Forbidden), parses the protocol-2 envelope (store, session, receipt_epoch, request_id,
//!      branch_id, operation, arguments) and, for a vector operation, calls `vectorRequest`.
//!   2. A vector command becomes a `CommandWork` and goes through `submitCommand(.barrier)`: the
//!      commit queue admits it (or refuses `busy` with rejection proven) and runs it alone
//!      (`runQueued` -> `runSerial` -> `executeVectorCommand`).
//!   3. `executeVectorCommand` takes the application gate (one writer), checks the request identity
//!      against the receipt store (`Database.receipt`; a retried request id returns the committed
//!      receipt, replayed = true, and does nothing else), then calls `Service.command` here with a
//!      `CommitPath` bound to this work item.
//!   4. Every durable change goes through `CommitPath.commit`, which application.zig implements as
//!      one `Database.transact` of one `batch` command on branch 1 at its current head
//!      (src/engine/database.zig `transactObserved`): the command is encoded, staged, appended to the
//!      journal (`Journal.appendExpected`: frame write + file sync, fault points `frame_write`,
//!      `file_sync`, `acknowledge` of src/storage/grove_fault_io.zig:11) and only then published.
//!      `transact` returning is the durable cut (chapter 05 section 1); its receipt carries
//!      `durable_position` = the journal sequence. The first commit of a request uses the client's
//!      request id and logical hash, so the client receipt names the put itself; a later commit in
//!      the same request (the seal it triggers) uses an id derived from the request id.
//!
//! The PublishPort of ports.zig is bound to that path by `CommitPublish` below (VEC-1 section 7.8:
//! "the prototype service binding uses the same arena code for blobs and the service's commit path
//! for the manifest and tail"). The store (store.zig) calls `publish` exactly once per put (after
//! every check passed and every byte of memory was reserved) and once per seal (after every blob it
//! names is durable through port_arena.zig). `publish` returns only after `CommitPath.commit`
//! returned, so `vector_put` / `vector_delete` are acknowledged only after the durable cut; a refused
//! or failed commit acknowledges nothing. Recovery is the kernel's: `Database.open` replays the
//! journal, then the first request naming the space reads the committed keys back (`replay`).
//!
//! Committed keys (branch 1, under the reserved `__rural/` namespace that inventory never lists:
//! src/model/inventory.zig scans only `schema/`, documents and relations):
//!   `__rural/canopy-vector/1/<space_id hex>/space`       descriptor encoding E (rural.vector-space/1)
//!   `.../definition`                                      `rural.vector-definition/2` record
//!   `.../seq`                                             le64 highest publication seq
//!   `.../manifest`                                        current `rural.canopy.vector-manifest/1`
//!   `.../tail/<seq as 16 lowercase hex>`                  one publication: le32 n, n x (le32 len, record)
//! A publication commits `seq`, its tail key and (when it carries one) the manifest in one batch.
//! A manifest commit also deletes up to `max_tail_deletes` tail keys at or below its
//! `sealed_through` (their rows are in a truth segment the manifest names, durable before it); the
//! store ignores tail publications at or below `sealed_through` at replay (store.zig
//! replayPublication), so a deletion left for a later seal changes nothing. Truth and dead-bitmap
//! blobs are never removed here (principle 15).
//!
//! A commit that fails leaves the binding `failed`: the space's in-memory store is dropped after the
//! request, and the next request re-opens it from the committed keys, so an outcome-unknown append
//! can never leave memory and the journal disagreeing.
//!
//! ## Authority
//!
//! Every request names its partitions; they are checked against the session's grant (`Config.grants`;
//! the owner holds every partition) before any store is opened or any part is read. An unauthorised
//! partition is `Forbidden`, never an empty result. A put needs the write grant of each row's
//! partition and of the partition the id currently lives in; a delete needs the write grant of the
//! id's current partition (read from the id index, never from part bytes). Defining a space or an
//! index needs `admin`. A session without `can_write` is Forbidden for every command.
//! Search and score open only the parts of the requested partitions (store.zig `pin`,
//! search_exact.zig `Input.authorised`); `Trace` reports every partition whose rows a request may
//! read, so a test can prove that no byte of another partition was read.
//!
//! ## Limits are config (VEC-1 section 10)
//!
//! `Config` has no default for any limit: `max_dims_served`, `max_rows_per_space`, `max_put_bytes`,
//! `max_k`, `tail_seal_rows`, `tail_seal_bytes`, `exact_budget`, `search_threads` all come from the
//! embedder. Format bounds stay constants of their formats (65,536 dims, 160-byte ids). Each limit has
//! its own typed refusal, raised before any byte is written. `max_put_bytes` bounds the encoded tail
//! record bytes of one put or delete; `max_rows_per_space` bounds the ids with a current entry
//! (rows and tombstones); `max_k` bounds `k` of a search and the id count of a score; `exact_budget`
//! caps the caller's exact budget (a smaller caller budget wins); `search_threads` must be >= 1 and
//! is the most threads one exact search and one q8 table build may use (search_exact.zig takes fewer
//! for few rows; a thread reads only the parts of the requested partitions).
//!
//! ## q8 tables (store.zig; only when the definition asks for q8)
//!
//! The service builds the table of every sealed segment in memory, on the request's thread, when the
//! store is opened and after a seal (`buildTables`). Nothing is written: no blob, no catalogue record,
//! no journal byte; a table is built again after each open. A build reads the whole segment (the
//! table is the store's, not a request's); a search reads it only for the rows it may read. No answer
//! depends on a table.
//!
//! Zero cost (VEC-1 section 8 item 4): `Service.init` allocates nothing, opens no file and starts no
//! thread; the blob arena is opened on the first blob put/get (port_arena.zig), which happens only
//! after a space with an index holds rows.
const std = @import("std");
const state = @import("../engine/state.zig");
const vs = @import("../query/vector_space.zig");
const store_mod = @import("../modalities/canopy/vector/store.zig");
const ports = @import("../modalities/canopy/vector/ports.zig");
const port_arena = @import("../modalities/canopy/vector/port_arena.zig");
const d2 = @import("../modalities/canopy/vector/definition2.zig");
const se = @import("../modalities/canopy/vector/search_exact.zig");
const mf = @import("../modalities/canopy/vector/manifest.zig");
const ts = @import("../modalities/canopy/vector/truth_segment.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const ObjectMap = std.json.ObjectMap;
const Sha256 = std.crypto.hash.sha2.Sha256;
const vea = se.exact_acc;
const vl = se.label_rne;

pub const store = store_mod;
pub const space_descriptor = vs;
pub const SpaceId = vs.SpaceId;

pub const commands = [_][]const u8{ "define_vector_space", "define_vector_index", "vector_put", "vector_delete" };
pub const queries = [_][]const u8{ "vector_search", "vector_score", "vector_status" };

pub fn isCommand(operation: []const u8) bool {
    for (commands) |c| if (std.mem.eql(u8, c, operation)) return true;
    return false;
}
pub fn isQuery(operation: []const u8) bool {
    for (queries) |q| if (std.mem.eql(u8, q, operation)) return true;
    return false;
}
pub fn isOperation(operation: []const u8) bool {
    return isCommand(operation) or isQuery(operation);
}

/// Typed refusals of this module (reported as `error.vector` next to the generic code).
pub const Refusal = error{
    /// The request names a class other than `exact` (or the definition's default is not exact).
    ClassUnsupported,
    /// The space's dims exceed `max_dims_served`.
    DimsNotServed,
    /// The put would leave more than `max_rows_per_space` ids with a current entry.
    RowLimit,
    /// The encoded tail records of one put or delete exceed `max_put_bytes`.
    PutTooLarge,
    /// `k` of a search, or the id count of a score, exceeds `max_k`.
    KTooLarge,
    /// The space has no index definition yet.
    IndexMissing,
    /// The space already has another index definition.
    DefinitionExists,
    /// A base64 vector that is not N le32 words, or a malformed descriptor/definition argument.
    InvalidVector,
    /// A zero vector in a cosine space.
    ZeroNorm,
    /// Partitions of a request not strictly ascending, or empty.
    UnsortedPartitions,
    /// Invalid service configuration (a limit of zero).
    InvalidLimits,
};

/// Snake-case name of a typed vector refusal, or null when `err` is not one.
pub fn refusalName(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.ClassUnsupported => "class_unsupported",
        error.DimsNotServed => "dims_not_served",
        error.RowLimit => "row_limit",
        error.PutTooLarge => "put_too_large",
        error.KTooLarge => "k_too_large",
        error.IndexMissing => "index_missing",
        error.DefinitionExists => "definition_exists",
        error.InvalidVector => "invalid_vector",
        error.ZeroNorm => "zero_norm",
        error.UnsortedPartitions => "unsorted_partitions",
        error.DimensionMismatch => "dimension_mismatch",
        error.NonFinite => "non_finite",
        error.DuplicateId => "duplicate_id",
        error.InvalidId => "invalid_id",
        error.EmptyPut => "empty_put",
        error.StaleRevision => "stale_revision",
        else => null,
    };
}

// ---- configuration and authority ---------------------------------------------------------------

pub const Partitions = union(enum) {
    all,
    /// Strictly ascending.
    list: []const u32,

    pub fn contains(self: Partitions, p: u32) bool {
        return switch (self) {
            .all => true,
            .list => |l| std.sort.binarySearch(u32, l, p, orderU32) != null,
        };
    }
};

fn orderU32(key: u32, item: u32) std.math.Order {
    return std.math.order(key, item);
}

pub const Grant = struct {
    principal: []const u8,
    read: Partitions,
    write: Partitions = .{ .list = &.{} },
    /// May define spaces and indexes.
    admin: bool = false,
};

const owner_grant: Grant = .{ .principal = "owner", .read = .all, .write = .all, .admin = true };

pub const Session = struct {
    principal: []const u8,
    can_write: bool,
};

/// Every limit is given by the embedder (no defaults: VEC-1 section 10 "limits are config").
pub const Config = struct {
    max_dims_served: u32,
    max_rows_per_space: u64,
    max_put_bytes: u64,
    max_k: u32,
    tail_seal_rows: u32,
    tail_seal_bytes: u64,
    exact_budget: u64,
    search_threads: u32,
    /// Blob arena `blob_name` under `blob_parent`, opened lazily (port_arena.zig).
    blob_parent: std.Io.Dir,
    blob_name: []const u8,
    blob_options: port_arena.arena_mod.Options,
    /// Session grants by principal. The owner holds every partition unless listed here.
    grants: []const Grant = &.{},

    pub fn validate(self: Config) Refusal!void {
        if (self.max_dims_served == 0 or self.max_rows_per_space == 0 or self.max_put_bytes == 0 or self.max_k == 0 or
            self.tail_seal_rows == 0 or self.tail_seal_bytes == 0 or self.exact_budget == 0 or self.search_threads == 0)
            return error.InvalidLimits;
        for (self.grants) |g| {
            inline for (.{ g.read, g.write }) |ps| switch (ps) {
                .all => {},
                .list => |l| if (l.len > 1) for (l[1..], 0..) |p, i| if (p <= l[i]) return error.InvalidLimits,
            };
        }
    }

    pub fn grantOf(self: Config, principal: []const u8) ?Grant {
        for (self.grants) |g| if (std.mem.eql(u8, g.principal, principal)) return g;
        if (std.mem.eql(u8, principal, "owner")) return owner_grant;
        return null;
    }
};

/// Receives the partition of every part, tail row or scored row a request may read (tests only).
pub const Trace = struct {
    ctx: *anyopaque,
    read: *const fn (ctx: *anyopaque, partition: u32) void,
};

// ---- the commit path (implemented by application.zig) -------------------------------------------

pub const Entry = struct { key: []const u8, value: []const u8 };

pub const CommitPath = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Commit `mutations` on branch 1 as one batch; returns only after the durable cut.
        commit: *const fn (ctx: *anyopaque, mutations: []const state.Mutation) anyerror!void,
        /// Every committed entry whose key starts with `prefix`, ascending by key; copies owned by
        /// `allocator`.
        read: *const fn (ctx: *anyopaque, allocator: Allocator, prefix: []const u8) anyerror![]Entry,
    };

    pub fn commit(self: CommitPath, mutations: []const state.Mutation) anyerror!void {
        return self.vtable.commit(self.ctx, mutations);
    }
    pub fn read(self: CommitPath, allocator: Allocator, prefix: []const u8) anyerror![]Entry {
        return self.vtable.read(self.ctx, allocator, prefix);
    }
};

pub const namespace = "__rural/canopy-vector/1/";
pub const prefix_len = namespace.len + vs.text_len + 1;
pub const Prefix = [prefix_len]u8;
/// Most tail keys one manifest commit deletes (the state limit is 1,000 mutations per batch).
pub const max_tail_deletes: usize = 512;

pub fn spacePrefix(space_id: SpaceId) Prefix {
    var out: Prefix = undefined;
    @memcpy(out[0..namespace.len], namespace);
    @memcpy(out[namespace.len..][0..vs.text_len], &vs.toText(space_id));
    out[prefix_len - 1] = '/';
    return out;
}

fn tailSuffix(seq: u64) [5 + 16]u8 {
    var out: [21]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "tail/{x:0>16}", .{seq}) catch unreachable;
    return out;
}

/// One publication as a committed value: le32 n || n x (le32 len || record).
pub fn encodePublication(a: Allocator, records: []const []const u8) Allocator.Error![]u8 {
    var len: usize = 4;
    for (records) |r| len += 4 + r.len;
    const out = try a.alloc(u8, len);
    std.mem.writeInt(u32, out[0..4], @intCast(records.len), .little);
    var at: usize = 4;
    for (records) |r| {
        std.mem.writeInt(u32, out[at..][0..4], @intCast(r.len), .little);
        @memcpy(out[at + 4 ..][0..r.len], r);
        at += 4 + r.len;
    }
    return out;
}

pub fn decodePublication(a: Allocator, bytes: []const u8) (Allocator.Error || error{Corrupt})![]const []const u8 {
    if (bytes.len < 4) return error.Corrupt;
    const n = std.mem.readInt(u32, bytes[0..4], .little);
    if (n == 0 or n > bytes.len / 4) return error.Corrupt;
    const out = try a.alloc([]const u8, n);
    var at: usize = 4;
    for (out) |*r| {
        if (bytes.len - at < 4) return error.Corrupt;
        const len = std.mem.readInt(u32, bytes[at..][0..4], .little);
        at += 4;
        if (bytes.len - at < len) return error.Corrupt;
        r.* = bytes[at..][0..len];
        at += len;
    }
    if (at != bytes.len) return error.Corrupt;
    return out;
}

/// The PublishPort of one space bound to the service commit path (see the file comment).
pub const CommitPublish = struct {
    allocator: Allocator,
    prefix: Prefix,
    /// The path of the request being served; set by the service around every store call.
    path: ?CommitPath = null,
    last_seq: u64 = 0,
    /// Seqs of committed tail keys still present, ascending.
    live: std.ArrayListUnmanaged(u64) = .empty,
    /// A commit failed (refused or outcome unknown): the store over this binding is dropped.
    failed: bool = false,
    last_error: ?anyerror = null,

    pub fn deinit(self: *CommitPublish) void {
        self.live.deinit(self.allocator);
    }

    pub fn port(self: *CommitPublish) ports.PublishPort {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable: ports.PublishPort.VTable = .{ .publish = publishFn, .replay = replayFn };

    fn key(self: *const CommitPublish, a: Allocator, suffix: []const u8) Allocator.Error![]u8 {
        return std.mem.concat(a, u8, &.{ &self.prefix, suffix });
    }

    fn publishFn(ctx: *anyopaque, p: ports.Publication) ports.PublishError!u64 {
        const self: *CommitPublish = @ptrCast(@alignCast(ctx));
        const path = self.path orelse return error.InputOutput;
        if (self.failed) return error.InputOutput;
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const seq = self.last_seq + 1;
        var deletes: usize = 0;
        if (p.manifest) |m| {
            const sealed_through = (mf.decode(m) catch return error.Corrupt).sealed_through;
            for (self.live.items) |s| {
                if (s > sealed_through or deletes == max_tail_deletes) break;
                deletes += 1;
            }
        }
        const mutations = try a.alloc(state.Mutation, 3 + deletes);
        var n: usize = 0;
        var seq_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_bytes, seq, .little);
        mutations[n] = .{ .put = .{ .key = try self.key(a, "seq"), .value = &seq_bytes } };
        n += 1;
        if (p.tail.len != 0) {
            mutations[n] = .{ .create = .{ .key = try self.key(a, &tailSuffix(seq)), .value = try encodePublication(a, p.tail) } };
            n += 1;
        }
        if (p.manifest) |m| {
            mutations[n] = .{ .put = .{ .key = try self.key(a, "manifest"), .value = m } };
            n += 1;
        }
        for (self.live.items[0..deletes]) |s| {
            mutations[n] = .{ .delete = try self.key(a, &tailSuffix(s)) };
            n += 1;
        }
        if (p.tail.len != 0) try self.live.ensureUnusedCapacity(self.allocator, 1);
        path.commit(mutations[0..n]) catch |err| {
            self.failed = true;
            self.last_error = err;
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.NoSpaceLeft => error.NoSpaceLeft,
                else => error.InputOutput,
            };
        };
        // Committed: nothing below may fail.
        self.last_seq = seq;
        if (deletes != 0) {
            std.mem.copyForwards(u64, self.live.items[0 .. self.live.items.len - deletes], self.live.items[deletes..]);
            self.live.shrinkRetainingCapacity(self.live.items.len - deletes);
        }
        if (p.tail.len != 0) self.live.appendAssumeCapacity(seq);
        return seq;
    }

    fn replayFn(ctx: *anyopaque, visitor: ports.ReplayVisitor) anyerror!void {
        const self: *CommitPublish = @ptrCast(@alignCast(ctx));
        const path = self.path orelse return error.InputOutput;
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const entries = try path.read(a, &self.prefix);
        self.live.clearRetainingCapacity();
        self.last_seq = 0;
        var seq_key: u64 = 0;
        var manifest: ?[]const u8 = null;
        var tails: std.ArrayListUnmanaged(struct { seq: u64, value: []const u8 }) = .empty;
        for (entries) |e| {
            const suffix = e.key[self.prefix.len..];
            if (std.mem.eql(u8, suffix, "seq")) {
                if (e.value.len != 8) return error.Corrupt;
                seq_key = std.mem.readInt(u64, e.value[0..8], .little);
            } else if (std.mem.eql(u8, suffix, "manifest")) {
                manifest = e.value;
            } else if (std.mem.startsWith(u8, suffix, "tail/")) {
                const hex = suffix["tail/".len..];
                if (hex.len != 16) return error.Corrupt;
                const s = std.fmt.parseInt(u64, hex, 16) catch return error.Corrupt;
                if (s == 0 or !std.mem.eql(u8, suffix, &tailSuffix(s))) return error.Corrupt;
                try tails.append(a, .{ .seq = s, .value = e.value });
            } else if (std.mem.eql(u8, suffix, "space") or std.mem.eql(u8, suffix, "definition")) {} else return error.Corrupt;
        }
        try self.live.ensureTotalCapacity(self.allocator, tails.items.len);
        if (manifest) |m| try visitor.manifest(visitor.ctx, m);
        var prev: u64 = 0;
        for (tails.items) |t| {
            if (t.seq <= prev or t.seq > seq_key) return error.Corrupt;
            prev = t.seq;
            const records = decodePublication(a, t.value) catch |err| return if (err == error.Corrupt) error.Corrupt else err;
            try visitor.publication(visitor.ctx, t.seq, records);
            self.live.appendAssumeCapacity(t.seq);
        }
        self.last_seq = seq_key;
    }
};

// ---- the service -------------------------------------------------------------------------------

const Space = struct {
    id: SpaceId,
    prefix: Prefix,
    dims: u32,
    metric: vs.Metric,
    /// Owned `/2` record bytes; `definition` borrows its locator.
    definition_bytes: ?[]u8 = null,
    definition: ?d2.Definition = null,
    definition_id: ?d2.DefinitionId = null,
    binding: CommitPublish,
    store: ?store_mod.Store = null,
};

pub const Service = struct {
    allocator: Allocator,
    config: Config,
    mutex: std.Io.Mutex = .init,
    blob: port_arena.ArenaBlob,
    spaces: std.ArrayListUnmanaged(*Space) = .empty,
    trace: ?Trace = null,

    /// Allocates nothing, opens nothing. The Service must not move after init (ports point into it).
    pub fn init(allocator: Allocator, io: std.Io, config: Config) Refusal!Service {
        try config.validate();
        return .{ .allocator = allocator, .config = config, .blob = port_arena.ArenaBlob.init(allocator, io, config.blob_parent, config.blob_name, config.blob_options) };
    }

    pub fn deinit(self: *Service) void {
        for (self.spaces.items) |sp| self.freeSpace(sp);
        self.spaces.deinit(self.allocator);
        self.blob.deinit();
        self.* = undefined;
    }

    fn freeSpace(self: *Service, sp: *Space) void {
        if (sp.store) |*st| st.deinit();
        sp.binding.deinit();
        if (sp.definition_bytes) |b| self.allocator.free(b);
        self.allocator.destroy(sp);
    }

    /// Bytes of heap this service holds besides the stores (tests: zero cost).
    pub fn spaceCount(self: *const Service) usize {
        return self.spaces.items.len;
    }

    /// The opened store of a space, if any (tests read rows back through it).
    pub fn openStore(self: *Service, space_id: SpaceId) ?*store_mod.Store {
        for (self.spaces.items) |sp| if (std.mem.eql(u8, &sp.id, &space_id)) {
            if (sp.store) |*st| return st;
        };
        return null;
    }

    // ---- request entry points --------------------------------------------------------------------

    pub fn command(self: *Service, io: std.Io, a: Allocator, session: Session, operation: []const u8, args: ObjectMap, path: CommitPath) anyerror!Value {
        if (!session.can_write) return error.Forbidden;
        const grant = self.config.grantOf(session.principal) orelse return error.Forbidden;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (std.mem.eql(u8, operation, "define_vector_space")) return self.defineSpace(a, grant, args, path);
        if (std.mem.eql(u8, operation, "define_vector_index")) return self.defineIndex(a, grant, args, path);
        if (std.mem.eql(u8, operation, "vector_put")) return self.put(a, grant, args, path, .row);
        if (std.mem.eql(u8, operation, "vector_delete")) return self.put(a, grant, args, path, .tombstone);
        return error.UnsupportedOperation;
    }

    pub fn query(self: *Service, io: std.Io, a: Allocator, session: Session, operation: []const u8, args: ObjectMap, path: CommitPath) anyerror!Value {
        const grant = self.config.grantOf(session.principal) orelse return error.Forbidden;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (std.mem.eql(u8, operation, "vector_search")) return self.search(a, grant, args, path);
        if (std.mem.eql(u8, operation, "vector_score")) return self.score(a, grant, args, path);
        if (std.mem.eql(u8, operation, "vector_status")) return self.status(a, grant, args, path);
        return error.UnsupportedOperation;
    }

    // ---- spaces ----------------------------------------------------------------------------------

    fn findSpace(self: *Service, id: SpaceId) ?*Space {
        for (self.spaces.items) |sp| if (std.mem.eql(u8, &sp.id, &id)) return sp;
        return null;
    }

    /// The space `id`, loaded from the committed keys on first use. Null when never defined
    /// (nothing is kept then: an unknown space costs no heap).
    fn loadSpace(self: *Service, a: Allocator, id: SpaceId, path: CommitPath) anyerror!?*Space {
        if (self.findSpace(id)) |sp| return sp;
        const prefix = spacePrefix(id);
        var space_bytes: ?[]const u8 = null;
        var def_bytes: ?[]const u8 = null;
        for (try path.read(a, &prefix)) |e| {
            const suffix = e.key[prefix.len..];
            if (std.mem.eql(u8, suffix, "space")) space_bytes = e.value;
            if (std.mem.eql(u8, suffix, "definition")) def_bytes = e.value;
        }
        const sb = space_bytes orelse return null;
        const desc = parseDescriptor(sb) catch return error.Corrupt;
        if (!std.mem.eql(u8, &(vs.spaceId(desc) catch return error.Corrupt), &id)) return error.Corrupt;
        try self.spaces.ensureUnusedCapacity(self.allocator, 1);
        const sp = try self.allocator.create(Space);
        errdefer self.allocator.destroy(sp);
        sp.* = .{ .id = id, .prefix = prefix, .dims = desc.dims, .metric = desc.metric, .binding = .{ .allocator = self.allocator, .prefix = prefix } };
        if (def_bytes) |db| try self.adoptDefinition(sp, db);
        self.spaces.appendAssumeCapacity(sp);
        return sp;
    }

    fn adoptDefinition(self: *Service, sp: *Space, bytes: []const u8) anyerror!void {
        const owned = try self.allocator.dupe(u8, bytes);
        errdefer self.allocator.free(owned);
        const def = d2.decode(owned) catch return error.Corrupt;
        if (!std.mem.eql(u8, &def.space_id, &sp.id)) return error.Corrupt;
        sp.definition_id = d2.definitionId(def) catch return error.Corrupt;
        sp.definition = def;
        sp.definition_bytes = owned;
    }

    fn requireSpace(self: *Service, a: Allocator, args: ObjectMap, path: CommitPath) anyerror!*Space {
        const id = vs.parseText(try string(args, "space_id")) catch return error.InvalidRequest;
        const sp = (try self.loadSpace(a, id, path)) orelse return error.NotFound;
        if (sp.dims > self.config.max_dims_served) return error.DimsNotServed;
        return sp;
    }

    /// The opened store of `sp` (replayed from the committed keys on first use).
    fn requireStore(self: *Service, sp: *Space, path: CommitPath) anyerror!*store_mod.Store {
        const def = sp.definition orelse return error.IndexMissing;
        sp.binding.path = path;
        if (sp.store == null) {
            sp.binding.failed = false;
            sp.binding.last_error = null;
            sp.store = try store_mod.Store.open(self.allocator, .{ .space_id = sp.id, .dims = sp.dims, .definition = def }, .{ .tail_seal_rows = self.config.tail_seal_rows, .tail_seal_bytes = self.config.tail_seal_bytes }, self.blob.port(), sp.binding.port());
            try sp.store.?.attachDerived(.{ .metric = q8MetricOf(sp.metric), .threads = self.config.search_threads, .blob = self.blob.port(), .catalog = no_catalog });
            self.buildTables(&sp.store.?);
        }
        return &sp.store.?;
    }

    /// Build the q8 table of every segment that waits for one. The service keeps no catalogue, so the
    /// table is built in memory only (no write). A failed build leaves the segment without a table.
    fn buildTables(self: *Service, st: *store_mod.Store) void {
        while (st.takeDerivedJob()) |taken| {
            var job = taken;
            job.outcome = if (store_mod.derived.build(self.allocator, job.segment, job.config.metric, job.config.threads)) |table|
                .{ .memory_only = table }
            else |err| switch (err) {
                error.OutOfMemory => .{ .failed = error.OutOfMemory },
                else => |e| .{ .refused = e },
            };
            st.adoptDerived(&job);
        }
    }

    /// After a failed commit the store is dropped; the next request replays the committed keys.
    fn settle(self: *Service, sp: *Space) void {
        _ = self;
        sp.binding.path = null;
        if (!sp.binding.failed) return;
        if (sp.store) |*st| st.deinit();
        sp.store = null;
        sp.binding.live.clearRetainingCapacity();
    }

    // ---- commands --------------------------------------------------------------------------------

    fn defineSpace(self: *Service, a: Allocator, grant: Grant, args: ObjectMap, path: CommitPath) anyerror!Value {
        if (!grant.admin) return error.Forbidden;
        try only(args, &.{ "model_id", "model_version", "weights", "preprocessing_version", "dims", "metric", "normalization" });
        var weights: vs.Weights = .unavailable;
        if (args.get("weights")) |w| {
            const text = try asString(w);
            var digest: vs.WeightsDigest = undefined;
            if (text.len != 2 * digest.len) return error.InvalidRequest;
            _ = std.fmt.hexToBytes(&digest, text) catch return error.InvalidRequest;
            weights = .{ .present = digest };
        }
        const dims = std.math.cast(u32, try decimal(args, "dims")) orelse return error.InvalidRequest;
        const desc: vs.Descriptor = .{
            .model_id = try string(args, "model_id"),
            .model_version = try string(args, "model_version"),
            .weights = weights,
            .preprocessing_version = try string(args, "preprocessing_version"),
            .dims = dims,
            .metric = std.meta.stringToEnum(vs.Metric, try string(args, "metric")) orelse return error.InvalidRequest,
            .normalization = if (args.get("normalization")) |n| std.meta.stringToEnum(vs.Normalization, try asString(n)) orelse return error.InvalidRequest else .none,
        };
        vs.validate(desc) catch return error.InvalidRequest;
        if (dims > self.config.max_dims_served) return error.DimsNotServed;
        const id = vs.spaceId(desc) catch return error.InvalidRequest;
        const bytes = vs.encode(desc, try a.alloc(u8, vs.encodedLen(desc) catch return error.InvalidRequest)) catch return error.InvalidRequest;
        var created = false;
        if (try self.loadSpace(a, id, path) == null) {
            const prefix = spacePrefix(id);
            try path.commit(&.{.{ .put = .{ .key = try std.mem.concat(a, u8, &.{ &prefix, "space" }), .value = bytes } }});
            created = true;
        }
        var out: ObjectMap = .empty;
        try out.put(a, "space_id", .{ .string = try a.dupe(u8, &vs.toText(id)) });
        try out.put(a, "created", .{ .bool = created });
        return .{ .object = out };
    }

    fn defineIndex(self: *Service, a: Allocator, grant: Grant, args: ObjectMap, path: CommitPath) anyerror!Value {
        if (!grant.admin) return error.Forbidden;
        try only(args, &.{ "space_id", "record" });
        const sp = try self.requireSpace(a, args, path);
        const text = try string(args, "record");
        if (text.len % 2 != 0 or text.len / 2 > d2.max_encoding_bytes) return error.InvalidRequest;
        const bytes = try a.alloc(u8, text.len / 2);
        _ = std.fmt.hexToBytes(bytes, text) catch return error.InvalidRequest;
        const def = d2.decode(bytes) catch return error.InvalidRequest;
        if (!std.mem.eql(u8, &def.space_id, &sp.id)) return error.InvalidRequest;
        const def_id = d2.definitionId(def) catch return error.InvalidRequest;
        var created = false;
        if (sp.definition_id) |have| {
            if (!std.mem.eql(u8, &have, &def_id)) return error.DefinitionExists;
        } else {
            try path.commit(&.{.{ .put = .{ .key = try std.mem.concat(a, u8, &.{ &sp.prefix, "definition" }), .value = bytes } }});
            try self.adoptDefinition(sp, bytes);
            created = true;
        }
        var out: ObjectMap = .empty;
        try out.put(a, "space_id", .{ .string = try a.dupe(u8, &vs.toText(sp.id)) });
        try out.put(a, "definition_id", .{ .string = try hexAlloc(a, &def_id) });
        try out.put(a, "created", .{ .bool = created });
        return .{ .object = out };
    }

    fn put(self: *Service, a: Allocator, grant: Grant, args: ObjectMap, path: CommitPath, kind: store_mod.Kind) anyerror!Value {
        const list_name = if (kind == .row) "rows" else "entries";
        try only(args, &.{ "space_id", list_name });
        const raw = args.get(list_name) orelse return error.InvalidRequest;
        if (raw != .array) return error.InvalidRequest;
        const items = raw.array.items;
        if (items.len == 0) return error.EmptyPut;
        // Parse every entry and check the write grant of every partition named by the request
        // before the store is opened.
        const entries = try a.alloc(store_mod.Put, items.len);
        for (items, entries) |item, *e| {
            if (item != .object) return error.InvalidRequest;
            const o = item.object;
            if (kind == .row) {
                try only(o, &.{ "id", "revision", "partition", "vector" });
                const partition = std.math.cast(u32, try decimal(o, "partition")) orelse return error.InvalidRequest;
                if (!grant.write.contains(partition)) return error.Forbidden;
                e.* = .{ .row = .{ .id = try string(o, "id"), .revision = try decimal(o, "revision"), .partition = partition, .vector = &.{} } };
            } else {
                try only(o, &.{ "id", "revision" });
                e.* = .{ .tombstone = .{ .id = try string(o, "id"), .revision = try decimal(o, "revision") } };
            }
        }
        const sp = try self.requireSpace(a, args, path);
        const st = try self.requireStore(sp, path);
        defer self.settle(sp);
        // Authority over the partition each id lives in now (id index metadata only).
        var new_ids: u64 = 0;
        var encoded: u64 = 0;
        for (entries) |e| {
            const id = switch (e) {
                inline else => |x| x.id,
            };
            if (st.lookup(id, null)) |cur| {
                if (cur.kind == .row and !grant.write.contains(cur.partition)) return error.Forbidden;
            } else new_ids += 1;
            encoded +|= switch (e) {
                .row => store_mod.tail.fixed_bytes + id.len + 8 + 4 * @as(u64, sp.dims),
                .tombstone => store_mod.tail.fixed_bytes + id.len,
            };
        }
        if (encoded > self.config.max_put_bytes) return error.PutTooLarge;
        if (st.idCount() + new_ids > self.config.max_rows_per_space) return error.RowLimit;
        // Decode vectors last (largest work), every check before any byte is written.
        if (kind == .row) for (items, entries) |item, *e| {
            e.row.vector = try decodeVector(a, try string(item.object, "vector"), sp.dims);
            if (sp.metric == .cosine and isZeroVector(e.row.vector)) return error.ZeroNorm;
        };
        const result = st.put(entries) catch |err| return self.commitError(sp, err);
        // Acknowledged (durable). Seal what is due; a failed seal leaves the put acknowledged.
        var seals: u64 = 0;
        var seal_error: ?anyerror = null;
        while (true) {
            const sealed = st.sealIfDue() catch |err| {
                seal_error = sp.binding.last_error orelse err;
                break;
            };
            if (sealed == null) break;
            seals += 1;
        }
        if (seals != 0) self.buildTables(st);
        var out: ObjectMap = .empty;
        try out.put(a, "acknowledged", .{ .bool = true });
        try out.put(a, "seq", if (result.seq) |s| .{ .string = try decAlloc(a, s) } else .null);
        try out.put(a, "appended", .{ .string = try decAlloc(a, result.appended) });
        try out.put(a, "repeated", .{ .string = try decAlloc(a, result.repeated) });
        try out.put(a, "seals", .{ .string = try decAlloc(a, seals) });
        if (seal_error) |err| try out.put(a, "seal_error", .{ .string = @errorName(err) });
        try out.put(a, "snapshot", try snapshotValue(a, sp, st.snapshot()));
        return .{ .object = out };
    }

    fn commitError(self: *Service, sp: *Space, err: anyerror) anyerror {
        _ = self;
        if (sp.binding.failed) if (sp.binding.last_error) |e| return e;
        return err;
    }

    // ---- queries ---------------------------------------------------------------------------------

    /// The request's partitions: strictly ascending, non-empty, each in the read grant.
    fn readPartitions(a: Allocator, grant: Grant, args: ObjectMap, required: bool) anyerror!?[]const u32 {
        const raw = args.get("partitions") orelse {
            if (required) return error.InvalidRequest;
            return switch (grant.read) {
                .all => null,
                .list => |l| l,
            };
        };
        if (raw != .array or raw.array.items.len == 0) return error.UnsortedPartitions;
        const out = try a.alloc(u32, raw.array.items.len);
        for (raw.array.items, out, 0..) |v, *p, i| {
            p.* = std.math.cast(u32, try parseDecimal(try asString(v))) orelse return error.InvalidRequest;
            if (i > 0 and p.* <= out[i - 1]) return error.UnsortedPartitions;
        }
        for (out) |p| if (!grant.read.contains(p)) return error.Forbidden;
        return out;
    }

    fn requestedClass(args: ObjectMap, sp: *const Space) anyerror!void {
        const class = if (args.get("class")) |c|
            std.meta.stringToEnum(d2.AnswerClass, try asString(c)) orelse return error.InvalidRequest
        else
            sp.definition.?.default_class;
        if (class != .exact) return error.ClassUnsupported;
    }

    fn search(self: *Service, a: Allocator, grant: Grant, args: ObjectMap, path: CommitPath) anyerror!Value {
        try only(args, &.{ "space_id", "query", "k", "partitions", "class", "delta", "budgets" });
        const partitions = (try readPartitions(a, grant, args, true)).?;
        const k = try decimal(args, "k");
        if (k == 0) return error.InvalidRequest;
        if (k > self.config.max_k) return error.KTooLarge;
        var budget: u64 = self.config.exact_budget;
        if (args.get("budgets")) |b| {
            if (b != .object) return error.InvalidRequest;
            try only(b.object, &.{"exact"});
            if (b.object.get("exact")) |e| budget = @min(budget, try parseDecimal(try asString(e)));
        }
        const sp = try self.requireSpace(a, args, path);
        if (sp.definition == null) return error.IndexMissing;
        try requestedClass(args, sp);
        if (args.get("delta") != null) return error.InvalidRequest;
        const q = try decodeVector(a, try string(args, "query"), sp.dims);
        if (sp.metric == .cosine and isZeroVector(q)) return error.ZeroNorm;
        const st = try self.requireStore(sp, path);
        defer self.settle(sp);
        var pinned = try st.pin(partitions);
        defer pinned.release();
        const segs = try a.alloc(se.SegmentInput, pinned.segments.len);
        for (pinned.segments, segs) |ps, *s| {
            if (self.trace) |t| for (ps.parts) |pe| t.read(t.ctx, pe.partition);
            s.* = .{ .segment = ps.segment, .dead = ps.dead, .q8 = ps.q8 };
        }
        const tail = try a.alloc(se.TailRow, pinned.tail.len);
        for (pinned.tail, tail) |pt, *t| {
            if (self.trace) |tr| tr.read(tr.ctx, pt.partition);
            t.* = .{ .id = pt.id, .partition = pt.partition, .vector = pt.vector };
        }
        const snap = pinned.snapshot;
        const input: se.Input = .{
            .names = .{ .space_id = sp.id, .definition_id = sp.definition_id.?, .generation = snap.generation, .manifest_id = snap.manifest_id orelse .{0} ** 33 },
            .metric = metricOf(sp.metric),
            .query = q,
            .k = @intCast(k),
            .segments = segs,
            .authorised = partitions,
            .tail = tail,
        };
        const sz = se.sizes(input) catch |err| return searchError(err);
        const options: se.Options = .{ .exact_budget = std.math.cast(usize, budget) orelse std.math.maxInt(usize), .threads = self.config.search_threads };
        const need = sz.forOptions(options);
        const work: se.Work = .{
            .u_codes = try a.alloc(i16, need.u_codes),
            .rows4 = try a.alloc(f32, need.rows4),
            .candidates = try a.alloc(se.Candidate, need.candidates),
            .scored = try a.alloc(se.Scored, need.scored),
            .heap = try a.alloc(u32, need.heap),
            .q8_off = try a.alloc(bool, need.q8_off),
            .parts = try a.alloc(se.Part, need.parts),
        };
        const hits = try a.alloc(se.Hit, need.hits);
        const res = se.search(input, options, work, hits) catch |err| return searchError(err);
        var rows: std.json.Array = .init(a);
        for (hits[0..res.count]) |h| {
            var revision: u64 = undefined;
            var partition: u32 = undefined;
            if (h.ref.segment == se.tail_segment) {
                revision = pinned.tail[h.ref.row].revision;
                partition = pinned.tail[h.ref.row].partition;
            } else {
                const ps = pinned.segments[h.ref.segment];
                revision = ps.segment.rowRevision(h.ref.row);
                partition = partOfRow(ps.parts, h.ref.row) orelse return error.Corrupt;
            }
            var o: ObjectMap = .empty;
            try o.put(a, "id", .{ .string = try a.dupe(u8, h.id) });
            try o.put(a, "revision", .{ .string = try decAlloc(a, revision) });
            try o.put(a, "partition", .{ .string = try decAlloc(a, partition) });
            try putLabel(a, &o, .{ .value = h.label, .position = h.position });
            try rows.append(.{ .object = o });
        }
        var counters: ObjectMap = .empty;
        inline for (.{ "candidates", "stage_q_rows", "stage_q_pruned", "f64_rows", "f64_pruned", "exact_scored", "label_scored", "derived_corrupt", "derived_ignored", "restarts" }) |name| {
            try counters.put(a, name, .{ .string = try decAlloc(a, @field(res, name)) });
        }
        var out: ObjectMap = .empty;
        try out.put(a, "hits", .{ .array = rows });
        try out.put(a, "class_served", .{ .string = "exact" });
        try out.put(a, "complete", .{ .bool = res.complete });
        try out.put(a, "delta", .null);
        try out.put(a, "exact_budget", .{ .string = try decAlloc(a, budget) });
        try out.put(a, "counters", .{ .object = counters });
        try out.put(a, "snapshot", try snapshotValue(a, sp, snap));
        return .{ .object = out };
    }

    fn score(self: *Service, a: Allocator, grant: Grant, args: ObjectMap, path: CommitPath) anyerror!Value {
        try only(args, &.{ "space_id", "query", "ids", "partitions" });
        const partitions = (try readPartitions(a, grant, args, true)).?;
        const raw = args.get("ids") orelse return error.InvalidRequest;
        if (raw != .array or raw.array.items.len == 0) return error.InvalidRequest;
        if (raw.array.items.len > self.config.max_k) return error.KTooLarge;
        const ids = try a.alloc([]const u8, raw.array.items.len);
        for (raw.array.items, ids, 0..) |v, *id, i| {
            id.* = try asString(v);
            for (ids[0..i]) |prev| if (std.mem.eql(u8, prev, id.*)) return error.DuplicateId;
        }
        const sp = try self.requireSpace(a, args, path);
        if (sp.definition == null) return error.IndexMissing;
        const q = try decodeVector(a, try string(args, "query"), sp.dims);
        if (sp.metric == .cosine and isZeroVector(q)) return error.ZeroNorm;
        const st = try self.requireStore(sp, path);
        defer self.settle(sp);
        const snap = st.snapshot();
        const buf = try a.alloc(f32, sp.dims);
        var rows: std.json.Array = .init(a);
        for (ids) |id| {
            var o: ObjectMap = .empty;
            try o.put(a, "id", .{ .string = id });
            const cur = st.lookup(id, null);
            const visible = if (cur) |c| c.kind == .row and std.sort.binarySearch(u32, partitions, c.partition, orderU32) != null else false;
            if (!visible) {
                try o.put(a, "found", .{ .bool = false });
            } else {
                if (self.trace) |t| t.read(t.ctx, cur.?.partition);
                _ = st.lookup(id, buf);
                const s = vea.score(metricOf(sp.metric), q, buf) catch |err| return searchError(err);
                const lab = try exactLabel(s);
                try o.put(a, "found", .{ .bool = true });
                try o.put(a, "revision", .{ .string = try decAlloc(a, cur.?.revision) });
                try o.put(a, "partition", .{ .string = try decAlloc(a, cur.?.partition) });
                try putLabel(a, &o, lab);
            }
            try rows.append(.{ .object = o });
        }
        var out: ObjectMap = .empty;
        try out.put(a, "scores", .{ .array = rows });
        try out.put(a, "class_served", .{ .string = "exact" });
        try out.put(a, "snapshot", try snapshotValue(a, sp, snap));
        return .{ .object = out };
    }

    fn status(self: *Service, a: Allocator, grant: Grant, args: ObjectMap, path: CommitPath) anyerror!Value {
        try only(args, &.{ "space_id", "partitions" });
        const partitions = try readPartitions(a, grant, args, false);
        const sp = try self.requireSpace(a, args, path);
        var out: ObjectMap = .empty;
        try out.put(a, "space_id", .{ .string = try a.dupe(u8, &vs.toText(sp.id)) });
        try out.put(a, "dims", .{ .string = try decAlloc(a, sp.dims) });
        try out.put(a, "metric", .{ .string = @tagName(sp.metric) });
        const def = sp.definition orelse {
            try out.put(a, "definition_id", .null);
            return .{ .object = out };
        };
        try out.put(a, "definition_id", .{ .string = try hexAlloc(a, &sp.definition_id.?) });
        const st = try self.requireStore(sp, path);
        defer self.settle(sp);
        var pinned = try st.pin(partitions);
        defer pinned.release();
        var rows: u64 = 0;
        for (pinned.segments) |ps| for (ps.parts) |pe| {
            for (pe.first_row..pe.first_row + pe.row_count) |r| {
                if (ps.dead[r / 64] & (@as(u64, 1) << @intCast(r % 64)) == 0) rows += 1;
            }
        };
        rows += pinned.tail.len;
        var tail: ObjectMap = .empty;
        try tail.put(a, "publications", .{ .string = try decAlloc(a, st.tailPublications()) });
        try tail.put(a, "entries", .{ .string = try decAlloc(a, st.tailEntries()) });
        try tail.put(a, "bytes", .{ .string = try decAlloc(a, st.tailBytes()) });
        try out.put(a, "generation", .{ .string = try decAlloc(a, pinned.snapshot.generation) });
        try out.put(a, "segments", .{ .string = try decAlloc(a, st.segmentCount()) });
        try out.put(a, "rows", .{ .string = try decAlloc(a, rows) });
        try out.put(a, "tail", .{ .object = tail });
        // q8 is built and resident when every sealed segment carries its table. Bits and graph are
        // built by later slices, so an index whose definition asks for one of them, or for a q8 table
        // that is not there, is partial (chapter 02 section 12).
        var has_q8 = def.q8 and pinned.segments.len != 0;
        for (pinned.segments) |ps| {
            if (ps.q8 == null) has_q8 = false;
        }
        var built: std.json.Array = .init(a);
        if (has_q8) try built.append(.{ .string = "q8" });
        try out.put(a, "components", .{ .object = blk: {
            var c: ObjectMap = .empty;
            try c.put(a, "built", .{ .array = built });
            try c.put(a, "resident", .{ .array = built });
            break :blk c;
        } });
        try out.put(a, "partial", .{ .bool = (def.q8 and !has_q8) or def.bits != null or def.graph != null });
        try out.put(a, "snapshot", try snapshotValue(a, sp, pinned.snapshot));
        return .{ .object = out };
    }
};

// ---- helpers -----------------------------------------------------------------------------------

fn partOfRow(parts: []const ts.PartEntry, row: u32) ?u32 {
    for (parts) |pe| if (row >= pe.first_row and row - pe.first_row < pe.row_count) return pe.partition;
    return null;
}

fn metricOf(m: vs.Metric) se.Metric {
    return switch (m) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

fn q8MetricOf(m: vs.Metric) store_mod.derived.q8.Metric {
    return switch (m) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

/// The service keeps no derived catalogue: nothing to replay, and no job publishes (`buildTables`).
const no_catalog: store_mod.derived.CatalogPort = .{ .ctx = undefined, .vtable = &.{ .publish = publishNothing, .replay = replayNothing } };

fn publishNothing(_: *anyopaque, _: []const u8) ports.PublishError!void {
    return error.InputOutput;
}

fn replayNothing(_: *anyopaque, _: store_mod.derived.CatalogVisitor) anyerror!void {}

fn searchError(err: anyerror) anyerror {
    return switch (err) {
        error.NonFiniteInput, error.NonFinite => error.NonFinite,
        error.InvalidInput => error.InvalidVector,
        error.InvalidAuthorisedList => error.UnsortedPartitions,
        error.WrongSpace, error.InvalidCandidate, error.InvalidDeadBitmap, error.LabelFault => error.Corrupt,
        else => err,
    };
}

/// As search_exact.zig exactLabel: a nonzero cosine label must be a normal f64, then
/// vector_label.ofExact.
fn exactLabel(e: vea.Exact) anyerror!vl.Label {
    if (e.metric == .cosine and !e.value.isZero()) {
        if (!std.math.isNormal(vea.labelOf(e))) return error.Corrupt;
    }
    return vl.ofExact(e) catch |err| switch (err) {
        error.ZeroNorm => error.ZeroNorm,
        else => error.Corrupt,
    };
}

fn putLabel(a: Allocator, o: *ObjectMap, lab: vl.Label) !void {
    var bits: [16]u8 = undefined;
    _ = std.fmt.bufPrint(&bits, "{x:0>16}", .{@as(u64, @bitCast(lab.value))}) catch unreachable;
    try o.put(a, "label_bits", .{ .string = try a.dupe(u8, &bits) });
    try o.put(a, "label", .{ .string = try std.fmt.allocPrint(a, "{e}", .{lab.value}) });
    try o.put(a, "position", .{ .string = @tagName(lab.position) });
}

fn snapshotValue(a: Allocator, sp: *const Space, snap: store_mod.Snapshot) !Value {
    var o: ObjectMap = .empty;
    try o.put(a, "space_id", .{ .string = try a.dupe(u8, &vs.toText(sp.id)) });
    try o.put(a, "definition_id", .{ .string = try hexAlloc(a, &sp.definition_id.?) });
    try o.put(a, "generation", .{ .string = try decAlloc(a, snap.generation) });
    try o.put(a, "manifest_id", if (snap.manifest_id) |m| .{ .string = try hexAlloc(a, &m) } else .null);
    try o.put(a, "tail_through", .{ .string = try decAlloc(a, snap.tail_through) });
    return .{ .object = o };
}

/// base64 (standard, padded) of exactly `dims` le32 f32 bit patterns.
pub fn decodeVector(a: Allocator, text: []const u8, dims: u32) anyerror![]f32 {
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(text) catch return error.InvalidVector;
    if (n != 4 * @as(usize, dims)) return error.DimensionMismatch;
    const bytes = try a.alloc(u8, n);
    dec.decode(bytes, text) catch return error.InvalidVector;
    const out = try a.alloc(f32, dims);
    for (out, 0..) |*v, i| v.* = @bitCast(std.mem.readInt(u32, bytes[4 * i ..][0..4], .little));
    return out;
}

/// The base64 text of `v` as le32 bit patterns (clients and tests).
pub fn encodeVector(a: Allocator, v: []const f32) Allocator.Error![]u8 {
    const bytes = try a.alloc(u8, 4 * v.len);
    defer a.free(bytes);
    for (v, 0..) |x, i| std.mem.writeInt(u32, bytes[4 * i ..][0..4], @bitCast(x), .little);
    const enc = std.base64.standard.Encoder;
    const out = try a.alloc(u8, enc.calcSize(bytes.len));
    _ = enc.encode(out, bytes);
    return out;
}

fn isZeroVector(v: []const f32) bool {
    for (v) |x| if (@as(u32, @bitCast(x)) & 0x7fff_ffff != 0) return false;
    return true;
}

/// Strict parse of a `rural.vector-space/1` encoding E: the bytes must re-encode identically.
pub fn parseDescriptor(bytes: []const u8) error{Corrupt}!vs.Descriptor {
    var at: usize = 0;
    const R = struct {
        fn take(b: []const u8, pos: *usize, n: usize) error{Corrupt}![]const u8 {
            if (b.len - pos.* < n) return error.Corrupt;
            defer pos.* += n;
            return b[pos.*..][0..n];
        }
        fn str(b: []const u8, pos: *usize) error{Corrupt}![]const u8 {
            const len = std.mem.readInt(u16, (try take(b, pos, 2))[0..2], .little);
            return take(b, pos, len);
        }
    };
    const dl = (try R.take(bytes, &at, 1))[0];
    if (!std.mem.eql(u8, try R.take(bytes, &at, dl), vs.domain)) return error.Corrupt;
    const model_id = try R.str(bytes, &at);
    const model_version = try R.str(bytes, &at);
    const weights: vs.Weights = switch ((try R.take(bytes, &at, 1))[0]) {
        0 => .unavailable,
        1 => .{ .present = (try R.take(bytes, &at, @sizeOf(vs.WeightsDigest)))[0..@sizeOf(vs.WeightsDigest)].* },
        else => return error.Corrupt,
    };
    const pre = try R.str(bytes, &at);
    const et = (try R.take(bytes, &at, 1))[0];
    const dims = std.mem.readInt(u32, (try R.take(bytes, &at, 4))[0..4], .little);
    const metric = std.enums.fromInt(vs.Metric, (try R.take(bytes, &at, 1))[0]) orelse return error.Corrupt;
    const norm = std.enums.fromInt(vs.Normalization, (try R.take(bytes, &at, 1))[0]) orelse return error.Corrupt;
    const rule = std.mem.readInt(u32, (try R.take(bytes, &at, 4))[0..4], .little);
    if (at != bytes.len or et != @intFromEnum(vs.ElementType.f32)) return error.Corrupt;
    const d: vs.Descriptor = .{ .model_id = model_id, .model_version = model_version, .weights = weights, .preprocessing_version = pre, .dims = dims, .metric = metric, .normalization = norm, .score_rule = rule };
    var buf: [vs.max_encoding_bytes]u8 = undefined;
    const again = vs.encode(d, &buf) catch return error.Corrupt;
    if (!std.mem.eql(u8, again, bytes)) return error.Corrupt;
    return d;
}

fn only(o: ObjectMap, allowed: []const []const u8) !void {
    var it = o.iterator();
    while (it.next()) |e| {
        var ok = false;
        for (allowed) |name| if (std.mem.eql(u8, name, e.key_ptr.*)) {
            ok = true;
            break;
        };
        if (!ok) return error.InvalidRequest;
    }
}

fn asString(v: Value) ![]const u8 {
    return if (v == .string) v.string else error.InvalidRequest;
}

fn string(o: ObjectMap, name: []const u8) ![]const u8 {
    return asString(o.get(name) orelse return error.InvalidRequest);
}

/// Canonical decimal (no sign, no leading zero) as the wire format uses.
fn parseDecimal(text: []const u8) !u64 {
    if (text.len == 0 or text.len > 20 or (text.len > 1 and text[0] == '0')) return error.InvalidRequest;
    for (text) |c| if (c < '0' or c > '9') return error.InvalidRequest;
    return std.fmt.parseInt(u64, text, 10) catch error.InvalidRequest;
}

fn decimal(o: ObjectMap, name: []const u8) !u64 {
    return parseDecimal(try string(o, name));
}

fn decAlloc(a: Allocator, n: u64) ![]u8 {
    return std.fmt.allocPrint(a, "{d}", .{n});
}

fn hexAlloc(a: Allocator, bytes: []const u8) ![]u8 {
    const out = try a.alloc(u8, 2 * bytes.len);
    const chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[2 * i] = chars[b >> 4];
        out[2 * i + 1] = chars[b & 15];
    }
    return out;
}
