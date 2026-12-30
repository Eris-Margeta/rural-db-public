//! Owner database and explicitly scoped local intent composition. The database, session and admission gate
//! outlive all handlers; request allocations expire after the response is sent.
const std = @import("std");
const engine_database = @import("../engine/database.zig");
const Database = engine_database.Database;
const commit_group = @import("../engine/commit_group.zig");
const commit_queue = @import("commit_queue.zig");
const state = @import("../engine/state.zig");
const transport = @import("../transport/loopback.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const framing = @import("../mcp/framing.zig");
const json_limits = @import("../product/json_limits.zig");
const documents = @import("../commands/documents.zig");
const document = @import("../model/document.zig");
const catalog = @import("../model/catalog.zig");
const schema = @import("../model/schema.zig");
const feed_policy = @import("../product/receipt_feed_policy.zig");
const collection_feed = @import("collection_feed.zig");
const intent_codec = @import("../engine/intent_codec.zig");
const quantity_pipeline = @import("../work/pipeline.zig");
const query = @import("../query/plan.zig");
const execute = @import("../query/execute.zig");
const read_view = @import("../engine/read_view.zig");
const native_backend = @import("../storage/native_backend.zig");
const paged_store = @import("../storage/paged_store.zig");
const secondary = @import("../model/secondary_index.zig");
const index_custody = @import("index_custody.zig");
const sql_select = @import("../query/sql_select.zig");
const relations = @import("../graph/relations.zig");
const sky_catalog = @import("../sky/catalog.zig");
const control_catalog = @import("control_catalog.zig");
const intent = @import("intent.zig");
const proposals = @import("proposals.zig");
const wallet = @import("wallet.zig");
const wallet_records = @import("../economy/records.zig");
const contributed_work = @import("work.zig");
const work_records = @import("../work/records.zig");
const mandates = @import("mandates.zig");
const sky_events = @import("../sky/events.zig");
const sky_metrics = @import("../sky/metrics.zig");
const document_merge = @import("../branches/documents.zig");
const history = @import("../engine/history.zig");
const profile = @import("profile.zig");
const Recovery = @import("recovery.zig").Recovery;
const backup_intents = @import("backup_intents.zig");
const snapshot_leases = @import("snapshot_leases.zig");
pub const public_inventory = @import("public_inventory.zig");
pub const schema_evolution = @import("schema_evolution.zig");
/// Canopy CV-08 service operations over the vector store (VEC-1 section 10).
pub const vector_ops = @import("vector_ops.zig");
const bounded_context = @import("../oracle/context.zig");
const Value = std.json.Value;
const Allocator = std.mem.Allocator;

/// ADR-004 D1 defaults. Service options may override any field.
pub const CheckpointOptions = struct {
    /// Commits since the last published generation that arm the trigger.
    min_commits: u64 = 8192,
    /// Journal bytes since the last published generation that arm the trigger.
    min_journal_bytes: u64 = 16 * 1024 * 1024,
    /// Minimum awake-clock gap between publish attempts.
    min_interval_ns: u64 = 60 * std.time.ns_per_s,
    /// When false, never schedule or shutdown-publish.
    enabled: bool = true,
    /// Tests may force the publish onto the calling thread instead of `io.concurrent`.
    synchronous: bool = false,
};

// Plain process-local proof; no retained roots, borrowed bytes or durable hint
// can outlive a database open through this cache. The application gate owns it.
const IntakeAccounting = struct {
    open_id: u64,
    store_id: [16]u8,
    branch: u64,
    head: u64,
    catalog_hash: [32]u8,
    count: usize,
    bytes: usize,
};

// Owned by a handler's bounded arena/stack until Queue.submit drains. Parsed
// arguments are independent of the socket buffer and immutable during admission.
const CommandWork = struct {
    incarnation: [16]u8,
    receipt_epoch: u64,
    context: transport.RequestContext,
    request_id: []const u8,
    id: state.RequestId,
    branch: u64,
    /// Null only for head-free `ingest_events`, which commits against the
    /// branch head current at its serialized queue turn.
    head: ?u64 = 0,
    logical: state.Hash = .{0} ** 32,
    operation: []const u8,
    arguments: std.json.ObjectMap,
    rejection_proven: *bool,
    maintained_index: ?documents.MaintainedIndex = null,
    response: ?[]u8 = null,
    failure: ?anyerror = null,
    receipt: ?state.Receipt = null,
    replayed: bool = false,
};

/// One queued handler's stack gate. The hook only unlocks; wrappers reacquire.
const GateTurn = struct {
    io: std.Io,
    gate: *std.Io.Mutex,
    held: bool,

    fn hook(self: *GateTurn) engine_database.BeforeAppendHook {
        return .{ .context = self, .run = release };
    }

    fn release(raw: *anyopaque) void {
        const self: *GateTurn = @ptrCast(@alignCast(raw));
        self.gate.unlock(self.io);
        self.held = false;
    }
};

/// Frozen serve admission: 12 queued commands (16 workers minus 4
/// read/status lanes), 2 MiB of queued bodies, and a 50 ms queue-wait deadline.
pub const serve_admission: commit_queue.Limits = .{ .jobs = 12, .bytes = 2 * 1024 * 1024, .max_wait_ns = 50 * std.time.ns_per_ms };

/// Serve listener: 16 fixed workers whose request/response/callback buffers
/// (about 6.02 MiB each) fit a 112 MiB budget, and a kernel backlog of 128.
pub fn serveListener(token: []const u8, port: u16, credentials: []const transport.Credential) transport.Options {
    return .{ .token = token, .port = port, .credentials = credentials, .max_connections = 16, .kernel_backlog = 128, .max_buffer_bytes = 112 * 1024 * 1024, .max_requests_per_connection = 1024 };
}

pub const ReceiptRotation = enum { owner, auto };

/// Rotate when the active epoch holds half the cap, or nothing more fits.
pub fn receiptRotationDue(retention: Database.ReceiptRetention) bool {
    if (retention.limit == 0) return false;
    return retention.active_epoch >= (retention.limit + 1) / 2 or retention.retained >= retention.limit;
}

/// Reserved identity of the service's own rotation in `epoch`; one per epoch.
pub fn automaticRotationId(epoch: u64) state.RequestId {
    var id: state.RequestId = "rural:rotate::::".*;
    std.mem.writeInt(u64, id[8..16], epoch, .big);
    return id;
}

fn automaticRotationLogical(epoch: u64) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("rural.automatic-receipt-rotation/1");
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, epoch, .big);
    hash.update(&bytes);
    return hash.finalResult();
}

pub const JoinIndexes = struct { left: documents.MaintainedIndex, right: documents.MaintainedIndex };

pub const Application = struct {
    index_work: ?*secondary.AuditWork = null,
    index_lookup_work: ?*secondary.LookupWork = null,
    index_query_work: ?*@import("../performance/contract.zig").QueryCounters = null,
    index_proofs: index_custody.Store = .{},
    database: *Database,
    session_id: [16]u8,
    /// Immutable borrowed embedding selection; each exact root is explicitly admitted.
    maintained_index: ?documents.MaintainedIndex = null,
    /// Immutable borrowed read-only pair; does not broaden writer maintenance.
    join_indexes: ?JoinIndexes = null,
    recovery: ?*Recovery = null,
    gate: std.Io.Mutex = .init,
    commit_queue: commit_queue.Queue = .{},
    /// Cumulative document grouping counters; gate-owned, read after handlers drain.
    document_groups: struct { groups: u64 = 0, members: u64 = 0, frames: u64 = 0, syncs: u64 = 0 } = .{},
    intake_accounting: ?IntakeAccounting = null,
    /// Completed or attempted full history audits, including failed validation.
    /// Saturates; read only while holding the gate or after requests drain.
    intake_history_audits: u64 = 0,
    /// Post-backup and periodic checkpoint publish failures (counted).
    checkpoint_publish_failures: u64 = 0,
    /// Last checkpoint publish error name; empty when none failed.
    checkpoint_publish_last_error: [64]u8 = .{0} ** 64,
    checkpoint_publish_last_error_len: usize = 0,
    /// D1 trigger overrides; defaults match ADR-004.
    checkpoint_options: CheckpointOptions = .{},
    /// Segment covered by the last successful publish (1 when none).
    checkpoint_base_segment: u32 = 1,
    /// Sequence covered by the last successful publish (0 when none).
    checkpoint_base_sequence: u64 = 0,
    /// Journal offset covered by the last successful publish (header when none).
    checkpoint_base_offset: u64 = 0,
    checkpoint_last_generation: u64 = 0,
    checkpoint_last_sequence: u64 = 0,
    checkpoint_last_duration_ns: u64 = 0,
    checkpoint_last_attempt_ns: u64 = 0,
    checkpoint_publish_nonce: u64 = 0,
    checkpoint_publish_busy: std.atomic.Value(bool) = .init(false),
    checkpoint_publish_done: std.atomic.Value(bool) = .init(true),
    checkpoint_future: ?std.Io.Future(void) = null,
    /// Tests may substitute a deterministic server clock; requests cannot.
    clock_fn: *const fn (std.Io) anyerror!u64 = wallClock,
    /// Gate-owned trusted clock observation, retained even after a work refusal.
    work_clock_high_water: u64 = 0,
    /// Optional listener for status resource reporting; set before run.
    listener: ?*const transport.Server = null,
    /// Process-local snapshot leases for pin_snapshot / release / leased reads.
    leases: ?snapshot_leases.Store = null,
    leases_gate: std.Io.Mutex = .init,
    /// Gate-owned public inventory; cursor.zig remains the root owner.
    inventories: ?public_inventory.Store = null,
    /// Process-local collection continuation custody, serialized by gate.
    feeds: ?collection_feed.Store = null,
    feed_clock_high_water: u64 = 0,
    /// Process-local bounded evidence handles for context / expand.
    evidence_handles: ?*bounded_context.HandleStore = null,
    /// `rural serve` rotates receipt epochs itself: writes keep
    /// flowing past `max_receipts` while the newest receipts stay retained for
    /// dedupe. Embeddings keep owner-driven `receipt_rotate` by default.
    receipt_rotation: ReceiptRotation = .owner,
    /// Gate-owned automatic rotation counters (saturating).
    receipt_rotations: u64 = 0,
    receipt_rotation_failures: u64 = 0,
    /// Runner-owned: a due rotation found a periodic publish pinning the
    /// receipt store and was deferred; no new publish starts until it ran.
    receipt_rotation_waiting: bool = false,
    /// Due rotations deferred because a periodic publish was in flight.
    receipt_rotation_deferrals: u64 = 0,
    /// Canopy vector operations (CV-08); null = the operations are unsupported. Embedder-owned;
    /// the service allocates nothing and opens nothing until a space is used (VEC-1 section 8.4).
    vector: ?*vector_ops.Service = null,

    /// Caller has stopped admission and drained handlers before cleanup.
    pub fn deinitLeases(self: *Application) void {
        self.index_proofs.deinit();
        if (self.evidence_handles) |store| {
            store.deinit();
            self.database.allocator.destroy(store);
            self.evidence_handles = null;
        }
        if (self.feeds) |*store| {
            store.deinit();
            self.feeds = null;
        }
        if (self.inventories) |*store| {
            store.deinit();
            self.inventories = null;
        }
        if (self.leases) |*store| {
            store.deinit();
            self.leases = null;
        }
    }

    /// Load baseline from an existing CURRENT after open. Safe when CURRENT is absent.
    pub fn adoptCheckpointBaseline(self: *Application) void {
        if (self.database.backend == .paged) return;
        const published = self.database.publishedCheckpoint() catch return;
        if (published) |selected| {
            self.checkpoint_base_segment = selected.segment;
            self.checkpoint_base_sequence = selected.sequence;
            self.checkpoint_base_offset = selected.journal_offset;
            self.checkpoint_last_generation = selected.generation;
            self.checkpoint_last_sequence = selected.sequence;
            return;
        }
        const pos = self.database.journalPosition() catch return;
        self.checkpoint_base_segment = pos.first_segment;
        self.checkpoint_base_sequence = 0;
        self.checkpoint_base_offset = pos.header_size;
        self.checkpoint_last_generation = 0;
        self.checkpoint_last_sequence = 0;
    }

    /// Join any in-flight periodic publish, then publish synchronously if the
    /// trigger is still met (clean shutdown). Call after the commit queue drains.
    /// A publish still in flight at shutdown is that shutdown's publish: it is
    /// joined and no second one is started, so shutdown waits for at most one.
    pub fn finishPeriodicCheckpoints(self: *Application) void {
        const was_running = self.checkpoint_future != null and !self.checkpoint_publish_done.load(.acquire);
        self.awaitPeriodicCheckpoint();
        if (was_running) return;
        if (!self.checkpoint_options.enabled) return;
        if (!self.triggerMet()) return;
        if (self.backupRunning()) return;
        if (!self.claimPeriodicPublish()) return;
        defer {
            self.checkpoint_publish_busy.store(false, .release);
            self.checkpoint_publish_done.store(true, .release);
        }
        self.checkpoint_last_attempt_ns = self.awakeNs();
        self.runPeriodicPublish();
    }

    /// Wait for a background periodic publish to finish (no-op when idle).
    pub fn awaitPeriodicCheckpoint(self: *Application) void {
        if (self.checkpoint_future) |*future| {
            future.await(self.database.io);
            self.checkpoint_future = null;
        }
        self.checkpoint_publish_busy.store(false, .release);
        self.checkpoint_publish_done.store(true, .release);
    }

    fn awakeNs(self: *Application) u64 {
        return @intCast(std.Io.Clock.Timestamp.now(self.database.io, .awake).raw.nanoseconds);
    }

    fn backupRunning(self: *Application) bool {
        const recovery = self.recovery orelse return false;
        if (!recovery.gate.tryLock()) return true;
        recovery.gate.unlock(self.database.io);
        return false;
    }

    fn triggerMet(self: *Application) bool {
        if (self.database.backend == .paged) return false;
        const current = self.database.status() catch return false;
        if (current.recovery_required) return false;
        const pos = self.database.journalPosition() catch return false;
        const commits = current.sequence -| self.checkpoint_base_sequence;
        if (pos.segment > self.checkpoint_base_segment) return true;
        const base_offset = if (self.checkpoint_base_offset == 0) pos.header_size else self.checkpoint_base_offset;
        const bytes = pos.size -| base_offset;
        return commits >= self.checkpoint_options.min_commits or bytes >= self.checkpoint_options.min_journal_bytes;
    }

    fn intervalElapsed(self: *Application) bool {
        if (self.checkpoint_options.min_interval_ns == 0) return true;
        if (self.checkpoint_last_attempt_ns == 0) return true;
        return self.awakeNs() -| self.checkpoint_last_attempt_ns >= self.checkpoint_options.min_interval_ns;
    }

    fn claimPeriodicPublish(self: *Application) bool {
        if (self.checkpoint_publish_busy.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return false;
        self.checkpoint_publish_done.store(false, .release);
        return true;
    }

    fn reapPeriodicPublishIfDone(self: *Application) void {
        if (self.checkpoint_future == null) return;
        if (!self.checkpoint_publish_done.load(.acquire)) return;
        self.awaitPeriodicCheckpoint();
    }

    /// Evaluate the D1 trigger after a durable commit. Schedules at most one
    /// background publish without holding the writer. Safe while the Application
    /// gate is held: publish uses only database locks.
    fn considerPeriodicCheckpoint(self: *Application) void {
        if (!self.checkpoint_options.enabled) return;
        self.reapPeriodicPublishIfDone();
        if (self.checkpoint_publish_busy.load(.acquire)) return;
        // Let the deferred receipt rotation run on the next write turn first.
        if (self.receipt_rotation_waiting) return;
        if (!self.triggerMet()) return;
        if (!self.intervalElapsed()) return;
        if (self.backupRunning()) return;
        if (!self.claimPeriodicPublish()) return;
        self.checkpoint_last_attempt_ns = self.awakeNs();
        if (self.checkpoint_options.synchronous) {
            defer {
                self.checkpoint_publish_busy.store(false, .release);
                self.checkpoint_publish_done.store(true, .release);
            }
            self.runPeriodicPublish();
            return;
        }
        self.checkpoint_future = self.database.io.concurrent(periodicPublishWorker, .{self}) catch {
            self.checkpoint_publish_busy.store(false, .release);
            self.checkpoint_publish_done.store(true, .release);
            return;
        };
    }

    fn periodicPublishWorker(self: *Application) void {
        defer self.checkpoint_publish_done.store(true, .release);
        self.runPeriodicPublish();
    }

    fn runPeriodicPublish(self: *Application) void {
        if (self.backupRunning()) return;
        if (!self.triggerMet()) return;
        self.checkpoint_publish_nonce +%= 1;
        var nonce_buf: [16]u8 = undefined;
        const nonce = std.fmt.bufPrint(&nonce_buf, "p{d}", .{self.checkpoint_publish_nonce}) catch "p0";
        const started = self.awakeNs();
        const manifest = self.database.publishCheckpoint(nonce) catch |err| {
            self.checkpoint_publish_failures +|= 1;
            const name = @errorName(err);
            const n = @min(name.len, self.checkpoint_publish_last_error.len);
            @memcpy(self.checkpoint_publish_last_error[0..n], name[0..n]);
            self.checkpoint_publish_last_error_len = n;
            return;
        };
        self.noteSuccessfulPublish(.{
            .segment = manifest.identity.segment,
            .generation = manifest.identity.generation,
            .sequence = manifest.identity.sequence,
            .journal_offset = manifest.identity.journal_offset,
        }, self.awakeNs() -| started);
    }

    fn noteSuccessfulPublish(self: *Application, published: engine_database.Database.PublishedCheckpoint, duration_ns: u64) void {
        self.checkpoint_base_segment = published.segment;
        self.checkpoint_base_sequence = published.sequence;
        self.checkpoint_base_offset = published.journal_offset;
        self.checkpoint_last_generation = published.generation;
        self.checkpoint_last_sequence = published.sequence;
        self.checkpoint_last_duration_ns = duration_ns;
        self.checkpoint_publish_last_error_len = 0;
    }

    /// Sole increment for a post-backup publication whose fence ended unknown:
    /// Recovery only records the event; replay never reaches here with one.
    fn drainCheckpointUnknown(self: *Application, recovery: *Recovery) void {
        const unknown = recovery.checkpoint_unknown.swap(0, .monotonic);
        if (unknown == 0) return;
        self.checkpoint_publish_failures +|= unknown;
        const name = "checkpoint_publication_unknown";
        @memcpy(self.checkpoint_publish_last_error[0..name.len], name);
        self.checkpoint_publish_last_error_len = name.len;
    }

    fn noteSuccessfulPublishFromDisk(self: *Application) void {
        const published = self.database.publishedCheckpoint() catch return;
        const selected = published orelse return;
        self.noteSuccessfulPublish(selected, 0);
    }

    fn evidenceStore(self: *Application) !*bounded_context.HandleStore {
        if (self.evidence_handles == null) {
            const store = try self.database.allocator.create(bounded_context.HandleStore);
            store.* = bounded_context.HandleStore.init(self.database.allocator);
            self.evidence_handles = store;
        }
        return self.evidence_handles.?;
    }

    fn leaseStore(self: *Application) *snapshot_leases.Store {
        if (self.leases == null) {
            self.leases = snapshot_leases.Store.init(self.database.allocator, snapshot_leases.max_per_service);
        }
        return &self.leases.?;
    }

    fn wallClock(io: std.Io) !u64 {
        return std.math.cast(u64, std.Io.Clock.Timestamp.now(io, .real).raw.toMilliseconds()) orelse error.ClockUnavailable;
    }

    fn intakeView(self: *Application, a: Allocator, main: *const state.Snapshot, config: *const sky_catalog.Catalog, checkpoint: execute.Budget) !sky_events.VerifiedAccounting {
        if (self.intake_accounting) |cached| {
            if (cached.open_id == self.database.open_id and
                std.mem.eql(u8, &cached.store_id, &self.database.store_id) and
                cached.branch == main.branch_id and cached.head == main.head and
                std.mem.eql(u8, &cached.catalog_hash, &sky_events.catalogHash(config)))
                return sky_events.resumeAccounting(main, config, cached.count, cached.bytes);
        }
        self.intake_accounting = null;
        self.intake_history_audits +|= 1;
        return sky_events.verifyAccounting(a, main, config, checkpoint);
    }

    pub const InventoryOpenHandoff = struct { context: ?*anyopaque, record: *const fn (?*anyopaque, u64, u64) void };
    pub fn dispatch(raw: ?*anyopaque, context: transport.RequestContext) !transport.Response {
        return dispatchCore(raw, context, null);
    }
    /// First-party inventory adapter receives root custody metadata before any
    /// fallible delivery step. Callback is bounded/nonallocating and cannot fail.
    pub fn dispatchInventory(raw: ?*anyopaque, context: transport.RequestContext, handoff: InventoryOpenHandoff) !transport.Response {
        if (context.route != .query) return error.Forbidden;
        return dispatchCore(raw, context, handoff);
    }
    fn dispatchCore(raw: ?*anyopaque, context: transport.RequestContext, handoff: ?InventoryOpenHandoff) !transport.Response {
        const self: *Application = @ptrCast(@alignCast(raw.?));
        if (self.database.backend != .paged) return dispatchOwned(raw, context, handoff);
        const budget_owner = try self.database.beginNativeRequest();
        defer budget_owner.leave();
        if (context.body.len > 80 * 1024) return error.RequestTooLarge;
        try engine_database.NativeBudget.reserve(budget_owner, context.body.len);
        defer engine_database.NativeBudget.release(budget_owner, context.body.len);
        // Parser/lowerer/query/result owners share the native counted allocator.
        // Only the final bytes cross into caller-owned transport output memory.
        var arena = std.heap.ArenaAllocator.init(self.database.allocator);
        defer arena.deinit();
        var owned_context = context;
        owned_context.allocator = arena.allocator();
        var response = try dispatchOwned(raw, owned_context, handoff);
        try engine_database.NativeBudget.reserve(budget_owner, response.body.len);
        defer engine_database.NativeBudget.release(budget_owner, response.body.len);
        response.body = try context.allocator.dupe(u8, response.body);
        return response;
    }
    fn dispatchOwned(raw: ?*anyopaque, context: transport.RequestContext, handoff: ?InventoryOpenHandoff) !transport.Response {
        const self: *Application = @ptrCast(@alignCast(raw.?));
        var request_id: []const u8 = "00000000000000000000000000000000";
        var rejection_proven = false;
        const bytes = self.handle(context, &request_id, &rejection_proven, handoff) catch |err| {
            if (err == error.OutOfMemory or err == error.Canceled) return err;
            if (err == error.QueueFull or err == error.QueueShed) return self.refusal(context, request_id);
            return .{ .body = try std.json.Stringify.valueAlloc(context.allocator, .{
                .protocol = contracts.protocol,
                .request_id = request_id,
                .ok = false,
                .@"error" = .{ .code = errorCode(err), .rejection_proven = rejection_proven, .inventory = inventoryDetail(err), .vector = vector_ops.refusalName(err) },
            }, .{ .emit_null_optional_fields = false }) };
        };
        return .{ .body = bytes };
    }

    /// Typed overload: nothing executed, so the same identity may be retried
    /// after the hint. The loopback keeps the connection alive for it.
    fn refusal(self: *Application, context: transport.RequestContext, request_id: []const u8) !transport.Response {
        const retry_ms = self.commit_queue.retryAfterMs(context.io);
        return .{
            .status = .service_unavailable,
            .retry_after_seconds = @intCast(@max(1, (retry_ms + 999) / 1000)),
            .body = try std.json.Stringify.valueAlloc(context.allocator, .{
                .protocol = contracts.protocol,
                .request_id = request_id,
                .ok = false,
                .@"error" = .{ .code = "busy", .rejection_proven = true, .retry = "same_identity", .retry_after_ms = try dec(context.allocator, retry_ms) },
            }, .{}),
        };
    }

    fn handle(self: *Application, context: transport.RequestContext, request_id: *[]const u8, rejection_proven: *bool, handoff: ?InventoryOpenHandoff) ![]u8 {
        try context.check();
        const owner = same(context.principal_id, "owner");
        if (context.principal_id.len == 0) return error.Forbidden;
        const trusted = context.can_write and (owner or control_catalog.isFixture(context.principal_id));
        // Refuse before parsing, without the request id. A query passes only when it names an
        // operation that is open to this reader; the parsed operation is checked again below.
        if (!trusted and (context.route != .query or !self.peekReaderQuery(context.principal_id, context.body))) return error.Forbidden;
        if (!owner and context.route != .command and context.route != .query) return error.Forbidden;
        // Refuse before parsing when the queue is already at its limit. The
        // unparsed identity is echoed only when it is unambiguous.
        if (context.route == .command) if (peekRequestId(context.body)) |supplied| {
            if (self.commit_queue.refuseEarly(context.io, context.body.len)) {
                request_id.* = supplied;
                return error.QueueFull;
            }
        };
        const a = context.allocator;
        try framing.preflight(a, context.body, .{ .max_message_bytes = if (self.database.backend == .paged) 80 * 1024 else 1024 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 });
        const root = try std.json.parseFromSliceLeaky(Value, a, context.body, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false });
        const object = try asObject(root);
        if (context.route == .status and object.count() == 0) return self.status(a, request_id.*);
        try only(object, &.{ "protocol", "store_id", "session_id", "receipt_epoch", "request_id", "branch_id", "expected_head", "operation", "arguments" });
        if (!trusted and !self.readerQuery(context.principal_id, try string(object, "operation"))) return error.Forbidden;
        const supplied_id = try string(object, "request_id");
        const id = try wire.parseRequestId(supplied_id);
        request_id.* = supplied_id;
        try wire.protocolMatches(try string(object, "protocol"));
        const current = try self.database.status();
        const store = try hexId(try string(object, "store_id"));
        const session = try hexId(try string(object, "session_id"));
        if (!std.mem.eql(u8, &store, &current.store_id)) return error.WrongStore;
        if (!std.mem.eql(u8, &session, &self.session_id)) return error.StaleSession;
        if (context.route == .status) return self.status(a, request_id.*);
        const receipt_epoch = if (context.route == .command) try decimal(object, "receipt_epoch") else 0;
        if (context.route == .command and receipt_epoch == 0) return error.InvalidRequest;
        const branch = try decimal(object, "branch_id");
        const operation = try string(object, "operation");
        if (handoff != null and !(same(operation, "inventory_open") or same(operation, "inventory_page") or same(operation, "inventory_release"))) return error.UnsupportedOperation;
        // Canopy vector operations carry their own partition authority (vector_ops.zig); the
        // command-route writer check above already ran.
        if (vector_ops.isOperation(operation)) return self.vectorRequest(context, request_id.*, rejection_proven, object, root, store, receipt_epoch, id, branch, operation);
        const intent_command = intent.isCommand(operation);
        const intent_query = intent.isQuery(operation);
        const mandate_command = mandates.isCommand(operation);
        const mandate_query = mandates.isQuery(operation);
        const wallet_command = wallet.isCommand(operation);
        const wallet_query = wallet.isQuery(operation);
        const proposal_command = proposals.isCommand(operation);
        const proposal_query = proposals.isQuery(operation);
        const work_command = contributed_work.isCommand(operation);
        const work_query = contributed_work.isQuery(operation);
        const enable_work_test = same(operation, "enable_work_test");
        const enable_proposals = same(operation, "enable_proposals");
        const enable_wallet = same(operation, "enable_wallet");
        const enable_intent = same(operation, "enable_intent");
        const discovery_query = isDiscoveryQuery(operation);
        if (discovery_query) {
            if (context.route != .query) return error.UnsupportedOperation;
        } else {
            if (!trusted) return error.Forbidden;
            if (!owner and !intent_command and !intent_query and !mandate_command and !mandate_query and !wallet_command and !wallet_query and !proposal_command and !proposal_query and !work_command and !work_query) return error.Forbidden;
        }
        if ((intent_command or intent_query) and branch != 1) return error.Forbidden;
        const config_command = same(operation, "register_source") or same(operation, "define_metric");
        const control_query = same(operation, "intake_catalog");
        if (config_command or control_query or enable_intent or mandate_command or mandate_query or enable_wallet or wallet_command or wallet_query or enable_proposals or proposal_command or proposal_query or enable_work_test or work_command or work_query) {
            if (branch != 2) return error.Forbidden;
        } else if (!contracts.isDataBranch(branch)) return error.Forbidden;
        if ((same(operation, "ingest_events") or same(operation, "revise_events") or same(operation, "analytics") or discovery_query) and branch != 1) return error.Forbidden;
        const arguments = try asObject(object.get("arguments") orelse return error.InvalidRequest);
        if (context.route == .command and same(operation, "backup")) {
            if (branch != 1) return error.Forbidden;
            if (object.contains("expected_head") or arguments.count() != 0) return error.InvalidRequest;
            if (self.recovery == null) return error.UnsupportedOperation;
            var work: CommandWork = .{ .incarnation = store, .receipt_epoch = receipt_epoch, .context = context, .request_id = request_id.*, .id = id, .branch = branch, .operation = operation, .arguments = arguments, .rejection_proven = rejection_proven, .maintained_index = self.maintained_index };
            return self.submitCommand(&work, .barrier);
        }
        if (context.route == .query) {
            if (object.contains("expected_head")) return error.InvalidRequest;
            if (config_command or enable_intent or intent_command or mandate_command or enable_wallet or wallet_command or enable_proposals or proposal_command or enable_work_test or work_command) return error.UnsupportedOperation;
            if (intent_query or mandate_query or wallet_query or proposal_query or work_query) return self.readIntent(context, request_id.*, operation, arguments);
            if (same(operation, "compare")) return self.readCompare(context, request_id.*, branch, arguments);
            if (same(operation, "branches")) return self.readBranches(context, request_id.*, branch, arguments);
            if (same(operation, "inventory_open") or same(operation, "inventory_page") or same(operation, "inventory_release")) return self.readPublicInventory(context, request_id.*, branch, operation, arguments, handoff);
            if (same(operation, "collection_feed_open") or same(operation, "collection_feed_poll") or same(operation, "collection_feed_release")) return self.readCollectionFeed(context, request_id.*, branch, operation, arguments);
            if (same(operation, "pin_snapshot")) return self.pinSnapshot(context, request_id.*, branch, arguments);
            if (same(operation, "release")) return self.releaseSnapshot(context, request_id.*, arguments);
            if (same(operation, "catalog")) return self.readCatalog(context, request_id.*, branch, arguments);
            if (same(operation, "context")) return self.readContext(context, request_id.*, branch, arguments);
            if (same(operation, "expand")) return self.readExpand(context, request_id.*, branch, arguments);
            if (control_query or same(operation, "analytics")) return self.readIntake(context, request_id.*, branch, operation, arguments);
            return self.read(context, request_id.*, branch, operation, arguments);
        }
        if (context.route != .command or intent_query or mandate_query or wallet_query or proposal_query or work_query) return error.UnsupportedOperation;
        try rejectRemovedDocumentSpelling(operation, arguments);
        // Head-free intake is idempotent by event identity and needs no
        // freshness guard; every other command keeps its required head.
        const head: ?u64 = if (same(operation, "receipt_rotate")) blk: {
            if (object.contains("expected_head")) return error.InvalidRequest;
            break :blk null;
        } else if (same(operation, "ingest_events") and !object.contains("expected_head")) null else try decimal(object, "expected_head");
        const logical = try logicalHash(a, context.principal_id, root);
        var work: CommandWork = .{ .incarnation = store, .receipt_epoch = receipt_epoch, .context = context, .request_id = request_id.*, .id = id, .branch = branch, .head = head, .logical = logical, .operation = operation, .arguments = arguments, .rejection_proven = rejection_proven, .maintained_index = self.maintained_index };
        return self.submitCommand(&work, if (isDocumentWrite(operation)) .document else .barrier);
    }

    /// The queries a principal without write authority may run: discovery for every reader,
    /// vector queries for a principal that holds a vector grant.
    fn readerQuery(self: *const Application, principal: []const u8, operation: []const u8) bool {
        if (isDiscoveryQuery(operation)) return true;
        const vector = self.vector orelse return false;
        return vector_ops.isQuery(operation) and vector.config.grantOf(principal) != null;
    }

    /// Whether the unparsed body has an `"operation":"<name>"` member open to this reader.
    /// It only refuses; a match at the wrong depth is caught by the check after parsing.
    fn peekReaderQuery(self: *const Application, principal: []const u8, body: []const u8) bool {
        const needle = "\"operation\"";
        var at: usize = 0;
        while (std.mem.indexOfPos(u8, body, at, needle)) |found| {
            at = found + needle.len;
            var rest = std.mem.trimStart(u8, body[at..], " \t\r\n");
            if (rest.len == 0 or rest[0] != ':') continue;
            rest = std.mem.trimStart(u8, rest[1..], " \t\r\n");
            if (rest.len == 0 or rest[0] != '"') continue;
            const end = std.mem.indexOfScalar(u8, rest[1..], '"') orelse return false;
            if (self.readerQuery(principal, rest[1..][0..end])) return true;
        }
        return false;
    }

    fn submitCommand(self: *Application, work: *CommandWork, kind: commit_queue.Kind) ![]u8 {
        var job: commit_queue.Job = .{ .kind = kind, .bytes = work.context.body.len, .deadline = work.context.deadline, .context = work };
        self.commit_queue.submit(work.context.io, &job, .{ .context = self, .run = runQueued }) catch |err| {
            if (err == error.QueueFull or err == error.QueueShed) work.rejection_proven.* = true;
            return err;
        };
        if (work.failure) |err| return err;
        if (work.response) |bytes| return bytes;
        return self.committed(work.context.allocator, work.request_id, work.receipt.?, work.replayed);
    }

    fn runQueued(raw: ?*anyopaque, jobs: []const *commit_queue.Job) void {
        const self: *Application = @ptrCast(@alignCast(raw.?));
        self.rotateReceiptsIfDue();
        if (jobs.len == 1 or jobs[0].kind == .barrier) {
            self.runSerial(workOf(jobs[0]));
            return;
        }
        // A large existing batch keeps its standalone admission envelope. Split
        // adjacent jobs before the Engine's aggregate mutation cap is exceeded.
        var start: usize = 0;
        while (start < jobs.len) {
            var end = start;
            var mutations: usize = 0;
            while (end < jobs.len) : (end += 1) {
                const count = mutationEstimate(workOf(jobs[end]));
                if (count > commit_group.max_total_mutations - mutations) break;
                mutations += count;
            }
            if (end <= start + 1) {
                self.runSerial(workOf(jobs[start]));
                start += 1;
            } else {
                self.runDocumentGroup(jobs[start..end]);
                start = end;
            }
        }
    }

    /// Automatic policy: before a write turn, when the active epoch holds half
    /// of `max_receipts` (or the retained set is full), journal one ordinary
    /// `rotate_receipts` command with `new_floor = active`. The previous sealed
    /// epoch is dropped, the current one becomes the sealed retry window, so
    /// at least the newest half of the cap stays retained for dedupe and replay.
    /// A refused rotation (for example a live snapshot lease) changes nothing and is
    /// retried before the next write; only if it keeps failing until the cap
    /// do writes get the named `receipt_capacity` refusal.
    ///
    /// A background periodic checkpoint pins the receipt store for its whole
    /// publish, which can take many seconds on a large store. The write path
    /// never waits for it while there is headroom: the rotation is deferred,
    /// no new publish is started meanwhile, and the first write turn after the
    /// publish ends rotates. Only a full retained set (writes would otherwise
    /// be refused) joins the in-flight publish.
    fn rotateReceiptsIfDue(self: *Application) void {
        if (self.receipt_rotation != .auto or self.database.backend == .paged) return;
        const io = self.database.io;
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        const retention = self.database.receiptRetention() catch return;
        if (!receiptRotationDue(retention)) {
            self.receipt_rotation_waiting = false;
            return;
        }
        self.reapPeriodicPublishIfDone();
        if (self.checkpoint_publish_busy.load(.acquire)) {
            if (retention.retained < retention.limit) {
                if (!self.receipt_rotation_waiting) self.receipt_rotation_deferrals +|= 1;
                self.receipt_rotation_waiting = true;
                return;
            }
            self.awaitPeriodicCheckpoint();
        }
        self.receipt_rotation_waiting = false;
        self.rotateReceipts(retention) catch |err| {
            self.receipt_rotation_failures +|= 1;
            // Log the first failure of a streak and then every 1024th.
            if (self.receipt_rotation_failures & 1023 == 1) std.log.warn("receipt rotation refused: code={s} error={s} active={d} retained={d} limit={d} failures={d}", .{ errorCode(err), @errorName(err), retention.active, retention.retained, retention.limit, self.receipt_rotation_failures });
            return;
        };
        self.receipt_rotations +|= 1;
        self.receipt_rotation_failures = 0;
        std.log.info("receipt epoch rotated: active={d} floor={d} retained_before={d} limit={d}", .{ retention.active + 1, retention.active, retention.retained, retention.limit });
    }

    fn rotateReceipts(self: *Application, retention: Database.ReceiptRetention) !void {
        const current = try self.database.status();
        const command: state.Command = .{ .rotate_receipts = .{ .expected_active = retention.active, .new_floor = retention.active } };
        const outcome = try self.database.transact(self.database.store_id, .{ .receipt_epoch = retention.active, .context = current.context, .request_id = automaticRotationId(retention.active), .request_hash = state.Engine.hashCommand(command), .logical_request_hash = automaticRotationLogical(retention.active), .command = command });
        if (outcome.replayed) return error.IdempotencyConflict;
    }

    fn runSerial(self: *Application, work: *CommandWork) void {
        work.response = (if (same(work.operation, "backup")) self.backup(work) else if (vector_ops.isCommand(work.operation)) self.executeVectorCommand(work) else self.executeCommand(work)) catch |err| {
            work.failure = err;
            return;
        };
        // After the Application gate is released; writer is not held.
        if (work.failure == null and !same(work.operation, "backup")) self.considerPeriodicCheckpoint();
    }

    fn runDocumentGroup(self: *Application, jobs: []const *commit_queue.Job) void {
        const io = self.database.io;
        // Queue admission protects the leader from cancellation until every
        // member's result is published. Mutable domain commands are FIFO barriers.
        var turn: GateTurn = .{ .io = io, .gate = &self.gate, .held = false };
        turn.gate.lockUncancelable(turn.io);
        turn.held = true;
        defer if (turn.held) turn.gate.unlock(turn.io);
        var members: [commit_group.max_members]commit_group.Member = undefined;
        for (jobs, members[0..jobs.len]) |job, *member| {
            member.* = .{ .context = workOf(job), .payload = &.{}, .prepare = prepareDocument };
        }
        var result = self.groupDatabase(&turn, workOf(jobs[0]).incarnation, members[0..jobs.len]) catch |err| {
            if (preappendGroupLimit(err)) {
                // These five still mean no journal write. The queue keeps this
                // FIFO turn; each serial command acquires its own gate.
                for (jobs) |job| {
                    const work = workOf(job);
                    work.rejection_proven.* = false;
                    work.response = null;
                    work.failure = null;
                    work.receipt = null;
                    work.replayed = false;
                }
                self.intake_accounting = null;
                turn.gate.unlock(turn.io);
                turn.held = false;
                for (jobs) |job| self.runSerial(workOf(job));
                return;
            }
            // This interface supplies no per-member phase proof on a top-level
            // error. Preserve retry identity and never assert definite rejection.
            for (jobs) |job| {
                const work = workOf(job);
                work.rejection_proven.* = false;
                work.failure = error.AppendOutcomeUnknown;
            }
            self.intake_accounting = null;
            return;
        };
        defer result.deinit();
        self.document_groups.groups +|= 1;
        self.document_groups.members +|= jobs.len;
        self.document_groups.frames +|= result.stats.frames;
        self.document_groups.syncs +|= result.stats.syncs;
        for (jobs, result.outcomes) |job, outcome| {
            const work = workOf(job);
            switch (outcome) {
                .committed => |receipt| {
                    work.rejection_proven.* = false;
                    work.receipt = receipt;
                },
                .replayed => |receipt| {
                    work.rejection_proven.* = false;
                    work.receipt = receipt;
                    work.replayed = true;
                },
                .rejected => |err| work.failure = err,
                .unknown => {
                    work.rejection_proven.* = false;
                    work.failure = error.AppendOutcomeUnknown;
                },
            }
        }
        // Grouped documents do not maintain the intake proof. The next intake
        // verifies its exact root instead of trusting an earlier branch head.
        self.intake_accounting = null;
        if (result.stats.frames > 0) self.considerPeriodicCheckpoint();
    }

    fn preappendGroupLimit(err: anyerror) bool {
        return switch (err) {
            error.GroupIntentLimit,
            error.GroupCowBudget,
            error.GroupMutationLimit,
            error.GroupPayloadLimit,
            error.OutOfMemory,
            => true,
            else => false,
        };
    }

    fn serialDatabase(self: *Application, turn: *GateTurn, incarnation: [16]u8, request: state.Request) !engine_database.CommitResult {
        const outcome = self.database.transactWithHook(incarnation, request, turn.hook());
        if (!turn.held) {
            turn.gate.lockUncancelable(turn.io);
            turn.held = true;
        }
        const result = try outcome;
        self.carryIntakeAccounting(request.command, result);
        return result;
    }

    /// A fresh batch applies exactly its mutations to its expected head. When
    /// none touches `__rural/event`, the audited event totals of that
    /// predecessor root still describe the new root, so the plain proof moves
    /// to the new head instead of forcing the next intake to rescan every
    /// event (for example after each document CRUD commit on main).
    fn carryIntakeAccounting(self: *Application, command: state.Command, result: engine_database.CommitResult) void {
        const batch = switch (command) {
            .batch => |b| b,
            else => return,
        };
        for (batch.mutations) |mutation| {
            const key = switch (mutation) {
                .put, .create => |entry| entry.key,
                .delete => |k| k,
            };
            if (std.mem.startsWith(u8, key, "__rural/event")) return;
        }
        self.advanceIntakeProof(batch.branch_id, batch.expected_head, result.receipt, result.replayed);
    }

    fn advanceIntakeProof(self: *Application, branch: u64, predecessor: u64, receipt: state.Receipt, replayed: bool) void {
        const cached = self.intake_accounting orelse return;
        if (replayed or receipt.kind != .batch or receipt.branch_id != branch) return;
        if (cached.branch != branch or cached.head != predecessor or cached.open_id != self.database.open_id) return;
        self.intake_accounting.?.head = receipt.head;
    }

    fn groupDatabase(self: *Application, turn: *GateTurn, incarnation: [16]u8, members: []const commit_group.Member) !commit_group.Result {
        defer if (!turn.held) {
            turn.gate.lockUncancelable(turn.io);
            turn.held = true;
        };
        return self.database.transactGroupWithHook(incarnation, members, turn.hook());
    }

    fn indexScope(self: *Application, context: transport.RequestContext, current: state.Context, authority_head: u64) index_custody.Scope {
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("rural.index-custody-authority/1");
        var bytes: [8]u8 = undefined;
        for ([_]u64{ authority_head, current.authorization_epoch, current.catalog_version }) |value| {
            std.mem.writeInt(u64, &bytes, value, .little);
            hash.update(&bytes);
        }
        hash.update(&.{@intFromBool(context.can_write)});
        hash.update(context.principal_id);
        return .{ .store_id = self.database.store_id, .open_id = self.database.open_id, .authority = hash.finalResult() };
    }

    const SerialIndexPublication = struct {
        app: *Application,
        io: std.Io,
        selected: documents.MaintainedIndex,
        scope: index_custody.Scope,
        lowered: ?index_custody.Lowered = null,
        fn binding(raw: *anyopaque, hash: state.Hash, nonce: u64, branch: u64) void {
            const self: *SerialIndexPublication = @ptrCast(@alignCast(raw));
            self.lowered = .{ .command_hash = hash, .before_nonce = nonce, .branch = branch };
        }
        fn prepare(raw: *anyopaque, before: *const state.Engine, after: *const state.Engine, request: *const state.Request) !?engine_database.PublicationCandidate {
            const self: *SerialIndexPublication = @ptrCast(@alignCast(raw));
            const lowered = self.lowered orelse return null;
            var old = try before.snapshot(lowered.branch);
            defer old.deinit();
            var next = try after.snapshot(lowered.branch);
            defer next.deinit();
            const candidate = self.app.index_proofs.prepareSuccessor(self.app.database.allocator, self.io, &old, &next, self.selected, self.scope, lowered, request, self.app.index_work) catch |err| switch (err) {
                error.OutOfMemory, error.Capacity, error.Busy => return null,
                else => return err,
            };
            return if (candidate) |value| .{ .context = value.context, .nonce = value.nonce } else null;
        }
        fn publish(raw: *anyopaque, candidate: ?engine_database.PublicationCandidate) void {
            const self: *SerialIndexPublication = @ptrCast(@alignCast(raw));
            _ = self.app.index_proofs.publish(self.io, if (candidate) |value| .{ .context = value.context, .nonce = value.nonce } else null);
        }
        fn cancel(raw: *anyopaque, candidate: ?engine_database.PublicationCandidate) void {
            const self: *SerialIndexPublication = @ptrCast(@alignCast(raw));
            _ = self.app.index_proofs.cancel(self.io, if (candidate) |value| .{ .context = value.context, .nonce = value.nonce } else null);
        }
    };

    const NativeIndexPublication = struct {
        app: *Application,
        io: std.Io,
        selected: documents.MaintainedIndex,
        scope: index_custody.Scope,
        lowered: index_custody.NativeLowered,
        fn prepare(raw: *anyopaque, before: *const paged_store.NativeReadView, request: *const state.Request) !?native_backend.Candidate {
            const self: *NativeIndexPublication = @ptrCast(@alignCast(raw));
            const token = try self.app.index_proofs.prepareNativeSuccessor(self.app.database.allocator, self.io, before, self.selected, self.scope, self.lowered, request);
            return if (token) |value| .{ .context = value.context, .nonce = value.nonce } else null;
        }
        fn bind(raw: *anyopaque, token: native_backend.Candidate, sealed: *?paged_store.NativeReadView) !bool {
            const self: *NativeIndexPublication = @ptrCast(@alignCast(raw));
            return self.app.index_proofs.bindNative(self.io, .{ .context = token.context, .nonce = token.nonce }, sealed);
        }
        fn publish(raw: *anyopaque, token: native_backend.Candidate) void {
            const self: *NativeIndexPublication = @ptrCast(@alignCast(raw));
            _ = self.app.index_proofs.publish(self.io, .{ .context = token.context, .nonce = token.nonce });
        }
        fn cancel(raw: *anyopaque, token: native_backend.Candidate) void {
            const self: *NativeIndexPublication = @ptrCast(@alignCast(raw));
            _ = self.app.index_proofs.cancel(self.io, .{ .context = token.context, .nonce = token.nonce });
        }
    };

    fn documentsBatch(self: *Application, context: transport.RequestContext, turn: *GateTurn, incarnation: [16]u8, receipt_epoch: u64, a: Allocator, id: state.RequestId, items: []const documents.BatchItem, logical: state.Hash, rejection_proven: *bool) !state.Receipt {
        defer if (!turn.held) {
            turn.gate.lockUncancelable(turn.io);
            turn.held = true;
        };
        const current = try self.database.status();
        const authority = try self.database.branchInfo(2, current.context);
        var publication: ?SerialIndexPublication = if (self.maintained_index) |selected| .{ .app = self, .io = context.io, .selected = selected, .scope = self.indexScope(context, current.context, authority.head) } else null;
        const batch_result = try documents.batchWithOptions(a, self.database, id, items, .{
            .incarnation = incarnation,
            .receipt_epoch = receipt_epoch,
            .logical_request_hash = logical,
            .maintained_index = self.maintained_index,
            .maintenance_work = self.index_work,
            .maintained_binding = if (publication) |*owner| .{ .context = owner, .run = SerialIndexPublication.binding } else null,
            .publication_observer = if (publication) |*owner| .{ .context = owner, .prepare = SerialIndexPublication.prepare, .publish = SerialIndexPublication.publish, .cancel = SerialIndexPublication.cancel } else null,
            .rejection_proven = rejection_proven,
            .before_append_hook = turn.hook(),
        });
        // Derived index deltas remain in the same receipt-bearing document batch.
        if (!turn.held) {
            turn.gate.lockUncancelable(turn.io);
            turn.held = true;
        }
        if (items.len > 0) self.advanceIntakeProof(items[0].write.branch_id, items[0].write.expected_head, batch_result.receipt, batch_result.replayed);
        return batch_result.receipt;
    }

    fn prepareDocument(raw: ?*anyopaque, allocator: Allocator, staged: *const state.Engine, _: []const u8) !commit_group.Decision {
        const work: *CommandWork = @ptrCast(@alignCast(raw.?));
        work.rejection_proven.* = false;
        if (!work.context.can_write or !same(work.context.principal_id, "owner") or !contracts.isDataBranch(work.branch)) return error.Forbidden;
        const freshness = staged.currentContext();
        if (try staged.receipt(work.receipt_epoch, work.id)) |receipt| {
            const original = receipt.logical_request_hash orelse return error.IdempotencyConflict;
            if (!std.mem.eql(u8, &original, &work.logical)) return error.IdempotencyConflict;
            return .{ .replay = .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .branch_id = work.branch, .request_id = work.id, .logical_request_hash = work.logical } };
        }
        _ = try @import("../engine/receipt_epochs.zig").admit(staged.receipt_epochs, work.receipt_epoch, .absent, staged.receiptCount() < staged.limits.max_receipts);
        work.rejection_proven.* = true;
        var snapshot = try staged.snapshot(work.branch);
        defer snapshot.deinit();
        // Application's historical error ordering checks the requested head
        // before wire/body lowering; the lower-level helper keeps its own order.
        const head = work.head orelse return error.InvalidRequest;
        if (snapshot.head != head) return error.RevisionConflict;
        const items = try lowerItems(allocator, &snapshot, work.id, head, work.operation, work.arguments);
        try work.context.check();
        const command = try documents.lowerMaintainedBatch(allocator, &snapshot, staged.limits, items, work.maintained_index);
        try work.context.check();
        return .{ .request = .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = work.id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = work.logical, .command = command } };
    }

    /// Canopy vector request (vector_ops.zig). RAM backend, branch 1, head-free commands.
    fn vectorRequest(self: *Application, context: transport.RequestContext, request_id: []const u8, rejection_proven: *bool, object: std.json.ObjectMap, root: Value, store: [16]u8, receipt_epoch: u64, id: state.RequestId, branch: u64, operation: []const u8) ![]u8 {
        const service = self.vector orelse return error.UnsupportedOperation;
        if (self.database.backend == .paged) return error.UnsupportedNativeOperation;
        if (branch != 1) return error.Forbidden;
        // Head-free: vector writes are ordered by caller revisions per id (VEC-1 section 5.8).
        if (object.contains("expected_head")) return error.InvalidRequest;
        const arguments = try asObject(object.get("arguments") orelse return error.InvalidRequest);
        const a = context.allocator;
        if (context.route == .query) {
            if (!vector_ops.isQuery(operation)) return error.UnsupportedOperation;
            var path: VectorCommit = .{ .app = self, .work = null };
            const result = try service.query(context.io, a, .{ .principal = context.principal_id, .can_write = context.can_write }, operation, arguments, path.commitPath());
            return std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = result }, .{});
        }
        if (context.route != .command or !vector_ops.isCommand(operation)) return error.UnsupportedOperation;
        const logical = try logicalHash(a, context.principal_id, root);
        var work: CommandWork = .{ .incarnation = store, .receipt_epoch = receipt_epoch, .context = context, .request_id = request_id, .id = id, .branch = branch, .head = null, .logical = logical, .operation = operation, .arguments = arguments, .rejection_proven = rejection_proven };
        return self.submitCommand(&work, .barrier);
    }

    /// Runs one vector command alone under the gate. Every durable change goes through
    /// `VectorCommit.commit` (one `Database.transact` each); the reply is sent only after the
    /// first commit's durable cut, with its receipt (vector_ops.zig file comment, step 1).
    fn executeVectorCommand(self: *Application, work: *CommandWork) ![]u8 {
        const context = work.context;
        const a = context.allocator;
        const service = self.vector orelse return error.UnsupportedOperation;
        try self.gate.lock(context.io);
        defer self.gate.unlock(context.io);
        try context.check();
        const current = try self.database.status();
        if (try self.database.receipt(work.incarnation, work.receipt_epoch, work.id, current.context)) |receipt| {
            const prior = receipt.logical_request_hash orelse return error.IdempotencyConflict;
            if (!std.mem.eql(u8, &prior, &work.logical)) return error.IdempotencyConflict;
            return self.vectorCommitted(a, work.request_id, receipt, true, null);
        }
        work.rejection_proven.* = true;
        var path: VectorCommit = .{ .app = self, .work = work };
        const result = try service.command(context.io, a, .{ .principal = context.principal_id, .can_write = context.can_write }, work.operation, work.arguments, path.commitPath());
        return self.vectorCommitted(a, work.request_id, path.first, false, result);
    }

    fn vectorCommitted(self: *Application, a: Allocator, request_id: []const u8, receipt: ?state.Receipt, replayed: bool, result: ?Value) ![]u8 {
        var object: std.json.ObjectMap = if (result) |r| r.object else .{};
        try object.put(a, "replayed", .{ .bool = replayed });
        const r = receipt orelse return std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = Value{ .object = object } }, .{});
        const current = try self.database.status();
        return std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = Value{ .object = object },
            .receipt = .{ .receipt_epoch = try dec(a, r.receipt_epoch), .store_id = try hex(a, &current.store_id), .branch_id = try dec(a, r.branch_id), .request_id = request_id, .committed_head = try dec(a, r.head), .durable_position = try dec(a, r.sequence), .logical_request_hash = try hex(a, &r.logical_request_hash.?), .engine_command_hash = try hex(a, &r.request_hash) },
        }, .{});
    }

    /// The vector store's commit path (vector_ops.CommitPath): one batch on branch 1 at its
    /// current head per commit, durable when `Database.transact` returns; reads come from the
    /// published branch-1 snapshot.
    const VectorCommit = struct {
        app: *Application,
        /// Null for queries, which never commit.
        work: ?*CommandWork,
        commits: u32 = 0,
        first: ?state.Receipt = null,

        fn commitPath(self: *VectorCommit) vector_ops.CommitPath {
            return .{ .ctx = self, .vtable = &vtable };
        }
        const vtable: vector_ops.CommitPath.VTable = .{ .commit = commitFn, .read = readFn };

        fn commitFn(raw: *anyopaque, mutations: []const state.Mutation) anyerror!void {
            const self: *VectorCommit = @ptrCast(@alignCast(raw));
            const work = self.work orelse return error.Forbidden;
            const app = self.app;
            const current = try app.database.status();
            const info = try app.database.branchInfo(1, current.context);
            const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = info.head, .mutations = mutations } };
            var id = work.id;
            var logical = work.logical;
            if (self.commits != 0) {
                // A later commit of the same request (the seal a put triggers) gets its own identity.
                var h = std.crypto.hash.sha2.Sha256.init(.{});
                h.update("rural.canopy-vector.follow-up-commit/1");
                h.update(&work.id);
                var n: [4]u8 = undefined;
                std.mem.writeInt(u32, &n, self.commits, .little);
                h.update(&n);
                h.final(&logical);
                id = logical[0..16].*;
            }
            work.rejection_proven.* = false;
            const result = try app.database.transact(work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = current.context, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command });
            if (result.replayed) return error.IdempotencyConflict;
            app.carryIntakeAccounting(command, result);
            self.commits += 1;
            if (self.first == null) self.first = result.receipt;
        }

        fn readFn(raw: *anyopaque, allocator: Allocator, prefix: []const u8) anyerror![]vector_ops.Entry {
            const self: *VectorCommit = @ptrCast(@alignCast(raw));
            const database = self.app.database;
            const current = try database.status();
            var snapshot = try database.snapshot(1, current.context);
            defer snapshot.deinit();
            var list: std.ArrayList(vector_ops.Entry) = .empty;
            var it = snapshot.data.iteratorFrom(prefix);
            defer it.deinit();
            while (it.next()) |entry| {
                if (!std.mem.startsWith(u8, entry.key, prefix)) break;
                try list.append(allocator, .{ .key = try allocator.dupe(u8, entry.key), .value = try allocator.dupe(u8, entry.value) });
            }
            return list.items;
        }
    };

    fn executeCommand(self: *Application, work: *CommandWork) ![]u8 {
        if (self.database.backend == .paged) return self.executeNativeCommand(work);
        return self.executeRamCommand(work);
    }

    fn executeNativeCommand(self: *Application, work: *CommandWork) ![]u8 {
        const context = work.context;
        const a = context.allocator;
        const request_id = work.request_id;
        const id = work.id;
        const branch = work.branch;
        const operation = work.operation;
        const arguments = work.arguments;
        const requested_head = work.head;
        const logical = work.logical;
        const rejection_proven = work.rejection_proven;
        try self.gate.lock(context.io);
        defer self.gate.unlock(context.io);
        try context.check();
        if (!context.can_write or !same(context.principal_id, "owner")) return error.Forbidden;
        const current = try self.database.status();
        const freshness = current.context;
        const rotating = same(operation, "receipt_rotate");
        if (rotating and (!context.can_control_receipts or branch != 1)) return error.Forbidden;
        if (!rotating and !contracts.isDataBranch(branch)) return error.Forbidden;
        const historical = if (rotating) try self.database.controlReceipt(work.incarnation, work.receipt_epoch, id, freshness) else try self.database.receipt(work.incarnation, work.receipt_epoch, id, freshness);
        if (historical) |receipt| {
            const prior = receipt.logical_request_hash orelse return error.IdempotencyConflict;
            if (!std.mem.eql(u8, &prior, &logical)) return error.IdempotencyConflict;
            return self.committed(a, request_id, receipt, true);
        }
        rejection_proven.* = true;
        if (rotating) {
            try only(arguments, &.{ "expected_active", "new_floor" });
            const command: state.Command = .{ .rotate_receipts = .{ .expected_active = try decimal(arguments, "expected_active"), .new_floor = try decimal(arguments, "new_floor") } };
            // Cached custody is process-local; live borrows still refuse drain.
            try self.index_proofs.invalidateNative(context.io);
            try context.check();
            rejection_proven.* = false;
            const outcome = try self.database.transact(work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command });
            return self.committed(a, request_id, outcome.receipt, outcome.replayed);
        }
        if (same(operation, "fork") or same(operation, "drop")) {
            const command = try branchCommand(branch, requested_head orelse return error.InvalidRequest, operation, arguments);
            try context.check();
            rejection_proven.* = false;
            const outcome = try self.database.transact(work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command });
            return self.committed(a, request_id, outcome.receipt, outcome.replayed);
        }
        if (!isDocumentWrite(operation) and !same(operation, "define_schema")) return error.UnsupportedNativeOperation;
        if (try hasSqlDocumentArguments(operation, arguments)) return error.UnsupportedNativeOperation;
        var captured = try self.database.nativeRead(branch);
        defer captured.deinit();
        const expected = requested_head orelse return error.InvalidRequest;
        if (captured.branch.head != expected) return error.RevisionConflict;
        if (captured.context.authorization_epoch != freshness.authorization_epoch or captured.context.catalog_version != freshness.catalog_version) return error.StaleContext;
        var audit: secondary.AuditWork = .{};
        var physical: read_view.Work = .{};
        const source: read_view.Source = .{ .disk = &captured.view };
        var lowered_items: ?[]documents.BatchItem = null;
        const command = if (same(operation, "define_schema"))
            try defineSchemaCommand(a, source, expected, arguments, context, &physical, captured.reservation)
        else blk: {
            const items = try lowerItemsSource(a, source, id, expected, operation, arguments);
            lowered_items = items;
            break :blk try documents.lowerNativeBatchObserved(a, &captured.view, self.database.options.state, items, self.maintained_index, &audit, &physical, captured.reservation);
        };
        const selected: ?documents.MaintainedIndex = if (isDocumentWrite(operation)) self.maintained_index else null;
        var participates = false;
        if (selected) |config| {
            // Canonical native maintained lowering rejects mixed collections;
            // only the trusted selected document path may request custody.
            const items = lowered_items.?;
            participates = items.len != 0;
            for (items) |item| if (!same(item.write.collection, config.collection)) {
                participates = false;
                break;
            };
        }
        const authority = try self.database.branchInfo(2, freshness);
        var publication: ?NativeIndexPublication = if (participates) .{ .app = self, .io = context.io, .selected = selected.?, .scope = self.indexScope(context, freshness, authority.head), .lowered = .{ .command_hash = state.Engine.hashCommand(command), .before_root = captured.selected_root, .branch = branch } } else null;
        try context.check();
        rejection_proven.* = false;
        const outcome = try self.database.transactNativeLowered(work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command }, captured.selected_root, if (publication) |*owner| .{ .context = owner, .prepare = NativeIndexPublication.prepare, .bind = NativeIndexPublication.bind, .publish = NativeIndexPublication.publish, .cancel = NativeIndexPublication.cancel } else null);
        return self.committed(a, request_id, outcome.receipt, outcome.replayed);
    }

    fn executeRamCommand(self: *Application, work: *CommandWork) ![]u8 {
        const context = work.context;
        const a = context.allocator;
        const request_id = work.request_id;
        const id = work.id;
        const branch = work.branch;
        const requested_head = work.head;
        const logical = work.logical;
        const operation = work.operation;
        const arguments = work.arguments;
        const rejection_proven = work.rejection_proven;
        var turn: GateTurn = .{ .io = context.io, .gate = &self.gate, .held = false };
        const intent_command = intent.isCommand(operation);
        const mandate_command = mandates.isCommand(operation);
        const wallet_command = wallet.isCommand(operation);
        const proposal_command = proposals.isCommand(operation);
        const enable_intent = same(operation, "enable_intent");
        const enable_wallet = same(operation, "enable_wallet");
        const enable_proposals = same(operation, "enable_proposals");
        const enable_work_test = same(operation, "enable_work_test");
        const work_command = contributed_work.isCommand(operation);
        const config_command = same(operation, "register_source") or same(operation, "define_metric");
        try turn.gate.lock(turn.io);
        turn.held = true;
        defer if (turn.held) turn.gate.unlock(turn.io);
        try context.check();
        const database_status = try self.database.status();
        if (same(operation, "summarize_quantities") and
            (!context.can_write or !same(context.principal_id, "owner") or branch != 1)) return error.Forbidden;
        const freshness = database_status.context;
        if (enable_intent or enable_wallet or enable_proposals or enable_work_test) try only(arguments, &.{});
        var work_record: ?work_records.Record = null;
        var work_context: contributed_work.Context = undefined;
        if (work_command or enable_work_test) {
            const floor = self.work_clock_high_water;
            const now = try self.clock_fn(context.io);
            self.work_clock_high_water = @max(floor, now);
            if (now < floor) return error.ClockRollback;
            work_context = .{ .principal = if (same(context.principal_id, "fixture-a")) .fixture_a else if (same(context.principal_id, "fixture-b")) .fixture_b else .other, .store_id = database_status.store_id, .session = self.session_id, .now_ms = now, .runtime_clock_floor = floor };
            if (work_command) {
                var control = try self.database.snapshot(2, freshness);
                defer control.deinit();
                if (!(try control_catalog.load(a, &control, null)).work_enabled) return error.WorkDisabled;
                work_record = try work_records.decode(a, control.get(work_records.key) orelse return error.InvalidWorkRecord);
                contributed_work.authorize(a, &work_record.?, work_context, operation, arguments) catch |err| return workError(err);
            }
        }
        if (intent_command or mandate_command or wallet_command or proposal_command) {
            var control = try self.database.snapshot(2, freshness);
            defer control.deinit();
            const configuration = try control_catalog.load(a, &control, null);
            if (!configuration.intent_enabled) return error.IntentDisabled;
            if (wallet_command and !configuration.wallet_enabled) return error.WalletDisabled;
            if (proposal_command and !configuration.proposals_enabled) return error.ProposalsDisabled;
            var main = try self.database.snapshot(1, freshness);
            defer main.deinit();
            if (proposal_command) try proposals.authorize(a, &control, &main, context.principal_id, operation, arguments) else if (wallet_command) try wallet.authorize(a, &control, context.principal_id, operation, arguments) else if (mandate_command) try mandates.authorize(a, &control, &main, context.principal_id, operation, arguments) else try intent.authorize(a, &main, context.principal_id, operation, arguments);
        }
        const rotating = same(operation, "receipt_rotate");
        if (rotating and (!context.can_control_receipts or !same(context.principal_id, "owner") or !context.can_write or branch != 1)) return error.Forbidden;
        // Current authority precedes replay; control capacity never bypasses identity checks.
        const historical = if (rotating)
            try self.database.controlReceipt(work.incarnation, work.receipt_epoch, id, freshness)
        else
            try self.database.receipt(work.incarnation, work.receipt_epoch, id, freshness);
        if (historical) |receipt| {
            const original = receipt.logical_request_hash orelse return error.IdempotencyConflict;
            if (!std.mem.eql(u8, &original, &logical)) return error.IdempotencyConflict;
            if (same(operation, "ingest_events") or same(operation, "revise_events")) {
                var main = try self.database.snapshot(1, freshness);
                defer main.deinit();
                const counts = try sky_events.replay(a, &main, id, logical);
                if (same(operation, "revise_events")) self.intake_accounting = null;
                return self.committedCounts(a, request_id, receipt, true, counts);
            }
            return self.committed(a, request_id, receipt, true);
        }
        // Authenticated receipt absence is established under the admission gate.
        // Clear before every potentially committing call, including the domain-owned transaction boundary.
        rejection_proven.* = true;
        if (rotating) {
            try only(arguments, &.{ "expected_active", "new_floor" });
            const command: state.Command = .{ .rotate_receipts = .{
                .expected_active = try decimal(arguments, "expected_active"),
                .new_floor = try decimal(arguments, "new_floor"),
            } };
            try context.check();
            rejection_proven.* = false;
            const outcome = try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command });
            return self.committed(a, request_id, outcome.receipt, outcome.replayed);
        }
        var revision_capture: ?engine_database.SnapshotPair = if (same(operation, "revise_events")) try self.database.snapshotPair(1, 2, freshness) else null;
        defer if (revision_capture) |*captured| captured.deinit();
        var snapshot = if (revision_capture) |*captured| captured.first.clone() else try self.database.snapshot(branch, freshness);
        defer snapshot.deinit();
        if (same(operation, "revise_events")) {
            // Intake result identities survive epoch rotation. A reused ID in
            // a new active namespace cannot turn an old intent into a new
            // command, even when its original expected head has moved.
            const result_key = try std.fmt.allocPrint(a, "__rural/intake-request/{s}", .{std.fmt.bytesToHex(id, .lower)});
            if (snapshot.get(result_key) != null) return error.IdempotencyConflict;
        }
        if (requested_head) |expected| {
            if (snapshot.head != expected) return if (same(operation, "ingest_events") or same(operation, "revise_events") or same(operation, "merge")) error.StaleHead else error.RevisionConflict;
        } else if (!same(operation, "ingest_events")) return error.InvalidRequest;
        // The queue serializes commits, so this head cannot move before append.
        const head = snapshot.head;
        var receipt: state.Receipt = undefined;
        if (enable_intent) {
            if ((try control_catalog.load(a, &snapshot, null)).intent_enabled) return error.IntentAlreadyEnabled;
            const mutations = [_]state.Mutation{
                .{ .put = .{ .key = profile.marker_key, .value = control_catalog.intent_marker } },
                .{ .create = .{ .key = control_catalog.intent_key, .value = control_catalog.intent_value } },
            };
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &mutations } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (enable_wallet) {
            const configuration = try control_catalog.load(a, &snapshot, null);
            if (configuration.wallet_enabled) return error.WalletAlreadyEnabled;
            if (!configuration.intent_enabled) return error.IntentDisabled;
            const initial = try wallet_records.encode(a, try wallet_records.init());
            const mutations = [_]state.Mutation{
                .{ .put = .{ .key = profile.marker_key, .value = control_catalog.wallet_marker } },
                .{ .create = .{ .key = wallet_records.key, .value = initial } },
            };
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &mutations } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (enable_proposals) {
            const configuration = try control_catalog.load(a, &snapshot, null);
            if (configuration.proposals_enabled) return error.ProposalsAlreadyEnabled;
            if (!configuration.wallet_enabled) return error.WalletDisabled;
            const mutations = [_]state.Mutation{.{ .put = .{ .key = profile.marker_key, .value = control_catalog.proposal_marker } }};
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &mutations } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (enable_work_test) {
            const configuration = try control_catalog.load(a, &snapshot, null);
            if (configuration.work_enabled) return error.WorkAlreadyEnabled;
            if (!configuration.proposals_enabled) return error.ProposalsDisabled;
            const initial = try work_records.init(database_status.store_id, self.session_id, work_context.now_ms);
            const mutations = [_]state.Mutation{
                .{ .put = .{ .key = profile.marker_key, .value = control_catalog.work_marker } },
                .{ .create = .{ .key = work_records.key, .value = try work_records.encode(a, &initial) } },
            };
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &mutations } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (work_command) {
            const mutation = contributed_work.plan(a, &work_record.?, work_context, operation, arguments, id) catch |err| return workError(err);
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &.{mutation} } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (proposal_command) {
            var main = try self.database.snapshot(1, freshness);
            defer main.deinit();
            const mutations = try proposals.plan(a, &snapshot, &main, context.principal_id, operation, arguments, try self.clock_fn(context.io), self.session_id);
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = mutations } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (wallet_command) {
            var main = try self.database.snapshot(1, freshness);
            defer main.deinit();
            const mutation = try wallet.plan(a, &snapshot, &main, context.principal_id, operation, arguments, try self.clock_fn(context.io), self.session_id, id);
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &.{mutation} } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (mandate_command) {
            var main = try self.database.snapshot(1, freshness);
            defer main.deinit();
            const mutation = try mandates.plan(a, &snapshot, &main, context.principal_id, operation, arguments, try self.clock_fn(context.io));
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = &.{mutation} } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (intent_command) {
            const mutation = try intent.plan(a, &snapshot, context.principal_id, operation, arguments);
            const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{mutation} } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (same(operation, "merge")) {
            try only(arguments, &.{ "source_branch_id", "source_head", "collection", "plan_hash", "resolutions" });
            const source = try decimal(arguments, "source_branch_id");
            if (!contracts.isDataBranch(source)) return error.Forbidden;
            var captured = try self.captureMerge(context, source, branch, try decimal(arguments, "source_head"), head);
            defer captured.deinit();
            const plan = try self.mergePlan(context, &captured, try string(arguments, "collection"));
            const supplied = try string(arguments, "plan_hash");
            if (!same(supplied, &std.fmt.bytesToHex(plan.plan_hash, .lower))) return error.StalePlan;
            const resolutions = try mergeResolutions(a, arguments.get("resolutions") orelse return error.InvalidResolution);
            var merge_checked = context;
            const items = try document_merge.resolveChecked(a, &plan, id, resolutions, .{ .context = &merge_checked, .checkpoint = budget });
            try context.check();
            receipt = try self.documentsBatch(context, &turn, work.incarnation, work.receipt_epoch, a, id, items, logical, rejection_proven);
        } else if (config_command) {
            var config = (try control_catalog.load(a, &snapshot, null)).sky;
            const key: []const u8, const encoded: []const u8 = if (same(operation, "register_source")) blk: {
                try only(arguments, &.{ "source_id", "island_id" });
                const binding: @import("../sky/sources.zig").Binding = .{ .source_id = try string(arguments, "source_id"), .island_id = try string(arguments, "island_id") };
                const bytes = try sky_catalog.encodeSource(a, binding);
                try config.sources.add(binding);
                break :blk .{ try sky_catalog.sourceKey(a, binding.source_id), bytes };
            } else blk: {
                try only(arguments, &.{ "id", "version", "source_metric", "aggregation", "unit" });
                const definition = try metricArguments(arguments);
                const bytes = try sky_catalog.encodeMetric(a, definition);
                try config.metrics.add(definition);
                break :blk .{ try sky_catalog.metricKey(a, definition.id, definition.version), bytes };
            };
            const mutations = try a.alloc(state.Mutation, if (config.profile_version == 1) 2 else 1);
            mutations[0] = .{ .create = .{ .key = key, .value = encoded } };
            if (mutations.len == 2) mutations[1] = .{ .put = .{ .key = profile.marker_key, .value = profile.configured_marker } };
            const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = head, .mutations = mutations } };
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (same(operation, "revise_events")) {
            try only(arguments, &.{ "source_id", "revisions" });
            const values = arguments.get("revisions") orelse return error.InvalidRequest;
            if (values != .array or values.array.items.len == 0) return error.InvalidRequest;
            if (values.array.items.len > 64) return error.LimitExceeded;
            const revisions = try a.alloc(sky_events.Revision, values.array.items.len);
            for (values.array.items, revisions) |value, *revision| {
                const row = try asObject(value);
                try only(row, &.{ "event_id", "metric_id", "metric_version", "units", "event_time_ms", "kind", "revision" });
                revision.* = .{
                    .fact = .{ .event_id = try string(row, "event_id"), .metric_id = try string(row, "metric_id"), .metric_version = try u32decimal(row, "metric_version"), .units = try signed(row, "units"), .event_time_ms = try signed(row, "event_time_ms") },
                    .revision = try decimal(row, "revision"),
                    .kind = std.meta.stringToEnum(sky_events.RevisionKind, try string(row, "kind")) orelse return error.InvalidRevision,
                };
            }
            var control = revision_capture.?.second.clone();
            defer control.deinit();
            var checked_context = context;
            const checkpoint: execute.Budget = .{ .context = &checked_context, .checkpoint = budget };
            const config = (try control_catalog.load(a, &control, checkpoint)).sky;
            const now = std.Io.Clock.Timestamp.now(context.io, .real).raw.toMilliseconds();
            const plan = try sky_events.lowerRevisions(a, &snapshot, &config, id, logical, try string(arguments, "source_id"), revisions, @intCast(now), checkpoint);
            const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = plan.mutations } };
            const command_hash = state.Engine.hashCommand(command);
            try context.check();
            rejection_proven.* = false;
            // The enclosing snapshot defer runs after serialDatabase completes,
            // including its error return. Archive mutations borrow its bytes.
            // Correction totals are not a verified raw accounting checkpoint.
            defer self.intake_accounting = null;
            const outcome = self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = command_hash, .logical_request_hash = logical, .command = command }) catch |err| {
                // These Database admission limits precede journal append.
                // Uncertain append/publication errors retain the cleared proof.
                switch (err) {
                    error.TooManyMutations => {
                        rejection_proven.* = true;
                        return error.LimitExceeded;
                    },
                    error.MutationLimit, error.KeyTooLarge, error.ValueTooLarge, error.RequestTooLarge, error.RecordLimit, error.ReceiptLimit => rejection_proven.* = true,
                    else => {},
                }
                return err;
            };
            return self.committedCounts(a, request_id, outcome.receipt, outcome.replayed, plan.counts);
        } else if (same(operation, "ingest_events")) {
            try only(arguments, &.{ "source_id", "events" });
            const values = arguments.get("events") orelse return error.InvalidRequest;
            if (values != .array or values.array.items.len == 0) return error.InvalidRequest;
            if (values.array.items.len > 64) return error.LimitExceeded;
            const events = try a.alloc(sky_events.Raw, values.array.items.len);
            for (values.array.items, events) |value, *event| {
                const row = try asObject(value);
                try only(row, &.{ "event_id", "metric_id", "metric_version", "units", "event_time_ms", "kind" });
                if (!same(try string(row, "kind"), "raw")) return error.InvalidRequest;
                event.* = .{ .event_id = try string(row, "event_id"), .metric_id = try string(row, "metric_id"), .metric_version = try u32decimal(row, "metric_version"), .units = try signed(row, "units"), .event_time_ms = try signed(row, "event_time_ms") };
            }
            var control = try self.database.snapshot(2, freshness);
            defer control.deinit();
            var checked_context = context;
            const checkpoint: execute.Budget = .{ .context = &checked_context, .checkpoint = budget };
            const config = (try control_catalog.load(a, &control, checkpoint)).sky;
            const now = std.Io.Clock.Timestamp.now(context.io, .real).raw.toMilliseconds();
            const source_id = try string(arguments, "source_id");
            if (config.sources.islandFor(source_id) == null) return error.UnknownSource;
            var verified = try self.intakeView(a, &snapshot, &config, checkpoint);
            defer verified.deinit();
            const plan = try sky_events.lowerVerified(a, &verified, &config, id, logical, source_id, events, @intCast(now), checkpoint);
            const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = plan.mutations } };
            const command_hash = state.Engine.hashCommand(command);
            try context.check();
            rejection_proven.* = false;
            const transaction_result = self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = command_hash, .logical_request_hash = logical, .command = command }) catch |err| {
                self.intake_accounting = null;
                return err;
            };
            receipt = transaction_result.receipt;
            // The acknowledged command uniquely identifies this branch head
            // within the open. Later writes invalidate it at the next capture;
            // cache publication needs no postcommit allocation, scan or I/O.
            self.intake_accounting = if (!transaction_result.replayed and receipt.kind == .batch and receipt.branch_id == snapshot.branch_id and
                std.mem.eql(u8, &receipt.request_id, &id) and std.mem.eql(u8, &receipt.request_hash, &command_hash) and
                receipt.logical_request_hash != null and std.mem.eql(u8, &receipt.logical_request_hash.?, &logical))
                .{ .open_id = self.database.open_id, .store_id = self.database.store_id, .branch = snapshot.branch_id, .head = receipt.head, .catalog_hash = verified.catalog_hash, .count = plan.total_count, .bytes = plan.total_bytes }
            else
                null;
            return self.committedCounts(a, request_id, receipt, transaction_result.replayed, plan.counts);
        } else if (same(operation, "create_relation") or same(operation, "delete_relation")) {
            const mutations = if (same(operation, "create_relation")) blk: {
                try only(arguments, &.{ "id", "from", "to", "kind", "properties" });
                const from = try string(arguments, "from");
                const to = try string(arguments, "to");
                try graphEndpoint(a, &snapshot, from);
                try graphEndpoint(a, &snapshot, to);
                const properties = if (arguments.get("properties")) |value| try std.json.Stringify.valueAlloc(a, value, .{}) else "{}";
                const plan = try relations.createPlan(a, &snapshot, .{ .id = try string(arguments, "id"), .from = from, .to = to, .kind = try string(arguments, "kind"), .properties_json = properties });
                // All lowering allocations belong to the request arena.
                break :blk plan.mutations;
            } else blk: {
                try only(arguments, &.{"id"});
                const edge_id = try string(arguments, "id");
                const edge_key = try relations.key(a, edge_id);
                const encoded = snapshot.get(edge_key) orelse return error.NotFound;
                const edge = try asObject(try std.json.parseFromSliceLeaky(Value, a, encoded, .{ .parse_numbers = false }));
                if (!same(try string(edge, "id"), edge_id)) return error.DocumentIdentityMismatch;
                const items = try a.alloc(state.Mutation, 3);
                items[0] = .{ .delete = edge_key };
                items[1] = .{ .delete = try relations.forwardKey(a, try string(edge, "from"), edge_id) };
                items[2] = .{ .delete = try relations.reverseKey(a, try string(edge, "to"), edge_id) };
                break :blk items;
            };
            try context.check();
            const command: state.Command = .{ .batch = .{ .branch_id = branch, .expected_head = head, .mutations = mutations } };
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (same(operation, "summarize_quantities")) {
            try only(arguments, &.{ "operator", "target_collection", "target_id", "sources" });
            if (!same(try string(arguments, "operator"), quantity_pipeline.operator)) return error.InvalidRequest;
            const source_values = arguments.get("sources") orelse return error.InvalidRequest;
            if (source_values != .array or source_values.array.items.len == 0) return error.InvalidRequest;
            if (source_values.array.items.len > quantity_pipeline.max_sources) return error.InputLimit;
            const selectors = try a.alloc(quantity_pipeline.Selector, source_values.array.items.len);
            for (source_values.array.items, selectors) |value, *selector| {
                const source = try asObject(value);
                try only(source, &.{ "collection", "id", "expected_revision", "field" });
                const revision = try decimal(source, "expected_revision");
                if (revision == 0) return error.InvalidRequest;
                selector.* = .{ .collection = try string(source, "collection"), .id = try string(source, "id"), .expected_revision = revision, .field = try string(source, "field") };
            }
            const target_collection = try string(arguments, "target_collection");
            const target_schema = try catalog.load(a, &snapshot, target_collection);
            if (!same(try catalog.encode(a, target_schema), try catalog.encode(a, quantity_pipeline.summary_schema))) return error.InvalidDefinition;
            var summary = try quantity_pipeline.compute(a, &snapshot, selectors, .{});
            defer summary.deinit();
            const items = [_]documents.BatchItem{.{ .mode = .create, .write = .{
                .request_id = id,
                .branch_id = branch,
                .expected_head = head,
                .collection = target_collection,
                .id = try string(arguments, "target_id"),
                .schema = target_schema,
                .owner_id = "owner",
                .scope_id = target_collection,
                .body_json = summary.body_json,
            } }};
            const command = try documents.lowerBatch(a, &snapshot, self.database.options.state, &items, null);
            try context.check();
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (same(operation, "define_schema")) {
            const command = try defineSchemaCommand(a, .{ .ram = &snapshot }, head, arguments, context, null, null);
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else if (same(operation, "fork") or same(operation, "drop")) {
            const command = try branchCommand(branch, head, operation, arguments);
            rejection_proven.* = false;
            receipt = (try self.serialDatabase(&turn, work.incarnation, .{ .receipt_epoch = work.receipt_epoch, .context = freshness, .request_id = id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = logical, .command = command })).receipt;
        } else {
            const entries = try lowerItems(a, &snapshot, id, head, operation, arguments);
            receipt = try self.documentsBatch(context, &turn, work.incarnation, work.receipt_epoch, a, id, entries, logical, rejection_proven);
        }
        return self.committed(a, request_id, receipt, false);
    }

    fn backup(self: *Application, work: *CommandWork) ![]u8 {
        const context = work.context;
        const a = context.allocator;
        const recovery = self.recovery orelse return error.UnsupportedOperation;
        // Every exit (including BackupPublicationUnknown) counts each fence-unknown once.
        defer self.drainCheckpointUnknown(recovery);
        try context.check();
        const captured = try recovery.executeBound(self.database, backup_intents.Intent.init(work.incarnation, work.receipt_epoch, work.id));
        // R-DEADLINE: record the strongest known publication outcome once per
        // attempt BEFORE the deadline check may turn the reply into unknown.
        if (captured.checkpoint_publish) |outcome| switch (outcome) {
            .ok => self.noteSuccessfulPublishFromDisk(),
            .failed => |name| {
                self.checkpoint_publish_failures +|= 1;
                const n = @min(name.len, self.checkpoint_publish_last_error.len);
                @memcpy(self.checkpoint_publish_last_error[0..n], name[0..n]);
                self.checkpoint_publish_last_error_len = n;
            },
        };
        context.check() catch return error.BackupPublicationUnknown;
        const delivered = try self.database.status();
        const control = try self.database.branchInfo(2, delivered.context);
        return std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = work.request_id,
            .ok = true,
            .delivery_authority_epoch = try dec(a, control.head),
            .result = .{
                .manifest = .{
                    .store_id = try hex(a, &captured.manifest.store_id),
                    .last_sequence = try dec(a, captured.manifest.last_sequence),
                    .journal_bytes = try dec(a, captured.manifest.journal_bytes),
                    .checksum = try hex(a, &captured.manifest.checksum),
                    .artifact = captured.name[0..],
                },
                .replayed = captured.replayed,
            },
        }, .{});
    }

    fn committed(self: *Application, a: Allocator, request_id: []const u8, receipt: state.Receipt, replayed: bool) ![]u8 {
        return self.committedCounts(a, request_id, receipt, replayed, null);
    }

    fn committedCounts(self: *Application, a: Allocator, request_id: []const u8, receipt: state.Receipt, replayed: bool, counts: ?sky_events.Counts) ![]u8 {
        const current = try self.database.status();
        const authority = try self.database.branchInfo(2, current.context);
        var result: std.json.ObjectMap = .{};
        try result.put(a, "replayed", .{ .bool = replayed });
        if (counts) |c| {
            try result.put(a, "accepted", .{ .string = try dec(a, c.accepted) });
            try result.put(a, "duplicates", .{ .string = try dec(a, c.duplicates) });
        }
        return std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = Value{ .object = result },
            .delivery_authority_epoch = try dec(a, authority.head),
            .receipt = .{ .receipt_epoch = try dec(a, receipt.receipt_epoch), .store_id = try hex(a, &current.store_id), .branch_id = try dec(a, receipt.branch_id), .request_id = request_id, .committed_head = try dec(a, receipt.head), .durable_position = try dec(a, receipt.sequence), .logical_request_hash = try hex(a, &receipt.logical_request_hash.?), .engine_command_hash = try hex(a, &receipt.request_hash) },
        }, .{});
    }

    fn status(self: *Application, a: Allocator, request_id: []const u8) ![]u8 {
        const current = try self.database.status();
        const main = try self.database.branchInfo(1, current.context);
        const control = try self.database.branchInfo(2, current.context);
        const native_profile = self.database.backend == .paged;
        const queue = self.commit_queue.status(self.database.io);
        return std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .delivery_authority_epoch = try dec(a, control.head),
            .result = .{
                .store_id = try hex(a, &current.store_id),
                .session_id = try hex(a, &self.session_id),
                .receipt_epoch = try dec(a, current.receipt_epoch),
                .receipt_floor = try dec(a, current.receipt_floor),
                .receipt_sequence_floor = try dec(a, current.receipt_sequence_floor),
                .retained_sealed_epochs = 2,
                .main_head = try dec(a, main.head),
                .durable_position = try dec(a, current.sequence),
                .mode = "owner-only-local",
                .storage_profile = if (native_profile) "paged-native" else "ram-root-journal",
                .limits = .{ .request_bytes = if (native_profile) @as(usize, 80 * 1024) else 1024 * 1024, .document_bytes = if (native_profile) @as(usize, 8192) else 64 * 1024, .response_bytes = 64 * 1024, .batch_mutations = if (native_profile) @as(usize, 8) else 128, .logical_key_bytes = if (native_profile) @as(usize, 247) else self.database.options.state.max_key_bytes, .response_depth = if (native_profile) @as(usize, 20) else 16, .query_rows = 200, .query_visited = if (native_profile) @as(usize, 2048) else 100_000, .query_ms = 2000 },
                .backup_available = self.recovery != null,
                .checkpoint = .{
                    .publish_failures = try dec(a, self.checkpoint_publish_failures),
                    .last_error = self.checkpoint_publish_last_error[0..self.checkpoint_publish_last_error_len],
                    .last_generation = try dec(a, self.checkpoint_last_generation),
                    .last_sequence = try dec(a, self.checkpoint_last_sequence),
                    .last_duration_ms = try dec(a, self.checkpoint_last_duration_ns / std.time.ns_per_ms),
                },
                .admission = .{
                    .queue_depth = try dec(a, queue.pending_jobs),
                    .queued_bytes = try dec(a, queue.pending_bytes),
                    .active_jobs = try dec(a, queue.active_jobs),
                    .limit_jobs = try dec(a, queue.limit_jobs),
                    .limit_bytes = try dec(a, queue.limit_bytes),
                    .max_wait_ms = try dec(a, queue.max_wait_ns / std.time.ns_per_ms),
                    .admitted = try dec(a, queue.admitted),
                    .refused = try dec(a, queue.refused),
                    .shed = try dec(a, queue.shed),
                    .wait_p50_us = try dec(a, queue.wait_p50_us),
                    .wait_p99_us = try dec(a, queue.wait_p99_us),
                    .wait_max_us = try dec(a, queue.wait_max_us),
                    .service_ewma_us = try dec(a, queue.service_ewma_ns / std.time.ns_per_us),
                },
                .resources = .{
                    .workers = try dec(a, if (self.listener) |server| server.worker_count else 0),
                    .active_connections = try dec(a, if (self.listener) |server| server.active_connections.load(.acquire) else 0),
                    // Complete retained suffix; retired retry history is not live ledger.
                    .receipts = try dec(a, if (current.sequence >= current.receipt_sequence_floor) current.sequence - current.receipt_sequence_floor + 1 else 0),
                    .receipt_cap = try dec(a, if (native_profile) self.database.backend.paged.options.receipt_cap else self.database.options.state.max_receipts),
                    .main_records = try dec(a, main.record_count + main.side_records),
                    .record_cap = try dec(a, if (native_profile) self.database.backend.paged.options.limits.max_records else self.database.options.state.max_records_per_branch),
                    .journal_cap_bytes = try dec(a, if (native_profile) @as(u64, 0) else self.database.options.journal.max_log_bytes),
                    .run_cap_bytes = try dec(a, if (native_profile) self.database.backend.paged.options.limits.max_file_bytes else 0),
                },
                .unsupported = if (native_profile) &[_][]const u8{ "scoped_grants", "schema_migrations", "event_corrections", "changes" } else &[_][]const u8{ "scoped_grants", "schema_migrations", "changes" },
            },
        }, .{});
    }

    fn readIntake(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, operation: []const u8, args: std.json.ObjectMap) ![]u8 {
        const a = context.allocator;
        // Main and control come from one publication; neither capture nor the
        // scan waits for durable writer I/O. Owner credentials are immutable.
        try context.check();
        const capture_status = try self.database.status();
        var captured = try self.database.snapshotPair(1, 2, capture_status.context);
        defer captured.deinit();
        var checked = context;
        const query_deadline = std.Io.Clock.Timestamp.now(context.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(2000) });
        if (std.Io.Clock.Timestamp.compare(query_deadline, .lt, checked.deadline)) checked.deadline = query_deadline;
        const checkpoint: execute.Budget = .{ .context = &checked, .checkpoint = budget };
        const config = (try control_catalog.load(a, &captured.second, checkpoint)).sky;
        var data_head = captured.first.head;
        var data_position = captured.first.observed_sequence;
        const result: Value = if (same(operation, "intake_catalog")) blk: {
            try only(args, &.{ "offset", "limit", "control_head" });
            const offset = if (args.contains("offset")) try decimal(args, "offset") else 0;
            const limit = if (args.contains("limit")) try decimal(args, "limit") else 8;
            if (limit == 0) return error.InvalidRequest;
            if (limit > 8) return error.LimitExceeded;
            if (args.contains("control_head")) {
                if (try decimal(args, "control_head") != captured.second.head) return error.RevisionConflict;
            } else if (offset > 0) return error.InvalidRequest;
            const total = config.sources.count + config.metrics.count;
            if (offset > total) return error.InvalidRequest;
            const first: usize = @intCast(offset);
            const end = @min(first + @as(usize, @intCast(limit)), total);
            const source_first = @min(first, config.sources.count);
            const source_end = @min(end, config.sources.count);
            const sources = try a.alloc(Value, source_end - source_first);
            for (config.sources.entries[source_first..source_end], sources) |binding, *value| value.* = try std.json.parseFromSliceLeaky(Value, a, try sky_catalog.encodeSource(a, binding), .{});
            const metric_first = first - @min(first, config.sources.count);
            const metric_end = end - @min(end, config.sources.count);
            const metrics = try a.alloc(Value, metric_end - metric_first);
            for (config.metrics.entries[metric_first..metric_end], metrics) |definition, *value| value.* = try std.json.parseFromSliceLeaky(Value, a, try sky_catalog.encodeMetric(a, definition), .{});
            const next_offset: ?[]const u8 = if (end < total) try dec(a, end) else null;
            break :blk try valueOf(a, .{ .sources = sources, .metrics = metrics, .control_snapshot = try dec(a, captured.second.head), .next_offset = next_offset, .total = try dec(a, total) });
        } else blk: {
            try only(args, &.{ "metric_id", "metric_version", "island_id", "required_sources", "as_of_ms", "start_ms", "end_ms", "lease_id" });
            const q: sky_events.Query = .{ .metric_id = try string(args, "metric_id"), .metric_version = try u32decimal(args, "metric_version"), .island_id = try string(args, "island_id"), .required_sources = try strings(a, args.get("required_sources") orelse return error.InvalidRequest, 64), .as_of_ms = try signed(args, "as_of_ms"), .start_ms = try signed(args, "start_ms"), .end_ms = try signed(args, "end_ms") };
            var leased_main: ?state.Snapshot = null;
            defer if (leased_main) |*owned| owned.deinit();
            const main_view: *const state.Snapshot = if (args.contains("lease_id")) leased_blk: {
                const token = try decimal(args, "lease_id");
                const now_ms = try self.clock_fn(context.io);
                const leased = try self.cloneLease(context, token, now_ms);
                if (leased.branch_id != 1) {
                    var rejected = leased;
                    rejected.deinit();
                    return error.InvalidBranch;
                }
                leased_main = leased;
                break :leased_blk &leased_main.?;
            } else &captured.first;
            // A main lease retains data only. Definitions come from the explicit
            // current control capture; scalar validates stored definition identity.
            data_head = main_view.head;
            data_position = main_view.observed_sequence;
            const summary = try sky_events.scalar(a, main_view, captured.second.head, &config, q, checkpoint);
            const unit: Value = if (summary.definition.unit) |u| try valueOf(a, .{ .asset = u.asset, .scale = try dec(a, u.scale) }) else .null;
            break :blk try valueOf(a, .{ .value = try std.fmt.allocPrint(a, "{d}", .{summary.value}), .metric = .{ .id = summary.definition.id, .version = try dec(a, summary.definition.version), .source_metric = summary.definition.source_metric, .aggregation = @tagName(summary.definition.aggregation), .unit = unit }, .island_id = q.island_id, .as_of_ms = try std.fmt.allocPrint(a, "{d}", .{q.as_of_ms}), .start_ms = try std.fmt.allocPrint(a, "{d}", .{q.start_ms}), .end_ms = try std.fmt.allocPrint(a, "{d}", .{q.end_ms}), .main_snapshot = try dec(a, summary.main_head), .control_snapshot = try dec(a, summary.control_head), .observed_sequence = try dec(a, summary.observed_sequence), .processed_position = try dec(a, summary.processed_position), .coverage = .{ .expected_sources = try dec(a, summary.coverage.expected_sources), .covered_sources = try dec(a, summary.coverage.covered_sources), .external_completeness = "unknown" } });
        };
        try checked.check();
        const current = try self.database.status();
        const authority = try self.database.branchInfo(2, current.context);
        const head = if (branch == 2) captured.second.head else data_head;
        const bytes = try std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = result, .delivery_authority_epoch = try dec(a, authority.head), .view = .{ .store_id = try hex(a, &capture_status.store_id), .branch_id = try dec(a, branch), .snapshot = try dec(a, head), .schema_version = "1", .metric_version = if (branch == 2) "0" else try dec(a, try u32decimal(args, "metric_version")), .authority_epoch = try dec(a, authority.head), .coverage_position = try dec(a, data_position) } }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    const MergeCapture = struct {
        source: state.Snapshot,
        target: state.Snapshot,
        replay: engine_database.CapturedLog,
        base_head: u64,
        store: [16]u8,
        fn deinit(self: *MergeCapture) void {
            self.source.deinit();
            self.target.deinit();
            self.replay.deinit();
        }
    };
    /// Queued merge already holds the gate. Compare does not. Database orders
    /// source, target, both heads, ancestry, then the bounded log.
    fn captureMerge(self: *Application, context: transport.RequestContext, source_id: u64, target_id: u64, source_head: u64, target_head: u64) !MergeCapture {
        try context.check();
        if (!contracts.isDataBranch(source_id) or !contracts.isDataBranch(target_id)) return error.Forbidden;
        if (source_id == target_id) return error.UnsupportedMerge;
        const current = try self.database.status();
        var captured_history = try self.database.captureBranchHistory(context.allocator, .{
            .context = current.context,
            .source = .{ .id = source_id, .head = source_head },
            .target = .{ .id = target_id, .head = target_head },
            .max_branches = 1024,
            .max_log_bytes = 8 * 1024 * 1024,
            .validate_inventory = proveMergeAncestry,
        });
        errdefer captured_history.deinit();
        const base_head = try document_merge.baseHead(captured_history.infos, source_id, target_id);
        try context.check();
        // Ownership transfer: inventory is freed, then snapshots and replay move
        // into the returned MergeCapture. Nothing after the free can fail, so
        // this successful return does not run errdefer.
        captured_history.inventory_allocator.free(captured_history.infos);
        return .{
            .source = captured_history.source,
            .target = captured_history.target,
            .replay = captured_history.replay,
            .base_head = base_head,
            .store = captured_history.store_id,
        };
    }
    fn mergePlan(self: *Application, context: transport.RequestContext, captured: *const MergeCapture, collection: []const u8) !document_merge.Plan {
        var checked = context;
        const deadline = std.Io.Clock.Timestamp.now(context.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(2000) });
        if (std.Io.Clock.Timestamp.compare(deadline, .lt, checked.deadline)) checked.deadline = deadline;
        var base = try history.snapshotAt(context.allocator, &captured.replay, captured.target.branch_id, captured.base_head, .{ .state = self.database.options.state, .max_frames = 10000, .budget = .{ .context = &checked, .checkpoint = budget } });
        defer base.deinit();
        return document_merge.compare(context.allocator, captured.store, collection, &base, &captured.source, &captured.target, .{ .context = &checked, .checkpoint = budget });
    }
    fn readCompare(self: *Application, context: transport.RequestContext, request_id: []const u8, target: u64, args: std.json.ObjectMap) ![]u8 {
        try only(args, &.{ "source_branch_id", "source_head", "target_head", "collection" });
        const source = try decimal(args, "source_branch_id");
        if (!contracts.isDataBranch(source)) return error.Forbidden;
        // No Application gate: this only avoids writer contention. Reacquire
        // runs after Database has already released that writer.
        var captured = try self.captureMerge(context, source, target, try decimal(args, "source_head"), try decimal(args, "target_head"));
        defer captured.deinit();
        const plan = try self.mergePlan(context, &captured, try string(args, "collection"));
        try context.check();
        const current = try self.database.status();
        const control = try self.database.branchInfo(2, current.context);
        const a = context.allocator;
        const bytes = try std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = .{ .semantic_version = "1", .collection = plan.collection, .source_branch_id = try dec(a, plan.source_branch_id), .target_branch_id = try dec(a, plan.target_branch_id), .base_head = try dec(a, plan.base_head), .source_head = try dec(a, plan.source_head), .target_head = try dec(a, plan.target_head), .plan_hash = &std.fmt.bytesToHex(plan.plan_hash, .lower), .changes = plan.changes }, .delivery_authority_epoch = try dec(a, control.head), .view = .{ .store_id = try hex(a, &captured.store), .branch_id = try dec(a, target), .snapshot = try dec(a, plan.target_head), .schema_version = "1", .metric_version = "0", .authority_epoch = try dec(a, control.head), .coverage_position = try dec(a, captured.target.observed_sequence) } }, .{});
        if (bytes.len > 1024 * 1024) return error.ResponseTooLarge;
        framing.preflight(a, bytes, .{ .max_message_bytes = 1024 * 1024, .max_depth = 16, .max_fields = 16384, .max_values = 32768, .max_value_bytes = 64 * 1024 }) catch |err| switch (err) {
            error.ParseBudgetExceeded => return error.OutOfMemory,
            else => return error.MergeLimit,
        };
        try context.check();
        return bytes;
    }

    fn readBranches(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, args: std.json.ObjectMap) ![]u8 {
        if (branch != 1) return error.Forbidden;
        try only(args, &.{});
        const a = context.allocator;
        try context.check();
        const store = try self.database.status();
        const inventory = try self.database.branchInventory(a, store.context, 1024);
        defer a.free(inventory.infos);
        const main = try inventoryBranch(inventory.infos, 1);
        const control = try inventoryBranch(inventory.infos, 2);
        const captured = .{ .store_id = store.store_id, .inventory = inventory, .main = main, .control = control };
        var rows: std.array_list.Managed(Value) = .init(a);
        defer rows.deinit();
        for (captured.inventory.infos) |info| {
            try context.check();
            if (!contracts.isDataBranch(info.id)) continue;
            try rows.append(try valueOf(a, .{ .id = try dec(a, info.id), .parent_id = if (info.parent_id) |parent| try dec(a, parent) else null, .base_head = try dec(a, info.base_head), .created_sequence = try dec(a, info.created_sequence), .head = try dec(a, info.head), .deleted = info.deleted, .record_count = try dec(a, info.record_count) }));
        }
        try context.check();
        const bytes = try std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = .{ .branches = rows.items, .observed_sequence = try dec(a, captured.inventory.observed_sequence) }, .delivery_authority_epoch = try dec(a, captured.control.head), .view = .{ .store_id = try hex(a, &captured.store_id), .branch_id = "1", .snapshot = try dec(a, captured.main.head), .schema_version = "1", .metric_version = "0", .authority_epoch = try dec(a, captured.control.head), .coverage_position = try dec(a, captured.inventory.observed_sequence) } }, .{});
        if (bytes.len > 1024 * 1024) return error.ResponseTooLarge;
        try context.check();
        return bytes;
    }

    fn readIntent(self: *Application, context: transport.RequestContext, request_id: []const u8, operation: []const u8, args: std.json.ObjectMap) ![]u8 {
        const clock = self.clock_fn;
        try context.check();
        const a = context.allocator;
        const current = try self.database.status();
        // One publication. A deleted main fails here, before IntentDisabled.
        var pair = try self.database.snapshotPair(2, 1, current.context);
        defer pair.deinit();
        const control = &pair.first;
        const main = &pair.second;
        var checked = context;
        const checkpoint: execute.Budget = .{ .context = &checked, .checkpoint = budget };
        const configuration = try control_catalog.load(a, control, checkpoint);
        if (!configuration.intent_enabled) return error.IntentDisabled;
        const is_proposal = proposals.isQuery(operation);
        const is_work = contributed_work.isQuery(operation);
        if (is_work and !configuration.work_enabled) return error.WorkDisabled;
        if (is_proposal and !configuration.proposals_enabled) return error.ProposalsDisabled;
        const is_wallet = wallet.isQuery(operation);
        if (is_wallet and !configuration.wallet_enabled) return error.WalletDisabled;
        const is_mandate = mandates.isQuery(operation);
        const result = if (is_work) work_metadata: {
            const record = try work_records.decode(a, control.get(work_records.key) orelse return error.InvalidWorkRecord);
            // This endpoint discloses metadata only. It neither observes nor
            // changes the gate-owned mutation clock or grants execution authority.
            const work_context: contributed_work.Context = .{ .principal = if (same(context.principal_id, "fixture-a")) .fixture_a else if (same(context.principal_id, "fixture-b")) .fixture_b else .other, .store_id = current.store_id, .session = self.session_id, .now_ms = try clock(context.io), .runtime_clock_floor = 0 };
            break :work_metadata try contributed_work.query(a, &record, work_context, operation, args);
        } else if (is_proposal) try proposals.query(a, control, main, context.principal_id, operation, args, self.session_id, checkpoint) else if (is_wallet) try wallet.query(a, control, context.principal_id, operation, args, self.session_id, checkpoint) else if (is_mandate) try mandates.query(a, control, main, context.principal_id, operation, args, try clock(context.io), checkpoint) else try intent.query(a, main, context.principal_id, operation, args, checkpoint);
        try context.check();
        const bytes = try std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = result, .delivery_authority_epoch = try dec(a, control.head), .view = .{ .store_id = try hex(a, &current.store_id), .branch_id = if (is_mandate or is_wallet or is_proposal or is_work) "2" else "1", .snapshot = try dec(a, if (is_mandate or is_wallet or is_proposal or is_work) control.head else main.head), .schema_version = "1", .metric_version = "0", .authority_epoch = try dec(a, control.head), .coverage_position = try dec(a, main.observed_sequence) } }, .{});
        if (bytes.len > 1024 * 1024) return error.ResponseTooLarge;
        try context.check();
        return bytes;
    }

    fn readCollectionFeed(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, operation: []const u8, args: std.json.ObjectMap) ![]u8 {
        try self.gate.lock(context.io);
        defer self.gate.unlock(context.io);
        try context.check();
        const a = context.allocator;
        try wire.validateIdentifier(context.principal_id);
        const now = try self.feedClock(context.io);
        if (self.feeds == null) self.feeds = collection_feed.Store.init(self.database.allocator);
        const store = &self.feeds.?;
        if (same(operation, "collection_feed_release")) {
            try only(args, &.{"cursor"});
            try store.release(try decimal(args, "cursor"), context.principal_id, self.session_id, now);
            try context.check();
            return std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = .{ .released = true } }, .{});
        }
        const opening = same(operation, "collection_feed_open");
        try only(args, if (opening) &.{"collection"} else &.{ "collection", "cursor" });
        const collection = try string(args, "collection");
        try document.validateAddress(collection, "feed");
        const token = if (opening) 0 else try decimal(args, "cursor");
        const lookup: ?collection_feed.Lookup = if (opening) null else try store.lookup(token, context.principal_id, self.session_id, now);
        const current = try self.database.status();
        var captured = self.database.captureFeed(.{ .branch_id = branch, .context = current.context, .max_log_bytes = 65536, .after_sequence = if (lookup) |found| found.entry.current.applied_sequence else null }) catch |err| return feedError(err);
        defer captured.deinit();
        const source = captured.source();
        const reservation = captured.reservation();
        const selected = feedSchema(a, source, collection, reservation) catch |err| return feedError(err);
        const authority = self.database.branchInfo(2, current.context) catch |err| return feedError(err);
        var selector: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(collection, &selector, .{});
        const binding: collection_feed.Binding = .{ .store_id = captured.store_id, .open_id = captured.open_id, .session_id = self.session_id, .principal_id = context.principal_id, .branch_id = branch, .collection = collection, .selector_hash = selector, .context = captured.context, .authority_head = authority.head, .schema_digest = selected.digest };
        if (lookup) |found| {
            if (!collection_feed.bindingMatches(found.entry.binding, binding)) return error.FeedResnapshotRequired;
            _ = feed_policy.range(found.entry.current, .{ .store_id = captured.store_id, .branch_id = branch, .selector_hash = selector, .context = captured.context, .floor = captured.floor, .committed_sequence = captured.sequence, .now_ms = now }) catch |err| return feedError(err);
            if (found.kind == .cached) {
                const payload = found.entry.last_payload orelse return error.FeedResnapshotRequired;
                if (source.isNative()) try json_limits.preflight(a, payload, .{ .max_message_bytes = 65536, .max_depth = 21, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 65536 });
                const cached = try std.json.parseFromSliceLeaky(Value, a, payload, .{ .allocate = .alloc_always });
                var result = cached.object.get("result").?;
                try result.object.put(a, "cursor", .{ .string = try dec(a, found.entry.current_token) });
                const bytes = try feedResponse(a, request_id, result, binding, try wire.parseDecimal(cached.object.get("head").?.string), try wire.parseDecimal(cached.object.get("sequence").?.string), selected.definition.version, source.isNative());
                try self.checkFeedDelivery(context, binding, now, found.entry.current.expires_at_ms);
                return bytes;
            }
        }
        var result: Value = undefined;
        var cursor: feed_policy.Cursor = if (lookup) |found| found.entry.current else .{ .store_id = captured.store_id, .branch_id = branch, .selector_hash = selector, .context = captured.context, .snapshot_sequence = captured.sequence, .applied_sequence = captured.sequence, .expires_at_ms = std.math.add(u64, now, 30000) catch return error.LimitExceeded };
        if (opening) {
            var rows: std.array_list.Managed(Value) = .init(a);
            const address = try document.key(a, collection, "feed");
            const prefix = address[0 .. address.len - 4];
            var iterator = try source.range(null, null, null, reservation);
            defer iterator.deinit();
            var visited: usize = 0;
            var keys: usize = 0;
            var decoded_bytes: usize = selected.bytes;
            while (try iterator.next()) |entry| {
                try context.check();
                visited += 1;
                if (visited > (if (source.isNative()) secondary.native_admission_limits.max_visited else @as(usize, 32))) return error.LimitExceeded;
                if (!std.mem.startsWith(u8, entry.key, prefix)) continue;
                keys += 1;
                if (keys > 8) return error.LimitExceeded;
                const value = feedDocument(a, source, entry.key, entry.value, collection, selected.definition, &decoded_bytes) catch |err| return feedError(err);
                if (!value.object.get("deleted").?.bool) try rows.append(value);
            }
            var object: std.json.ObjectMap = .{};
            try object.put(a, "kind", .{ .string = "snapshot" });
            try object.put(a, "sequence", .{ .string = try dec(a, captured.sequence) });
            try object.put(a, "documents", .{ .array = rows });
            var prepared = try store.prepareOpen(binding, cursor, now);
            defer prepared.deinit();
            try object.put(a, "cursor", .{ .string = try dec(a, prepared.token) });
            result = .{ .object = object };
            const bytes = try feedResponse(a, request_id, result, binding, captured.head, captured.sequence, selected.definition.version, source.isNative());
            try self.checkFeedDelivery(context, binding, now, cursor.expires_at_ms);
            store.commitOpen(&prepared);
            return bytes;
        }
        const found = lookup.?;
        var transactions: std.array_list.Managed(Value) = .init(a);
        var covered: usize = 0;
        var changes_count: usize = 0;
        var decoded_bytes: usize = selected.bytes;
        var expected = captured.start_sequence;
        const address = try document.key(a, collection, "feed");
        const prefix = address[0 .. address.len - 4];
        while (captured.next() catch |err| return feedError(err)) |frame| {
            try context.check();
            expected = std.math.add(u64, expected, 1) catch return error.FeedResnapshotRequired;
            if (frame.sequence != expected) return error.FeedResnapshotRequired;
            if (frame.sequence <= cursor.applied_sequence) continue;
            covered += 1;
            if (covered > 8) return error.LimitExceeded;
            if (frame.kind != .transaction) return error.FeedResnapshotRequired;
            var decoded = intent_codec.decode(a, frame.payload, .{ .max_encoded_bytes = if (source.isNative()) 80 * 1024 else 8192, .max_mutations = 8, .max_key_bytes = if (source.isNative()) 247 else 1024, .max_value_bytes = if (source.isNative()) 8192 else 4096 }) catch |err| return feedError(err);
            if (decoded.request.context.authorization_epoch != cursor.context.authorization_epoch or decoded.request.context.catalog_version != cursor.context.catalog_version) {
                decoded.deinit();
                return error.FeedResnapshotRequired;
            }
            defer decoded.deinit();
            switch (decoded.request.command) {
                .batch => |batch| {
                    if (batch.branch_id != branch) continue;
                    var changes: std.array_list.Managed(Value) = .init(a);
                    for (batch.mutations) |mutation| {
                        try context.check();
                        switch (mutation) {
                            .put, .create => |put| {
                                if (!std.mem.startsWith(u8, put.key, prefix)) continue;
                                changes_count += 1;
                                if (changes_count > 8) return error.LimitExceeded;
                                try changes.append(feedDocument(a, source, put.key, put.value, collection, selected.definition, &decoded_bytes) catch |err| return feedError(err));
                            },
                            .delete => |key| if (std.mem.startsWith(u8, key, prefix)) return error.FeedResnapshotRequired,
                        }
                    }
                    if (changes.items.len != 0) {
                        var transaction: std.json.ObjectMap = .{};
                        try transaction.put(a, "sequence", .{ .string = try dec(a, frame.sequence) });
                        try transaction.put(a, "changes", .{ .array = changes });
                        try transactions.append(.{ .object = transaction });
                    }
                },
                .drop => |drop| if (drop.branch_id == branch) return error.FeedResnapshotRequired,
                .fork => |fork| if (fork.target_branch_id == branch) return error.FeedResnapshotRequired,
                .advance_versions, .rotate_receipts, .complete_profile => return error.FeedResnapshotRequired,
            }
        }
        if (expected != captured.sequence) return error.FeedResnapshotRequired;
        var object: std.json.ObjectMap = .{};
        try object.put(a, "kind", .{ .string = "changes" });
        try object.put(a, "from_exclusive", .{ .string = try dec(a, cursor.applied_sequence) });
        try object.put(a, "through_inclusive", .{ .string = try dec(a, captured.sequence) });
        try object.put(a, "transactions", .{ .array = transactions });
        if (source.isNative()) try checkNativeResponseValue(.{ .object = object }, 20);
        const payload = try std.json.Stringify.valueAlloc(a, .{ .result = Value{ .object = object }, .head = try dec(a, captured.head), .sequence = try dec(a, captured.sequence) }, .{});
        if (payload.len > 65536) return error.ResponseTooLarge;
        cursor.applied_sequence = captured.sequence;
        var prepared = try store.prepareTransition(found.index, token, cursor, payload, now);
        defer prepared.deinit();
        try object.put(a, "cursor", .{ .string = try dec(a, prepared.token) });
        result = .{ .object = object };
        const bytes = try feedResponse(a, request_id, result, binding, captured.head, captured.sequence, selected.definition.version, source.isNative());
        try self.checkFeedDelivery(context, binding, now, cursor.expires_at_ms);
        store.commitTransition(&prepared);
        return bytes;
    }

    fn feedClock(self: *Application, io: std.Io) !u64 {
        const now = try self.clock_fn(io);
        if (now < self.feed_clock_high_water) return error.FeedResnapshotRequired;
        self.feed_clock_high_water = now;
        return now;
    }

    fn checkFeedDelivery(self: *Application, context: transport.RequestContext, binding: collection_feed.Binding, began: u64, expires: u64) !void {
        try context.check();
        const now = try self.feedClock(context.io);
        if (now < began or now > expires) return error.FeedResnapshotRequired;
        const current = try self.database.status();
        var captured = self.database.captureFeed(.{ .branch_id = binding.branch_id, .context = current.context, .max_log_bytes = 65536 }) catch |err| return feedError(err);
        defer captured.deinit();
        const selected = feedSchema(context.allocator, captured.source(), binding.collection, captured.reservation()) catch |err| return feedError(err);
        var final = binding;
        final.store_id = current.store_id;
        final.open_id = self.database.open_id;
        final.context = current.context;
        final.authority_head = (self.database.branchInfo(2, current.context) catch |err| return feedError(err)).head;
        final.schema_digest = selected.digest;
        if (!collection_feed.bindingMatches(binding, final)) return error.FeedResnapshotRequired;
        try context.check();
    }

    fn readPublicInventory(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, operation: []const u8, args: std.json.ObjectMap, handoff: ?InventoryOpenHandoff) ![]u8 {
        try self.gate.lock(context.io);
        defer self.gate.unlock(context.io);
        try context.check();
        const current = try self.database.status();
        const epoch = (try self.database.branchInfo(2, current.context)).head;
        var binding: public_inventory.Binding = .{
            .store_id = current.store_id,
            .open_incarnation = self.database.open_id,
            .branch_id = branch,
            .authority_epoch = epoch,
            .connection_id = context.connection_id,
            .now_ms = try self.clock_fn(context.io),
            .principal = context.principal_id,
            .can_write = context.can_write,
        };
        if (self.inventories == null) self.inventories = public_inventory.Store.init(self.database.allocator);
        const store = &self.inventories.?;
        store.invalidateContext(binding);
        var selected_handle: ?u64 = null;
        var opened_handle: ?u64 = null;
        errdefer if (opened_handle) |inventory_token| {
            _ = store.discard(inventory_token);
        };
        var checked = context;
        const checkpoint: execute.Budget = .{ .context = &checked, .checkpoint = budget };
        const bytes = if (same(operation, "inventory_open")) blk: {
            try only(args, &.{});
            var snapshot = try self.database.snapshot(branch, current.context);
            const captured = store.openCaptured(context.allocator, binding, snapshot, request_id) catch |err| {
                snapshot.deinit();
                return err;
            };
            opened_handle = captured.handle;
            selected_handle = captured.handle;
            if (handoff) |owner| owner.record(owner.context, captured.handle, branch);
            break :blk captured.bytes;
        } else if (same(operation, "inventory_release")) blk: {
            try only(args, &.{"handle"});
            break :blk try store.release(context.allocator, binding, try decimal(args, "handle"), request_id);
        } else blk: {
            try only(args, &.{ "handle", "kind", "collection", "continuation" });
            const kind = std.meta.stringToEnum(public_inventory.Kind, try string(args, "kind")) orelse return error.InvalidInventoryStream;
            const collection: ?[]const u8 = if (kind == .documents or kind == .schemas) collection_blk: {
                const value = args.get("collection") orelse return error.InvalidInventoryStream;
                if (value != .string) return error.InvalidInventoryStream;
                break :collection_blk value.string;
            } else collection_blk: {
                if (args.contains("collection")) return error.InvalidInventoryStream;
                break :collection_blk null;
            };
            const raw_cursor = args.get("continuation") orelse return error.InvalidRequest;
            const continuation: ?u64 = if (raw_cursor == .null) null else try wire.parseDecimal(try asString(raw_cursor));
            selected_handle = try decimal(args, "handle");
            break :blk try store.page(context.allocator, binding, .{ .handle = selected_handle.?, .kind = kind, .collection = collection, .continuation = continuation }, request_id, checkpoint);
        };
        try context.check();
        const delivered = try self.database.status();
        binding.authority_epoch = (try self.database.branchInfo(2, delivered.context)).head;
        binding.now_ms = try self.clock_fn(context.io);
        store.invalidateContext(binding);
        if (binding.authority_epoch != epoch) return error.StaleInventory;
        if (selected_handle) |inventory_token| try store.validate(binding, inventory_token);
        return bytes;
    }

    fn pinSnapshot(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, args: std.json.ObjectMap) ![]u8 {
        try only(args, &.{});
        try context.check();
        const a = context.allocator;
        const current = try self.database.status();
        const snapshot = try self.database.snapshot(branch, current.context);
        const now_ms = try self.clock_fn(context.io);
        const head = snapshot.head;
        const observed = snapshot.observed_sequence;
        const token = blk: {
            self.leases_gate.lockUncancelable(context.io);
            defer self.leases_gate.unlock(context.io);
            break :blk try self.leaseStore().pin(snapshot, context.connection_id, now_ms);
        };
        const authority = try self.database.branchInfo(2, (try self.database.status()).context);
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = .{
                .lease_id = try dec(a, token),
                .branch_id = try dec(a, branch),
                .head = try dec(a, head),
                .expires_at_ms = try dec(a, now_ms +| snapshot_leases.ttl_ms),
                .ttl_ms = try dec(a, snapshot_leases.ttl_ms),
            },
            .delivery_authority_epoch = try dec(a, authority.head),
            .view = .{
                .store_id = try hex(a, &current.store_id),
                .branch_id = try dec(a, branch),
                .snapshot = try dec(a, head),
                .schema_version = "1",
                .metric_version = "0",
                .authority_epoch = try dec(a, authority.head),
                .coverage_position = try dec(a, observed),
            },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    fn releaseSnapshot(self: *Application, context: transport.RequestContext, request_id: []const u8, args: std.json.ObjectMap) ![]u8 {
        try only(args, &.{"lease_id"});
        try context.check();
        const a = context.allocator;
        const token = try decimal(args, "lease_id");
        const now_ms = try self.clock_fn(context.io);
        {
            self.leases_gate.lockUncancelable(context.io);
            defer self.leases_gate.unlock(context.io);
            try self.leaseStore().release(token, context.connection_id, now_ms);
        }
        const current = try self.database.status();
        const authority = try self.database.branchInfo(2, current.context);
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = .{ .released = true, .lease_id = try dec(a, token) },
            .delivery_authority_epoch = try dec(a, authority.head),
            .view = .{
                .store_id = try hex(a, &current.store_id),
                .branch_id = "1",
                .snapshot = try dec(a, (try self.database.branchInfo(1, current.context)).head),
                .schema_version = "1",
                .metric_version = "0",
                .authority_epoch = try dec(a, authority.head),
                .coverage_position = try dec(a, current.sequence),
            },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    /// Clones the leased root under the lease gate so the caller can read
    /// without holding the gate across evaluation.
    fn cloneLease(self: *Application, context: transport.RequestContext, token: u64, now_ms: u64) !state.Snapshot {
        self.leases_gate.lockUncancelable(context.io);
        defer self.leases_gate.unlock(context.io);
        const borrowed = try self.leaseStore().borrowForProcess(token, now_ms);
        return borrowed.clone();
    }

    /// Native effects use the same catalog, plans, verifier and evaluator. This
    /// profile does not manufacture a RAM snapshot or admit unsupported views.
    fn readNative(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, operation: []const u8, arguments: std.json.ObjectMap) ![]u8 {
        if (same(operation, "query") and arguments.contains("join") and arguments.contains("sql_version") and
            same(try string(arguments, "sql_version"), sql_select.join_version)) return error.UnsupportedNativeOperation;
        if (arguments.contains("lease_id")) return error.UnsupportedNativeOperation;
        if (!same(operation, "query") and !same(operation, "list") and !same(operation, "get_schema")) return error.UnsupportedNativeOperation;
        const a = context.allocator;
        var captured = try self.database.nativeRead(branch);
        defer captured.deinit();
        const source: read_view.Source = .{ .disk = &captured.view };
        const collection = try string(arguments, "collection");
        try document.validateAddress(collection, "query");
        var physical: read_view.Work = .{};
        var view_schema_version: u64 = 1;
        var result: Value = undefined;
        if (same(operation, "get_schema")) {
            try only(arguments, &.{"collection"});
            const definition = try schema_evolution.loadSource(a, source, collection, &physical);
            view_schema_version = definition.version;
            result = try std.json.parseFromSliceLeaky(Value, a, try schema_evolution.encode(a, definition), .{});
        } else {
            const active_schema = try schema_evolution.loadOptionalSource(a, source, collection, &physical);
            if (active_schema) |definition| view_schema_version = definition.version;
            const sql_mode = same(operation, "query") and (arguments.contains("sql") or arguments.contains("sql_version"));
            if (sql_mode) try only(arguments, &.{ "collection", "sql", "sql_version" }) else try only(arguments, &.{ "collection", "limit", "predicates", "projection", "sort", "aggregate" });
            const ordinary: ?query.Plan = if (sql_mode) null else try decodePlan(a, branch, arguments);
            const authority = try self.database.branchInfo(2, captured.context);
            var admission_work: secondary.AuditWork = .{};
            var borrowed: ?index_custody.Store.NativeBorrow = null;
            defer if (borrowed) |*proof| proof.deinit();
            if (self.maintained_index) |selected| if (same(selected.collection, collection)) {
                borrowed = try self.index_proofs.acquireNative(captured.allocator, context.io, &captured.view, selected, self.indexScope(context, captured.context, authority.head), self.index_work orelse &admission_work, &physical, captured.reservation);
            };
            var sql_plan: ?sql_select.OwnedPlan = null;
            defer if (sql_plan) |*owned| owned.deinit();
            const plan = if (sql_mode) blk: {
                const proof = if (borrowed) |owner| owner.proof else return error.IndexNotReady;
                sql_plan = try sql_select.lower(a, .{ .sql = try string(arguments, "sql"), .version = try string(arguments, "sql_version"), .collection = collection, .branch_id = branch }, &proof.definition, .{});
                break :blk sql_plan.?.plan;
            } else ordinary.?;
            if (query.hasPaths(plan)) {
                const proof = if (borrowed) |owner| owner.proof else return error.IndexNotReady;
                try query.validatePaths(plan, &proof.definition);
            }
            var checked = context;
            const native_limits: execute.Limits = .{
                .max_visited = 2048,
                .max_candidates = 16,
                .max_candidate_bytes = 128 * 1024,
                .qualified_native_generation = if (borrowed) |owner| owner.proof else null,
                .lookup_work = self.index_lookup_work,
                .counters = self.index_query_work,
                .read_work = &physical,
                .read_reservation = captured.reservation,
                .budget = .{ .context = &checked, .checkpoint = budget },
            };
            if (plan.aggregate != null) {
                result = try aggregateValue(a, source, plan, native_limits, if (borrowed) |owner| &owner.proof.definition else null);
            } else {
                var rows = try execute.runSource(a, source, plan, native_limits);
                defer execute.deinitResults(a, &rows);
                var values: std.array_list.Managed(Value) = .init(a);
                for (rows.items) |row| {
                    try source.checkJson(a, row.encoded);
                    const decoded = try document.decode(a, row.encoded);
                    const ready = if (active_schema) |definition|
                        try schema_evolution.upcastOnRead(decoded, definition, plan.projection.len != 0)
                    else
                        decoded;
                    try values.append(try wireDocument(a, ready));
                }
                result = .{ .array = values };
            }
        }
        try context.check();
        const current = try self.database.status();
        if ((current.context.authorization_epoch != captured.context.authorization_epoch or current.context.catalog_version != captured.context.catalog_version)) return error.StaleContext;
        const authority = try self.database.branchInfo(2, current.context);
        // The fixed reply object contributes one container beyond result.
        try checkNativeResponseValue(result, 20);
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = result,
            .delivery_authority_epoch = try dec(a, authority.head),
            .view = .{ .store_id = try hex(a, &current.store_id), .branch_id = try dec(a, branch), .snapshot = try dec(a, captured.branch.head), .schema_version = try dec(a, view_schema_version), .metric_version = "0", .authority_epoch = try dec(a, authority.head), .coverage_position = try dec(a, captured.selected_root.sequence) },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    fn read(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, operation: []const u8, arguments: std.json.ObjectMap) ![]u8 {
        if (self.database.backend == .paged) return self.readNative(context, request_id, branch, operation, arguments);
        return self.readRam(context, request_id, branch, operation, arguments);
    }

    fn readRam(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, operation: []const u8, arguments: std.json.ObjectMap) ![]u8 {
        const a = context.allocator;
        const current = try self.database.status();
        const lease_token: ?u64 = if (arguments.contains("lease_id")) try decimal(arguments, "lease_id") else null;
        var snapshot = if (lease_token) |token| blk: {
            const now_ms = try self.clock_fn(context.io);
            const leased = try self.cloneLease(context, token, now_ms);
            if (leased.branch_id != branch) {
                var rejected = leased;
                rejected.deinit();
                return error.InvalidBranch;
            }
            break :blk leased;
        } else try self.database.snapshot(branch, current.context);
        defer snapshot.deinit();
        const collection = if (same(operation, "graph") or same(operation, "relations")) "" else try string(arguments, "collection");
        if (!same(operation, "graph") and !same(operation, "relations")) try document.validateAddress(collection, "query");
        var view_schema_version: u64 = 1;
        var result: Value = undefined;
        if (same(operation, "get_schema")) {
            try only(arguments, &.{ "collection", "lease_id" });
            const definition = try schema_evolution.load(a, &snapshot, collection);
            view_schema_version = definition.version;
            result = try std.json.parseFromSliceLeaky(Value, a, try schema_evolution.encode(a, definition), .{});
        } else if (same(operation, "relations")) {
            try only(arguments, &.{ "from", "offset", "limit", "lease_id" });
            const from = try string(arguments, "from");
            const paged = arguments.contains("offset") or arguments.contains("limit");
            const offset = if (arguments.get("offset")) |raw_offset| std.math.cast(usize, try wire.parseDecimal(try asString(raw_offset))) orelse return error.LimitExceeded else 0;
            const page_limit = if (arguments.get("limit")) |raw_limit| std.math.cast(usize, try wire.parseDecimal(try asString(raw_limit))) orelse return error.LimitExceeded else 200;
            if (offset > 100_000 or page_limit == 0 or page_limit > 200) return error.LimitExceeded;
            try graphEndpoint(a, &snapshot, from);
            var values: std.array_list.Managed(Value) = .init(a);
            var iterator = snapshot.iterator();
            defer iterator.deinit();
            var visited: usize = 0;
            var matched: usize = 0;
            var total_bytes: usize = 0;
            // The request arena also owns returned values. Reusing separate
            // scratch keeps a full relation scan from retaining per-row parse
            // allocations behind those values in a fixed-buffer allocator.
            const scratch_storage = try a.alloc(u8, 512 * 1024);
            var scratch_fixed = std.heap.FixedBufferAllocator.init(scratch_storage);
            while (iterator.next()) |entry| {
                try context.check();
                if (visited == 100_000) return error.LimitExceeded;
                visited += 1;
                if (!std.mem.startsWith(u8, entry.key, relations.namespace)) continue;
                scratch_fixed.reset();
                const scratch = scratch_fixed.allocator();
                const value = try std.json.parseFromSliceLeaky(Value, scratch, entry.value, .{ .duplicate_field_behavior = .@"error", .parse_numbers = false });
                const edge = try asObject(value);
                if (!same(try string(edge, "from"), from)) continue;
                try only(edge, &.{ "id", "from", "to", "kind", "properties" });
                const edge_id = try string(edge, "id");
                const to = try string(edge, "to");
                if (!same(entry.key, try relations.key(scratch, edge_id))) return error.DocumentIdentityMismatch;
                _ = try relations.encode(scratch, .{ .id = edge_id, .from = from, .to = to, .kind = try string(edge, "kind"), .properties_json = try std.json.Stringify.valueAlloc(scratch, edge.get("properties") orelse return error.InvalidRelation, .{}) });
                const forward = snapshot.get(try relations.forwardKey(scratch, from, edge_id)) orelse return error.DocumentIdentityMismatch;
                const reverse = snapshot.get(try relations.reverseKey(scratch, to, edge_id)) orelse return error.DocumentIdentityMismatch;
                if (!same(forward, edge_id) or !same(reverse, edge_id)) return error.DocumentIdentityMismatch;
                try graphEndpoint(scratch, &snapshot, to);
                matched += 1;
                if (matched <= offset or (paged and values.items.len == page_limit)) continue;
                if (values.items.len == page_limit or entry.value.len > 64 * 1024 -| total_bytes) return error.LimitExceeded;
                total_bytes += entry.value.len;
                try values.append(try std.json.parseFromSliceLeaky(Value, a, entry.value, .{ .parse_numbers = false }));
            }
            result = .{ .array = values };
        } else if (same(operation, "graph")) {
            try only(arguments, &.{ "start", "max_hops", "lease_id" });
            const start = try string(arguments, "start");
            const hops = if (arguments.contains("max_hops")) try decimal(arguments, "max_hops") else 4;
            if (hops > 4) return error.LimitExceeded;
            try graphEndpoint(a, &snapshot, start);
            try context.check();
            var nodes = try relations.traverse(a, &snapshot, start, .{ .max_hops = @intCast(hops), .max_nodes = 200, .max_edges = 1000 });
            defer {
                for (nodes.items) |node| a.free(node);
                nodes.deinit();
            }
            try context.check();
            var values: std.array_list.Managed(Value) = .init(a);
            for (nodes.items) |node| try values.append(.{ .string = try a.dupe(u8, node) });
            result = .{ .array = values };
        } else if (same(operation, "get")) {
            try only(arguments, &.{ "collection", "id", "lease_id" });
            const id = try string(arguments, "id");
            const key = try document.key(a, collection, id);
            const active_schema = try schema_evolution.loadOptional(a, &snapshot, collection);
            if (active_schema) |definition| view_schema_version = definition.version;
            result = .null;
            if (snapshot.get(key)) |bytes| {
                const decoded = try document.decode(a, bytes);
                if (!document.matchesAddress(decoded.header, collection, id)) return error.DocumentIdentityMismatch;
                if (!decoded.header.deleted) {
                    const ready = if (active_schema) |definition|
                        try schema_evolution.upcastOnRead(decoded, definition, false)
                    else
                        decoded;
                    result = try wireDocument(a, ready);
                }
            }
        } else if (same(operation, "query") and arguments.contains("join")) {
            const sql_mode = arguments.contains("sql") or arguments.contains("sql_version");
            if (sql_mode) try only(arguments, &.{ "collection", "join", "sql", "sql_version", "lease_id" }) else try only(arguments, &.{ "collection", "join", "predicates", "right_predicates", "lease_id" });
            const join = try asObject(arguments.get("join").?);
            if (sql_mode) try only(join, &.{"collection"}) else try only(join, &.{ "collection", "key", "right_key" });
            const right_collection = try string(join, "collection");
            const typed_plan: ?query.JoinPlan = if (sql_mode) null else typed: {
                var right_arguments: std.json.ObjectMap = .{};
                try right_arguments.put(a, "collection", .{ .string = right_collection });
                if (arguments.get("right_predicates")) |predicates| try right_arguments.put(a, "predicates", predicates);
                const left_plan = try decodePlan(a, branch, arguments);
                const right_plan = try decodePlan(a, branch, right_arguments);
                break :typed .{
                    .branch_id = branch,
                    .left = .{ .collection = collection, .key = try string(join, "key"), .predicates = left_plan.predicates },
                    .right = .{ .collection = right_collection, .key = try string(join, "right_key"), .predicates = right_plan.predicates },
                };
            };
            const configs = self.join_indexes orelse return error.IndexNotReady;
            if (!same(configs.left.collection, collection) or !same(configs.right.collection, right_collection)) return error.IndexNotReady;
            for ([_]documents.MaintainedIndex{ configs.left, configs.right }) |selected| {
                if (selected.audit_limits.max_visited > 16 or selected.audit_limits.max_entries > 128 or selected.audit_limits.max_key_bytes > 65536) return error.InvalidLimits;
            }
            var checked_context = context;
            const query_deadline = std.Io.Clock.Timestamp.now(context.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(2000) });
            if (std.Io.Clock.Timestamp.compare(query_deadline, .lt, checked_context.deadline)) checked_context.deadline = query_deadline;
            try checked_context.check();
            var left_proof = try documents.qualifyMaintained(a, &snapshot, configs.left);
            defer left_proof.deinit();
            try checked_context.check();
            var right_proof = try documents.qualifyMaintained(a, &snapshot, configs.right);
            defer right_proof.deinit();
            try checked_context.check();
            try left_proof.validateSnapshot(&snapshot);
            try right_proof.validateSnapshot(&snapshot);
            var sql_join: ?sql_select.OwnedJoinPlan = null;
            defer if (sql_join) |*owned| owned.deinit();
            const join_plan: query.JoinPlan = if (sql_mode) lowered: {
                sql_join = sql_select.lowerJoin(a, .{ .sql = try string(arguments, "sql"), .version = try string(arguments, "sql_version"), .left_collection = collection, .right_collection = right_collection, .branch_id = branch }, &left_proof.definition, &right_proof.definition, .{}) catch |err| switch (err) {
                    error.UnsupportedNumber => return error.InvalidSql,
                    else => return err,
                };
                break :lowered sql_join.?.plan;
            } else typed_plan.?;
            try query.validateJoin(join_plan, &left_proof.definition, &right_proof.definition);
            var joined = execute.innerEqualJoin(a, &snapshot, join_plan, .{
                .left_qualified = &left_proof,
                .right_qualified = &right_proof,
                .budget = .{ .context = &checked_context, .checkpoint = budget },
            }) catch |err| switch (err) {
                error.TypeMismatch, error.Overflow, error.UnsupportedNumber => return error.InvalidRequest,
                else => return err,
            };
            defer joined.deinit();
            var pairs: std.array_list.Managed(Value) = .init(a);
            for (joined.pairs.items) |pair| {
                var item: std.json.ObjectMap = .{};
                try item.put(a, "left", try wireDocument(a, try document.decode(a, pair.left_encoded)));
                try item.put(a, "right", try wireDocument(a, try document.decode(a, pair.right_encoded)));
                try pairs.append(.{ .object = item });
            }
            var joined_result: std.json.ObjectMap = .{};
            try joined_result.put(a, "join", .{ .string = "inner_equal" });
            try joined_result.put(a, "pairs", .{ .array = pairs });
            result = .{ .object = joined_result };
        } else if (same(operation, "query") or same(operation, "list")) {
            const active_schema = try schema_evolution.loadOptional(a, &snapshot, collection);
            if (active_schema) |definition| view_schema_version = definition.version;
            const sql_mode = same(operation, "query") and (arguments.contains("sql") or arguments.contains("sql_version"));
            if (sql_mode)
                try only(arguments, &.{ "collection", "sql", "sql_version", "lease_id" })
            else if (same(operation, "query"))
                try only(arguments, &.{ "collection", "limit", "predicates", "projection", "sort", "lease_id", "aggregate" })
            else
                try only(arguments, &.{ "collection", "limit", "predicates", "projection", "sort", "lease_id" });
            const ordinary_plan: ?query.Plan = if (sql_mode) null else try decodePlan(a, branch, arguments);
            if (ordinary_plan) |decoded| {
                if ((query.hasPaths(decoded) or query.hasMembership(decoded)) and !same(operation, "query")) return error.InvalidRequest;
            }
            var checked_context = context;
            const query_deadline = std.Io.Clock.Timestamp.now(context.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(2000) });
            if (std.Io.Clock.Timestamp.compare(query_deadline, .lt, checked_context.deadline)) checked_context.deadline = query_deadline;
            var index_borrow: ?index_custody.Store.Borrow = null;
            defer if (index_borrow) |*borrowed| borrowed.deinit();
            var qualified: ?*const secondary.VerifiedGeneration = null;
            if (self.maintained_index) |selected| {
                if (same(selected.collection, collection)) {
                    try checked_context.check();
                    const fresh_authority = try self.database.branchInfo(2, current.context);
                    var authority_hash = std.crypto.hash.sha2.Sha256.init(.{});
                    authority_hash.update("rural.index-custody-authority/1");
                    var authority_head: [8]u8 = undefined;
                    std.mem.writeInt(u64, &authority_head, fresh_authority.head, .little);
                    authority_hash.update(&authority_head);
                    std.mem.writeInt(u64, &authority_head, current.context.authorization_epoch, .little);
                    authority_hash.update(&authority_head);
                    std.mem.writeInt(u64, &authority_head, current.context.catalog_version, .little);
                    authority_hash.update(&authority_head);
                    authority_hash.update(&.{@intFromBool(context.can_write)});
                    authority_hash.update(context.principal_id);
                    index_borrow = try self.index_proofs.acquire(self.database.allocator, context.io, &snapshot, selected, .{
                        .store_id = self.database.store_id,
                        .open_id = self.database.open_id,
                        .authority = authority_hash.finalResult(),
                    }, self.index_work);
                    qualified = index_borrow.?.proof;
                    try checked_context.check();
                }
            }
            var sql_plan: ?sql_select.OwnedPlan = null;
            defer if (sql_plan) |*owned| owned.deinit();
            const plan = if (sql_mode) blk: {
                const proof = if (qualified) |value| value else return error.IndexNotReady;
                sql_plan = sql_select.lower(a, .{
                    .sql = try string(arguments, "sql"),
                    .version = try string(arguments, "sql_version"),
                    .collection = collection,
                    .branch_id = branch,
                }, &proof.definition, .{}) catch |err| switch (err) {
                    error.UnsupportedNumber => return error.InvalidSql,
                    else => return err,
                };
                break :blk sql_plan.?.plan;
            } else ordinary_plan.?;
            const path_mode = query.hasPaths(plan);
            const membership_mode = query.hasMembership(plan);
            if (path_mode) {
                const proof = if (qualified) |value| value else return error.IndexNotReady;
                try query.validatePaths(plan, &proof.definition);
            }
            const query_limits: execute.Limits = .{
                .qualified_generation = qualified,
                .lookup_work = self.index_lookup_work,
                .counters = self.index_query_work,
                .budget = .{ .context = &checked_context, .checkpoint = budget },
            };
            if (plan.aggregate != null) {
                result = try aggregateValue(a, .{ .ram = &snapshot }, plan, query_limits, if (qualified) |proof| &proof.definition else null);
            } else {
                var rows = execute.run(a, &snapshot, plan, query_limits) catch |err|
                    return if (path_mode and err == error.DocumentPathTypeMismatch) error.IndexNotReady else if (membership_mode and err == error.UnsupportedNumber) error.InvalidRequest else err;
                defer execute.deinitResults(a, &rows);
                var values: std.array_list.Managed(Value) = .init(a);
                for (rows.items) |row| {
                    const decoded = try document.decode(a, row.encoded);
                    const ready = if (active_schema) |definition|
                        try schema_evolution.upcastOnRead(decoded, definition, plan.projection.len != 0)
                    else
                        decoded;
                    try values.append(try wireDocument(a, ready));
                }
                result = .{ .array = values };
            }
        } else return error.UnsupportedOperation;
        try context.check();
        // Session authority is immutable; no revoked credential is admitted in
        // this owner-only path. Grants that can change would need a fence here.
        const authority = try self.database.branchInfo(2, (try self.database.status()).context);
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = result,
            .delivery_authority_epoch = try dec(a, authority.head),
            .view = .{ .store_id = try hex(a, &current.store_id), .branch_id = try dec(a, branch), .snapshot = try dec(a, snapshot.head), .schema_version = try dec(a, view_schema_version), .metric_version = "0", .authority_epoch = try dec(a, authority.head), .coverage_position = try dec(a, snapshot.observed_sequence) },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    fn readCatalog(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, arguments: std.json.ObjectMap) ![]u8 {
        if (self.database.backend == .paged) return error.UnsupportedNativeOperation;
        const a = context.allocator;
        try only(arguments, &.{ "kind", "name_prefix", "limit" });
        const kind = try string(arguments, "kind");
        const is_schema = same(kind, "schema");
        const is_metric = same(kind, "metric");
        const is_collection = same(kind, "collection");
        if (!is_schema and !is_metric and !is_collection) return error.InvalidRequest;
        const name_prefix: ?[]const u8 = if (arguments.get("name_prefix")) |raw_prefix| blk: {
            const p = try asString(raw_prefix);
            if (p.len > 64 or !std.unicode.utf8ValidateSlice(p)) return error.InvalidRequest;
            break :blk p;
        } else null;
        const page_limit: usize = if (arguments.get("limit")) |raw_limit| blk: {
            const parsed = std.math.cast(usize, try wire.parseDecimal(try asString(raw_limit))) orelse return error.LimitExceeded;
            if (parsed == 0 or parsed > 200) return error.LimitExceeded;
            break :blk parsed;
        } else 50;

        try context.check();
        const current = try self.database.status();
        var captured = try self.database.snapshotPair(branch, 2, current.context);
        defer captured.deinit();
        var checked = context;
        const query_deadline = std.Io.Clock.Timestamp.now(context.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(2000) });
        if (std.Io.Clock.Timestamp.compare(query_deadline, .lt, checked.deadline)) checked.deadline = query_deadline;
        const checkpoint: execute.Budget = .{ .context = &checked, .checkpoint = budget };

        var entries: std.array_list.Managed(Value) = .init(a);
        var omitted_detail = false;
        var approx_bytes: usize = 0;
        const max_entry_bytes: usize = 48 * 1024;

        if (is_schema) {
            var it = captured.first.iterator();
            defer it.deinit();
            var visited: usize = 0;
            while (it.next()) |kv| {
                try checked.check();
                if (visited == 100_000) return error.LimitExceeded;
                visited += 1;
                if (!std.mem.startsWith(u8, kv.key, "schema/")) continue;
                const col = unescapeSegment(a, kv.key["schema/".len..]) catch continue;
                document.validateAddress(col, "query") catch continue;
                if (name_prefix) |prefix| if (!std.mem.startsWith(u8, col, prefix)) continue;
                const definition = schema_evolution.decode(a, kv.value) catch continue;
                if (entries.items.len >= page_limit) {
                    omitted_detail = true;
                    break;
                }
                const ver_str = try dec(a, definition.version);
                const est = col.len + ver_str.len + 48;
                if (approx_bytes + est > max_entry_bytes) {
                    omitted_detail = true;
                    break;
                }
                approx_bytes += est;
                var item: std.json.ObjectMap = .{};
                try item.put(a, "name", .{ .string = col });
                try item.put(a, "kind", .{ .string = "schema" });
                try item.put(a, "version", .{ .string = ver_str });
                try entries.append(.{ .object = item });
            }
        } else if (is_collection) {
            var names: std.array_list.Managed([]const u8) = .init(a);
            var seen: std.StringHashMapUnmanaged(void) = .{};
            var it = captured.first.iterator();
            defer it.deinit();
            var visited: usize = 0;
            while (it.next()) |kv| {
                try checked.check();
                if (visited == 100_000) return error.LimitExceeded;
                visited += 1;
                const escaped: ?[]const u8 = if (std.mem.startsWith(u8, kv.key, "schema/"))
                    kv.key["schema/".len..]
                else if (std.mem.startsWith(u8, kv.key, document.namespace)) blk: {
                    const rest = kv.key[document.namespace.len..];
                    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse break :blk null;
                    break :blk rest[0..slash];
                } else null;
                if (escaped == null) continue;
                const col = unescapeSegment(a, escaped.?) catch continue;
                document.validateAddress(col, "query") catch continue;
                if (name_prefix) |prefix| if (!std.mem.startsWith(u8, col, prefix)) continue;
                if (seen.contains(col)) continue;
                try seen.put(a, col, {});
                try names.append(col);
            }
            std.mem.sort([]const u8, names.items, {}, struct {
                fn lessThan(_: void, lhs: []const u8, rhs: []const u8) bool {
                    return std.mem.order(u8, lhs, rhs) == .lt;
                }
            }.lessThan);
            for (names.items) |col| {
                if (entries.items.len >= page_limit) {
                    omitted_detail = true;
                    break;
                }
                const active = schema_evolution.loadOptional(a, &captured.first, col) catch null;
                const ver: u64 = if (active) |def| def.version else 1;
                const ver_str = try dec(a, ver);
                const est = col.len + ver_str.len + 56;
                if (approx_bytes + est > max_entry_bytes) {
                    omitted_detail = true;
                    break;
                }
                approx_bytes += est;
                var item: std.json.ObjectMap = .{};
                try item.put(a, "name", .{ .string = col });
                try item.put(a, "kind", .{ .string = "collection" });
                try item.put(a, "version", .{ .string = ver_str });
                try entries.append(.{ .object = item });
            }
        } else {
            const config = (try control_catalog.load(a, &captured.second, checkpoint)).sky;
            for (config.metrics.entries[0..config.metrics.count]) |definition| {
                try checked.check();
                if (name_prefix) |prefix| if (!std.mem.startsWith(u8, definition.id, prefix)) continue;
                if (entries.items.len >= page_limit) {
                    omitted_detail = true;
                    break;
                }
                const ver_str = try dec(a, definition.version);
                const est = definition.id.len + ver_str.len + 96;
                if (approx_bytes + est > max_entry_bytes) {
                    omitted_detail = true;
                    break;
                }
                approx_bytes += est;
                var item: std.json.ObjectMap = .{};
                try item.put(a, "name", .{ .string = definition.id });
                try item.put(a, "kind", .{ .string = "metric" });
                try item.put(a, "version", .{ .string = ver_str });
                if (definition.unit) |u| {
                    try item.put(a, "unit", .{ .string = u.asset });
                    try item.put(a, "asset", .{ .string = u.asset });
                    try item.put(a, "scale", .{ .string = try dec(a, u.scale) });
                }
                try entries.append(.{ .object = item });
            }
        }

        try checked.check();
        const store_hex = try hex(a, &current.store_id);
        const branch_dec = try dec(a, branch);
        const snap_dec = try dec(a, captured.first.head);
        const auth_dec = try dec(a, captured.second.head);
        const cov_dec = try dec(a, captured.first.observed_sequence);
        const cat_ver_dec = try dec(a, current.context.catalog_version);

        const result = try valueOf(a, .{
            .entries = entries.items,
            .omitted_detail = omitted_detail,
            .coverage = .{
                .store_id = store_hex,
                .branch_id = branch_dec,
                .snapshot = snap_dec,
                .authority_epoch = auth_dec,
                .coverage_position = cov_dec,
                .catalog_version = cat_ver_dec,
            },
        });
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = result,
            .delivery_authority_epoch = auth_dec,
            .view = .{
                .store_id = store_hex,
                .branch_id = branch_dec,
                .snapshot = snap_dec,
                .schema_version = "1",
                .metric_version = "0",
                .authority_epoch = auth_dec,
                .coverage_position = cov_dec,
            },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    fn readContext(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, arguments: std.json.ObjectMap) ![]u8 {
        if (self.database.backend == .paged) return error.UnsupportedNativeOperation;
        const a = context.allocator;
        try only(arguments, &.{ "collection", "purpose", "predicates", "projection", "sort", "limit", "max_facts", "max_handles" });
        const collection = try string(arguments, "collection");
        try document.validateAddress(collection, "query");
        const purpose = try string(arguments, "purpose");
        if (purpose.len == 0 or purpose.len > 256 or !std.unicode.utf8ValidateSlice(purpose)) return error.InvalidRequest;

        const max_facts: usize = if (arguments.get("max_facts")) |raw_mf| blk: {
            const v = std.math.cast(usize, try wire.parseDecimal(try asString(raw_mf))) orelse return error.LimitExceeded;
            if (v == 0 or v > 32) return error.LimitExceeded;
            break :blk v;
        } else 32;
        const max_handles: usize = if (arguments.get("max_handles")) |raw_mh| blk: {
            const v = std.math.cast(usize, try wire.parseDecimal(try asString(raw_mh))) orelse return error.LimitExceeded;
            if (v == 0 or v > 16) return error.LimitExceeded;
            break :blk v;
        } else 16;

        var plan_args: std.json.ObjectMap = .{};
        try plan_args.put(a, "collection", .{ .string = collection });
        if (arguments.get("predicates")) |v| try plan_args.put(a, "predicates", v);
        if (arguments.get("projection")) |v| try plan_args.put(a, "projection", v);
        if (arguments.get("sort")) |v| try plan_args.put(a, "sort", v);
        if (arguments.get("limit")) |v| try plan_args.put(a, "limit", v);
        const plan = try decodePlan(a, branch, plan_args);

        try context.check();
        const current = try self.database.status();
        var snapshot = try self.database.snapshot(branch, current.context);
        defer snapshot.deinit();
        const authority = try self.database.branchInfo(2, current.context);

        const active_schema = try schema_evolution.loadOptional(a, &snapshot, collection);
        const view_schema_version: u64 = if (active_schema) |def| def.version else 1;

        var checked = context;
        const query_deadline = std.Io.Clock.Timestamp.now(context.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(2000) });
        if (std.Io.Clock.Timestamp.compare(query_deadline, .lt, checked.deadline)) checked.deadline = query_deadline;
        const query_limits: execute.Limits = .{
            .budget = .{ .context = &checked, .checkpoint = budget },
        };
        var rows = try execute.run(a, &snapshot, plan, query_limits);
        defer execute.deinitResults(a, &rows);

        const ctx_limits: bounded_context.Limits = .{
            .max_facts = max_facts,
            .max_handles = max_handles,
            .max_bytes = 48 * 1024,
        };
        var ctx = bounded_context.Context.init(a, branch, authority.head, "complete");
        defer ctx.deinit();

        for (rows.items) |row| {
            try checked.check();
            if (ctx.facts.items.len >= ctx_limits.max_facts) {
                ctx.omitted_detail = true;
                break;
            }
            const decoded = try document.decode(a, row.encoded);
            const ready = if (active_schema) |def|
                try schema_evolution.upcastOnRead(decoded, def, plan.projection.len != 0)
            else
                decoded;
            const doc_val = try wireDocument(a, ready);
            const fact_text = try std.json.Stringify.valueAlloc(a, doc_val, .{});

            const can_issue_handle = ctx.handleCount() < ctx_limits.max_handles;
            const needed_with_handle = fact_text.len + @as(usize, if (can_issue_handle) 35 else 0);
            if (ctx.used_bytes + needed_with_handle > ctx_limits.max_bytes) {
                if (can_issue_handle and ctx.used_bytes + fact_text.len <= ctx_limits.max_bytes) {
                    ctx.add(ctx_limits, fact_text, null, false) catch {
                        ctx.omitted_detail = true;
                        break;
                    };
                    ctx.omitted_detail = true;
                    continue;
                }
                ctx.omitted_detail = true;
                break;
            }

            if (can_issue_handle) {
                self.leases_gate.lockUncancelable(context.io);
                const evidence_handle = blk: {
                    defer self.leases_gate.unlock(context.io);
                    const store = try self.evidenceStore();
                    break :blk try store.issue(
                        context.io,
                        current.store_id,
                        branch,
                        authority.head,
                        context.principal_id,
                        collection,
                        ready.header.id,
                        ready.header.revision,
                        snapshot.head,
                    );
                };
                ctx.add(ctx_limits, fact_text, &evidence_handle, false) catch {
                    ctx.omitted_detail = true;
                    break;
                };
            } else {
                ctx.omitted_detail = true;
                ctx.add(ctx_limits, fact_text, null, false) catch {
                    break;
                };
            }
        }

        var facts_json: std.array_list.Managed(Value) = .init(a);
        for (ctx.facts.items) |fact| {
            var item: std.json.ObjectMap = .{};
            try item.put(a, "text", .{ .string = try a.dupe(u8, fact.text) });
            try item.put(a, "conflicting", .{ .bool = fact.conflicting });
            if (fact.evidence) |ev| {
                try item.put(a, "evidence", .{ .string = try a.dupe(u8, ev) });
            }
            try facts_json.append(.{ .object = item });
        }

        try checked.check();
        const store_hex = try hex(a, &current.store_id);
        const branch_dec = try dec(a, branch);
        const snap_dec = try dec(a, snapshot.head);
        const auth_dec = try dec(a, authority.head);
        const cov_dec = try dec(a, snapshot.observed_sequence);
        const schema_ver_dec = try dec(a, view_schema_version);

        const result = try valueOf(a, .{
            .facts = facts_json.items,
            .coverage = .{
                .store_id = store_hex,
                .branch_id = branch_dec,
                .snapshot = snap_dec,
                .authority_epoch = auth_dec,
                .coverage_position = cov_dec,
                .schema_version = schema_ver_dec,
            },
            .omitted_detail = ctx.omitted_detail,
            .authority_epoch = auth_dec,
        });
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = result,
            .delivery_authority_epoch = auth_dec,
            .view = .{
                .store_id = store_hex,
                .branch_id = branch_dec,
                .snapshot = snap_dec,
                .schema_version = schema_ver_dec,
                .metric_version = "0",
                .authority_epoch = auth_dec,
                .coverage_position = cov_dec,
            },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }

    fn readExpand(self: *Application, context: transport.RequestContext, request_id: []const u8, branch: u64, arguments: std.json.ObjectMap) ![]u8 {
        if (self.database.backend == .paged) return error.UnsupportedNativeOperation;
        const a = context.allocator;
        try only(arguments, &.{ "handle", "limit" });
        const evidence_handle = try string(arguments, "handle");
        if (evidence_handle.len == 0 or evidence_handle.len > 128 or !std.unicode.utf8ValidateSlice(evidence_handle)) return error.InvalidRequest;
        const page_limit: usize = if (arguments.get("limit")) |raw_limit| blk: {
            const parsed = std.math.cast(usize, try wire.parseDecimal(try asString(raw_limit))) orelse return error.LimitExceeded;
            if (parsed == 0 or parsed > 200) return error.LimitExceeded;
            break :blk parsed;
        } else 50;
        _ = page_limit;

        try context.check();
        const Resolved = struct {
            store_id: [16]u8,
            branch_id: u64,
            authority_epoch: u64,
            principal_id: []u8,
            collection: []u8,
            document_id: []u8,
        };
        const resolved: Resolved = blk: {
            self.leases_gate.lockUncancelable(context.io);
            defer self.leases_gate.unlock(context.io);
            const store = self.evidence_handles orelse return error.NotFound;
            const found = store.resolve(evidence_handle) orelse return error.NotFound;
            break :blk .{
                .store_id = found.store_id,
                .branch_id = found.branch_id,
                .authority_epoch = found.authority_epoch,
                .principal_id = try a.dupe(u8, found.principal_id),
                .collection = try a.dupe(u8, found.collection),
                .document_id = try a.dupe(u8, found.document_id),
            };
        };

        const current = try self.database.status();
        if (!std.mem.eql(u8, &resolved.store_id, &current.store_id)) return error.NotFound;
        if (resolved.branch_id != branch) return error.Forbidden;
        if (!same(resolved.principal_id, context.principal_id)) return error.Forbidden;
        const authority = try self.database.branchInfo(2, current.context);
        if (authority.head != resolved.authority_epoch) return error.RevisionConflict;
        try document.validateAddress(resolved.collection, resolved.document_id);

        var snapshot = try self.database.snapshot(branch, current.context);
        defer snapshot.deinit();
        const active_schema = try schema_evolution.loadOptional(a, &snapshot, resolved.collection);
        const view_schema_version: u64 = if (active_schema) |def| def.version else 1;

        var records: std.array_list.Managed(Value) = .init(a);
        var status_text: []const u8 = "deleted";
        const key = try document.key(a, resolved.collection, resolved.document_id);
        if (snapshot.get(key)) |doc_bytes| {
            const decoded = try document.decode(a, doc_bytes);
            if (!document.matchesAddress(decoded.header, resolved.collection, resolved.document_id)) return error.DocumentIdentityMismatch;
            if (!decoded.header.deleted) {
                const ready = if (active_schema) |def|
                    try schema_evolution.upcastOnRead(decoded, def, false)
                else
                    decoded;
                try records.append(try wireDocument(a, ready));
                status_text = "ok";
            }
        }

        try context.check();
        const store_hex = try hex(a, &current.store_id);
        const branch_dec = try dec(a, branch);
        const snap_dec = try dec(a, snapshot.head);
        const auth_dec = try dec(a, authority.head);
        const cov_dec = try dec(a, snapshot.observed_sequence);
        const schema_ver_dec = try dec(a, view_schema_version);

        const result = try valueOf(a, .{
            .handle = evidence_handle,
            .status = status_text,
            .records = records.items,
            .coverage = .{
                .store_id = store_hex,
                .branch_id = branch_dec,
                .snapshot = snap_dec,
                .authority_epoch = auth_dec,
                .coverage_position = cov_dec,
                .schema_version = schema_ver_dec,
            },
            .authority_epoch = auth_dec,
        });
        const bytes = try std.json.Stringify.valueAlloc(a, .{
            .protocol = contracts.protocol,
            .request_id = request_id,
            .ok = true,
            .result = result,
            .delivery_authority_epoch = auth_dec,
            .view = .{
                .store_id = store_hex,
                .branch_id = branch_dec,
                .snapshot = snap_dec,
                .schema_version = schema_ver_dec,
                .metric_version = "0",
                .authority_epoch = auth_dec,
                .coverage_position = cov_dec,
            },
        }, .{});
        if (bytes.len > 64 * 1024) return error.ResponseTooLarge;
        return bytes;
    }
};

fn unescapeSegment(a: Allocator, escaped: []const u8) ![]u8 {
    var out: std.array_list.Managed(u8) = .init(a);
    var i: usize = 0;
    while (i < escaped.len) {
        if (escaped[i] == '%') {
            if (i + 2 >= escaped.len or escaped[i + 1] != '2' or escaped[i + 2] != 'F') return error.InvalidIdentifier;
            try out.append('/');
            i += 3;
        } else {
            try out.append(escaped[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice();
}

/// Iterative prewalk before recursive serialization. The final canonical reply
/// adds one outer object to this result; no heap scratch or deep recursion.
pub fn checkNativeResponseValue(value: Value, max_depth: usize) !void {
    if (max_depth == 0 or max_depth > 21) return error.InvalidLimits;
    const Frame = union(enum) { object: std.json.ObjectMap.Iterator, array: struct { items: []const Value, index: usize = 0 } };
    var stack: [21]Frame = undefined;
    var depth: usize = 0;
    var visited: usize = 0;
    var next: ?Value = value;
    while (next) |current| {
        if (visited == 8192) return error.TooManyValues;
        visited += 1;
        switch (current) {
            .object => |object| {
                if (depth == max_depth) return error.TooDeep;
                stack[depth] = .{ .object = object.iterator() };
                depth += 1;
            },
            .array => |array| {
                if (depth == max_depth) return error.TooDeep;
                stack[depth] = .{ .array = .{ .items = array.items } };
                depth += 1;
            },
            else => {},
        }
        next = null;
        while (depth != 0) {
            switch (stack[depth - 1]) {
                .object => |*iterator| if (iterator.next()) |entry| {
                    next = entry.value_ptr.*;
                },
                .array => |*array| if (array.index < array.items.len) {
                    next = array.items[array.index];
                    array.index += 1;
                },
            }
            if (next != null) break;
            depth -= 1;
        }
    }
}

fn aggregateValue(a: Allocator, source: read_view.Source, plan: query.Plan, query_limits: execute.Limits, schema_definition: ?*const schema.Definition) !Value {
    const aggregate = plan.aggregate orelse return error.InvalidRequest;
    const path_mode = query.hasPaths(plan);
    const membership_mode = query.hasMembership(plan);
    var aggregate_result: std.json.ObjectMap = .{};
    switch (aggregate) {
        .count => {
            const counted = execute.countSource(a, source, plan, query_limits) catch |err|
                return if (path_mode and err == error.DocumentPathTypeMismatch) error.IndexNotReady else if (membership_mode and err == error.UnsupportedNumber) error.InvalidRequest else err;
            try aggregate_result.put(a, "aggregate", .{ .string = "count" });
            try aggregate_result.put(a, "count", .{ .string = try dec(a, counted) });
        },
        .group_count => {
            const definition = schema_definition orelse return error.IndexNotReady;
            try query.validateGroupCount(plan, definition);
            var grouped = execute.groupCountSource(a, source, plan, query_limits) catch |err| switch (err) {
                error.DocumentPathTypeMismatch => return error.IndexNotReady,
                error.TypeMismatch => return error.InvalidRequest,
                error.Overflow, error.UnsupportedNumber => return error.InvalidRequest,
                else => return err,
            };
            defer grouped.deinit();
            var groups: std.array_list.Managed(Value) = .init(a);
            for (grouped.groups.items) |group| {
                var key: std.json.ObjectMap = .{};
                switch (group.key) {
                    .integer => |number| {
                        try key.put(a, "kind", .{ .string = "integer" });
                        try key.put(a, "value", .{ .string = try std.fmt.allocPrint(a, "{d}", .{number}) });
                    },
                    .boolean => |boolean| {
                        try key.put(a, "kind", .{ .string = "boolean" });
                        try key.put(a, "value", .{ .bool = boolean });
                    },
                    .string => |text| {
                        try key.put(a, "kind", .{ .string = "string" });
                        try key.put(a, "value", .{ .string = try a.dupe(u8, text) });
                    },
                }
                var item: std.json.ObjectMap = .{};
                try item.put(a, "key", .{ .object = key });
                try item.put(a, "count", .{ .string = try dec(a, group.count) });
                try groups.append(.{ .object = item });
            }
            try aggregate_result.put(a, "aggregate", .{ .string = "group_count" });
            try aggregate_result.put(a, "groups", .{ .array = groups });
        },
        .sum => {
            const definition = schema_definition orelse return error.IndexNotReady;
            try query.validateSum(plan, definition);
            const summed = execute.sumSource(a, source, plan, query_limits) catch |err| switch (err) {
                error.DocumentPathTypeMismatch => return error.IndexNotReady,
                error.Overflow, error.UnsupportedNumber => return error.InvalidRequest,
                else => return err,
            };
            try aggregate_result.put(a, "aggregate", .{ .string = "sum" });
            try aggregate_result.put(a, "sum", if (summed) |number| .{ .string = try std.fmt.allocPrint(a, "{d}", .{number}) } else .null);
        },
    }
    return .{ .object = aggregate_result };
}

fn defineSchemaCommand(a: Allocator, source: read_view.Source, head: u64, arguments: std.json.ObjectMap, context: transport.RequestContext, work: ?*read_view.Work, reservation: ?read_view.BufferReservation) !state.Command {
    try only(arguments, &.{ "collection", "schema" });
    const collection = try string(arguments, "collection");
    const key = try catalog.key(a, collection);
    var buffer: [read_view.value_capacity]u8 = undefined;
    if (try source.getInto(key, &buffer, work)) |entry| {
        try source.checkJson(a, entry.value);
        const existing = try schema_evolution.decode(a, entry.value);
        const value = arguments.get("schema") orelse return error.InvalidRequest;
        try source.checkValue(value, 16);
        const raw = try std.json.Stringify.valueAlloc(a, value, .{});
        try source.checkJson(a, raw);
        const next = try schema_evolution.decode(a, raw);
        try schema_evolution.validateExpandOnly(existing, next);
        const encoded = try schema_evolution.encode(a, next);
        return .{ .batch = .{ .branch_id = source.branchId(), .expected_head = head, .mutations = try a.dupe(state.Mutation, &.{.{ .put = .{ .key = key, .value = encoded } }}) } };
    }
    var iterator = try source.range(null, null, work, reservation);
    defer iterator.deinit();
    var visited: usize = 0;
    while (try iterator.next()) |entry| {
        try context.check();
        if (visited == (if (source.isNative()) @as(usize, 2048) else 100_000)) return error.LimitExceeded;
        visited += 1;
        if (!std.mem.startsWith(u8, entry.key, document.namespace)) continue;
        var scratch = std.heap.ArenaAllocator.init(a);
        defer scratch.deinit();
        try source.checkJson(scratch.allocator(), entry.value);
        const decoded = try document.decode(scratch.allocator(), entry.value);
        if (same(decoded.header.collection, collection)) return error.CollectionNotEmpty;
    }
    const value = arguments.get("schema") orelse return error.InvalidRequest;
    try source.checkValue(value, 16);
    const raw = try std.json.Stringify.valueAlloc(a, value, .{});
    try source.checkJson(a, raw);
    const definition = try catalog.decode(a, raw);
    if (definition.version != 1) return error.InvalidDefinition;
    const encoded = try catalog.encode(a, definition);
    return .{ .batch = .{ .branch_id = source.branchId(), .expected_head = head, .mutations = try a.dupe(state.Mutation, &.{.{ .create = .{ .key = key, .value = encoded } }}) } };
}

fn lowerItems(a: Allocator, snapshot: *const state.Snapshot, id: state.RequestId, head: u64, operation: []const u8, args: std.json.ObjectMap) ![]documents.BatchItem {
    return lowerItemsSource(a, .{ .ram = snapshot }, id, head, operation, args);
}

fn lowerItemsSource(a: Allocator, source: read_view.Source, id: state.RequestId, head: u64, operation: []const u8, args: std.json.ObjectMap) ![]documents.BatchItem {
    return if (same(operation, "batch")) blk: {
        const sql_batch = args.contains("sql_batch_version");
        const values: []const Value = if (sql_batch) try markedSqlBatchItems(args) else legacy: {
            try only(args, &.{"items"});
            const array = args.get("items") orelse return error.InvalidRequest;
            if (array != .array or array.array.items.len == 0 or array.array.items.len > 128) return error.LimitExceeded;
            break :legacy array.array.items;
        };
        const items = try a.alloc(documents.BatchItem, values.len);
        for (values, items) |value, *item| {
            const row = try asObject(value);
            try only(row, &.{ "operation", "arguments" });
            const row_args = try asObject(row.get("arguments") orelse return error.InvalidRequest);
            if (!sql_batch and (row_args.contains("sql") or row_args.contains("sql_version"))) return error.InvalidRequest;
            const row_operation = try string(row, "operation");
            if (sql_batch) {
                if (!same(row_operation, "create") and !same(row_operation, "merge_patch") and !same(row_operation, "delete")) return error.UnsupportedOperation;
                if (!row_args.contains("sql") or !row_args.contains("sql_version")) return error.InvalidRequest;
            }
            item.* = try lowerSource(a, source, id, head, row_operation, row_args);
        }
        break :blk items;
    } else blk: {
        const items = try a.alloc(documents.BatchItem, 1);
        items[0] = try lowerSource(a, source, id, head, operation, args);
        break :blk items;
    };
}

fn proveMergeAncestry(infos: []const state.BranchInfo, source: state.BranchId, target: state.BranchId) anyerror!void {
    _ = try document_merge.baseHead(infos, source, target);
}

fn inventoryBranch(infos: []const state.BranchInfo, id: u64) !state.BranchInfo {
    for (infos) |info| if (info.id == id) return info;
    return error.UnknownBranch;
}

fn workOf(job: *commit_queue.Job) *CommandWork {
    return @ptrCast(@alignCast(job.context.?));
}

// Removed wire spellings are refused before receipt lookup. This checks only
// spelling; supported replay never revalidates current document state.
fn rejectRemovedDocumentSpelling(operation: []const u8, args: std.json.ObjectMap) !void {
    if (same(operation, "patch")) return error.UnsupportedOperation;
    if (!same(operation, "batch") or args.contains("sql_batch_version")) return;
    const items = args.get("items") orelse return;
    if (items != .array) return;
    for (items.array.items) |item| {
        if (item != .object) continue;
        const spelling = item.object.get("operation") orelse continue;
        if (spelling == .string and same(spelling.string, "patch")) return error.UnsupportedOperation;
    }
}

// Borrowed items stay inside the parsed request's preparation lifetime.
fn markedSqlBatchItems(args: std.json.ObjectMap) ![]const Value {
    const values = args.get("items") orelse return error.InvalidRequest;
    if (values != .array or values.array.items.len == 0 or values.array.items.len > 128) return error.LimitExceeded;
    try only(args, &.{ "items", "sql_batch_version" });
    const version = args.get("sql_batch_version") orelse return error.UnsupportedSqlVersion;
    if (version != .string or !same(version.string, "rural.sql-batch-dml/1")) return error.UnsupportedSqlVersion;
    return values.array.items;
}

fn hasSqlDocumentArguments(operation: []const u8, args: std.json.ObjectMap) !bool {
    if (same(operation, "create") or same(operation, "merge_patch") or same(operation, "delete")) return args.contains("sql") or args.contains("sql_version");
    if (!same(operation, "batch")) return false;
    if (args.contains("sql_batch_version")) {
        _ = try markedSqlBatchItems(args);
        return true;
    }
    const items = args.get("items") orelse return false;
    if (items != .array) return false;
    if (items.array.items.len > 128) return error.LimitExceeded;
    for (items.array.items) |item| {
        if (item != .object) continue;
        const arguments = item.object.get("arguments") orelse continue;
        if (arguments == .object and (arguments.object.contains("sql") or arguments.object.contains("sql_version"))) return true;
    }
    return false;
}

fn isDocumentWrite(operation: []const u8) bool {
    return same(operation, "create") or same(operation, "replace") or same(operation, "upsert") or
        same(operation, "delete") or same(operation, "merge_patch") or same(operation, "batch");
}

fn mutationEstimate(work: *const CommandWork) usize {
    if (!same(work.operation, "batch")) return 1;
    const items = work.arguments.get("items") orelse return 1;
    return if (items == .array) @max(items.array.items.len, 1) else 1;
}

fn lowerSource(a: Allocator, source: read_view.Source, id: state.RequestId, head: u64, operation: []const u8, args: std.json.ObjectMap) !documents.BatchItem {
    const sql_mode = args.contains("sql") or args.contains("sql_version");
    if (sql_mode) {
        if (same(operation, "create")) {
            try only(args, &.{ "collection", "id", "sql", "sql_version" });
        } else if (same(operation, "merge_patch") or same(operation, "delete")) {
            if (!args.contains("expected_revision")) return error.MissingExpectedRevision;
            try only(args, &.{ "collection", "id", "sql", "sql_version", "expected_revision" });
        } else return error.InvalidRequest;
    } else try only(args, &.{ "collection", "id", "body", "expected_revision", "set", "unset", "path_edits" });
    const mode: documents.Mode = if (same(operation, "merge_patch")) .patch else if (same(operation, "patch")) return error.UnsupportedOperation else std.meta.stringToEnum(documents.Mode, operation) orelse return error.UnsupportedOperation;
    const path_mode = args.contains("path_edits");
    if (path_mode and (mode != .patch or args.contains("set") or args.contains("unset") or args.contains("body"))) return error.InvalidRequest;
    if (path_mode and !args.contains("expected_revision")) return error.MissingExpectedRevision;
    if ((mode == .delete and (args.contains("body") or args.contains("set") or args.contains("unset"))) or
        (mode != .patch and (args.contains("set") or args.contains("unset"))) or
        (mode == .patch and args.contains("body"))) return error.InvalidRequest;
    const collection = try string(args, "collection");
    const definition = try schema_evolution.loadSource(a, source, collection, null);
    if (args.get("body")) |value| try source.checkValue(value, 15);
    if (args.get("set")) |value| try source.checkValue(value, 15);
    if (args.get("path_edits")) |value| try source.checkValue(value, 13);
    const sql_payload: ?[]const u8 = if (sql_mode) blk: {
        if (mode == .delete) {
            var deletion = try sql_select.lowerDelete(a, .{ .sql = try string(args, "sql"), .version = try string(args, "sql_version"), .collection = collection, .id = try string(args, "id") }, &definition, .{});
            defer deletion.deinit();
            break :blk null;
        }
        if (mode == .create) {
            var insertion = sql_select.lowerInsert(a, .{ .sql = try string(args, "sql"), .version = try string(args, "sql_version"), .collection = collection, .id = try string(args, "id") }, &definition, .{}) catch |err| switch (err) {
                error.UnsupportedNumber => return error.InvalidSql,
                else => return err,
            };
            defer insertion.deinit();
            break :blk try a.dupe(u8, insertion.body_json);
        }
        var update = sql_select.lowerUpdate(a, .{ .sql = try string(args, "sql"), .version = try string(args, "sql_version"), .collection = collection, .id = try string(args, "id") }, &definition, .{}) catch |err| switch (err) {
            error.UnsupportedNumber => return error.InvalidSql,
            else => return err,
        };
        defer update.deinit();
        break :blk try a.dupe(u8, update.set_json);
    } else null;
    const body = if (mode == .delete or mode == .patch) "{}" else sql_payload orelse try std.json.Stringify.valueAlloc(a, args.get("body") orelse return error.InvalidRequest, .{});
    return .{ .mode = mode, .write = .{ .request_id = id, .branch_id = source.branchId(), .expected_head = head, .expected_revision = if (args.get("expected_revision")) |v| try wire.parseDecimal(try asString(v)) else null, .collection = collection, .id = try string(args, "id"), .schema = definition, .owner_id = "owner", .scope_id = collection, .body_json = body }, .patch = if (mode == .patch) .{
        .set_json = if (path_mode) "{}" else sql_payload orelse try std.json.Stringify.valueAlloc(a, args.get("set") orelse return error.InvalidRequest, .{}),
        .unset = if (args.get("unset")) |v| try strings(a, v, 256) else &.{},
        .path_edits = if (path_mode) try decodePathEdits(a, args.get("path_edits").?) else &.{},
    } else null };
}

fn decodePathEdits(a: Allocator, value: Value) ![]const documents.PathEdit {
    if (value != .array or value.array.items.len == 0) return error.InvalidPatch;
    if (value.array.items.len > 8) return error.LimitExceeded;
    const encoded = try std.json.Stringify.valueAlloc(a, value, .{});
    defer a.free(encoded);
    if (encoded.len > 8192) return error.LimitExceeded;
    const edits = try a.alloc(documents.PathEdit, value.array.items.len);
    for (value.array.items, edits) |item, *edit| {
        const object = try asObject(item);
        try only(object, &.{ "operation", "path", "value" });
        const operation = try string(object, "operation");
        const raw_path = object.get("path") orelse return error.InvalidPath;
        if (raw_path != .array or raw_path.array.items.len == 0) return error.InvalidPath;
        if (raw_path.array.items.len > 8) return error.LimitExceeded;
        const path = try strings(a, raw_path, 8);
        if (same(operation, "set")) {
            edit.* = .{ .set = .{ .path = path, .value = object.get("value") orelse return error.InvalidPatch } };
        } else if (same(operation, "unset")) {
            if (object.contains("value")) return error.InvalidPatch;
            edit.* = .{ .unset = path };
        } else return error.InvalidPatch;
    }
    return edits;
}

const FeedSchema = struct { definition: schema.Definition, digest: [32]u8, bytes: usize };
fn feedSchema(a: Allocator, source: read_view.Source, collection: []const u8, reservation: ?read_view.BufferReservation) !FeedSchema {
    const key = try catalog.key(a, collection);
    if (reservation) |owner| try owner.reserve(owner.context, read_view.value_capacity);
    defer if (reservation) |owner| owner.release(owner.context, read_view.value_capacity);
    var buffer: [read_view.value_capacity]u8 = undefined;
    const raw = (try source.getInto(key, &buffer, null) orelse return error.FeedResnapshotRequired).value;
    if (raw.len > 65536) return error.LimitExceeded;
    if (reservation) |owner| try owner.reserve(owner.context, read_view.value_capacity);
    defer if (reservation) |owner| owner.release(owner.context, read_view.value_capacity);
    const definition = try catalog.loadSource(a, source, collection, null);
    const canonical = try catalog.encode(a, definition);
    if (canonical.len > 65536) return error.LimitExceeded;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(canonical, &digest, .{});
    return .{ .definition = definition, .digest = digest, .bytes = raw.len };
}
fn feedDocument(a: Allocator, source: read_view.Source, key: []const u8, raw: []const u8, collection: []const u8, definition: schema.Definition, decoded_bytes: *usize) !Value {
    if (raw.len > 65536 - decoded_bytes.*) return error.LimitExceeded;
    decoded_bytes.* += raw.len;
    try source.checkJson(a, raw);
    const decoded = try document.decode(a, raw);
    if (!same(decoded.header.collection, collection) or !same(decoded.header.schema_id, definition.id) or decoded.header.schema_version == 0 or decoded.header.schema_version > definition.version) return error.FeedResnapshotRequired;
    const canonical = try document.key(a, decoded.header.collection, decoded.header.id);
    if (!same(canonical, key)) return error.FeedResnapshotRequired;
    if (!decoded.header.deleted) try schema.validate(definition, decoded.body);
    return wireDocument(a, decoded);
}
fn feedResponse(a: Allocator, request_id: []const u8, result: Value, binding: collection_feed.Binding, head: u64, sequence: u64, schema_version: u64, native_output: bool) ![]u8 {
    if (native_output) try checkNativeResponseValue(result, 20);
    const bytes = try std.json.Stringify.valueAlloc(a, .{ .protocol = contracts.protocol, .request_id = request_id, .ok = true, .result = result, .delivery_authority_epoch = try dec(a, binding.authority_head), .view = .{ .store_id = try hex(a, &binding.store_id), .branch_id = try dec(a, binding.branch_id), .snapshot = try dec(a, head), .schema_version = try dec(a, schema_version), .metric_version = "0", .authority_epoch = try dec(a, binding.authority_head), .coverage_position = try dec(a, sequence) } }, .{});
    if (bytes.len > 65536) return error.ResponseTooLarge;
    return bytes;
}
fn feedError(err: anyerror) anyerror {
    return switch (err) {
        error.HistoryByteLimit => error.LimitExceeded,
        error.ReceiptExpired => error.FeedResnapshotRequired,
        error.UnknownBranch, error.BranchDeleted, error.SchemaNotFound, error.InvalidDefinition, error.InvalidDocument, error.InvalidCatalog, error.TypeMismatch, error.NullNotAllowed, error.MissingRequired, error.UnknownField, error.LengthOutOfRange, error.RangeOutOfRange, error.MissingBody, error.ReservedNamespace, error.UnsupportedCriticalSemantics, error.InvalidUtf8, error.SyntaxError, error.UnexpectedToken, error.InvalidJson, error.InvalidHeader, error.InvalidKind, error.NonZeroReserved, error.Incomplete, error.TrailingBytes, error.UnsupportedCatalogFormat, error.UnsupportedVersion, error.InvalidNumber, error.DocumentIdentityMismatch, error.AuthorizationEpochMismatch, error.CatalogVersionMismatch, error.FeedHistoryGone, error.FeedCursorAhead, error.UnsupportedFeedVersion, error.InvalidFeedCoverage, error.InvalidFeedCursor, error.FeedBindingMismatch, error.FeedAuthorityChanged, error.FeedCatalogChanged, error.FeedCursorExpired, error.InvalidIdentifier => error.FeedResnapshotRequired,
        else => err,
    };
}

fn wireDocument(a: Allocator, decoded: document.Decoded) !Value {
    var value = decoded.value;
    try value.object.put(a, "revision", .{ .string = try dec(a, decoded.header.revision) });
    try value.object.put(a, "schema_version", .{ .string = try dec(a, decoded.header.schema_version) });
    return value;
}

fn decodePlan(a: Allocator, branch: u64, args: std.json.ObjectMap) !query.Plan {
    var plan: query.Plan = .{ .branch_id = branch, .collection = try string(args, "collection"), .limit = if (args.get("limit")) |v| std.math.cast(usize, try wire.parseDecimal(try asString(v))) orelse return error.LimitExceeded else 200 };
    if (args.get("aggregate")) |value| {
        if (args.contains("limit") or args.contains("sort") or args.contains("projection")) return error.InvalidRequest;
        const aggregate = try asObject(value);
        const operator = try string(aggregate, "operator");
        if (same(operator, "count")) {
            try only(aggregate, &.{"operator"});
            plan.aggregate = .count;
        } else if (same(operator, "sum")) {
            try only(aggregate, &.{ "operator", "field", "path" });
            if (aggregate.contains("field") == aggregate.contains("path")) return error.InvalidRequest;
            plan.aggregate = .sum;
            if (aggregate.get("field")) |field| plan.aggregate_field = try asString(field);
            if (aggregate.get("path")) |path| {
                if (path != .array or path.array.items.len == 0) return error.InvalidPath;
                if (path.array.items.len > 8) return error.LimitExceeded;
                plan.aggregate_path = try strings(a, path, 8);
            }
        } else if (same(operator, "group_count")) {
            try only(aggregate, &.{ "operator", "field" });
            plan.aggregate = .group_count;
            plan.group_field = try string(aggregate, "field");
        } else return error.InvalidRequest;
        plan.limit = 0;
    }
    if (args.get("predicates")) |v| {
        if (v != .array or v.array.items.len > 32) return error.InvalidRequest;
        const predicates = try a.alloc(query.Predicate, v.array.items.len);
        for (v.array.items, predicates) |item, *predicate| {
            const object = try asObject(item);
            const op = try string(object, "operator");
            if (same(op, "in")) {
                try only(object, &.{ "operator", "field", "values" });
                const values = object.get("values") orelse return error.InvalidRequest;
                if (values != .array) return error.InvalidRequest;
                if (values.array.items.len > 16) return error.LimitExceeded;
                predicate.* = .{ .in = .{ .field = try string(object, "field"), .values = values.array.items } };
                continue;
            }
            try only(object, &.{ "operator", "field", "path", "value" });
            if (object.get("path")) |path_value| {
                if (object.contains("field")) return error.InvalidPath;
                const path = try strings(a, path_value, 8);
                if (same(op, "exists")) {
                    if (object.contains("value")) return error.InvalidPath;
                    predicate.* = .{ .exists_path = path };
                } else predicate.* = .{ .compare_path = .{
                    .operator = std.meta.stringToEnum(query.Comparison, op) orelse return error.InvalidRequest,
                    .path = path,
                    .value = object.get("value") orelse return error.InvalidRequest,
                } };
            } else {
                const field = try string(object, "field");
                predicate.* = if (same(op, "exists")) .{ .exists = field } else .{ .compare = .{ .operator = std.meta.stringToEnum(query.Comparison, op) orelse return error.InvalidRequest, .field = field, .value = object.get("value") orelse return error.InvalidRequest } };
            }
        }
        plan.predicates = predicates;
    }
    if (args.get("projection")) |v| plan.projection = try strings(a, v, 64);
    if (args.get("sort")) |v| {
        const object = try asObject(v);
        try only(object, &.{ "field", "descending" });
        const descending = object.get("descending") orelse Value{ .bool = false };
        if (descending != .bool) return error.InvalidRequest;
        plan.sort = .{ .field = try string(object, "field"), .descending = descending.bool };
    }
    query.validate(plan, .{}) catch |err| {
        if (query.hasMembership(plan) and err == error.UnsupportedNumber) return error.InvalidRequest;
        return err;
    };
    return plan;
}

fn budget(raw: ?*anyopaque) !void {
    const context: *transport.RequestContext = @ptrCast(@alignCast(raw.?));
    try context.check();
}
fn asObject(v: Value) !std.json.ObjectMap {
    return if (v == .object) v.object else error.InvalidRequest;
}
fn asString(v: Value) ![]const u8 {
    return if (v == .string) v.string else error.InvalidRequest;
}
fn string(o: std.json.ObjectMap, key: []const u8) ![]const u8 {
    return asString(o.get(key) orelse return error.InvalidRequest);
}
fn decimal(o: std.json.ObjectMap, key: []const u8) !u64 {
    return wire.parseDecimal(try string(o, key));
}
fn dec(a: Allocator, n: u64) ![]u8 {
    return std.fmt.allocPrint(a, "{d}", .{n});
}
fn hex(a: Allocator, bytes: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{x}", .{bytes});
}
/// Exactly one `"request_id":"<32 lowercase hex>"` member, or null. A
/// heuristic for echoing identity in pre-parse refusals, never for execution.
fn peekRequestId(body: []const u8) ?[]const u8 {
    const needle = "\"request_id\"";
    const at = std.mem.indexOf(u8, body, needle) orelse return null;
    if (std.mem.indexOfPos(u8, body, at + needle.len, needle) != null) return null;
    var index = at + needle.len;
    while (index < body.len and (body[index] == ' ' or body[index] == ':')) index += 1;
    if (index + 34 > body.len or body[index] != '"' or body[index + 33] != '"') return null;
    const value = body[index + 1 .. index + 33];
    for (value) |c| if (!std.ascii.isDigit(c) and (c < 'a' or c > 'f')) return null;
    return value;
}

fn isDiscoveryQuery(operation: []const u8) bool {
    return same(operation, "catalog") or same(operation, "context") or same(operation, "expand");
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn hexId(text: []const u8) ![16]u8 {
    return wire.parseRequestId(text);
}
fn only(o: std.json.ObjectMap, names: []const []const u8) !void {
    for (o.keys()) |key| {
        var found = false;
        for (names) |name| {
            if (same(key, name)) {
                found = true;
                break;
            }
        }
        if (!found) return error.InvalidRequest;
    }
}
fn strings(a: Allocator, v: Value, maximum: usize) ![]const []const u8 {
    if (v != .array or v.array.items.len > maximum) return error.InvalidRequest;
    const result = try a.alloc([]const u8, v.array.items.len);
    for (v.array.items, result) |item, *text| text.* = try asString(item);
    return result;
}

/// Typed, length-delimited digest. Session refresh does not change the logical
/// operation. Object key order and JSON whitespace have no effect; arrays do.
pub const logicalHash = @import("../product/request_hash.zig").logicalHash;

const InventoryDetail = struct { codec: []const u8, code: []const u8 };
fn inventoryDetail(err: anyerror) ?InventoryDetail {
    const code: []const u8 = switch (err) {
        error.InventoryLimit => "inventory_limit",
        error.StaleInventory => "stale_inventory",
        error.InvalidInventoryStream => "invalid_inventory_stream",
        error.InventoryBudgetExhausted => "inventory_budget_exhausted",
        else => return null,
    };
    return .{ .codec = public_inventory.codec, .code = code };
}
fn errorCode(err: anyerror) []const u8 {
    return switch (err) {
        error.Busy, error.BackupBusy, error.QueueFull, error.QueueShed, error.Closed => "busy",
        error.Capacity => "capacity",
        error.ReceiptExpired => "receipt_expired_unknown_outcome",
        error.FutureEpoch => "future_receipt_epoch",
        error.SealedEpoch => "sealed_receipt_epoch",
        error.WrongEpoch => "wrong_receipt_epoch",
        error.ReceiptCapacity, error.ReceiptLimit => "receipt_capacity",
        error.EpochExhausted => "receipt_epoch_exhausted",
        error.PinsBusy => "receipt_pins_busy",
        error.WrongStore => "wrong_store",
        error.BackupPublicationUnknown => "backup_publication_unknown",
        error.BackupBindingUnbound => "backup_binding_unbound",
        error.BackupBindingInvalid => "backup_binding_invalid",
        error.CheckpointDependentBackupUnsupported => "checkpoint_dependent_backup_unsupported",
        error.BackupLimitExceeded, error.BackupQuotaExceeded => "limit_exceeded",
        error.WorkDisabled, error.Revoked, error.Expired, error.NotYetValid, error.GrantUnavailable, error.ProposalUnauthorized, error.ProposalsDisabled, error.WalletDisabled, error.IntentDisabled, error.Forbidden, error.ForbiddenBranch => "forbidden",
        error.StaleSession => "stale_session",
        error.StaleHead => "stale_head",
        error.StaleRevision => "stale_revision",
        error.DeletedEvent => "deleted_event",
        error.InvalidRevision => "invalid_request",
        error.RevisionLimit => "limit_exceeded",
        error.StalePlan => "stale_plan",
        error.UnsupportedMerge => "unsupported_merge",
        error.InvalidResolution => "invalid_resolution",
        error.UnresolvedConflict => "unresolved_conflict",
        error.WorkQuarantined, error.Quarantined, error.ProposalQuarantined, error.WalletQuarantined => "reconciliation_required",
        error.InsufficientAvailableCredit, error.InsufficientBalance, error.InsufficientHeldCredit => "insufficient_credit",
        error.NoChanges => "no_changes",
        error.ClaimConflict, error.IdempotencyConflict => "idempotency_conflict",
        error.GrantAlreadyUsed, error.WorkAlreadyEnabled, error.ClockRegression, error.ClockRollback, error.StaleAuthority, error.UncertainRetryForbidden, error.EffectAlreadyConfirmed, error.NoReservationRemaining, error.IntentUnavailable, error.ProposalsAlreadyEnabled, error.ProposalUnavailable, error.WalletAlreadyEnabled, error.MandateUnavailable, error.IntentAlreadyEnabled, error.CompassRetired, error.PriorityRetired, error.RetirementIsFinal, error.SourceAlreadyBound, error.MetricAlreadyDefined, error.RevisionConflict, error.HeadConflict, error.RecordExists, error.SchemaExists, error.CollectionNotEmpty, error.BranchExists, error.RelationExists, error.IncidentEdges => "conflict",
        error.UnknownGrant, error.UnknownAttempt, error.UnknownJob, error.UnknownChunk, error.UnknownEntitlement, error.UnknownPriority, error.NotFound, error.UnknownBranch, error.BranchDeleted, error.MissingRecord, error.SchemaNotFound, error.EndpointMissing, error.EndpointDeleted => "not_found",
        error.SchemaIdMismatch, error.SchemaVersionDowngrade, error.SchemaVersionNotSequential, error.SchemaFieldRemoved, error.SchemaFieldModified, error.SchemaRequiredFieldAdded, error.SchemaNoExpansion => "schema_violation",
        error.UniqueViolation => "unique_violation",
        error.IndexNotReady => "index_not_ready",
        error.MixedIndexCollection => "invalid_request",
        error.DeadlineExceeded => "deadline_exceeded",
        error.AttemptExpired, error.ExpiredAttempt, error.LeaseExpired => "lease_expired",
        error.UnknownLease => "not_found",
        error.LeaseLimit => "lease_limit",
        error.OutputLimit, error.ValidationLimitExceeded, error.GrantLimit, error.JobLimit, error.WorkLimit, error.ContributionLimit, error.ResourceLimit, error.InputLimit, error.BodyTooLarge, error.ProposalLimit, error.IntentLimit, error.PostingLimit, error.IntentRecordLimit, error.RevisionOverflow, error.MergeLimit, error.HistoryFrameLimit, error.ScanLimit, error.DecodedByteLimit, error.SourceLimit, error.MetricLimit, error.EventLimit, error.LimitExceeded, error.ResponseTooLarge, error.DocumentTooLarge, error.SchemaTooLarge, error.MutationLimit, error.MessageTooLong, error.TooDeep, error.TooManyFields, error.TooManyValues, error.KeyTooLarge, error.ValueTooLarge, error.RequestTooLarge, error.RecordLimit, error.BranchLimit, error.LogLimitExceeded => "limit_exceeded",
        error.InvalidWorkRecord, error.InvalidContributionRecord, error.InvalidProposalRecord, error.InvalidWalletRecord, error.InvalidEventRecord, error.InvalidRelationRecord, error.InvalidCatalog, error.InvalidIntakeResult, error.DocumentIdentityMismatch, error.SchemaVersionMismatch, error.DocumentSchemaMismatch, error.RecoveryRequired => "corrupt_store",
        error.AppendOutcomeUnknown, error.PublicationOutcomeUnknown => "outcome_unknown",
        error.UnsupportedLegacyData => "unsupported_legacy_data",
        error.UnsupportedWorkFormat, error.UnsupportedProposalFormat, error.UnsupportedWalletFormat, error.UnsupportedConsentFormat, error.UnsupportedIntentFormat, error.UnsupportedEventFormat, error.UnsupportedCatalogFormat => "unsupported_format",
        error.InventoryLimit, error.InventoryBudgetExhausted => "limit_exceeded",
        error.StaleInventory, error.FeedResnapshotRequired => "stale_cursor",
        error.InvalidInventoryStream => "invalid_request",
        error.UnsupportedOperation, error.UnsupportedNativeOperation, error.UnsupportedSqlSemantics, error.UnsupportedPathSemantics, error.UnsupportedEqualityQuery => "unsupported_operation",
        error.UnsupportedSqlVersion => "unsupported_format",
        error.InvalidSql, error.InvalidPath => "invalid_request",
        error.UnsupportedCriticalSemantics => "unsupported_critical_semantics",
        error.DuplicateSelector, error.InvalidProposal, error.InvalidAmount, error.InvalidCapture, error.InvalidRelease, error.InvalidConsentRecord, error.InvalidIntentRecord, error.InvalidPriority, error.InvalidSources, error.InvalidBounds, error.InvalidEvents, error.InvalidSource, error.InvalidMetric, error.InvalidEvent, error.InvalidWindow, error.UnknownSource, error.UnknownMetric, error.InvalidRelation, error.InvalidRequest, error.InvalidIdentifier, error.InvalidRequestId, error.InvalidDecimal, error.InvalidProtocol, error.InvalidDefinition, error.UnsupportedVersion, error.MissingExpectedRevision, error.InvalidPatch, error.TypeMismatch, error.NullNotAllowed, error.MissingRequired, error.UnknownField, error.LengthOutOfRange, error.RangeOutOfRange, error.ReservedNamespace, error.InvalidDocument, error.MissingBody, error.InvalidPlan, error.InvalidBranch, error.DuplicateField, error.SyntaxError, error.UnexpectedToken, error.InvalidNumber, error.Overflow, error.InvalidCharacter, error.InvalidJson, error.InvalidUtf8, error.InvalidLimits, error.Incomplete, error.UnknownFieldName, error.MissingField, error.ValueTooLong, error.InvalidEnumTag => "invalid_request",
        // Canopy vector refusals (vector_ops.zig); the typed name travels as `error.vector`.
        error.ClassUnsupported => "unsupported_operation",
        error.DimsNotServed, error.RowLimit, error.PutTooLarge, error.KTooLarge => "limit_exceeded",
        error.IndexMissing => "not_found",
        error.DefinitionExists => "conflict",
        error.InvalidVector, error.ZeroNorm, error.UnsortedPartitions, error.DimensionMismatch, error.NonFinite, error.InvalidId, error.EmptyPut, error.DuplicateId => "invalid_request",
        error.Corrupt, error.SpaceMismatch, error.DefinitionMismatch => "corrupt_store",
        else => "storage_unavailable",
    };
}

test "dispatch refuses protocol 1 without a write and admits protocol 2 with the same identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", .{
        .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
    });
    defer db.close();
    try profile.bootstrap(&db);
    var app: Application = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    const before = try db.status();
    const request_id = "0123456789abcdef0123456789abcdef";

    for ([_][]const u8{ "rural.prototype/1", "rural.prototype/2" }, 0..) |protocol, index| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const body = try std.fmt.allocPrint(
            a,
            "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"expected_head\":\"0\",\"operation\":\"define_schema\",\"arguments\":{{\"collection\":\"notes\",\"schema\":{{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}}]}}}}}}",
            .{ protocol, std.fmt.bytesToHex(before.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), before.receipt_epoch, request_id },
        );
        const response = try Application.dispatch(&app, .{
            .allocator = a,
            .io = std.testing.io,
            .body = body,
            .route = .command,
            .principal_id = "owner",
            .can_write = true,
            .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        });
        const reply = try std.json.parseFromSliceLeaky(Value, a, response.body, .{});
        try std.testing.expectEqualStrings(request_id, reply.object.get("request_id").?.string);
        try std.testing.expectEqualStrings("rural.prototype/2", reply.object.get("protocol").?.string);
        const after = try db.status();
        if (index == 0) {
            try std.testing.expect(!reply.object.get("ok").?.bool);
            try std.testing.expectEqual(before.sequence, after.sequence);
            try std.testing.expectEqual(before.receipts, after.receipts);
            try std.testing.expectEqualStrings("invalid_request", reply.object.get("error").?.object.get("code").?.string);
        } else {
            try std.testing.expect(reply.object.get("ok").?.bool);
            try std.testing.expectEqual(before.sequence + 1, after.sequence);
            try std.testing.expectEqualStrings(try dec(a, after.sequence), reply.object.get("receipt").?.object.get("durable_position").?.string);
            try std.testing.expect(!reply.object.get("result").?.object.get("replayed").?.bool);
        }
    }
}

/// Domain candidate failures are request/state refusals, not storage outages.
/// Normalize only contributed-work calls so older operation families keep their
/// existing error contract. Codec corruption and allocation failures pass through.
fn workError(err: anyerror) anyerror {
    return switch (err) {
        error.InvalidGrant, error.InvalidPurpose, error.InvalidId, error.InvalidInput, error.InvalidBinding, error.BindingMismatch, error.InvalidAttempt, error.InvalidQuote, error.InvalidDeadline, error.InputMismatch, error.ResultMismatch, error.WrongResult => error.InvalidRequest,
        error.DuplicateId, error.InvalidState, error.Conflict => error.RevisionConflict,
        error.GenerationOverflow => error.RevisionOverflow,
        else => err,
    };
}

// Decode first, then reconstruct the model-owned address; prefix checks alone
// would admit private records or aliases of escaped ordinary document keys.
fn graphEndpoint(a: Allocator, snapshot: *const state.Snapshot, endpoint_key: []const u8) !void {
    if (!std.mem.startsWith(u8, endpoint_key, document.namespace)) return error.InvalidRelation;
    const bytes = snapshot.get(endpoint_key) orelse return error.EndpointMissing;
    const decoded = try document.decode(a, bytes);
    const canonical = try document.key(a, decoded.header.collection, decoded.header.id);
    if (!same(canonical, endpoint_key)) return error.DocumentIdentityMismatch;
    if (decoded.header.deleted) return error.EndpointDeleted;
}

fn valueOf(a: Allocator, value: anytype) !Value {
    return std.json.parseFromSliceLeaky(Value, a, try std.json.Stringify.valueAlloc(a, value, .{}), .{ .parse_numbers = false });
}
fn u32decimal(o: std.json.ObjectMap, key: []const u8) !u32 {
    return std.math.cast(u32, try decimal(o, key)) orelse error.InvalidDecimal;
}
fn signed(o: std.json.ObjectMap, key: []const u8) !i64 {
    return wire.parseSignedInteger(try string(o, key));
}

fn metricArguments(o: std.json.ObjectMap) !sky_metrics.Definition {
    const aggregation = std.meta.stringToEnum(sky_metrics.Aggregation, try string(o, "aggregation")) orelse return error.InvalidMetric;
    const unit: ?sky_metrics.Unit = if (o.get("unit")) |value| blk: {
        const fields = try asObject(value);
        try only(fields, &.{ "asset", "scale" });
        break :blk .{ .asset = try string(fields, "asset"), .scale = std.math.cast(u8, try decimal(fields, "scale")) orelse return error.InvalidDecimal };
    } else null;
    return .{ .id = try string(o, "id"), .version = try u32decimal(o, "version"), .source_metric = try string(o, "source_metric"), .aggregation = aggregation, .unit = unit };
}

fn mergeResolutions(a: Allocator, value: Value) ![]document_merge.Resolution {
    if (value != .array or value.array.items.len > 128) return error.InvalidResolution;
    const result = try a.alloc(document_merge.Resolution, value.array.items.len);
    for (value.array.items, result) |v, *r| {
        if (v != .object or v.object.count() != 2) return error.InvalidResolution;
        const id = v.object.get("id") orelse return error.InvalidResolution;
        const choice = v.object.get("choice") orelse return error.InvalidResolution;
        if (id != .string or choice != .string) return error.InvalidResolution;
        r.* = .{ .id = id.string, .choice = std.meta.stringToEnum(@FieldType(document_merge.Resolution, "choice"), choice.string) orelse return error.InvalidResolution };
    }
    return result;
}

fn branchCommand(branch: u64, head: u64, operation: []const u8, arguments: std.json.ObjectMap) !state.Command {
    if (same(operation, "fork")) {
        try only(arguments, &.{"target_branch_id"});
        const target = try decimal(arguments, "target_branch_id");
        if (target < contracts.first_user_branch) return error.Forbidden;
        return .{ .fork = .{ .source_branch_id = branch, .target_branch_id = target, .expected_source_head = head } };
    }
    try only(arguments, &.{});
    if (branch < contracts.first_user_branch) return error.Forbidden;
    return .{ .drop = .{ .branch_id = branch, .expected_head = head } };
}

comptime {
    if (@sizeOf(Application) > engine_database.native_service_owner_bytes)
        @compileError("Application exceeds the mandatory native service owner reservation");
}
