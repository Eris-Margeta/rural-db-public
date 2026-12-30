//! Durable branch owner. Writer admission spans prepare, sync and publication;
//! readers acquire retained snapshots under a separate publication mutex.
//! Authentication, record schemas and query semantics belong above this layer.

const std = @import("std");
const native = @import("../storage/native_backend.zig");
const state = @import("state.zig");
const journal_module = @import("../storage/journal.zig");
const journal_segments = @import("../storage/journal_segments.zig");
const store_limits = @import("../storage/store_limits.zig");
const checkpoint = @import("../storage/checkpoint.zig");
const faultio = @import("../storage/grove_fault_io.zig");
const checkpoint_image = @import("checkpoint_image.zig");
const intent = @import("intent_codec.zig");
pub const commit_group = @import("commit_group.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

// Process-local invalidation identity, never stored or used for authorization.
// Exhaustion refuses new opens rather than reusing an earlier cache identity.
var open_sequence: std.atomic.Value(u64) = .init(0);
fn nextOpenId(counter: *std.atomic.Value(u64)) error{OpenIdentityExhausted}!u64 {
    var previous = counter.load(.monotonic);
    while (true) {
        const next = std.math.add(u64, previous, 1) catch return error.OpenIdentityExhausted;
        previous = counter.cmpxchgWeak(previous, next, .monotonic, .monotonic) orelse return next;
    }
}

/// Owned immutable journal image returned by captureLog/captureLogBounded.
pub const CapturedLog = journal_module.Replay;

pub const SnapshotLogRequest = struct {
    branch_id: state.BranchId,
    context: state.Context,
    max_log_bytes: u64,
    after_sequence: ?u64 = null,
};

/// Move-only root and bounded replay from one writer admission. The database
/// allocator outlives this owner, including after close. No future history is
/// pinned: continuations must recheck identity and coverage on a later capture.
pub const CapturedSnapshotLog = struct {
    snapshot: state.Snapshot,
    replay: CapturedLog,
    store_id: journal_module.StoreId,
    open_id: u64,
    context: state.Context,
    sequence: u64,
    floor: u64,
    receipt_sequence_floor: u64,

    pub fn deinit(self: *CapturedSnapshotLog) void {
        self.replay.deinit();
        self.snapshot.deinit();
        self.* = undefined;
    }
};

/// Move-only feed view and canonical whole transaction iterator. Every payload
/// borrows iterator ownership until next/deinit; no capture grants write authority.
pub const FeedCapture = struct {
    owner: union(enum) { wal: CapturedSnapshotLog, paged: native.NativeBackend.CapturedHistory },
    store_id: [16]u8,
    open_id: u64,
    context: state.Context,
    sequence: u64,
    floor: u64,
    head: u64,
    start_sequence: u64,
    buffers: ?@import("read_view.zig").BufferReservation = null,
    pub const Frame = struct { sequence: u64, kind: enum { transaction, other }, payload: []const u8 };
    pub fn source(self: *FeedCapture) @import("read_view.zig").Source {
        return switch (self.owner) {
            .wal => |*owned| .{ .ram = &owned.snapshot },
            .paged => |*owned| .{ .disk = &owned.view },
        };
    }
    pub fn reservation(self: *const FeedCapture) ?@import("read_view.zig").BufferReservation {
        return self.buffers;
    }
    pub fn next(self: *FeedCapture) !?Frame {
        switch (self.owner) {
            .wal => |*owned| while (try owned.replay.next()) |frame| {
                if (frame.sequence <= self.floor) continue;
                return .{ .sequence = frame.sequence, .kind = if (frame.kind == .transaction) .transaction else .other, .payload = frame.payload };
            },
            .paged => |*owned| if (try owned.reader.next()) |frame| return .{ .sequence = frame.sequence, .kind = .transaction, .payload = frame.payload },
        }
        return null;
    }
    pub fn deinit(self: *FeedCapture) void {
        switch (self.owner) {
            .wal => |*owned| owned.deinit(),
            .paged => |*owned| owned.deinit(),
        }
        self.* = undefined;
    }
};

/// Move-only frozen state and its exact clean journal boundary. `engine` is a
/// read-only view: it holds no writer, so the live database commits without
/// limit while a capture is held. Retained map nodes and tables still use the
/// database's backing allocator; that allocator must outlive this owner even
/// after Database.close. Export and encoding run without locks, on any thread.
/// This is an internal capture, not a published or authenticated checkpoint.
pub const CapturedCheckpoint = struct {
    engine: state.Frozen,
    io: Io,
    segment_file: Io.File,
    segment: u32,
    store_id: journal_module.StoreId,
    sequence: u64,
    journal_offset: u64,

    pub fn deinit(self: *CapturedCheckpoint) void {
        self.engine.deinit();
        self.segment_file.close(self.io);
        self.* = undefined;
    }
};

/// Move-only pair of independently retained roots from one publication.
/// The database's backing allocator must outlive both roots, even after close.
pub const SnapshotPair = struct {
    first: state.Snapshot,
    second: state.Snapshot,

    pub fn deinit(self: *SnapshotPair) void {
        self.second.deinit();
        self.first.deinit();
        self.* = undefined;
    }
};

pub const min_max_receipts = store_limits.min_max_receipts;
pub const CheckpointFaultPoint = faultio.Point;
pub const CheckpointFaultAction = faultio.Action;

pub const Options = struct {
    journal: journal_module.Options,
    state: state.Limits = .{},
    /// CP-TEMP-CLEANUP stale `.rural-cp-*` temporary removal at the end of open.
    /// OFF by default (default-off destructive behaviour;
    /// design note CP-TEMP-CLEANUP). DESTRUCTIVE when enabled: deletes provably stale
    /// checkpoint temporaries older than the 1h grace and logs each deletion.
    /// Read-only opens must leave it false; openNative (paged) never runs it.
    checkpoint_temp_cleanup_on_open: bool = false,
};

pub const Status = struct {
    receipt_epoch: u64,
    receipt_floor: u64,
    receipt_sequence_floor: u64,
    store_id: [16]u8,
    open_id: u64,
    sequence: u64,
    context: state.Context,
    branch_slots: usize,
    receipts: usize,
    recovery_required: bool,
};

/// Expected published head for one side of a history capture.
pub const ExpectedBranch = struct { id: state.BranchId, head: u64 };

pub const BranchHistoryRequest = struct {
    context: state.Context,
    source: ExpectedBranch,
    target: ExpectedBranch,
    max_branches: usize,
    max_log_bytes: u64,
    /// Optional. Pure, bounded, nonallocating, and nonblocking. No IO, no
    /// Database reentry, and no retaining `infos`. Errors propagate
    /// synchronously and do not fence the database.
    validate_inventory: ?*const fn ([]const state.BranchInfo, state.BranchId, state.BranchId) anyerror!void = null,
};

/// Move-only roots, id-sorted inventory, and bounded journal image from one
/// writer admission. The database allocator outlives both roots and the replay
/// bytes; `inventory_allocator` outlives `infos`. Equal ids still own two roots.
pub const CapturedBranchHistory = struct {
    source: state.Snapshot,
    target: state.Snapshot,
    infos: []state.BranchInfo,
    inventory_allocator: Allocator,
    replay: CapturedLog,
    store_id: [16]u8,
    sequence: u64,

    pub fn deinit(self: *CapturedBranchHistory) void {
        self.replay.deinit();
        self.inventory_allocator.free(self.infos);
        self.target.deinit();
        self.source.deinit();
        self.* = undefined;
    }
};

/// Inline status plus two branch infos from one publication. No allocation.
pub const StatusWithBranches = struct {
    status: Status,
    first: state.BranchInfo,
    second: state.BranchInfo,
};

pub const PublicationCandidate = struct { context: *anyopaque, nonce: u64 };

pub const PublicationObserver = struct {
    context: *anyopaque,
    prepare: *const fn (*anyopaque, *const state.Engine, *const state.Engine, *const state.Request) anyerror!?PublicationCandidate,
    publish: *const fn (*anyopaque, ?PublicationCandidate) void,
    cancel: *const fn (*anyopaque, ?PublicationCandidate) void,
};

pub const CommitResult = struct {
    receipt: state.Receipt,
    replayed: bool,
    durability: enum { local_sync } = .local_sync,
};

/// Callback is synchronous, nonfallible, nonblocking, and allocation-free, and
/// cannot reenter Database. It runs with the writer mutex held and the
/// publication mutex free. Context is borrowed only until the call returns and
/// is never retained. Firing denotes a gate-state transition, not proof that
/// journal I/O began.
pub const BeforeAppendHook = struct {
    context: *anyopaque,
    run: *const fn (*anyopaque) void,
};

/// Bounded profile-local backup reservation, borrowed for one synchronous call.
/// The callback may durably persist its fixed intent binding, but must not call
/// Database, stream archive bytes, retain the context, or mutate database state.
pub const BackupReservation = struct {
    context: *anyopaque,
    reserve: *const fn (*anyopaque) anyerror!void,
};

/// Move-only after open and immovable while in use. Allocator/Io outlive this
/// owner and every retained snapshot. Allocator must support concurrent frees.
/// One native owner charges dynamic allocations and explicit scratch together.
/// This is requested-memory accounting, separate from process RSS and OS cache.
/// Conservative static service owner reservation, separate from allocations.
pub const native_service_owner_bytes: usize = 32 * 1024;
/// Candidate named-provider stack bound; matching compiled audit is required.
pub const native_stack_bytes: usize = 448 * 1024;
pub const NativeBudget = struct {
    parent: Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    cap: usize = 1024 * 1024,
    fixed: usize,
    dynamic: usize = 0,
    scratch: usize = 0,
    peak: usize = 0,
    allocation_calls: usize = 0,
    closing: bool = false,
    operations: std.atomic.Value(usize) = .init(0),
    owner_leases: usize = 0,
    // Charged for each concurrent admitted handler; one baseline remains fixed.
    stack_allowance: usize = native_stack_bytes,
    pub fn allocator(self: *NativeBudget) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = Allocator.noRemap, .free = free } };
    }
    fn room(self: *NativeBudget, bytes: usize) bool {
        return bytes <= self.cap -| (self.fixed + self.dynamic + self.scratch);
    }
    fn observe(self: *NativeBudget) void {
        self.peak = @max(self.peak, self.fixed + self.dynamic + self.scratch);
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *NativeBudget = @ptrCast(@alignCast(ctx));
        _ = self.operations.fetchAdd(1, .acq_rel);
        defer _ = self.operations.fetchSub(1, .acq_rel);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closing or !self.room(len)) return null;
        const bytes = self.parent.rawAlloc(len, alignment, ret) orelse return null;
        self.dynamic += len;
        self.allocation_calls +|= 1;
        self.observe();
        return bytes;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *NativeBudget = @ptrCast(@alignCast(ctx));
        _ = self.operations.fetchAdd(1, .acq_rel);
        defer _ = self.operations.fetchSub(1, .acq_rel);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const extra = len -| memory.len;
        if ((self.closing and extra != 0) or !self.room(extra) or !self.parent.rawResize(memory, alignment, len, ret)) return false;
        self.dynamic = self.dynamic - memory.len + len;
        self.observe();
        return true;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *NativeBudget = @ptrCast(@alignCast(ctx));
        _ = self.operations.fetchAdd(1, .acq_rel);
        defer _ = self.operations.fetchSub(1, .acq_rel);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.parent.rawFree(memory, alignment, ret);
        self.dynamic -= memory.len;
    }
    pub fn reserve(ctx: *anyopaque, bytes: usize) !void {
        const self: *NativeBudget = @ptrCast(@alignCast(ctx));
        _ = self.operations.fetchAdd(1, .acq_rel);
        defer _ = self.operations.fetchSub(1, .acq_rel);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closing) return error.Closed;
        if (!self.room(bytes)) return error.WorkingCapacity;
        self.scratch += bytes;
        self.observe();
    }
    pub fn enter(self: *NativeBudget) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closing) return error.Closed;
        if (self.owner_leases == 16) return error.WorkingCapacity;
        const additional = if (self.owner_leases == 0) @as(usize, 0) else self.stack_allowance;
        if (!self.room(additional)) return error.WorkingCapacity;
        self.scratch += additional;
        self.owner_leases += 1;
        self.observe();
    }
    pub fn leave(self: *NativeBudget) void {
        _ = self.operations.fetchAdd(1, .acq_rel);
        defer _ = self.operations.fetchSub(1, .acq_rel);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.owner_leases != 0);
        if (self.owner_leases > 1) self.scratch -= self.stack_allowance;
        self.owner_leases -= 1;
    }
    pub fn ownersDrained(self: *NativeBudget) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.owner_leases == 0;
    }
    pub fn beginClosing(self: *NativeBudget) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.closing = true;
    }
    pub fn drained(self: *NativeBudget) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.dynamic == 0 and self.scratch == 0 and self.owner_leases == 0 and self.operations.load(.acquire) == 0;
    }
    pub fn release(ctx: *anyopaque, bytes: usize) void {
        const self: *NativeBudget = @ptrCast(@alignCast(ctx));
        _ = self.operations.fetchAdd(1, .acq_rel);
        defer _ = self.operations.fetchSub(1, .acq_rel);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.scratch -= bytes;
    }
};

pub const NativeReadHandle = struct {
    branch: native.Branch,
    selected_root: @import("../storage/paged_store.zig").RootId,
    view: @import("../storage/paged_store.zig").NativeReadView,
    context: state.Context,
    allocator: Allocator,
    reservation: @import("read_view.zig").BufferReservation,
    pub fn deinit(self: *NativeReadHandle) void {
        self.view.deinit();
        self.* = undefined;
    }
};

pub const Database = struct {
    allocator: Allocator,
    io: Io,
    options: Options,
    backend: union(enum) { wal: struct { journal: journal_module.Journal, engine: state.Engine }, paged: *native.NativeBackend },
    store_id: [16]u8,
    open_id: u64,
    writer_mutex: Io.Mutex = .init,
    publication_mutex: Io.Mutex = .init,
    /// Serializes the whole publish path (capture through CURRENT install) so
    /// concurrent publishes cannot race generation assignment or CURRENT.
    checkpoint_mutex: Io.Mutex = .init,
    /// R-12 test-only seam for checkpoint publication syncs (zero size in release).
    checkpoint_fault: faultio.State = .{},
    // One bounded preparation buffer, reused only while writer_mutex is held.
    // It is allocated on the first healthy group and released exactly at close.
    group_scratch: ?[]u8 = null,
    recovery_required: bool = false,
    closed: bool = false,
    native_budget: ?*NativeBudget = null,
    native_owner_closed: bool = false,
    /// Outcome of the open-time stale-temporary pass (WAL only, default off).
    open_temp_cleanup: OpenTempCleanup = .{},
    /// Longest writer-gate hold, in nanoseconds, across log-capture admission,
    /// prefix freeze and checkpoint freeze since the caller last stored zero.
    /// The streaming copy of a frozen prefix and checkpoint header
    /// verification do not hold the gate. Atomic: a caller may reset it
    /// without the gate while another capture is recording.
    last_capture_hold_ns: std.atomic.Value(u64) = .init(0),
    /// Capture threads waiting for or holding the writer gate (ADR-004 D2).
    capture_pending: std.atomic.Value(u32) = .init(0),
    /// When a capture becomes pending, one more commit may still run (1) before
    /// later commits must yield. Cleared when consumed or when no capture waits.
    commit_bypass: std.atomic.Value(u8) = .init(0),
    /// Successful writer-gate admissions for commits; for fairness tests.
    writer_commit_count: std.atomic.Value(u64) = .init(0),
    /// `writer_commit_count` when the latest capture wait was signaled.
    last_capture_request_commits: std.atomic.Value(u64) = .init(0),
    /// `writer_commit_count` when the latest capture acquired the writer gate.
    last_capture_grant_commits: std.atomic.Value(u64) = .init(0),

    fn beginCaptureWait(self: *Database) void {
        self.last_capture_request_commits.store(self.writer_commit_count.load(.monotonic), .release);
        if (self.capture_pending.fetchAdd(1, .acq_rel) == 0) {
            self.commit_bypass.store(1, .release);
        }
    }

    fn endCaptureWait(self: *Database) void {
        const left = self.capture_pending.fetchSub(1, .acq_rel);
        std.debug.assert(left >= 1);
        if (left == 1) self.commit_bypass.store(0, .release);
    }

    /// Writer admission for commits: if a capture is pending, at most one more
    /// commit runs before the gate is yielded (ADR-004 D2).
    fn acquireWriterForCommit(self: *Database) !void {
        while (true) {
            try self.writer_mutex.lock(self.io);
            if (self.capture_pending.load(.acquire) == 0) {
                _ = self.writer_commit_count.fetchAdd(1, .monotonic);
                return;
            }
            if (self.commit_bypass.swap(0, .acq_rel) == 1) {
                _ = self.writer_commit_count.fetchAdd(1, .monotonic);
                return;
            }
            self.writer_mutex.unlock(self.io);
            std.Thread.yield() catch {};
        }
    }

    fn acquireWriterForCapture(self: *Database) !void {
        self.beginCaptureWait();
        errdefer self.endCaptureWait();
        try self.writer_mutex.lock(self.io);
        self.last_capture_grant_commits.store(self.writer_commit_count.load(.monotonic), .release);
    }

    fn endCaptureHold(self: *Database, started: Io.Clock.Timestamp) void {
        const ns: u64 = @intCast(@max(started.durationTo(Io.Clock.Timestamp.now(self.io, .awake)).raw.nanoseconds, 0));
        // Updated only under the writer gate, so load-then-store cannot lose a larger value.
        if (ns > self.last_capture_hold_ns.load(.monotonic)) self.last_capture_hold_ns.store(ns, .monotonic);
        self.writer_mutex.unlock(self.io);
    }

    fn endCaptureHoldAndWait(self: *Database, started: Io.Clock.Timestamp) void {
        self.endCaptureHold(started);
        self.endCaptureWait();
    }

    /// Explicit paged profile. The inactive WAL owner is never constructed.
    pub fn openNative(allocator: Allocator, io: Io, parent: Io.Dir, name: []const u8, selected: native.Options) !Database {
        const open_id = try nextOpenId(&open_sequence);
        const budget = try allocator.create(NativeBudget);
        errdefer allocator.destroy(budget);
        budget.* = .{ .parent = allocator, .io = io, .fixed = @sizeOf(Database) + @sizeOf(NativeBudget) + native_service_owner_bytes + native_stack_bytes };
        if (budget.fixed > budget.cap) return error.WorkingCapacity;
        budget.peak = budget.fixed;
        const working: @import("read_view.zig").BufferReservation = .{ .context = budget, .allocator = budget.allocator(), .reserve = NativeBudget.reserve, .release = NativeBudget.release };
        const owner = if (selected.catalog_profile != .nm1)
            try native.NativeBackend.openOwned(budget.allocator(), io, parent, name, selected, working)
        else
            try native.NativeBackend.open(budget.allocator(), io, parent, name, selected);
        return .{ .allocator = budget.allocator(), .io = io, .options = .{ .journal = .{ .max_payload = 80 * 1024, .max_log_bytes = 16 * 1024 * 1024 } }, .backend = .{ .paged = owner }, .native_budget = budget, .store_id = selected.incarnation, .open_id = open_id };
    }

    pub fn open(allocator: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !Database {
        const open_id = try nextOpenId(&open_sequence);
        var journal = try journal_module.Journal.open(allocator, io, parent, name, options.journal);
        errdefer journal.close();
        if (journal.recovery != .clean) return error.RecoveryRequired;
        var resolved = options;
        resolved.state.max_receipts = try resolveMaxReceipts(io, &journal, options.state.max_receipts);
        // Directory entries for a newly written limits file must be durable
        // before open returns, matching journal create.
        try syncStoreDirectory(io, journal.dir);
        const store_id = try journal.storeId();
        if (compacted(&journal) or journal.first_segment > 1) {
            const current = checkpoint.tryReadCurrent(allocator, io, journal.dir) catch return error.RecoveryRequired;
            if (current == null) return error.RecoveryRequired;
        }
        const limits = checkpointLimits(resolved);
        const has_current = blk: {
            const current = checkpoint.tryReadCurrent(allocator, io, journal.dir) catch return error.RecoveryRequired;
            break :blk current != null;
        };
        var engine = if (has_current)
            try openFromCheckpoint(allocator, io, &journal, store_id, resolved, limits)
        else
            try openFromFullJournal(allocator, &journal, resolved);
        errdefer engine.deinit();
        if (engine.lastSequence() != journal.lastSequence()) return error.ReplaySequenceMismatch;
        // Recovery is complete, the journal lock is held and the handle does not
        // exist yet, so no publish is in flight. Never fails the open.
        const temp_cleanup = tempCleanupOnOpen(io, journal.dir, resolved);
        return .{ .allocator = allocator, .io = io, .options = resolved, .backend = .{ .wal = .{ .journal = journal, .engine = engine } }, .store_id = store_id, .open_id = open_id, .open_temp_cleanup = temp_cleanup };
    }

    /// Result of the open-time stale-temporary pass (CP-TEMP-CLEANUP).
    pub const OpenTempCleanup = struct {
        ran: bool = false,
        disabled: bool = false,
        report: checkpoint.TempCleanupReport = .{},
        /// Recorded, never returned: cleanup never fails an open, and an
        /// anomaly deletes nothing in that pass.
        anomaly: ?anyerror = null,
    };

    fn tempCleanupOnOpen(io: Io, dir: Io.Dir, options: Options) OpenTempCleanup {
        if (!options.checkpoint_temp_cleanup_on_open) return .{ .disabled = true };
        const now = Io.Clock.real.now(io);
        const report = checkpoint.cleanupStaleTemps(io, dir, now, checkpoint.temp_cleanup_grace) catch |err|
            return .{ .ran = true, .anomaly = err };
        return .{ .ran = true, .report = report };
    }

    /// Publishes a generation under `CURRENT` in the store directory. Generation
    /// policy matches the checkpoint module: 1 when CURRENT is absent, else
    /// predecessor+1. Retires covered segments and keeps at most the previous generation
    /// files after CURRENT is durable. Serialized per Database. The nonce must
    /// be exclusive alphanumeric ≤32 bytes for temporary names.
    pub fn publishCheckpoint(self: *Database, nonce: []const u8) !checkpoint.Manifest {
        var intended: ?checkpoint.Current = null;
        return self.publishCheckpointReporting(nonce, &intended);
    }

    /// As publishCheckpoint; forwards checkpoint.publishReporting's exact
    /// intended CURRENT so an uncertain outcome can be fenced by identity.
    pub fn publishCheckpointReporting(self: *Database, nonce: []const u8, intended: *?checkpoint.Current) !checkpoint.Manifest {
        return self.publishCheckpointWithHook(nonce, intended, null);
    }

    fn publishCheckpointWithHook(self: *Database, nonce: []const u8, intended: *?checkpoint.Current, after_capture: ?*const fn (*Database) anyerror!void) !checkpoint.Manifest {
        intended.* = null;
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        // CURRENT must keep the exact compacted journal base identity on reopen.
        // Rolling that base requires recompaction; refuse before capture or effects.
        if (compacted(&self.backend.wal.journal)) return error.CompactedCheckpointPublicationUnsupported;
        try self.checkpoint_mutex.lock(self.io);
        defer self.checkpoint_mutex.unlock(self.io);
        var captured = try self.captureCheckpoint();
        defer captured.deinit();
        if (after_capture) |hook| try hook(self);
        var image = try captured.engine.exportCheckpoint(self.allocator, checkpoint_image.default_max_bytes);
        defer image.deinit();
        const limits = checkpointLimits(self.options);
        const prefix_sha256 = try checkpoint.hashFilePrefix(self.io, captured.segment_file, captured.journal_offset);
        const previous = try checkpoint.tryReadCurrent(self.allocator, self.io, self.backend.wal.journal.dir);
        const generation: u64 = if (previous) |current| blk: {
            if (!std.mem.eql(u8, &current.store_id, &captured.store_id)) return error.StoreMismatch;
            break :blk std.math.add(u64, current.generation, 1) catch return error.GenerationExhausted;
        } else 1;
        const identity: checkpoint.Identity = .{
            .segment = captured.segment,
            .store_id = captured.store_id,
            .generation = generation,
            .sequence = captured.sequence,
            .journal_offset = captured.journal_offset,
            .prefix_sha256 = prefix_sha256,
        };
        const encoded = try checkpoint.encodeImage(self.allocator, &image.image, identity, limits);
        defer self.allocator.free(encoded);
        const manifest = checkpoint.publishReportingFault(self.allocator, self.io, self.backend.wal.journal.dir, encoded, identity, nonce, limits, intended, faultio.link(&self.checkpoint_fault)) catch |err| switch (err) {
            // CURRENT is durable, only the old-generation unlinks may
            // not be. Retire covered segments as on success, then report it.
            error.CheckpointCleanupNotDurable => {
                self.retireCheckpointSegments(identity.segment) catch {};
                return err;
            },
            else => return err,
        };
        // Publication is durable even if retirement must be retried next time.
        self.retireCheckpointSegments(identity.segment) catch {};
        return manifest;
    }

    fn retireCheckpointSegments(self: *Database, boundary: u32) !void {
        try self.writer_mutex.lock(self.io);
        defer self.writer_mutex.unlock(self.io);
        const journal = &self.backend.wal.journal;
        if (journal.options.segment_bytes == null or boundary <= journal.first_segment) return;
        if (boundary > journal.segment) return error.UnknownSegment;
        journal.dir.createDir(self.io, "retired", .default_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        var retired = try journal.dir.openDir(self.io, "retired", .{});
        defer retired.close(self.io);
        const retired_descriptor = try retired.openFile(self.io, ".", .{ .allow_directory = true });
        defer retired_descriptor.close(self.io);
        const store_descriptor = try journal.dir.openFile(self.io, ".", .{ .allow_directory = true });
        defer store_descriptor.close(self.io);
        var k = journal.first_segment;
        while (k < boundary) : (k += 1) {
            var name_buf: [18]u8 = undefined;
            const name = try journal_segments.fileName(&name_buf, k);
            retired.access(self.io, name, .{}) catch |err| switch (err) {
                error.FileNotFound => {
                    try journal.dir.rename(name, retired, name, self.io);
                },
                else => return err,
            };
            try retired_descriptor.sync(self.io);
            try store_descriptor.sync(self.io);
        }
        journal.first_segment = boundary;
    }

    /// Latest published generation under CURRENT, if any. Corrupt CURRENT fails closed.
    pub const PublishedCheckpoint = struct {
        segment: u32 = 1,
        generation: u64,
        sequence: u64,
        journal_offset: u64,
    };

    pub const JournalPosition = struct {
        segment: u32,
        first_segment: u32,
        size: u64,
        header_size: usize,
    };

    pub fn journalPosition(self: *Database) !JournalPosition {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.writer_mutex.lock(self.io);
        defer self.writer_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        const journal = &self.backend.wal.journal;
        return .{
            .segment = journal.segment,
            .first_segment = journal.first_segment,
            .size = journal.size,
            .header_size = journal.header_size,
        };
    }

    pub fn publishedCheckpoint(self: *Database) !?PublishedCheckpoint {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        const current = try checkpoint.tryReadCurrent(self.allocator, self.io, self.backend.wal.journal.dir);
        const selected = current orelse return null;
        const limits = checkpointLimits(self.options);
        var loaded = try checkpoint.load(self.allocator, self.io, self.backend.wal.journal.dir, selected.store_id, limits);
        defer loaded.deinit();
        return .{
            .segment = loaded.manifest.identity.segment,
            .generation = loaded.manifest.identity.generation,
            .sequence = loaded.manifest.identity.sequence,
            .journal_offset = loaded.manifest.identity.journal_offset,
        };
    }

    /// Caller must first stop/join all requests. Independent snapshots may live
    /// longer if their allocator remains alive. This method is not a stop signal.
    /// Trusted shutdown requires handlers and retained read owners drained.
    pub fn close(self: *Database) void {
        self.closeChecked() catch @panic("database close requires drained owners");
    }
    pub fn closeChecked(self: *Database) !void {
        if (self.backend == .paged) {
            self.publication_mutex.lockUncancelable(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (self.native_budget == null) return;
            self.native_budget.?.beginClosing();
            if (!self.native_budget.?.ownersDrained()) return error.Busy;
            if (!self.native_owner_closed) {
                try self.backend.paged.close();
                self.native_owner_closed = true;
                self.closed = true;
            }
            const budget = self.native_budget.?;
            if (!budget.drained()) return error.Busy;
            const parent = budget.parent;
            self.native_budget = null;
            parent.destroy(budget);
            return;
        }
        if (self.closed) return;
        if (self.group_scratch) |bytes| {
            self.allocator.free(bytes);
            self.group_scratch = null;
        }
        self.backend.wal.engine.deinit();
        self.backend.wal.journal.close();
        self.closed = true;
    }

    /// Profile provenance is durable metadata, independent of retired retries.
    pub fn validateProfileAnchor(self: *Database) !void {
        if (self.closed) return error.Closed;
        if (self.backend == .paged) {
            try self.writer_mutex.lock(self.io);
            defer self.writer_mutex.unlock(self.io);
            const current = try self.backend.paged.status();
            const metadata = try self.backend.paged.metadataSnapshot(current.context);
            try metadata.validate(current.root, self.backend.paged.options.receipt_cap);
            if (metadata.profile_anchor == null) return error.InvalidProfileAnchor;
            return;
        }
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.recovery_required) return error.RecoveryRequired;
        try self.backend.wal.engine.validateProfileAnchor(self.store_id);
    }

    /// Linearize a new WAL backup intent with receipt rotation without creating
    /// a database receipt. The writer gate covers only bounded reservation I/O;
    /// archive capture must begin after this call releases it. Paged backup is
    /// unsupported, including replay.
    pub fn reserveBackupIntent(self: *Database, incarnation: [16]u8, epoch: u64, reservation: BackupReservation) !void {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.assertIncarnation(incarnation);
        try self.writer_mutex.lock(self.io);
        defer self.writer_mutex.unlock(self.io);
        const current = try self.status();
        if (current.recovery_required) return error.RecoveryRequired;
        if (epoch == 0) return error.WrongEpoch;
        if (epoch < current.receipt_floor) return error.ReceiptExpired;
        if (epoch > current.receipt_epoch) return error.FutureEpoch;
        if (epoch != current.receipt_epoch) return error.SealedEpoch;
        try reservation.reserve(reservation.context);
    }

    pub fn status(self: *Database) !Status {
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.backend == .paged) {
            const current = try self.backend.paged.status();
            return .{ .receipt_epoch = current.root.receipt_epoch, .receipt_floor = current.root.receipt_floor, .receipt_sequence_floor = current.root.receipt_sequence_floor, .store_id = self.store_id, .open_id = self.open_id, .sequence = current.root.sequence, .context = current.context, .branch_slots = self.backend.paged.metadata.branch_count, .receipts = @intCast(current.receipts), .recovery_required = false };
        }
        return self.publishedStatus();
    }

    /// Retained receipt accounting for an automatic rotation policy. WAL only:
    /// the paged backend keeps its own receipt store and owner-driven rotation.
    pub const ReceiptRetention = struct { active: u64, floor: u64, retained: usize, active_epoch: usize, limit: usize };

    pub fn receiptRetention(self: *Database) !ReceiptRetention {
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        const engine = &self.backend.wal.engine;
        return .{ .active = engine.receipt_epochs.active, .floor = engine.receipt_epochs.floor, .retained = engine.receiptCount(), .active_epoch = engine.activeEpochReceiptCount(), .limit = engine.limits.max_receipts };
    }

    /// Closed wins, then one publication of status plus two inline infos.
    /// Tombstones are returned; recovery_required stays a field. No allocation.
    pub fn statusWithBranches(self: *Database, first_id: state.BranchId, second_id: state.BranchId) !StatusWithBranches {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        const current = self.publishedStatus();
        const first = try self.backend.wal.engine.branchInfo(first_id);
        const second = try self.backend.wal.engine.branchInfo(second_id);
        return .{ .status = current, .first = first, .second = second };
    }

    /// The context is a freshness precondition, not an authorization grant.
    /// The caller authenticates/authorizes the principal before reaching here.
    /// Mandatory at every native admission/receipt boundary; no missing/current default.
    pub fn assertIncarnation(self: *const Database, incarnation: [16]u8) !void {
        if (!std.mem.eql(u8, &incarnation, &self.store_id)) return error.WrongStore;
    }

    pub fn assertContext(self: *Database, context: state.Context) !void {
        if (self.closed) return error.Closed;
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        try self.validateContext(context);
    }

    /// Runtime admission and shutdown share this gate. Direct embedding must
    /// keep Database itself alive until all callers are stopped and joined.
    pub fn beginNativeRequest(self: *Database) !*NativeBudget {
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed or self.native_budget == null) return error.Closed;
        const budget = self.native_budget.?;
        try budget.enter();
        return budget;
    }

    /// Borrowed counted working-memory owner; Database must remain open until
    /// Gate owners, active operations and all adapter allocations have drained.
    pub fn nativeWorkingReservation(self: *Database) !@import("read_view.zig").BufferReservation {
        if (self.closed) return error.Closed;
        if (self.backend != .paged) return error.UnsupportedNativeOperation;
        return .{ .context = self.native_budget.?, .allocator = self.allocator, .reserve = NativeBudget.reserve, .release = NativeBudget.release };
    }

    /// Owns one coherent native root/context capture; grants no principal authority.
    pub fn nativeRead(self: *Database, branch: state.BranchId) !NativeReadHandle {
        if (self.closed) return error.Closed;
        if (self.backend != .paged) return error.UnsupportedNativeOperation;
        const captured = try self.backend.paged.captureRead(branch);
        return .{ .view = captured.view, .context = captured.context, .branch = captured.branch, .selected_root = captured.selected_root, .allocator = self.allocator, .reservation = .{ .context = self.native_budget.?, .allocator = self.allocator, .reserve = NativeBudget.reserve, .release = NativeBudget.release } };
    }

    /// Borrowed CURRENT observation, valid only inside the synchronous owner callback.
    pub const CurrentNativeRead = struct {
        view: *const @import("../storage/paged_store.zig").NativeReadView,
        context: state.Context,
        branch: native.Branch,
        selected_root: @import("../storage/paged_store.zig").RootId,
        allocator: Allocator,
        reservation: @import("read_view.zig").BufferReservation,
    };
    pub const CurrentNativeReadCallback = struct {
        context: *anyopaque,
        invoke: *const fn (*anyopaque, *const CurrentNativeRead) anyerror!void,
    };
    /// No owner reentry, retention or view ownership transfer is permitted.
    pub fn withNativeCurrentRead(self: *Database, branch: state.BranchId, callback: CurrentNativeReadCallback) !void {
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.backend != .paged) return error.UnsupportedNativeOperation;
        var context: CurrentReadContext = .{ .database = self, .callback = callback };
        try self.backend.paged.withCurrentRead(branch, &context, CurrentReadContext.invoke);
    }
    /// Finite trusted audit under the same CURRENT publication interval. The
    /// borrowed view and reservation must drain before the callback returns.
    pub fn withNativeBoundedCurrentRead(self: *Database, branch: state.BranchId, point_reads: u8, callback: CurrentNativeReadCallback) !void {
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.backend != .paged) return error.UnsupportedNativeOperation;
        var context: CurrentReadContext = .{ .database = self, .callback = callback };
        try self.backend.paged.withBoundedCurrentRead(branch, point_reads, &context, CurrentReadContext.invoke);
    }
    const CurrentReadContext = struct {
        database: *Database,
        callback: CurrentNativeReadCallback,
        fn invoke(raw: *anyopaque, captured: *const native.NativeBackend.ReadHandle) !void {
            const self: *CurrentReadContext = @ptrCast(@alignCast(raw));
            const borrowed: CurrentNativeRead = .{ .view = &captured.view, .context = captured.context, .branch = captured.branch, .selected_root = captured.selected_root, .allocator = self.database.allocator, .reservation = .{ .context = self.database.native_budget.?, .allocator = self.database.allocator, .reserve = NativeBudget.reserve, .release = NativeBudget.release } };
            try self.callback.invoke(self.callback.context, &borrowed);
        }
    };

    pub fn snapshot(self: *Database, branch: state.BranchId, context: state.Context) !state.Snapshot {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        try self.validateContext(context);
        return self.backend.wal.engine.snapshot(branch);
    }

    /// Retains both roots under one publication lock. Equal IDs still own two
    /// references; a failed second lookup releases the first before unlock.
    pub fn snapshotPair(self: *Database, first_id: state.BranchId, second_id: state.BranchId, context: state.Context) !SnapshotPair {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        try self.validateContext(context);
        var first = try self.backend.wal.engine.snapshot(first_id);
        errdefer first.deinit();
        const second = try self.backend.wal.engine.snapshot(second_id);
        return .{ .first = first, .second = second };
    }

    pub const BranchInventory = struct { infos: []state.BranchInfo, observed_sequence: u64 };

    pub fn branchInventory(self: *Database, allocator: Allocator, context: state.Context, maximum: usize) !BranchInventory {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        try self.validateContext(context);
        return .{ .infos = try self.backend.wal.engine.branchInfos(allocator, maximum), .observed_sequence = self.backend.wal.engine.lastSequence() };
    }

    pub fn branchInfo(self: *Database, branch: state.BranchId, context: state.Context) !state.BranchInfo {
        if (self.closed) return error.Closed;
        if (self.backend == .paged) {
            const metadata = try self.backend.paged.metadataSnapshot(context);
            for (metadata.branches[0..metadata.branch_count]) |entry| if (entry.id == branch) return .{
                .id = entry.id,
                .parent_id = if (entry.parent == 0) null else entry.parent,
                .base_head = entry.base_head,
                .created_sequence = entry.created,
                .head = entry.head,
                .deleted = entry.deleted,
                .record_count = @intCast(entry.records),
            };
            return error.UnknownBranch;
        }
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        try self.validateContext(context);
        return self.backend.wal.engine.branchInfo(branch);
    }

    /// Authenticated services use this to return an immutable original receipt
    /// before they re-lower a retry. The context remains a freshness check only.
    pub fn receipt(self: *Database, incarnation: [16]u8, epoch: u64, request_id: state.RequestId, context: state.Context) !?state.Receipt {
        return self.lookupReceipt(incarnation, epoch, request_id, context, false);
    }

    pub fn controlReceipt(self: *Database, incarnation: [16]u8, epoch: u64, request_id: state.RequestId, context: state.Context) !?state.Receipt {
        return self.lookupReceipt(incarnation, epoch, request_id, context, true);
    }

    fn lookupReceipt(self: *Database, incarnation: [16]u8, epoch: u64, request_id: state.RequestId, context: state.Context, control_capacity: bool) !?state.Receipt {
        if (self.closed) return error.Closed;
        if (self.backend == .paged) {
            const found = try self.backend.paged.lookupReceipt(incarnation, epoch, request_id, context, control_capacity);
            const selected = found orelse return null;
            return .{ .receipt_epoch = selected.receipt_epoch, .sequence = selected.sequence, .branch_id = selected.branch_id, .head = selected.head, .kind = @enumFromInt(@intFromEnum(selected.kind)), .request_id = selected.request_id, .request_hash = selected.request_hash, .logical_request_hash = selected.logical_request_hash };
        }
        try self.assertIncarnation(incarnation);
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        try self.validateContext(context);
        const found = try self.backend.wal.engine.receipt(epoch, request_id);
        if (found == null) _ = try @import("receipt_epochs.zig").admit(self.backend.wal.engine.receipt_epochs, epoch, .absent, control_capacity or self.backend.wal.engine.receiptCount() < self.backend.wal.engine.limits.max_receipts);
        return found;
    }

    /// Inputs must stay immutable for this call. The encoded bytes are frozen
    /// before preparation so the logged intent and published data are identical.
    /// Canonical lowerer binds the exact physical source root even without an
    /// optional proof observer. A stale lowerer can never commit its effects.
    pub fn transactNativeLowered(self: *Database, incarnation: [16]u8, request: state.Request, expected: @import("../storage/paged_manifest.zig").RootId, observer: ?native.PublicationObserver) !CommitResult {
        return self.transactNativeLoweredInternal(incarnation, request, expected, observer, null);
    }

    /// Trusted synchronous embedding seam; the callback alone grants no authority.
    pub fn transactNativeLoweredAdmitted(self: *Database, incarnation: [16]u8, request: state.Request, expected: @import("../storage/paged_manifest.zig").RootId, observer: ?native.PublicationObserver, admission: native.SelectionAdmission) !CommitResult {
        return self.transactNativeLoweredInternal(incarnation, request, expected, observer, admission);
    }

    fn transactNativeLoweredInternal(self: *Database, incarnation: [16]u8, request: state.Request, expected: @import("../storage/paged_manifest.zig").RootId, observer: ?native.PublicationObserver, admission: ?native.SelectionAdmission) !CommitResult {
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.backend != .paged) return error.UnsupportedNativeOperation;
        try self.assertIncarnation(incarnation);
        const result = if (admission) |gate| try self.backend.paged.transactAdmitted(incarnation, request, expected, observer, gate) else try self.backend.paged.transactObserved(incarnation, request, expected, observer);
        const committed_receipt = result.receipt;
        return .{ .receipt = .{ .receipt_epoch = committed_receipt.receipt_epoch, .sequence = committed_receipt.sequence, .branch_id = committed_receipt.branch_id, .head = committed_receipt.head, .kind = @enumFromInt(@intFromEnum(committed_receipt.kind)), .request_id = committed_receipt.request_id, .request_hash = committed_receipt.request_hash, .logical_request_hash = committed_receipt.logical_request_hash }, .replayed = result.replay };
    }

    pub fn transact(self: *Database, incarnation: [16]u8, request: state.Request) !CommitResult {
        return self.transactWithHook(incarnation, request, null);
    }

    pub fn transactWithHook(self: *Database, incarnation: [16]u8, request: state.Request, hook: ?BeforeAppendHook) !CommitResult {
        return self.transactObserved(incarnation, request, hook, null);
    }

    pub fn transactObserved(self: *Database, incarnation: [16]u8, request: state.Request, hook: ?BeforeAppendHook, observer: ?PublicationObserver) !CommitResult {
        if (self.backend == .paged) {
            try self.assertIncarnation(incarnation);
            if (hook != null or observer != null) return error.UnsupportedNativeObserver;
            try self.writer_mutex.lock(self.io);
            defer self.writer_mutex.unlock(self.io);
            if (self.closed) return error.Closed;
            const result = try self.backend.paged.transact(incarnation, request);
            const committed_receipt = result.receipt;
            return .{ .receipt = .{ .receipt_epoch = committed_receipt.receipt_epoch, .sequence = committed_receipt.sequence, .branch_id = committed_receipt.branch_id, .head = committed_receipt.head, .kind = @enumFromInt(@intFromEnum(committed_receipt.kind)), .request_id = committed_receipt.request_id, .request_hash = committed_receipt.request_hash, .logical_request_hash = committed_receipt.logical_request_hash }, .replayed = result.replay };
        }
        try self.assertIncarnation(incarnation);
        try self.acquireWriterForCommit();
        defer self.writer_mutex.unlock(self.io);
        try self.assertContext(request.context);
        if (request.command == .complete_profile) try self.assertIncarnation(request.command.complete_profile);

        const encoded = try intent.encode(self.allocator, request, codecLimits(self.options));
        defer self.allocator.free(encoded);
        var decoded = try intent.decode(self.allocator, encoded, codecLimits(self.options));
        defer decoded.deinit();

        var staged = blk: {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (self.recovery_required) return error.RecoveryRequired;
            break :blk try self.backend.wal.engine.cloneForStaging(self.allocator);
        };
        defer staged.deinit();
        var prepared = try staged.prepare(decoded.request);
        defer prepared.deinit();
        const replayed = prepared.isReplay();
        const committed_receipt = try staged.commit(&prepared);
        var candidate: ?PublicationCandidate = null;
        var published = false;
        defer if (!published) {
            if (observer) |active| active.cancel(active.context, candidate);
        };
        if (!replayed) {
            if (observer) |active| candidate = try active.prepare(active.context, &self.backend.wal.engine, &staged, &decoded.request);
            if (hook) |active| active.run(active.context);
            _ = self.backend.wal.journal.appendExpected(committed_receipt.sequence, .transaction, encoded) catch |err| {
                if (self.backend.wal.journal.recovery != .clean) {
                    self.publication_mutex.lockUncancelable(self.io);
                    self.recovery_required = true;
                    self.publication_mutex.unlock(self.io);
                }
                return err;
            };
        }
        // Durable success publishes the already-prepared shared Engine root.
        self.publication_mutex.lockUncancelable(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (!replayed) {
            std.mem.swap(state.Engine, &self.backend.wal.engine, &staged);
            if (observer) |active| active.publish(active.context, candidate);
            candidate = null;
        }
        published = true;
        return .{ .receipt = committed_receipt, .replayed = replayed };
    }

    /// Explicit bounded group seam. The callback owns current authorization
    /// and lowering against each accepted staged predecessor. The Application
    /// caller-led queue uses this seam.
    pub fn transactGroup(self: *Database, incarnation: [16]u8, members: []const commit_group.Member) !commit_group.Result {
        return self.transactGroupWithHook(incarnation, members, null);
    }

    pub fn transactGroupWithHook(self: *Database, incarnation: [16]u8, members: []const commit_group.Member, hook: ?BeforeAppendHook) !commit_group.Result {
        return self.transactGroupObserved(incarnation, members, hook, null);
    }

    pub fn transactGroupObserved(self: *Database, incarnation: [16]u8, members: []const commit_group.Member, hook: ?BeforeAppendHook, observer: ?PublicationObserver) !commit_group.Result {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.assertIncarnation(incarnation);
        if (members.len == 0 or members.len > commit_group.max_members) return error.InvalidGroupSize;
        try self.acquireWriterForCommit();
        defer self.writer_mutex.unlock(self.io);
        // A closed or fenced owner must not acquire a buffer that its already
        // completed close can no longer reclaim. The later clone check stays
        // authoritative for publication.
        {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (self.closed) return error.Closed;
            if (self.recovery_required) return error.RecoveryRequired;
        }
        const started = Io.Clock.Timestamp.now(self.io, .awake);

        const scratch_bytes = self.group_scratch orelse blk: {
            const bytes = try self.allocator.alloc(u8, commit_group.max_scratch_bytes);
            self.group_scratch = bytes;
            break :blk bytes;
        };
        var fixed = std.heap.FixedBufferAllocator.init(scratch_bytes);
        const scratch = fixed.allocator();
        var payloads: [commit_group.max_members][]const u8 = undefined;
        var payload_bytes: usize = 0;
        for (members, 0..) |member, i| {
            payload_bytes = std.math.add(usize, payload_bytes, member.payload.len) catch return error.GroupPayloadLimit;
            if (payload_bytes > commit_group.max_encoded_intents) return error.GroupPayloadLimit;
            payloads[i] = try scratch.dupe(u8, member.payload);
        }
        const outcomes = try self.allocator.alloc(commit_group.Outcome, members.len);
        errdefer self.allocator.free(outcomes);
        var result: commit_group.Result = .{ .allocator = self.allocator, .outcomes = outcomes, .stats = .{ .members = members.len } };
        var staged = blk: {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (self.closed) return error.Closed;
            if (self.recovery_required) return error.RecoveryRequired;
            break :blk try self.backend.wal.engine.cloneForStaging(self.allocator);
        };
        defer staged.deinit();
        var candidate: ?PublicationCandidate = null;
        defer if (observer) |active| {
            if (candidate != null) active.cancel(active.context, candidate);
        };
        const committed_sequence = staged.lastSequence();
        var frames: [commit_group.max_members]journal_module.GroupFrame = undefined;
        var frame_count: usize = 0;
        var encoded_bytes: usize = 0;
        var mutation_count: usize = 0;
        for (members, payloads[0..members.len], outcomes) |member, payload, *outcome| {
            const decision = member.prepare(member.context, scratch, &staged, payload) catch |err| {
                if (commit_group.admissionFailure(err)) return err;
                outcome.* = .{ .rejected = err };
                result.stats.rejected += 1;
                continue;
            };
            switch (decision) {
                .replay => |identity| {
                    const matched_receipt = commit_group.replayReceipt(&staged, identity) catch |err| {
                        outcome.* = .{ .rejected = err };
                        result.stats.rejected += 1;
                        continue;
                    };
                    outcome.* = .{ .replayed = matched_receipt };
                    result.stats.replayed += 1;
                },
                .request => |request| {
                    const next_mutations = std.math.add(usize, mutation_count, commit_group.mutationCount(request.command)) catch return error.GroupMutationLimit;
                    const fresh = (try staged.receipt(request.receipt_epoch, request.request_id)) == null;
                    if (fresh and next_mutations > commit_group.max_total_mutations) return error.GroupMutationLimit;
                    const encoded = try intent.encode(scratch, request, codecLimits(self.options));
                    const next_bytes = std.math.add(usize, encoded_bytes, encoded.len) catch return error.GroupIntentLimit;
                    if (next_bytes > commit_group.max_encoded_intents) return error.GroupIntentLimit;
                    if (fresh) try commit_group.admitCowWork(next_mutations, frame_count + 1, next_bytes);
                    var decoded = try intent.decode(scratch, encoded, codecLimits(self.options));
                    defer decoded.deinit();
                    var prepared = staged.prepare(decoded.request) catch |err| {
                        if (commit_group.admissionFailure(err)) return err;
                        outcome.* = .{ .rejected = err };
                        result.stats.rejected += 1;
                        continue;
                    };
                    defer prepared.deinit();
                    const prepared_receipt = prepared.receipt();
                    if (prepared.isReplay()) {
                        outcome.* = .{ .replayed = prepared_receipt };
                        result.stats.replayed += 1;
                    } else {
                        var before = if (observer != null) try staged.cloneForStaging(self.allocator) else null;
                        defer if (before) |*owner| owner.deinit();
                        _ = try staged.commit(&prepared);
                        if (observer) |active| {
                            // Both private candidates remain charged during successor preparation.
                            const next = try active.prepare(active.context, &before.?, &staged, &decoded.request);
                            if (candidate != null) active.cancel(active.context, candidate);
                            candidate = next;
                        }
                        frames[frame_count] = .{ .sequence = prepared_receipt.sequence, .kind = .transaction, .payload = encoded };
                        frame_count += 1;
                        mutation_count = next_mutations;
                        encoded_bytes = next_bytes;
                        outcome.* = .{ .committed = prepared_receipt }; // provisional until sync
                    }
                },
            }
        }
        result.stats.frames = frame_count;
        result.stats.prepare_ns = @intCast(started.durationTo(Io.Clock.Timestamp.now(self.io, .awake)).raw.nanoseconds);
        if (frame_count == 0) return result;

        if (hook) |active| active.run(active.context);
        const appended = self.backend.wal.journal.appendGroupExpected(frames[0..frame_count]) catch |err| {
            if (self.backend.wal.journal.recovery != .clean) {
                self.publication_mutex.lockUncancelable(self.io);
                self.recovery_required = true;
                self.publication_mutex.unlock(self.io);
            }
            if (err != error.AppendOutcomeUnknown) return err;
            commit_group.markUncertain(&result, committed_sequence, err);
            return result;
        };
        if (appended.last_sequence != staged.lastSequence()) {
            self.publication_mutex.lockUncancelable(self.io);
            self.recovery_required = true;
            self.publication_mutex.unlock(self.io);
            commit_group.markUncertain(&result, committed_sequence, null);
            return result;
        }
        result.stats.sync_ns = appended.sync_ns;
        result.stats.syncs = 1;
        const publish_started = Io.Clock.Timestamp.now(self.io, .awake);
        self.publication_mutex.lockUncancelable(self.io);
        const old = self.backend.wal.engine;
        self.backend.wal.engine = staged;
        staged = old;
        if (observer) |active| active.publish(active.context, candidate);
        candidate = null;
        self.publication_mutex.unlock(self.io);
        result.stats.publish_ns = @intCast(publish_started.durationTo(Io.Clock.Timestamp.now(self.io, .awake)).raw.nanoseconds);
        result.stats.accepted = frame_count;
        return result;
    }

    /// Capture exact validated durable history under the writer gate; callers
    /// write backup files afterward, without holding either database mutex.
    pub fn captureLog(self: *Database) !journal_module.Replay {
        return self.captureLogBounded(self.options.journal.max_log_bytes);
    }

    pub fn captureLogBounded(self: *Database, max_bytes: u64) !journal_module.Replay {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.acquireWriterForCapture();
        defer {
            self.writer_mutex.unlock(self.io);
            self.endCaptureWait();
        }
        {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (self.closed) return error.Closed;
            if (self.recovery_required) return error.RecoveryRequired;
        }
        return self.backend.wal.journal.replayBounded(max_bytes);
    }

    /// Budget check under the writer gate. Does not allocate or create a file.
    pub fn admitLogCapture(self: *Database, max_bytes: u64) !u64 {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.acquireWriterForCapture();
        const started = Io.Clock.Timestamp.now(self.io, .awake);
        defer self.endCaptureHoldAndWait(started);
        {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (self.closed) return error.Closed;
            if (self.recovery_required) return error.RecoveryRequired;
        }
        return self.backend.wal.journal.admitCapture(max_bytes);
    }

    /// Freezes a consistent journal prefix under the writer gate, then streams
    /// that prefix through a fixed buffer without the gate. Appends that arrive
    /// during the copy extend the log past the prefix. The caller syncs and
    /// publishes the artifact afterward.
    pub fn copyLogBounded(self: *Database, max_bytes: u64, out: Io.File, out_offset: u64) !journal_module.CopiedLog {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        const frozen = blk: {
            try self.acquireWriterForCapture();
            const started = Io.Clock.Timestamp.now(self.io, .awake);
            defer self.endCaptureHoldAndWait(started);
            {
                try self.publication_mutex.lock(self.io);
                defer self.publication_mutex.unlock(self.io);
                if (self.closed) return error.Closed;
                if (self.recovery_required) return error.RecoveryRequired;
            }
            break :blk try self.backend.wal.journal.freezePrefix(max_bytes);
        };
        return self.backend.wal.journal.copyFrozenPrefix(frozen, out, out_offset) catch |err| switch (err) {
            error.RecoveryRequired => {
                try self.poisonFrozenPrefix(frozen);
                return err;
            },
            else => return err,
        };
    }

    fn poisonFrozenPrefix(self: *Database, frozen: journal_module.FrozenPrefix) !void {
        self.writer_mutex.lockUncancelable(self.io);
        const started = Io.Clock.Timestamp.now(self.io, .awake);
        defer self.endCaptureHold(started);
        self.backend.wal.journal.poisonFrozenPrefix(frozen);
        self.publication_mutex.lockUncancelable(self.io);
        self.recovery_required = true;
        self.publication_mutex.unlock(self.io);
    }

    /// Freezes the published state and its exact clean journal boundary under
    /// the writer gate, so a synced-but-unpublished boundary is never paired
    /// with an earlier root. The gate covers one fstat, the in-memory boundary
    /// and the branch-catalog copy (O(branches); no record, table slot or
    /// journal byte is copied). The fixed journal header is verified after
    /// the gate is released, as the streaming backup copy reads its prefix.
    /// Readers wait only for the catalog copy. The capture holds no writer.
    pub fn captureCheckpoint(self: *Database) !CapturedCheckpoint {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        var boundary: journal_module.CheckpointBoundary = undefined;
        var frozen: state.Frozen = undefined;
        var header_journal: journal_module.Journal = undefined;
        var segment_file: ?Io.File = null;
        errdefer if (segment_file) |file| file.close(self.io);
        {
            try self.acquireWriterForCapture();
            const started = Io.Clock.Timestamp.now(self.io, .awake);
            defer self.endCaptureHoldAndWait(started);
            {
                try self.publication_mutex.lock(self.io);
                defer self.publication_mutex.unlock(self.io);
                if (self.closed) return error.Closed;
                if (self.recovery_required) return error.RecoveryRequired;
            }
            boundary = self.backend.wal.journal.freezeCheckpointBoundary() catch |err| {
                // An unreadable boundary cannot establish a healthy durable base.
                // Cancellation of this read-only probe does not alter that base.
                if (err != error.Canceled or self.backend.wal.journal.recovery != .clean) {
                    self.publication_mutex.lockUncancelable(self.io);
                    self.recovery_required = true;
                    self.publication_mutex.unlock(self.io);
                }
                return err;
            };
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            if (boundary.sequence != self.backend.wal.engine.lastSequence() or
                !std.mem.eql(u8, &boundary.store_id, &self.store_id))
            {
                self.recovery_required = true;
                return error.CheckpointBoundaryMismatch;
            }
            segment_file = try self.backend.wal.journal.segmentFile(boundary.segment);
            header_journal = self.backend.wal.journal;
            header_journal.file = segment_file.?;
            frozen = try self.backend.wal.engine.freeze(self.allocator);
        }
        errdefer frozen.deinit();
        header_journal.verifyCheckpointHeader(boundary) catch |err| {
            if (err != error.Canceled) try self.poisonFrozenPrefix(.{
                .size = boundary.journal_offset,
                .store_id = boundary.store_id,
                .last_sequence = boundary.sequence,
            });
            return err;
        };
        return .{
            .engine = frozen,
            .io = self.io,
            .segment_file = segment_file.?,
            .segment = boundary.segment,
            .store_id = boundary.store_id,
            .sequence = boundary.sequence,
            .journal_offset = boundary.journal_offset,
        };
    }

    /// Retains one published root and its exact bounded replay under the writer
    /// gate. Publication is unlocked before journal I/O; retained owners survive close.
    pub fn captureFeed(self: *Database, request: SnapshotLogRequest) !FeedCapture {
        if (self.backend == .wal) {
            var captured = try self.captureSnapshotLog(request);
            errdefer captured.deinit();
            const floor = @max(captured.floor, captured.receipt_sequence_floor - 1);
            if (request.after_sequence) |after| if (after < floor) return error.FeedHistoryGone;
            return .{ .store_id = captured.store_id, .open_id = captured.open_id, .context = captured.context, .sequence = captured.sequence, .floor = floor, .start_sequence = floor, .head = captured.snapshot.head, .owner = .{ .wal = captured } };
        }
        try self.publication_mutex.lock(self.io);
        defer self.publication_mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        const captured = try self.backend.paged.captureHistory(request.branch_id, request.context, request.after_sequence, request.max_log_bytes);
        return .{ .store_id = self.store_id, .open_id = self.open_id, .context = captured.context, .sequence = captured.selected_root.sequence, .floor = captured.selected_root.receipt_sequence_floor - 1, .start_sequence = request.after_sequence orelse (captured.selected_root.receipt_sequence_floor - 1), .head = captured.branch.head, .owner = .{ .paged = captured }, .buffers = .{ .context = self.native_budget.?, .allocator = self.allocator, .reserve = NativeBudget.reserve, .release = NativeBudget.release } };
    }

    pub fn captureSnapshotLog(self: *Database, request: SnapshotLogRequest) !CapturedSnapshotLog {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.acquireWriterForCapture();
        defer {
            self.writer_mutex.unlock(self.io);
            self.endCaptureWait();
        }
        var captured_root: state.Snapshot = undefined;
        var store_id: journal_module.StoreId = undefined;
        var open_id: u64 = undefined;
        var sequence: u64 = undefined;
        var context: state.Context = undefined;
        var receipt_sequence_floor: u64 = undefined;
        {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            try self.validateContext(request.context);
            if (self.recovery_required) return error.RecoveryRequired;
            captured_root = try self.backend.wal.engine.snapshot(request.branch_id);
            errdefer captured_root.deinit();
            store_id = self.store_id;
            open_id = self.open_id;
            sequence = self.backend.wal.engine.lastSequence();
            context = self.backend.wal.engine.currentContext();
            receipt_sequence_floor = self.backend.wal.engine.receipt_sequence_floor;
        }
        errdefer captured_root.deinit();
        try self.io.checkCancel();
        var replay = self.backend.wal.journal.replayBounded(request.max_log_bytes) catch |err| {
            if (self.backend.wal.journal.recovery != .clean) {
                self.publication_mutex.lockUncancelable(self.io);
                self.recovery_required = true;
                self.publication_mutex.unlock(self.io);
            }
            return err;
        };
        errdefer replay.deinit();
        if (!std.mem.eql(u8, &replay.store_id, &store_id) or replay.last_sequence != sequence) {
            self.publication_mutex.lockUncancelable(self.io);
            self.recovery_required = true;
            self.publication_mutex.unlock(self.io);
            return error.SnapshotLogBoundaryMismatch;
        }
        if (request.after_sequence) |after| {
            if (after > sequence) return error.FeedCursorAhead;
            if (after < replay.base_sequence) return error.FeedHistoryGone;
        }
        return .{ .snapshot = captured_root, .replay = replay, .store_id = store_id, .open_id = open_id, .context = context, .sequence = sequence, .floor = replay.base_sequence, .receipt_sequence_floor = receipt_sequence_floor };
    }

    /// Writer admission covers publication, the inventory callback, and bounded
    /// replay. Publication never spans the callback or journal I/O. A callback
    /// error is not a journal outcome. Equal ids own two roots.
    pub fn captureBranchHistory(self: *Database, allocator: Allocator, request: BranchHistoryRequest) !CapturedBranchHistory {
        if (self.backend == .paged) return error.UnsupportedNativeOperation;
        try self.acquireWriterForCapture();
        defer {
            self.writer_mutex.unlock(self.io);
            self.endCaptureWait();
        }

        var source: state.Snapshot = undefined;
        var target: state.Snapshot = undefined;
        var infos: []state.BranchInfo = undefined;
        var store_id: [16]u8 = undefined;
        var sequence: u64 = undefined;
        {
            try self.publication_mutex.lock(self.io);
            defer self.publication_mutex.unlock(self.io);
            try self.validateContext(request.context);
            if (self.recovery_required) return error.RecoveryRequired;
            source = try self.backend.wal.engine.snapshot(request.source.id);
            errdefer source.deinit();
            target = try self.backend.wal.engine.snapshot(request.target.id);
            errdefer target.deinit();
            if (source.head != request.source.head or target.head != request.target.head) return error.StaleHead;
            infos = try self.backend.wal.engine.branchInfos(allocator, request.max_branches);
            store_id = self.store_id;
            sequence = self.backend.wal.engine.lastSequence();
        }
        errdefer source.deinit();
        errdefer target.deinit();
        errdefer allocator.free(infos);

        try self.io.checkCancel();
        if (request.validate_inventory) |validate| try validate(infos, request.source.id, request.target.id);
        try self.io.checkCancel();

        var replay = self.backend.wal.journal.replayBounded(request.max_log_bytes) catch |err| {
            if (self.backend.wal.journal.recovery != .clean) {
                self.publication_mutex.lockUncancelable(self.io);
                self.recovery_required = true;
                self.publication_mutex.unlock(self.io);
            }
            return err;
        };
        errdefer replay.deinit();
        if (!std.mem.eql(u8, &replay.store_id, &store_id) or replay.last_sequence != sequence) {
            self.publication_mutex.lockUncancelable(self.io);
            self.recovery_required = true;
            self.publication_mutex.unlock(self.io);
            return error.BranchHistoryBoundaryMismatch;
        }
        return .{
            .source = source,
            .target = target,
            .infos = infos,
            .inventory_allocator = allocator,
            .replay = replay,
            .store_id = store_id,
            .sequence = sequence,
        };
    }

    /// Caller holds the publication mutex and has already rejected Closed.
    fn publishedStatus(self: *const Database) Status {
        return .{
            .receipt_epoch = self.backend.wal.engine.receipt_epochs.active,
            .receipt_floor = self.backend.wal.engine.receipt_epochs.floor,
            .receipt_sequence_floor = self.backend.wal.engine.receipt_sequence_floor,
            .store_id = self.store_id,
            .open_id = self.open_id,
            .sequence = self.backend.wal.engine.lastSequence(),
            .context = self.backend.wal.engine.currentContext(),
            .branch_slots = self.backend.wal.engine.branchSlots(),
            .receipts = self.backend.wal.engine.receiptCount(),
            .recovery_required = self.recovery_required,
        };
    }

    fn validateContext(self: *Database, context: state.Context) !void {
        if (self.backend == .paged) {
            if (self.closed) return error.Closed;
            const current = try self.backend.paged.status();
            return state.validateOwnerContext(current.context, context);
        }
        if (self.closed) return error.Closed;
        if (context.authorization_epoch != self.backend.wal.engine.authorizationEpoch()) return error.AuthorizationEpochMismatch;
        if (context.catalog_version != self.backend.wal.engine.catalogVersion()) return error.CatalogVersionMismatch;
    }
};

fn checkpointLimits(options: Options) checkpoint.Limits {
    return .{
        .max_branches = options.state.max_branches,
        .max_receipts = options.state.max_receipts,
        .max_records_per_branch = options.state.max_records_per_branch,
        .max_key_bytes = options.state.max_key_bytes,
        .max_value_bytes = options.state.max_value_bytes,
        .max_suffix_bytes = options.journal.max_log_bytes,
        .max_frame_payload = options.journal.max_payload,
    };
}

/// Fresh creation persists the validated cap. Every existing store requires
/// its original sidecar; reopen never adopts caller defaults or repairs it.
/// Restore writes the captured cap before opening the restored owner.
fn resolveMaxReceipts(io: Io, journal: *journal_module.Journal, requested: usize) !usize {
    if (journal.created) {
        try store_limits.validate(requested);
        try store_limits.write(io, journal.dir, requested);
        return requested;
    }
    return (try store_limits.read(io, journal.dir)) orelse return error.MissingStoreLimits;
}

fn syncStoreDirectory(io: Io, dir: Io.Dir) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}

fn compacted(j: *const journal_module.Journal) bool {
    return j.first_segment == 1 and j.segment == 1 and j.base_sequence != 0;
}

fn openFromFullJournal(allocator: Allocator, journal: *journal_module.Journal, options: Options) !state.Engine {
    if (journal.first_segment > 1) return error.RecoveryRequired;
    var engine = try state.Engine.init(allocator, options.state);
    errdefer engine.deinit();
    if (journal.segment > 1) {
        const io = journal.io;
        const store_id = try journal.storeId();
        var k: u32 = 1;
        while (true) {
            const file = journal.segmentFile(k) catch return error.RecoveryRequired;
            defer file.close(io);
            const start = if (k == 1) journal_module.file_header_size else journal_module.file_header_size_v3;
            var first = journal.*;
            if (k == 1) {
                first.file = file;
                first.size = (file.stat(io) catch return error.RecoveryRequired).size;
                first.header_size = start;
                first.base_sequence = 0;
                first.base_offset = 0;
            }
            var stream = if (k == 1)
                checkpoint.SuffixReader.initFullJournal(allocator, &first, checkpointLimits(options)) catch return error.RecoveryRequired
            else
                checkpoint.SuffixReader.initAt(allocator, io, file, .{
                    .store_id = store_id,
                    .segment = k,
                    .sequence = engine.lastSequence(),
                    .journal_offset = start,
                    .generation = 0,
                    .prefix_sha256 = .{0} ** 32,
                }, checkpointLimits(options), start) catch return error.RecoveryRequired;
            defer stream.deinit();
            while (true) switch (stream.next() catch return error.RecoveryRequired) {
                .end => break,
                .torn_final_frame => return error.RecoveryRequired,
                .frame => |frame| {
                    if (frame.kind != .transaction) return error.UnsupportedDurableRecord;
                    var decoded = try intent.decode(allocator, frame.payload, codecLimits(options));
                    defer decoded.deinit();
                    _ = try engine.replayDurable(frame.sequence, decoded.request);
                },
            };
            if (k == journal.segment) break;
            k += 1;
        }
        return engine;
    }
    var stream = checkpoint.SuffixReader.initFullJournal(allocator, journal, checkpointLimits(options)) catch |err| switch (err) {
        error.InvalidJournalBoundary, error.InvalidJournalHeader, error.StoreMismatch, error.JournalChangedDuringRead => return error.RecoveryRequired,
        else => return err,
    };
    defer stream.deinit();
    while (true) switch (stream.next() catch |err| switch (err) {
        error.InvalidSuffix, error.JournalChangedDuringRead => return error.RecoveryRequired,
        else => return err,
    }) {
        .end => break,
        .torn_final_frame => return error.RecoveryRequired,
        .frame => |frame| {
            if (frame.kind != .transaction) return error.UnsupportedDurableRecord;
            var decoded = try intent.decode(allocator, frame.payload, codecLimits(options));
            defer decoded.deinit();
            // Engine publication copies retained payload into its existing owner
            // before the next frame overwrites the reader's borrowed buffer.
            _ = try engine.replayDurable(frame.sequence, decoded.request);
        },
    };
    return engine;
}

fn openFromCheckpoint(
    allocator: Allocator,
    io: Io,
    journal: *journal_module.Journal,
    store_id: [16]u8,
    options: Options,
    limits: checkpoint.Limits,
) !state.Engine {
    var loaded = checkpoint.load(allocator, io, journal.dir, store_id, limits) catch return error.RecoveryRequired;
    defer loaded.deinit();
    const is_compacted = compacted(journal);
    const identity = loaded.manifest.identity;
    if (identity.segment > journal.segment or identity.segment < journal.first_segment or
        identity.sequence > journal.lastSequence()) return error.RecoveryRequired;
    if (is_compacted and (journal.base_sequence != identity.sequence or
        journal.base_offset != identity.journal_offset)) return error.RecoveryRequired;
    var engine = state.Engine.importCheckpoint(allocator, options.state, &loaded.image.owned.image, checkpoint_image.default_max_bytes) catch
        return error.RecoveryRequired;
    errdefer engine.deinit();
    var k = identity.segment;
    while (true) {
        const active = k == journal.segment;
        const file = if (active) journal.file else journal.segmentFile(k) catch return error.RecoveryRequired;
        defer if (!active) file.close(io);
        const first = k == identity.segment;
        if (first and !is_compacted) {
            const size = (file.stat(io) catch return error.RecoveryRequired).size;
            if (identity.journal_offset > size) return error.RecoveryRequired;
            const prefix_sha256 = checkpoint.hashFilePrefix(io, file, identity.journal_offset) catch
                return error.RecoveryRequired;
            if (!std.mem.eql(u8, &prefix_sha256, &identity.prefix_sha256)) return error.RecoveryRequired;
        }
        const start: u64 = if (first and !is_compacted) identity.journal_offset else if (k == 1) journal.header_size else journal_module.file_header_size_v3;
        var boundary = identity;
        boundary.segment = k;
        boundary.sequence = engine.lastSequence();
        if (!first) boundary.journal_offset = start;
        var stream = checkpoint.SuffixReader.initAt(allocator, io, file, boundary, limits, start) catch
            return error.RecoveryRequired;
        defer stream.deinit();
        while (true) switch (stream.next() catch return error.RecoveryRequired) {
            .end => break,
            .torn_final_frame => return error.RecoveryRequired,
            .frame => |frame| {
                if (frame.kind != .transaction) return error.UnsupportedDurableRecord;
                var decoded = intent.decode(allocator, frame.payload, codecLimits(options)) catch return error.RecoveryRequired;
                defer decoded.deinit();
                _ = engine.replayDurable(frame.sequence, decoded.request) catch return error.RecoveryRequired;
            },
        };
        if (active) break;
        k += 1;
    }
    return engine;
}

fn codecLimits(options: Options) intent.Limits {
    return .{
        .max_encoded_bytes = options.journal.max_payload,
        .max_mutations = options.state.max_mutations,
        .max_key_bytes = options.state.max_key_bytes,
        .max_value_bytes = options.state.max_value_bytes,
    };
}

const test_options: Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

fn requestFor(database: *Database, id: u8, command: state.Command) !state.Request {
    return .{
        .receipt_epoch = (try database.status()).receipt_epoch,
        .context = (try database.status()).context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

test "database durable branches survive reopen and retries do not append twice" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer database.close();
    const create = try requestFor(&database, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "event", .value = "first" } }},
    } });
    const first = try database.transact((try database.status()).store_id, create);
    try std.testing.expectEqual(@as(u64, 1), first.receipt.sequence);
    _ = try database.transact((try database.status()).store_id, try requestFor(&database, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    var old = try database.snapshot(1, create.context);
    defer old.deinit();
    _ = try database.transact((try database.status()).store_id, try requestFor(&database, 3, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 1,
        .mutations = &.{.{ .put = .{ .key = "event", .value = "changed" } }},
    } }));
    try std.testing.expectEqualStrings("first", old.get("event").?);
    database.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    const retried = try reopened.transact((try reopened.status()).store_id, create);
    try std.testing.expect(retried.replayed);
    try std.testing.expectEqual(first.receipt, retried.receipt);
    try std.testing.expectEqual(@as(u64, 3), (try reopened.status()).sequence);
    var parent = try reopened.snapshot(1, create.context);
    defer parent.deinit();
    var child = try reopened.snapshot(2, create.context);
    defer child.deinit();
    try std.testing.expectEqualStrings("changed", parent.get("event").?);
    try std.testing.expectEqualStrings("first", child.get("event").?);
}

test "database validation and admission failures do not become durable transactions" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var options = test_options;
    options.journal.max_log_bytes = journal_module.file_header_size;
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer database.close();
    const request = try requestFor(&database, 1, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "a", .value = "v" } }},
    } });
    try std.testing.expectError(error.LogLimitExceeded, database.transact((try database.status()).store_id, request));
    try std.testing.expectEqual(@as(u64, 0), (try database.status()).sequence);
    var snapshot = try database.snapshot(1, request.context);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get("a") == null);
    var altered = request;
    altered.context.authorization_epoch = 99;
    try std.testing.expectError(error.AuthorizationEpochMismatch, database.transact((try database.status()).store_id, altered));
}

const SyncFault = struct {
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var database: ?*Database = null;
    threadlocal var observed_head: ?u64 = null;

    fn failAfterSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        if (target == file.handle) {
            if (database) |owner| {
                const context = (owner.status() catch return error.InputOutput).context;
                var snapshot = owner.snapshot(1, context) catch return error.InputOutput;
                defer snapshot.deinit();
                observed_head = snapshot.head;
            }
            return error.InputOutput;
        }
    }
};

test "database unknown sync outcome never publishes early and resolves on durable replay" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.failAfterSync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var database = try Database.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer database.close();
    SyncFault.target = database.backend.wal.journal.file.handle;
    SyncFault.database = &database;
    defer {
        SyncFault.target = null;
        SyncFault.database = null;
        SyncFault.observed_head = null;
    }
    const request = try requestFor(&database, 4, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "important-event", .value = "accepted bytes, reply unknown" } }},
    } });
    try std.testing.expectError(error.AppendOutcomeUnknown, database.transact((try database.status()).store_id, request));
    try std.testing.expectEqual(@as(?u64, 0), SyncFault.observed_head);
    try std.testing.expect((try database.status()).recovery_required);
    try std.testing.expectEqual(@as(u64, 0), (try database.status()).sequence);
    try std.testing.expectError(error.RecoveryRequired, database.transact((try database.status()).store_id, request));
    database.close();
    SyncFault.target = null;
    SyncFault.database = null;

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    const result = try reopened.transact((try reopened.status()).store_id, request);
    try std.testing.expect(result.replayed);
    try std.testing.expectEqual(@as(u64, 1), result.receipt.sequence);
    var snapshot = try reopened.snapshot(1, request.context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("accepted bytes, reply unknown", snapshot.get("important-event").?);
}

test "database reopen changes the process cache identity without changing durable identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var first = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "cache-id", test_options);
    const before = try first.status();
    first.close();
    var second = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "cache-id", test_options);
    defer second.close();
    const after = try second.status();
    try std.testing.expectEqual(before.store_id, after.store_id);
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expect(before.open_id != after.open_id);
    var exhausted: std.atomic.Value(u64) = .init(std.math.maxInt(u64) - 1);
    try std.testing.expectEqual(std.math.maxInt(u64), try nextOpenId(&exhausted));
    try std.testing.expectError(error.OpenIdentityExhausted, nextOpenId(&exhausted));
    try std.testing.expectError(error.OpenIdentityExhausted, nextOpenId(&exhausted));
}

fn segmentedCheckpointReopen(checkpoint_at: usize, total: usize, exact_third: bool) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var options = test_options;
    options.journal.segment_bytes = 16 * 1024;
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "segments", options);
    defer database.close();
    const value = "v" ** 200;
    for (0..total) |i| {
        const status = try database.status();
        var request = try requestFor(&database, 1, .{ .batch = .{
            .branch_id = 1,
            .expected_head = status.sequence,
            .mutations = &.{.{ .put = .{ .key = "last", .value = value } }},
        } });
        std.mem.writeInt(u64, request.request_id[0..8], @intCast(i + 1), .little);
        _ = try database.transact(status.store_id, request);
        if (i + 1 == checkpoint_at) {
            if (exact_third) try std.testing.expectEqual(@as(u32, 1), database.backend.wal.journal.segment);
            const manifest = try database.publishCheckpoint("segmented");
            try std.testing.expectEqual(database.backend.wal.journal.segment, manifest.identity.segment);
        }
    }
    if (exact_third) try std.testing.expectEqual(@as(u32, 3), database.backend.wal.journal.segment) else try std.testing.expect(database.backend.wal.journal.segment > 3);
    const sequence = (try database.status()).sequence;
    database.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "segments", options);
    defer reopened.close();
    const status = try reopened.status();
    try std.testing.expectEqual(sequence, status.sequence);
    var snapshot = try reopened.snapshot(1, status.context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings(value, snapshot.get("last").?);
}

test "database checkpoint on active segment replays later segments" {
    try segmentedCheckpointReopen(300, 400, false);
}

test "database checkpoint on segment one reopens after rolling to three" {
    try segmentedCheckpointReopen(1, 80, true);
}

test "database retires checkpoint segments over one hundred rolls and reopens without retired files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var options = test_options;
    options.journal.segment_bytes = 64 * 1024;
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retirement", options);
    defer database.close();
    const value = "v" ** 8192;
    for (0..100) |round| {
        const previous_segment = database.backend.wal.journal.segment;
        for (0..16) |_| {
            const status = try database.status();
            var request = try requestFor(&database, 1, .{ .batch = .{
                .branch_id = 1,
                .expected_head = status.sequence,
                .mutations = &.{.{ .put = .{ .key = "last", .value = value } }},
            } });
            std.mem.writeInt(u64, request.request_id[0..8], status.sequence + 1, .little);
            _ = try database.transact(status.store_id, request);
            if (database.backend.wal.journal.segment > previous_segment) break;
        }
        try std.testing.expect(database.backend.wal.journal.segment > previous_segment);
        // The first retirement fails after publication; the next retries it.
        if (round == 0) {
            const blocker = try database.backend.wal.journal.dir.createFile(std.testing.io, "retired", .{});
            blocker.close(std.testing.io);
        }
        const manifest = try database.publishCheckpoint("retirement");
        if (round == 0) {
            try std.testing.expectEqual(@as(u32, 1), database.backend.wal.journal.first_segment);
            try database.backend.wal.journal.dir.rename("retired", database.backend.wal.journal.dir, "blocker", std.testing.io);
        } else {
            try std.testing.expectEqual(manifest.identity.segment, database.backend.wal.journal.first_segment);
        }
    }
    const journal = &database.backend.wal.journal;
    var retired = try journal.dir.openDir(std.testing.io, "retired", .{});
    defer retired.close(std.testing.io);
    var k: u32 = 1;
    while (k <= journal.segment) : (k += 1) {
        var name_buf: [18]u8 = undefined;
        const name = try journal_segments.fileName(&name_buf, k);
        if (k < journal.first_segment) {
            try retired.access(std.testing.io, name, .{});
            try std.testing.expectError(error.FileNotFound, journal.dir.access(std.testing.io, name, .{}));
        } else {
            try journal.dir.access(std.testing.io, name, .{});
            try std.testing.expectError(error.FileNotFound, retired.access(std.testing.io, name, .{}));
        }
    }
    const sequence = (try database.status()).sequence;
    try journal.dir.rename("retired", journal.dir, "archived", std.testing.io);
    database.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retirement", options);
    defer reopened.close();
    try std.testing.expectEqual(sequence, (try reopened.status()).sequence);
}

test "database checkpoint retains captured segment when writer rolls before identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var options = test_options;
    options.journal.segment_bytes = 64 * 1024;
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "capture-roll", options);
    defer database.close();
    const Hook = struct {
        fn roll(db: *Database) !void {
            const segment = db.backend.wal.journal.segment;
            for (0..16) |_| {
                const status = try db.status();
                var request = try requestFor(db, 1, .{ .batch = .{
                    .branch_id = 1,
                    .expected_head = status.sequence,
                    .mutations = &.{.{ .put = .{ .key = "last", .value = "v" ** 8192 } }},
                } });
                std.mem.writeInt(u64, request.request_id[0..8], status.sequence + 1, .little);
                _ = try db.transact(status.store_id, request);
                if (db.backend.wal.journal.segment > segment) return;
            }
            return error.ExpectedSegmentRoll;
        }
    };
    // Capture a populated later segment so retirement also exercises its boundary.
    try Hook.roll(&database);
    const boundary_segment = database.backend.wal.journal.segment;
    var intended: ?checkpoint.Current = null;
    const manifest = try database.publishCheckpointWithHook("captureroll", &intended, Hook.roll);
    try std.testing.expectEqual(boundary_segment, manifest.identity.segment);
    try std.testing.expect(database.backend.wal.journal.segment > boundary_segment);
    const file = try database.backend.wal.journal.segmentFile(manifest.identity.segment);
    defer file.close(std.testing.io);
    try std.testing.expect((try file.stat(std.testing.io)).size >= manifest.identity.journal_offset);
    const hash = try checkpoint.hashFilePrefix(std.testing.io, file, manifest.identity.journal_offset);
    try std.testing.expectEqualSlices(u8, &manifest.identity.prefix_sha256, &hash);
    const sequence = (try database.status()).sequence;
    database.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "capture-roll", options);
    defer reopened.close();
    try std.testing.expectEqual(sequence, (try reopened.status()).sequence);
    var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("v" ** 8192, snapshot.get("last").?);
}

test "database segmented journal reopens before its first checkpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var options = test_options;
    options.journal.segment_bytes = 16 * 1024;
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "no-checkpoint", options);
    defer database.close();
    for (0..300) |i| {
        const status = try database.status();
        var request = try requestFor(&database, 1, .{ .batch = .{
            .branch_id = 1,
            .expected_head = status.sequence,
            .mutations = &.{.{ .put = .{ .key = "last", .value = if (i == 299) "final record" else "v" ** 200 } }},
        } });
        std.mem.writeInt(u64, request.request_id[0..8], @intCast(i + 1), .little);
        _ = try database.transact(status.store_id, request);
    }
    try std.testing.expect(database.backend.wal.journal.segment > 3);
    const sequence = (try database.status()).sequence;
    database.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "no-checkpoint", options);
    defer reopened.close();
    try std.testing.expectEqual(sequence, (try reopened.status()).sequence);
    {
        var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
        defer snapshot.deinit();
        try std.testing.expectEqualStrings("final record", snapshot.get("last").?);
    }
    _ = try reopened.publishCheckpoint("firstcheckpoint");
    reopened.close();
    var checkpointed = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "no-checkpoint", options);
    defer checkpointed.close();
    try std.testing.expectEqual(sequence, (try checkpointed.status()).sequence);
    var snapshot = try checkpointed.snapshot(1, (try checkpointed.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("final record", snapshot.get("last").?);
}
