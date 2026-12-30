//! Local, single-home transaction store. One writer owns the directory and
//! one mutex orders domain decisions. Arena objects are private staging data
//! until a checksummed slot selects a descriptor. No external effects run here.
const std = @import("std");
const Io = std.Io;
const A = std.mem.Allocator;
pub const types = @import("transaction_types.zig");
const t = types;
const g = t.grants;
pub const wire = @import("transaction_wire.zig");
pub const intent = @import("transaction_intent.zig");
const r = @import("transaction_records.zig");
const State = @import("transaction_state.zig").State;
const state_module = @import("transaction_state.zig");
const slots = @import("transaction_slots.zig");
const arena = @import("arena.zig");
const loose = @import("transaction_loose.zig");
const Batch = @import("transaction_batch.zig").Batch;
pub const space = @import("transaction_space.zig");
const dirs = @import("transaction_directory.zig");
const recovery = @import("transaction_recovery.zig");
const uploads = @import("large_upload.zig");
const home = @import("register_handover.zig");
const writer_recovery = @import("writer_recovery.zig");
pub const writer = @import("writer_fence.zig");
pub const CatchUp = writer_recovery.CatchUp;
pub const RemoteDonor = writer_recovery.RemoteDonor;
pub const Donor = @import("writer_donor.zig").Donor;
pub const prepareReplica = writer_recovery.prepare;
pub const prepareLearnedReplica = writer_recovery.prepareLearned;
const pages = @import("transaction_read.zig");
pub const Config = dirs.Config;
pub const ImportHistory = @import("replica_evidence.zig").History;
pub const ImportClaim = @import("replica_evidence.zig").Claim;
pub const ImportSource = @import("replica_evidence.zig").Source;
pub const Seed = dirs.Seed;
pub const create = dirs.create;
pub const createProtected = dirs.createProtected;
pub const inspectProtected = dirs.inspectProtected;
pub const Page = pages.Page;

/// Host-side capability. Only the authenticated host may construct Access.
/// authority identifies a policy, it is not a password. Never deserialize this
/// struct from a request. If present, the live policy must be local, bounded
/// and non-reentrant. A null policy grants the indicated whole-domain rights.
pub const Access = struct {
    scope: t.Scope,
    epoch: u64,
    /// Host-authenticated routing epoch. Reissue after cooperative acceptance.
    /// The immutable request retains its store epoch so an earlier answer
    /// can still be resolved and returned under current authorization.
    home_epoch: u64 = 1,
    client: t.Id,
    authority: t.Digest,
    read: bool = false,
    write: bool = false,
    maintain: bool = false,
    policy: ?Policy = null,
    /// Ephemeral, private to a typed registrar's submit path. Never put this
    /// on the wire, in a durable record or in caller-provided credentials.
    registrar: ?*const anyopaque = null,
};
pub const Policy = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, t.Id, t.Request) bool,
    /// A restricted host must explicitly permit and meter immutable staging.
    /// The callback may reserve the bytes against a persistent host quota.
    allow_stage: ?*const fn (*anyopaque, t.Id, usize) bool = null,
    /// Pure authorization for the guarded capacity profile. Perform any
    /// actual quota debit inside Provider.admit after successful reduction.
    check_stage: ?*const fn (*anyopaque, t.Id, usize) bool = null,
    allow_inspect: ?*const fn (*anyopaque, t.Id) bool = null,
};
pub const features = [_][]const u8{ "atomic-commit", "checkpoint", "external-intents", "grants", "pins", "read-at", "resolve", "retire", "rlo1", "watch" };
pub const Description = struct {
    scope: t.Scope,
    life: t.Id,
    epoch: u64,
    generation: u64,
    max_replies: u64,
    live_replies: u64,
    format: u16 = t.version,
    max_request: u32 = t.max_request,
    max_keys: u16 = t.max_keys,
    max_facts: u16 = t.max_facts,
    max_pins: u16 = t.max_pins,
    max_allocations: u16 = t.max_allocations,
    durable: bool = true,
    accepted: []const []const u8 = &features,
    /// When nonzero the exact window feature follows the static names.
    public_window: u64 = 0,
};
pub const Result = struct {
    bytes: []u8,
    generation: u64,
    replayed: bool,
    pub fn deinit(self: Result, a: A) void {
        a.free(self.bytes);
    }
};
/// Local evidence for a supervisor. A null successor denotes an exact prior
/// decision at the selected base. Use resolve to retrieve a committed receipt.
pub const Proposal = struct { base: slots.Slot, successor: ?slots.Slot, resolve: t.Resolve };
pub const Checkpoint = struct { generation: u64, root: t.Hash, streams: ?t.Hash, clients: ?t.Hash, request_digest: t.Digest };
pub const Event = union(enum) { advanced: u64, refresh: u64, closed };
pub const StoredFact = struct {
    sequence: u64,
    kind: u16,
    schema: u16,
    payload: t.Hash,
    previous: ?t.Hash,
    hash: t.Hash,
};
pub const Transition = struct {
    result: Result,
    may_dispatch: bool,
    pub fn deinit(self: Transition, a: A) void {
        self.result.deinit(a);
    }
};

pub fn open(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config) !Store {
    return openChecked(a, io, parent, leaf, config, null, null, null, null);
}

/// Bring a gated domain to its certified prefix using trusted independent
/// copies. A verified prefix is necessary but never sufficient to activate.
pub fn openRecovering(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, inputs: CatchUp) !Store {
    if (config.writer == null) return error.WriterRequired;
    return openChecked(a, io, parent, leaf, config, null, inputs, null, null);
}

pub const checkpoint_image = @import("transaction_checkpoint.zig");
pub const Audit = recovery.Audit;
pub const Report = recovery.Report;
pub const WorkBudget = recovery.WorkBudget;
pub const WorkUsage = recovery.WorkUsage;
pub const AuditRequest = struct { audit: Audit, report: *Report };
const keeper_module = @import("transaction_keeper.zig");
pub const Keeper = keeper_module.Keeper;
pub const RetentionLimits = keeper_module.Limits;
pub const certifyCheckpoint = keeper_module.certify;
pub const renewCheckpoint = keeper_module.renew;
pub const restoreCheckpoint = keeper_module.restore;
pub const Certified = struct {
    keeper: *Keeper,
    policy: t.Digest,
    max_tail: u64,
    limits: WorkBudget,
    /// During this exclusive open, reuse up to 128 full loose objects of up
    /// to 1 KiB after a matching current file stamp. Work charges and digest
    /// checks still apply. New media errors or corruption can go undetected
    /// on a skipped read. The live store discards these copies.
    reuse_verified_objects: bool = false,
};

/// Open the selected local cut against an already verified immutable prefix.
/// The returned store retains the keeper through its last reader. No fallback
/// to unbounded recovery on any failure. The caller owns its original ref.
pub fn openCertified(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, request: Certified, usage: *WorkUsage) !Store {
    return openBound(a, io, parent, leaf, config, .{ .resident = request.keeper }, request.policy, request.max_tail, request.limits, request.reuse_verified_objects, usage);
}

const handoff_module = @import("transaction_checkpoint_handoff.zig");
pub const Handoff = handoff_module.Handoff;
pub const HandoffTicket = handoff_module.Ticket;
pub const lendCheckpoint = handoff_module.lend;
pub const restoreHandoff = handoff_module.restore;
pub const adoptCheckpoint = handoff_module.adopt;
pub const renewHandoff = keeper_module.renewHandoff;
pub const Handed = struct {
    handoff: *Handoff,
    policy: t.Digest,
    max_tail: u64,
    limits: WorkBudget,
    /// Same exclusive-open loose read reuse as Certified.reuse_verified_objects,
    /// including the bound, work charges, and reduced detection of media errors.
    reuse_verified_objects: bool = false,
};

/// An indexed handoff supplies verified objects on demand without restoring
/// the entire prefix into this process. A successful store owns its own ref.
pub fn openHandoff(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, request: Handed, usage: *WorkUsage) !Store {
    return openBound(a, io, parent, leaf, config, .{ .indexed = request.handoff }, request.policy, request.max_tail, request.limits, request.reuse_verified_objects, usage);
}

fn openBound(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, binding: keeper_module.Binding, policy: t.Digest, max_tail: u64, limits: WorkBudget, reuse_verified_objects: bool, usage: *WorkUsage) !Store {
    var work = recovery.OpenWork.init(limits, usage);
    try keeper_module.supported(config);
    if (max_tail > keeper_module.max_tail) return error.CheckpointTailExceeded;
    if (!std.meta.eql(binding.base().policy, policy)) return error.CheckpointPolicyMismatch;
    try binding.retain();
    errdefer binding.release();
    work.keeper = binding;
    work.max_tail = max_tail;
    var cache: ?loose.ReplayCache = if (reuse_verified_objects) loose.ReplayCache.init(a) else null;
    defer if (cache) |*active| active.deinit();
    return openChecked(a, io, parent, leaf, config, null, null, &work, if (cache) |*active| active else null) catch |err| {
        if (work.meter.exhausted) return error.ReopenBudgetExceeded;
        return err;
    };
}

/// Compare a proposed checkpoint with full recovery, then independently
/// replay the tail under the same writer lock. No external bytes can grant
/// authority to skip verification of an older page or historical admission.
pub fn openAudited(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, audit: Audit, report: *Report) !Store {
    var pending: Report = .{};
    const result = try openChecked(a, io, parent, leaf, config, .{ .audit = audit, .report = &pending }, null, null, null);
    report.* = pending;
    return result;
}

/// Run the same verified local open with a caller-provided loose-object
/// budget. An optional checkpoint audit shares this budget with full
/// recovery and the subsequent debt scans. No live handle is admitted after
/// exhaustion. Usage includes work done on failed attempts.
pub fn openBudgeted(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, limits: WorkBudget, usage: *WorkUsage, audit: ?AuditRequest) !Store {
    var work = recovery.OpenWork.init(limits, usage);
    // Alternate modes can do reads, repairs or certificate lookups outside
    // this arena meter. Require a separate budget contract for those modes.
    if (config.writer != null or config.collection_enabled or config.space != null or config.import_history != null)
        return error.UnsupportedReopenBudget;
    var pending: Report = .{};
    const review: ?AuditRequest = if (audit) |request| .{ .audit = request.audit, .report = &pending } else null;
    const result = openChecked(a, io, parent, leaf, config, review, null, &work, null) catch |err| {
        if (work.meter.exhausted) return error.ReopenBudgetExceeded;
        return err;
    };
    if (audit) |request| request.report.* = pending;
    return result;
}

fn openChecked(a: A, io: Io, parent: Io.Dir, leaf: []const u8, config: Config, audit: ?AuditRequest, inputs: ?CatchUp, work: ?*recovery.OpenWork, replay_cache: ?*loose.ReplayCache) !Store {
    if (replay_cache != null and (audit != null or inputs != null or config.writer != null or work == null or work.?.keeper == null))
        return error.UnsupportedReopenBudget;
    var before = config;
    // The highest floor applies to the certified result, including after
    // restoring an older image. Never serve the unverified local prefix.
    if (config.writer != null) before.minimum_generation = 0;
    var dir = try dirs.open(a, io, parent, leaf, before);
    errdefer dir.close(io);
    if (work) |tracker| {
        const profile = dir.data.options.transaction orelse return error.UnsupportedReopenBudget;
        if (profile.meter != null or profile.pull != null or profile.authorize != null or profile.batch != null or
            profile.replay_cache != null or profile.guarded or dir.data.options.pack or dir.data.packs != null or dir.data.options.redaction)
            return error.UnsupportedReopenBudget;
        dir.data.options.transaction.?.meter = &tracker.meter;
        if (tracker.keeper) |keeper| {
            try keeper.check(dir.dir);
            keeper.install(&dir.data.options.transaction.?);
            dir.data.options.transaction.?.replay_cache = replay_cache;
        }
    }
    const before_generation = dir.slot.generation;
    if (config.writer != null) try writer_recovery.reconcile(a, io, &dir, config, inputs);
    // Reconcile covers dependencies before every advance and every donor
    // walk. A plain open at the current cut still needs to finish a
    // possible interrupted same-cut repair before acquiring a new life.
    const cover_current = config.writer != null and inputs == null and dir.slot.generation == before_generation;
    var coverage: writer_recovery.Coverage = .{};
    if (cover_current) {
        if (work != null) return error.UnsupportedReopenBudget;
        coverage.track(&dir);
    }
    const cut = if (audit) |review|
        try recovery.compareOpen(a, &dir, config, review.audit, review.report, work)
    else
        try recovery.recoverOpen(a, &dir, config, work);
    errdefer a.free(cut.rows);
    const view = State{ .a = a, .data = &dir.data, .head = cut.head, .hash = dir.slot.descriptor, .rows = cut.rows, .max_replies = config.max_replies };
    const part_debt = parts: {
        defer if (work) |tracker| tracker.account(.pending_parts);
        break :parts try uploads.pendingParts(view);
    };
    const pin_debt = pins: {
        defer if (work) |tracker| tracker.account(.reader_pins);
        break :pins try readerDebt(view);
    };
    if (config.space) |provider| {
        const debt: space.Debt = .{ .grants = cut.finish_debt, .intents = cut.intent_debt, .unbound_parts = part_debt, .reader_pins = pin_debt };
        try provider.require(.{
            .kind = .reopen,
            .scope = config.scope,
            .epoch = config.epoch,
            .generation = cut.head.generation,
            .descriptor = dir.slot.descriptor,
            .target = dir.slot.descriptor,
            .allocation_unit = provider.allocation_unit,
            .writes = .{},
            .before = debt,
            .after = debt,
        });
    }
    var home_epoch: u64 = 1;
    if (config.writer != null) {
        if ((try home.cut(view, dir.genesis)).record) |rec| {
            if (cut.home_sealed != (rec.action == .seal)) return error.Corrupt;
            home_epoch = rec.epoch;
        } else if (cut.home_sealed) return error.Corrupt;
    }
    if (work) |tracker| if (tracker.meter.exhausted) return error.ReopenBudgetExceeded;
    if (cover_current) {
        dir.data.options.transaction.?.meter = null;
        try coverage.sync(&dir);
    }
    try slots.confirm(io, dir.dir, dir.slot);
    if (work) |tracker| if (tracker.keeper) |keeper| try keeper.check(dir.dir);
    var life: t.Id = undefined;
    if (config.writer) |gate| {
        try io.randomSecure(&life);
        if (std.mem.allEqual(u8, &life, 0)) return error.InvalidLife;
        const origin = writer_recovery.identity(&dir, config);
        try gate.acquire(gate.context, origin, dir.slot, life);
        errdefer gate.release(gate.context, origin, life);
        if (!try gate.check(gate.context, origin, dir.slot, life)) return error.WriterFenced;
    } else io.random(&life);
    if (work != null) {
        dir.data.options.transaction.?.meter = null;
        dir.data.options.transaction.?.replay_cache = null;
    }
    return .{ .a = a, .io = io, .directory = dir, .config = config, .head = cut.head, .rows = cut.rows, .life = life, .public_window = cut.public_window, .intent_debt = cut.intent_debt, .finish_debt = cut.finish_debt, .part_debt = part_debt, .pin_debt = pin_debt, .home_sealed = cut.home_sealed, .home_epoch = home_epoch, .keeper = if (work) |w| w.keeper else null, .max_tail = if (work) |w| w.max_tail else 0 };
}

// Reader pins survive their process. Recompute release obligations from the
// selected immutable pin tree, including pins whose receipts have retired.
fn readerDebt(view: State) !u128 {
    const Scan = struct {
        active: u128 = 0,
        fn visit(self: *@This(), key: []const u8, value: []const u8) anyerror!bool {
            if (key.len != @sizeOf(t.Id)) return error.Corrupt;
            const pin = try r.parsePin(key[0..16].*, value);
            if (pin.kind == .rlo1 and pin.op == .acquire) self.active += 1;
            return true;
        }
    };
    var scan: Scan = .{};
    try view.tree(.pins).walk(view.a, null, &scan, Scan.visit);
    return scan.active;
}

pub const Store = struct {
    keeper: ?keeper_module.Binding = null,
    max_tail: u64 = 0,
    a: A,
    io: Io,
    directory: dirs.Directory,
    config: Config,
    life: t.Id,
    public_window: u64,
    head: r.Descriptor,
    rows: []g.Row,
    intent_debt: u64,
    finish_debt: u64,
    part_debt: u128,
    pin_debt: u128,
    home_sealed: bool = false,
    home_epoch: u64 = 1,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    stopped: bool = false,
    fenced: bool = false,
    hook: ?slots.Hook = null,

    /// Stop new admission and wake parked watchers before joining callers.
    pub fn stop(self: *Store) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.stopped = true;
        self.changed.broadcast(self.io);
    }

    /// Ask parked watches to recheck the host's live policy without
    /// synthesizing a generation. Used on session replacement or revocation.
    pub fn policyChanged(self: *Store) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.changed.broadcast(self.io);
    }

    /// The owner must join users of this handle before destroying it.
    pub fn close(self: *Store) void {
        self.stop();
        if (self.config.writer) |gate| gate.release(gate.context, writer_recovery.identity(&self.directory, self.config), self.life);
        self.a.free(self.rows);
        self.directory.close(self.io);
        if (self.keeper) |keeper| keeper.release();
    }

    fn state(self: *Store) State {
        return .{ .a = self.a, .data = &self.directory.data, .head = self.head, .hash = self.directory.slot.descriptor, .rows = self.rows, .max_replies = self.config.max_replies, .intent_debt = self.intent_debt, .finish_debt = self.finish_debt, .import_history = self.config.import_history, .home_sealed = self.home_sealed };
    }

    fn check(self: *Store, access: Access) !void {
        if (!access.scope.eql(self.config.scope) or !std.meta.eql(access.authority, self.config.authority)) return error.AccessDenied;
        if (access.epoch != self.config.epoch) return error.StaleEpoch;
        if (self.stopped) return error.Closed;
        if (self.fenced) return error.OutcomeUnknown;
        if (self.keeper) |keeper| keeper.check(self.directory.dir) catch |err| {
            self.fence();
            return err;
        };
        if (self.config.writer) |gate| {
            const origin = writer_recovery.identity(&self.directory, self.config);
            if (!(gate.check(gate.context, origin, self.directory.slot, self.life) catch false)) {
                self.fence();
                return error.WriterFenced;
            }
        }
    }

    fn authorize(self: *Store, access: Access, request: t.Request) !void {
        try self.check(access);
        if (!access.read or !request.scope().eql(access.scope)) return error.AccessDenied;
        try wire.validate(request);
        switch (request) {
            .commit => |q| {
                if (!std.meta.eql(q.client, access.client) or !access.write or
                    (!access.maintain and intent.requiresMaintenance(q))) return error.AccessDenied;
                const permit = if (access.maintain) access.registrar else null;
                if (!@import("large_upload.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("custody_journal.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("scrub.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("writer_witness.zig").authorized(q, permit)) return error.AccessDenied;
                if (!home.authorized(q, permit)) return error.AccessDenied;
                if (!@import("upgrade_journal.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("rotation_guard.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("register_projection.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("register_floor.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("register_vote.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("register_replica.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("../service/pipe_counters.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("../service/pipe_meter.zig").authorized(q, permit)) return error.AccessDenied;
                if (!@import("../service/pipe_registry.zig").authorized(q, permit)) return error.AccessDenied;
                if (@import("replica_evidence.zig").reserved(q) and
                    !@import("replica_import.zig").registered(permit)) return error.AccessDenied;
            },
            .retire => |q| if (!std.meta.eql(q.client, access.client) or !access.write) return error.AccessDenied,
            .resolve => |q| if (!std.meta.eql(q.client, access.client)) return error.AccessDenied,
            .checkpoint => if (!access.maintain) return error.AccessDenied,
            else => {},
        }
        if (access.policy) |p| if (!p.allow(p.context, access.client, request)) return error.AccessDenied;
    }

    pub fn describe(self: *Store, access: Access, q: t.Describe) !Description {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.authorize(access, .{ .describe = q });
        if (q.reader_floor > t.version or q.writer_floor > t.version) return error.VersionUnsupported;
        for (q.required) |name| {
            if (self.public_window != 0 and std.mem.eql(u8, name, &t.windowFeature(self.public_window))) continue;
            for (features) |present| {
                if (std.mem.eql(u8, present, name)) break;
            } else return error.FeatureUnsupported;
        }
        return .{ .scope = self.config.scope, .life = self.life, .epoch = self.head.epoch, .generation = self.head.generation, .max_replies = self.config.max_replies, .live_replies = self.head.live_replies, .public_window = self.public_window };
    }

    /// Exclusive loose storage with no sweeping. The object has no visible
    /// association with a key, fact, pin or operation until publication.
    pub fn stage(self: *Store, access: Access, bytes: []const u8) !t.Hash {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        return self.stageLocked(access, bytes);
    }

    fn fresh(self: *Store, access: Access) !void {
        return self.freshDecision(access, false);
    }

    fn freshDecision(self: *Store, access: Access, is_checkpoint: bool) !void {
        if (self.keeper) |keeper| try keeper_module.permitNext(self.head.generation - keeper.base().head.generation, self.max_tail, is_checkpoint);
        if (self.config.writer) |gate| if (gate.read_only) return error.ReadOnlyReplica;
        if (self.home_sealed and !home.accepting(access.registrar)) return error.HomeSealed;
        if (!home.registrar(access.registrar) and self.home_epoch != access.home_epoch) return error.StaleEpoch;
    }

    fn authorizeStage(self: *Store, access: Access, bytes: []const u8) !void {
        try self.check(access);
        if (!access.write) return error.AccessDenied;
        try self.fresh(access);
        if (bytes.len > self.directory.data.options.max_blob_bytes) return error.BlobTooLarge;
        if (access.policy) |p| {
            const allow = (if (self.config.space != null) p.check_stage else p.allow_stage) orelse return error.AccessDenied;
            if (!allow(p.context, access.client, bytes.len)) return error.AccessDenied;
        }
    }

    fn debt(self: *const Store) space.Debt {
        return .{ .grants = self.finish_debt, .intents = self.intent_debt, .unbound_parts = self.part_debt, .reader_pins = self.pin_debt };
    }

    const Staging = @FieldType(space.Proposal, "staging");

    fn requireSpace(self: *const Store, provider: space.Provider, kind: space.Proposal.Kind, target: t.Hash, cost: space.Cost, after: space.Debt, staging: Staging) !void {
        try provider.require(.{
            .kind = kind,
            .scope = self.config.scope,
            .epoch = self.config.epoch,
            .generation = self.head.generation,
            .descriptor = self.directory.slot.descriptor,
            .target = target,
            .allocation_unit = provider.allocation_unit,
            .writes = cost,
            .staging = staging,
            .before = self.debt(),
            .after = after,
        });
    }

    fn stageLocked(self: *Store, access: Access, bytes: []const u8) !t.Hash {
        try self.authorizeStage(access, bytes);
        if (self.config.space) |provider| {
            const hash = arena.blake3Multihash(bytes);
            var estimate: space.Estimate = .{};
            try estimate.object(provider.allocation_unit, hash, bytes.len);
            try self.requireSpace(provider, .stage, hash, estimate.cost, self.debt(), .{ .client = access.client, .bytes = bytes.len });
        }
        return self.putObject(bytes);
    }

    fn putObject(self: *Store, bytes: []const u8) !t.Hash {
        const backing = &self.directory.data;
        // A retained reader always observes the original immutable options.
        // No handle to this writer view escapes the authorized call.
        var writer_view: arena.Arena = undefined;
        const destination = if (self.config.space != null) blk: {
            std.debug.assert(backing.options.transaction.?.guarded);
            writer_view = .{ .allocator = self.a, .io = backing.io, .dir = backing.dir, .options = backing.options, .fault = backing.fault };
            writer_view.options.transaction.?.guarded = false;
            break :blk &writer_view;
        } else backing;
        defer if (destination == &writer_view) {
            backing.fault = writer_view.fault;
        };
        return destination.put(bytes) catch |err| {
            if (err == error.Corrupt) self.fence();
            return err;
        };
    }

    /// A guarded reducer sees its own uncommitted pages, including intermediate
    /// AVL roots. The published Arena and its retained readers never share the
    /// batch pointer. Replay continues to require real, authenticated files.
    fn prepare(self: *Store, live: State, request: t.Request, raw: []const u8, inline_reply: ?[]const u8, parts: u128) !state_module.Change {
        const provider = self.config.space orelse return live.reduce(request, raw);
        var batch = Batch.init(self.a);
        defer batch.deinit();
        const backing = &self.directory.data;
        var view = arena.Arena{ .allocator = self.a, .io = self.io, .dir = backing.dir, .options = backing.options };
        view.options.transaction = .{ .batch = &batch };
        if (inline_reply) |bytes| _ = try view.put(bytes);
        var pending = live;
        pending.data = &view;
        const next = try pending.reduce(request, raw);
        errdefer next.deinit(self.a);
        var estimate: space.Estimate = .{};
        for (batch.entries()) |entry| try estimate.object(provider.allocation_unit, entry.hash, entry.bytes.len);
        try estimate.publication(provider.allocation_unit);
        const kind: space.Proposal.Kind = switch (request) {
            .commit => .commit,
            .retire => .retire,
            .checkpoint => .checkpoint,
            else => unreachable,
        };
        try self.requireSpace(provider, kind, next.hash, estimate.cost, .{
            .grants = next.finish_debt,
            .intents = next.intent_debt,
            .unbound_parts = parts,
            .reader_pins = if (request == .commit) next.pin_debt else self.pin_debt,
        }, if (inline_reply) |bytes| .{ .client = request.commit.client, .bytes = bytes.len } else null);
        for (batch.entries()) |entry| {
            const written = try self.putObject(entry.bytes);
            if (!std.meta.eql(written, entry.hash)) {
                self.fence();
                return error.Corrupt;
            }
        }
        return next;
    }

    fn fence(self: *Store) void {
        self.fenced = true;
        self.changed.broadcast(self.io);
    }

    // Missing data is damage only after a committed index has named it.
    // A caller may legitimately ask about an absent key or unstaged blob.
    fn committedFailure(self: *Store, err: anyerror) anyerror {
        switch (err) {
            error.NotFound, error.Corrupt, error.Redacted => {
                self.fence();
                return error.Corrupt;
            },
            else => return err,
        }
    }

    fn successor(self: *const Store, next: *const state_module.Change) slots.Slot {
        return .{ .scope = self.head.scope, .epoch = self.head.epoch, .generation = next.head.generation, .descriptor = next.hash, .previous = next.head.previous };
    }

    fn publish(self: *Store, next: *state_module.Change) !void {
        if (self.keeper) |keeper| {
            try keeper_module.permitNext(self.head.generation - keeper.base().head.generation, self.max_tail, next.head.op == .checkpoint);
            keeper.check(self.directory.dir) catch |err| {
                self.fence();
                return err;
            };
        }
        const epoch = if (self.home_sealed) try std.math.add(u64, self.home_epoch, 1) else self.home_epoch;
        const s = self.successor(next);
        if (self.config.writer) |gate| {
            const origin = writer_recovery.identity(&self.directory, self.config);
            try writer_recovery.cover(&self.directory, s.descriptor);
            // Once the external decision is attempted a lost reply is
            // indistinguishable from acceptance. Reconcile before any retry.
            gate.decide(gate.context, origin, self.directory.slot, self.life, s) catch {
                self.fence();
                return error.OutcomeUnknown;
            };
        }
        slots.publish(self.io, self.directory.dir, self.directory.slot, s, self.hook) catch {
            self.fence();
            return error.OutcomeUnknown;
        };
        // There must be no more fallible work between the barrier and handoff.
        self.directory.slot = s;
        self.head = next.head;
        self.home_sealed = next.home_sealed;
        self.home_epoch = epoch;
        self.intent_debt = next.intent_debt;
        self.finish_debt = next.finish_debt;
        if (next.rows) |rows| {
            self.a.free(self.rows);
            self.rows = rows;
            next.rows = null;
        }
        self.changed.broadcast(self.io);
    }

    /// State handoff is already complete and the slot may be durable. Never
    /// claim rejection after loss of the archive at the publication boundary.
    fn confirmCustody(self: *Store) !void {
        if (self.keeper) |keeper| keeper.check(self.directory.dir) catch {
            self.fence();
            return error.OutcomeUnknown;
        };
    }

    fn saved(self: *Store, client: t.Id, serial: u64, digest: t.Digest, exact: ?[]const u8) !?Result {
        const snapshot = self.state();
        const prior = (snapshot.prior(client, serial, digest, exact) catch |err| return self.committedFailure(err)) orelse return null;
        const bytes = snapshot.receipt(prior) catch |err| return self.committedFailure(err);
        return .{ .bytes = bytes, .generation = prior.generation, .replayed = true };
    }

    pub fn commit(self: *Store, access: Access, q: t.Commit) !Result {
        return self.submit(access, q, null, null, null);
    }

    /// Meter immutable reply bytes only for a new request. An accepted
    /// operation remains retrievable with no remaining staging credit.
    pub fn commitWithReply(self: *Store, access: Access, q: t.Commit, payload: []const u8) !Result {
        return self.submit(access, q, payload, null, null);
    }

    /// Additional veto for a fresh local decision. Run under the store
    /// lock after preparation, including any capacity debit. The callback
    /// must be pure and non-reentrant. It cannot grant access, refund
    /// staging or replace a pinned external authority through publication.
    pub const PublicationCheck = struct {
        context: *const anyopaque,
        valid: *const fn (*const anyopaque) bool,
    };

    pub fn commitWithReplyChecked(self: *Store, access: Access, q: t.Commit, payload: []const u8, guard: PublicationCheck) !Result {
        return self.submit(access, q, payload, null, guard);
    }

    /// Stage and cover a successor of the exact selected cut on a fully
    /// recovered protected writer. The selected cut and replay state stay
    /// fixed. The supervisor arranges any peer work after this call and
    /// revalidates the base and authority before decision.
    /// Authority checks and policy callbacks must be local, bounded and
    /// non-reentrant. The final guard is a pure veto for fresh proposals.
    /// Fresh attempts can debit staging even after an identical stage or on
    /// a later veto. Exact selected replays skip staging and the guard.
    /// Guarded capacity and protected writer configurations remain mutually
    /// exclusive at open. Preparation shares normal capacity admission.
    pub fn prepareProposal(self: *Store, access: Access, expected: slots.Slot, q: t.Commit, payload: []const u8, guard: PublicationCheck) !Proposal {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const gate = self.config.writer orelse return error.WriterRequired;
        if (gate.read_only) return error.ReadOnlyReplica;
        var caller = access;
        caller.registrar = null;
        const request: t.Request = .{ .commit = q };
        try self.authorize(caller, request);
        const base = self.directory.slot;
        if (!std.meta.eql(expected, base)) return error.CompareFailed;
        try self.validateReplyPayload(q.reply, payload);
        const raw = try wire.encode(self.a, request);
        defer self.a.free(raw);
        const identity: t.Resolve = .{ .scope = q.scope, .client = q.client, .serial = q.serial, .digest = wire.digest(raw) };
        if (try self.saved(q.client, q.serial, identity.digest, raw)) |found| {
            found.deinit(self.a);
            return .{ .base = base, .successor = null, .resolve = identity };
        }
        const pending = try self.prepareCommit(caller, request, raw, payload, null);
        defer pending.change.deinit(self.a);
        const candidate = self.successor(&pending.change);
        try writer_recovery.cover(&self.directory, candidate.descriptor);
        try self.authorize(caller, request);
        try self.fresh(caller);
        if (!guard.valid(guard.context)) return error.AccessDenied;
        return .{ .base = base, .successor = candidate, .resolve = identity };
    }

    /// Only the registered recipient may attach the signed evidence. Charge
    /// both immutable objects after resolving any previous exact decision.
    pub fn acceptHome(self: *Store, access: Access, q: t.Commit, payload: []const u8, offer: []const u8) !Result {
        if (!access.maintain or !home.accepting(access.registrar)) return error.AccessDenied;
        return self.submit(access, q, payload, offer, null);
    }

    fn validateReplyPayload(self: *const Store, reply: t.Hash, payload: ?[]const u8) !void {
        if (payload) |bytes| {
            if (bytes.len > self.directory.data.options.max_blob_bytes) return error.BlobTooLarge;
            if (!std.meta.eql(arena.blake3Multihash(bytes), reply)) return error.AddressMismatch;
        }
    }

    const PreparedCommit = struct { change: state_module.Change, parts: u128 };

    fn prepareCommit(self: *Store, access: Access, request: t.Request, raw: []const u8, payload: ?[]const u8, offer: ?[]const u8) !PreparedCommit {
        const q = request.commit;
        try self.fresh(access);
        if (self.home_sealed != (offer != null)) return error.HomeSealed;
        const parts = uploads.nextPending(self, self.state(), q, payload) catch |err| return self.committedFailure(err);
        if (payload) |bytes| {
            const c = self.state().client(q.client) catch |err| return self.committedFailure(err);
            if (q.serial - 1 != c.last) return error.SerialGap;
            if (q.epoch != self.head.epoch) return error.StaleEpoch;
            if (offer) |signed| _ = try self.stageLocked(access, signed);
            if (self.config.space != null) {
                try self.authorizeStage(access, bytes);
            } else {
                _ = try self.stageLocked(access, bytes);
            }
        }
        // Live admission only. Historical cuts may have overcommitted their
        // upload window. Let them shed obligations, never increase the gap.
        var live = self.state();
        const previous = self.part_debt + self.pin_debt + self.head.live_replies + self.intent_debt + self.finish_debt + @as(u128, @intFromBool(self.home_sealed));
        live.window = .{ .capacity = @max(previous, self.config.max_replies), .unbound_parts = parts, .active_pins = self.pin_debt };
        return .{ .change = try self.prepare(live, request, raw, payload, parts), .parts = parts };
    }

    fn submit(self: *Store, access: Access, q: t.Commit, payload: ?[]const u8, offer: ?[]const u8, guard: ?PublicationCheck) !Result {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const request: t.Request = .{ .commit = q };
        try self.authorize(access, request);
        try self.validateReplyPayload(q.reply, payload);
        const raw = try wire.encode(self.a, request);
        defer self.a.free(raw);
        if (try self.saved(q.client, q.serial, wire.digest(raw), raw)) |found| return found;
        var pending = try self.prepareCommit(access, request, raw, payload, offer);
        errdefer pending.change.deinit(self.a);
        if (guard) |gating| if (!gating.valid(gating.context)) return error.AccessDenied;
        try self.publish(&pending.change);
        self.part_debt = pending.parts;
        self.pin_debt = pending.change.pin_debt;
        try self.confirmCustody();
        return .{ .bytes = pending.change.reply.?, .generation = pending.change.head.generation, .replayed = false };
    }

    /// A null result is definitive absence at this serialized home cut.
    /// Fenced and stopped handles never claim absence.
    pub fn resolve(self: *Store, access: Access, q: t.Resolve) !?Result {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.authorize(access, .{ .resolve = q });
        return self.saved(q.client, q.serial, q.digest, null);
    }

    /// Dedicated registrars can discard their own acknowledged replies in
    /// bounded batches. This inspection never advances a floor.
    pub fn clientWindow(self: *Store, access: Access) !r.Client {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        if (!access.maintain) return error.AccessDenied;
        return self.state().client(access.client) catch |err| return self.committedFailure(err);
    }

    pub fn retire(self: *Store, access: Access, q: t.Retire) !u64 {
        return self.retireChecked(access, q, null);
    }

    /// Apply the same final veto as a guarded append without repeating
    /// capacity admission. A veto leaves the prior client floor selected.
    pub fn retireChecked(self: *Store, access: Access, q: t.Retire, guard: ?PublicationCheck) !u64 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const request: t.Request = .{ .retire = q };
        try self.authorize(access, request);
        try self.fresh(access);
        const raw = try wire.encode(self.a, request);
        defer self.a.free(raw);
        var next = self.prepare(self.state(), request, raw, null, self.part_debt) catch |err| return self.committedFailure(err);
        defer next.deinit(self.a);
        if (guard) |gating| if (!gating.valid(gating.context)) return error.AccessDenied;
        try self.publish(&next);
        try self.confirmCustody();
        return next.head.generation;
    }

    pub fn checkpoint(self: *Store, access: Access, q: t.Checkpoint) !Checkpoint {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const request: t.Request = .{ .checkpoint = q };
        try self.authorize(access, request);
        try self.freshDecision(access, true);
        const raw = try wire.encode(self.a, request);
        defer self.a.free(raw);
        var next = try self.prepare(self.state(), request, raw, null, self.part_debt);
        defer next.deinit(self.a);
        // Verify the exact candidate by replaying through its proposed slot.
        // Borrow the underlying storage, do not open a second writer.
        var candidate = self.directory;
        candidate.slot = .{ .scope = self.head.scope, .epoch = self.head.epoch, .generation = next.head.generation, .descriptor = next.hash, .previous = next.head.previous };
        const cut = recovery.recover(self.a, &candidate, self.config) catch |err| {
            if (err == error.Corrupt) self.fence();
            return err;
        };
        defer self.a.free(cut.rows);
        try self.publish(&next);
        try self.confirmCustody();
        return .{ .generation = next.head.generation, .root = next.hash, .request_digest = next.head.digest, .streams = next.head.roots[@intFromEnum(r.Table.streams)], .clients = next.head.roots[@intFromEnum(r.Table.clients)] };
    }

    /// Export only the exact published checkpoint chosen by the caller.
    /// A later decision, including another checkpoint, invalidates the cut.
    pub fn checkpointImage(self: *Store, access: Access, cut: Checkpoint, policy: t.Digest) ![checkpoint_image.size]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        if (self.head.op != .checkpoint or self.head.generation != cut.generation or
            !std.meta.eql(self.directory.slot.descriptor, cut.root) or !std.meta.eql(self.head.digest, cut.request_digest) or
            !std.meta.eql(self.head.roots[@intFromEnum(r.Table.streams)], cut.streams) or
            !std.meta.eql(self.head.roots[@intFromEnum(r.Table.clients)], cut.clients)) return error.StaleGeneration;
        const image: checkpoint_image.Image = .{
            .genesis = self.directory.genesis,
            .authority = self.config.authority,
            .max_replies = self.config.max_replies,
            .head = self.head,
            .intent_debt = self.intent_debt,
            .finish_debt = self.finish_debt,
            .policy = policy,
        };
        return image.encode();
    }

    pub fn readAt(self: *Store, access: Access, q: t.ReadAt) !Page {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.authorize(access, .{ .read_at = q });
        if (q.generation < t.publicFloor(self.head.generation, self.public_window)) return error.GenerationExpired;
        var snapshot = self.state();
        if (q.generation != self.head.generation) {
            const address = snapshot.history(q.generation) catch |err| return self.committedFailure(err);
            snapshot.head = state_module.descriptor(snapshot.data, self.a, address, q.scope, self.head.epoch, q.generation) catch |err| return self.committedFailure(err);
        }
        return pages.read(self.a, snapshot.tree(.keys), q) catch |err| return self.committedFailure(err);
    }

    /// Coalescing is intentional. Any domain change can wake an interested
    /// consumer, which always refreshes its requested subset at the new cut.
    pub fn watch(self: *Store, access: Access, q: t.Watch) !Event {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        while (true) {
            self.authorize(access, .{ .watch = q }) catch |err| switch (err) {
                error.Closed => return .closed,
                else => return err,
            };
            if (!std.meta.eql(q.life, self.life) or q.after > self.head.generation or
                q.after < t.publicFloor(self.head.generation, self.public_window)) return .{ .refresh = self.head.generation };
            if (q.after < self.head.generation) return .{ .advanced = self.head.generation };
            try self.changed.wait(self.io, &self.mutex);
        }
    }

    /// Validate a local meter's previously reserved wire allowance against
    /// the current writer and home before using any part of the block.
    pub fn checkPipeMeter(self: *Store, access: Access) !t.Id {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.config.writer == null) return error.WriterRequired;
        try self.inspect(access);
        if (!access.write or access.policy != null) return error.AccessDenied;
        try self.fresh(access);
        return self.life;
    }

    /// Enrollment decisions and wire allowances require the same protected
    /// local owner and current writer. Their private registrars remain distinct.
    pub fn checkPipeRegistry(self: *Store, access: Access) !void {
        _ = try self.checkPipeMeter(access);
    }

    fn inspect(self: *Store, access: Access) !void {
        try self.check(access);
        if (!access.read or !access.maintain) return error.AccessDenied;
        if (access.policy) |p| {
            const allow = p.allow_inspect orelse return error.AccessDenied;
            if (!allow(p.context, access.client)) return error.AccessDenied;
        }
    }

    /// The caller can select a generation but never supply its descriptor,
    /// predecessor or register binding. All three come from one locked cut.
    pub fn registerCut(self: *Store, access: Access, generation: ?u64) !home.Cut {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        if (self.config.writer == null) return error.WriterRequired;
        const n = generation orelse self.head.generation;
        try self.authorize(access, .{ .read_at = .{ .scope = access.scope, .generation = n, .keys = &.{home.key_name}, .credit = 8192 } });
        var view = self.state();
        if (n != self.head.generation) {
            view.hash = view.history(n) catch |err| return self.committedFailure(err);
            view.head = state_module.descriptor(view.data, self.a, view.hash, self.head.scope, self.head.epoch, n) catch |err| return self.committedFailure(err);
        }
        return home.cut(view, self.directory.genesis) catch |err| return self.committedFailure(err);
    }
    /// An in-process validation token. A release leaves a tombstone, and a
    /// pin ID cannot be reused. Unrelated commits retain this exact token.
    pub const PinView = struct { life: t.Id, root: ?t.Hash };

    pub fn pinView(self: *Store, access: Access) !PinView {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return .{ .life = self.life, .root = self.head.roots[@intFromEnum(r.Table.pins)] };
    }

    pub fn pin(self: *Store, access: Access, id: t.Id) !?t.Pin {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        const raw = (self.state().tree(.pins).get(self.a, &id) catch |err| return self.committedFailure(err)) orelse return null;
        defer self.a.free(raw);
        return r.parsePin(id, raw) catch |err| return self.committedFailure(err);
    }
    /// Only a new durable issue transition grants a one-time handoff. A
    /// replayed or lost reply requires provider reconciliation. The host
    /// supplies evidence, including proof of a terminal non-issue or refusal.
    pub fn transition(self: *Store, access: Access, serial: u64, parent_generation: u64, before: ?intent.Record, after: intent.Record) !Transition {
        if (!access.scope.eql(after.scope) or !std.meta.eql(access.client, after.client)) return error.AccessDenied;
        var plan: intent.Plan = .{};
        const q = try plan.build(serial, parent_generation, before, after);
        if (!access.maintain and intent.requiresMaintenance(q)) return error.AccessDenied;
        const result = self.commitWithReply(access, q, &try after.encode()) catch |err| retry: {
            if (err != error.OperationConflict or after.phase != .excess) return err;
            // The serial is already occupied. A pre-upgrade excess used an
            // account-only marker. Match its complete canonical request and
            // recheck authorization. New writes of that encoding are refused.
            var old: intent.Plan = .{};
            const legacy = try old.buildLegacyExcess(serial, before orelse return err, after);
            break :retry try self.commit(access, legacy);
        };
        return .{ .result = result, .may_dispatch = after.phase == .issued and !result.replayed };
    }
    pub fn intentStatus(self: *Store, access: Access, id: t.Id) !?intent.Record {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return intent.lookup(self.state(), id) catch |err| return self.committedFailure(err);
    }
    pub fn accountFenced(self: *Store, access: Access, account_id: t.Id) !bool {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return intent.fenced(self.state(), account_id) catch |err| return self.committedFailure(err);
    }
    pub fn balance(self: *Store, access: Access, resource: g.ResourceKey, id: t.Id) !?g.Row {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return g.find(self.config.scope, self.rows, resource, id);
    }
    pub fn frontier(self: *Store, access: Access, stream: []const u8) !r.Frontier {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return (self.state().get(r.Frontier, .streams, stream) catch |err| return self.committedFailure(err)) orelse .{};
    }

    /// Host-only, read-only classification of an observation that consumes
    /// no serial. A later mutation must still do its own serialized check.
    pub fn checkUnusedSerial(self: *Store, access: Access, serial: u64) !void {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        if (!access.write) return error.AccessDenied;
        if (serial == 0) return error.Malformed;
        const c = self.state().client(access.client) catch |err| return self.committedFailure(err);
        if (serial <= c.floor) return error.Retired;
        if (serial <= c.last) return error.OperationConflict;
        if (serial != c.last + 1) return error.SerialGap;
    }

    /// Full-domain trusted host lease for the range registrar. Never expose
    /// this lease to a remote caller. Before delivering a unit the registrar
    /// checks both the exact live pin and the typed range authorization.
    pub fn retainRangeReader(self: *Store, access: Access) !@import("arena.zig").RetainedReader {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return self.directory.data.retainReader(access.scope.store_id);
    }

    pub const VerifiedObject = struct { root: t.Hash, length: u64, raw_blake3: t.Digest };

    /// Authenticate a root and at most one complete RLO1 leaf, without
    /// holding the writer during I/O. Used only for a trusted local walk.
    /// No offset or success from this single step attests a complete copy.
    pub fn verifyPinnedLeaf(self: *Store, access: Access, id: t.Id, root: t.Hash, offset: u64) !?u64 {
        const media = @import("large_object.zig");
        const before = try self.pin(access, id) orelse return error.MissingPin;
        if (before.kind != .rlo1 or before.op != .acquire or
            !std.meta.eql(before.owner, access.client) or !std.meta.eql(before.root, root)) return error.MissingPin;
        var reader = try self.retainRangeReader(access);
        defer reader.release();
        var native = media.ArenaSource.init(self.a, reader.source);
        const source = native.source();
        const h = media.readRoot(source, root) catch |err| return self.damagedPin(err);
        if (offset % h.part_size != 0 or (offset != 0 and offset >= h.length)) return error.InvalidRange;
        const end = @min(h.length, offset +| h.part_size);
        var seen: u64 = 0;
        const callback = struct {
            fn visit(ctx: *anyopaque, _: u64, bytes: []const u8) !void {
                const n: *u64 = @ptrCast(@alignCast(ctx));
                n.* += bytes.len;
            }
        }.visit;
        const total = media.visitRange(self.a, source, root, offset, end, .{ .context = &seen, .visitFn = callback }) catch |err| return self.damagedPin(err);
        if (total != h.length or seen != end - offset) return self.damagedPin(error.Corrupt);
        const after = try self.pin(access, id) orelse return error.MissingPin;
        if (!std.meta.eql(before, after)) return error.MissingPin;
        return if (end < h.length) end else null;
    }

    fn damagedPin(self: *Store, err: anyerror) anyerror {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.committedFailure(switch (err) {
            error.AddressMismatch, error.InvalidPage, error.InvalidAddress, error.InvalidPartSize, error.InvalidObjectLength => error.Corrupt,
            else => err,
        });
    }

    /// Recheck a retained copy without holding the writer over the walk.
    /// Never turn a historical receipt into an assertion of current custody.
    pub fn verifyPinnedObject(self: *Store, access: Access, id: t.Id) !VerifiedObject {
        const media = @import("large_object.zig");
        const pin_before = (try self.pin(access, id)) orelse return error.MissingPin;
        if (pin_before.kind != .rlo1 or pin_before.op != .acquire or
            !std.meta.eql(pin_before.owner, access.client)) return error.MissingPin;
        var reader = try self.retainRangeReader(access);
        defer reader.release();
        var native = media.ArenaSource.init(self.a, reader.source);
        var digest = std.crypto.hash.Blake3.init(.{});
        const callback = struct {
            fn visit(ctx: *anyopaque, _: u64, bytes: []const u8) !void {
                const hasher: *std.crypto.hash.Blake3 = @ptrCast(@alignCast(ctx));
                hasher.update(bytes);
            }
        }.visit;
        const length = media.visitRange(self.a, native.source(), pin_before.root, 0, null, .{ .context = &digest, .visitFn = callback }) catch |err| return self.damagedPin(err);
        var observed: t.Digest = undefined;
        digest.final(&observed);
        const pin_after = (try self.pin(access, id)) orelse return error.MissingPin;
        if (!std.meta.eql(pin_before, pin_after)) return error.MissingPin;
        return .{ .root = pin_before.root, .length = length, .raw_blake3 = observed };
    }

    /// Host-only payload read, limited to an exact binding in the current
    /// domain. There is no caller-supplied arbitrary arena address lookup.
    /// The caller owns the returned bytes and must free them with Store.a.
    pub fn boundPayload(self: *Store, access: Access, key: []const u8, generation: u64, hash: t.Hash, limit: u64) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        try self.authorize(access, .{ .read_at = .{
            .scope = access.scope,
            .generation = self.head.generation,
            .keys = &.{key},
            .credit = 8192,
        } });
        const row = (self.state().get(r.Key, .keys, key) catch |err| return self.committedFailure(err)) orelse return error.NotFound;
        if (row.generation != generation or row.address == null or !std.meta.eql(row.address.?, hash))
            return error.CompareFailed;
        const size = self.directory.data.looseBlobSize(hash) catch |err| return self.committedFailure(err);
        if (size > limit) {
            // Distinguish an intact value over budget from a damaged file
            // whose appended bytes would otherwise hide behind the limit.
            self.directory.data.verifyLooseBlob(hash) catch |err| return self.committedFailure(err);
            return error.CreditTooSmall;
        }
        return r.object(&self.directory.data, self.a, hash, limit) catch |err| return self.committedFailure(err);
    }

    fn factRow(self: *Store, stream: []const u8, sequence: u64) !StoredFact {
        var buf: [1 + t.max_stream + 8]u8 = undefined;
        const key = r.factKey(&buf, stream, sequence);
        const raw = try self.state().tree(.facts).get(self.a, key) orelse return error.Corrupt;
        defer self.a.free(raw);
        if (raw.len != 72) return error.Corrupt;
        const previous = try r.optional(raw[0..34]);
        const kind = std.mem.readInt(u16, raw[34..36], .little);
        const schema = std.mem.readInt(u16, raw[36..38], .little);
        if ((sequence == 1) != (previous == null) or kind == 0 or schema == 0) return error.Corrupt;
        return .{ .sequence = sequence, .kind = kind, .schema = schema, .previous = previous, .payload = try r.valid(raw[38..72].*), .hash = r.factHash(self.head.scope, self.head.epoch, key, raw) };
    }

    /// The full chain was verified on open. Check the requested link and
    /// both neighbors against the selected immutable roots on each read.
    fn verifiedFact(self: *Store, stream: []const u8, sequence: u64) !?StoredFact {
        if (stream.len == 0 or stream.len > t.max_stream or sequence == 0) return error.Malformed;
        errdefer |err| if (err == error.Corrupt) self.fence();
        const end = try self.state().get(r.Frontier, .streams, stream) orelse return null;
        if (sequence > end.sequence) return null;
        const row = try self.factRow(stream, sequence);
        if (sequence > 1 and !std.meta.eql(row.previous.?, (try self.factRow(stream, sequence - 1)).hash))
            return error.Corrupt;
        const wanted = if (sequence == end.sequence) end.hash else (try self.factRow(stream, sequence + 1)).previous;
        if (!std.meta.eql(wanted.?, row.hash)) return error.Corrupt;
        return row;
    }

    pub fn fact(self: *Store, access: Access, stream: []const u8, sequence: u64) !?StoredFact {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        return self.verifiedFact(stream, sequence);
    }

    /// Validate a previously acknowledged dependency again at the point of
    /// use. Bound memory independently of the size of the proof artifact.
    pub fn verifyFactPayload(self: *Store, access: Access, stream: []const u8, sequence: u64, expected: t.Hash) !void {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        const row = try self.verifiedFact(stream, sequence) orelse return error.NotFound;
        if (!std.meta.eql(row.payload, expected)) return error.AddressMismatch;
        self.directory.data.verifyLooseBlob(expected) catch |err| return self.committedFailure(err);
    }

    /// Return owned bytes of a committed fact. No general read capability
    /// for uncommitted objects, previous replies or internal pages escapes.
    pub fn factPayload(self: *Store, access: Access, stream: []const u8, sequence: u64, limit: u64) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        try self.inspect(access);
        const row = try self.verifiedFact(stream, sequence) orelse return error.NotFound;
        const size = self.directory.data.looseBlobSize(row.payload) catch |err| {
            if (err == error.Corrupt) self.fence();
            return err;
        };
        if (size > limit) return error.CreditTooSmall;
        const bytes = r.object(&self.directory.data, self.a, row.payload, limit) catch |err| {
            if (err == error.NotFound or err == error.Corrupt) {
                self.fence();
                return error.Corrupt;
            }
            return err;
        };
        return bytes;
    }
};
