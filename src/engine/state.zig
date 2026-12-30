//! Pure, single-owner branch state with prepared publication. No I/O occurs
//! here. The journal owner must serialize prepare -> append/sync -> commit.
//! Acquire snapshots under an external publication lock; their retained maps
//! may then be read outside it. Version checks are freshness checks, not grants.

const std = @import("std");
const Map = @import("../storage/persistent_map.zig").Map;
const retained = @import("retained.zig");
const epochs = @import("receipt_epochs.zig");
const checkpoint_image = @import("checkpoint_image.zig");
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const BranchId = u64;
pub const RequestId = [16]u8;
pub const Hash = [32]u8;
pub const main_branch: BranchId = 1;

/// RAM session admission ceiling; the default remains 100_000 records.
pub const max_records_per_branch_ceiling: usize = 262_144;

pub const Limits = struct {
    max_mutations: usize = 1000,
    max_key_bytes: usize = 4096,
    max_value_bytes: usize = 8 * 1024 * 1024,
    max_request_bytes: usize = 16 * 1024 * 1024,
    max_records_per_branch: usize = 100_000,
    /// Includes deleted branch identities, which are never silently reused.
    max_branches: usize = 1024,
    /// Receipts survive branch deletion; the engine never evicts on its own.
    /// Only a journaled `rotate_receipts` command drops epochs below its new
    /// floor (`rural serve` issues one itself). The receipt table and the intake-result table are both preallocated to
    /// this cap. A full table rejects new records; matching replay still works.
    max_receipts: usize = 100_000,
};

pub const Context = struct {
    authorization_epoch: u64,
    catalog_version: u64,
};

/// Shared pure retained-suffix timeline decisions. Effect owners supply bounded
/// catalog cells and ordered receipts; no map, I/O or receipt collection here.
pub const ReceiptTimelineBranch = struct { id: u64, parent_id: ?u64, base_head: u64, created_sequence: u64, head: u64, deleted: bool };
pub const ReceiptTimelineCell = struct { head: ?u64 = null, created: bool = false, deleted: bool = false };
fn receiptTimelineIndex(branches: []const ReceiptTimelineBranch, id: u64) ?usize {
    for (branches, 0..) |branch, index| if (branch.id == id) return index;
    return null;
}
pub fn initReceiptTimeline(branches: []const ReceiptTimelineBranch, cells: []ReceiptTimelineCell, floor: u64) error{InvalidCheckpoint}!void {
    if (floor == 0 or branches.len == 0 or cells.len != branches.len) return error.InvalidCheckpoint;
    for (branches, cells) |branch, *cell| {
        cell.* = .{ .created = branch.created_sequence < floor };
        if (branch.head < floor) {
            cell.head = branch.head;
            cell.deleted = branch.deleted;
        }
        if (floor == 1 and branch.id == main_branch) cell.* = .{ .head = 0, .created = true };
    }
}
pub fn stepReceiptTimeline(branches: []const ReceiptTimelineBranch, cells: []ReceiptTimelineCell, floor: u64, receipt: checkpoint_image.Receipt) error{InvalidCheckpoint}!void {
    if (cells.len != branches.len or floor == 0 or receipt.sequence < floor) return error.InvalidCheckpoint;
    const control = receipt.kind == .advance_versions or receipt.kind == .rotate_receipts;
    if (control != (receipt.branch_id == 0) or (control and receipt.head != 0) or (!control and receipt.head != receipt.sequence)) return error.InvalidCheckpoint;
    if (control) return;
    const index = receiptTimelineIndex(branches, receipt.branch_id) orelse return error.InvalidCheckpoint;
    const branch = branches[index];
    const current = &cells[index];
    if (receipt.sequence < branch.created_sequence) return error.InvalidCheckpoint;
    switch (receipt.kind) {
        .fork => {
            if (branch.id == main_branch or current.created or branch.created_sequence != receipt.sequence or branch.base_head >= receipt.sequence) return error.InvalidCheckpoint;
            const parent = receiptTimelineIndex(branches, branch.parent_id orelse return error.InvalidCheckpoint) orelse return error.InvalidCheckpoint;
            if (!cells[parent].created or cells[parent].deleted) return error.InvalidCheckpoint;
            if (cells[parent].head) |head| {
                if (head != branch.base_head) return error.InvalidCheckpoint;
            } else if (branch.base_head >= floor) return error.InvalidCheckpoint;
            current.created = true;
        },
        .batch, .complete_profile, .drop => if (!current.created or current.deleted) return error.InvalidCheckpoint,
        .advance_versions, .rotate_receipts => unreachable,
    }
    current.head = receipt.sequence;
    if (receipt.kind == .drop) current.deleted = true;
}
pub fn finishReceiptTimeline(branches: []const ReceiptTimelineBranch, cells: []const ReceiptTimelineCell) error{InvalidCheckpoint}!void {
    if (cells.len != branches.len) return error.InvalidCheckpoint;
    for (branches, cells) |branch, cell| {
        if (!cell.created or cell.head == null or cell.head.? != branch.head or cell.deleted != branch.deleted) return error.InvalidCheckpoint;
    }
}

pub const Entry = struct { key: []const u8, value: []const u8 };
pub const MutationKind = enum(u8) { put = 1, create = 2, delete = 3 };
pub const Mutation = union(MutationKind) {
    put: Entry,
    create: Entry,
    delete: []const u8,
};

pub const Batch = struct {
    branch_id: BranchId,
    expected_head: u64,
    mutations: []const Mutation,
};

pub const Fork = struct {
    source_branch_id: BranchId,
    target_branch_id: BranchId,
    expected_source_head: u64,
};

pub const Drop = struct { branch_id: BranchId, expected_head: u64 };
pub const Versions = struct { authorization_epoch: u64, catalog_version: u64 };
pub const CommandKind = enum(u8) { batch = 1, fork = 2, drop = 3, advance_versions = 4, rotate_receipts = 5, complete_profile = 6 };
pub const Rotation = struct { expected_active: u64, new_floor: u64 };
pub const Command = union(CommandKind) {
    batch: Batch,
    fork: Fork,
    drop: Drop,
    advance_versions: Versions,
    rotate_receipts: Rotation,
    complete_profile: [16]u8,
};

pub const Request = struct {
    /// Zero refuses; callers must explicitly select the immutable retry epoch.
    receipt_epoch: u64 = 0,
    context: Context,
    request_id: RequestId,
    /// Engine command identity. Existing development callers set only this.
    request_hash: Hash,
    /// Optional product-level canonical identity. A service supplies this before
    /// lowering a request so retries remain stable when product rules evolve.
    logical_request_hash: ?Hash = null,
    command: Command,
};

pub const profile_anchor_key = "engine/profile_anchor";
pub const profile_marker_key = "control/profile";
pub const profile_marker = "rural.service-profile/7";
pub const profile_fork_id: [16]u8 = "rural-profile-01".*;
pub const profile_init_id: [16]u8 = "rural-profile-02".*;
pub const profile_fork_command: Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 0 } };
pub fn profileAnchor(admission: [16]u8, origin: [16]u8) [112]u8 {
    var bytes: [112]u8 = .{0} ** 112;
    @memcpy(bytes[0..8], "RURALPA1");
    @memcpy(bytes[8..24], &admission);
    @memcpy(bytes[24..40], &origin);
    @memcpy(bytes[40..72], &Engine.hashCommand(profile_fork_command));
    std.mem.writeInt(u64, bytes[72..80], 2, .little);
    Sha256.hash(profile_marker, bytes[80..112], .{});
    return bytes;
}

/// Bounded observations from the selected owner; this pure decision is shared
/// by in-memory and fallible native initialization effects.
pub const ProfileInitialization = struct {
    sequence: u64,
    catalog_count: usize,
    anchor_present: bool,
    main_head: u64,
    main_records: usize,
    control_head: u64,
    control_records: usize,
    control_parent: ?u64,
    control_base_head: u64,
    control_created: u64,
    fork_epoch: u64 = 0,
    fork_sequence: u64 = 0,
    fork_branch: u64 = 0,
    fork_kind: u8 = 0,
    fork_hash: Hash = @splat(0),
};
pub fn validateProfileInitializationShape(value: ProfileInitialization) error{InvalidProfileAnchor}!void {
    if (value.catalog_count != 2 or value.anchor_present or value.sequence != 1 or value.main_head != 0 or value.main_records != 0 or value.control_head != 1 or
        value.control_records != 0 or value.control_parent != 1 or value.control_base_head != 0 or value.control_created != 1) return error.InvalidProfileAnchor;
}
pub fn validateProfileInitialization(value: ProfileInitialization) error{InvalidProfileAnchor}!void {
    try validateProfileInitializationShape(value);
    if (value.fork_epoch != 1 or value.fork_sequence != 1 or value.fork_branch != 2 or value.fork_kind != @intFromEnum(CommandKind.fork) or
        !std.mem.eql(u8, &value.fork_hash, &Engine.hashCommand(profile_fork_command))) return error.InvalidProfileAnchor;
}

pub const Receipt = struct {
    receipt_epoch: u64,
    sequence: u64,
    /// Zero denotes catalog control, otherwise the request's branch scope.
    branch_id: BranchId,
    /// Zero for catalog control; deleted branches retain their deletion head.
    head: u64,
    kind: CommandKind,
    request_id: RequestId,
    request_hash: Hash,
    logical_request_hash: ?Hash = null,
};

pub const Error = Allocator.Error || epochs.Error || error{
    RootNonceExhausted,
    InvalidLimits,
    ProtectedMetadata,
    InvalidProfileAnchor,
    InitializationIncomplete,
    InvalidBranchId,
    UnknownBranch,
    BranchDeleted,
    BranchExists,
    HeadConflict,
    RecordExists,
    MissingRecord,
    EmptyBatch,
    MutationLimit,
    KeyTooLarge,
    ValueTooLarge,
    RequestTooLarge,
    RecordLimit,
    BranchLimit,
    ReceiptLimit,
    AuthorizationEpochMismatch,
    CatalogVersionMismatch,
    InvalidVersionAdvance,
    InvalidRequestHash,
    IdempotencyConflict,
    SequenceExhausted,
    WrongEngine,
    StalePreparation,
    PreparedConsumed,
    ReplaySequenceMismatch,
    DuplicateDurableRequest,
    InvalidCheckpoint,
};

pub const CommitError = error{ WrongEngine, StalePreparation, PreparedConsumed };

pub const BranchInfo = struct {
    id: BranchId,
    parent_id: ?BranchId,
    base_head: u64,
    created_sequence: u64,
    head: u64,
    deleted: bool,
    /// Map records only. Intake results and the accounting hint are `side_records`.
    record_count: usize,
    side_records: usize = 0,
};

const Inherit = struct { branch: BranchId, limit: u32, mark: u32 };

const OwnedOps = struct {
    allocator: Allocator,
    refs: std.atomic.Value(usize),
    ops: []retained.SideOp,

    fn create(allocator: Allocator, source: []const retained.SideOp) Allocator.Error!*OwnedOps {
        const ops = try allocator.alloc(retained.SideOp, source.len);
        errdefer allocator.free(ops);
        @memcpy(ops, source);
        const owned = try allocator.create(OwnedOps);
        owned.* = .{ .allocator = allocator, .refs = .init(1), .ops = ops };
        return owned;
    }

    fn retain(self: *OwnedOps) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *OwnedOps) void {
        if (self.refs.fetchSub(1, .acq_rel) != 1) return;
        const allocator = self.allocator;
        allocator.free(self.ops);
        allocator.destroy(self);
    }
};

pub const Snapshot = struct {
    /// Owner-minted process-local identity; never serialized or caller authority.
    root_nonce: u64 = 0,
    data: Map,
    branch_id: BranchId,
    head: u64,
    observed_sequence: u64,
    /// Historical observations only. They confer no current authorization.
    authorization_epoch: u64,
    catalog_version: u64,
    store: *retained.Store,
    side_floor: u32,
    accounting_present: bool = false,
    accounting_len: u16 = 0,
    accounting: [retained.max_accounting_bytes]u8 = undefined,
    delta: ?*OwnedOps = null,
    inherit: [16]Inherit = undefined,
    inherit_len: u8 = 0,

    /// Map-only snapshot for a caller that does not retain receipts or intake
    /// results. The empty tables have no writer, so `deinit` frees them.
    pub fn fromMap(allocator: std.mem.Allocator, map: *const Map, branch_id: BranchId) !Snapshot {
        const store = try retained.Store.createReader(allocator, 0);
        return .{
            .data = map.clone(),
            .branch_id = branch_id,
            .head = 0,
            .observed_sequence = 0,
            .authorization_epoch = 0,
            .catalog_version = 0,
            .store = store,
            .side_floor = 0,
        };
    }

    pub fn clone(self: *const Snapshot) Snapshot {
        var copy = self.*;
        copy.data = self.data.clone();
        self.store.retain();
        if (self.delta) |delta| delta.retain();
        return copy;
    }

    pub fn deinit(self: *Snapshot) void {
        self.data.deinit();
        if (self.delta) |delta| delta.release();
        self.store.release();
        self.* = undefined;
    }

    pub fn get(self: *const Snapshot, key: []const u8) ?[]const u8 {
        if (isAccountingKey(key)) {
            if (!self.accounting_present) return null;
            return self.accounting[0..self.accounting_len];
        }
        if (isResultKey(key)) {
            const ops = if (self.delta) |delta| delta.ops else &.{};
            switch (sideHit(self.store, self.side_floor, self.branch_id, std.math.maxInt(u32), ops, key)) {
                .value => |value| return value,
                .tombstone => return null,
                .miss => {},
            }
            for (self.inherit[0..self.inherit_len]) |level| {
                const prefix = if (level.mark == 0) &.{} else ops[0..@min(level.mark, ops.len)];
                switch (sideHit(self.store, self.side_floor, level.branch, level.limit, prefix, key)) {
                    .value => |value| return value,
                    .tombstone => return null,
                    .miss => {},
                }
            }
            return null;
        }
        return self.data.get(key);
    }

    pub fn count(self: *const Snapshot) usize {
        return self.data.count();
    }

    pub fn iterator(self: *const Snapshot) Map.Iterator {
        return self.data.iterator();
    }
};

const Branch = struct {
    id: BranchId,
    parent_id: ?BranchId,
    base_head: u64,
    created_sequence: u64,
    head: u64,
    deleted: bool = false,
    data: Map,
    /// Visible intake results, including those inherited at fork and not overridden.
    result_count: u32 = 0,
    /// Parent whose result slots with index < inherit_limit stay visible.
    /// Frozen at fork; later parent results are not aliased.
    inherit_parent: ?BranchId = null,
    inherit_limit: u32 = 0,
    /// When set, delta ops `[0, mark)` were not folded yet at fork time.
    inherit_mark: ?u32 = null,
    accounting_present: bool = false,
    accounting_len: u16 = 0,
    accounting: [retained.max_accounting_bytes]u8 = undefined,

    fn info(self: *const Branch) BranchInfo {
        return .{
            .id = self.id,
            .parent_id = self.parent_id,
            .base_head = self.base_head,
            .created_sequence = self.created_sequence,
            .head = self.head,
            .deleted = self.deleted,
            .record_count = self.data.count(),
            .side_records = @as(usize, self.result_count) + @intFromBool(self.accounting_present),
        };
    }

    fn retainedRecords(self: *const Branch) usize {
        return @as(usize, self.result_count) + @intFromBool(self.accounting_present);
    }
};

const BatchAction = struct { branch_id: BranchId, data: Map, profile_anchor: ?[112]u8 = null };
const Action = union(CommandKind) {
    batch: BatchAction,
    fork: Branch,
    drop: BranchId,
    advance_versions: Versions,
    rotate_receipts: struct { next: epochs.State, sequence_floor: u64, store: *retained.Store, receipts: u32, sides: u32 },
    complete_profile: BatchAction,

    fn deinit(self: *Action) void {
        switch (self.*) {
            .batch, .complete_profile => |*batch| batch.data.deinit(),
            .fork => |*branch| branch.data.deinit(),
            .drop, .advance_versions => {},
            .rotate_receipts => |rotation| rotation.store.releaseWriter(),
        }
    }
};

pub const Prepared = struct {
    root_nonce: u64 = 0,
    owner: *Engine,
    base_sequence: u64,
    receipt_value: Receipt,
    replay: bool,
    consumed: bool = false,
    action: ?Action = null,
    side_inline: [4]retained.SideOp = undefined,
    side_extra: []retained.SideOp = &.{},
    side_len: u16 = 0,
    accounting: ?AccountingImage = null,

    pub fn receipt(self: *const Prepared) Receipt {
        return self.receipt_value;
    }

    /// A replay returns the old receipt and must not append another log record.
    pub fn isReplay(self: *const Prepared) bool {
        return self.replay;
    }

    fn sideOps(self: *const Prepared) []const retained.SideOp {
        if (self.side_len <= self.side_inline.len) return self.side_inline[0..self.side_len];
        return self.side_extra[0..self.side_len];
    }

    /// Cancel an unpublished preparation or release an already consumed one.
    /// It is safe to discard only before logging; an uncertain append/sync
    /// outcome requires the journal owner's recovery protocol.
    pub fn deinit(self: *Prepared) void {
        if (self.action) |*action| action.deinit();
        if (self.side_extra.len != 0) self.owner.allocator.free(self.side_extra);
        self.action = null;
        self.side_extra = &.{};
        self.side_len = 0;
        self.accounting = null;
        self.consumed = true;
    }
};

const AccountingImage = struct {
    present: bool,
    len: u16,
    bytes: [retained.max_accounting_bytes]u8,
};

pub const Engine = struct {
    root_nonce: u64,
    profile_anchor: ?[112]u8 = null,
    receipt_epochs: epochs.State = .{},
    receipt_sequence_floor: u64 = 1,
    allocator: Allocator,
    limits: Limits,
    branches: std.AutoHashMap(BranchId, Branch),
    store: *retained.Store,
    receipt_floor: u32 = 0,
    side_floor: u32 = 0,
    receipt_delta: []retained.ReceiptSlot,
    receipt_delta_len: u8 = 0,
    side_delta: []retained.SideOp,
    side_delta_len: u8 = 0,
    sequence: u64 = 0,
    authorization_epoch: u64 = 1,
    catalog_version: u64 = 1,
    /// False only inside a `Frozen` view: it holds the tables as a reader,
    /// never folds or appends, and refuses `prepare`.
    writer: bool = true,

    pub fn init(allocator: Allocator, limits: Limits) Error!Engine {
        if (limits.max_branches == 0 or limits.max_receipts > std.math.maxInt(u32) - 3) return error.InvalidLimits;
        var branches = std.AutoHashMap(BranchId, Branch).init(allocator);
        errdefer branches.deinit();
        try branches.put(main_branch, .{
            .id = main_branch,
            .parent_id = null,
            .base_head = 0,
            .created_sequence = 0,
            .head = 0,
            .data = Map.init(allocator),
        });
        const nonce = try reserveRootNonce();
        const store = try retained.Store.create(allocator, @intCast(limits.max_receipts + 3));
        errdefer store.releaseWriter();
        const receipt_delta = try allocator.alloc(retained.ReceiptSlot, retained.max_delta);
        errdefer allocator.free(receipt_delta);
        const side_delta = try allocator.alloc(retained.SideOp, retained.max_delta);
        @memset(std.mem.sliceAsBytes(receipt_delta), 0);
        @memset(std.mem.sliceAsBytes(side_delta), 0);
        return .{
            .allocator = allocator,
            .limits = limits,
            .root_nonce = nonce,
            .branches = branches,
            .store = store,
            .receipt_delta = receipt_delta,
            .side_delta = side_delta,
        };
    }

    /// Clone committed state for private sequential preparation. The branch
    /// catalog is independent; data roots and the retained tables are shared.
    /// Call under the owner's publication lock. Both allocation sources must
    /// outlive the clone and its snapshots. Never move an Engine with a live
    /// Prepared handle; cloning does not copy unpublished preparations.
    pub fn cloneForStaging(self: *Engine, allocator: Allocator) Allocator.Error!Engine {
        std.debug.assert(self.writer);
        self.fold();
        var branches = try self.cloneCatalog(allocator);
        errdefer releaseCatalog(&branches);
        const receipt_delta = try allocator.alloc(retained.ReceiptSlot, retained.max_delta);
        errdefer allocator.free(receipt_delta);
        const side_delta = try allocator.alloc(retained.SideOp, retained.max_delta);
        errdefer allocator.free(side_delta);
        @memset(std.mem.sliceAsBytes(receipt_delta), 0);
        @memset(std.mem.sliceAsBytes(side_delta), 0);
        if (self.receipt_delta_len > 0) @memcpy(receipt_delta[0..self.receipt_delta_len], self.receipt_delta[0..self.receipt_delta_len]);
        if (self.side_delta_len > 0) @memcpy(side_delta[0..self.side_delta_len], self.side_delta[0..self.side_delta_len]);
        self.store.retainWriter();
        return .{
            .allocator = allocator,
            .limits = self.limits,
            .root_nonce = self.root_nonce,
            .receipt_epochs = self.receipt_epochs,
            .receipt_sequence_floor = self.receipt_sequence_floor,
            .profile_anchor = self.profile_anchor,
            .branches = branches,
            .store = self.store,
            .receipt_floor = self.receipt_floor,
            .side_floor = self.side_floor,
            .receipt_delta = receipt_delta,
            .receipt_delta_len = self.receipt_delta_len,
            .side_delta = side_delta,
            .side_delta_len = self.side_delta_len,
            .sequence = self.sequence,
            .authorization_epoch = self.authorization_epoch,
            .catalog_version = self.catalog_version,
        };
    }

    /// Read-only view of the committed state for checkpoint export. Call
    /// under the owner's publication lock. The view shares map roots, holds
    /// the tables as a reader with the current floors, and copies the branch
    /// catalog, so it costs O(branches) here and nothing per record or per
    /// table slot. It takes no writer: this engine keeps appending in place
    /// while the view is held, and the view never sees those slots.
    pub fn freeze(self: *Engine, allocator: Allocator) Allocator.Error!Frozen {
        std.debug.assert(self.writer);
        self.fold();
        var branches = try self.cloneCatalog(allocator);
        errdefer releaseCatalog(&branches);
        // Empty unless another writer is live; then at most max_delta slots.
        const receipt_delta = try allocator.dupe(retained.ReceiptSlot, self.receipt_delta[0..self.receipt_delta_len]);
        errdefer allocator.free(receipt_delta);
        const side_delta = try allocator.dupe(retained.SideOp, self.side_delta[0..self.side_delta_len]);
        self.store.retain();
        return .{ .view = .{
            .allocator = allocator,
            .limits = self.limits,
            .root_nonce = self.root_nonce,
            .receipt_epochs = self.receipt_epochs,
            .receipt_sequence_floor = self.receipt_sequence_floor,
            .profile_anchor = self.profile_anchor,
            .branches = branches,
            .store = self.store,
            .receipt_floor = self.receipt_floor,
            .side_floor = self.side_floor,
            .receipt_delta = receipt_delta,
            .receipt_delta_len = self.receipt_delta_len,
            .side_delta = side_delta,
            .side_delta_len = self.side_delta_len,
            .sequence = self.sequence,
            .authorization_epoch = self.authorization_epoch,
            .catalog_version = self.catalog_version,
            .writer = false,
        } };
    }

    /// Independent catalog whose branches retain the same map roots.
    fn cloneCatalog(self: *const Engine, allocator: Allocator) Allocator.Error!std.AutoHashMap(BranchId, Branch) {
        var branches = std.AutoHashMap(BranchId, Branch).init(allocator);
        errdefer branches.deinit();
        try branches.ensureTotalCapacity(self.branches.count());
        var iterator = self.branches.iterator();
        while (iterator.next()) |entry| {
            var branch = entry.value_ptr.*;
            branch.data = branch.data.clone();
            // Capacity was reserved before retaining any root; no failure can
            // strand a partially owned catalog after this point.
            branches.putAssumeCapacity(entry.key_ptr.*, branch);
        }
        return branches;
    }

    fn releaseCatalog(branches: *std.AutoHashMap(BranchId, Branch)) void {
        var iterator = branches.valueIterator();
        while (iterator.next()) |branch| branch.data.deinit();
        branches.deinit();
    }

    pub fn deinit(self: *Engine) void {
        releaseCatalog(&self.branches);
        self.allocator.free(self.receipt_delta);
        self.allocator.free(self.side_delta);
        if (self.writer) self.store.releaseWriter() else self.store.release();
        self.* = undefined;
    }

    pub fn lastSequence(self: *const Engine) u64 {
        return self.sequence;
    }

    pub fn authorizationEpoch(self: *const Engine) u64 {
        return self.authorization_epoch;
    }

    pub fn catalogVersion(self: *const Engine) u64 {
        return self.catalog_version;
    }

    pub fn currentContext(self: *const Engine) Context {
        return .{ .authorization_epoch = self.authorization_epoch, .catalog_version = self.catalog_version };
    }

    pub fn branchInfo(self: *const Engine, branch_id: BranchId) Error!BranchInfo {
        const branch = self.branches.getPtr(branch_id) orelse return error.UnknownBranch;
        return branch.info();
    }

    /// Owned stable inventory, including tombstones; no map borrow escapes.
    pub fn branchInfos(self: *const Engine, allocator: Allocator, maximum: usize) ![]BranchInfo {
        if (self.branches.count() > maximum) return error.BranchLimit;
        const infos = try allocator.alloc(BranchInfo, self.branches.count());
        var iterator = self.branches.valueIterator();
        var index: usize = 0;
        while (iterator.next()) |branch| {
            infos[index] = branch.info();
            index += 1;
        }
        std.mem.sort(BranchInfo, infos, {}, struct {
            fn less(_: void, a: BranchInfo, b: BranchInfo) bool {
                return a.id < b.id;
            }
        }.less);
        return infos;
    }

    /// Copies logical values into an independent arena. Call while this Engine
    /// is stable; the returned image remains valid after the Engine is freed.
    /// Intake results and the accounting hint are ordinary sorted record entries.
    pub fn exportCheckpoint(self: *Engine, allocator: Allocator, max_bytes: usize) Error!checkpoint_image.Owned {
        self.fold();
        const receipt_count = self.receiptCount();
        if (self.branches.count() > self.limits.max_branches or self.branches.count() > std.math.maxInt(u32)) return error.BranchLimit;
        if (receipt_count > self.limits.max_receipts + 3 or receipt_count > std.math.maxInt(u32) or receipt_count != self.sequence - (self.receipt_sequence_floor - 1)) return error.ReceiptLimit;
        var bytes: usize = 0;
        try checkpointCharge(&bytes, self.branches.count(), checkpoint_image.Branch, max_bytes);
        try checkpointCharge(&bytes, receipt_count, checkpoint_image.Receipt, max_bytes);
        var total_records: usize = 0;
        var scan = self.branches.valueIterator();
        while (scan.next()) |branch| {
            var retained_records: std.ArrayList(checkpoint_image.Entry) = .empty;
            defer retained_records.deinit(allocator);
            if (!branch.deleted) try self.collectRetained(branch, &retained_records, allocator);
            const count = branch.data.count() + retained_records.items.len;
            if (count > self.limits.max_records_per_branch) return error.RecordLimit;
            total_records = std.math.add(usize, total_records, count) catch return error.RecordLimit;
            if (total_records > checkpoint_image.max_total_records) return error.RecordLimit;
            try checkpointCharge(&bytes, count, checkpoint_image.Entry, max_bytes);
            var entries = branch.data.iterator();
            defer entries.deinit();
            while (entries.next()) |entry| {
                if (entry.key.len > self.limits.max_key_bytes) return error.KeyTooLarge;
                if (entry.value.len > self.limits.max_value_bytes) return error.ValueTooLarge;
                try checkpointChargeBytes(&bytes, entry.key.len, max_bytes);
                try checkpointChargeBytes(&bytes, entry.value.len, max_bytes);
            }
            for (retained_records.items) |entry| {
                if (entry.key.len > self.limits.max_key_bytes) return error.KeyTooLarge;
                if (entry.value.len > self.limits.max_value_bytes) return error.ValueTooLarge;
                try checkpointChargeBytes(&bytes, entry.key.len, max_bytes);
                try checkpointChargeBytes(&bytes, entry.value.len, max_bytes);
            }
        }

        var owned = checkpoint_image.Owned.init(allocator);
        errdefer owned.deinit();
        const arena = owned.arena.allocator();
        const branches = try arena.alloc(checkpoint_image.Branch, self.branches.count());
        const receipts = try arena.alloc(checkpoint_image.Receipt, receipt_count);
        var branch_iter = self.branches.valueIterator();
        var index: usize = 0;
        while (branch_iter.next()) |branch| : (index += 1) {
            var retained_records: std.ArrayList(checkpoint_image.Entry) = .empty;
            defer retained_records.deinit(allocator);
            if (!branch.deleted) try self.collectRetained(branch, &retained_records, allocator);
            const records = try arena.alloc(checkpoint_image.Entry, branch.data.count() + retained_records.items.len);
            var record_iter = branch.data.iterator();
            defer record_iter.deinit();
            var record_index: usize = 0;
            while (record_iter.next()) |entry| : (record_index += 1) {
                records[record_index] = .{
                    .key = try arena.dupe(u8, entry.key),
                    .value = try arena.dupe(u8, entry.value),
                };
            }
            for (retained_records.items) |entry| {
                records[record_index] = .{
                    .key = try arena.dupe(u8, entry.key),
                    .value = try arena.dupe(u8, entry.value),
                };
                record_index += 1;
            }
            std.mem.sort(checkpoint_image.Entry, records, {}, struct {
                fn less(_: void, a: checkpoint_image.Entry, b: checkpoint_image.Entry) bool {
                    return std.mem.order(u8, a.key, b.key) == .lt;
                }
            }.less);
            branches[index] = .{
                .id = branch.id,
                .parent_id = branch.parent_id,
                .base_head = branch.base_head,
                .created_sequence = branch.created_sequence,
                .head = branch.head,
                .deleted = branch.deleted,
                .records = records,
            };
        }
        std.mem.sort(checkpoint_image.Branch, branches, {}, struct {
            fn less(_: void, a: checkpoint_image.Branch, b: checkpoint_image.Branch) bool {
                return a.id < b.id;
            }
        }.less);
        var receipt_index: usize = 0;
        while (receipt_index < self.receipt_floor) : (receipt_index += 1) {
            const receipt_value = receiptFromSlot(self.store.receiptAt(@intCast(receipt_index)));
            std.debug.assert(receipt_value.sequence >= self.receipt_sequence_floor and receipt_value.sequence <= self.sequence);
            receipts[@intCast(receipt_value.sequence - self.receipt_sequence_floor)] = .{
                .receipt_epoch = receipt_value.receipt_epoch,
                .sequence = receipt_value.sequence,
                .branch_id = receipt_value.branch_id,
                .head = receipt_value.head,
                .kind = @enumFromInt(@intFromEnum(receipt_value.kind)),
                .request_id = receipt_value.request_id,
                .request_hash = receipt_value.request_hash,
                .logical_request_hash = receipt_value.logical_request_hash,
            };
        }
        for (self.receipt_delta[0..self.receipt_delta_len]) |slot| {
            const receipt_value = receiptFromSlot(slot);
            receipts[@intCast(receipt_value.sequence - self.receipt_sequence_floor)] = .{
                .receipt_epoch = receipt_value.receipt_epoch,
                .sequence = receipt_value.sequence,
                .branch_id = receipt_value.branch_id,
                .head = receipt_value.head,
                .kind = @enumFromInt(@intFromEnum(receipt_value.kind)),
                .request_id = receipt_value.request_id,
                .request_hash = receipt_value.request_hash,
                .logical_request_hash = receipt_value.logical_request_hash,
            };
        }
        owned.image = .{ .sequence = self.sequence, .receipt_epochs = self.receipt_epochs, .receipt_sequence_floor = self.receipt_sequence_floor, .profile_anchor = self.profile_anchor, .context = .{ .authorization_epoch = self.authorization_epoch, .catalog_version = self.catalog_version }, .branches = branches, .receipts = receipts };
        return owned;
    }

    /// Validates a borrowed logical image before installing any trusted state.
    /// The returned Engine owns new map nodes and survives image destruction.
    pub fn importCheckpoint(allocator: Allocator, limits: Limits, image: *const checkpoint_image.Image, max_bytes: usize) Error!Engine {
        if (limits.max_branches == 0) return error.InvalidLimits;
        if (image.context.authorization_epoch == 0 or image.context.catalog_version == 0) return error.InvalidCheckpoint;
        if (image.branches.len == 0 or image.branches.len > limits.max_branches or image.branches.len > std.math.maxInt(u32)) return error.BranchLimit;
        if (image.receipts.len > limits.max_receipts + 3 or image.receipts.len > std.math.maxInt(u32)) return error.ReceiptLimit;
        epochs.validate(image.receipt_epochs) catch return error.InvalidCheckpoint;
        if (image.receipt_sequence_floor == 0 or image.receipt_sequence_floor - 1 > image.sequence or
            image.sequence - (image.receipt_sequence_floor - 1) != image.receipts.len) return error.InvalidCheckpoint;
        var bytes: usize = 0;
        try checkpointCharge(&bytes, image.branches.len, checkpoint_image.Branch, max_bytes);
        try checkpointCharge(&bytes, image.receipts.len, checkpoint_image.Receipt, max_bytes);
        var total_records: usize = 0;
        for (image.branches, 0..) |branch, index| {
            if (branch.id == 0 or (index > 0 and image.branches[index - 1].id >= branch.id)) return error.InvalidCheckpoint;
            if (branch.records.len > limits.max_records_per_branch) return error.RecordLimit;
            if (branch.deleted and branch.records.len != 0) return error.InvalidCheckpoint;
            total_records = std.math.add(usize, total_records, branch.records.len) catch return error.RecordLimit;
            if (total_records > checkpoint_image.max_total_records) return error.RecordLimit;
            try checkpointCharge(&bytes, branch.records.len, checkpoint_image.Entry, max_bytes);
            for (branch.records, 0..) |record, record_index| {
                if (record.key.len > limits.max_key_bytes) return error.KeyTooLarge;
                if (record.value.len > limits.max_value_bytes) return error.ValueTooLarge;
                if (record_index > 0 and std.mem.order(u8, branch.records[record_index - 1].key, record.key) != .lt) return error.InvalidCheckpoint;
                try checkpointChargeBytes(&bytes, record.key.len, max_bytes);
                try checkpointChargeBytes(&bytes, record.value.len, max_bytes);
            }
        }
        if (image.branches[0].id != main_branch or image.branches[0].parent_id != null or
            image.branches[0].base_head != 0 or image.branches[0].created_sequence != 0) return error.InvalidCheckpoint;
        if (image.branches[0].head == 0 and image.branches[0].records.len != 0) return error.InvalidCheckpoint;

        var previous_epoch: u64 = image.receipt_epochs.floor;
        for (image.receipts, 0..) |receipt_value, index| {
            if (receipt_value.sequence != image.receipt_sequence_floor + index or
                receipt_value.receipt_epoch < previous_epoch or receipt_value.receipt_epoch > image.receipt_epochs.active) return error.InvalidCheckpoint;
            previous_epoch = receipt_value.receipt_epoch;
        }
        for (image.branches) |branch| {
            if (branch.head > image.sequence or branch.base_head > branch.head or branch.created_sequence > branch.head) return error.InvalidCheckpoint;
            if (branch.parent_id) |parent| {
                const parent_index = checkpointBranchIndex(image.branches, parent) orelse return error.InvalidCheckpoint;
                if (parent == branch.id or image.branches[parent_index].created_sequence >= branch.created_sequence) return error.InvalidCheckpoint;
            } else if (branch.id != main_branch) return error.InvalidCheckpoint;
        }
        const timeline_branches = try allocator.alloc(ReceiptTimelineBranch, image.branches.len);
        defer allocator.free(timeline_branches);
        const timeline = try allocator.alloc(ReceiptTimelineCell, image.branches.len);
        defer allocator.free(timeline);
        for (image.branches, timeline_branches) |branch, *item| item.* = .{ .id = branch.id, .parent_id = branch.parent_id, .base_head = branch.base_head, .created_sequence = branch.created_sequence, .head = branch.head, .deleted = branch.deleted };
        try initReceiptTimeline(timeline_branches, timeline, image.receipt_sequence_floor);
        var seen = std.AutoHashMap([24]u8, void).init(allocator);
        defer seen.deinit();
        var control_count: u128 = 0;
        for (image.receipts) |receipt_value| {
            const key = receiptKey(receipt_value.receipt_epoch, receipt_value.request_id);
            if (seen.contains(key)) return error.InvalidCheckpoint;
            try seen.put(key, {});
            try stepReceiptTimeline(timeline_branches, timeline, image.receipt_sequence_floor, receipt_value);
            if (receipt_value.kind == .advance_versions) control_count += 1;
        }
        try finishReceiptTimeline(timeline_branches, timeline);
        if (image.receipt_sequence_floor == 1) {
            const possible_advances = (@as(u128, image.context.authorization_epoch) - 1) +
                (@as(u128, image.context.catalog_version) - 1);
            if (control_count > possible_advances or (control_count == 0 and possible_advances != 0)) return error.InvalidCheckpoint;
        }

        var engine = try Engine.init(allocator, limits);
        errdefer engine.deinit();
        try engine.branches.ensureTotalCapacity(@intCast(image.branches.len));
        for (image.branches) |branch| {
            var data = Map.init(allocator);
            errdefer data.deinit();
            var built: Branch = .{ .id = branch.id, .parent_id = branch.parent_id, .base_head = branch.base_head, .created_sequence = branch.created_sequence, .head = branch.head, .deleted = branch.deleted, .data = data };
            for (branch.records) |record| {
                if (isAccountingKey(record.key)) {
                    if (record.value.len > retained.max_accounting_bytes) return error.ValueTooLarge;
                    built.accounting_present = true;
                    built.accounting_len = @intCast(record.value.len);
                    @memcpy(built.accounting[0..record.value.len], record.value);
                    continue;
                }
                if (isResultKey(record.key)) {
                    if (record.value.len > retained.max_result_bytes) return error.ValueTooLarge;
                    engine.writeSide(sideOp(.create, branch.id, record.key, record.value)) catch return error.RecordLimit;
                    built.result_count += 1;
                    continue;
                }
                const next = try data.put(record.key, record.value);
                data.deinit();
                data = next;
                built.data = data;
            }
            if (branch.id == main_branch) {
                const slot = engine.branches.getPtr(main_branch).?;
                slot.data.deinit();
                slot.* = built;
            } else engine.branches.putAssumeCapacityNoClobber(branch.id, built);
        }
        for (image.receipts) |receipt_value| {
            const slot: retained.ReceiptSlot = .{
                .receipt_epoch = receipt_value.receipt_epoch,
                .sequence = receipt_value.sequence,
                .branch_id = receipt_value.branch_id,
                .head = receipt_value.head,
                .request_id = receipt_value.request_id,
                .request_hash = receipt_value.request_hash,
                .logical = receipt_value.logical_request_hash orelse [_]u8{0} ** 32,
                .kind = @intFromEnum(receipt_value.kind),
                .has_logical = @intFromBool(receipt_value.logical_request_hash != null),
            };
            engine.writeReceipt(slot) catch return error.ReceiptLimit;
        }
        engine.sequence = image.sequence;
        engine.receipt_epochs = image.receipt_epochs;
        engine.receipt_sequence_floor = image.receipt_sequence_floor;
        engine.profile_anchor = image.profile_anchor;
        engine.authorization_epoch = image.context.authorization_epoch;
        engine.catalog_version = image.context.catalog_version;
        if (engine.profile_anchor) |anchor| try engine.validateProfileAnchor(anchor[8..24].*);
        return engine;
    }

    pub fn branchHead(self: *const Engine, branch_id: BranchId) Error!u64 {
        return (try self.liveBranch(branch_id)).head;
    }

    pub fn branchSlots(self: *const Engine) usize {
        return self.branches.count();
    }

    pub fn receiptCount(self: *const Engine) usize {
        return @as(usize, self.receipt_floor) + self.receipt_delta_len;
    }

    /// Retained receipts issued in the active epoch. Retained receipts are in
    /// sequence order (folded store, then delta) and their epochs never
    /// decrease, so the active epoch is a suffix found by binary search.
    pub fn activeEpochReceiptCount(self: *const Engine) usize {
        const active = self.receipt_epochs.active;
        var delta_active: usize = 0;
        for (self.receipt_delta[0..self.receipt_delta_len]) |slot| {
            if (slot.receipt_epoch >= active) delta_active += 1;
        }
        if (delta_active < self.receipt_delta_len) return delta_active;
        var low: u32 = 0;
        var high: u32 = self.receipt_floor;
        while (low < high) {
            const middle = low + (high - low) / 2;
            if (self.store.receiptAt(middle).receipt_epoch >= active) high = middle else low = middle + 1;
        }
        return @as(usize, self.receipt_floor - low) + delta_active;
    }

    /// Caller authentication belongs above the engine. This is deliberately a
    /// read-only lookup under the database publication lock.
    pub fn receipt(self: *const Engine, epoch: u64, request_id: RequestId) Error!?Receipt {
        try epochs.validate(self.receipt_epochs);
        if (epoch < self.receipt_epochs.floor) return error.ReceiptExpired;
        if (epoch > self.receipt_epochs.active) return error.FutureEpoch;
        var index: usize = self.receipt_delta_len;
        while (index > 0) {
            index -= 1;
            const slot = self.receipt_delta[index];
            if (slot.receipt_epoch == epoch and std.mem.eql(u8, &slot.request_id, &request_id)) return receiptFromSlot(slot);
        }
        return if (self.store.findReceipt(self.receipt_floor, epoch, request_id)) |slot| receiptFromSlot(slot) else null;
    }

    /// Call under the publication lock. The returned handle owns its root and
    /// may outlive this Engine if the backing allocator remains alive.
    /// Pending receipt and result deltas stay visible without folding, so a
    /// const staged engine can be read during group preparation.
    pub fn snapshot(self: *const Engine, branch_id: BranchId) Error!Snapshot {
        const branch = try self.liveBranch(branch_id);
        self.store.retain();
        errdefer self.store.release();
        const delta = if (self.side_delta_len == 0) null else try OwnedOps.create(self.allocator, self.side_delta[0..self.side_delta_len]);
        errdefer if (delta) |owned| owned.release();
        var snap = Snapshot{
            .root_nonce = self.root_nonce,
            .data = branch.data.clone(),
            .branch_id = branch_id,
            .head = branch.head,
            .observed_sequence = self.sequence,
            .authorization_epoch = self.authorization_epoch,
            .catalog_version = self.catalog_version,
            .store = self.store,
            .side_floor = self.side_floor,
            .accounting_present = branch.accounting_present,
            .accounting_len = branch.accounting_len,
            .delta = delta,
        };
        if (branch.accounting_present) @memcpy(snap.accounting[0..branch.accounting_len], branch.accounting[0..branch.accounting_len]);
        if (branch.inherit_parent) |parent| self.captureInherit(parent, branch.inherit_limit, branch.inherit_mark, &snap.inherit, &snap.inherit_len);
        return snap;
    }

    /// Hashes command semantics only. Authorization context is checked afresh
    /// before replay; renewing that context does not change mutation intent.
    /// The caller must independently bound untrusted input before hashing it.
    pub fn hashCommand(command: Command) Hash {
        var hash = Sha256.init(.{});
        hash.update(hash_domain);
        hashByte(&hash, @intFromEnum(std.meta.activeTag(command)));
        switch (command) {
            .batch => |batch| {
                hashInt(&hash, batch.branch_id);
                hashInt(&hash, batch.expected_head);
                hashInt(&hash, @intCast(batch.mutations.len));
                for (batch.mutations) |mutation| {
                    hashByte(&hash, @intFromEnum(std.meta.activeTag(mutation)));
                    switch (mutation) {
                        .put, .create => |entry| {
                            hashBytes(&hash, entry.key);
                            hashBytes(&hash, entry.value);
                        },
                        .delete => |key| hashBytes(&hash, key),
                    }
                }
            },
            .fork => |fork| {
                hashInt(&hash, fork.source_branch_id);
                hashInt(&hash, fork.target_branch_id);
                hashInt(&hash, fork.expected_source_head);
            },
            .drop => |drop| {
                hashInt(&hash, drop.branch_id);
                hashInt(&hash, drop.expected_head);
            },
            .complete_profile => |store_id| {
                hash.update(&store_id);
                hashBytes(&hash, profile_marker);
            },
            .rotate_receipts => |rotation| {
                hashInt(&hash, rotation.expected_active);
                hashInt(&hash, rotation.new_floor);
            },
            .advance_versions => |versions| {
                hashInt(&hash, versions.authorization_epoch);
                hashInt(&hash, versions.catalog_version);
            },
        }
        return hash.finalResult();
    }

    /// Performs every validation/allocation before the owner starts journal
    /// I/O. Visible data/heads/versions/receipts stay unchanged. A fork may grow
    /// catalog capacity here so publication can insert without allocation.
    pub fn prepare(self: *Engine, request: Request) Error!Prepared {
        if (!self.writer) return error.WrongEngine;
        self.fold();
        try self.validateContext(request.context);
        try validateRequestSize(self.limits, request);
        const scope = commandScope(request.command);
        if (scope == 0 and std.meta.activeTag(request.command) != .advance_versions and std.meta.activeTag(request.command) != .rotate_receipts) return error.InvalidBranchId;
        const actual_hash = hashCommand(request.command);
        if (!std.mem.eql(u8, &actual_hash, &request.request_hash)) return error.InvalidRequestHash;
        if (try self.receipt(request.receipt_epoch, request.request_id)) |historical| {
            if (!std.mem.eql(u8, &historical.request_hash, &request.request_hash)) return error.IdempotencyConflict;
            if (!optionalHashEqual(historical.logical_request_hash, request.logical_request_hash)) return error.IdempotencyConflict;
            return .{
                .owner = self,
                .base_sequence = self.sequence,
                .receipt_value = historical,
                .replay = true,
            };
        }
        _ = try epochs.admit(self.receipt_epochs, request.receipt_epoch, .absent, std.meta.activeTag(request.command) == .rotate_receipts or self.receiptCount() < self.limits.max_receipts);
        const next_sequence = std.math.add(u64, self.sequence, 1) catch return error.SequenceExhausted;
        const nonce = try reserveRootNonce();
        var staged = try self.prepareAction(request.command, next_sequence);
        errdefer {
            staged.action.deinit();
            if (staged.side_extra.len != 0) self.allocator.free(staged.side_extra);
        }
        if (self.store.writerCount() > 1) {
            if (@as(usize, self.receipt_delta_len) + 1 > retained.max_delta) return error.OutOfMemory;
            if (@as(usize, self.side_delta_len) + staged.side_len > retained.max_delta) return error.OutOfMemory;
        }
        if (self.receiptCount() + 1 > self.store.receipt_cap) return error.ReceiptLimit;
        // The extra three physical slots reserve receipt-rotation control records,
        // not additional intake-result capacity.
        if (@as(usize, self.side_floor) + self.side_delta_len + staged.side_len > self.limits.max_receipts) return error.RecordLimit;
        const receipt_value: Receipt = .{
            .receipt_epoch = request.receipt_epoch,
            .sequence = next_sequence,
            .branch_id = scope,
            .head = if (scope == 0) 0 else next_sequence,
            .kind = std.meta.activeTag(request.command),
            .request_id = request.request_id,
            .request_hash = request.request_hash,
            .logical_request_hash = request.logical_request_hash,
        };
        if (std.meta.activeTag(staged.action) == .fork) try self.branches.ensureUnusedCapacity(1);
        return .{
            .owner = self,
            .root_nonce = nonce,
            .base_sequence = self.sequence,
            .receipt_value = receipt_value,
            .replay = false,
            .action = staged.action,
            .side_inline = staged.side_inline,
            .side_extra = staged.side_extra,
            .side_len = staged.side_len,
            .accounting = staged.accounting,
        };
    }

    /// Non-allocating publication only; this does not append, sync or certify
    /// durability. A failure after the owner synced the record means a broken
    /// ownership protocol: stop writes and recover rather than retry normally.
    pub fn commit(self: *Engine, prepared: *Prepared) CommitError!Receipt {
        if (prepared.consumed) return error.PreparedConsumed;
        if (prepared.owner != self) return error.WrongEngine;
        if (prepared.base_sequence != self.sequence) return error.StalePreparation;
        if (prepared.replay) {
            prepared.consumed = true;
            return prepared.receipt_value;
        }
        const receipt_value = prepared.receipt_value;
        switch (prepared.action.?) {
            .rotate_receipts => |rotation| {
                self.store.releaseWriter();
                self.store = rotation.store;
                self.receipt_floor = rotation.receipts;
                self.side_floor = rotation.sides;
                self.receipt_delta_len = 0;
                self.side_delta_len = 0;
                self.receipt_epochs = rotation.next;
                self.receipt_sequence_floor = rotation.sequence_floor;
            },
            .batch, .complete_profile => |batch| {
                const branch = self.branches.getPtr(batch.branch_id).?;
                if (prepared.accounting) |image| {
                    branch.accounting_present = image.present;
                    branch.accounting_len = image.len;
                    if (image.present) @memcpy(branch.accounting[0..image.len], image.bytes[0..image.len]);
                }
                for (prepared.sideOps()) |op| {
                    self.writeSide(op) catch unreachable;
                    switch (op.kind) {
                        .create => branch.result_count += 1,
                        .tombstone => branch.result_count -= 1,
                        .replace => {},
                    }
                }
                branch.data.deinit();
                branch.data = batch.data;
                branch.head = receipt_value.head;
                if (batch.profile_anchor) |anchor| self.profile_anchor = anchor;
            },
            .fork => |branch| self.branches.putAssumeCapacityNoClobber(branch.id, branch),
            .drop => |branch_id| {
                const branch = self.branches.getPtr(branch_id).?;
                branch.data.deinit();
                branch.deleted = true;
                branch.head = receipt_value.head;
                branch.result_count = 0;
                branch.accounting_present = false;
                // Keep the inherit chain: live descendants still resolve the
                // results this branch inherited at fork through it.
            },
            .advance_versions => |versions| {
                self.authorization_epoch = versions.authorization_epoch;
                self.catalog_version = versions.catalog_version;
            },
        }
        if (receipt_value.receipt_epoch >= self.receipt_epochs.floor) self.writeReceipt(.{
            .receipt_epoch = receipt_value.receipt_epoch,
            .sequence = receipt_value.sequence,
            .branch_id = receipt_value.branch_id,
            .head = receipt_value.head,
            .request_id = receipt_value.request_id,
            .request_hash = receipt_value.request_hash,
            .logical = receipt_value.logical_request_hash orelse [_]u8{0} ** 32,
            .kind = @intFromEnum(receipt_value.kind),
            .has_logical = @intFromBool(receipt_value.logical_request_hash != null),
        }) catch unreachable;
        self.sequence = receipt_value.sequence;
        self.root_nonce = prepared.root_nonce;
        prepared.action = null;
        prepared.consumed = true;
        return receipt_value;
    }

    /// Applies one already durable command at the next exact sequence. Inputs
    /// contain all IDs/version changes; replay generates no IDs or timestamps.
    /// Allocation/validation failure leaves this record unapplied. The owner
    /// must report recovery failure instead of skipping it and serving writes.
    pub fn replayDurable(self: *Engine, sequence: u64, request: Request) Error!Receipt {
        const next_sequence = std.math.add(u64, self.sequence, 1) catch return error.SequenceExhausted;
        if (sequence != next_sequence) return error.ReplaySequenceMismatch;
        var prepared = try self.prepare(request);
        defer prepared.deinit();
        if (prepared.isReplay()) return error.DuplicateDurableRequest;
        std.debug.assert(prepared.receipt().sequence == sequence);
        return self.commit(&prepared);
    }

    pub fn validateProfileAnchor(self: *const Engine, store_id: [16]u8) Error!void {
        const branch = self.branches.get(2) orelse return error.InvalidProfileAnchor;
        if (branch.deleted or branch.parent_id != 1 or branch.base_head != 0 or branch.created_sequence != 1 or branch.head < 2) return error.InvalidProfileAnchor;
        const anchor = self.profile_anchor orelse return error.InvalidProfileAnchor;
        const bytes = &anchor;
        const origin = bytes[24..40].*;
        if (std.mem.allEqual(u8, &origin, 0)) return error.InvalidProfileAnchor;
        const expected = profileAnchor(store_id, origin);
        if (!std.mem.eql(u8, bytes, &expected)) return error.InvalidProfileAnchor;
    }

    fn validateContext(self: *const Engine, context: Context) Error!void {
        try validateOwnerContext(self.currentContext(), context);
    }

    fn liveBranch(self: *const Engine, branch_id: BranchId) Error!*const Branch {
        if (branch_id == 0) return error.InvalidBranchId;
        const branch = self.branches.getPtr(branch_id) orelse return error.UnknownBranch;
        if (branch.deleted) return error.BranchDeleted;
        return branch;
    }

    fn fold(self: *Engine) void {
        if (!self.writer or self.store.writerCount() != 1) return;
        if (self.receipt_floor != self.store.receipt_count or self.side_floor != self.store.side_count) return;
        if (self.receipt_delta_len == 0 and self.side_delta_len == 0) return;
        const old_side = self.store.side_count;
        var index: usize = 0;
        while (index < self.receipt_delta_len) : (index += 1) self.store.appendReceipt(self.receipt_delta[index]) catch unreachable;
        index = 0;
        while (index < self.side_delta_len) : (index += 1) _ = self.store.appendSide(self.side_delta[index]) catch unreachable;
        var branches = self.branches.valueIterator();
        while (branches.next()) |branch| if (branch.inherit_mark) |mark| {
            branch.inherit_limit = std.math.add(u32, old_side, mark) catch unreachable;
            branch.inherit_mark = null;
        };
        self.receipt_delta_len = 0;
        self.side_delta_len = 0;
        self.receipt_floor = self.store.receipt_count;
        self.side_floor = self.store.side_count;
    }

    fn writeReceipt(self: *Engine, slot: retained.ReceiptSlot) error{Full}!void {
        self.fold();
        if (self.store.writerCount() == 1 and self.receipt_floor == self.store.receipt_count) {
            try self.store.appendReceipt(slot);
            self.receipt_floor = self.store.receipt_count;
            return;
        }
        if (self.receipt_delta_len >= retained.max_delta) return error.Full;
        self.receipt_delta[self.receipt_delta_len] = slot;
        self.receipt_delta_len += 1;
    }

    fn writeSide(self: *Engine, op: retained.SideOp) error{Full}!void {
        self.fold();
        if (self.store.writerCount() == 1 and self.side_floor == self.store.side_count) {
            _ = try self.store.appendSide(op);
            self.side_floor = self.store.side_count;
            return;
        }
        if (self.side_delta_len >= retained.max_delta) return error.Full;
        self.side_delta[self.side_delta_len] = op;
        self.side_delta_len += 1;
    }

    fn stageBatch(self: *Engine, batch: Batch) Error!Staged {
        return self.stageBatchOwned(batch, false);
    }

    fn stageBatchOwned(self: *Engine, batch: Batch, initialize: bool) Error!Staged {
        const branch = try self.liveBranch(batch.branch_id);
        if (branch.head != batch.expected_head) return error.HeadConflict;
        var data = branch.data.clone();
        errdefer data.deinit();
        var accounting = AccountingImage{ .present = branch.accounting_present, .len = branch.accounting_len, .bytes = undefined };
        if (branch.accounting_present) @memcpy(accounting.bytes[0..branch.accounting_len], branch.accounting[0..branch.accounting_len]);
        var accounting_touched = false;
        var results: usize = branch.result_count;
        var inline_ops: [4]retained.SideOp = undefined;
        var heap: []retained.SideOp = &.{};
        errdefer if (heap.len != 0) self.allocator.free(heap);
        // Count result ops first. An ingest batch is dozens of ordinary events
        // plus one result; allocating a side slot per mutation would hit the
        // allocator on every commit.
        var side_budget: usize = 0;
        for (batch.mutations) |mutation| {
            if (isResultKey(mutationKey(mutation))) side_budget += 1;
        }
        const storage: []retained.SideOp = if (side_budget <= inline_ops.len) &inline_ops else blk: {
            heap = try self.allocator.alloc(retained.SideOp, side_budget);
            break :blk heap;
        };
        var side_len: usize = 0;
        for (batch.mutations) |mutation| {
            const key = mutationKey(mutation);
            if (!initialize and std.mem.eql(u8, key, profile_anchor_key)) return error.ProtectedMetadata;
            if (isAccountingKey(key) or isResultKey(key)) {
                const value = mutationValue(mutation);
                if (isAccountingKey(key)) {
                    switch (mutation) {
                        .delete => {
                            if (!accounting.present) return error.MissingRecord;
                            accounting.present = false;
                            accounting.len = 0;
                        },
                        .create, .put => {
                            const bytes = value.?;
                            if (bytes.len > retained.max_accounting_bytes) return error.ValueTooLarge;
                            if (std.meta.activeTag(mutation) == .create and accounting.present) return error.RecordExists;
                            if (std.meta.activeTag(mutation) == .put and !accounting.present) return error.MissingRecord;
                            accounting.present = true;
                            accounting.len = @intCast(bytes.len);
                            @memcpy(accounting.bytes[0..bytes.len], bytes);
                        },
                    }
                    accounting_touched = true;
                } else {
                    const hit = self.lookupResult(branch, storage[0..side_len], key);
                    switch (mutation) {
                        .create => {
                            const bytes = value.?;
                            if (bytes.len > retained.max_result_bytes) return error.ValueTooLarge;
                            if (hit == .value) return error.RecordExists;
                            results += 1;
                            storage[side_len] = sideOp(.create, batch.branch_id, key, bytes);
                            side_len += 1;
                        },
                        .put => {
                            const bytes = value.?;
                            if (bytes.len > retained.max_result_bytes) return error.ValueTooLarge;
                            if (hit != .value) return error.MissingRecord;
                            storage[side_len] = sideOp(.replace, batch.branch_id, key, bytes);
                            side_len += 1;
                        },
                        .delete => {
                            if (hit != .value) return error.MissingRecord;
                            results -= 1;
                            storage[side_len] = sideOp(.tombstone, batch.branch_id, key, &.{});
                            side_len += 1;
                        },
                    }
                }
                if (data.count() + results + @intFromBool(accounting.present) > self.limits.max_records_per_branch) return error.RecordLimit;
                continue;
            }
            _ = try mutationPresence(mutation, data.get(key) != null);
            const next = switch (mutation) {
                .put, .create => |entry| try data.put(entry.key, entry.value),
                .delete => |entry_key| try data.remove(entry_key),
            };
            data.deinit();
            data = next;
            if (data.count() + results + @intFromBool(accounting.present) > self.limits.max_records_per_branch) return error.RecordLimit;
        }
        var staged = Staged{ .action = .{ .batch = .{ .branch_id = batch.branch_id, .data = data } }, .side_len = @intCast(side_len) };
        if (side_len <= inline_ops.len) {
            if (side_len > 0) @memcpy(staged.side_inline[0..side_len], storage[0..side_len]);
            if (heap.len != 0) self.allocator.free(heap);
        } else staged.side_extra = heap;
        if (accounting_touched) staged.accounting = accounting;
        return staged;
    }

    fn lookupResult(self: *const Engine, branch: *const Branch, staged: []const retained.SideOp, key: []const u8) retained.Hit {
        if (deltaLookup(staged, branch.id, key)) |hit| return hit;
        if (deltaLookup(self.side_delta[0..self.side_delta_len], branch.id, key)) |hit| return hit;
        switch (self.store.findSide(self.side_floor, branch.id, std.math.maxInt(u32), key)) {
            .miss => {},
            else => |hit| return hit,
        }
        if (branch.inherit_parent) |parent| return self.lookupInherited(parent, branch.inherit_limit, branch.inherit_mark, key, 0);
        return .miss;
    }

    fn lookupInherited(self: *const Engine, branch_id: BranchId, limit: u32, mark: ?u32, key: []const u8, depth: u8) retained.Hit {
        if (depth == 16) return .miss;
        const branch = self.branches.getPtr(branch_id) orelse return .miss;
        const window = if (mark) |bound| self.side_delta[0..@min(@as(usize, bound), self.side_delta_len)] else &.{};
        if (deltaLookup(window, branch_id, key)) |hit| return hit;
        switch (self.store.findSide(self.side_floor, branch_id, limit, key)) {
            .miss => {},
            else => |hit| return hit,
        }
        if (branch.inherit_parent) |parent| return self.lookupInherited(parent, branch.inherit_limit, branch.inherit_mark, key, depth + 1);
        return .miss;
    }

    fn captureInherit(self: *const Engine, parent: BranchId, limit: u32, mark: ?u32, out: *[16]Inherit, len: *u8) void {
        if (len.* == out.len) return;
        out[len.*] = .{ .branch = parent, .limit = limit, .mark = mark orelse 0 };
        len.* += 1;
        const branch = self.branches.getPtr(parent) orelse return;
        if (branch.inherit_parent) |grand| self.captureInherit(grand, branch.inherit_limit, branch.inherit_mark, out, len);
    }

    fn collectRetained(self: *const Engine, branch: *const Branch, out: *std.ArrayList(checkpoint_image.Entry), allocator: Allocator) Error!void {
        var seen = std.StringHashMap(void).init(allocator);
        defer seen.deinit();
        try self.appendVisible(branch.id, std.math.maxInt(u32), true, null, &seen, out, allocator, 0);
        if (branch.accounting_present) try out.append(allocator, .{ .key = accounting_key, .value = branch.accounting[0..branch.accounting_len] });
    }

    fn appendVisible(self: *const Engine, branch_id: BranchId, limit: u32, full_delta: bool, mark: ?u32, seen: *std.StringHashMap(void), out: *std.ArrayList(checkpoint_image.Entry), allocator: Allocator, depth: u8) Error!void {
        if (depth == 16) return;
        const branch = self.branches.getPtr(branch_id) orelse return;
        const window = if (full_delta) self.side_delta[0..self.side_delta_len] else if (mark) |bound| self.side_delta[0..@min(@as(usize, bound), self.side_delta_len)] else &.{};
        var cursor = window.len;
        while (cursor > 0) {
            cursor -= 1;
            const op = window[cursor];
            if (op.branch_id != branch_id) continue;
            const key = op.keySlice();
            if (seen.contains(key)) continue;
            try seen.put(key, {});
            if (op.kind != .tombstone) try out.append(allocator, .{ .key = key, .value = op.value[0..op.value_len] });
        }
        var index: u32 = self.side_floor;
        while (index > 0) {
            index -= 1;
            if (index >= limit) continue;
            const slot = self.store.sideAt(index);
            if (slot.branch_id != branch_id or seen.contains(slot.key)) continue;
            try seen.put(slot.key, {});
            if (!slot.tombstone) try out.append(allocator, .{ .key = slot.key, .value = slot.value });
        }
        if (branch.inherit_parent) |parent| try self.appendVisible(parent, branch.inherit_limit, false, branch.inherit_mark, seen, out, allocator, depth + 1);
    }

    fn prepareAction(self: *Engine, command: Command, next_sequence: u64) Error!Staged {
        switch (command) {
            .batch => |batch| return self.stageBatch(batch),
            .complete_profile => |store_id| {
                const main = try self.liveBranch(1);
                const control = try self.liveBranch(2);
                var observations: ProfileInitialization = .{ .sequence = self.sequence, .catalog_count = self.branches.count(), .anchor_present = self.profile_anchor != null, .main_head = main.head, .main_records = main.data.count(), .control_head = control.head, .control_records = control.data.count(), .control_parent = control.parent_id, .control_base_head = control.base_head, .control_created = control.created_sequence };
                try validateProfileInitializationShape(observations);
                const witness = (try self.receipt(1, profile_fork_id)) orelse return error.InvalidProfileAnchor;
                observations.fork_epoch = witness.receipt_epoch;
                observations.fork_sequence = witness.sequence;
                observations.fork_branch = witness.branch_id;
                observations.fork_kind = @intFromEnum(witness.kind);
                observations.fork_hash = witness.request_hash;
                try validateProfileInitialization(observations);
                const anchor = profileAnchor(store_id, store_id);
                var result = try self.stageBatchOwned(.{ .branch_id = 2, .expected_head = 1, .mutations = &.{
                    .{ .create = .{ .key = profile_marker_key, .value = profile_marker } },
                } }, true);
                var payload = result.action.batch;
                payload.profile_anchor = anchor;
                result.action = .{ .complete_profile = payload };
                return result;
            },
            .fork => |fork| {
                if (fork.target_branch_id == 0) return error.InvalidBranchId;
                if (self.branches.contains(fork.target_branch_id)) return error.BranchExists;
                if (self.branches.count() >= self.limits.max_branches or self.branches.count() == std.math.maxInt(u32)) return error.BranchLimit;
                const source = try self.liveBranch(fork.source_branch_id);
                if (source.head != fork.expected_source_head) return error.HeadConflict;
                var child: Branch = .{
                    .id = fork.target_branch_id,
                    .parent_id = source.id,
                    .base_head = source.head,
                    .created_sequence = next_sequence,
                    .head = next_sequence,
                    .data = source.data.clone(),
                    .result_count = source.result_count,
                    .inherit_parent = source.id,
                    .inherit_limit = self.side_floor,
                    .inherit_mark = if (self.side_delta_len == 0) null else self.side_delta_len,
                    .accounting_present = source.accounting_present,
                    .accounting_len = source.accounting_len,
                };
                if (source.accounting_present) @memcpy(child.accounting[0..source.accounting_len], source.accounting[0..source.accounting_len]);
                return .{ .action = .{ .fork = child } };
            },
            .drop => |drop| {
                const branch = try self.liveBranch(drop.branch_id);
                if (branch.head != drop.expected_head) return error.HeadConflict;
                return .{ .action = .{ .drop = drop.branch_id } };
            },
            .rotate_receipts => |rotation| {
                if (self.branches.get(2)) |control| {
                    if (control.head == 1 and self.profile_anchor == null) {
                        if (try self.receipt(1, profile_fork_id)) |witness| {
                            if (std.mem.eql(u8, &witness.request_hash, &hashCommand(profile_fork_command))) return error.InitializationIncomplete;
                        }
                    }
                }
                const next = try epochs.prepareRotate(self.receipt_epochs, rotation.expected_active, rotation.new_floor, self.store.readerCount() != 0);
                const replacement = try retained.Store.create(self.allocator, @intCast(self.limits.max_receipts + 3));
                errdefer replacement.releaseWriter();
                var i: u32 = 0;
                while (i < self.receipt_floor) : (i += 1) {
                    const slot = self.store.receiptAt(i);
                    if (slot.receipt_epoch >= next.floor) replacement.appendReceipt(slot) catch return error.ReceiptLimit;
                }
                for (self.receipt_delta[0..self.receipt_delta_len]) |slot| {
                    if (slot.receipt_epoch >= next.floor) replacement.appendReceipt(slot) catch return error.ReceiptLimit;
                }
                i = 0;
                while (i < self.side_floor) : (i += 1) {
                    const side = self.store.sideOpAt(i);
                    _ = replacement.appendSide(side) catch return error.RecordLimit;
                }
                for (self.side_delta[0..self.side_delta_len]) |side| _ = replacement.appendSide(side) catch return error.RecordLimit;
                return .{ .action = .{ .rotate_receipts = .{ .next = next, .sequence_floor = if (replacement.receipt_count > 0) replacement.receiptAt(0).sequence else if (self.receipt_epochs.active >= next.floor) next_sequence else std.math.add(u64, next_sequence, 1) catch return error.SequenceExhausted, .store = replacement, .receipts = replacement.receipt_count, .sides = replacement.side_count } } };
            },
            .advance_versions => |versions| {
                if (versions.authorization_epoch < self.authorization_epoch or versions.catalog_version < self.catalog_version or
                    (versions.authorization_epoch == self.authorization_epoch and versions.catalog_version == self.catalog_version))
                    return error.InvalidVersionAdvance;
                return .{ .action = .{ .advance_versions = versions } };
            },
        }
    }
};

/// Read-only committed state captured by `Engine.freeze`, for checkpoint
/// export. Like a snapshot of every branch: map roots are shared, the
/// retained tables are held as a reader, and the receipt and result floors
/// are fixed at capture. Slots the live engine appends later lie past those
/// floors, so holding a view never limits commits. Memory is the branch
/// catalog (at most `max_branches` entries) plus any unfolded delta (at most
/// `retained.max_delta` slots each). Read, export, and release it on any
/// thread without the publication lock; the backing allocator must outlive it.
pub const Frozen = struct {
    view: Engine,

    pub fn deinit(self: *Frozen) void {
        self.view.deinit();
        self.* = undefined;
    }

    pub fn lastSequence(self: *const Frozen) u64 {
        return self.view.lastSequence();
    }

    pub fn receiptCount(self: *const Frozen) usize {
        return self.view.receiptCount();
    }

    pub fn receipt(self: *const Frozen, epoch: u64, request_id: RequestId) Error!?Receipt {
        return self.view.receipt(epoch, request_id);
    }

    pub fn branchInfo(self: *const Frozen, branch_id: BranchId) Error!BranchInfo {
        return self.view.branchInfo(branch_id);
    }

    pub fn snapshot(self: *const Frozen, branch_id: BranchId) Error!Snapshot {
        return self.view.snapshot(branch_id);
    }

    pub fn exportCheckpoint(self: *Frozen, allocator: Allocator, max_bytes: usize) Error!checkpoint_image.Owned {
        return self.view.exportCheckpoint(allocator, max_bytes);
    }
};

const Staged = struct {
    action: Action,
    side_inline: [4]retained.SideOp = undefined,
    side_extra: []retained.SideOp = &.{},
    side_len: u16 = 0,
    accounting: ?AccountingImage = null,
};

const hash_domain = "rural.state.command.v1\x00";

fn checkpointChargeBytes(total: *usize, amount: usize, maximum: usize) Error!void {
    total.* = std.math.add(usize, total.*, amount) catch return error.RequestTooLarge;
    if (total.* > maximum) return error.RequestTooLarge;
}

fn checkpointCharge(total: *usize, count: usize, comptime T: type, maximum: usize) Error!void {
    const amount = std.math.mul(usize, count, @sizeOf(T)) catch return error.RequestTooLarge;
    try checkpointChargeBytes(total, amount, maximum);
}

fn checkpointBranchIndex(branches: []const checkpoint_image.Branch, id: u64) ?usize {
    var low: usize = 0;
    var high: usize = branches.len;
    while (low < high) {
        const middle = low + (high - low) / 2;
        if (branches[middle].id < id) low = middle + 1 else high = middle;
    }
    return if (low < branches.len and branches[low].id == id) low else null;
}

fn hashByte(hash: *Sha256, byte: u8) void {
    hash.update(&.{byte});
}

fn hashInt(hash: *Sha256, number: u64) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, number, .little);
    hash.update(&bytes);
}

fn hashBytes(hash: *Sha256, bytes: []const u8) void {
    hashInt(hash, @intCast(bytes.len));
    hash.update(bytes);
}

fn commandScope(command: Command) BranchId {
    return switch (command) {
        .batch => |batch| batch.branch_id,
        .fork => |fork| fork.target_branch_id,
        .drop => |drop| drop.branch_id,
        .advance_versions, .rotate_receipts => 0,
        .complete_profile => 2,
    };
}

fn addSize(total: *usize, amount: usize, maximum: usize) Error!void {
    total.* = std.math.add(usize, total.*, amount) catch return error.RequestTooLarge;
    if (total.* > maximum) return error.RequestTooLarge;
}

pub fn validateOwnerContext(current: Context, requested: Context) Error!void {
    if (requested.authorization_epoch != current.authorization_epoch) return error.AuthorizationEpochMismatch;
    if (requested.catalog_version != current.catalog_version) return error.CatalogVersionMismatch;
}

/// Shared raw-record existence decision. Effects supply the selected-root lookup.
pub fn mutationPresence(mutation: Mutation, present: bool) Error!i2 {
    return switch (mutation) {
        .put => if (present) 0 else 1,
        .create => if (present) error.RecordExists else 1,
        .delete => if (present) -1 else error.MissingRecord,
    };
}

pub fn validateRequestSize(limits: Limits, request: Request) Error!void {
    // Identity + hash + context, followed by the exact command hash preimage.
    // Network/JSON encoding overhead belongs to the transport's separate cap.
    var total: usize = 0;
    try addSize(&total, 16 + 8 + 32 + 16 + hash_domain.len + 1, limits.max_request_bytes);
    switch (request.command) {
        .batch => |batch| {
            if (batch.mutations.len == 0) return error.EmptyBatch;
            if (batch.mutations.len > limits.max_mutations) return error.MutationLimit;
            try addSize(&total, 24, limits.max_request_bytes);
            for (batch.mutations) |mutation| {
                const key = switch (mutation) {
                    .put, .create => |entry| entry.key,
                    .delete => |key| key,
                };
                if (key.len > limits.max_key_bytes) return error.KeyTooLarge;
                try addSize(&total, 1 + 8, limits.max_request_bytes);
                try addSize(&total, key.len, limits.max_request_bytes);
                switch (mutation) {
                    .put, .create => |entry| {
                        if (entry.value.len > limits.max_value_bytes) return error.ValueTooLarge;
                        try addSize(&total, 8, limits.max_request_bytes);
                        try addSize(&total, entry.value.len, limits.max_request_bytes);
                    },
                    .delete => {},
                }
            }
        },
        .fork => try addSize(&total, 24, limits.max_request_bytes),
        .drop, .advance_versions, .rotate_receipts => try addSize(&total, 16, limits.max_request_bytes),
        .complete_profile => try addSize(&total, 16 + 8 + profile_marker.len, limits.max_request_bytes),
    }
}

const result_prefix = "__rural/intake-request/";
const accounting_key = "__rural/event-accounting/1";

fn isAccountingKey(key: []const u8) bool {
    return std.mem.eql(u8, key, accounting_key);
}

fn isResultKey(key: []const u8) bool {
    return key.len == result_prefix.len + 32 and std.mem.startsWith(u8, key, result_prefix);
}

fn mutationKey(mutation: Mutation) []const u8 {
    return switch (mutation) {
        .put, .create => |entry| entry.key,
        .delete => |key| key,
    };
}

fn mutationValue(mutation: Mutation) ?[]const u8 {
    return switch (mutation) {
        .put, .create => |entry| entry.value,
        .delete => null,
    };
}

fn sideOp(kind: retained.SideKind, branch_id: BranchId, key: []const u8, value: []const u8) retained.SideOp {
    var op = retained.SideOp{ .branch_id = branch_id, .key_len = @intCast(key.len), .value_len = @intCast(value.len), .kind = kind };
    @memcpy(op.key[0..key.len], key);
    if (value.len > 0) @memcpy(op.value[0..value.len], value);
    return op;
}

fn sideHit(store: *const retained.Store, floor: u32, branch_id: BranchId, limit: u32, delta: []const retained.SideOp, key: []const u8) retained.Hit {
    if (deltaLookup(delta, branch_id, key)) |hit| return hit;
    return store.findSide(floor, branch_id, limit, key);
}

fn deltaLookup(ops: []const retained.SideOp, branch_id: BranchId, key: []const u8) ?retained.Hit {
    var index = ops.len;
    while (index > 0) {
        index -= 1;
        const op = &ops[index];
        if (op.branch_id != branch_id or !std.mem.eql(u8, op.keySlice(), key)) continue;
        if (op.kind == .tombstone) return .tombstone;
        return .{ .value = op.value[0..op.value_len] };
    }
    return null;
}

fn receiptFromSlot(slot: retained.ReceiptSlot) Receipt {
    return .{
        .receipt_epoch = slot.receipt_epoch,
        .sequence = slot.sequence,
        .branch_id = slot.branch_id,
        .head = slot.head,
        .kind = @enumFromInt(slot.kind),
        .request_id = slot.request_id,
        .request_hash = slot.request_hash,
        .logical_request_hash = if (slot.has_logical == 1) slot.logical else null,
    };
}

fn receiptKey(receipt_epoch: u64, request_id: RequestId) [24]u8 {
    var key: [24]u8 = undefined;
    std.mem.writeInt(u64, key[0..8], receipt_epoch, .little);
    @memcpy(key[8..24], &request_id);
    return key;
}

fn optionalHashEqual(left: ?Hash, right: ?Hash) bool {
    if (left == null or right == null) return left == null and right == null;
    return std.mem.eql(u8, &left.?, &right.?);
}

fn testRequest(engine: *const Engine, id: u8, command: Command) Request {
    var request_id = [_]u8{0} ** 16;
    request_id[0] = id;
    return .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = request_id,
        .request_hash = Engine.hashCommand(command),
        .command = command,
    };
}

// Tests use this only to exercise pure state. It performs no durable commit.
fn applyTest(engine: *Engine, request: Request) !Receipt {
    var prepared = try engine.prepare(request);
    defer prepared.deinit();
    return engine.commit(&prepared);
}

fn putTest(engine: *Engine, branch_id: BranchId, id: u8, key: []const u8, value: []const u8) !Receipt {
    const mutations = [_]Mutation{.{ .put = .{ .key = key, .value = value } }};
    return applyTest(engine, testRequest(engine, id, .{ .batch = .{
        .branch_id = branch_id,
        .expected_head = try engine.branchHead(branch_id),
        .mutations = &mutations,
    } }));
}

test "frozen view refuses preparation and hides later commits" {
    var engine = try Engine.init(std.testing.allocator, .{ .max_receipts = 8 });
    defer engine.deinit();
    const command: Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "k", .value = "a" } }} } };
    const request: Request = .{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{1} ** 16, .request_hash = Engine.hashCommand(command), .command = command };
    var frozen = try engine.freeze(std.testing.allocator);
    defer frozen.deinit();
    try std.testing.expectError(error.WrongEngine, frozen.view.prepare(request));
    try std.testing.expectEqual(@as(usize, 1), engine.store.writerCount());
    _ = try engine.replayDurable(1, request);
    try std.testing.expectEqual(@as(u32, 1), engine.store.receipt_count);
    try std.testing.expectEqual(@as(u64, 0), frozen.lastSequence());
    try std.testing.expect((try frozen.receipt(1, .{1} ** 16)) == null);
    var old = try frozen.snapshot(1);
    defer old.deinit();
    try std.testing.expect(old.get("k") == null);
}

test "state preparation is invisible cancellation is safe and publication does not allocate" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var engine = try Engine.init(tracker.allocator(), .{});
    defer engine.deinit();
    const mutations = [_]Mutation{.{ .create = .{ .key = "document", .value = "first" } }};
    const request = testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } });
    var cancelled = try engine.prepare(request);
    cancelled.deinit();
    try std.testing.expectEqual(@as(u64, 0), engine.lastSequence());
    try std.testing.expectEqual(@as(usize, 0), engine.receiptCount());

    var prepared = try engine.prepare(request);
    defer prepared.deinit();
    try std.testing.expectEqual(@as(u64, 1), prepared.receipt().sequence);
    try std.testing.expect(!prepared.isReplay());
    var before = try engine.snapshot(1);
    defer before.deinit();
    try std.testing.expect(before.get("document") == null);
    tracker.fail_index = tracker.alloc_index;
    const receipt = try engine.commit(&prepared);
    try std.testing.expectEqual(@as(u64, 1), receipt.sequence);
    try std.testing.expectEqual(@as(u64, 1), try engine.branchHead(1));
    try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
    var after = try engine.snapshot(1);
    defer after.deinit();
    try std.testing.expectEqualStrings("first", after.get("document").?);
    try std.testing.expect(before.get("document") == null);
    try std.testing.expectError(error.PreparedConsumed, engine.commit(&prepared));
}

test "state batches roll back conflicts and apply ordered create put delete" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    _ = try putTest(&engine, 1, 1, "existing", "old");
    const invalid = [_]Mutation{
        .{ .put = .{ .key = "temporary", .value = "must disappear" } },
        .{ .create = .{ .key = "existing", .value = "duplicate" } },
    };
    try std.testing.expectError(error.RecordExists, engine.prepare(testRequest(&engine, 2, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 1,
        .mutations = &invalid,
    } })));
    var old = try engine.snapshot(1);
    defer old.deinit();
    try std.testing.expect(old.get("temporary") == null);
    try std.testing.expectEqualStrings("old", old.get("existing").?);
    try std.testing.expectEqual(@as(u64, 1), engine.lastSequence());
    const missing = [_]Mutation{.{ .delete = "missing" }};
    try std.testing.expectError(error.MissingRecord, engine.prepare(testRequest(&engine, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &missing } })));
    const valid = [_]Mutation{
        .{ .create = .{ .key = "", .value = "" } },
        .{ .put = .{ .key = "existing", .value = "new" } },
        .{ .delete = "existing" },
        .{ .create = .{ .key = "existing", .value = "replacement" } },
    };
    const request = testRequest(&engine, 4, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &valid } });
    _ = try applyTest(&engine, request);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 2), snapshot.count());
    try std.testing.expectEqualStrings("", snapshot.get("").?);
    try std.testing.expectEqualStrings("replacement", snapshot.get("existing").?);
    try std.testing.expectEqualStrings("old", old.get("existing").?);
    var stale = request;
    stale.request_id[0] = 5;
    try std.testing.expectError(error.HeadConflict, engine.prepare(stale));
}

test "state recursive forks share roots isolate heads and survive parent deletion" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    _ = try putTest(&engine, 1, 1, "record", "parent");
    _ = try applyTest(&engine, testRequest(&engine, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    try std.testing.expect(engine.branches.get(1).?.data.root == engine.branches.get(2).?.data.root);
    _ = try putTest(&engine, 2, 3, "record", "child");
    _ = try applyTest(&engine, testRequest(&engine, 4, .{ .fork = .{ .source_branch_id = 2, .target_branch_id = 3, .expected_source_head = 3 } }));
    _ = try putTest(&engine, 1, 5, "record", "parent changed");
    _ = try putTest(&engine, 2, 6, "record", "child changed");
    try std.testing.expectEqual(@as(u64, 6), engine.lastSequence());
    try std.testing.expectEqual(@as(u64, 5), try engine.branchHead(1));
    try std.testing.expectEqual(@as(u64, 6), try engine.branchHead(2));
    try std.testing.expectEqual(@as(u64, 4), try engine.branchHead(3));
    var grandchild = try engine.snapshot(3);
    defer grandchild.deinit();
    try std.testing.expectEqualStrings("child", grandchild.get("record").?);
    try std.testing.expectEqual(@as(u64, 6), grandchild.observed_sequence);
    _ = try applyTest(&engine, testRequest(&engine, 7, .{ .drop = .{ .branch_id = 2, .expected_head = 6 } }));
    try std.testing.expectError(error.BranchDeleted, engine.snapshot(2));
    try std.testing.expect((try engine.branchInfo(2)).deleted);
    try std.testing.expectEqual(@as(usize, 3), engine.branchSlots());
    try std.testing.expectError(error.BranchExists, engine.prepare(testRequest(&engine, 8, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 5 } })));
    var kept_snapshot = try engine.snapshot(3);
    defer kept_snapshot.deinit();
    try std.testing.expectEqualStrings("child", kept_snapshot.get("record").?);
    try std.testing.expectEqual(@as(?BranchId, 2), (try engine.branchInfo(3)).parent_id);
    _ = try putTest(&engine, 3, 9, "record", "grandchild");
    try std.testing.expectEqualStrings("child", grandchild.get("record").?);
}

test "state replay identities span branches within an epoch and historical head checks do not block retries" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    const mutations = [_]Mutation{.{ .put = .{ .key = "record", .value = "original" } }};
    const first = testRequest(&engine, 42, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } });
    const receipt = try applyTest(&engine, first);
    _ = try putTest(&engine, 1, 43, "record", "later");
    var repeated = try engine.prepare(first);
    defer repeated.deinit();
    try std.testing.expect(repeated.isReplay());
    try std.testing.expectEqualDeep(receipt, try engine.commit(&repeated));
    try std.testing.expectEqual(@as(u64, 2), engine.lastSequence());
    var mismatch = first;
    mismatch.command.batch.expected_head = 2;
    mismatch.request_hash = Engine.hashCommand(mismatch.command);
    try std.testing.expectError(error.IdempotencyConflict, engine.prepare(mismatch));
    mismatch.request_hash = first.request_hash;
    try std.testing.expectError(error.InvalidRequestHash, engine.prepare(mismatch));

    _ = try applyTest(&engine, testRequest(&engine, 44, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 2 } }));
    try std.testing.expectError(error.IdempotencyConflict, engine.prepare(testRequest(&engine, 42, .{ .batch = .{ .branch_id = 2, .expected_head = 3, .mutations = &mutations } })));
    const child = testRequest(&engine, 46, .{ .batch = .{ .branch_id = 2, .expected_head = 3, .mutations = &mutations } });
    var child_prepared = try engine.prepare(child);
    defer child_prepared.deinit();
    try std.testing.expect(!child_prepared.isReplay());
    const child_receipt = try engine.commit(&child_prepared);
    try std.testing.expectEqual(@as(u64, 4), child_receipt.sequence);
    try std.testing.expectEqual(@as(BranchId, 2), child_receipt.branch_id);
    _ = try applyTest(&engine, testRequest(&engine, 45, .{ .drop = .{ .branch_id = 2, .expected_head = 4 } }));
    var deleted_retry = try engine.prepare(child);
    defer deleted_retry.deinit();
    try std.testing.expect(deleted_retry.isReplay());
    try std.testing.expectEqualDeep(child_receipt, try engine.commit(&deleted_retry));
    try std.testing.expectEqual(@as(u64, 5), engine.lastSequence());
}

test "state current authorization and catalog versions precede historical replay" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    const mutations = [_]Mutation{.{ .put = .{ .key = "record", .value = "old" } }};
    const original = testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } });
    const receipt = try applyTest(&engine, original);
    var historical = try engine.snapshot(1);
    defer historical.deinit();
    _ = try applyTest(&engine, testRequest(&engine, 2, .{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 1 } }));
    try std.testing.expectError(error.AuthorizationEpochMismatch, engine.prepare(original));
    var renewed = original;
    renewed.context = engine.currentContext();
    var repeated = try engine.prepare(renewed);
    defer repeated.deinit();
    try std.testing.expectEqualDeep(receipt, try engine.commit(&repeated));
    _ = try applyTest(&engine, testRequest(&engine, 3, .{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 3 } }));
    try std.testing.expectError(error.CatalogVersionMismatch, engine.prepare(renewed));
    try std.testing.expectEqual(@as(u64, 1), try engine.branchHead(1));
    try std.testing.expectEqual(@as(u64, 3), engine.lastSequence());
    try std.testing.expectEqual(@as(u64, 1), historical.authorization_epoch);
    try std.testing.expectEqualStrings("old", historical.get("record").?);
    try std.testing.expectError(error.InvalidVersionAdvance, engine.prepare(testRequest(&engine, 4, .{ .advance_versions = .{ .authorization_epoch = 1, .catalog_version = 3 } })));
}

test "state publication rejects another owner and stale preparations" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var other = try Engine.init(std.testing.allocator, .{});
    defer other.deinit();
    const mutations = [_]Mutation{.{ .put = .{ .key = "record", .value = "one" } }};
    var first = try engine.prepare(testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } }));
    defer first.deinit();
    var second = try engine.prepare(testRequest(&engine, 2, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } }));
    defer second.deinit();
    try std.testing.expectError(error.WrongEngine, other.commit(&first));
    _ = try engine.commit(&second);
    try std.testing.expectError(error.StalePreparation, engine.commit(&first));
    try std.testing.expectEqual(@as(u64, 1), engine.lastSequence());
    try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
}

test "state deterministic durable replay reproduces branches receipts and version changes" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var recovered = try Engine.init(std.testing.allocator, .{});
    defer recovered.deinit();
    const one = [_]Mutation{.{ .put = .{ .key = "record", .value = "one" } }};
    const two = [_]Mutation{.{ .put = .{ .key = "record", .value = "two" } }};
    const commands = [_]Command{
        .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &one } },
        .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } },
        .{ .advance_versions = .{ .authorization_epoch = 4, .catalog_version = 7 } },
        .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &two } },
        .{ .fork = .{ .source_branch_id = 2, .target_branch_id = 3, .expected_source_head = 4 } },
        .{ .drop = .{ .branch_id = 2, .expected_head = 4 } },
    };
    for (commands, 0..) |command, index| {
        const request = testRequest(&engine, @intCast(index + 1), command);
        const receipt = try applyTest(&engine, request);
        const replayed = try recovered.replayDurable(receipt.sequence, request);
        try std.testing.expectEqualDeep(receipt, replayed);
    }
    try std.testing.expectEqual(engine.lastSequence(), recovered.lastSequence());
    try std.testing.expectEqualDeep(engine.currentContext(), recovered.currentContext());
    try std.testing.expectEqual(engine.receiptCount(), recovered.receiptCount());
    try std.testing.expect((try recovered.branchInfo(2)).deleted);
    var snapshot = try recovered.snapshot(3);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("two", snapshot.get("record").?);
    var duplicate = testRequest(&recovered, 1, commands[0]);
    try std.testing.expectError(error.ReplaySequenceMismatch, recovered.replayDurable(9, duplicate));
    try std.testing.expectError(error.DuplicateDurableRequest, recovered.replayDurable(7, duplicate));
    duplicate.request_id[0] = 90;
    duplicate.request_hash[0] ^= 1;
    try std.testing.expectError(error.InvalidRequestHash, recovered.replayDurable(7, duplicate));
    try std.testing.expectEqual(@as(u64, 6), recovered.lastSequence());
}

test "state length prefixed hashing separates byte boundaries order and operations" {
    const a = [_]Mutation{.{ .put = .{ .key = "a", .value = "bc" } }};
    const b = [_]Mutation{.{ .put = .{ .key = "ab", .value = "c" } }};
    const c = [_]Mutation{.{ .create = .{ .key = "a", .value = "bc" } }};
    const first = Engine.hashCommand(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &a } });
    // Independently encoded little-endian preimage and SHA-256 fixture.
    const expected = [_]u8{ 172, 62, 182, 33, 20, 89, 85, 72, 182, 50, 38, 221, 28, 214, 252, 173, 204, 141, 82, 66, 74, 70, 255, 125, 176, 51, 213, 183, 26, 174, 133, 39 };
    try std.testing.expectEqualSlices(u8, &expected, &first);
    const second = Engine.hashCommand(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &b } });
    const third = Engine.hashCommand(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &c } });
    const other_branch = Engine.hashCommand(.{ .batch = .{ .branch_id = 2, .expected_head = 0, .mutations = &a } });
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
    try std.testing.expect(!std.mem.eql(u8, &first, &third));
    try std.testing.expect(!std.mem.eql(u8, &first, &other_branch));
    const reversed_a = [_]Mutation{ a[0], b[0] };
    const reversed_b = [_]Mutation{ b[0], a[0] };
    try std.testing.expect(!std.mem.eql(
        u8,
        &Engine.hashCommand(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &reversed_a } }),
        &Engine.hashCommand(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &reversed_b } }),
    ));
}

fn expectAdmissionError(limits: Limits, command: Command, expected: anyerror) !void {
    var engine = try Engine.init(std.testing.allocator, limits);
    defer engine.deinit();
    try std.testing.expectError(expected, engine.prepare(testRequest(&engine, 1, command)));
    try std.testing.expectEqual(@as(u64, 0), engine.lastSequence());
    try std.testing.expectEqual(@as(usize, 0), engine.receiptCount());
}

test "state admission bounds request shape bytes and intermediate record count" {
    const mutations = [_]Mutation{
        .{ .put = .{ .key = "aa", .value = "vv" } },
        .{ .put = .{ .key = "bb", .value = "ww" } },
    };
    const command: Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } };
    try expectAdmissionError(.{ .max_mutations = 1 }, command, error.MutationLimit);
    try expectAdmissionError(.{ .max_key_bytes = 1 }, command, error.KeyTooLarge);
    try expectAdmissionError(.{ .max_value_bytes = 1 }, command, error.ValueTooLarge);
    try expectAdmissionError(.{ .max_request_bytes = 1 }, command, error.RequestTooLarge);
    try expectAdmissionError(.{ .max_records_per_branch = 1 }, command, error.RecordLimit);
    try expectAdmissionError(.{}, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{} } }, error.EmptyBatch);
    try expectAdmissionError(.{}, .{ .batch = .{ .branch_id = 0, .expected_head = 0, .mutations = &mutations } }, error.InvalidBranchId);
    try expectAdmissionError(.{}, .{ .fork = .{ .source_branch_id = 0, .target_branch_id = 2, .expected_source_head = 0 } }, error.InvalidBranchId);
    try std.testing.expectError(error.InvalidLimits, Engine.init(std.testing.allocator, .{ .max_branches = 0 }));
}

test "state branch tombstones and receipts consume explicit limits without eviction" {
    var engine = try Engine.init(std.testing.allocator, .{ .max_branches = 2 });
    defer engine.deinit();
    const fork = testRequest(&engine, 1, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 0 } });
    _ = try applyTest(&engine, fork);
    _ = try applyTest(&engine, testRequest(&engine, 2, .{ .drop = .{ .branch_id = 2, .expected_head = 1 } }));
    try std.testing.expectError(error.BranchLimit, engine.prepare(testRequest(&engine, 3, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 0 } })));
    var old_fork = try engine.prepare(fork);
    defer old_fork.deinit();
    try std.testing.expect(old_fork.isReplay());
    _ = try engine.commit(&old_fork);
    try std.testing.expectError(error.BranchDeleted, engine.snapshot(2));

    var bounded = try Engine.init(std.testing.allocator, .{ .max_receipts = 1 });
    defer bounded.deinit();
    const mutations = [_]Mutation{.{ .put = .{ .key = "k", .value = "v" } }};
    const first = testRequest(&bounded, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } });
    const original = try applyTest(&bounded, first);
    var repeated = try bounded.prepare(first);
    defer repeated.deinit();
    try std.testing.expectEqualDeep(original, try bounded.commit(&repeated));
    try std.testing.expectError(error.ReceiptCapacity, bounded.prepare(testRequest(&bounded, 2, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &mutations } })));
    try std.testing.expectEqual(@as(usize, 1), bounded.receiptCount());
    try std.testing.expectEqual(@as(u64, 1), bounded.lastSequence());
}

test "state fork publication uses preallocated catalog capacity" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var engine = try Engine.init(tracker.allocator(), .{});
    defer engine.deinit();
    _ = try putTest(&engine, 1, 1, "record", "shared");
    for (2..26) |id| {
        tracker.fail_index = std.math.maxInt(usize);
        var prepared = try engine.prepare(testRequest(&engine, @intCast(id), .{ .fork = .{
            .source_branch_id = 1,
            .target_branch_id = @intCast(id),
            .expected_source_head = 1,
        } }));
        defer prepared.deinit();
        tracker.fail_index = tracker.alloc_index;
        _ = try engine.commit(&prepared);
        try std.testing.expect(engine.branches.get(1).?.data.root == engine.branches.get(@intCast(id)).?.data.root);
    }
    try std.testing.expectEqual(@as(usize, 25), engine.branchSlots());
    try std.testing.expectEqual(@as(u64, 1), try engine.branchHead(1));
    try std.testing.expectEqual(@as(u64, 25), engine.lastSequence());
}

fn stateAllocationFailureExercise(allocator: Allocator) !void {
    var engine = try Engine.init(allocator, .{});
    defer engine.deinit();
    const initial = [_]Mutation{
        .{ .create = .{ .key = "a", .value = "first" } },
        .{ .create = .{ .key = "b", .value = "second" } },
        .{ .put = .{ .key = "c", .value = "third" } },
    };
    _ = try applyTest(&engine, testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &initial } }));
    var kept_snapshot = try engine.snapshot(1);
    defer kept_snapshot.deinit();
    _ = try applyTest(&engine, testRequest(&engine, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    const changed = [_]Mutation{
        .{ .put = .{ .key = "a", .value = "changed" } },
        .{ .delete = "b" },
        .{ .create = .{ .key = "d", .value = "fourth" } },
    };
    _ = try applyTest(&engine, testRequest(&engine, 3, .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &changed } }));
    _ = try applyTest(&engine, testRequest(&engine, 4, .{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 4 } }));
    _ = try applyTest(&engine, testRequest(&engine, 5, .{ .drop = .{ .branch_id = 2, .expected_head = 3 } }));
    try std.testing.expectEqualStrings("first", kept_snapshot.get("a").?);
    try std.testing.expectEqualStrings("second", kept_snapshot.get("b").?);
    try std.testing.expectEqual(@as(u64, 5), engine.lastSequence());
}

test "state allocation failure at every preparation stage leaks no owned roots" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, stateAllocationFailureExercise, .{});
}

test "state failed preparation preserves current roots receipts heads and versions" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var engine = try Engine.init(tracker.allocator(), .{});
    defer engine.deinit();
    _ = try putTest(&engine, 1, 1, "existing", "old");
    const mutations = [_]Mutation{
        .{ .put = .{ .key = "existing", .value = "new" } },
        .{ .create = .{ .key = "additional", .value = "value" } },
    };
    const request = testRequest(&engine, 2, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &mutations } });
    const baseline = tracker.allocated_bytes - tracker.freed_bytes;
    var failures: usize = 0;
    while (true) : (failures += 1) {
        tracker.fail_index = tracker.alloc_index + failures;
        if (engine.prepare(request)) |value| {
            var prepared = value;
            prepared.deinit();
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
        }
        try std.testing.expectEqual(@as(u64, 1), engine.lastSequence());
        try std.testing.expectEqual(@as(u64, 1), try engine.branchHead(1));
        try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
        try std.testing.expectEqualDeep(Context{ .authorization_epoch = 1, .catalog_version = 1 }, engine.currentContext());
        var snapshot = try engine.snapshot(1);
        try std.testing.expectEqualStrings("old", snapshot.get("existing").?);
        try std.testing.expect(snapshot.get("additional") == null);
        snapshot.deinit();
        try std.testing.expectEqual(baseline, tracker.allocated_bytes - tracker.freed_bytes);
    }
    try std.testing.expect(failures > 2);
    try std.testing.expectEqual(baseline, tracker.allocated_bytes - tracker.freed_bytes);
}

test "state snapshots outlive engine and global sequence never wraps" {
    var kept_snapshot = block: {
        var engine = try Engine.init(std.testing.allocator, .{});
        defer engine.deinit();
        _ = try putTest(&engine, 1, 1, "record", "retained");
        break :block try engine.snapshot(1);
    };
    defer kept_snapshot.deinit();
    try std.testing.expectEqualStrings("retained", kept_snapshot.get("record").?);
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    engine.sequence = std.math.maxInt(u64);
    const mutations = [_]Mutation{.{ .put = .{ .key = "record", .value = "new" } }};
    try std.testing.expectError(error.SequenceExhausted, engine.prepare(testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } })));
    try std.testing.expectEqual(@as(usize, 0), engine.receiptCount());
}

test "staging clone preserves complete state and owns independent publication" {
    var original = try Engine.init(std.testing.allocator, .{ .max_branches = 7, .max_receipts = 31 });
    var original_live = true;
    defer if (original_live) original.deinit();
    const first = try putTest(&original, 1, 1, "key", "base");
    _ = try applyTest(&original, testRequest(&original, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    _ = try applyTest(&original, testRequest(&original, 3, .{ .drop = .{ .branch_id = 2, .expected_head = 2 } }));
    _ = try applyTest(&original, testRequest(&original, 4, .{ .advance_versions = .{ .authorization_epoch = 3, .catalog_version = 5 } }));
    var staged = try original.cloneForStaging(std.testing.allocator);
    defer staged.deinit();
    try std.testing.expectEqualDeep(original.limits, staged.limits);
    try std.testing.expectEqual(original.currentContext(), staged.currentContext());
    try std.testing.expectEqual(@as(u64, 4), staged.lastSequence());
    try std.testing.expectEqual(@as(usize, 4), staged.receiptCount());
    try std.testing.expectEqual(first, (try staged.receipt(1, first.request_id)).?);
    try std.testing.expectEqual(try original.branchInfo(2), try staged.branchInfo(2));
    try std.testing.expectError(error.BranchDeleted, staged.snapshot(2));
    var before = try original.snapshot(1);
    defer before.deinit();
    _ = try putTest(&staged, 1, 5, "key", "staged");
    _ = try putTest(&original, 1, 6, "other", "original only");
    var live = try original.snapshot(1);
    defer live.deinit();
    var next = try staged.snapshot(1);
    defer next.deinit();
    try std.testing.expectEqualStrings("base", before.get("key").?);
    try std.testing.expectEqualStrings("base", live.get("key").?);
    try std.testing.expectEqualStrings("staged", next.get("key").?);
    try std.testing.expect(next.get("other") == null);
    try std.testing.expect((try original.receipt(1, .{5} ++ .{0} ** 15)) == null);
    try std.testing.expect((try staged.receipt(1, .{6} ++ .{0} ** 15)) == null);
    original.deinit();
    original_live = false;
    _ = try putTest(&staged, 1, 7, "after", "source released");
    var kept_snapshot = try staged.snapshot(1);
    defer kept_snapshot.deinit();
    try std.testing.expectEqualStrings("source released", kept_snapshot.get("after").?);
}

fn stagingAllocationExercise(allocator: Allocator) !void {
    var original = try Engine.init(std.testing.allocator, .{});
    defer original.deinit();
    _ = try putTest(&original, 1, 1, "key", "value");
    _ = try applyTest(&original, testRequest(&original, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } }));
    var clone = try original.cloneForStaging(allocator);
    defer clone.deinit();
    try std.testing.expectEqual(@as(usize, 2), clone.branchSlots());
    var kept_snapshot = try clone.snapshot(2);
    defer kept_snapshot.deinit();
    try std.testing.expectEqualStrings("value", kept_snapshot.get("key").?);
    try std.testing.expectEqual(@as(u64, 2), original.lastSequence());
}

test "staging clone allocation failures retain source roots without leaks" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, stagingAllocationExercise, .{});
}

fn checkpointTestEngine(allocator: Allocator) !Engine {
    var engine = try Engine.init(allocator, .{});
    errdefer engine.deinit();
    _ = try putTest(&engine, 1, 1, "z", "old");
    _ = try putTest(&engine, 1, 2, "a", "first");
    _ = try applyTest(&engine, testRequest(&engine, 3, .{ .fork = .{
        .source_branch_id = 1,
        .target_branch_id = 9,
        .expected_source_head = 2,
    } }));
    _ = try putTest(&engine, 9, 4, "z", "child");
    var control = testRequest(&engine, 5, .{ .advance_versions = .{
        .authorization_epoch = 2,
        .catalog_version = 3,
    } });
    control.logical_request_hash = [_]u8{7} ** 32;
    _ = try applyTest(&engine, control);
    _ = try applyTest(&engine, testRequest(&engine, 6, .{ .drop = .{
        .branch_id = 1,
        .expected_head = 2,
    } }));
    return engine;
}

test "checkpoint roundtrip owns bytes and retains typed timeline after source release" {
    var original = try checkpointTestEngine(std.testing.allocator);
    var image = try original.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    original.deinit();
    try std.testing.expectEqual(@as(usize, 2), image.image.branches.len);
    try std.testing.expect(image.image.branches[0].deleted);
    try std.testing.expectEqual(@as(usize, 0), image.image.branches[0].records.len);
    try std.testing.expectEqualStrings("a", image.image.branches[1].records[0].key);
    try std.testing.expectEqualStrings("z", image.image.branches[1].records[1].key);
    try std.testing.expectEqual(checkpoint_image.Kind.advance_versions, image.image.receipts[4].kind);
    try std.testing.expectEqual([_]u8{7} ** 32, image.image.receipts[4].logical_request_hash.?);
    var restored = try Engine.importCheckpoint(std.testing.allocator, .{}, &image.image, checkpoint_image.default_max_bytes);
    var exported_again = try restored.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    defer exported_again.deinit();
    try std.testing.expectEqualDeep(image.image, exported_again.image);
    image.deinit();
    defer restored.deinit();
    try std.testing.expectEqual(@as(u64, 6), restored.lastSequence());
    try std.testing.expectError(error.BranchDeleted, restored.snapshot(1));
    var snapshot = try restored.snapshot(9);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("child", snapshot.get("z").?);
    try std.testing.expectEqualStrings("first", snapshot.get("a").?);
    try std.testing.expectEqualDeep(Context{ .authorization_epoch = 2, .catalog_version = 3 }, restored.currentContext());
    try std.testing.expectEqual(@as(usize, 6), restored.receiptCount());
}

test "checkpoint import rejects timeline ancestry reuse and malformed terminal state" {
    var original = try checkpointTestEngine(std.testing.allocator);
    defer original.deinit();
    var owned = try original.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    defer owned.deinit();
    var branches = try std.testing.allocator.dupe(checkpoint_image.Branch, owned.image.branches);
    defer std.testing.allocator.free(branches);
    var receipts = try std.testing.allocator.dupe(checkpoint_image.Receipt, owned.image.receipts);
    defer std.testing.allocator.free(receipts);
    var image = owned.image;
    image.branches = branches;
    image.receipts = receipts;

    branches[1].base_head = 1;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    branches[1].base_head = 2;
    branches[1].parent_id = 9;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    branches[1].parent_id = 1;
    branches[0].deleted = false;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    branches[0].deleted = true;
    receipts[5].kind = .batch;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    receipts[5].kind = .drop;
    receipts[3].request_id = receipts[2].request_id;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    receipts[3].request_id = owned.image.receipts[3].request_id;
    receipts[4].branch_id = 1;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    receipts[4].branch_id = 0;
    branches[0].records = branches[1].records;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    branches[0].records = owned.image.branches[0].records;
    const reversed = [_]checkpoint_image.Entry{ branches[1].records[1], branches[1].records[0] };
    branches[1].records = &reversed;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    branches[1].records = owned.image.branches[1].records;
    try std.testing.expectError(error.RequestTooLarge, Engine.importCheckpoint(std.testing.allocator, .{}, &image, 1));
    image.context.authorization_epoch = 0;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    image.context.authorization_epoch = 2;
    image.context.catalog_version = 0;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
}

test "checkpoint accepts parent ID above child ID and rejects impossible fork timeline" {
    var engine = try Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    _ = try applyTest(&engine, testRequest(&engine, 1, .{ .fork = .{
        .source_branch_id = 1,
        .target_branch_id = 20,
        .expected_source_head = 0,
    } }));
    _ = try applyTest(&engine, testRequest(&engine, 2, .{ .fork = .{
        .source_branch_id = 20,
        .target_branch_id = 2,
        .expected_source_head = 1,
    } }));
    var owned = try engine.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    defer owned.deinit();
    var imported = try Engine.importCheckpoint(std.testing.allocator, .{}, &owned.image, checkpoint_image.default_max_bytes);
    defer imported.deinit();
    try std.testing.expectEqual(@as(u64, 2), try imported.branchHead(2));
    var receipts = try std.testing.allocator.dupe(checkpoint_image.Receipt, owned.image.receipts);
    defer std.testing.allocator.free(receipts);
    receipts[0].kind = .drop;
    var malformed = owned.image;
    malformed.receipts = receipts;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &malformed, checkpoint_image.default_max_bytes));
}

test "checkpoint rejects records before first main batch and impossible context history" {
    const records = [_]checkpoint_image.Entry{.{ .key = "a", .value = "value" }};
    const branches = [_]checkpoint_image.Branch{.{
        .id = 1,
        .parent_id = null,
        .base_head = 0,
        .created_sequence = 0,
        .head = 0,
        .deleted = false,
        .records = &records,
    }};
    var image: checkpoint_image.Image = .{ .branches = &branches };
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));

    image.branches = &.{.{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 0, .deleted = false, .records = &.{} }};
    image.context.authorization_epoch = 2;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));

    var original = try checkpointTestEngine(std.testing.allocator);
    defer original.deinit();
    var owned = try original.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    defer owned.deinit();
    image = owned.image;
    image.context = .{ .authorization_epoch = 1, .catalog_version = 1 };
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
}

test "checkpoint receipt identity spans branches within an epoch" {
    var original = try checkpointTestEngine(std.testing.allocator);
    defer original.deinit();
    var owned = try original.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    defer owned.deinit();
    var receipts = try std.testing.allocator.dupe(checkpoint_image.Receipt, owned.image.receipts);
    defer std.testing.allocator.free(receipts);
    receipts[3].request_id = receipts[0].request_id;
    var image = owned.image;
    image.receipts = receipts;
    try std.testing.expectError(error.InvalidCheckpoint, Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes));
    receipts[3].request_id = owned.image.receipts[3].request_id;
    var imported = try Engine.importCheckpoint(std.testing.allocator, .{}, &image, checkpoint_image.default_max_bytes);
    defer imported.deinit();
    try std.testing.expect((try imported.receipt(1, receipts[0].request_id)) != null);
    try std.testing.expectEqual(@as(BranchId, 9), (try imported.receipt(1, receipts[3].request_id)).?.branch_id);
}

fn checkpointAllocationExercise(allocator: Allocator) !void {
    var original = try checkpointTestEngine(std.testing.allocator);
    defer original.deinit();
    var image = try original.exportCheckpoint(allocator, checkpoint_image.default_max_bytes);
    defer image.deinit();
    var restored = try Engine.importCheckpoint(allocator, .{}, &image.image, checkpoint_image.default_max_bytes);
    defer restored.deinit();
    try std.testing.expectEqual(@as(u64, 6), restored.lastSequence());
}

test "checkpoint export and import rollback every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkpointAllocationExercise, .{});
}

fn resultKeyFor(id: u8) [result_prefix.len + 32]u8 {
    var key: [result_prefix.len + 32]u8 = undefined;
    @memset(&key, 'a');
    @memcpy(key[0..result_prefix.len], result_prefix);
    key[key.len - 1] = '0' + id;
    return key;
}

test "retained receipt and result tables stay within a preallocated cap" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const cap: u32 = 8;
    var engine = try Engine.init(tracker.allocator(), .{ .max_receipts = cap, .max_records_per_branch = 64 });
    defer engine.deinit();
    try std.testing.expect(retained.byteBudget(cap) / cap <= 1024);
    try std.testing.expect(retained.byteBudget(100_000) <= 80 * 1024 * 1024);
    const baseline = tracker.allocated_bytes - tracker.freed_bytes;
    const first_key = resultKeyFor(0);
    const first_mutations = [_]Mutation{
        .{ .create = .{ .key = &first_key, .value = "result" } },
        .{ .create = .{ .key = accounting_key, .value = "hint" } },
    };
    const first = testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &first_mutations } });
    _ = try applyTest(&engine, first);
    var i: u8 = 1;
    while (i < 6) : (i += 1) {
        const key = resultKeyFor(i);
        const mutations = [_]Mutation{
            .{ .create = .{ .key = &key, .value = "result" } },
            .{ .put = .{ .key = accounting_key, .value = "hint-2" } },
        };
        _ = try applyTest(&engine, testRequest(&engine, i + 1, .{ .batch = .{
            .branch_id = 1,
            .expected_head = try engine.branchHead(1),
            .mutations = &mutations,
        } }));
    }
    try std.testing.expectEqual(baseline, tracker.allocated_bytes - tracker.freed_bytes);
    try std.testing.expectEqual(@as(usize, 6), engine.receiptCount());
    var repeated = try engine.prepare(first);
    defer repeated.deinit();
    try std.testing.expect(repeated.isReplay());
    _ = try engine.commit(&repeated);
    try std.testing.expectEqual(baseline, tracker.allocated_bytes - tracker.freed_bytes);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const kept = resultKeyFor(3);
    try std.testing.expectEqualStrings("result", snapshot.get(&kept).?);
    try std.testing.expectEqualStrings("hint-2", snapshot.get(accounting_key).?);
    try std.testing.expectEqual(@as(usize, 0), snapshot.count());
    _ = try applyTest(&engine, testRequest(&engine, 7, .{ .fork = .{
        .source_branch_id = 1,
        .target_branch_id = 2,
        .expected_source_head = try engine.branchHead(1),
    } }));
    var child = try engine.snapshot(2);
    defer child.deinit();
    try std.testing.expectEqualStrings("result", child.get(&kept).?);
    try std.testing.expectEqualStrings("hint-2", child.get(accounting_key).?);
    const child_key = resultKeyFor(1);
    const child_write = [_]Mutation{.{ .create = .{ .key = &child_key, .value = "child" } }};
    try std.testing.expectError(error.RecordExists, engine.prepare(testRequest(&engine, 8, .{ .batch = .{
        .branch_id = 2,
        .expected_head = try engine.branchHead(2),
        .mutations = &child_write,
    } })));
    const last_key = resultKeyFor(6);
    const last = [_]Mutation{.{ .create = .{ .key = &last_key, .value = "last" } }};
    _ = try applyTest(&engine, testRequest(&engine, 10, .{ .batch = .{
        .branch_id = 1,
        .expected_head = try engine.branchHead(1),
        .mutations = &last,
    } }));
    try std.testing.expectEqual(@as(usize, cap), engine.receiptCount());
    const overflow_key = resultKeyFor(9);
    const overflow = [_]Mutation{.{ .create = .{ .key = &overflow_key, .value = "overflow" } }};
    try std.testing.expectError(error.ReceiptCapacity, engine.prepare(testRequest(&engine, 9, .{ .batch = .{
        .branch_id = 1,
        .expected_head = try engine.branchHead(1),
        .mutations = &overflow,
    } })));

    var limited = try Engine.init(std.testing.allocator, .{ .max_receipts = 8, .max_records_per_branch = 1 });
    defer limited.deinit();
    const one = resultKeyFor(1);
    const only = [_]Mutation{.{ .create = .{ .key = &one, .value = "one" } }};
    _ = try applyTest(&limited, testRequest(&limited, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &only } }));
    const two = resultKeyFor(2);
    const another = [_]Mutation{.{ .create = .{ .key = &two, .value = "two" } }};
    try std.testing.expectError(error.RecordLimit, limited.prepare(testRequest(&limited, 2, .{ .batch = .{
        .branch_id = 1,
        .expected_head = 1,
        .mutations = &another,
    } })));
    try std.testing.expectEqual(@as(usize, 1), limited.receiptCount());
}

fn resultWrite(engine: *Engine, branch_id: BranchId, id: u8, mutation: Mutation) !Receipt {
    const mutations = [_]Mutation{mutation};
    return applyTest(engine, testRequest(engine, id, .{ .batch = .{
        .branch_id = branch_id,
        .expected_head = try engine.branchHead(branch_id),
        .mutations = &mutations,
    } }));
}

fn forkTest(engine: *Engine, id: u8, source: BranchId, target: BranchId) !Receipt {
    return applyTest(engine, testRequest(engine, id, .{ .fork = .{
        .source_branch_id = source,
        .target_branch_id = target,
        .expected_source_head = try engine.branchHead(source),
    } }));
}

test "retained results freeze at fork and survive a dropped intermediate branch" {
    var engine = try Engine.init(std.testing.allocator, .{ .max_receipts = 64 });
    defer engine.deinit();
    const deleted = resultKeyFor(0);
    const untouched = resultKeyFor(1);
    const later = resultKeyFor(2);
    const replaced = resultKeyFor(3);
    _ = try resultWrite(&engine, 1, 1, .{ .create = .{ .key = &deleted, .value = "parent-0" } });
    _ = try resultWrite(&engine, 1, 2, .{ .create = .{ .key = &untouched, .value = "parent-1" } });
    _ = try resultWrite(&engine, 1, 3, .{ .create = .{ .key = &replaced, .value = "parent-3" } });
    _ = try forkTest(&engine, 4, 1, 2);
    _ = try resultWrite(&engine, 1, 5, .{ .create = .{ .key = &later, .value = "parent-2" } });
    {
        var child = try engine.snapshot(2);
        defer child.deinit();
        try std.testing.expectEqualStrings("parent-0", child.get(&deleted).?);
        try std.testing.expectEqualStrings("parent-1", child.get(&untouched).?);
        try std.testing.expect(child.get(&later) == null);
    }
    _ = try resultWrite(&engine, 2, 6, .{ .create = .{ .key = &later, .value = "child-2" } });
    _ = try resultWrite(&engine, 2, 7, .{ .delete = &deleted });
    _ = try resultWrite(&engine, 2, 8, .{ .put = .{ .key = &replaced, .value = "child-3" } });
    {
        var parent = try engine.snapshot(1);
        defer parent.deinit();
        try std.testing.expectEqualStrings("parent-0", parent.get(&deleted).?);
        try std.testing.expectEqualStrings("parent-2", parent.get(&later).?);
        try std.testing.expectEqualStrings("parent-3", parent.get(&replaced).?);
    }
    _ = try forkTest(&engine, 9, 2, 3);
    _ = try applyTest(&engine, testRequest(&engine, 10, .{ .drop = .{ .branch_id = 2, .expected_head = try engine.branchHead(2) } }));
    var grandchild = try engine.snapshot(3);
    defer grandchild.deinit();
    try std.testing.expect(grandchild.get(&deleted) == null);
    // Inherited by branch 2 from branch 1 and never overridden there.
    try std.testing.expectEqualStrings("parent-1", grandchild.get(&untouched).?);
    try std.testing.expectEqualStrings("child-2", grandchild.get(&later).?);
    try std.testing.expectEqualStrings("child-3", grandchild.get(&replaced).?);
    // Write-side visibility agrees with snapshots.
    const again = [_]Mutation{.{ .create = .{ .key = &untouched, .value = "again" } }};
    try std.testing.expectError(error.RecordExists, engine.prepare(testRequest(&engine, 11, .{ .batch = .{
        .branch_id = 3,
        .expected_head = try engine.branchHead(3),
        .mutations = &again,
    } })));
    _ = try resultWrite(&engine, 3, 12, .{ .create = .{ .key = &deleted, .value = "grandchild-0" } });
    var image = try engine.exportCheckpoint(std.testing.allocator, checkpoint_image.default_max_bytes);
    defer image.deinit();
    var restored = try Engine.importCheckpoint(std.testing.allocator, .{ .max_receipts = 64 }, &image.image, checkpoint_image.default_max_bytes);
    defer restored.deinit();
    var live = try engine.snapshot(3);
    defer live.deinit();
    var copy = try restored.snapshot(3);
    defer copy.deinit();
    for ([_][]const u8{ &deleted, &untouched, &later, &replaced }) |key| {
        try std.testing.expectEqualStrings(live.get(key).?, copy.get(key).?);
    }
}

test "retained results stay frozen for snapshots across in-place appends and staged forks" {
    var original = try Engine.init(std.testing.allocator, .{ .max_receipts = 64 });
    var original_live = true;
    defer if (original_live) original.deinit();
    const first = resultKeyFor(0);
    const appended = resultKeyFor(1);
    const staged_key = resultKeyFor(2);
    const after_fork = resultKeyFor(3);
    const child_key = resultKeyFor(4);
    _ = try resultWrite(&original, 1, 1, .{ .create = .{ .key = &first, .value = "first" } });
    var before = try original.snapshot(1);
    defer before.deinit();
    // The unique owner appends in place; the old floor hides both writes.
    _ = try resultWrite(&original, 1, 2, .{ .put = .{ .key = &first, .value = "second" } });
    _ = try resultWrite(&original, 1, 3, .{ .create = .{ .key = &appended, .value = "later" } });
    try std.testing.expectEqualStrings("first", before.get(&first).?);
    try std.testing.expect(before.get(&appended) == null);

    var staged = try original.cloneForStaging(std.testing.allocator);
    defer staged.deinit();
    _ = try resultWrite(&staged, 1, 4, .{ .create = .{ .key = &staged_key, .value = "staged" } });
    _ = try forkTest(&staged, 5, 1, 2);
    _ = try resultWrite(&staged, 1, 6, .{ .create = .{ .key = &after_fork, .value = "after-fork" } });
    var pending_child = try staged.snapshot(2);
    defer pending_child.deinit();
    try std.testing.expectEqualStrings("staged", pending_child.get(&staged_key).?);
    try std.testing.expectEqualStrings("second", pending_child.get(&first).?);
    try std.testing.expect(pending_child.get(&after_fork) == null);
    {
        var source = try original.snapshot(1);
        defer source.deinit();
        try std.testing.expect(source.get(&staged_key) == null);
    }
    original.deinit();
    original_live = false;
    // Now unique: the next preparation folds the staged delta in place.
    _ = try resultWrite(&staged, 2, 7, .{ .create = .{ .key = &child_key, .value = "child" } });
    var folded_child = try staged.snapshot(2);
    defer folded_child.deinit();
    try std.testing.expectEqualStrings("staged", folded_child.get(&staged_key).?);
    try std.testing.expectEqualStrings("child", folded_child.get(&child_key).?);
    try std.testing.expect(folded_child.get(&after_fork) == null);
    var folded_parent = try staged.snapshot(1);
    defer folded_parent.deinit();
    try std.testing.expectEqualStrings("after-fork", folded_parent.get(&after_fork).?);
    try std.testing.expect(folded_parent.get(&child_key) == null);
    try std.testing.expectEqualStrings("staged", pending_child.get(&staged_key).?);
    try std.testing.expectEqualStrings("first", before.get(&first).?);
    const duplicate = [_]Mutation{.{ .create = .{ .key = &staged_key, .value = "duplicate" } }};
    try std.testing.expectError(error.RecordExists, staged.prepare(testRequest(&staged, 8, .{ .batch = .{
        .branch_id = 2,
        .expected_head = try staged.branchHead(2),
        .mutations = &duplicate,
    } })));
    _ = try resultWrite(&staged, 2, 9, .{ .create = .{ .key = &after_fork, .value = "child-3" } });
}

test "full retained tables reject new records without changing state and keep replay" {
    var engine = try Engine.init(std.testing.allocator, .{ .max_receipts = 4, .max_records_per_branch = 64 });
    defer engine.deinit();
    const keys = [_][result_prefix.len + 32]u8{ resultKeyFor(0), resultKeyFor(1), resultKeyFor(2), resultKeyFor(3), resultKeyFor(4) };
    const three = [_]Mutation{
        .{ .create = .{ .key = &keys[0], .value = "a" } },
        .{ .create = .{ .key = &keys[1], .value = "b" } },
        .{ .create = .{ .key = &keys[2], .value = "c" } },
    };
    const first = testRequest(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &three } });
    _ = try applyTest(&engine, first);
    const head = try engine.branchHead(1);
    // Two results do not fit in the one remaining result slot.
    const two = [_]Mutation{
        .{ .create = .{ .key = &keys[3], .value = "d" } },
        .{ .create = .{ .key = &keys[4], .value = "e" } },
    };
    try std.testing.expectError(error.RecordLimit, engine.prepare(testRequest(&engine, 2, .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &two } })));
    try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
    try std.testing.expectEqual(head, try engine.branchHead(1));
    _ = try resultWrite(&engine, 1, 3, .{ .create = .{ .key = &keys[3], .value = "d" } });
    // A tombstone also needs a slot.
    try std.testing.expectError(error.RecordLimit, resultWrite(&engine, 1, 4, .{ .delete = &keys[0] }));
    _ = try putTest(&engine, 1, 5, "plain", "x");
    _ = try putTest(&engine, 1, 6, "plain", "y");
    try std.testing.expectEqual(@as(usize, 4), engine.receiptCount());
    try std.testing.expectError(error.ReceiptCapacity, putTest(&engine, 1, 7, "plain", "z"));
    const full_head = try engine.branchHead(1);
    var replay = try engine.prepare(first);
    defer replay.deinit();
    try std.testing.expect(replay.isReplay());
    _ = try engine.commit(&replay);
    try std.testing.expectEqual(@as(usize, 4), engine.receiptCount());
    try std.testing.expectEqual(full_head, try engine.branchHead(1));
    var view = try engine.snapshot(1);
    defer view.deinit();
    try std.testing.expectEqualStrings("a", view.get(&keys[0]).?);
    try std.testing.expectEqualStrings("d", view.get(&keys[3]).?);
    try std.testing.expect(view.get(&keys[4]) == null);
    try std.testing.expectEqualStrings("y", view.get("plain").?);
}

const RetainedReader = struct {
    snapshot: Snapshot,
    key: []const u8,
    failures: *std.atomic.Value(usize),
};

fn retainedReader(context: RetainedReader) void {
    var snapshot = context.snapshot;
    defer snapshot.deinit();
    for (0..2000) |_| {
        var copy = snapshot.clone();
        defer copy.deinit();
        const value = copy.get(context.key) orelse {
            _ = context.failures.fetchAdd(1, .monotonic);
            continue;
        };
        if (!std.mem.eql(u8, value, "stable")) _ = context.failures.fetchAdd(1, .monotonic);
    }
}

test "retained snapshots read and release across threads while the unique writer appends" {
    // page_allocator permits concurrent frees; testing.allocator does not.
    var engine = try Engine.init(std.heap.page_allocator, .{ .max_receipts = 4096 });
    defer engine.deinit();
    const key = resultKeyFor(0);
    _ = try resultWrite(&engine, 1, 1, .{ .create = .{ .key = &key, .value = "stable" } });
    var failures = std.atomic.Value(usize).init(0);
    var threads: [4]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (threads[0..spawned]) |thread| thread.join();
    for (&threads) |*thread| {
        var snapshot = try engine.snapshot(1);
        thread.* = std.Thread.spawn(.{}, retainedReader, .{RetainedReader{
            .snapshot = snapshot,
            .key = &key,
            .failures = &failures,
        }}) catch |err| {
            snapshot.deinit();
            return err;
        };
        spawned += 1;
    }
    // Each replacement rewrites the key's index cell in place while readers
    // walk it, and each engine snapshot retains the shared tables.
    var round: u32 = 0;
    while (round < 1000) : (round += 1) {
        const mutations = [_]Mutation{.{ .put = .{ .key = &key, .value = "moving" } }};
        var request = testRequest(&engine, 0, .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = &mutations } });
        std.mem.writeInt(u32, request.request_id[0..4], round + 2, .little);
        _ = try applyTest(&engine, request);
        var view = try engine.snapshot(1);
        view.deinit();
    }
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try std.testing.expectEqual(@as(usize, 0), failures.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), engine.store.refs.load(.monotonic));
}

// Monotone owner nonce is consumed before staging. Failed preparations never
// reuse it; durable identities remain the separate store/generation contract.
// Atomic native-word issuance supports baseline wasm32 without shared-memory64 atomics.
// Its finite32-bit namespace refuses permanently on exhaustion.
var root_nonce_counter: std.atomic.Value(usize) = .init(0);
fn reserveRootNonce() error{RootNonceExhausted}!u64 {
    return issueRootNonce(&root_nonce_counter);
}
fn issueRootNonce(counter: *std.atomic.Value(usize)) error{RootNonceExhausted}!u64 {
    var old = counter.load(.monotonic);
    while (true) {
        const next = std.math.add(usize, old, 1) catch return error.RootNonceExhausted;
        old = counter.cmpxchgWeak(old, next, .monotonic, .monotonic) orelse return @intCast(next);
    }
}

test "owner nonce issuance consumes last value then permanently refuses without wrap" {
    var counter: std.atomic.Value(usize) = .init(std.math.maxInt(usize) - 1);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(usize)), try issueRootNonce(&counter));
    try std.testing.expectError(error.RootNonceExhausted, issueRootNonce(&counter));
    try std.testing.expectError(error.RootNonceExhausted, issueRootNonce(&counter));
    try std.testing.expectEqual(std.math.maxInt(usize), counter.load(.monotonic));
}
