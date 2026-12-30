//! Canonical disk owner.
const std = @import("std");
const state = @import("../engine/state.zig");
const disk = @import("paged_store.zig");
const history = @import("paged_history.zig");
pub const metadata_key = [_]u8{4};
pub const metadata_size = 1232;
pub const catalog_capacity = 16;
pub const Branch = struct {
    id: u64,
    parent: u64 = 0,
    base_head: u64 = 0,
    created: u64 = 0,
    head: u64 = 0,
    records: u64 = 0,
    deleted: bool = false,
};
pub const Metadata = struct {
    context: state.Context = .{ .authorization_epoch = 1, .catalog_version = 1 },
    data_records: u64 = 0,
    receipt_count: u64 = 0,
    branch_count: usize = 1,
    profile_anchor: ?[112]u8 = null,
    branches: [catalog_capacity]Branch = @splat(.{ .id = 0 }),
    pub fn initial() Metadata {
        var value: Metadata = .{};
        value.branches[0] = .{ .id = 1 };
        return value;
    }
    pub fn validate(self: Metadata, root: disk.RootId, receipt_cap: u64) !void {
        if (root.branch_id != 1) return error.InvalidMetadata;
        if (root.receipt_sequence_floor == 0 or root.receipt_sequence_floor - 1 > root.sequence) return error.InvalidMetadata;
        const receipt_total_cap = try std.math.add(u64, receipt_cap, 3);
        if (self.context.authorization_epoch == 0 or self.context.catalog_version == 0 or
            self.branch_count == 0 or self.branch_count > catalog_capacity or self.receipt_count > receipt_total_cap or
            self.receipt_count != root.sequence - (root.receipt_sequence_floor - 1)) return error.InvalidMetadata;
        var total: u64 = 0;
        for (self.branches[0..self.branch_count], 0..) |branch, i| {
            if (branch.id == 0 or (i != 0 and self.branches[i - 1].id >= branch.id) or
                branch.created > branch.head or branch.head > root.sequence or branch.base_head > branch.created or
                (i == 0 and (branch.id != 1 or branch.parent != 0 or branch.created != 0 or branch.base_head != 0)) or
                (i != 0 and (branch.parent == 0 or branch.parent == branch.id or branch.created == 0 or branch.base_head >= branch.created))) return error.InvalidMetadata;
            if (i != 0) {
                var parent_present = false;
                for (self.branches[0..self.branch_count]) |candidate| if (candidate.id == branch.parent) {
                    parent_present = true;
                    break;
                };
                if (!parent_present) return error.InvalidMetadata;
                for (self.branches[0..self.branch_count]) |candidate| if (candidate.id == branch.parent and candidate.created >= branch.created) return error.InvalidMetadata;
            }
            if (branch.deleted and branch.records != 0) return error.InvalidMetadata;
            total = try std.math.add(u64, total, branch.records);
        }
        if ((self.branches[0].head == 0 and self.branches[0].records != 0) or total != self.data_records or self.branches[0].head != root.head) return error.InvalidMetadata;
        if (self.profile_anchor) |anchor| {
            var control: ?Branch = null;
            for (self.branches[0..self.branch_count]) |branch| if (branch.id == 2) {
                control = branch;
                break;
            };
            const branch = control orelse return error.InvalidMetadata;
            if (branch.deleted or branch.parent != 1 or branch.base_head != 0 or branch.created != 1 or branch.head < 2) return error.InvalidMetadata;
            if (!std.mem.eql(u8, anchor[0..8], "RURALPA1") or !std.mem.eql(u8, anchor[8..24], &root.incarnation) or
                std.mem.allEqual(u8, anchor[24..40], 0)) return error.InvalidMetadata;
            const expected_anchor = state.profileAnchor(root.incarnation, anchor[24..40].*);
            if (!std.mem.eql(u8, &anchor, &expected_anchor)) return error.InvalidMetadata;
        }
    }
};
pub fn encodeMetadata(value: Metadata) ![metadata_size]u8 {
    if (value.branch_count == 0 or value.branch_count > catalog_capacity) return error.InvalidMetadata;
    var output: [metadata_size]u8 = @splat(0);
    @memcpy(output[0..8], "RURALNM1");
    std.mem.writeInt(u32, output[8..12], 1, .little);
    output[12] = @intFromBool(value.profile_anchor != null);
    std.mem.writeInt(u64, output[16..24], value.context.authorization_epoch, .little);
    std.mem.writeInt(u64, output[24..32], value.context.catalog_version, .little);
    std.mem.writeInt(u64, output[32..40], value.data_records, .little);
    std.mem.writeInt(u64, output[40..48], value.receipt_count, .little);
    std.mem.writeInt(u64, output[48..56], value.branch_count, .little);
    if (value.profile_anchor) |anchor| @memcpy(output[64..176], &anchor);
    for (value.branches[0..value.branch_count], 0..) |branch, i| {
        const at = 176 + 64 * i;
        const words = [_]u64{ branch.id, branch.parent, branch.base_head, branch.created, branch.head, branch.records };
        for (words, 0..) |word, j| std.mem.writeInt(u64, output[at + j * 8 ..][0..8], word, .little);
        output[at + 48] = @intFromBool(branch.deleted);
    }
    std.crypto.hash.sha2.Sha256.hash(output[0..1200], output[1200..1232], .{});
    return output;
}
pub fn decodeMetadata(bytes: []const u8, root: disk.RootId, receipt_cap: u64) !Metadata {
    if (bytes.len != metadata_size or !std.mem.eql(u8, bytes[0..8], "RURALNM1") or
        std.mem.readInt(u32, bytes[8..12], .little) != 1) return error.UnsupportedFormat;
    if (bytes[12] > 1 or !std.mem.allEqual(u8, bytes[13..16], 0) or !std.mem.allEqual(u8, bytes[56..64], 0)) return error.InvalidMetadata;
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..1200], &hash, .{});
    if (!std.mem.eql(u8, &hash, bytes[1200..1232])) return error.InvalidMetadata;
    const count = std.mem.readInt(u64, bytes[48..56], .little);
    if (count == 0 or count > catalog_capacity) return error.InvalidMetadata;
    var result: Metadata = .{ .context = .{ .authorization_epoch = std.mem.readInt(u64, bytes[16..24], .little), .catalog_version = std.mem.readInt(u64, bytes[24..32], .little) }, .data_records = std.mem.readInt(u64, bytes[32..40], .little), .receipt_count = std.mem.readInt(u64, bytes[40..48], .little), .branch_count = @intCast(count), .profile_anchor = if (bytes[12] == 1) bytes[64..176].* else null };
    if (bytes[12] == 0 and !std.mem.allEqual(u8, bytes[64..176], 0)) return error.InvalidMetadata;
    for (0..catalog_capacity) |i| {
        const at = 176 + i * 64;
        if (i >= count) {
            if (!std.mem.allEqual(u8, bytes[at..][0..64], 0)) return error.InvalidMetadata;
            continue;
        }
        if (bytes[at + 48] > 1 or !std.mem.allEqual(u8, bytes[at + 49 ..][0..15], 0)) return error.InvalidMetadata;
        result.branches[i] = .{ .id = std.mem.readInt(u64, bytes[at..][0..8], .little), .parent = std.mem.readInt(u64, bytes[at + 8 ..][0..8], .little), .base_head = std.mem.readInt(u64, bytes[at + 16 ..][0..8], .little), .created = std.mem.readInt(u64, bytes[at + 24 ..][0..8], .little), .head = std.mem.readInt(u64, bytes[at + 32 ..][0..8], .little), .records = std.mem.readInt(u64, bytes[at + 40 ..][0..8], .little), .deleted = bytes[at + 48] == 1 };
    }
    try result.validate(root, receipt_cap);
    return result;
}

const pages = @import("paged_cache.zig");
const manifest_codec = @import("paged_manifest.zig");
const ledger = @import("paged_receipts.zig");
const epochs = @import("../engine/receipt_epochs.zig");
const journal = @import("journal.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const OpenMode = enum { create, existing };
pub const PublicationPoint = enum { before_replace, after_replace_before_directory_sync };
/// Synthetic owner-only fault schedules; never admitted through public wire.
pub const PublicationFault = struct {
    context: *anyopaque,
    inject: *const fn (*anyopaque, PublicationPoint) anyerror!void,
};

pub const CatalogProfile = enum { nm1, nm2_empty_bootstrap, nm2_main_batch };
pub const Options = struct {
    catalog_profile: CatalogProfile = .nm1,
    mode: OpenMode,
    /// Persistent physical owner identity; never a request-admission alias.
    store_id: [16]u8,
    /// Explicit independently generated full admission namespace, preserved on
    /// reopen. This is not an epoch/counter or an omitted-field default.
    incarnation: [16]u8,
    receipt_cap: u64,
    limits: disk.Limits = .{},
    max_total_read_bytes: u64,
    max_total_write_bytes: u64,
    publication_fault: ?PublicationFault = null,
};
pub const CommitResult = struct { receipt: ledger.Receipt, replay: bool };
/// Owner-only custody hooks; no callback may reenter this backend. Core command
/// validation precedes prepare. Only explicitly optional capacity failures may
/// degrade custody; publication remains the sole durable owner.
pub const Candidate = struct { context: *anyopaque, nonce: u64 };
pub const PublicationObserver = struct {
    context: *anyopaque,
    prepare: *const fn (*anyopaque, *const disk.NativeReadView, *const state.Request) anyerror!?Candidate,
    bind: *const fn (*anyopaque, Candidate, *?disk.NativeReadView) anyerror!bool,
    publish: *const fn (*anyopaque, Candidate) void,
    cancel: *const fn (*anyopaque, Candidate) void,
};
fn optionalCustodyFailure(err: anyerror) bool {
    return err == error.OutOfMemory or err == error.Busy or err == error.Capacity;
}

pub const Status = struct { root: disk.RootId, context: state.Context, receipts: u64, data_records: u64 };
const Run = struct { descriptor: disk.Manifest, name: [96]u8, name_len: usize, audited_stat: ?Io.File.Stat = null };
var owner_nonce: std.atomic.Value(u64) = .init(0);
fn nextNonce() !u64 {
    var prior = owner_nonce.load(.monotonic);
    while (true) {
        const next = std.math.add(u64, prior, 1) catch return error.NonceExhausted;
        prior = owner_nonce.cmpxchgWeak(prior, next, .monotonic, .monotonic) orelse return next;
    }
}
fn runName(root: disk.RootId, output: *[96]u8) ![]const u8 {
    const hex = std.fmt.bytesToHex(root.digest, .lower);
    return std.fmt.bufPrint(output, "run-{d}-{s}", .{ root.generation, hex });
}
fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
/// Stable heap owner: read views borrow its cache and pin registry. Database
/// must drain handlers before calling close; Busy retains this entire owner.
/// Trusted synchronous embedding callback; service composition supplies authority.
pub const SelectionAdmission = struct { context: *anyopaque, validate: *const fn (*anyopaque) anyerror!void };

// Internal full-audit cache, never a certificate or a hostile in-process boundary.
// Its fields are ordinary Zig memory. No caller mint/serialization/skip path exists.
const MainAuditEvidence = struct {
    descriptor: disk.Manifest,
    nonce: u64,
    summary: @import("nm2_catalog_codec.zig").Summary,
    main: @import("nm2_catalog_codec.zig").BranchRow,
    facts: @import("nm2_catalog_audit.zig").Facts,
};
const AuditedMain = struct { metadata: Metadata, evidence: MainAuditEvidence };

pub const NativeBackend = struct {
    allocator: Allocator,
    io: Io,
    dir: Io.Dir,
    owner_lock: Io.File,
    provider: pages.ProviderBudget,
    options: Options,
    gate: Io.Mutex = .init,
    cache: pages.Cache,
    pins: disk.PinBudget = .{},
    current: ?disk.NativeReadView = null,
    metadata: Metadata = undefined,
    main_audit: ?MainAuditEvidence = null,
    working: ?@import("../engine/read_view.zig").BufferReservation = null,
    runs: [16]?Run = @splat(null),
    run_count: usize = 0,
    open_nonce: u64,
    stage_counter: u64 = 0,
    reads_reserved: u64 = 0,
    writes_reserved: u64 = 0,
    poisoned: bool = false,
    closing: bool = false,

    fn reserveIo(self: *NativeBackend, reads: u64, writes: u64) !void {
        const r = try std.math.add(u64, self.reads_reserved, reads);
        const w = try std.math.add(u64, self.writes_reserved, writes);
        if (r > self.options.max_total_read_bytes) return error.ReadBudget;
        if (w > self.options.max_total_write_bytes) return error.WriteBudget;
        self.reads_reserved = r;
        self.writes_reserved = w;
    }
    fn usable(self: *const NativeBackend) !void {
        if (self.poisoned) return error.RecoveryRequired;
        if (self.closing) return error.Closing;
    }
    fn poison(self: *NativeBackend) void {
        self.main_audit = null;
        self.poisoned = true;
    }
    /// Internal cache consistency only. Absence never grants an audit shortcut.
    fn mainEvidence(self: *const NativeBackend) !?MainAuditEvidence {
        try self.usable();
        if (self.options.catalog_profile != .nm2_main_batch) return null;
        const evidence = self.main_audit orelse return null;
        const view = self.current orelse return error.InvalidMainAuditEvidence;
        const root = view.physicalIdentity();
        if (self.metadata.branch_count != 1) return error.InvalidMainAuditEvidence;
        const selected_main = self.metadata.branches[0];
        if (selected_main.id != 1 or selected_main.parent != 0 or selected_main.base_head != 0 or
            selected_main.created != 0 or selected_main.deleted or selected_main.head != root.head or
            selected_main.records != self.metadata.data_records) return error.InvalidMainAuditEvidence;
        const receipt_rows = std.math.mul(u64, self.metadata.receipt_count, 2) catch return error.InvalidMainAuditEvidence;
        const fixed_rows = std.math.add(u64, 2, std.math.add(u64, self.metadata.data_records, receipt_rows) catch return error.InvalidMainAuditEvidence) catch return error.InvalidMainAuditEvidence;
        const history_rows = std.math.sub(u64, view.recordCount(), fixed_rows) catch return error.InvalidMainAuditEvidence;
        if (!std.meta.eql(view.identity(), root) or
            !std.meta.eql(evidence.descriptor.root, root) or
            evidence.descriptor.records != view.recordCount() or
            evidence.descriptor.file_bytes != view.fileBytes() or
            !std.meta.eql(evidence.descriptor.limits, view.limits()) or
            evidence.nonce != view.custodyNonce() or
            !std.meta.eql(evidence.summary.context, self.metadata.context) or
            evidence.summary.receipt_count != self.metadata.receipt_count or
            evidence.summary.data_records != self.metadata.data_records or
            evidence.summary.branch_count != 1 or
            evidence.main.id != 1 or evidence.main.parent != 0 or
            evidence.main.base_head != 0 or evidence.main.created != 0 or evidence.main.deleted or
            evidence.main.head != root.head or evidence.main.records != self.metadata.data_records or
            !std.meta.eql(evidence.facts.physical_root, root) or
            evidence.facts.records != view.recordCount() or
            evidence.facts.data_records != self.metadata.data_records or
            evidence.facts.receipt_count != self.metadata.receipt_count or evidence.facts.branch_count != 1 or
            evidence.facts.history_rows != history_rows)
            return error.InvalidMainAuditEvidence;
        return evidence;
    }
    pub fn status(self: *NativeBackend) !Status {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        _ = try self.mainEvidence();
        return .{ .root = self.current.?.identity(), .context = self.metadata.context, .receipts = self.metadata.receipt_count, .data_records = self.metadata.data_records };
    }
    pub fn readView(self: *NativeBackend, branch_id: u64) !disk.NativeReadView {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        const branch = try self.liveBranch(branch_id);
        return self.current.?.cloneAtBranch(branch.id, branch.head);
    }
    /// Trusted bounded synchronous delivery under the native publication gate.
    /// Callback cannot block, reenter owners or retain borrowed data.
    pub fn withCurrentRoot(self: *NativeBackend, expected: disk.RootId, expected_context: state.Context, context: *anyopaque, deliver: *const fn (*anyopaque) anyerror!void) !void {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        if (!std.meta.eql(self.current.?.physicalIdentity(), expected)) return error.StaleDeliveryRoot;
        try state.validateOwnerContext(self.metadata.context, expected_context);
        try deliver(context);
    }
    pub const ReadHandle = struct { view: disk.NativeReadView, context: state.Context, branch: Branch, selected_root: disk.RootId };
    /// Snapshot identity and context are captured under the same publication
    /// gate. The caller owns view and must drain it before control retirement.
    pub fn captureRead(self: *NativeBackend, branch_id: u64) !ReadHandle {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        return self.captureReadLocked(branch_id, false);
    }
    fn captureReadLocked(self: *NativeBackend, branch_id: u64, physical: bool) !ReadHandle {
        try self.usable();
        const branch = try self.liveBranch(branch_id);
        return .{ .view = if (physical) try self.current.?.clone() else try self.current.?.cloneAtBranch(branch.id, branch.head), .context = self.metadata.context, .branch = branch, .selected_root = self.current.?.physicalIdentity() };
    }
    /// Trusted bounded two-point-read interval. The view is physically CURRENT;
    /// target branch metadata is separate. No callback reentry or view escape.
    pub fn withCurrentRead(self: *NativeBackend, branch_id: u64, context: *anyopaque, invoke: *const fn (*anyopaque, *const ReadHandle) anyerror!void) !void {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        try self.reserveIo(try std.math.mul(u64, 2, try pointReadBound(self.current.?)), 0);
        var captured = try self.captureReadLocked(branch_id, true);
        defer captured.view.deinit();
        try invoke(context, &captured);
    }
    /// Trusted finite CURRENT audit. The checked allowance covers the whole callback;
    /// no owner reentry, view escape or unbounded reader is permitted.
    pub fn withBoundedCurrentRead(self: *NativeBackend, branch_id: u64, point_reads: u8, context: *anyopaque, invoke: *const fn (*anyopaque, *const ReadHandle) anyerror!void) !void {
        if (point_reads == 0 or point_reads > 18) return error.InvalidLimits;
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        const allowance = std.math.mul(u64, point_reads, try pointReadBound(self.current.?)) catch return error.InvalidLimits;
        if (allowance > self.current.?.limits().max_read_bytes) return error.ReadBudget;
        try self.reserveIo(allowance, 0);
        var captured = try self.captureReadLocked(branch_id, true);
        defer captured.view.deinit();
        try invoke(context, &captured);
    }
    /// Trusted caller classifies control capacity before lowering. Neither the
    /// selected historical view nor this lookup grants principal authority.
    pub fn lookupReceipt(self: *NativeBackend, incarnation: [16]u8, epoch: u64, id: [16]u8, context: state.Context, control_capacity: bool) !?ledger.Receipt {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        if (!std.mem.eql(u8, &incarnation, &self.options.incarnation)) return error.ForeignStore;
        try state.validateOwnerContext(self.metadata.context, context);
        const root = self.current.?.identity();
        if (epoch < root.receipt_floor) return error.ReceiptExpired;
        if (epoch > root.receipt_epoch) return error.FutureEpoch;
        try self.reserveIo(try pointReadBound(self.current.?), 0);
        var buffer: [ledger.encoded_size]u8 = undefined;
        const found = try ledger.lookupInto(&self.current.?, root, epoch, id, &buffer, null);
        if (found != null) return found;
        const room = if (control_capacity) self.metadata.receipt_count < self.options.receipt_cap + 3 else self.metadata.receipt_count < self.options.receipt_cap;
        const profile_room = room and (self.options.catalog_profile != .nm2_main_batch or root.sequence < 15);
        _ = try epochs.admit(.{ .active = root.receipt_epoch, .floor = root.receipt_floor }, epoch, .absent, profile_room);
        return null;
    }
    /// Fixed metadata facts only; authorization remains the Application owner.
    pub fn metadataSnapshot(self: *NativeBackend, context: state.Context) !Metadata {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        try state.validateOwnerContext(self.metadata.context, context);
        return self.metadata;
    }
    fn liveBranch(self: *const NativeBackend, id: u64) !Branch {
        for (self.metadata.branches[0..self.metadata.branch_count]) |branch| if (branch.id == id) {
            if (branch.deleted) return error.BranchDeleted;
            return branch;
        };
        return error.UnknownBranch;
    }
    pub fn validateProfileAnchor(self: *NativeBackend) !void {
        try self.requireMutableProfile();
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        const branch = try self.liveBranch(2);
        if (branch.parent != 1 or branch.base_head != 0 or branch.created != 1 or branch.head < 2) return error.InvalidProfileAnchor;
        const anchor = self.metadata.profile_anchor orelse return error.InvalidProfileAnchor;
        const expected = state.profileAnchor(self.options.incarnation, anchor[24..40].*);
        if (!std.mem.eql(u8, &anchor, &expected)) return error.InvalidProfileAnchor;
    }
    /// Bounds and exclusive ownership are established before decoding CURRENT.
    pub fn open(a: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !*NativeBackend {
        if (options.catalog_profile != .nm1) return error.WorkingOwnerRequired;
        return openInternal(a, io, parent, name, options, null);
    }
    /// Trusted internal Database constructor. Equality catches accidental wiring;
    /// arbitrary callbacks/context do not establish hostile-caller authority.
    pub fn openOwned(a: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options, working: @import("../engine/read_view.zig").BufferReservation) !*NativeBackend {
        if (a.ptr != working.allocator.ptr or a.vtable != working.allocator.vtable) return error.ForeignWorkingOwner;
        return openInternal(a, io, parent, name, options, working);
    }
    fn openInternal(a: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options, working: ?@import("../engine/read_view.zig").BufferReservation) !*NativeBackend {
        try options.limits.validate();
        if (options.receipt_cap == 0 or options.receipt_cap > 128 or options.limits.max_key_bytes != 256 or
            options.limits.max_value_bytes != 8192 or options.limits.max_file_bytes > 24 * 1024 * 1024 or
            std.mem.allEqual(u8, &options.store_id, 0) or std.mem.allEqual(u8, &options.incarnation, 0)) return error.InvalidOptions;
        const dir = try parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
        errdefer dir.close(io);
        if (options.mode == .create) {
            var entries = dir.iterate();
            if (try entries.next(io) != null) return error.DirectoryNotEmpty;
        }
        const lock = try journal.acquireOwnerLock(dir, io);
        errdefer lock.close(io);
        // Bounded crash-orphan classification preserves every unselected file.
        // Unknown names are never adopted, overwritten or removed on reopen.
        var inventory = dir.iterate();
        var inventory_count: usize = 0;
        while (try inventory.next(io)) |entry| {
            inventory_count += 1;
            if (inventory_count > 18) return error.RootCapacity;
            if (!std.mem.eql(u8, entry.name, "CURRENT") and !std.mem.eql(u8, entry.name, "owner.lock") and
                !std.mem.startsWith(u8, entry.name, "run-") and !std.mem.startsWith(u8, entry.name, "stage-") and
                !std.mem.startsWith(u8, entry.name, "current-")) return error.UnrecognizedNativeEntry;
        }
        const self = try a.create(NativeBackend);
        errdefer a.destroy(self);
        const cache = try pages.Cache.init(a, 8);
        errdefer {
            var owned = cache;
            owned.deinit();
        }
        self.* = .{ .allocator = a, .io = io, .dir = dir, .owner_lock = lock, .options = options, .cache = cache, .working = working, .provider = .{ .max_reads = options.max_total_read_bytes, .max_writes = options.max_total_write_bytes }, .open_nonce = try nextNonce() };
        self.cache.provider = &self.provider;
        var pending_main_audit: ?MainAuditEvidence = null;
        errdefer if (self.current) |*view| view.deinit();
        if (options.mode == .create) {
            self.metadata = Metadata.initial();
            const root: disk.RootId = .{ .store_id = options.store_id, .incarnation = options.incarnation, .generation = 1, .digest = @splat(0), .branch_id = 1, .head = 0, .sequence = 0, .receipt_epoch = 1, .receipt_floor = 1, .receipt_sequence_floor = 1 };
            if (options.catalog_profile != .nm1) {
                try self.publishEmptyInitial(root);
            } else {
                const bytes = try encodeMetadata(self.metadata);
                try self.publishInitial(root, &bytes);
            }
        } else {
            try self.reserveIo(if (options.catalog_profile != .nm1)
                manifest_codec.encoded_size
            else
                manifest_codec.encoded_size + options.limits.max_read_bytes, 0);
            const file = try dir.openFile(io, "CURRENT", .{ .follow_symlinks = false });
            defer file.close(io);
            const stat = try file.stat(io);
            if (stat.kind != .file or stat.nlink != 1 or stat.size != manifest_codec.encoded_size) return error.InvalidCurrent;
            var bytes: [manifest_codec.encoded_size]u8 = undefined;
            try self.provider.read(io, bytes.len);
            if (try file.readPositionalAll(io, &bytes, 0) != bytes.len) return error.InvalidCurrent;
            const descriptor = try manifest_codec.decode(&bytes);
            try descriptor.limits.admit(options.limits);
            if (!std.mem.eql(u8, &descriptor.root.store_id, &options.store_id) or
                !std.mem.eql(u8, &descriptor.root.incarnation, &options.incarnation)) return error.ForeignStore;
            var run: Run = .{ .descriptor = descriptor, .name = undefined, .name_len = 0 };
            run.name_len = (try runName(descriptor.root, &run.name)).len;
            if (options.catalog_profile != .nm1) {
                // openRun hashes F, reads one header, and validates slots whose
                // total bytes are F-header: at most 2F before any dispatch.
                try self.reserveIo(try std.math.mul(u64, 2, descriptor.file_bytes), 0);
            }
            self.current = try disk.openRun(a, io, dir, run.name[0..run.name_len], descriptor, options.limits, &self.cache, &self.pins, try nextNonce(), null);
            if (options.catalog_profile != .nm1) {
                if (options.catalog_profile == .nm2_empty_bootstrap) {
                    try self.auditEmpty(&self.current.?);
                    self.metadata = Metadata.initial();
                } else {
                    const audited = try self.auditMain(&self.current.?, false);
                    self.metadata = audited.metadata;
                    // Kept local through the durability fence below.
                    pending_main_audit = audited.evidence;
                }
            } else {
                try self.reserveIo(try pointReadBound(self.current.?) + options.limits.max_read_bytes, 0);
                var metadata_buffer: [metadata_size]u8 = undefined;
                const encoded = (try self.current.?.getInto(&metadata_key, &metadata_buffer, null)) orelse return error.InvalidMetadata;
                self.metadata = try decodeMetadata(encoded, descriptor.root, options.receipt_cap);
                try ledger.validate(&self.current.?, options.receipt_cap + 3, null, null);
                try self.auditSelected();
            }
            self.runs[0] = run;
            self.run_count = 1;
            // Readable selected bytes may follow an uncertain prior replacement.
            // Complete durability before this owner can expose receipt replay.
            try self.fenceSelected();
            self.main_audit = pending_main_audit;
        }
        return self;
    }
    fn requireMutableProfile(self: *const NativeBackend) !void {
        if (self.options.catalog_profile != .nm1) return error.UnsupportedNativeOperation;
    }
    fn auditEmpty(self: *NativeBackend, view: *const disk.NativeReadView) !void {
        const codec = @import("nm2_catalog_codec.zig");
        const auditor = @import("nm2_catalog_audit.zig");
        const bootstrap = @import("nm2_empty_bootstrap.zig");
        const working = self.working orelse return error.WorkingOwnerRequired;
        var rows = try bootstrap.seed(view.physicalIdentity());
        const point = try pointReadBound(view.*);
        // Two point lookups: full quote includes summary, this extra point
        // admits the actual main row before either lookup dispatches.
        try self.reserveIo(try std.math.mul(u64, 2, point), 0);
        var buffer: [codec.summary_size]u8 = undefined;
        const selected_summary = view.getInto(&metadata_key, &buffer, null) catch |err| {
            if (err == error.BufferTooSmall) return error.UnsupportedFormat;
            return err;
        };
        const encoded = selected_summary orelse return error.InvalidMetadata;
        const summary = try codec.decodeSummary(encoded, view.physicalIdentity(), 0, 1);
        @memcpy(&rows.summary, encoded);
        var main_buffer: [codec.branch_size]u8 = undefined;
        const main = (try view.getInto(&codec.branchKey(1), &main_buffer, null)) orelse return error.InvalidMetadata;
        _ = try codec.decodeBranch(&codec.branchKey(1), main);
        @memcpy(&rows.main, main);
        const quote = try auditor.quote(view, summary);
        if (quote.read_bytes < point) return error.ReadBudget;
        try self.reserveIo(quote.read_bytes - point, 0);
        const scratch = try std.math.add(usize, quote.workspace_bytes, quote.decode_peak_bytes);
        try working.reserve(working.context, scratch);
        defer working.release(working.context, scratch);
        const facts = try auditor.auditReserved(view, summary, working.allocator);
        try bootstrap.verify(view.physicalIdentity(), rows, facts);
    }
    fn auditMain(self: *NativeBackend, view: *const disk.NativeReadView, precharged: bool) !AuditedMain {
        const codec = @import("nm2_catalog_codec.zig");
        const auditor = @import("nm2_catalog_audit.zig");
        const working = self.working orelse return error.WorkingOwnerRequired;
        const root = view.physicalIdentity();
        if (root.sequence > 15 or root.head != root.sequence) return error.InvalidMetadata;
        const point = try pointReadBound(view.*);
        if (!precharged) try self.reserveIo(try std.math.mul(u64, 2, point), 0);
        var summary_buffer: [codec.summary_size]u8 = undefined;
        const encoded = view.getInto(&metadata_key, &summary_buffer, null) catch |err| {
            if (err == error.BufferTooSmall) return error.UnsupportedFormat;
            return err;
        };
        const summary = try codec.decodeSummary(encoded orelse return error.InvalidMetadata, root, @min(self.options.receipt_cap, 15), 1);
        var main_buffer: [codec.branch_size]u8 = undefined;
        const branch = try codec.decodeBranch(&codec.branchKey(1), (try view.getInto(&codec.branchKey(1), &main_buffer, null)) orelse return error.InvalidMetadata);
        if (branch.parent != 0 or branch.base_head != 0 or branch.created != 0 or branch.deleted or
            branch.head != root.head or branch.records != summary.data_records) return error.InvalidMetadata;
        const quote = try auditor.quote(view, summary);
        var reserved: usize = 0;
        defer if (reserved != 0) working.release(working.context, reserved);
        if (!precharged) {
            if (quote.read_bytes < point) return error.ReadBudget;
            try self.reserveIo(quote.read_bytes - point, 0);
            const scratch = try std.math.add(usize, quote.workspace_bytes, quote.decode_peak_bytes);
            try working.reserve(working.context, scratch);
            reserved = scratch;
        }
        const facts = try auditor.auditReserved(view, summary, working.allocator);
        if (facts.branch_count != 1 or facts.receipt_count != summary.receipt_count or
            facts.data_records != summary.data_records or facts.records != view.recordCount()) return error.InvalidMetadata;
        var metadata = Metadata.initial();
        metadata.context = summary.context;
        metadata.data_records = summary.data_records;
        metadata.receipt_count = summary.receipt_count;
        metadata.branches[0].head = branch.head;
        metadata.branches[0].records = branch.records;
        try metadata.validate(root, self.options.receipt_cap);
        return .{ .metadata = metadata, .evidence = .{
            .descriptor = .{ .root = root, .records = view.recordCount(), .file_bytes = view.fileBytes(), .limits = view.limits() },
            .nonce = view.custodyNonce(),
            .summary = summary,
            .main = branch,
            .facts = facts,
        } };
    }
    /// Checksummed bytes alone do not establish catalog/cardinality semantics.
    /// One fixed-buffer pass proves all physical namespace and branch counts.
    fn auditSelected(self: *NativeBackend) !void {
        try self.auditPhysical(&self.current.?, self.metadata);
    }
    fn auditPhysical(self: *NativeBackend, view: *const disk.NativeReadView, metadata: Metadata) !void {
        const expected_rows = try std.math.add(u64, try std.math.add(u64, metadata.data_records, try std.math.mul(u64, metadata.receipt_count, 2)), 1);
        if (view.recordCount() < expected_rows) return error.InvalidMetadata;
        const history_bound = try std.math.mul(u64, try std.math.mul(u64, metadata.receipt_count, history.max_chunks + 1), try pointReadBound(view.*));
        try self.reserveIo(try std.math.add(u64, view.fileBytes(), history_bound), 0);
        const canonical = try self.allocator.alloc(u8, history.max_encoded);
        defer self.allocator.free(canonical);
        var timeline_branches: [catalog_capacity]state.ReceiptTimelineBranch = undefined;
        var timeline: [catalog_capacity]state.ReceiptTimelineCell = undefined;
        for (metadata.branches[0..metadata.branch_count], timeline_branches[0..metadata.branch_count]) |branch, *fact| fact.* = .{ .id = branch.id, .parent_id = if (branch.parent == 0) null else branch.parent, .base_head = branch.base_head, .created_sequence = branch.created, .head = branch.head, .deleted = branch.deleted };
        const branch_facts = timeline_branches[0..metadata.branch_count];
        const cells = timeline[0..metadata.branch_count];
        try state.initReceiptTimeline(branch_facts, cells, view.physicalIdentity().receipt_sequence_floor);
        var version_controls: u128 = 0;
        var counts: [catalog_capacity]u64 = @splat(0);
        var metadata_rows: u64 = 0;
        var sequence_rows: u64 = 0;
        var identity_rows: u64 = 0;
        var history_rows: u64 = 0;
        var history_manifests: u64 = 0;
        var declared_history_rows: u64 = 0;
        var key: [256]u8 = undefined;
        var value: [8192]u8 = undefined;
        var iterator = try view.range(.{});
        defer iterator.deinit();
        while (try iterator.nextInto(&key, &value, null)) |entry| {
            switch (entry.key[0]) {
                1 => {
                    if (entry.key.len <= 9) return error.InvalidNamespace;
                    const branch_id = std.mem.readInt(u64, entry.key[1..9], .big);
                    var index: ?usize = null;
                    for (metadata.branches[0..metadata.branch_count], 0..) |branch, i| if (branch.id == branch_id and !branch.deleted) {
                        index = i;
                        break;
                    };
                    const i = index orelse return error.InvalidNamespace;
                    counts[i] = try std.math.add(u64, counts[i], 1);
                },
                2 => {
                    if (entry.key.len != 9) return error.InvalidNamespace;
                    const receipt = try ledger.decode(entry.value);
                    const payload = try history.readInto(view, receipt, canonical, &value, null);
                    var decoded = try history.decodeValidated(self.allocator, payload, receipt);
                    defer decoded.deinit();
                    try state.validateOwnerContext(metadata.context, decoded.request.context);
                    switch (decoded.request.command) {
                        .batch => |batch| {
                            for (branch_facts, cells) |fact, cell| if (fact.id == batch.branch_id) {
                                if (cell.head) |prior| {
                                    if (batch.expected_head != prior) return error.InvalidCheckpoint;
                                } else if (batch.expected_head >= view.physicalIdentity().receipt_sequence_floor) return error.InvalidCheckpoint;
                            };
                        },
                        .fork => |fork| {
                            var found = false;
                            for (branch_facts) |fact| if (fact.id == fork.target_branch_id) {
                                if (fact.parent_id == null or fact.parent_id.? != fork.source_branch_id or fact.base_head != fork.expected_source_head) return error.InvalidCheckpoint;
                                found = true;
                            };
                            if (!found) return error.InvalidCheckpoint;
                        },
                        .advance_versions => return error.UnsupportedNativeOperation,
                        else => {},
                    }
                    try state.stepReceiptTimeline(branch_facts, cells, view.physicalIdentity().receipt_sequence_floor, receipt);
                    if (receipt.kind == .advance_versions) version_controls += 1;
                    sequence_rows += 1;
                },
                3 => {
                    if (entry.key.len != 25) return error.InvalidNamespace;
                    identity_rows += 1;
                },
                4 => {
                    if (entry.key.len != 1 or entry.value.len != metadata_size) return error.InvalidNamespace;
                    metadata_rows += 1;
                },
                5 => {
                    try history.validateChunk(entry.key, entry.value, view.physicalIdentity());
                    history_rows += 1;
                    if (std.mem.readInt(u16, entry.key[9..11], .big) == 0) {
                        history_manifests += 1;
                        declared_history_rows += std.mem.readInt(u16, entry.value[28..30], .little);
                    }
                },
                else => return error.InvalidNamespace,
            }
        }
        if (metadata_rows != 1 or sequence_rows != metadata.receipt_count or identity_rows != metadata.receipt_count) return error.InvalidMetadata;
        for (metadata.branches[0..metadata.branch_count], counts[0..metadata.branch_count]) |branch, count| if (branch.records != count) return error.InvalidMetadata;
        if (history_manifests != metadata.receipt_count or declared_history_rows != history_rows or view.recordCount() != expected_rows + history_rows) return error.InvalidHistory;
        try state.finishReceiptTimeline(branch_facts, cells);
        if (view.physicalIdentity().receipt_sequence_floor == 1) {
            const possible = (@as(u128, metadata.context.authorization_epoch) - 1) + (@as(u128, metadata.context.catalog_version) - 1);
            if (version_controls > possible or (version_controls == 0 and possible != 0)) return error.InvalidCheckpoint;
        }
    }
    pub const CapturedHistory = struct {
        view: disk.NativeReadView,
        branch: Branch,
        context: state.Context,
        selected_root: disk.RootId,
        reader: history.Reader,
        pub fn deinit(self: *CapturedHistory) void {
            self.reader.deinit();
            self.view.deinit();
            self.* = undefined;
        }
    };
    pub fn captureHistory(self: *NativeBackend, branch_id: u64, expected_context: state.Context, after_sequence: ?u64, max_history_bytes: u64) !CapturedHistory {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        try state.validateOwnerContext(self.metadata.context, expected_context);
        const branch = try self.liveBranch(branch_id);
        const root = self.current.?.physicalIdentity();
        const after = after_sequence orelse (root.receipt_sequence_floor - 1);
        if (after < root.receipt_sequence_floor - 1) return error.ReceiptExpired;
        if (after > root.sequence or max_history_bytes == 0) return error.InvalidHistoryCursor;
        const rows = try std.math.mul(u64, root.sequence - after, history.max_chunks + 1);
        try self.reserveIo(try std.math.mul(u64, rows, try pointReadBound(self.current.?)), 0);
        var view = try self.current.?.cloneAtBranch(branch.id, branch.head);
        errdefer view.deinit();
        var reader = try history.Reader.init(self.allocator, &self.current.?, after, max_history_bytes);
        errdefer reader.deinit();
        return .{ .view = view, .branch = branch, .context = self.metadata.context, .selected_root = root, .reader = reader };
    }
    fn stageName(self: *NativeBackend, output: *[96]u8, kind: []const u8) ![]const u8 {
        self.stage_counter = try std.math.add(u64, self.stage_counter, 1);
        return std.fmt.bufPrint(output, "{s}-{x}-{x}", .{ kind, self.open_nonce, self.stage_counter });
    }
    fn publishInitial(self: *NativeBackend, root: disk.RootId, bytes: []const u8) !void {
        if (self.run_count == self.runs.len) return error.RootCapacity;
        const reservation = try self.pins.reserve(self.io);
        defer _ = reservation.cancel(self.io);
        const file_bytes = try std.math.mul(u64, 1 + try self.options.limits.slotPages(), pages.page_size);
        try self.reserveIo(file_bytes, file_bytes + 4096 + manifest_codec.encoded_size);
        var temporary: [96]u8 = undefined;
        const stage = try self.stageName(&temporary, "stage");
        var owned_name = temporary;
        var owned_len = stage.len;
        errdefer self.discardUnselected(owned_name[0..owned_len]);
        var writer = try disk.Writer.createBudgeted(self.io, self.dir, stage, root, self.options.limits, &self.provider);
        defer writer.deinit();
        try writer.append(.{ .key = &metadata_key, .value = bytes });
        const descriptor = try writer.finish();
        try writer.file.sync(self.io);
        var view = try writer.adoptFinished(self.allocator, &self.cache, &self.pins, reservation, try nextNonce());
        errdefer view.deinit();
        try self.select(stage, descriptor, &owned_name, &owned_len, null);
        self.current = view;
    }
    /// Explicit two-row seed only. Failed unpublished candidates remain owned
    /// evidence; no mutation/profile conversion is admitted by this path.
    fn publishEmptyInitial(self: *NativeBackend, root: disk.RootId) !void {
        const rows = try @import("nm2_empty_bootstrap.zig").seed(root);
        const reservation = try self.pins.reserve(self.io);
        defer _ = reservation.cancel(self.io);
        const file_bytes = try std.math.mul(u64, try std.math.add(u64, 1, try std.math.mul(u64, 2, try self.options.limits.slotPages())), pages.page_size);
        try self.reserveIo(file_bytes, try std.math.add(u64, file_bytes, 4096 + manifest_codec.encoded_size));
        var temporary: [96]u8 = undefined;
        const stage = try self.stageName(&temporary, "stage");
        var owned_name = temporary;
        var owned_len = stage.len;
        var writer = try disk.Writer.createBudgeted(self.io, self.dir, stage, root, self.options.limits, &self.provider);
        defer writer.deinit();
        try writer.append(.{ .key = &metadata_key, .value = &rows.summary });
        try writer.append(.{ .key = &@import("nm2_catalog_codec.zig").branchKey(1), .value = &rows.main });
        const descriptor = try writer.finish();
        try writer.file.sync(self.io);
        var view = try writer.adoptFinished(self.allocator, &self.cache, &self.pins, reservation, try nextNonce());
        errdefer view.deinit();
        const audited: ?AuditedMain = if (self.options.catalog_profile == .nm2_main_batch)
            try self.auditMain(&view, false)
        else
            null;
        if (audited == null) try self.auditEmpty(&view);
        try self.select(stage, descriptor, &owned_name, &owned_len, null);
        self.current = view;
        if (audited) |value| {
            self.metadata = value.metadata;
            self.main_audit = value.evidence;
        }
    }
    /// All allocation and pin admission precedes replacement. Rename dispatch
    /// and directory-sync uncertainty both poison this owner without an ack.
    fn select(self: *NativeBackend, stage: []const u8, descriptor: disk.Manifest, owned_name: *[96]u8, owned_len: *usize, admission: ?SelectionAdmission) !void {
        if (self.run_count == self.runs.len) return error.RootCapacity;
        var run: Run = .{ .descriptor = descriptor, .name = undefined, .name_len = 0 };
        run.name_len = (try runName(descriptor.root, &run.name)).len;
        try Io.Dir.renamePreserve(self.dir, stage, self.dir, run.name[0..run.name_len], self.io);
        owned_name.* = run.name;
        owned_len.* = run.name_len;
        var temp_buffer: [96]u8 = undefined;
        const temp = try self.stageName(&temp_buffer, "current");
        const bytes = try manifest_codec.encode(descriptor);
        errdefer self.discardUnselected(temp);
        const file = try self.dir.createFile(self.io, temp, .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(self.io);
        try self.provider.write(self.io, bytes.len);
        try file.writePositionalAll(self.io, &bytes, 0);
        try file.sync(self.io);
        try syncDirectory(self.dir, self.io);
        if (self.options.publication_fault) |fault| try fault.inject(fault.context, .before_replace);
        if (admission) |gate| try gate.validate(gate.context);
        // From dispatch onward, cancellation must not split the swap/ack cut.
        const prior_cancel = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(prior_cancel);
        Io.Dir.rename(self.dir, temp, self.dir, "CURRENT", self.io) catch {
            self.poison();
            return error.PublicationUnknown;
        };
        if (self.options.publication_fault) |fault| fault.inject(fault.context, .after_replace_before_directory_sync) catch {
            self.poison();
            return error.PublicationUnknown;
        };
        syncDirectory(self.dir, self.io) catch {
            self.poison();
            return error.PublicationUnknown;
        };
        self.runs[self.run_count] = run;
        self.run_count += 1;
    }
    // Registered before writer/view defers: those owners drain first. A failed
    // selection with unknown outcome never reaches reclamation here.
    fn discardUnselected(self: *NativeBackend, name: []const u8) void {
        if (self.poisoned) return;
        const file = self.dir.openFile(self.io, name, .{ .follow_symlinks = false }) catch |err| {
            if (err != error.FileNotFound) self.poison();
            return;
        };
        const stat = file.stat(self.io) catch {
            file.close(self.io);
            self.poison();
            return;
        };
        file.close(self.io);
        if (stat.kind != .file or stat.nlink != 1) {
            self.poison();
            return;
        }
        self.dir.deleteFile(self.io, name) catch {
            self.poison();
            return;
        };
        syncDirectory(self.dir, self.io) catch {
            self.poison();
        };
    }
    // Only the gated owner chooses keys, selected views and precharged buffers.
    // Plain validator facts never mint custody; full audit/literal remain mandatory.
    fn validateActualMainRows(self: *NativeBackend, candidate_view: *const disk.NativeReadView, request: state.Request, expected: ledger.Receipt, before: disk.RootId, before_nonce: u64, old_evidence: ?MainAuditEvidence, after_metadata: Metadata, history_count: usize, system: []u8, canonical: []u8, page: []u8) !void {
        const old_view = &self.current.?;
        if (!std.meta.eql(old_view.identity(), before) or !std.meta.eql(old_view.physicalIdentity(), before) or
            old_view.custodyNonce() != before_nonce or !std.meta.eql(candidate_view.identity(), candidate_view.physicalIdentity()))
            return error.StaleLoweringRoot;
        try self.metadata.validate(before, self.options.receipt_cap);
        const catalog = @import("nm2_catalog_codec.zig");
        const main_key = catalog.branchKey(1);
        const sequence_key = ledger.sequenceKey(expected.sequence);
        const identity_key = ledger.identityKey(expected.receipt_epoch, expected.request_id);
        const summary = (try candidate_view.getInto(&metadata_key, system[0..256], null)) orelse return error.InvalidMainSuccessor;
        const main = (try candidate_view.getInto(&main_key, system[256..320], null)) orelse return error.InvalidMainSuccessor;
        const sequence_row = (try candidate_view.getInto(&sequence_key, system[320..448], null)) orelse return error.InvalidMainSuccessor;
        const identity_row = (try candidate_view.getInto(&identity_key, system[448..576], null)) orelse return error.InvalidMainSuccessor;
        const actual_history = try history.readInto(candidate_view, expected, canonical, page, null);
        const branch = self.metadata.branches[0];
        // Missing optional cache keeps the mandatory audit path; selected owner
        // metadata is still validated under this gate, not a caller assertion.
        const old_main: catalog.BranchRow = if (old_evidence) |evidence| evidence.main else .{ .id = branch.id, .parent = branch.parent, .base_head = branch.base_head, .created = branch.created, .head = branch.head, .records = branch.records, .deleted = branch.deleted };
        const facts = try @import("nm2_new_main_rows.zig").validateDecodedRows(self.allocator, request, expected, .{ .old_root = before, .new_root = candidate_view.physicalIdentity(), .context = self.metadata.context, .old_main = old_main, .old_data_records = self.metadata.data_records, .old_receipt_count = self.metadata.receipt_count, .old_record_count = old_view.recordCount(), .after_data_records = after_metadata.data_records, .new_record_count = candidate_view.recordCount(), .history_count = history_count }, .{ .summary = summary, .main = main, .sequence_receipt = sequence_row, .identity_receipt = identity_row, .canonical = actual_history });
        if (facts.sequence != expected.sequence or facts.data_records != after_metadata.data_records or
            facts.receipt_count != after_metadata.receipt_count or facts.records != candidate_view.recordCount())
            return error.InvalidMainSuccessor;
    }
    pub fn transact(self: *NativeBackend, incarnation: [16]u8, request: state.Request) !CommitResult {
        return self.transactInternal(incarnation, request, null, null, null);
    }
    /// Typed lowering binds this exact selected physical root independently of
    /// optional custody availability. A stale lowering never reaches effects.
    pub fn transactObserved(self: *NativeBackend, incarnation: [16]u8, request: state.Request, expected_before: disk.RootId, observer: ?PublicationObserver) !CommitResult {
        return self.transactInternal(incarnation, request, expected_before, observer, null);
    }
    pub fn transactAdmitted(self: *NativeBackend, incarnation: [16]u8, request: state.Request, expected_before: disk.RootId, observer: ?PublicationObserver, admission: SelectionAdmission) !CommitResult {
        return self.transactInternal(incarnation, request, expected_before, observer, admission);
    }
    fn transactInternal(self: *NativeBackend, incarnation: [16]u8, request: state.Request, expected_before: ?disk.RootId, observer: ?PublicationObserver, admission: ?SelectionAdmission) !CommitResult {
        if (self.options.catalog_profile == .nm2_empty_bootstrap) return error.UnsupportedNativeOperation;
        const main_only = self.options.catalog_profile == .nm2_main_batch;
        if (main_only and (request.command != .batch or request.command.batch.branch_id != 1)) return error.UnsupportedNativeOperation;
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        const old_main_evidence = try self.mainEvidence();
        if (admission) |gate| try gate.validate(gate.context);
        if (!std.mem.eql(u8, &incarnation, &self.options.incarnation)) return error.ForeignStore;
        try state.validateOwnerContext(self.metadata.context, request.context);
        const shared_limits: state.Limits = .{ .max_mutations = 8, .max_key_bytes = 247, .max_value_bytes = 8192, .max_request_bytes = 80 * 1024, .max_branches = 16, .max_receipts = @intCast(self.options.receipt_cap) };
        try state.validateRequestSize(shared_limits, request);
        const hash = state.Engine.hashCommand(request.command);
        if (!std.mem.eql(u8, &hash, &request.request_hash)) return error.InvalidRequestHash;
        const before = self.current.?.identity();
        const before_nonce = self.current.?.custodyNonce();
        if (main_only) {
            // Optional evidence absence is not a caller claim: validate the
            // actual selected owner metadata before any new admission IO.
            try self.metadata.validate(before, self.options.receipt_cap);
            if (self.metadata.branch_count != 1 or self.metadata.branches[0].deleted or
                self.metadata.context.authorization_epoch != 1 or self.metadata.context.catalog_version != 1 or
                before.branch_id != 1 or before.head != before.sequence or before.sequence > 15 or
                before.receipt_epoch != 1 or before.receipt_floor != 1 or before.receipt_sequence_floor != 1)
                return error.InvalidMainSuccessor;
        }
        if (request.receipt_epoch < before.receipt_floor) return error.ReceiptExpired;
        if (request.receipt_epoch > before.receipt_epoch) return error.FutureEpoch;
        var receipt_buffer: [ledger.encoded_size]u8 = undefined;
        // Admission is always CURRENT, never a caller-held historical view.
        try self.reserveIo(try pointReadBound(self.current.?), 0);
        if (try ledger.lookupInto(&self.current.?, before, request.receipt_epoch, request.request_id, &receipt_buffer, null)) |found| {
            if (!std.mem.eql(u8, &found.request_hash, &request.request_hash) or
                !std.meta.eql(found.logical_request_hash, request.logical_request_hash)) return error.IdempotencyConflict;
            return .{ .receipt = found, .replay = true };
        }
        if (main_only and before.sequence >= 15) return error.ReceiptCapacity;
        // Replay eligibility belongs to the current admission window, not a
        // saved lowering token. Unknown sealed identities refuse before custody.
        _ = try epochs.admit(.{ .active = before.receipt_epoch, .floor = before.receipt_floor }, request.receipt_epoch, .absent, true);
        if (expected_before) |expected| if (!std.meta.eql(expected, before)) return error.StaleLoweringRoot;
        const rotation = request.command == .rotate_receipts;
        const forking = request.command == .fork;
        const initializing = request.command == .complete_profile;
        _ = try epochs.admit(.{ .active = before.receipt_epoch, .floor = before.receipt_floor }, request.receipt_epoch, .absent, rotation or self.metadata.receipt_count < self.options.receipt_cap);
        if (request.command != .batch and !rotation and !forking and !initializing) return error.Unsupported;
        if (self.metadata.receipt_count == self.options.receipt_cap + 3) return error.ReceiptCapacity;
        const sequence = try std.math.add(u64, before.sequence, 1);
        var root = before;
        root.generation = try std.math.add(u64, root.generation, 1);
        root.digest = @splat(0);
        root.sequence = sequence;
        var metadata = self.metadata;
        var changes: [21]disk.Mutation = undefined;
        var change_count: usize = 0;
        // The one fixed staging allocation includes all physical key/value bytes.
        const staging = try self.allocator.alloc(u8, 80 * 1024);
        defer self.allocator.free(staging);
        var used: usize = 0;
        var key_scratch: [256]u8 = undefined;
        var value_scratch: [8192]u8 = undefined;
        var filter_floor: ?u64 = null;
        var fork_source: ?Branch = null;
        var fork_target: u64 = 0;
        var receipt_branch: u64 = 0;
        if (request.command == .batch) {
            const batch = request.command.batch;
            const branch = try self.liveBranch(batch.branch_id);
            if (batch.expected_head != branch.head) return error.HeadConflict;
            receipt_branch = branch.id;
            var branch_index: usize = 0;
            for (metadata.branches[0..metadata.branch_count], 0..) |item, i| if (item.id == branch.id) {
                branch_index = i;
                break;
            };
            try self.reserveIo(try std.math.mul(u64, @intCast(batch.mutations.len), try pointReadBound(self.current.?)), 0);
            for (batch.mutations) |mutation| {
                const logical = switch (mutation) {
                    .put, .create => |entry| entry.key,
                    .delete => |key| key,
                };
                if (std.mem.eql(u8, logical, "__rural/event-accounting/1") or std.mem.startsWith(u8, logical, "__rural/intake-request/") or
                    std.mem.eql(u8, logical, "engine/profile_anchor")) return error.Unsupported;
                const physical = try ledger.logicalKey(branch.id, logical, &key_scratch);
                var existing: ?usize = null;
                for (changes[0..change_count], 0..) |change, i| if (std.mem.eql(u8, change.key, physical)) {
                    existing = i;
                    break;
                };
                const present = if (existing) |i| changes[i].value != null else (try self.current.?.getInto(physical, &value_scratch, null)) != null;
                const delta = try state.mutationPresence(mutation, present);
                if (delta > 0) {
                    metadata.data_records = try std.math.add(u64, metadata.data_records, 1);
                    metadata.branches[branch_index].records += 1;
                }
                if (delta < 0) {
                    metadata.data_records -= 1;
                    metadata.branches[branch_index].records -= 1;
                }
                const value: ?[]const u8 = switch (mutation) {
                    .put, .create => |entry| entry.value,
                    .delete => null,
                };
                const owned_key = try stageCopy(staging, &used, physical);
                const owned_value = if (value) |bytes| try stageCopy(staging, &used, bytes) else null;
                const index = existing orelse change_count;
                changes[index] = .{ .key = owned_key, .value = owned_value };
                if (existing == null) change_count += 1;
            }
            if (branch.id == 1) root.head = sequence;
            metadata.branches[branch_index].head = sequence;
        } else if (forking) {
            const command = request.command.fork;
            const parent = try self.liveBranch(command.source_branch_id);
            if (parent.head != command.expected_source_head) return error.HeadConflict;
            if (command.target_branch_id == 0) return error.InvalidBranchId;
            for (metadata.branches[0..metadata.branch_count]) |branch| if (branch.id == command.target_branch_id) return error.BranchExists;
            if (metadata.branch_count == catalog_capacity) return error.BranchLimit;
            fork_source = parent;
            fork_target = command.target_branch_id;
            receipt_branch = fork_target;
            metadata.branches[metadata.branch_count] = .{ .id = fork_target, .parent = parent.id, .base_head = parent.head, .created = sequence, .head = sequence, .records = parent.records };
            metadata.branch_count += 1;
            std.mem.sort(Branch, metadata.branches[0..metadata.branch_count], {}, branchLess);
            metadata.data_records = try std.math.add(u64, metadata.data_records, parent.records);
        } else if (initializing) {
            if (!std.mem.eql(u8, &request.command.complete_profile, &self.options.incarnation)) return error.ForeignStore;
            const main = try self.liveBranch(1);
            const control = try self.liveBranch(2);
            var observations: state.ProfileInitialization = .{ .sequence = before.sequence, .catalog_count = metadata.branch_count, .anchor_present = metadata.profile_anchor != null, .main_head = main.head, .main_records = @intCast(main.records), .control_head = control.head, .control_records = @intCast(control.records), .control_parent = control.parent, .control_base_head = control.base_head, .control_created = control.created };
            try state.validateProfileInitializationShape(observations);
            try self.reserveIo(try pointReadBound(self.current.?), 0);
            const witness = (try ledger.lookupInto(&self.current.?, before, 1, state.profile_fork_id, &receipt_buffer, null)) orelse return error.InvalidProfileAnchor;
            observations.fork_epoch = witness.receipt_epoch;
            observations.fork_sequence = witness.sequence;
            observations.fork_branch = witness.branch_id;
            observations.fork_kind = @intFromEnum(witness.kind);
            observations.fork_hash = witness.request_hash;
            try state.validateProfileInitialization(observations);
            metadata.profile_anchor = state.profileAnchor(self.options.incarnation, self.options.incarnation);
            const physical = try ledger.logicalKey(2, state.profile_marker_key, &key_scratch);
            changes[0] = .{ .key = try stageCopy(staging, &used, physical), .value = try stageCopy(staging, &used, state.profile_marker) };
            change_count = 1;
            receipt_branch = 2;
            metadata.data_records += 1;
            for (metadata.branches[0..metadata.branch_count]) |*branch| if (branch.id == 2) {
                branch.head = sequence;
                branch.records = 1;
                break;
            };
        } else {
            const command = request.command.rotate_receipts;
            for (metadata.branches[0..metadata.branch_count]) |branch| if (branch.id == 2 and branch.head == 1 and metadata.profile_anchor == null) {
                try self.reserveIo(try pointReadBound(self.current.?), 0);
                const witness = try ledger.lookupInto(&self.current.?, before, 1, state.profile_fork_id, &receipt_buffer, null);
                if (witness) |found| if (std.mem.eql(u8, &found.request_hash, &state.Engine.hashCommand(state.profile_fork_command))) return error.InitializationIncomplete;
            };
            const next = try epochs.prepareRotate(.{ .active = before.receipt_epoch, .floor = before.receipt_floor }, command.expected_active, command.new_floor, self.pins.count.load(.acquire) != 1);
            root.receipt_epoch = next.active;
            root.receipt_floor = next.floor;
            filter_floor = next.floor;
            metadata.receipt_count = 0;
            root.receipt_sequence_floor = sequence;
            try self.reserveIo(self.current.?.fileBytes() + try pointReadBound(self.current.?), 0);
            // Dense retained suffix is discovered by one bounded stream.
            var iterator = try self.current.?.range(.{ .lower = &.{2}, .upper = &.{3} });
            defer iterator.deinit();
            while (try iterator.nextInto(&key_scratch, &value_scratch, null)) |entry| {
                const historical = try ledger.decode(entry.value);
                if (historical.receipt_epoch >= next.floor) {
                    if (metadata.receipt_count == 0) root.receipt_sequence_floor = historical.sequence;
                    metadata.receipt_count += 1;
                }
            }
        }
        metadata.receipt_count += 1;
        const receipt: ledger.Receipt = .{ .receipt_epoch = request.receipt_epoch, .sequence = sequence, .branch_id = receipt_branch, .head = if (rotation) 0 else sequence, .kind = if (rotation) .rotate_receipts else if (forking) .fork else if (initializing) .complete_profile else .batch, .request_id = request.request_id, .request_hash = request.request_hash, .logical_request_hash = request.logical_request_hash };
        const encoded_receipt = try ledger.encode(receipt);
        const sequence_key = ledger.sequenceKey(sequence);
        const identity_key = ledger.identityKey(request.receipt_epoch, request.request_id);
        if (main_only) {
            const codec = @import("nm2_catalog_codec.zig");
            const summary = try codec.encodeSummary(.{ .context = metadata.context, .data_records = metadata.data_records, .receipt_count = metadata.receipt_count, .branch_count = 1 });
            const branch = metadata.branches[0];
            const main = try codec.encodeBranch(.{ .id = 1, .head = branch.head, .records = branch.records });
            const main_key = codec.branchKey(1);
            const keys = [_][]const u8{ &sequence_key, &identity_key, &metadata_key, &main_key };
            const values = [_][]const u8{ &encoded_receipt, &encoded_receipt, &summary, &main };
            for (keys, values) |key, value| {
                if (change_count == changes.len) return error.MutationLimit;
                changes[change_count] = .{ .key = try stageCopy(staging, &used, key), .value = try stageCopy(staging, &used, value) };
                change_count += 1;
            }
        } else {
            const encoded_metadata = try encodeMetadata(metadata);
            const system_keys = [_][]const u8{ &sequence_key, &identity_key, &metadata_key };
            const system_values = [_][]const u8{ &encoded_receipt, &encoded_receipt, &encoded_metadata };
            for (system_keys, system_values) |key, value| {
                changes[change_count] = .{ .key = try stageCopy(staging, &used, key), .value = try stageCopy(staging, &used, value) };
                change_count += 1;
            }
        }
        // Mandatory canonical intent is fully owned and admitted before private writes.
        var encoded_history = try history.encode(self.allocator, request, sequence);
        defer encoded_history.deinit();
        var history_keys: [history.max_chunks][11]u8 = undefined;
        for (0..encoded_history.count) |ordinal| {
            history_keys[ordinal] = history.key(sequence, @intCast(ordinal));
            if (change_count == changes.len) return error.MutationLimit;
            changes[change_count] = .{ .key = &history_keys[ordinal], .value = encoded_history.chunk(ordinal) };
            change_count += 1;
        }
        std.mem.sort(disk.Mutation, changes[0..change_count], {}, mutationLess);
        try metadata.validate(root, self.options.receipt_cap);
        if (main_only) {
            const correspondence = @import("nm2_main_data_correspondence.zig");
            const view = &self.current.?;
            if (!std.meta.eql(view.identity(), before) or !std.meta.eql(view.physicalIdentity(), before) or
                view.custodyNonce() != before_nonce) return error.StaleLoweringRoot;
            // Observations belong to this gated immutable owner, never callers.
            // Derive U from canonical keys rather than trusting staged rows.
            var observations: [8]correspondence.Presence = undefined;
            var unique: usize = 0;
            for (request.command.batch.mutations) |mutation| {
                const logical = switch (mutation) {
                    .put, .create => |entry| entry.key,
                    .delete => |key| key,
                };
                var found = false;
                for (observations[0..unique]) |entry| if (std.mem.eql(u8, entry.key, logical)) {
                    found = true;
                    break;
                };
                if (!found) {
                    observations[unique] = .{ .key = logical, .present = false };
                    unique += 1;
                }
            }
            try self.reserveIo(try std.math.mul(u64, @intCast(unique), try pointReadBound(view.*)), 0);
            for (observations[0..unique]) |*entry| {
                const key = try ledger.logicalKey(1, entry.key, &key_scratch);
                entry.present = (try view.getInto(key, &value_scratch, null)) != null;
            }
            var data_count: usize = 0;
            while (data_count < change_count and changes[data_count].key.len != 0 and changes[data_count].key[0] == 1) : (data_count += 1) {}
            try correspondence.validate(request, observations[0..unique], changes[0..data_count], self.metadata.data_records, metadata.data_records);
        }
        // Conservative pre-I/O cumulative provider budgets, never per-get reset.
        const with_changes = try std.math.add(u64, self.current.?.recordCount(), @intCast(change_count));
        const max_records = try std.math.add(u64, with_changes, if (fork_source) |branch| branch.records else 0);
        const max_file = try std.math.mul(u64, 1 + try std.math.mul(u64, max_records, try self.options.limits.slotPages()), pages.page_size);
        if (max_file > self.options.limits.max_file_bytes) return error.FileLimit;
        const reads = try std.math.add(u64, self.current.?.fileBytes(), max_file);
        const fork_reads = if (fork_source != null) try std.math.add(u64, self.current.?.fileBytes(), try std.math.mul(u64, try pointReadBound(self.current.?), 2)) else 0;
        var main_descriptor: ?disk.Manifest = null;
        var main_scratch: usize = 0;
        defer if (main_scratch != 0) self.working.?.release(self.working.?.context, main_scratch);
        var rows_scratch: usize = 0;
        defer if (rows_scratch != 0) self.working.?.release(self.working.?.context, rows_scratch);
        var actual_canonical: ?[]u8 = null;
        defer if (actual_canonical) |bytes| self.allocator.free(bytes);
        var actual_system: ?[]u8 = null;
        defer if (actual_system) |bytes| self.allocator.free(bytes);
        if (main_only) {
            var records = self.current.?.recordCount();
            if (metadata.data_records >= self.metadata.data_records)
                records = try std.math.add(u64, records, metadata.data_records - self.metadata.data_records)
            else
                records = try std.math.sub(u64, records, self.metadata.data_records - metadata.data_records);
            records = try std.math.add(u64, records, try std.math.add(u64, 2, @intCast(encoded_history.count)));
            const file_bytes = try std.math.mul(u64, try std.math.add(u64, 1, try std.math.mul(u64, records, try self.options.limits.slotPages())), pages.page_size);
            const prospective: disk.Manifest = .{ .root = root, .records = records, .file_bytes = file_bytes, .limits = self.options.limits };
            const quote = try @import("nm2_catalog_audit.zig").quoteManifest(prospective, .{ .context = metadata.context, .data_records = metadata.data_records, .receipt_count = metadata.receipt_count, .branch_count = 1 });
            const extra_main = try pointReadBoundManifest(prospective);
            try self.reserveIo(try std.math.add(u64, self.current.?.fileBytes(), try std.math.add(u64, try std.math.add(u64, quote.read_bytes, extra_main), try std.math.add(u64, self.current.?.fileBytes(), file_bytes))), try std.math.add(u64, file_bytes, 4096 + manifest_codec.encoded_size));
            const working = self.working orelse return error.WorkingOwnerRequired;
            // Conservative allowance for the literal validator's 16896 local buffers;
            // not certification of a new compiled call-stack bound.
            const scratch = try std.math.add(usize, try std.math.add(usize, quote.workspace_bytes, quote.decode_peak_bytes), 16896);
            try working.reserve(working.context, scratch);
            main_scratch = scratch;
            main_descriptor = prospective;
            // Separate actual-candidate inputs; staged canonical bytes cannot alias them.
            try self.reserveIo(try std.math.mul(u64, try std.math.add(u64, 4, @intCast(encoded_history.count)), extra_main), 0);
            const rows_work = try std.math.add(usize, history.max_encoded + 576, try std.math.mul(usize, 8, @sizeOf(state.Mutation)));
            try working.reserve(working.context, rows_work);
            rows_scratch = rows_work;
            actual_canonical = try self.allocator.alloc(u8, history.max_encoded);
            actual_system = try self.allocator.alloc(u8, 576);
        } else try self.reserveIo(try std.math.add(u64, reads, fork_reads), max_file + 4096 + manifest_codec.encoded_size);
        // Main-only generations are retained; cumulative sequence 15 bounds them.
        if (!main_only) try self.reclaimLocked();
        if (self.run_count == self.runs.len) return error.RootCapacity;
        var candidate: ?Candidate = null;
        defer if (candidate) |pending| observer.?.cancel(observer.?.context, pending);
        if (observer) |hooks| {
            // Borrow only: callback cannot drain this alias. Validated catalog
            // binds logical branch/head while physical custody remains exact.
            var logical_before = self.current.?;
            if (request.command == .batch) {
                const branch = try self.liveBranch(request.command.batch.branch_id);
                var identity = logical_before.physicalIdentity();
                identity.branch_id = branch.id;
                identity.head = branch.head;
                logical_before.logical_identity = identity;
            }
            candidate = hooks.prepare(hooks.context, &logical_before, &request) catch |err| blk: {
                if (!optionalCustodyFailure(err)) return err;
                break :blk null;
            };
        }
        const proof_reservation: ?disk.PinReservation = if (candidate != null) try self.pins.reserve(self.io) else null;
        defer {
            if (proof_reservation) |reserved| {
                _ = reserved.cancel(self.io);
            }
        }
        const reservation = try self.pins.reserve(self.io);
        defer _ = reservation.cancel(self.io);
        var source_cursor = try self.current.?.range(.{});
        defer source_cursor.deinit();
        // Independent pre-admitted old proof cursor; rewrite consumes its own.
        var literal_old: ?disk.NativeIterator = if (main_only) try self.current.?.range(.{}) else null;
        defer if (literal_old) |*cursor| cursor.deinit();
        var copy_cursor: ?disk.NativeIterator = null;
        defer if (copy_cursor) |*cursor| cursor.deinit();
        if (fork_source) |parent| {
            const lower = branchBound(parent.id);
            var upper: [9]u8 = undefined;
            const upper_bytes: []const u8 = if (parent.id == std.math.maxInt(u64)) &.{2} else blk: {
                upper = branchBound(parent.id + 1);
                break :blk &upper;
            };
            copy_cursor = try self.current.?.range(.{ .lower = &lower, .upper = upper_bytes });
        }
        var temporary: [96]u8 = undefined;
        const stage = try self.stageName(&temporary, "stage");
        var owned_name = temporary;
        var owned_len = stage.len;
        errdefer self.discardUnselected(owned_name[0..owned_len]);
        // Registered after file cleanup so transferred pending pins drain
        // before a definitely unselected owned generation can be unlinked.
        errdefer if (candidate) |pending| {
            observer.?.cancel(observer.?.context, pending);
            candidate = null;
        };
        var writer = try disk.Writer.createBudgeted(self.io, self.dir, stage, root, self.options.limits, &self.provider);
        defer writer.deinit();
        const filter: ?disk.RewriteFilter = if (filter_floor != null) .{ .context = &filter_floor.?, .retain = retainReceipt } else null;
        if (fork_source) |parent| try rewriteFork(&writer, &self.current.?, &source_cursor, &copy_cursor.?, changes[0..change_count], parent.id, fork_target) else if (main_only) try disk.rewriteNm2MainFromCursor(&writer, &self.current.?, &source_cursor, changes[0..change_count], &key_scratch, &value_scratch) else try disk.rewriteFromCursor(&writer, &self.current.?, &source_cursor, changes[0..change_count], &key_scratch, &value_scratch, filter);
        const descriptor = try writer.finish();
        try writer.file.sync(self.io);
        var selected = try writer.adoptFinished(self.allocator, &self.cache, &self.pins, reservation, try nextNonce());
        errdefer selected.deinit();
        var pending_main: ?MainAuditEvidence = null;
        if (main_descriptor) |quoted| {
            if (descriptor.records != quoted.records or descriptor.file_bytes != quoted.file_bytes or
                !std.meta.eql(descriptor.limits, quoted.limits)) return error.InvalidMetadata;
            var expected_root = quoted.root;
            expected_root.digest = descriptor.root.digest;
            if (!std.meta.eql(expected_root, descriptor.root)) return error.InvalidMetadata;
            const audited = try self.auditMain(&selected, true);
            if (!std.meta.eql(audited.metadata, metadata)) return error.InvalidMetadata;
            // Context is validated catalog metadata, never a RootId field.
            if (!std.meta.eql(audited.metadata.context, self.metadata.context)) return error.InvalidMetadata;
            // This admission can refuse after candidate writes, still before
            // observer binding or CURRENT selection. Caller drains both cursors.
            var literal_new = try selected.range(.{});
            defer literal_new.deinit();
            _ = try @import("nm2_literal_transformation.zig").validate(&self.current.?, &selected, &literal_old.?, &literal_new, changes[0..change_count]);
            try self.validateActualMainRows(&selected, request, receipt, before, before_nonce, old_main_evidence, metadata, encoded_history.count, actual_system.?, actual_canonical.?, &value_scratch);
            pending_main = audited.evidence;
        }
        if (candidate) |pending| {
            var after: ?disk.NativeReadView = try selected.cloneReserved(proof_reservation.?, receipt.branch_id, receipt.head);
            defer if (after) |*unconsumed| unconsumed.deinit();
            const hooks = observer.?;
            const accepted = hooks.bind(hooks.context, pending, &after) catch |err| blk: {
                if (!optionalCustodyFailure(err)) return err;
                break :blk false;
            };
            if (accepted and after != null) return error.InvalidCustodyTransfer;
            if (!accepted) {
                hooks.cancel(hooks.context, pending);
                candidate = null;
            }
        }
        try self.select(stage, descriptor, &owned_name, &owned_len, admission);
        var old = self.current.?;
        self.current = selected;
        self.metadata = metadata;
        self.main_audit = pending_main;
        old.deinit();
        if (candidate) |pending| {
            observer.?.publish(observer.?.context, pending);
            candidate = null;
        }
        return .{ .receipt = receipt, .replay = false };
    }

    /// Streaming physical compaction changes only immutable generation custody.
    /// Receipt/admission state and branch heads are unchanged.
    pub fn compact(self: *NativeBackend, context: state.Context) !void {
        try self.requireMutableProfile();
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        try state.validateOwnerContext(self.metadata.context, context);
        var root = self.current.?.identity();
        root.generation = try std.math.add(u64, root.generation, 1);
        root.digest = @splat(0);
        const bytes = self.current.?.fileBytes();
        try self.reserveIo(try std.math.mul(u64, bytes, 2), bytes + 4096 + manifest_codec.encoded_size);
        try self.reclaimLocked();
        if (self.run_count == self.runs.len) return error.RootCapacity;
        const reservation = try self.pins.reserve(self.io);
        defer _ = reservation.cancel(self.io);
        var source_cursor = try self.current.?.range(.{});
        defer source_cursor.deinit();
        var temporary: [96]u8 = undefined;
        const stage = try self.stageName(&temporary, "stage");
        var owned_name = temporary;
        var owned_len = stage.len;
        errdefer self.discardUnselected(owned_name[0..owned_len]);
        var writer = try disk.Writer.createBudgeted(self.io, self.dir, stage, root, self.options.limits, &self.provider);
        defer writer.deinit();
        var key: [256]u8 = undefined;
        var value: [8192]u8 = undefined;
        try disk.rewriteFromCursor(&writer, &self.current.?, &source_cursor, &.{}, &key, &value, null);
        const descriptor = try writer.finish();
        try writer.file.sync(self.io);
        var view = try writer.adoptFinished(self.allocator, &self.cache, &self.pins, reservation, try nextNonce());
        errdefer view.deinit();
        try self.select(stage, descriptor, &owned_name, &owned_len, null);
        var old = self.current.?;
        self.current = view;
        old.deinit();
    }
    /// Explicit restart cleanup. Physical audit handles remain private; CURRENT
    /// is the sole selection authority. Complete classification precedes unlink.
    pub fn reclaimRecovered(self: *NativeBackend) !void {
        try self.requireMutableProfile();
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        var candidates: [16]Run = undefined;
        var count: usize = 0;
        var entries = self.dir.iterate();
        var total: usize = 0;
        const selected = self.current.?.physicalIdentity();
        var selected_name: [96]u8 = undefined;
        const selected_bytes = try runName(selected, &selected_name);
        while (try entries.next(self.io)) |entry| {
            total += 1;
            if (total > 18) return error.RootCapacity;
            if (std.mem.eql(u8, entry.name, "CURRENT") or std.mem.eql(u8, entry.name, "owner.lock") or
                std.mem.eql(u8, entry.name, selected_bytes)) continue;
            if (!std.mem.startsWith(u8, entry.name, "run-") or entry.name.len > 96 or count == candidates.len - 1) return error.UnrecognizedNativeEntry;
            const split = std.mem.indexOfScalarPos(u8, entry.name, 4, '-') orelse return error.UnrecognizedNativeEntry;
            if (entry.name.len - split - 1 != 64) return error.UnrecognizedNativeEntry;
            var digest: [32]u8 = undefined;
            _ = std.fmt.hexToBytes(&digest, entry.name[split + 1 ..]) catch return error.UnrecognizedNativeEntry;
            var item: Run = .{ .descriptor = undefined, .name = undefined, .name_len = entry.name.len };
            @memcpy(item.name[0..entry.name.len], entry.name);
            // Only bounded filename facts are collected here; no semantic root.
            item.descriptor.root.digest = digest;
            candidates[count] = item;
            count += 1;
        }
        if (count == 0) return;
        // Reserve open+ledger ceilings, the header and metadata point lookup
        // before the first audit. Namespace traversal reserves its file bound.
        var maximum_records = self.options.limits.max_records;
        var point_levels: u64 = 1;
        while (maximum_records != 0) : (maximum_records >>= 1) point_levels += 1;
        const point_bytes = try std.math.mul(u64, try std.math.add(u64, point_levels, try self.options.limits.slotPages()), pages.page_size);
        const per_audit = try std.math.add(u64, try std.math.mul(u64, self.options.limits.max_read_bytes, 2), try std.math.add(u64, pages.page_size, point_bytes));
        try self.reserveIo(try std.math.mul(u64, @intCast(count), per_audit), 0);
        for (candidates[0..count]) |*item| {
            const file = try self.dir.openFile(self.io, item.name[0..item.name_len], .{ .follow_symlinks = false });
            defer file.close(self.io);
            const stat = try file.stat(self.io);
            if (stat.kind != .file or stat.nlink != 1) return error.InvalidRun;
            var header: [4096]u8 = undefined;
            try self.provider.read(self.io, header.len);
            if (try file.readPositionalAll(self.io, &header, 0) != header.len) return error.InvalidRun;
            const descriptor = try disk.decodePhysicalHeader(&header, item.descriptor.root.digest, self.options.limits);
            if (descriptor.root.branch_id != 1 or !std.mem.eql(u8, &descriptor.root.store_id, &self.options.store_id) or
                !std.mem.eql(u8, &descriptor.root.incarnation, &self.options.incarnation)) return error.ForeignStore;
            var canonical: [96]u8 = undefined;
            if (!std.mem.eql(u8, item.name[0..item.name_len], try runName(descriptor.root, &canonical))) return error.InvalidRun;
            if (stat.size != descriptor.file_bytes) return error.InvalidRun;
            // Isolated private pins, shared charged cache; no handle escapes.
            var private_pins: disk.PinBudget = .{};
            var audit = try disk.openRun(self.allocator, self.io, self.dir, item.name[0..item.name_len], descriptor, self.options.limits, &self.cache, &private_pins, try nextNonce(), null);
            defer audit.deinit();
            var buffer: [metadata_size]u8 = undefined;
            const encoded = (try audit.getInto(&metadata_key, &buffer, null)) orelse return error.InvalidMetadata;
            const metadata = try decodeMetadata(encoded, descriptor.root, self.options.receipt_cap);
            try ledger.validate(&audit, self.options.receipt_cap + 3, null, null);
            try self.auditPhysical(&audit, metadata);
            const after = try file.stat(self.io);
            if (!sameFile(stat, after)) return error.RunChanged;
            item.descriptor = descriptor;
            item.audited_stat = after;
        }
        // No deletion custody until the selected root is known OS-synced.
        try self.fenceSelected();
        // All files passed before any catalog/deletion effect. Reserve catalog.
        var additional: usize = 0;
        for (candidates[0..count]) |item| {
            var known = false;
            for (self.runs) |slot| if (slot) |run| {
                if (std.mem.eql(u8, run.name[0..run.name_len], item.name[0..item.name_len])) known = true;
            };
            if (!known) additional += 1;
        }
        if (additional > self.runs.len - self.run_count) return error.RootCapacity;
        for (candidates[0..count]) |item| {
            var known = false;
            for (&self.runs) |*slot| if (slot.*) |*run| {
                if (std.mem.eql(u8, run.name[0..run.name_len], item.name[0..item.name_len])) {
                    run.audited_stat = item.audited_stat;
                    known = true;
                }
            };
            if (!known) for (&self.runs) |*slot| {
                if (slot.* == null) {
                    slot.* = item;
                    self.run_count += 1;
                    break;
                }
            };
        }
        try self.reclaimLocked();
    }
    /// The process-exclusive store lock spans validation and all syncs. Open
    /// calls before exposing an owner; recovery reclamation additionally holds
    /// the owner gate. This fence grants no deletion or receipt authority.
    fn fenceSelected(self: *NativeBackend) !void {
        return self.fenceSelectedImpl(false);
    }
    /// Internal tracked-retirement call only: the complete CURRENT read is prequoted.
    fn fenceSelectedPrecharged(self: *NativeBackend) !void {
        return self.fenceSelectedImpl(true);
    }
    fn fenceSelectedImpl(self: *NativeBackend, comptime precharged: bool) !void {
        const selected = self.current.?.physicalIdentity();
        var selected_name: [96]u8 = undefined;
        const selected_bytes = try runName(selected, &selected_name);
        const selected_file = try self.dir.openFile(self.io, selected_bytes, .{ .follow_symlinks = false });
        defer selected_file.close(self.io);
        const current_file = try self.dir.openFile(self.io, "CURRENT", .{ .follow_symlinks = false });
        defer current_file.close(self.io);
        const current_stat = try current_file.stat(self.io);
        const selected_stat = try selected_file.stat(self.io);
        if (current_stat.kind != .file or current_stat.nlink != 1 or current_stat.size != manifest_codec.encoded_size or
            selected_stat.kind != .file or selected_stat.nlink != 1 or selected_stat.size != self.current.?.fileBytes()) return error.InvalidCurrent;
        if (!precharged) try self.reserveIo(manifest_codec.encoded_size, 0);
        try self.provider.read(self.io, manifest_codec.encoded_size);
        var current_bytes: [manifest_codec.encoded_size]u8 = undefined;
        if (try current_file.readPositionalAll(self.io, &current_bytes, 0) != current_bytes.len) return error.InvalidCurrent;
        const selected_descriptor = try manifest_codec.decode(&current_bytes);
        const expected_descriptor: disk.Manifest = .{ .root = selected, .records = self.current.?.recordCount(), .file_bytes = self.current.?.fileBytes(), .limits = self.current.?.limits() };
        if (!std.meta.eql(selected_descriptor, expected_descriptor) or
            !sameFile(current_stat, try current_file.stat(self.io)) or
            !sameFile(selected_stat, try selected_file.stat(self.io))) return error.InvalidCurrent;
        // Validate both complete identities before dispatching any durability
        // effect, then preserve publication order: run, CURRENT, directory.
        try selected_file.sync(self.io);
        try current_file.sync(self.io);
        try syncDirectory(self.dir, self.io);
    }
    /// Copy the selected nm2_main_batch run and CURRENT into a directory this call creates.
    /// Restore is the existing openOwned path. Temps are deleted only when this call armed
    /// their inode. PublicationUnknown leaves every destination name in place and does not poison.
    pub fn exportSelected(self: *NativeBackend, parent: Io.Dir, name: []const u8, fault: ?PublicationFault) !void {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        if (self.options.catalog_profile != .nm2_main_batch) return error.UnsupportedNativeOperation;
        try self.usable();
        const current_view = self.current orelse return error.InvalidTrackedRun;
        if (self.run_count == 0 or self.run_count > self.runs.len) return error.InvalidTrackedRun;
        const selected = current_view.physicalIdentity();
        const expected: disk.Manifest = .{ .root = selected, .records = current_view.recordCount(), .file_bytes = current_view.fileBytes(), .limits = current_view.limits() };
        var matches: usize = 0;
        var matched: [96]u8 = undefined;
        var matched_len: usize = 0;
        for (self.runs[0..self.run_count]) |slot| {
            const run = slot orelse return error.InvalidTrackedRun;
            if (!std.meta.eql(run.descriptor.root, selected)) continue;
            if (!std.meta.eql(run.descriptor, expected)) return error.InvalidTrackedRun;
            if (run.name_len == 0 or run.name_len > run.name.len) return error.InvalidTrackedRun;
            matched = run.name;
            matched_len = run.name_len;
            matches += 1;
        }
        if (matches != 1) return error.InvalidTrackedRun;
        var canonical: [96]u8 = undefined;
        if (!std.mem.eql(u8, matched[0..matched_len], try runName(selected, &canonical))) return error.InvalidTrackedRun;
        if (!exportLeafValid(name)) return error.InvalidName;
        const parent_dot = try parent.openFile(self.io, ".", .{ .allow_directory = true });
        defer parent_dot.close(self.io);
        const source_dot = try self.dir.openFile(self.io, ".", .{ .allow_directory = true });
        defer source_dot.close(self.io);
        const parent_stat = try parent_dot.stat(self.io);
        const source_dir_stat = try source_dot.stat(self.io);
        if (parent_stat.kind != .directory or source_dir_stat.kind != .directory or parent_stat.inode == 0 or source_dir_stat.inode == 0) return error.IdentityUnsupported;
        if (parent_stat.inode == source_dir_stat.inode) return error.SameDirectory;
        try self.fenceSelected();
        const file_bytes = current_view.fileBytes();
        if (file_bytes == 0 or file_bytes % pages.page_size != 0) return error.InvalidRun;
        const reads = try std.math.mul(u64, 2, file_bytes);
        const writes = try std.math.add(u64, file_bytes, manifest_codec.encoded_size);
        const read_total = std.math.add(u64, self.provider.read_bytes, reads) catch return error.ReadBudget;
        if (read_total > self.provider.max_reads) return error.ReadBudget;
        const write_total = std.math.add(u64, self.provider.write_bytes, writes) catch return error.WriteBudget;
        if (write_total > self.provider.max_writes) return error.WriteBudget;
        try self.reserveIo(reads, writes);
        var scratch = ExportScratch{ .io = self.io, .parent = parent, .name = name };
        defer scratch.close();
        try parent.createDir(self.io, name, .fromMode(0o700));
        scratch.dest = try parent.openDir(self.io, name, .{ .iterate = true, .follow_symlinks = false });
        scratch.dest_open = true;
        const dest_stat = blk: {
            const dest_dot = try scratch.dest.openFile(self.io, ".", .{ .allow_directory = true });
            defer dest_dot.close(self.io);
            break :blk try dest_dot.stat(self.io);
        };
        if (dest_stat.kind != .directory or dest_stat.inode == 0) return error.PublicationUnknown;
        scratch.dest_armed = true;
        scratch.dest_inode = dest_stat.inode;
        if (dest_stat.inode == source_dir_stat.inode) return error.SameDirectory;
        {
            var created = scratch.dest.iterate();
            if (try created.next(self.io) != null) return error.DirectoryNotEmpty;
        }
        const source_run = self.dir.openFile(self.io, matched[0..matched_len], .{ .follow_symlinks = false }) catch |err| {
            if (err == error.FileNotFound) {
                scratch.unwind(false) catch return error.PublicationUnknown;
                return error.InvalidCurrent;
            }
            return err;
        };
        defer source_run.close(self.io);
        const source_stat = try source_run.stat(self.io);
        if (source_stat.kind != .file or source_stat.nlink != 1 or source_stat.size != file_bytes or source_stat.inode == 0) {
            scratch.unwind(false) catch return error.PublicationUnknown;
            return error.InvalidCurrent;
        }
        const stage = scratch.dest.createFile(self.io, "stage-export-run", .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) }) catch |err| return err;
        defer stage.close(self.io);
        const stage_stat = try stage.stat(self.io);
        if (stage_stat.kind != .file or stage_stat.nlink != 1 or stage_stat.size != 0 or stage_stat.inode == 0) return error.PublicationUnknown;
        scratch.stage_armed = true;
        scratch.stage_inode = stage_stat.inode;
        var buffer: [pages.page_size]u8 = undefined;
        var offset: u64 = 0;
        while (offset < file_bytes) {
            try self.io.checkCancel();
            try self.provider.read(self.io, pages.page_size);
            if (try source_run.readPositionalAll(self.io, &buffer, offset) != pages.page_size) {
                scratch.unwind(false) catch return error.PublicationUnknown;
                return error.TruncatedPage;
            }
            try self.provider.write(self.io, pages.page_size);
            try stage.writePositionalAll(self.io, &buffer, offset);
            offset += pages.page_size;
        }
        if (!sameFile(source_stat, try source_run.stat(self.io))) {
            scratch.unwind(false) catch return error.PublicationUnknown;
            return error.RunChanged;
        }
        try stage.sync(self.io);
        const synced = try stage.stat(self.io);
        if (synced.inode != scratch.stage_inode or synced.inode == 0) return error.PublicationUnknown;
        if (synced.kind != .file or synced.nlink != 1 or synced.size != file_bytes or (synced.permissions.toMode() & 0o777) != 0o600) {
            scratch.unwind(false) catch return error.PublicationUnknown;
            return error.InvalidRun;
        }
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        offset = 0;
        while (offset < file_bytes) {
            try self.io.checkCancel();
            try self.provider.read(self.io, pages.page_size);
            if (try stage.readPositionalAll(self.io, &buffer, offset) != pages.page_size) {
                scratch.unwind(false) catch return error.PublicationUnknown;
                return error.TruncatedPage;
            }
            pages.verify(&buffer) catch |err| return err;
            hasher.update(&buffer);
            offset += pages.page_size;
        }
        const digest = hasher.finalResult();
        if (!std.mem.eql(u8, &digest, &selected.digest)) {
            scratch.unwind(false) catch return error.PublicationUnknown;
            return error.CorruptRun;
        }
        const manifest_bytes = try manifest_codec.encode(expected);
        const current_file = try scratch.dest.createFile(self.io, "current-export", .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
        defer current_file.close(self.io);
        const current_stat = try current_file.stat(self.io);
        if (current_stat.kind != .file or current_stat.nlink != 1 or current_stat.size != 0 or current_stat.inode == 0) return error.PublicationUnknown;
        scratch.current_armed = true;
        scratch.current_inode = current_stat.inode;
        try self.provider.write(self.io, manifest_bytes.len);
        try current_file.writePositionalAll(self.io, &manifest_bytes, 0);
        try current_file.sync(self.io);
        try syncDirectory(scratch.dest, self.io);
        var final_name: [96]u8 = undefined;
        const final_bytes = try runName(selected, &final_name);
        Io.Dir.renamePreserve(scratch.dest, "stage-export-run", scratch.dest, final_bytes, self.io) catch |err| {
            scratch.unwind(false) catch return error.PublicationUnknown;
            return err;
        };
        if (fault) |hook| hook.inject(hook.context, .before_replace) catch |err| {
            scratch.unwind(true) catch return error.PublicationUnknown;
            return err;
        };
        if (scratch.dest.openFile(self.io, "CURRENT", .{ .follow_symlinks = false })) |existing| {
            existing.close(self.io);
            return error.PublicationUnknown;
        } else |err| if (err != error.FileNotFound) return error.PublicationUnknown;
        Io.Dir.rename(scratch.dest, "current-export", scratch.dest, "CURRENT", self.io) catch return error.PublicationUnknown;
        if (fault) |hook| hook.inject(hook.context, .after_replace_before_directory_sync) catch return error.PublicationUnknown;
        syncDirectory(scratch.dest, self.io) catch return error.PublicationUnknown;
    }
    pub const TrackedRetirement = struct { retired: usize = 0, skipped_pinned: usize = 0 };
    const CustodyEntry = struct { run_index: usize, stat: Io.File.Stat, classification: enum { selected, pinned, eligible } };
    const CustodyTable = [16]CustodyEntry;

    /// Explicit local main-only tracked writer lineage. No ambient-file recovery,
    /// external retention promises, receipt expiry or default-profile change.
    pub fn retireTrackedMainRuns(self: *NativeBackend) !TrackedRetirement {
        if (self.options.catalog_profile != .nm2_main_batch) return error.UnsupportedNativeOperation;
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        _ = try self.mainEvidence();
        const working = self.working orelse return error.WorkingOwnerRequired;
        const current = self.current orelse return error.InvalidTrackedRun;
        const selected = current.physicalIdentity();
        try self.metadata.validate(selected, self.options.receipt_cap);
        if (self.metadata.branch_count != 1 or self.metadata.branches[0].deleted or
            self.run_count == 0 or self.run_count > self.runs.len) return error.InvalidTrackedRun;
        const auditor = @import("nm2_catalog_audit.zig");
        const codec = @import("nm2_catalog_codec.zig");
        var reads: u64 = manifest_codec.encoded_size;
        var workspace: usize = 0;
        var found_selected: usize = 0;
        // Validate and quote the entire fixed tracked set before any audit read.
        for (self.runs[0..self.run_count], 0..) |maybe, i| {
            const run = maybe orelse return error.InvalidTrackedRun;
            const root = run.descriptor.root;
            if (root.branch_id != 1 or root.sequence > 15 or root.head != root.sequence or
                root.generation != try std.math.add(u64, root.sequence, 1) or
                root.receipt_epoch != 1 or root.receipt_floor != 1 or root.receipt_sequence_floor != 1 or
                !std.mem.eql(u8, &root.store_id, &selected.store_id) or !std.mem.eql(u8, &root.incarnation, &selected.incarnation) or
                root.sequence > selected.sequence) return error.InvalidTrackedRun;
            var canonical: [96]u8 = undefined;
            if (run.name_len == 0 or run.name_len > run.name.len) return error.InvalidTrackedRun;
            if (!std.mem.eql(u8, run.name[0..run.name_len], try runName(root, &canonical))) return error.InvalidTrackedRun;
            for (self.runs[0..i]) |previous| if (std.meta.eql(previous.?.descriptor.root, root)) return error.InvalidTrackedRun;
            if (std.meta.eql(root, selected)) {
                found_selected += 1;
                if (!std.meta.eql(run.descriptor, .{ .root = selected, .records = current.recordCount(), .file_bytes = current.fileBytes(), .limits = current.limits() })) return error.InvalidTrackedRun;
            }
            // Geometry-only synthetic summary is never an audit input or authority.
            const quote = try auditor.quoteManifest(run.descriptor, codec.Summary{ .receipt_count = root.sequence });
            const point = try pointReadBoundManifest(run.descriptor);
            const per_run = try std.math.add(u64, try std.math.mul(u64, 2, run.descriptor.file_bytes), try std.math.add(u64, quote.read_bytes, point));
            reads = try std.math.add(u64, reads, per_run);
            workspace = @max(workspace, try std.math.add(usize, quote.workspace_bytes, quote.decode_peak_bytes));
        }
        if (found_selected != 1) return error.InvalidTrackedRun;
        const scratch = try std.math.add(usize, workspace, @sizeOf(CustodyTable) + @sizeOf(disk.PinBudget));
        try working.reserve(working.context, scratch);
        defer working.release(working.context, scratch);
        const table = try working.allocator.create(CustodyTable);
        defer working.allocator.destroy(table);
        const private_pins = try working.allocator.create(disk.PinBudget);
        defer working.allocator.destroy(private_pins);
        private_pins.* = .{};
        try self.reserveIo(reads, 0);
        var count: usize = 0;
        for (self.runs[0..self.run_count], 0..) |maybe, i| {
            const run = maybe.?;
            const stamp = blk: {
                const file = try self.dir.openFile(self.io, run.name[0..run.name_len], .{ .follow_symlinks = false });
                defer file.close(self.io);
                const before = try file.stat(self.io);
                if (before.kind != .file or before.nlink != 1 or before.size != run.descriptor.file_bytes) return error.RunChanged;
                var audit = try disk.openRun(self.allocator, self.io, self.dir, run.name[0..run.name_len], run.descriptor, self.options.limits, &self.cache, private_pins, try nextNonce(), null);
                defer audit.deinit();
                if (!sameFile(before, try audit.shared.file.stat(self.io))) return error.RunChanged;
                const proven = try self.auditMain(&audit, true);
                if (!std.meta.eql(proven.metadata.context, self.metadata.context)) return error.InvalidTrackedRun;
                if (std.meta.eql(run.descriptor.root, selected)) {
                    if (!std.meta.eql(proven.metadata, self.metadata) or
                        !sameFile(before, try current.shared.file.stat(self.io))) return error.RunChanged;
                }
                const after = try file.stat(self.io);
                if (!sameFile(before, after) or !sameFile(after, try audit.shared.file.stat(self.io))) return error.RunChanged;
                break :blk after;
            };
            if (private_pins.count.load(.acquire) != 0 or private_pins.iterators.load(.acquire) != 0) return error.InvalidTrackedRun;
            table[count] = .{ .run_index = i, .stat = stamp, .classification = if (std.meta.eql(run.descriptor.root, selected)) .selected else .eligible };
            count += 1;
        }
        // Every candidate and selected file passed fresh hash/semantic custody.
        try self.fenceSelectedPrecharged();
        return self.retireClassified(table[0..count]);
    }
    fn retireClassified(self: *NativeBackend, table: []CustodyEntry) !TrackedRetirement {
        var result: TrackedRetirement = .{};
        // Keep the fixed tracked prefix coherent even after partial cleanup errors.
        defer {
            var destination: usize = 0;
            for (0..self.runs.len) |i| if (self.runs[i]) |run| {
                self.runs[destination] = run;
                if (destination != i) self.runs[i] = null;
                destination += 1;
            };
        }
        for (table) |*entry| {
            if (entry.classification == .selected) continue;
            const run = self.runs[entry.run_index].?;
            try self.pins.closeRootAdmission(self.io, run.descriptor.root);
            if (try self.pins.isPinned(self.io, run.descriptor.root)) {
                entry.classification = .pinned;
                result.skipped_pinned += 1;
                continue;
            }
            const file = try self.dir.openFile(self.io, run.name[0..run.name_len], .{ .follow_symlinks = false });
            const after = file.stat(self.io) catch |err| {
                file.close(self.io);
                return err;
            };
            file.close(self.io);
            if (!sameFile(entry.stat, after)) return error.RunChanged;
            try self.cache.invalidateRoot(self.io, .{ .store = run.descriptor.root.store_id, .incarnation = run.descriptor.root.incarnation, .generation = run.descriptor.root.generation, .digest = run.descriptor.root.digest, .page = 0 });
            self.dir.deleteFile(self.io, run.name[0..run.name_len]) catch {
                self.poison();
                return error.ReclamationUnknown;
            };
            syncDirectory(self.dir, self.io) catch {
                self.poison();
                return error.ReclamationUnknown;
            };
            self.pins.releaseRetiredSlot(self.io, run.descriptor.root) catch |err| {
                self.poison();
                return err;
            };
            self.runs[entry.run_index] = null;
            self.run_count -= 1;
            result.retired += 1;
        }
        return result;
    }

    const RecoveredEntry = struct { run: Run, stat: Io.File.Stat };
    const RecoveryTable = [16]RecoveredEntry;
    const RecoveryBuffers = struct { old_key: [256]u8, old_value: [8192]u8, selected_key: [256]u8, selected_value: [8192]u8 };

    /// Explicit forgotten local main-only generations; no NM1 guard relaxation.
    /// Matching identity alone is insufficient: exact receipt/history containment
    /// is required. This proves no data replay or hostile-writer immunity.
    pub fn recoverRetainedMainRuns(self: *NativeBackend) !TrackedRetirement {
        if (self.options.catalog_profile != .nm2_main_batch) return error.UnsupportedNativeOperation;
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        _ = try self.mainEvidence();
        const working = self.working orelse return error.WorkingOwnerRequired;
        const current = self.current orelse return error.InvalidTrackedRun;
        const selected = current.physicalIdentity();
        try self.metadata.validate(selected, self.options.receipt_cap);
        const base_scratch = @sizeOf(RecoveryTable) + @sizeOf(CustodyTable) + @sizeOf(disk.PinBudget) + @sizeOf(RecoveryBuffers);
        try working.reserve(working.context, base_scratch);
        defer working.release(working.context, base_scratch);
        const discovered = try working.allocator.create(RecoveryTable);
        defer working.allocator.destroy(discovered);
        const table = try working.allocator.create(CustodyTable);
        defer working.allocator.destroy(table);
        const private_pins = try working.allocator.create(disk.PinBudget);
        defer working.allocator.destroy(private_pins);
        private_pins.* = .{};
        const buffers = try working.allocator.create(RecoveryBuffers);
        defer working.allocator.destroy(buffers);
        try self.reserveIo(16 * pages.page_size, 0);
        var inventory = self.dir.iterate();
        var entries: usize = 0;
        var count: usize = 0;
        var selected_index: ?usize = null;
        while (try inventory.next(self.io)) |entry| {
            entries += 1;
            if (entries > 18) return error.RootCapacity;
            if (std.mem.eql(u8, entry.name, "CURRENT") or std.mem.eql(u8, entry.name, "owner.lock")) continue;
            if (count == discovered.len or entry.name.len > 96 or !std.mem.startsWith(u8, entry.name, "run-")) return error.UnrecognizedNativeEntry;
            const split = std.mem.indexOfScalarPos(u8, entry.name, 4, '-') orelse return error.UnrecognizedNativeEntry;
            if (entry.name.len - split - 1 != 64) return error.UnrecognizedNativeEntry;
            var digest: [32]u8 = undefined;
            _ = std.fmt.hexToBytes(&digest, entry.name[split + 1 ..]) catch return error.UnrecognizedNativeEntry;
            const file = try self.dir.openFile(self.io, entry.name, .{ .follow_symlinks = false });
            defer file.close(self.io);
            const stat = try file.stat(self.io);
            if (stat.kind != .file or stat.nlink != 1) return error.InvalidRun;
            var header: [pages.page_size]u8 = undefined;
            try self.provider.read(self.io, header.len);
            if (try file.readPositionalAll(self.io, &header, 0) != header.len) return error.InvalidRun;
            const descriptor = try disk.decodePhysicalHeader(&header, digest, self.options.limits);
            const root = descriptor.root;
            if (root.branch_id != 1 or root.sequence > 15 or root.head != root.sequence or
                root.generation != try std.math.add(u64, root.sequence, 1) or root.receipt_epoch != 1 or
                root.receipt_floor != 1 or root.receipt_sequence_floor != 1 or root.sequence > selected.sequence or
                !std.mem.eql(u8, &root.store_id, &selected.store_id) or !std.mem.eql(u8, &root.incarnation, &selected.incarnation)) return error.InvalidTrackedRun;
            var canonical: [96]u8 = undefined;
            if (!std.mem.eql(u8, entry.name, try runName(root, &canonical)) or stat.size != descriptor.file_bytes) return error.InvalidRun;
            for (discovered[0..count]) |prior| if (prior.run.descriptor.root.generation == root.generation) return error.InvalidTrackedRun;
            if (std.meta.eql(root, selected)) {
                if (selected_index != null or !std.meta.eql(descriptor, .{ .root = selected, .records = current.recordCount(), .file_bytes = current.fileBytes(), .limits = current.limits() })) return error.InvalidTrackedRun;
                selected_index = count;
            }
            if (!sameFile(stat, try file.stat(self.io))) return error.RunChanged;
            var run: Run = .{ .descriptor = descriptor, .name = undefined, .name_len = entry.name.len };
            @memcpy(run.name[0..entry.name.len], entry.name);
            discovered[count] = .{ .run = run, .stat = stat };
            count += 1;
        }
        // Directory discovery cannot erase already registered owner custody.
        if (self.run_count == 0 or self.run_count > self.runs.len) return error.InvalidTrackedRun;
        var tracked_count: usize = 0;
        for (self.runs) |maybe| if (maybe) |tracked| {
            tracked_count += 1;
            if (tracked.name_len == 0 or tracked.name_len > tracked.name.len) return error.InvalidTrackedRun;
            var canonical: [96]u8 = undefined;
            if (!std.mem.eql(u8, tracked.name[0..tracked.name_len], try runName(tracked.descriptor.root, &canonical))) return error.InvalidTrackedRun;
            var matches: usize = 0;
            for (discovered[0..count]) |item| {
                if (!std.mem.eql(u8, tracked.name[0..tracked.name_len], item.run.name[0..item.run.name_len])) continue;
                if (!std.meta.eql(tracked.descriptor, item.run.descriptor)) return error.InvalidTrackedRun;
                matches += 1;
            }
            if (matches != 1) return error.InvalidTrackedRun;
        };
        if (tracked_count != self.run_count) return error.InvalidTrackedRun;
        const chosen = selected_index orelse return error.InvalidTrackedRun;
        const auditor = @import("nm2_catalog_audit.zig");
        const codec = @import("nm2_catalog_codec.zig");
        var reads: u64 = manifest_codec.encoded_size;
        var workspace: usize = 0;
        for (discovered[0..count], 0..) |item, i| {
            const descriptor = item.run.descriptor;
            const quote = try auditor.quoteManifest(descriptor, codec.Summary{ .receipt_count = descriptor.root.sequence });
            reads = try std.math.add(u64, reads, try std.math.add(u64, try std.math.mul(u64, 2, descriptor.file_bytes), try std.math.add(u64, quote.read_bytes, try pointReadBoundManifest(descriptor))));
            if (i != chosen) reads = try std.math.add(u64, reads, try std.math.add(u64, descriptor.file_bytes, current.fileBytes()));
            workspace = @max(workspace, try std.math.add(usize, quote.workspace_bytes, quote.decode_peak_bytes));
        }
        try working.reserve(working.context, workspace);
        defer working.release(working.context, workspace);
        try self.reserveIo(reads, 0);
        // Selected first, then each old single audit view stays alive through
        // comparison. No reopened comparison view or unquoted extra hash.
        var selected_facts: auditor.Facts = undefined;
        for (0..count) |step| {
            const i = if (step == 0) chosen else if (step <= chosen) step - 1 else step;
            const item = discovered[i];
            const run = item.run;
            {
                const file = try self.dir.openFile(self.io, run.name[0..run.name_len], .{ .follow_symlinks = false });
                defer file.close(self.io);
                if (!sameFile(item.stat, try file.stat(self.io))) return error.RunChanged;
                var audit = try disk.openRun(self.allocator, self.io, self.dir, run.name[0..run.name_len], run.descriptor, self.options.limits, &self.cache, private_pins, try nextNonce(), null);
                defer audit.deinit();
                if (!sameFile(item.stat, try audit.shared.file.stat(self.io))) return error.RunChanged;
                const proven = try self.auditMain(&audit, true);
                if (!std.meta.eql(proven.metadata.context, self.metadata.context)) return error.InvalidTrackedRun;
                if (i == chosen) {
                    if (!std.meta.eql(proven.metadata, self.metadata) or !sameFile(item.stat, try current.shared.file.stat(self.io))) return error.RunChanged;
                    selected_facts = proven.evidence.facts;
                } else try self.compareRetainedProof(&audit, proven.evidence.facts, selected_facts, buffers);
                if (!sameFile(item.stat, try file.stat(self.io)) or !sameFile(item.stat, try audit.shared.file.stat(self.io))) return error.RunChanged;
            }
            if (private_pins.count.load(.acquire) != 0 or private_pins.iterators.load(.acquire) != 0) return error.InvalidTrackedRun;
            table[i] = .{ .run_index = i, .stat = item.stat, .classification = if (i == chosen) .selected else .eligible };
        }
        try self.fenceSelectedPrecharged();
        // Registration is bounded and occurs only after every proof drained.
        self.runs = @splat(null);
        self.run_count = count;
        for (discovered[0..count], 0..) |item, i| self.runs[i] = item.run;
        return self.retireClassified(table[0..count]);
    }
    fn compareRetainedProof(self: *NativeBackend, old: *const disk.NativeReadView, old_facts: @import("nm2_catalog_audit.zig").Facts, selected_facts: @import("nm2_catalog_audit.zig").Facts, buffers: *RecoveryBuffers) !void {
        var old_cursor = try old.range(.{});
        defer old_cursor.deinit();
        var selected_cursor = try self.current.?.range(.{});
        defer selected_cursor.deinit();
        var old_counts: [3]u64 = @splat(0);
        var selected_counts: [3]u64 = @splat(0);
        var selected_row = try selected_cursor.nextInto(&buffers.selected_key, &buffers.selected_value, null);
        while (try old_cursor.nextInto(&buffers.old_key, &buffers.old_value, null)) |row| {
            const index = proofNamespace(row.key) orelse continue;
            old_counts[index] += 1;
            while (selected_row) |candidate| {
                if (std.mem.order(u8, candidate.key, row.key) != .lt) break;
                if (proofNamespace(candidate.key)) |n| selected_counts[n] += 1;
                selected_row = try selected_cursor.nextInto(&buffers.selected_key, &buffers.selected_value, null);
            }
            const candidate = selected_row orelse return error.IncompatibleRetainedRun;
            if (!std.mem.eql(u8, candidate.key, row.key) or !std.mem.eql(u8, candidate.value, row.value)) return error.IncompatibleRetainedRun;
        }
        while (selected_row) |candidate| {
            if (proofNamespace(candidate.key)) |n| selected_counts[n] += 1;
            selected_row = try selected_cursor.nextInto(&buffers.selected_key, &buffers.selected_value, null);
        }
        if (!std.meta.eql(old_counts, [3]u64{ old_facts.receipt_count, old_facts.receipt_count, old_facts.history_rows }) or
            !std.meta.eql(selected_counts, [3]u64{ selected_facts.receipt_count, selected_facts.receipt_count, selected_facts.history_rows })) return error.IncompatibleRetainedRun;
    }
    fn proofNamespace(key: []const u8) ?usize {
        if (key.len == 0) return null;
        return switch (key[0]) {
            2 => 0,
            3 => 1,
            5 => 2,
            else => null,
        };
    }

    pub fn reclaim(self: *NativeBackend) !void {
        try self.requireMutableProfile();
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        try self.usable();
        try self.reclaimLocked();
    }
    fn reclaimLocked(self: *NativeBackend) !void {
        const selected = if (self.current) |view| view.identity() else return;
        for (&self.runs) |*slot| {
            const run = slot.* orelse continue;
            if (std.meta.eql(run.descriptor.root, selected)) continue;
            try self.pins.closeRootAdmission(self.io, run.descriptor.root);
            if (try self.pins.isPinned(self.io, run.descriptor.root)) continue;
            try self.cache.invalidateRoot(self.io, .{ .store = run.descriptor.root.store_id, .incarnation = run.descriptor.root.incarnation, .generation = run.descriptor.root.generation, .digest = run.descriptor.root.digest, .page = 0 });
            const named = try self.dir.openFile(self.io, run.name[0..run.name_len], .{ .follow_symlinks = false });
            const named_stat = named.stat(self.io) catch |err| {
                named.close(self.io);
                return err;
            };
            named.close(self.io);
            if (named_stat.kind != .file or named_stat.nlink != 1 or named_stat.size != run.descriptor.file_bytes) return error.RunChanged;
            if (run.audited_stat) |audited| if (!sameFile(audited, named_stat)) return error.RunChanged;
            self.dir.deleteFile(self.io, run.name[0..run.name_len]) catch {
                self.poison();
                return error.ReclamationUnknown;
            };
            syncDirectory(self.dir, self.io) catch {
                self.poison();
                return error.ReclamationUnknown;
            };
            try self.pins.releaseRetiredSlot(self.io, run.descriptor.root);
            slot.* = null;
            self.run_count -= 1;
        }
        // Compact fixed catalog, never allocate or mirror record data.
        var destination: usize = 0;
        for (0..self.runs.len) |i| if (self.runs[i]) |run| {
            self.runs[destination] = run;
            if (destination != i) self.runs[i] = null;
            destination += 1;
        };
    }
    pub fn close(self: *NativeBackend) !void {
        try self.gate.lock(self.io);
        errdefer self.gate.unlock(self.io);
        self.closing = true;
        self.main_audit = null;
        for (self.runs) |slot| if (slot) |run| try self.pins.closeRootAdmission(self.io, run.descriptor.root);
        if (self.pins.count.load(.acquire) != 1) {
            return error.CloseBusy;
        }
        if (self.current) |*view| view.deinit();
        self.current = null;
        const allocator = self.allocator;
        const io = self.io;
        self.gate.unlock(io);
        self.cache.deinit();
        self.owner_lock.close(io);
        self.dir.close(io);
        allocator.destroy(self);
    }
};

fn stageCopy(buffer: []u8, used: *usize, bytes: []const u8) ![]const u8 {
    const end = try std.math.add(usize, used.*, bytes.len);
    if (end > buffer.len) return error.StagingCapacity;
    const target = buffer[used.*..end];
    @memcpy(target, bytes);
    used.* = end;
    return target;
}
fn mutationLess(_: void, lhs: disk.Mutation, rhs: disk.Mutation) bool {
    return std.mem.order(u8, lhs.key, rhs.key) == .lt;
}
fn retainReceipt(context: *const anyopaque, entry: disk.Entry) !bool {
    if (entry.key[0] == 5) {
        if (entry.value.len < history.frame_size) return error.InvalidHistory;
        const floor: *const u64 = @ptrCast(@alignCast(context));
        return std.mem.readInt(u64, entry.value[16..24], .little) >= floor.*;
    }
    if (entry.key[0] != 2 and entry.key[0] != 3) return true;
    const floor: *const u64 = @ptrCast(@alignCast(context));
    return (try ledger.decode(entry.value)).receipt_epoch >= floor.*;
}
fn pointReadBoundManifest(descriptor: disk.Manifest) !u64 {
    var remaining = descriptor.records;
    var levels: u64 = 1;
    while (remaining != 0) : (remaining >>= 1) levels += 1;
    return std.math.mul(u64, try std.math.add(u64, levels, try descriptor.limits.slotPages()), 4096);
}
fn pointReadBound(view: disk.NativeReadView) !u64 {
    var count = view.recordCount();
    var levels: u64 = 1;
    while (count != 0) : (count >>= 1) levels += 1;
    return std.math.mul(u64, levels + try view.limits().slotPages(), pages.page_size);
}

fn branchLess(_: void, lhs: Branch, rhs: Branch) bool {
    return lhs.id < rhs.id;
}
fn branchBound(branch: u64) [9]u8 {
    var key: [9]u8 = undefined;
    key[0] = 1;
    std.mem.writeInt(u64, key[1..9], branch, .big);
    return key;
}
fn forkCopy(entry: ?disk.Entry, source: u64, target: u64, key: *[256]u8) !?disk.Entry {
    const row = entry orelse return null;
    if (row.key.len <= 9 or row.key[0] != 1 or std.mem.readInt(u64, row.key[1..9], .big) != source) return error.InvalidNamespace;
    std.mem.writeInt(u64, key[1..9], target, .big);
    return .{ .key = key[0..row.key.len], .value = row.value };
}
/// Both cursors and all bytes are bounded independently. Copying branch rows is
/// a counted streaming O(N) operation, with no inherited RAM map or key list.
fn rewriteFork(writer: *disk.Writer, source: *const disk.NativeReadView, all: *disk.NativeIterator, copied: *disk.NativeIterator, changes: []const disk.Mutation, parent: u64, target: u64) !void {
    if (changes.len > 11 or parent == 0 or target == 0 or parent == target) return error.InvalidFork;
    errdefer writer.failed = true;
    if (!std.meta.eql(all.view.identity(), source.identity()) or !std.meta.eql(copied.view.identity(), source.identity())) return error.StaleRoot;
    var all_key: [256]u8 = undefined;
    var all_value: [8192]u8 = undefined;
    var copy_key: [256]u8 = undefined;
    var copy_value: [8192]u8 = undefined;
    var old = try all.nextInto(&all_key, &all_value, null);
    var copy = try forkCopy(try copied.nextInto(&copy_key, &copy_value, null), parent, target, &copy_key);
    var next_change: usize = 0;
    while (old != null or copy != null or next_change < changes.len) {
        const change: ?disk.Mutation = if (next_change < changes.len) changes[next_change] else null;
        var chosen: enum { old, copy, change } = if (old != null) .old else if (copy != null) .copy else .change;
        var smallest: []const u8 = if (old) |row| row.key else if (copy) |row| row.key else change.?.key;
        if (copy) |row| {
            const order = std.mem.order(u8, row.key, smallest);
            if (chosen == .old and order == .eq) return error.InvalidNamespace;
            if (order == .lt) {
                chosen = .copy;
                smallest = row.key;
            }
        }
        if (change) |effect| {
            const order = std.mem.order(u8, effect.key, smallest);
            if (order == .lt or order == .eq) {
                if (order == .eq and chosen == .copy) return error.InvalidNamespace;
                if (effect.value) |value| try writer.append(.{ .key = effect.key, .value = value });
                next_change += 1;
                if (order == .eq and chosen == .old) old = try all.nextInto(&all_key, &all_value, null);
                continue;
            }
        }
        switch (chosen) {
            .old => {
                try writer.append(old.?);
                old = try all.nextInto(&all_key, &all_value, null);
            },
            .copy => {
                try writer.append(copy.?);
                copy = try forkCopy(try copied.nextInto(&copy_key, &copy_value, null), parent, target, &copy_key);
            },
            .change => unreachable,
        }
    }
}

fn sameFile(a: Io.File.Stat, b: Io.File.Stat) bool {
    return a.kind == b.kind and a.nlink == b.nlink and a.inode == b.inode and a.size == b.size and
        a.mtime.nanoseconds == b.mtime.nanoseconds and a.ctime.nanoseconds == b.ctime.nanoseconds;
}
fn exportLeafValid(name: []const u8) bool {
    return name.len != 0 and !std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..") and
        std.mem.indexOfScalar(u8, name, '/') == null and std.mem.indexOfScalar(u8, name, 0) == null;
}
const ExportScratch = struct {
    io: Io,
    parent: Io.Dir,
    name: []const u8,
    dest: Io.Dir = undefined,
    dest_open: bool = false,
    dest_armed: bool = false,
    dest_inode: Io.File.INode = 0,
    stage_armed: bool = false,
    stage_inode: Io.File.INode = 0,
    current_armed: bool = false,
    current_inode: Io.File.INode = 0,
    fn close(self: *ExportScratch) void {
        if (self.dest_open) self.dest.close(self.io);
        self.dest_open = false;
    }
    fn deleteNamed(self: *ExportScratch, temp_name: []const u8, inode: Io.File.INode) !void {
        if (!self.dest_open or inode == 0) return error.PublicationUnknown;
        const file = self.dest.openFile(self.io, temp_name, .{ .follow_symlinks = false }) catch |err| {
            if (err == error.FileNotFound) return;
            return error.PublicationUnknown;
        };
        defer file.close(self.io);
        const stat = file.stat(self.io) catch return error.PublicationUnknown;
        if (stat.kind != .file or stat.nlink != 1 or stat.inode != inode) return error.PublicationUnknown;
        self.dest.deleteFile(self.io, temp_name) catch return error.PublicationUnknown;
    }
    fn deleteDirIfEmpty(self: *ExportScratch) !void {
        if (!self.dest_armed or !self.dest_open) return;
        const stat = blk: {
            const dot = self.dest.openFile(self.io, ".", .{ .allow_directory = true }) catch return error.PublicationUnknown;
            defer dot.close(self.io);
            break :blk dot.stat(self.io) catch return error.PublicationUnknown;
        };
        if (stat.kind != .directory or stat.inode != self.dest_inode or stat.inode == 0) return error.PublicationUnknown;
        var it = self.dest.iterate();
        const entry = it.next(self.io) catch return error.PublicationUnknown;
        if (entry != null) return;
        self.dest.close(self.io);
        self.dest_open = false;
        self.parent.deleteDir(self.io, self.name) catch return error.PublicationUnknown;
        self.dest_armed = false;
    }
    /// current_only removes current-export. The full unwind also removes stage-export-run
    /// and an empty directory this call created. A mismatch stops without another delete.
    fn unwind(self: *ExportScratch, current_only: bool) !void {
        if (self.current_armed) try self.deleteNamed("current-export", self.current_inode);
        if (!current_only and self.stage_armed) try self.deleteNamed("stage-export-run", self.stage_inode);
        if (!current_only) try self.deleteDirIfEmpty();
    }
};
