//! Authenticated service-side lowering for v1 ordinary documents.
//! The caller has already authenticated the principal; this module rejects
//! protected branches/namespaces and submits exactly one engine batch per write.
//! Callers serialize mutations across lookup/lowering/commit for same-ID retries.

const std = @import("std");
const Database = @import("../engine/database.zig").Database;
const state = @import("../engine/state.zig");
const product = @import("../product/contracts.zig");
const document = @import("../model/document.zig");
const schema = @import("../model/schema.zig");
const index = @import("../model/index.zig");
const secondary = index.secondary;
const relations = @import("../graph/relations.zig");
const query = @import("../query/plan.zig");
const wire = @import("../product/wire.zig");
const read = @import("../engine/read_view.zig");
const native = @import("../storage/paged_store.zig");

pub const Error = error{ ForbiddenBranch, RevisionConflict, NotFound, DocumentIdentityMismatch };
pub const Write = struct {
    request_id: state.RequestId,
    /// Caller-authenticated canonical operation identity; binds retries before lowering.
    logical_request_hash: ?state.Hash = null,
    branch_id: u64,
    expected_head: u64,
    expected_revision: ?u64 = null,
    collection: []const u8,
    id: []const u8,
    schema: schema.Definition,
    owner_id: []const u8,
    scope_id: []const u8,
    body_json: []const u8,
};
pub const Result = struct { receipt: state.Receipt, replayed: bool };
pub const Namespace = struct { incarnation: [16]u8, receipt_epoch: u64 };

pub fn create(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, write: Write) !Result {
    return commit(allocator, database, namespace, write, .create, null);
}
pub fn replace(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, write: Write) !Result {
    return commit(allocator, database, namespace, write, .replace, null);
}
pub fn upsert(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, write: Write) !Result {
    return commit(allocator, database, namespace, write, .upsert, null);
}
pub fn delete(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, write: Write) !Result {
    return commit(allocator, database, namespace, write, .delete, null);
}

/// Applies an RFC 7396 object patch to the body, then removes named body fields.
pub fn mergePatch(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, write: Write, set_json: []const u8, unset: []const []const u8) !Result {
    return commit(allocator, database, namespace, write, .patch, .{ .set_json = set_json, .unset = unset, .rfc7396 = true });
}

pub fn get(allocator: std.mem.Allocator, database: *Database, branch_id: u64, collection: []const u8, id: []const u8) !?[]u8 {
    try dataBranch(branch_id);
    const key = try document.key(allocator, collection, id);
    defer allocator.free(key);
    const context = (try database.status()).context;
    var snapshot = try database.snapshot(branch_id, context);
    defer snapshot.deinit();
    if (snapshot.get(key)) |stored| {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const decoded = try document.decode(arena.allocator(), stored);
        if (!document.matchesAddress(decoded.header, collection, id)) return error.DocumentIdentityMismatch;
        if (decoded.header.deleted) return null;
        return @as(?[]u8, try allocator.dupe(u8, stored));
    }
    return null;
}

pub fn list(allocator: std.mem.Allocator, database: *Database, branch_id: u64, collection: []const u8, output: *std.array_list.Managed([]u8)) !void {
    try dataBranch(branch_id);
    const original_len = output.items.len;
    errdefer {
        for (output.items[original_len..]) |bytes| allocator.free(bytes);
        output.shrinkRetainingCapacity(original_len);
    }
    try document.validateAddress(collection, "list");
    const context = (try database.status()).context;
    var snapshot = try database.snapshot(branch_id, context);
    defer snapshot.deinit();
    var iterator = snapshot.iterator();
    defer iterator.deinit();
    while (iterator.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, document.namespace)) continue;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const decoded = document.decode(arena.allocator(), entry.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        if (std.mem.eql(u8, decoded.header.collection, collection) and !decoded.header.deleted) {
            const owned = try allocator.dupe(u8, entry.value);
            errdefer allocator.free(owned);
            try output.append(owned);
        }
    }
}

pub const Mode = enum { create, replace, upsert, delete, patch };
pub const PathEdit = union(enum) {
    set: struct { path: []const []const u8, value: std.json.Value },
    unset: []const []const u8,
};
pub const Patch = struct {
    set_json: []const u8,
    unset: []const []const u8,
    path_edits: []const PathEdit = &.{},
    /// Explicit service set/unset replaces values verbatim.
    rfc7396: bool = false,
};
pub const BatchItem = struct { write: Write, mode: Mode, patch: ?Patch = null };
/// Borrowed immutable embedding configuration; no wire authority or cached proof.
pub const MaintainedIndex = struct {
    equality_fields: []const []const u8 = &.{},
    compound_fields: []const []const u8 = &.{},
    collection: []const u8,
    generation: u64,
    audit_limits: secondary.Limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 },
    pub fn configuration(self: MaintainedIndex) secondary.Configuration {
        return .{ .equality_fields = self.equality_fields, .compound_fields = self.compound_fields };
    }
};

pub fn qualifyMaintained(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, config: MaintainedIndex) !secondary.VerifiedGeneration {
    return qualifyMaintainedObserved(allocator, snapshot, config, null);
}

pub fn qualifyMaintainedObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, config: MaintainedIndex, work: ?*secondary.AuditWork) !secondary.VerifiedGeneration {
    try document.validateAddress(config.collection, "index");
    if (config.generation == 0) return error.IndexNotReady;
    if (config.audit_limits.max_visited == 0 or config.audit_limits.max_entries == 0 or config.audit_limits.max_key_bytes == 0) return error.InvalidLimits;
    return secondary.verifyGenerationConfiguredObserved(allocator, snapshot, config.collection, config.generation, config.audit_limits, work, config.configuration()) catch |err| switch (err) {
        error.MissingDerivedEntry, error.ExtraDerivedEntry, error.InvalidDerivedEntry, error.SchemaMismatch, error.InvalidGeneration => error.IndexNotReady,
        else => err,
    };
}

pub fn lowerMaintainedBatch(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, limits: state.Limits, items: []const BatchItem, config: ?MaintainedIndex) !state.Command {
    return lowerMaintainedBatchObserved(allocator, snapshot, limits, items, config, null);
}

pub fn lowerMaintainedBatchObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, limits: state.Limits, items: []const BatchItem, config: ?MaintainedIndex, work: ?*secondary.AuditWork) !state.Command {
    var path_mode = false;
    for (items) |item| if (item.patch) |patch| {
        if (patch.path_edits.len != 0) {
            path_mode = true;
            const selected = config orelse return error.IndexNotReady;
            if (!std.mem.eql(u8, selected.collection, item.write.collection)) return error.IndexNotReady;
        }
    };
    if (config) |selected| {
        var participates = false;
        for (items) |item| if (std.mem.eql(u8, item.write.collection, selected.collection)) {
            participates = true;
            break;
        };
        if (participates) {
            for (items) |item| if (!std.mem.eql(u8, item.write.collection, selected.collection)) return error.MixedIndexCollection;
            var qualified = try qualifyMaintainedObserved(allocator, snapshot, selected, work);
            defer qualified.deinit();
            return lowerBatchConfiguredObserved(allocator, snapshot, limits, items, selected.generation, work, selected.configuration()) catch |err|
                return if (path_mode and err == error.DocumentPathTypeMismatch) error.IndexNotReady else err;
        }
    }
    return lowerBatchObserved(allocator, snapshot, limits, items, null, work);
}

/// Fired only after the canonical maintained lowerer validates every item in
/// its selected collection. The Application owns its synchronous context.
pub const MaintainedBindingHook = struct {
    context: *anyopaque,
    run: *const fn (*anyopaque, state.Hash, u64, u64) void,
};
pub const BatchOptions = struct {
    maintained_binding: ?MaintainedBindingHook = null,
    maintenance_work: ?*secondary.AuditWork = null,
    publication_observer: ?@import("../engine/database.zig").PublicationObserver = null,
    /// Explicit owner-selected namespace; public callers admit it before lowering.
    incarnation: [16]u8,
    receipt_epoch: u64,
    logical_request_hash: ?state.Hash = null,
    /// Opt-in derived generation. It never certifies completeness or changes
    /// the default Application route.
    index_generation: ?u64 = null,
    maintained_index: ?MaintainedIndex = null,
    /// Optional caller-owned proof established by authenticated receipt absence
    /// while holding admission. Never grants authority or sets a false proof true.
    rejection_proven: ?*bool = null,
    before_append_hook: ?@import("../engine/database.zig").BeforeAppendHook = null,
};

/// Existing callers retain command-derived idempotency. Service callers should
/// provide a canonical identity with batchWithOptions, after authorization.
pub fn batch(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, request_id: state.RequestId, items: []const BatchItem) !Result {
    return batchWithOptions(allocator, database, request_id, items, .{ .incarnation = namespace.incarnation, .receipt_epoch = namespace.receipt_epoch });
}

/// One durable batch, validated in input order against an owned snapshot overlay.
/// No overlay root or partially lowered mutation escapes failure cleanup.
pub fn batchWithOptions(allocator: std.mem.Allocator, database: *Database, request_id: state.RequestId, items: []const BatchItem, options: BatchOptions) !Result {
    if (items.len == 0) return error.NotFound;
    const branch_id = items[0].write.branch_id;
    try dataBranch(branch_id);
    const proven_on_entry = if (options.rejection_proven) |proof| proof.* else false;
    if (options.rejection_proven) |proof| proof.* = false;
    const current = try database.status();
    const context = current.context;
    const incarnation = options.incarnation;
    const receipt_epoch = options.receipt_epoch;
    // Namespace/retired/future admission occurs before body/schema lowering.
    const historical = try database.receipt(incarnation, receipt_epoch, request_id, context);
    if (receipt_epoch < current.receipt_epoch and historical == null) return error.SealedEpoch;
    if (options.logical_request_hash) |logical| {
        if (historical) |receipt| {
            if (receipt.branch_id != branch_id) return error.IdempotencyConflict;
            const prior = receipt.logical_request_hash orelse return error.IdempotencyConflict;
            if (!std.mem.eql(u8, &prior, &logical)) return error.IdempotencyConflict;
            return .{ .receipt = receipt, .replayed = true };
        }
    }
    if (options.rejection_proven) |proof| proof.* = proven_on_entry and historical == null;
    if (items.len > database.options.state.max_mutations) return error.MutationLimit;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var snapshot = try database.snapshot(branch_id, context);
    defer snapshot.deinit();
    if (options.index_generation != null and options.maintained_index != null) return error.InvalidRequest;
    const command = if (options.index_generation == null)
        try lowerMaintainedBatchObserved(arena.allocator(), &snapshot, database.options.state, items, options.maintained_index, options.maintenance_work)
    else
        try lowerBatch(arena.allocator(), &snapshot, database.options.state, items, options.index_generation);
    if (options.maintained_index) |selected| {
        var all_selected = items.len != 0;
        for (items) |item| if (!std.mem.eql(u8, item.write.collection, selected.collection)) {
            all_selected = false;
            break;
        };
        if (all_selected) if (options.maintained_binding) |hook|
            hook.run(hook.context, state.Engine.hashCommand(command), snapshot.root_nonce, snapshot.branch_id);
    }
    if (options.rejection_proven) |proof| proof.* = false;
    const committed = try database.transactObserved(incarnation, .{ .context = context, .receipt_epoch = receipt_epoch, .request_id = request_id, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = options.logical_request_hash, .command = command }, options.before_append_hook, options.publication_observer);
    return .{ .receipt = committed.receipt, .replayed = committed.replayed };
}

/// Pure ordered lowering against the caller's exact immutable root. All returned
/// mutation slices and bytes belong to `allocator`, which must outlive hashing
/// and the synchronous transaction/group freeze. No database operation occurs.
pub fn lowerBatch(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, limits: state.Limits, items: []const BatchItem, index_generation: ?u64) !state.Command {
    return lowerBatchObserved(allocator, snapshot, limits, items, index_generation, null);
}

fn lowerBatchObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, limits: state.Limits, items: []const BatchItem, index_generation: ?u64, work: ?*secondary.AuditWork) !state.Command {
    return lowerBatchConfiguredObserved(allocator, snapshot, limits, items, index_generation, work, .{});
}
fn lowerBatchConfiguredObserved(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, limits: state.Limits, items: []const BatchItem, index_generation: ?u64, work: ?*secondary.AuditWork, configuration: secondary.Configuration) !state.Command {
    const fields = configuration.equality_fields;
    const compound = configuration.compound_fields;
    if (items.len == 0) return error.NotFound;
    const branch_id = items[0].write.branch_id;
    const expected_head = items[0].write.expected_head;
    try dataBranch(branch_id);
    if (snapshot.branch_id != branch_id) return error.InvalidBranch;
    if (items.len > limits.max_mutations) return error.MutationLimit;
    if (index_generation) |generation| {
        if (generation == 0) return error.InvalidGeneration;
        for (items) |item| {
            if (!std.mem.eql(u8, item.write.collection, items[0].write.collection)) return error.MixedIndexCollection;
            _ = try index.requireStoredSchema(allocator, snapshot, item.write.collection, item.write.schema);
        }
    }
    var overlay = snapshot.clone();
    defer overlay.deinit();
    // A verified view is local to this pinned root and this homogeneous batch.
    // Unsupported/oversized domains retain the original bounded oracle.
    var verified: ?secondary.View = null;
    defer if (verified) |*view| view.deinit();
    if (sameUniqueDomain(items) and (items.len > 1 or index_generation != null)) {
        if (index_generation != null) {
            verified = try secondary.View.initObserved(allocator, snapshot, items[0].write.schema, items[0].write.collection, .{}, work);
        } else verified = secondary.View.initObserved(allocator, snapshot, items[0].write.schema, items[0].write.collection, .{}, work) catch |err| switch (err) {
            error.LimitExceeded, error.ViewScratchLimit, error.UnsupportedScalar, error.TypeMismatch, error.InvalidDocumentRecord, error.UniqueViolation => null,
            else => return err,
        };
    }
    var all = std.array_list.Managed(state.Mutation).init(allocator);
    for (items, 0..) |item, item_index| {
        if (item.write.branch_id != branch_id or item.write.expected_head != expected_head) return error.RevisionConflict;
        const mutation = try lowerMutation(allocator, &overlay, item.write, item.mode, item.patch, if (verified) |*view| view else null);
        const entry = switch (mutation) {
            .create, .put => |entry| entry,
            else => unreachable,
        };
        if (index_generation) |generation| {
            const previous = if (overlay.get(entry.key)) |bytes| try document.decode(allocator, bytes) else null;
            const next = try document.decode(allocator, entry.value);
            if (previous) |old| {
                if (!std.mem.eql(u8, old.header.schema_id, item.write.schema.id) or old.header.schema_version == 0 or old.header.schema_version > item.write.schema.version) return error.SchemaMismatch;
                if (!old.header.deleted) try schema.validate(item.write.schema, old.body);
            }
            for (0..3) |mode| {
                if ((mode == 1 and fields.len == 0) or (mode == 2 and compound.len == 0)) continue;
                var unused: [0]u8 = .{};
                const delta = if (mode == 0) try secondary.planGenerationDelta(allocator, &overlay, item.write.schema, generation, item.write.collection, item.write.id, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body, limits.max_key_bytes) else if (mode == 1) try secondary.planEqualityDeltaSource(allocator, .{ .ram = &overlay }, item.write.schema, generation, item.write.collection, item.write.id, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body, limits.max_key_bytes, &unused, null, fields) else try secondary.planCompoundDeltaSource(allocator, .{ .ram = &overlay }, item.write.schema, generation, item.write.collection, item.write.id, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body, limits.max_key_bytes, &unused, null, compound);
                for (delta.mutations) |derived| {
                    try all.append(derived);
                    if (all.items.len > limits.max_mutations) return error.MutationLimit;
                    const updated = switch (derived) {
                        .create => |created| try overlay.data.put(created.key, created.value),
                        .delete => |key| try overlay.data.remove(key),
                        .put => unreachable,
                    };
                    overlay.data.deinit();
                    overlay.data = updated;
                }
            }
        }
        try all.append(mutation);
        if (all.items.len > limits.max_mutations) return error.MutationLimit;
        var drop_view = false;
        if (verified) |*view| {
            const previous = if (overlay.get(entry.key)) |bytes| try document.decode(allocator, bytes) else null;
            const next = try document.decode(allocator, entry.value);
            view.apply(entry.key, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body) catch |err| switch (err) {
                error.LimitExceeded => if (index_generation == null) {
                    drop_view = true;
                } else return err,
                else => return err,
            };
        }
        if (drop_view) {
            verified.?.deinit();
            verified = null;
        }
        if (item_index + 1 < items.len) {
            const updated = try overlay.data.put(entry.key, entry.value);
            overlay.data.deinit();
            overlay.data = updated;
        }
    }
    return .{ .batch = .{ .branch_id = branch_id, .expected_head = expected_head, .mutations = all.items } };
}

/// Native ordered lowering uses the same mutation/schema/unique decisions.
/// Caller owns the exact pinned root and shared allocator through submission;
/// submit its physicalIdentity as the mandatory before-root precondition.
pub fn lowerNativeBatchObserved(allocator: std.mem.Allocator, view: *const native.NativeReadView, limits: state.Limits, items: []const BatchItem, config: ?MaintainedIndex, work: ?*secondary.AuditWork, physical: ?*read.Work, reservation: read.BufferReservation) !state.Command {
    if (items.len == 0) return error.NotFound;
    const base: read.Source = .{ .disk = view };
    try base.validateBuffers();
    const branch = view.identity().branch_id;
    const head = view.identity().head;
    try dataBranch(branch);
    const cap = @min(limits.max_mutations, read.Overlay.capacity);
    if (items.len > cap) return error.MutationLimit;
    const collection = items[0].write.collection;
    for (items) |item| {
        if (item.write.branch_id != branch or item.write.expected_head != head) return error.RevisionConflict;
        if (!std.mem.eql(u8, item.write.collection, collection)) return error.MixedIndexCollection;
    }
    try reservation.reserve(reservation.context, read.value_capacity + @sizeOf(read.Overlay));
    defer reservation.release(reservation.context, read.value_capacity + @sizeOf(read.Overlay));
    var point: [read.value_capacity]u8 = undefined;
    for (items) |item| _ = try index.requireStoredSchemaSource(allocator, base, collection, item.write.schema, &point, physical);
    var generation: ?u64 = null;
    var equality_fields: []const []const u8 = &.{};
    var compound_fields: []const []const u8 = &.{};
    if (config) |selected| {
        if (!std.mem.eql(u8, selected.collection, collection)) return error.MixedIndexCollection;
        if (!std.meta.eql(selected.audit_limits, secondary.native_admission_limits)) return error.IndexProfileMismatch;
        var proof = try secondary.verifyNativeGenerationConfiguredBudgetedObserved(allocator, view, collection, selected.generation, 0, work, physical, reservation, selected.configuration());
        defer proof.deinit();
        generation = selected.generation;
        equality_fields = selected.equality_fields;
        compound_fields = selected.compound_fields;
    }
    var uniqueness = try secondary.View.initSourceObserved(allocator, base, items[0].write.schema, collection, secondary.native_admission_limits, work, physical, reservation);
    defer uniqueness.deinit();
    var overlay = try read.Overlay.init(base);
    var all = std.array_list.Managed(state.Mutation).init(allocator);
    errdefer all.deinit();
    for (items) |item| {
        const source = overlay.source();
        const mutation = try lowerMutationSource(allocator, source, item.write, item.mode, item.patch, &uniqueness, &point, physical, reservation);
        const entry = switch (mutation) {
            .create, .put => |value| value,
            else => unreachable,
        };
        const prior = try source.getInto(entry.key, &point, physical);
        const previous = if (prior) |row| try document.decode(allocator, row.value) else null;
        const next = try document.decode(allocator, entry.value);
        if (generation) |selected| {
            if (previous) |old| {
                if (!std.mem.eql(u8, old.header.schema_id, item.write.schema.id) or old.header.schema_version == 0 or old.header.schema_version > item.write.schema.version) return error.SchemaMismatch;
                if (!old.header.deleted) try schema.validate(item.write.schema, old.body);
            }
            for (0..3) |mode| {
                if ((mode == 1 and equality_fields.len == 0) or (mode == 2 and compound_fields.len == 0)) continue;
                const delta = if (mode == 0) try secondary.planGenerationDeltaSource(allocator, source, item.write.schema, selected, collection, item.write.id, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body, @min(limits.max_key_bytes, 247), &point, physical) else if (mode == 1) try secondary.planEqualityDeltaSource(allocator, source, item.write.schema, selected, collection, item.write.id, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body, @min(limits.max_key_bytes, 247), &point, physical, equality_fields) else try secondary.planCompoundDeltaSource(allocator, source, item.write.schema, selected, collection, item.write.id, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body, @min(limits.max_key_bytes, 247), &point, physical, compound_fields);
                for (delta.mutations) |derived| {
                    if (all.items.len == cap) return error.MutationLimit;
                    try all.append(derived);
                    switch (derived) {
                        .create => |value| try overlay.put(value.key, value.value, physical),
                        .delete => |key| try overlay.put(key, null, physical),
                        .put => unreachable,
                    }
                }
            }
        }
        if (all.items.len == cap) return error.MutationLimit;
        try all.append(mutation);
        try uniqueness.apply(entry.key, if (previous) |old| if (old.header.deleted) null else old.body else null, if (next.header.deleted) null else next.body);
        try overlay.put(entry.key, entry.value, physical);
    }
    return .{ .batch = .{ .branch_id = branch, .expected_head = head, .mutations = try all.toOwnedSlice() } };
}

fn commit(allocator: std.mem.Allocator, database: *Database, namespace: Namespace, write: Write, mode: Mode, patch: ?Patch) !Result {
    return batchWithOptions(allocator, database, write.request_id, &.{.{ .write = write, .mode = mode, .patch = patch }}, .{ .logical_request_hash = write.logical_request_hash, .incarnation = namespace.incarnation, .receipt_epoch = namespace.receipt_epoch });
}

/// Allocations belong to the caller's scoped lowering arena.
fn lowerMutation(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, write: Write, mode: Mode, patch: ?Patch, verified: ?*secondary.View) !state.Mutation {
    var unused: [0]u8 = .{};
    return lowerMutationSource(allocator, .{ .ram = snapshot }, write, mode, patch, verified, &unused, null, null);
}

fn lowerMutationSource(allocator: std.mem.Allocator, source: read.Source, write: Write, mode: Mode, patch: ?Patch, verified: ?*secondary.View, point_buffer: []u8, physical: ?*read.Work, reservation: ?read.BufferReservation) !state.Mutation {
    try dataBranch(write.branch_id);
    try schema.requireWritable(write.schema);
    if (mode != .patch and patch != null and patch.?.path_edits.len != 0) return error.InvalidPatch;
    if (mode == .replace and write.expected_revision == null) return error.MissingExpectedRevision;
    if (mode == .patch and patch != null and patch.?.path_edits.len != 0 and write.expected_revision == null) return error.MissingExpectedRevision;
    const key = try document.key(allocator, write.collection, write.id);
    const existing_entry = try source.getInto(key, point_buffer, physical);
    const existing_bytes = if (existing_entry) |entry| entry.value else null;
    if (existing_bytes) |bytes| try source.checkJson(allocator, bytes);
    var old: ?document.Decoded = if (existing_bytes) |bytes| try document.decode(allocator, bytes) else null;
    if (old) |record| {
        if (!document.matchesAddress(record.header, write.collection, write.id)) return error.DocumentIdentityMismatch;
    }
    const live = if (old) |record| !record.header.deleted else false;
    if (mode == .create and live) return error.RevisionConflict;
    if ((mode == .replace or mode == .delete or mode == .patch) and !live) return error.NotFound;
    if (write.expected_revision) |revision| {
        if (old == null or old.?.header.revision != revision) return error.RevisionConflict;
    }
    if (mode == .delete) try relations.canDeleteEndpointSource(source, key, physical, reservation, if (source.isNative()) 2048 else null);
    const revision = if (old) |record| std.math.add(u64, record.header.revision, 1) catch return error.RevisionOverflow else 1;
    if (mode != .delete and mode != .patch) try source.checkJson(allocator, write.body_json);
    if (mode == .patch) if (patch) |edits| {
        try source.checkJson(allocator, edits.set_json);
        for (edits.path_edits) |edit| switch (edit) {
            .set => |set| try source.checkValue(set.value, 15),
            .unset => {},
        };
    };
    const body = switch (mode) {
        .delete => old.?.body,
        .patch => try patchedBody(allocator, old.?.body, patch orelse return error.InvalidPatch, &write.schema),
        else => try document.parseBody(allocator, write.body_json),
    };
    try source.checkValue(body, 15); // One container belongs to the stored envelope.
    if (mode != .delete) {
        try schema.validate(write.schema, body);
        if (verified) |view| {
            try view.validate(key, body);
        } else switch (source) {
            .ram => |snapshot| try index.validateUnique(allocator, snapshot, write.schema, write.collection, write.id, body),
            else => return error.UnqualifiedNativeWrite,
        }
    }
    const encoded = if (old) |*record| blk: {
        try record.value.object.put(allocator, "body", body);
        const revision_text = try std.fmt.allocPrint(allocator, "{d}", .{revision});
        try record.value.object.put(allocator, "revision", .{ .number_string = revision_text });
        try record.value.object.put(allocator, "deleted", .{ .bool = mode == .delete });
        if (mode != .delete) {
            try record.value.object.put(allocator, "schema_id", .{ .string = write.schema.id });
            const version_text = try std.fmt.allocPrint(allocator, "{d}", .{write.schema.version});
            try record.value.object.put(allocator, "schema_version", .{ .number_string = version_text });
        }
        const bytes = try std.json.Stringify.valueAlloc(allocator, record.value, .{});
        if (bytes.len > document.max_document_bytes) return error.DocumentTooLarge;
        break :blk bytes;
    } else try document.encode(allocator, .{ .id = write.id, .collection = write.collection, .schema_id = write.schema.id, .schema_version = write.schema.version, .revision = revision, .owner_id = write.owner_id, .scope_id = write.scope_id }, body);
    try source.checkJson(allocator, encoded);
    return if (mode == .create and old == null) .{ .create = .{ .key = key, .value = encoded } } else .{ .put = .{ .key = key, .value = encoded } };
}

fn sameUniqueDomain(items: []const BatchItem) bool {
    const first = items[0].write;
    var unique = false;
    for (first.schema.fields) |field| if (field.unique) {
        unique = true;
        break;
    };
    if (!unique) return false;
    for (items[1..]) |item| {
        const other = item.write;
        if (!std.mem.eql(u8, first.collection, other.collection) or
            !std.mem.eql(u8, first.schema.id, other.schema.id) or
            first.schema.version != other.schema.version or
            first.schema.fields.len != other.schema.fields.len) return false;
        for (first.schema.fields, other.schema.fields) |a, b| {
            if (a.unique != b.unique or !std.mem.eql(u8, a.name, b.name)) return false;
        }
    }
    return true;
}

fn patchedBody(allocator: std.mem.Allocator, old: std.json.Value, patch: Patch, definition: *const schema.Definition) !std.json.Value {
    if (patch.path_edits.len != 0) return pathPatchedBody(allocator, old, patch, definition);
    const set = try document.parseBody(allocator, patch.set_json);
    var result = if (patch.rfc7396)
        try mergeObject(allocator, old, set.object, schema.max_value_depth)
    else explicit: {
        var result = try copyObject(allocator, old);
        for (set.object.keys(), set.object.values()) |name, value| try result.object.put(allocator, name, value);
        break :explicit result;
    };
    for (patch.unset) |name| _ = result.object.orderedRemove(name);
    return result;
}

fn mergeObject(allocator: std.mem.Allocator, target: std.json.Value, patch: std.json.ObjectMap, remaining_depth: usize) !std.json.Value {
    if (remaining_depth == 0) return error.ValidationLimitExceeded;
    var result = if (target == .object) try copyObject(allocator, target) else std.json.Value{ .object = .{} };
    for (patch.keys(), patch.values()) |name, value| {
        switch (value) {
            .null => _ = result.object.orderedRemove(name),
            .object => |child| {
                const prior = result.object.get(name) orelse .null;
                try result.object.put(allocator, name, try mergeObject(allocator, prior, child, remaining_depth - 1));
            },
            else => try result.object.put(allocator, name, value),
        }
    }
    return result;
}

fn editPath(edit: PathEdit) []const []const u8 {
    return switch (edit) {
        .set => |set| set.path,
        .unset => |path| path,
    };
}
fn copyObject(allocator: std.mem.Allocator, value: std.json.Value) !std.json.Value {
    var object: std.json.ObjectMap = .{};
    for (value.object.keys(), value.object.values()) |name, child| try object.put(allocator, name, child);
    return .{ .object = object };
}
fn pathPatchedBody(allocator: std.mem.Allocator, old: std.json.Value, patch: Patch, definition: *const schema.Definition) !std.json.Value {
    if (patch.path_edits.len > 8) return error.LimitExceeded;
    const ordinary = try document.parseBody(allocator, patch.set_json);
    if (ordinary.object.count() != 0 or patch.unset.len != 0) return error.InvalidPatch;
    if (old != .object) return error.DocumentPathTypeMismatch;
    var edit_bytes: usize = 0;
    // Reject structural ambiguity before schema terminal admission.
    for (patch.path_edits, 0..) |edit, index_in_edits| {
        const path = editPath(edit);
        if (path.len == 0) return error.InvalidPath;
        if (path.len > 8) return error.LimitExceeded;
        for (path) |segment| wire.validateIdentifier(segment) catch return error.InvalidPath;
        for (patch.path_edits[0..index_in_edits]) |previous| {
            const other = editPath(previous);
            var equal_prefix = true;
            for (path[0..@min(path.len, other.len)], other[0..@min(path.len, other.len)]) |left, right| {
                if (!std.mem.eql(u8, left, right)) {
                    equal_prefix = false;
                    break;
                }
            }
            if (equal_prefix) return error.InvalidPatch;
        }
    }
    // Preflight every old ancestor without changing any object.
    for (patch.path_edits) |edit| {
        const path = editPath(edit);
        try query.validateScalarPath(path, definition);
        for (path) |segment| edit_bytes = std.math.add(usize, edit_bytes, segment.len) catch return error.LimitExceeded;
        if (edit == .set) {
            const value = edit.set.value;
            switch (value) {
                .null, .bool, .integer => {},
                .number_string => |text| {
                    edit_bytes = std.math.add(usize, edit_bytes, text.len) catch return error.LimitExceeded;
                    if (edit_bytes > 8192) return error.LimitExceeded;
                    _ = query.integerValue(value) catch return error.InvalidPatch;
                },
                .string => |text| edit_bytes = std.math.add(usize, edit_bytes, text.len) catch return error.LimitExceeded,
                else => return error.UnsupportedPathSemantics,
            }
        }
        if (edit_bytes > 8192) return error.LimitExceeded;
        var cursor = old;
        for (path[0 .. path.len - 1]) |segment| {
            const child = cursor.object.get(segment) orelse return error.InvalidPatch;
            if (child == .null) return error.InvalidPatch;
            if (child != .object) return error.DocumentPathTypeMismatch;
            cursor = child;
        }
    }
    try schema.validate(definition.*, old);
    var result = try copyObject(allocator, old);
    for (patch.path_edits) |edit| {
        const path = editPath(edit);
        var cursor = &result;
        for (path[0 .. path.len - 1]) |segment| {
            const child = cursor.object.get(segment).?;
            try cursor.object.put(allocator, segment, try copyObject(allocator, child));
            cursor = cursor.object.getPtr(segment).?;
        }
        const terminal = path[path.len - 1];
        switch (edit) {
            .set => |set| try cursor.object.put(allocator, terminal, set.value),
            .unset => {
                _ = cursor.object.orderedRemove(terminal);
            },
        }
    }
    return result;
}

fn dataBranch(branch_id: u64) !void {
    if (!product.isDataBranch(branch_id)) return error.ForbiddenBranch;
}
