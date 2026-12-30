//! Directory-edition embedded API 1.0. Caller allocator and std.Io outlive the
//! handle and every retained snapshot, row, inventory, and pin. The handle is
//! immovable until close completes. Same-thread callback reentry is forbidden.
//! Facts follow the proven kernel stage. A name alone does not choose them.

const std = @import("std");
const database = @import("engine/database.zig");
const state = @import("engine/state.zig");
const documents = @import("commands/documents.zig");
const query_plan = @import("query/plan.zig");
const query_execute = @import("query/execute.zig");
const relations = @import("graph/relations.zig");
const backup = @import("storage/backup.zig");
const wiring = @import("service/wiring.zig");

pub const api_major: u16 = 1;
pub const api_minor: u16 = 0;
pub const diagnostic_inline_cap = 96;

pub const ControlError = error{
    UnsupportedApiVersion,
    OutOfMemory,
    OpenFailed,
};

pub const Category = enum {
    cancelled,
    budget,
    conflict,
    absent,
    invalid,
    freshness,
    capacity,
    closed,
    recovery,
    commit_unknown,
    publication_unknown,
    backup_publication_unknown,
    unknown,
};

pub const Operation = enum {
    check_version,
    open,
    close,
    drain,
    status,
    snapshot,
    snapshot_pair,
    get,
    list,
    query,
    cursor_next,
    cursor_cancel,
    cursor_deinit,
    create,
    replace,
    delete,
    create_relation,
    transact,
    transact_group,
    fork,
    drop,
    branch_info,
    branch_inventory,
    backup_create,
    commit,
    publication,
    backup_publication,
    recovery,
};

pub const Fact = enum { unproven, yes, no };

pub const Diagnostic = struct {
    static_name: ?[:0]const u8 = null,
    inline_bytes: [diagnostic_inline_cap]u8 = undefined,
    inline_len: u8 = 0,
};

pub const Failure = struct {
    category: Category,
    operation: Operation,
    diagnostic: Diagnostic = .{},
    no_effect: Fact = .unproven,
    attempt_admitted: Fact = .unproven,
};

pub fn Read(comptime T: type) type {
    return union(enum) { success: T, failure: Failure };
}

pub const Mutation = union(enum) {
    committed: state.Receipt,
    replayed: state.Receipt,
    rejected: Failure,
    unknown: Unknown,
};

pub const Unknown = struct {
    failure: Failure,
    receipt: ?state.Receipt = null,
};

pub const MemberOutcome = union(enum) {
    committed: state.Receipt,
    replayed: state.Receipt,
    rejected: Failure,
    unknown: Unknown,
};

pub const GroupResult = struct {
    batch: ?Failure = null,
    members: []MemberOutcome = &.{},
};

pub const BackupResult = union(enum) {
    published: backup.Manifest,
    rejected: Failure,
    unknown: Failure,
};

pub const ListResult = union(enum) { success: void, failure: Failure };

pub const Step = union(enum) {
    row: *const query_execute.Result,
    end: void,
    failure: Failure,
};

pub const Handle = struct {
    database: database.Database,
    service: wiring.LocalDocumentService,
    /// Commands without an explicit epoch use the namespace captured at open.
    namespace: documents.Namespace,
    admitted: std.atomic.Value(usize) = .init(0),
    admission_closed: std.atomic.Value(bool) = .init(true),
    /// 0 live, 1 closing, 2 closed. Concurrent close waits on this value only.
    close_phase: std.atomic.Value(u8) = .init(2),
};

pub const Cursor = struct {
    snapshot: state.Snapshot,
    rows: []query_execute.Result,
    index: usize = 0,
    released: bool = false,
    allocator: std.mem.Allocator,
};

pub fn checkVersion(requested_major: u16, requested_minor: u16) ControlError!void {
    if (requested_major != api_major or requested_minor > api_minor) return error.UnsupportedApiVersion;
}

pub fn open(
    slot: *Handle,
    allocator: std.mem.Allocator,
    io: std.Io,
    parent: std.Io.Dir,
    name: []const u8,
    options: database.Options,
    requested_major: u16,
    requested_minor: u16,
    diagnostic: *Diagnostic,
) ControlError!void {
    checkVersion(requested_major, requested_minor) catch {
        diagnostic.* = staticDiagnostic("UnsupportedApiVersion");
        return error.UnsupportedApiVersion;
    };
    var opened = database.Database.open(allocator, io, parent, name, options) catch |err| {
        diagnostic.* = diagnose(err);
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return error.OpenFailed;
    };
    errdefer opened.close();
    const current = opened.status() catch |err| {
        diagnostic.* = diagnose(err);
        return error.OpenFailed;
    };
    slot.* = .{
        .database = opened,
        .namespace = .{ .incarnation = current.store_id, .receipt_epoch = current.receipt_epoch },
        .service = undefined,
        .admitted = .init(0),
        .admission_closed = .init(false),
        .close_phase = .init(0),
    };
    slot.service = wiring.LocalDocumentService.init(allocator, &slot.database);
}

// Invariant: entry increment, closed load, both closed stores, and the idle load are seq_cst.
// Initial false with initial zero cycles that total order, so an entering call cannot overlap Database.close.
// Decrements and close_phase stay outside it. The caller keeps this handle alive until every concurrent call returns.
pub fn close(slot: *Handle) void {
    slot.admission_closed.store(true, .seq_cst);
    if (slot.close_phase.cmpxchgStrong(0, 1, .acq_rel, .acquire) != null) {
        while (slot.close_phase.load(.acquire) != 2) std.atomic.spinLoopHint();
        return;
    }
    waitIdle(slot);
    slot.database.close();
    slot.close_phase.store(2, .release);
}

pub fn drain(slot: *Handle) void {
    slot.admission_closed.store(true, .seq_cst);
    waitIdle(slot);
}

pub fn status(slot: *Handle, out: *Read(database.Status)) void {
    if (!begin(slot)) return closedRead(out, .status);
    defer end(slot);
    out.* = if (slot.database.status()) |value| .{ .success = value } else |err| .{ .failure = readFailure(.status, err) };
}

pub fn snapshot(slot: *Handle, branch: state.BranchId, context: state.Context, out: *Read(state.Snapshot)) void {
    if (!begin(slot)) return closedRead(out, .snapshot);
    defer end(slot);
    out.* = if (slot.database.snapshot(branch, context)) |value| .{ .success = value } else |err| .{ .failure = readFailure(.snapshot, err) };
}

pub fn snapshotPair(
    slot: *Handle,
    first: state.BranchId,
    second: state.BranchId,
    context: state.Context,
    out: *Read(database.SnapshotPair),
) void {
    if (!begin(slot)) return closedRead(out, .snapshot_pair);
    defer end(slot);
    out.* = if (slot.database.snapshotPair(first, second, context)) |value| .{ .success = value } else |err| .{ .failure = readFailure(.snapshot_pair, err) };
}

pub fn get(
    slot: *Handle,
    branch_id: state.BranchId,
    collection: []const u8,
    id: []const u8,
    out: *Read(?[]u8),
) void {
    if (!begin(slot)) return closedRead(out, .get);
    defer end(slot);
    out.* = if (slot.service.get(branch_id, collection, id)) |value| .{ .success = value } else |err| .{ .failure = readFailure(.get, err) };
}

pub fn list(
    slot: *Handle,
    branch_id: state.BranchId,
    collection: []const u8,
    output: *std.array_list.Managed([]u8),
    out: *ListResult,
) void {
    if (!begin(slot)) {
        out.* = .{ .failure = closedFailure(.list) };
        return;
    }
    defer end(slot);
    slot.service.list(branch_id, collection, output) catch |err| {
        out.* = .{ .failure = readFailure(.list, err) };
        return;
    };
    out.* = .{ .success = {} };
}

pub fn query(
    slot: *Handle,
    context: state.Context,
    plan: query_plan.Plan,
    limits: query_execute.Limits,
    out: *Read(Cursor),
) void {
    if (!begin(slot)) return closedRead(out, .query);
    defer end(slot);
    const allocator = slot.service.allocator;
    var snap = slot.database.snapshot(plan.branch_id, context) catch |err| {
        out.* = .{ .failure = readFailure(.query, err) };
        return;
    };
    var rows = query_execute.run(allocator, &snap, plan, limits) catch |err| {
        snap.deinit();
        out.* = .{ .failure = readFailure(.query, err) };
        return;
    };
    const owned = rows.toOwnedSlice() catch |err| {
        query_execute.deinitResults(allocator, &rows);
        snap.deinit();
        out.* = .{ .failure = readFailure(.query, err) };
        return;
    };
    out.* = .{ .success = .{ .snapshot = snap, .rows = owned, .allocator = allocator } };
}

pub fn cursorNext(cursor: *Cursor, out: *Step) void {
    if (cursor.released) {
        out.* = .{ .failure = .{
            .category = .unknown,
            .operation = .cursor_next,
            .diagnostic = staticDiagnostic("CursorReleased"),
            .no_effect = .yes,
            .attempt_admitted = .no,
        } };
        return;
    }
    if (cursor.index >= cursor.rows.len) {
        out.* = .{ .end = {} };
        return;
    }
    out.* = .{ .row = &cursor.rows[cursor.index] };
    cursor.index += 1;
}

pub fn cursorCancel(cursor: *Cursor) void {
    releaseCursor(cursor);
}

pub fn cursorDeinit(cursor: *Cursor) void {
    releaseCursor(cursor);
}

pub fn create(slot: *Handle, write: documents.Write, out: *Mutation) void {
    documentMutation(slot, write, .create, out);
}

pub fn replace(slot: *Handle, write: documents.Write, out: *Mutation) void {
    documentMutation(slot, write, .replace, out);
}

pub fn delete(slot: *Handle, write: documents.Write, out: *Mutation) void {
    documentMutation(slot, write, .delete, out);
}

pub fn createRelation(
    slot: *Handle,
    request_id: state.RequestId,
    branch_id: state.BranchId,
    expected_head: u64,
    edge: relations.Edge,
    out: *Mutation,
) void {
    if (!begin(slot)) return rejectClosed(out, .create_relation);
    defer end(slot);
    const committed = slot.service.createRelationResult(slot.namespace, request_id, branch_id, expected_head, edge) catch |err| {
        out.* = serviceMutation(.create_relation, err);
        return;
    };
    out.* = mutationValue(committed);
}

pub fn transact(
    slot: *Handle,
    request: state.Request,
    hook: ?database.BeforeAppendHook,
    out: *Mutation,
) void {
    if (!begin(slot)) return rejectClosed(out, .transact);
    defer end(slot);
    finishTransact(slot, request, hook, .transact, out);
}

pub fn transactGroup(
    slot: *Handle,
    members: []const database.commit_group.Member,
    hook: ?database.BeforeAppendHook,
    member_storage: []MemberOutcome,
    out: *GroupResult,
) void {
    if (!begin(slot)) {
        out.* = .{ .batch = closedFailure(.transact_group), .members = &.{} };
        return;
    }
    defer end(slot);
    if (members.len != member_storage.len) {
        out.* = .{ .batch = .{
            .category = .unknown,
            .operation = .transact_group,
            .no_effect = .yes,
            .attempt_admitted = .no,
        }, .members = &.{} };
        return;
    }
    var result = slot.database.transactGroupWithHook(slot.namespace.incarnation, members, hook) catch |err| {
        out.* = .{ .batch = groupBatch(err), .members = &.{} };
        return;
    };
    defer result.deinit();
    if (result.outcomes.len != members.len) {
        out.* = .{ .batch = .{
            .category = .unknown,
            .operation = .transact_group,
            .no_effect = .unproven,
            .attempt_admitted = .unproven,
        }, .members = &.{} };
        return;
    }
    for (result.outcomes, member_storage) |outcome, *dest| {
        dest.* = switch (outcome) {
            .committed => |receipt| .{ .committed = receipt },
            .replayed => |receipt| .{ .replayed = receipt },
            .rejected => |err| .{ .rejected = preWrite(.transact_group, err, .yes) },
            .unknown => |reason| .{ .unknown = .{ .failure = commitUnknown(reason) } },
        };
    }
    out.* = .{ .batch = null, .members = member_storage };
}

pub fn fork(
    slot: *Handle,
    context: state.Context,
    request_id: state.RequestId,
    logical_request_hash: ?state.Hash,
    command: state.Fork,
    hook: ?database.BeforeAppendHook,
    out: *Mutation,
) void {
    const wrapped: state.Command = .{ .fork = command };
    directCommand(slot, context, request_id, logical_request_hash, wrapped, hook, .fork, out);
}

pub fn drop(
    slot: *Handle,
    context: state.Context,
    request_id: state.RequestId,
    logical_request_hash: ?state.Hash,
    command: state.Drop,
    hook: ?database.BeforeAppendHook,
    out: *Mutation,
) void {
    const wrapped: state.Command = .{ .drop = command };
    directCommand(slot, context, request_id, logical_request_hash, wrapped, hook, .drop, out);
}

pub fn branchInfo(
    slot: *Handle,
    branch: state.BranchId,
    context: state.Context,
    out: *Read(state.BranchInfo),
) void {
    if (!begin(slot)) return closedRead(out, .branch_info);
    defer end(slot);
    out.* = if (slot.database.branchInfo(branch, context)) |value| .{ .success = value } else |err| .{ .failure = readFailure(.branch_info, err) };
}

pub fn branchInventory(
    slot: *Handle,
    allocator: std.mem.Allocator,
    context: state.Context,
    maximum: usize,
    out: *Read(database.Database.BranchInventory),
) void {
    if (!begin(slot)) return closedRead(out, .branch_inventory);
    defer end(slot);
    out.* = if (slot.database.branchInventory(allocator, context, maximum)) |value| .{ .success = value } else |err| .{ .failure = readFailure(.branch_inventory, err) };
}

pub fn backupCreate(
    slot: *Handle,
    allocator: std.mem.Allocator,
    parent: std.Io.Dir,
    backup_name: []const u8,
    options: backup.Options,
    out: *BackupResult,
) void {
    if (!begin(slot)) {
        out.* = .{ .rejected = closedFailure(.backup_create) };
        return;
    }
    defer end(slot);
    backup.validateLeafName(backup_name) catch |err| {
        out.* = backupFailure(err);
        return;
    };
    if (options.max_backup_bytes < backup.header_size) {
        out.* = .{ .rejected = preWrite(.backup_create, error.BackupLimitExceeded, .no) };
        return;
    }
    const manifest = backup.create(allocator, slot.database.io, &slot.database, parent, backup_name, options) catch |err| {
        out.* = backupFailure(err);
        return;
    };
    out.* = .{ .published = manifest };
}

fn begin(slot: *Handle) bool {
    _ = slot.admitted.fetchAdd(1, .seq_cst);
    if (slot.admission_closed.load(.seq_cst)) {
        _ = slot.admitted.fetchSub(1, .acq_rel);
        return false;
    }
    return true;
}

fn end(slot: *Handle) void {
    _ = slot.admitted.fetchSub(1, .release);
}

fn waitIdle(slot: *Handle) void {
    while (slot.admitted.load(.seq_cst) != 0) std.atomic.spinLoopHint();
}

fn diagnose(err: anyerror) Diagnostic {
    return .{ .static_name = @errorName(err) };
}

fn staticDiagnostic(comptime name: [:0]const u8) Diagnostic {
    return .{ .static_name = name };
}

fn closedFailure(operation: Operation) Failure {
    return .{
        .category = .closed,
        .operation = operation,
        .diagnostic = staticDiagnostic("Closed"),
        .no_effect = .yes,
        .attempt_admitted = .no,
    };
}

fn closedRead(out: anytype, operation: Operation) void {
    out.* = .{ .failure = closedFailure(operation) };
}

fn rejectClosed(out: *Mutation, operation: Operation) void {
    out.* = .{ .rejected = closedFailure(operation) };
}

fn categoryOf(err: anyerror) Category {
    const name = @errorName(err);
    if (exact(name, &cancelled_names)) return .cancelled;
    if (exact(name, &budget_names)) return .budget;
    if (exact(name, &conflict_names)) return .conflict;
    if (exact(name, &absent_names)) return .absent;
    if (exact(name, &invalid_names)) return .invalid;
    if (exact(name, &freshness_names)) return .freshness;
    if (exact(name, &capacity_names)) return .capacity;
    if (exact(name, &closed_names)) return .closed;
    return .unknown;
}

fn exact(name: []const u8, comptime names: []const []const u8) bool {
    inline for (names) |expected| if (std.mem.eql(u8, name, expected)) return true;
    return false;
}

const cancelled_names = [_][]const u8{"Canceled"};
const capacity_names = [_][]const u8{"OutOfMemory"};
const closed_names = [_][]const u8{"Closed"};
const freshness_names = [_][]const u8{ "AuthorizationEpochMismatch", "CatalogVersionMismatch" };
const conflict_names = [_][]const u8{
    "HeadConflict", "RevisionConflict", "IdempotencyConflict",
    "BranchExists", "RecordExists",     "RelationExists",
};
const absent_names = [_][]const u8{
    "UnknownBranch", "MissingRecord",   "NotFound",        "UnknownRequest",
    "BranchDeleted", "EndpointMissing", "EndpointDeleted",
};
const budget_names = [_][]const u8{
    "DeadlineExceeded",    "SequenceExhausted",  "InvalidGroupSize", "GroupCowBudget",
    "GroupPayloadLimit",   "GroupMutationLimit", "GroupIntentLimit", "MutationLimit",
    "KeyTooLarge",         "ValueTooLarge",      "RequestTooLarge",  "RecordLimit",
    "BranchLimit",         "ReceiptLimit",       "PayloadTooLarge",  "LogLimitExceeded",
    "BackupLimitExceeded", "DocumentTooLarge",   "LimitExceeded",    "ResponseTooLarge",
    "TooLarge",            "TooManyMutations",   "ViewScratchLimit", "RevisionOverflow",
};
const invalid_names = [_][]const u8{
    "ForbiddenBranch",          "AlreadyOwned",          "UnsupportedPlatform",     "UnsupportedDurableRecord",
    "DocumentIdentityMismatch", "InvalidBranchId",       "InvalidBranch",           "InvalidRequestHash",
    "InvalidVersionAdvance",    "InvalidLimits",         "InvalidDirectoryName",    "InvalidPath",
    "InvalidDocument",          "InvalidDefinition",     "InvalidIdentifier",       "InvalidRelation",
    "InvalidRelationRecord",    "InvalidPatch",          "InvalidGeneration",       "InvalidPlan",
    "InvalidHeader",            "InvalidKind",           "InvalidJournal",          "InvalidBackup",
    "InvalidBackupJournal",     "InvalidDocumentRecord", "MissingExpectedRevision", "MissingRequired",
    "MissingBody",              "TypeMismatch",          "NullNotAllowed",          "LengthOutOfRange",
    "RangeOutOfRange",          "UnknownField",          "ReservedNamespace",       "SchemaMismatch",
    "MixedIndexCollection",     "EmptyBatch",            "NonZeroReserved",         "Incomplete",
    "TrailingBytes",
};

fn preWrite(operation: Operation, err: anyerror, attempt: Fact) Failure {
    return .{
        .category = categoryOf(err),
        .operation = operation,
        .diagnostic = diagnose(err),
        .no_effect = .yes,
        .attempt_admitted = attempt,
    };
}

fn readFailure(operation: Operation, err: anyerror) Failure {
    return preWrite(operation, err, .unproven);
}

fn commitUnknown(err: ?anyerror) Failure {
    return .{
        .category = .commit_unknown,
        .operation = .commit,
        .diagnostic = if (err) |value| diagnose(value) else .{},
        .no_effect = .unproven,
        .attempt_admitted = .yes,
    };
}

fn publicationUnknown(err: anyerror) Failure {
    return .{
        .category = .publication_unknown,
        .operation = .publication,
        .diagnostic = diagnose(err),
        .no_effect = .unproven,
        .attempt_admitted = .yes,
    };
}

fn recoveryFence(err: anyerror) Failure {
    return .{
        .category = .recovery,
        .operation = .recovery,
        .diagnostic = diagnose(err),
        .no_effect = .yes,
        .attempt_admitted = .yes,
    };
}

fn unknownMutation(failure: Failure) Mutation {
    return .{ .unknown = .{ .failure = failure, .receipt = null } };
}

/// Preserve explicit unknown outcomes and the pre-write recovery fence.
/// The single WAL transaction publishes its staged engine after append succeeds.
/// `Canceled` may be the writer lock itself, so admission stays unproven.
fn kernelMutation(operation: Operation, err: anyerror) Mutation {
    if (err == error.AppendOutcomeUnknown) return unknownMutation(commitUnknown(err));
    if (err == error.PublicationOutcomeUnknown) return unknownMutation(publicationUnknown(err));
    if (err == error.RecoveryRequired) return unknownMutation(recoveryFence(err));
    const attempt: Fact = if (err == error.Canceled) .unproven else .yes;
    return .{ .rejected = preWrite(operation, err, attempt) };
}

/// Document and relation lowering can fail before the writer lock. Only the
/// three kernel stage names above are proven to come from `transact`.
/// `serviceAttempt` tightens a fact only when every embedded producer of that
/// name on create, replace, delete, and createRelation is on one side of the
/// writer mutex. Two origins, or a hidden stage, stay unproven.
fn serviceMutation(operation: Operation, err: anyerror) Mutation {
    if (err == error.AppendOutcomeUnknown or err == error.PublicationOutcomeUnknown or err == error.RecoveryRequired) return kernelMutation(operation, err);
    return .{ .rejected = preWrite(operation, err, serviceAttempt(err)) };
}

fn serviceAttempt(err: anyerror) Fact {
    if (err == error.HeadConflict or err == error.RecordExists or err == error.MissingRecord or err == error.EmptyBatch or err == error.InvalidRequestHash or err == error.BranchExists or err == error.InvalidVersionAdvance or err == error.SequenceExhausted or err == error.ReceiptLimit or err == error.RecordLimit or err == error.BranchLimit or err == error.PayloadTooLarge or err == error.LogLimitExceeded or err == error.ValueTooLarge or err == error.RequestTooLarge) return .yes;
    if (err == error.ForbiddenBranch or err == error.RevisionConflict or err == error.NotFound or err == error.DocumentIdentityMismatch or err == error.MissingExpectedRevision or err == error.RevisionOverflow or err == error.UniqueViolation or err == error.Closed or err == error.RelationExists or err == error.EndpointMissing or err == error.EndpointDeleted or err == error.InvalidRelation or err == error.InvalidRelationRecord or err == error.IncidentEdges or err == error.ReservedNamespace or err == error.InvalidDocument or err == error.MissingBody or err == error.MissingRequired or err == error.TypeMismatch or err == error.NullNotAllowed or err == error.LengthOutOfRange or err == error.RangeOutOfRange or err == error.UnknownField or err == error.InvalidDefinition or err == error.InvalidIdentifier or err == error.InvalidPatch or err == error.SchemaMismatch or err == error.LimitExceeded or err == error.UnsupportedCriticalSemantics or err == error.UnsupportedScalar) return .no;
    return .unproven;
}

fn mutationValue(result: database.CommitResult) Mutation {
    return if (result.replayed) .{ .replayed = result.receipt } else .{ .committed = result.receipt };
}

fn finishTransact(
    slot: *Handle,
    request: state.Request,
    hook: ?database.BeforeAppendHook,
    operation: Operation,
    out: *Mutation,
) void {
    const committed = slot.database.transactWithHook(slot.namespace.incarnation, request, hook) catch |err| {
        out.* = kernelMutation(operation, err);
        return;
    };
    out.* = mutationValue(committed);
}

fn directCommand(
    slot: *Handle,
    context: state.Context,
    request_id: state.RequestId,
    logical_request_hash: ?state.Hash,
    command: state.Command,
    hook: ?database.BeforeAppendHook,
    operation: Operation,
    out: *Mutation,
) void {
    if (!begin(slot)) return rejectClosed(out, operation);
    defer end(slot);
    const request: state.Request = .{
        .receipt_epoch = slot.namespace.receipt_epoch,
        .context = context,
        .request_id = request_id,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = logical_request_hash,
        .command = command,
    };
    finishTransact(slot, request, hook, operation, out);
}

const DocumentMode = enum { create, replace, delete };

fn documentMutation(slot: *Handle, write: documents.Write, mode: DocumentMode, out: *Mutation) void {
    const operation: Operation = switch (mode) {
        .create => .create,
        .replace => .replace,
        .delete => .delete,
    };
    if (!begin(slot)) return rejectClosed(out, operation);
    defer end(slot);
    const result = switch (mode) {
        .create => slot.service.create(slot.namespace, write),
        .replace => slot.service.replace(slot.namespace, write),
        .delete => slot.service.delete(slot.namespace, write),
    } catch |err| {
        out.* = serviceMutation(operation, err);
        return;
    };
    out.* = if (result.replayed) .{ .replayed = result.receipt } else .{ .committed = result.receipt };
}

/// A group error other than the recovery fence is returned before group append.
/// `InvalidGroupSize` is before the writer lock. `Canceled` may be that lock.
fn groupBatch(err: anyerror) Failure {
    if (err == error.RecoveryRequired) return recoveryFence(err);
    if (err == error.InvalidGroupSize) return preWrite(.transact_group, err, .no);
    if (err == error.Canceled) return preWrite(.transact_group, err, .unproven);
    return preWrite(.transact_group, err, .yes);
}

fn backupFailure(err: anyerror) BackupResult {
    if (err == error.BackupPublicationUnknown) return .{ .unknown = .{
        .category = .backup_publication_unknown,
        .operation = .backup_publication,
        .diagnostic = diagnose(err),
        .no_effect = .unproven,
        .attempt_admitted = .yes,
    } };
    if (err == error.RecoveryRequired) return .{ .unknown = recoveryFence(err) };
    if (err == error.InvalidPath) return .{ .rejected = preWrite(.backup_create, err, .no) };
    return .{ .rejected = preWrite(.backup_create, err, .unproven) };
}

fn releaseCursor(cursor: *Cursor) void {
    if (cursor.released) return;
    cursor.released = true;
    const allocator = cursor.allocator;
    for (cursor.rows) |row| {
        allocator.free(row.id);
        allocator.free(row.encoded);
    }
    allocator.free(cursor.rows);
    cursor.rows = &.{};
    cursor.snapshot.deinit();
}
