//! Shared product types. They are owned values or borrowed views only; engine,
//! renderer, and transport-specific representations remain outside this module.

const std = @import("std");

pub const protocol = "rural.prototype/2";
pub const interface_version: u32 = 1;
/// Deliberate compatibility marker for this type surface, not a cryptographic
/// claim or a storage-format identifier.
pub const interface_marker = "rural-product-contract-v1";
pub const main_branch: u64 = 1;
pub const control_branch: u64 = 2;
pub const first_user_branch: u64 = 3;
pub const RequestId = [16]u8;
pub const Hash = [32]u8;

pub const ErrorCode = enum {
    invalid_request,
    unsupported_version,
    unauthorized,
    forbidden,
    not_found,
    conflict,
    idempotency_conflict,
    schema_violation,
    unique_violation,
    invalid_relation,
    invalid_metric,
    limit_exceeded,
    busy,
    stale_cursor,
    deadline_exceeded,
    outcome_unknown,
    storage_unavailable,
    corrupt_store,
};

pub const Route = enum {
    command,
    query,
    events_batch,
    status,
    changes,

    pub fn parse(path: []const u8) ?Route {
        if (std.mem.eql(u8, path, "/v1/command")) return .command;
        if (std.mem.eql(u8, path, "/v1/query")) return .query;
        if (std.mem.eql(u8, path, "/v1/events/batch")) return .events_batch;
        if (std.mem.eql(u8, path, "/v1/status")) return .status;
        if (std.mem.eql(u8, path, "/v1/changes")) return .changes;
        return null;
    }
};

pub const Operation = enum {
    create,
    get,
    list,
    replace,
    merge_patch,
    upsert,
    delete,
    batch,
    fork,
    drop,
    query,
    intake,
    changes,
};

pub const Command = union(enum) {
    document: struct {
        operation: Operation,
        collection: []const u8,
        id: []const u8,
        /// Create/replace/upsert body object. merge_patch uses exactly
        /// {"set": object, "unset"?: string[]} (at most 256 unset names).
        /// Set null remains null; unset wins overlap. Delete requires null.
        body_json: ?[]const u8 = null,
        /// Required by the Application port for replace/merge_patch/delete.
        expected_revision: ?u64 = null,
    },
    /// Application port requires unrestricted owner scope and matching source/head; receipt belongs to target.
    fork: struct { source_branch_id: u64, target_branch_id: u64, expected_source_head: u64 },
    /// Application port requires matching selected user branch/head; matching branch scope is permitted.
    drop: struct { branch_id: u64, expected_head: u64 },
    intake: struct { source_id: []const u8, event_count: u32 },
};

pub const Principal = struct {
    id: []const u8,
    capability_epoch: u64,
    can_write: bool,
};

pub const CredentialScope = struct {
    principal: Principal,
    branch_id: ?u64 = null,
    collection: ?[]const u8 = null,
    expires_at_unix_ms: ?u64 = null,
};

pub const Request = struct {
    store_id: [16]u8,
    receipt_epoch: u64,
    request_id: RequestId,
    branch_id: u64,
    expected_head: ?u64,
    operation: Operation,
    /// The product service creates this after authentication and canonicalization.
    logical_request_hash: Hash,
    /// The service lowers the logical operation into the engine and fills this receipt field.
    engine_command_hash: ?Hash = null,
};

pub const Receipt = struct {
    receipt_epoch: u64,
    store_id: [16]u8,
    branch_id: u64,
    request_id: RequestId,
    logical_request_hash: Hash,
    engine_command_hash: Hash,
    committed_head: u64,
    durable_position: u64,
};

pub const ViewStamp = struct {
    store_id: [16]u8,
    branch_id: u64,
    snapshot: u64,
    schema_version: u64,
    metric_version: u64,
    authority_epoch: u64,
    coverage_position: u64,
};

pub const Predicate = union(enum) {
    eq: struct { field: []const u8, value: []const u8 },
    ne: struct { field: []const u8, value: []const u8 },
    exists: []const u8,
};

/// Bounded typed query input; no expression language or executable code travels
/// over this boundary.
pub const QueryPlan = struct {
    branch_id: u64,
    collection: []const u8,
    predicates: []const Predicate,
    limit: u16,
    cursor: ?[]const u8 = null,
};

/// Bytes/records are renderer-owned and must not point into an engine snapshot.
pub const ViewPacket = struct {
    stamp: ViewStamp,
    generation: u64,
    selected_id: ?[]const u8,
    records: []const []const u8,
    diagnostics: []const []const u8,
};

/// Sole Application-facing command/query capability.
pub const detailed_interface_version: u32 = 2;
pub const detailed_interface_marker = "rural-application-port-v2";
pub const max_refusal_code_bytes = 64;

pub const RefusalCode = enum {
    invalid_request,
    unsupported_version,
    unauthorized,
    forbidden,
    not_found,
    conflict,
    idempotency_conflict,
    schema_violation,
    unique_violation,
    invalid_relation,
    invalid_metric,
    limit_exceeded,
    busy,
    stale_cursor,
    deadline_exceeded,
    outcome_unknown,
    storage_unavailable,
    corrupt_store,
    stale_head,
    stale_session,
    stale_plan,
    unsupported_operation,
    unsupported_critical_semantics,
    lease_expired,
    lease_limit,
    unsupported_merge,
    invalid_resolution,
    unresolved_conflict,
    reconciliation_required,
    insufficient_credit,
    no_changes,
    unsupported_legacy_data,
    unsupported_format,
    backup_publication_unknown,
    checkpoint_dependent_backup_unsupported,
    port_closed,
    out_of_memory,
    invalid_response,
    canceled,
    credential_expired,
    unknown_remote,
};

pub const RetryPolicy = enum { none, same_identity, unknown };
pub const DispatchPhase = enum { before_dispatch, forwarded_unknown, response_received };

/// Owned scalar failure; absence of authoritative proof never means not saved.
pub const DetailedRefusal = struct {
    code: RefusalCode,
    rejection_proven: bool = false,
    retry: RetryPolicy = .unknown,
    retry_after_ms: ?u64 = null,
    phase: DispatchPhase = .forwarded_unknown,
    /// Unknown remote identifiers are copied only when [a-z0-9_], length 1..64.
    /// They carry no trusted proof/retry semantics. Never borrow parsed JSON.
    remote_code: [max_refusal_code_bytes]u8 = .{0} ** max_refusal_code_bytes,
    remote_code_len: u8 = 0,
};

pub const SubmitOutcome = union(enum) { receipt: Receipt, refusal: DetailedRefusal };
pub const QueryOutcome = union(enum) { view: ViewPacket, refusal: DetailedRefusal };

pub const DetailedServicePort = struct {
    version: u32 = detailed_interface_version,
    context: ?*anyopaque,
    /// Request/command borrow for this synchronous call. Application owns canonical
    /// hashing; preserve all seven receipt fields. No shared last-error state.
    submit: *const fn (?*anyopaque, CredentialScope, Request, Command) SubmitOutcome,
    /// Explicit query identity; callers retain it for an identical retry. Successful
    /// packet ownership/release remains explicit, including across owner close.
    query: *const fn (?*anyopaque, CredentialScope, RequestId, QueryPlan) QueryOutcome,
    release: *const fn (?*anyopaque, ViewPacket) void,
};

pub const FrameTelemetry = struct {
    input_started_ns: u64,
    visible_applied_ns: u64,
    frame_duration_ns: u64,
};

pub const TelemetrySink = struct {
    context: ?*anyopaque,
    /// The sink records only timing/count metadata. It never sends text, snapshots,
    /// credentials, or render-thread work to an external destination.
    record: *const fn (?*anyopaque, FrameTelemetry) void,
};

pub fn isDataBranch(branch_id: u64) bool {
    return branch_id == main_branch or branch_id >= first_user_branch;
}

test "routes and protected branch boundaries are explicit" {
    try std.testing.expectEqual(Route.command, Route.parse("/v1/command").?);
    try std.testing.expect(Route.parse("/rpc") == null);
    try std.testing.expect(isDataBranch(main_branch));
    try std.testing.expect(!isDataBranch(0));
    try std.testing.expect(!isDataBranch(control_branch));
    try std.testing.expect(isDataBranch(first_user_branch));
}

test "contract marker and bounded query types are stable" {
    try std.testing.expectEqual(@as(u32, 1), interface_version);
    try std.testing.expectEqualStrings("rural-product-contract-v1", interface_marker);
    const plan: QueryPlan = .{ .branch_id = main_branch, .collection = "projects", .predicates = &.{}, .limit = 20 };
    try std.testing.expectEqual(@as(u16, 20), plan.limit);
}

test "detailed refusal defaults do not claim rejection proof" {
    const failure: DetailedRefusal = .{ .code = .out_of_memory };
    try std.testing.expect(!failure.rejection_proven);
    try std.testing.expectEqual(RetryPolicy.unknown, failure.retry);
    try std.testing.expectEqual(DispatchPhase.forwarded_unknown, failure.phase);
    try std.testing.expect(failure.retry_after_ms == null);
    try std.testing.expectEqual(@as(u8, 0), failure.remote_code_len);
    try std.testing.expectEqual(@as(u32, 1), interface_version);
    try std.testing.expectEqual(@as(u32, 2), detailed_interface_version);
}

/// Additive Application-facing inventory capability; independent of v1/v2.
/// No foreign ABI, raw command proxy, cursor key or new durable representation.
pub const inventory_interface_version: u32 = 1;
pub const inventory_interface_marker = "rural-inventory-port-v1";
pub const InventoryKind = enum { collections, schemas, documents, relations };
pub const InventoryDetailCode = enum { inventory_limit, stale_inventory, invalid_inventory_stream, inventory_budget_exhausted };
pub const InventoryPageInput = struct { handle: u64, kind: InventoryKind, collection: ?[]const u8 = null, continuation: ?u64 = null };
pub const InventoryOperation = union(enum) { open: void, page: InventoryPageInput, release: u64 };
pub const InventoryRequest = struct { request_id: RequestId, branch_id: u64, operation: InventoryOperation };
/// Bytes are owned by the immobilized adapter until releaseBuffer; survive close.
/// Generation and byte identity must both match the owner, preventing stale frees.
pub const InventoryBuffer = struct { bytes: []const u8, generation: u64 };
pub const InventoryRefusal = struct { base: DetailedRefusal, detail: ?InventoryDetailCode = null };
pub const InventoryOutcome = union(enum) { buffer: InventoryBuffer, refusal: InventoryRefusal };
pub const InventoryPort = struct {
    interface_version: u32 = inventory_interface_version,
    interface_marker: []const u8 = inventory_interface_marker,
    context: ?*anyopaque,
    execute: *const fn (?*anyopaque, CredentialScope, InventoryRequest) InventoryOutcome,
    releaseBuffer: *const fn (?*anyopaque, InventoryBuffer) void,
};
