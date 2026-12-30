//! Bounded logical group admission. Storage and publication remain Database-owned.
const std = @import("std");
const state = @import("state.zig");

pub const max_members = 32;
pub const max_encoded_intents = 4 * 1024 * 1024;
pub const max_scratch_bytes = 8 * 1024 * 1024;
// This also bounds retained path-copy work in the current AVL/receipt roots.
pub const max_total_mutations = 128;
pub const max_cow_estimate_bytes = 16 * 1024 * 1024;
const estimated_node_bytes = 128;
const worst_nodes_per_change = 4 * 2 * @bitSizeOf(usize);

pub const Replay = struct {
    receipt_epoch: u64 = 0,
    context: state.Context,
    branch_id: state.BranchId,
    request_id: state.RequestId,
    logical_request_hash: state.Hash,
};
pub const Decision = union(enum) { request: state.Request, replay: Replay };
pub const Member = struct {
    payload: []const u8,
    context: ?*anyopaque,
    prepare: *const fn (?*anyopaque, std.mem.Allocator, *const state.Engine, []const u8) anyerror!Decision,
};
pub const Outcome = union(enum) {
    committed: state.Receipt,
    replayed: state.Receipt,
    rejected: anyerror,
    /// null is the synthetic last-sequence mismatch. A non-null value is the
    /// append error passed into markUncertain, today AppendOutcomeUnknown.
    unknown: ?anyerror,
};
pub const Stats = struct {
    members: usize,
    accepted: usize = 0,
    rejected: usize = 0,
    replayed: usize = 0,
    frames: usize = 0,
    syncs: usize = 0,
    queue_ns: u64 = 0,
    unknown: usize = 0,
    prepare_ns: u64 = 0,
    sync_ns: u64 = 0,
    publish_ns: u64 = 0,
};
pub const Result = struct {
    allocator: std.mem.Allocator,
    outcomes: []Outcome,
    stats: Stats,
    pub fn deinit(self: *Result) void {
        self.allocator.free(self.outcomes);
        self.* = undefined;
    }
};

/// A replay has no caller-provided Receipt. Only a staged engine receipt with
/// an exact product-level logical fingerprint can satisfy this identity.
pub fn replayReceipt(engine: *const state.Engine, identity: Replay) !state.Receipt {
    const current = engine.currentContext();
    if (identity.context.authorization_epoch != current.authorization_epoch) return error.AuthorizationEpochMismatch;
    if (identity.context.catalog_version != current.catalog_version) return error.CatalogVersionMismatch;
    const receipt = (try engine.receipt(identity.receipt_epoch, identity.request_id)) orelse return error.UnknownRequest;
    const recorded = receipt.logical_request_hash orelse return error.MissingLogicalIdentity;
    if (!std.mem.eql(u8, &recorded, &identity.logical_request_hash)) return error.IdempotencyConflict;
    return receipt;
}

pub fn mutationCount(command: state.Command) usize {
    return switch (command) {
        .batch => |batch| batch.mutations.len,
        // prepareAction puts one control/profile record before the caller sees the staged batch.
        .complete_profile => 1,
        .fork, .drop, .advance_versions, .rotate_receipts => 0,
    };
}

/// Errors that invalidate the whole staged admission attempt. A domain
/// conflict (for example, HeadConflict) stays a per-member rejection.
pub fn admissionFailure(err: anyerror) bool {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.DeadlineExceeded, error.RecordLimit, error.BranchLimit, error.ReceiptLimit, error.ReceiptCapacity, error.SequenceExhausted => true,
        else => false,
    };
}

test "receipt capacity aborts admission while domain conflicts reject a member" {
    try std.testing.expect(admissionFailure(error.ReceiptCapacity));
    try std.testing.expect(!admissionFailure(error.HeadConflict));
    try std.testing.expect(!admissionFailure(error.IdempotencyConflict));
}

pub fn receiptScope(command: state.Command) state.BranchId {
    return switch (command) {
        .batch => |batch| batch.branch_id,
        .fork => |fork| fork.target_branch_id,
        .drop => |drop| drop.branch_id,
        .advance_versions => 0,
        .rotate_receipts => 0,
        .complete_profile => 2,
    };
}

/// Conservative current-AVL admission estimate: four nodes per level for
/// each mutation or receipt, plus copied payload bytes. The fixed 16 MiB cap
/// leaves room for the bounded branch catalog clone. It is not an OS quota.
pub fn admitCowWork(mutations: usize, receipts: usize, encoded_bytes: usize) !void {
    const changes = std.math.add(usize, mutations, receipts) catch return error.GroupCowBudget;
    const nodes = std.math.mul(usize, changes, worst_nodes_per_change) catch return error.GroupCowBudget;
    const node_bytes = std.math.mul(usize, nodes, estimated_node_bytes) catch return error.GroupCowBudget;
    const total = std.math.add(usize, node_bytes, encoded_bytes) catch return error.GroupCowBudget;
    if (total > max_cow_estimate_bytes) return error.GroupCowBudget;
}

/// A failed append can have persisted a complete prefix. Keep old replays
/// known, but mark every new frame and its same-group replay uncertain.
pub fn markUncertain(result: *Result, committed_sequence: u64, reason: ?anyerror) void {
    for (result.outcomes) |*outcome| {
        switch (outcome.*) {
            .committed => outcome.* = .{ .unknown = reason },
            .replayed => |receipt| if (receipt.sequence > committed_sequence) {
                outcome.* = .{ .unknown = reason };
                result.stats.replayed -= 1;
            },
            .rejected => {},
            .unknown => {},
        }
        if (outcome.* == .unknown) result.stats.unknown += 1;
    }
}
