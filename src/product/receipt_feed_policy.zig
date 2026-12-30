//! Pure current-profile decisions. Inputs are captured by existing owners after
//! current authorization; outputs grant no rights and expose no durable feed.
const std = @import("std");
const state = @import("../engine/state.zig");

/// Existing receipt owner supplies its lookup result; this module neither
/// rehashes commands nor creates a competing identity/receipt table.
pub const Lookup = enum { absent, matching, conflict };
pub const Admission = enum { new_identity_room, matching_replay };
pub const CapacityError = error{ InvalidLimits, ReceiptLimit, IdempotencyConflict };
pub fn capacity(used: usize, limits: state.Limits, lookup: Lookup) CapacityError!Admission {
    if (limits.max_receipts == 0 or used > limits.max_receipts) return error.InvalidLimits;
    return switch (lookup) {
        .matching => .matching_replay,
        .conflict => error.IdempotencyConflict,
        .absent => if (used == limits.max_receipts) error.ReceiptLimit else .new_identity_room,
    };
}

pub const Lifecycle = enum { seal, publish_successor, retire, prune };
/// Current durable profiles have no epoch fence/reserve/reclamation contract.
/// Explicit refusal prevents treating a policy model as implemented retirement.
pub fn requireLifecycle(operation: Lifecycle) error{UnsupportedReceiptLifecycle}!void {
    _ = operation;
    return error.UnsupportedReceiptLifecycle;
}
pub fn requireFeedDelivery() error{UnsupportedFeedDelivery}!void {
    return error.UnsupportedFeedDelivery;
}

pub const Cursor = struct {
    version: u32 = 1,
    store_id: [16]u8,
    branch_id: state.BranchId,
    selector_hash: state.Hash,
    context: state.Context,
    snapshot_sequence: u64,
    applied_sequence: u64,
    expires_at_ms: u64,
};
/// Captured local coverage, not proof that a persisted feed exists. Floor is
/// the last sequence covered by the checkpoint: a cursor at floor can start
/// strictly after it. A cursor below floor must obtain a new snapshot.
pub const Coverage = struct {
    store_id: [16]u8,
    branch_id: state.BranchId,
    selector_hash: state.Hash,
    context: state.Context,
    floor: u64,
    committed_sequence: u64,
    now_ms: u64,
};
pub const Range = struct {
    from_exclusive: u64,
    through_inclusive: u64,
    pub fn empty(self: Range) bool {
        return self.from_exclusive == self.through_inclusive;
    }
};
pub const RangeError = error{ UnsupportedFeedVersion, InvalidFeedCoverage, InvalidFeedCursor, FeedBindingMismatch, FeedAuthorityChanged, FeedCatalogChanged, FeedCursorExpired, FeedCursorAhead, FeedHistoryGone };

/// Bounds arithmetic only: no delivery, pinning, scheduling or permission
/// lookup. Caller must separately prove atomic snapshot/retention capture.
pub fn range(cursor: Cursor, coverage: Coverage) RangeError!Range {
    if (cursor.version != 1) return error.UnsupportedFeedVersion;
    if (coverage.floor > coverage.committed_sequence or zero(coverage.store_id) or
        coverage.branch_id == 0 or coverage.branch_id == 2 or
        coverage.context.authorization_epoch == 0 or coverage.context.catalog_version == 0) return error.InvalidFeedCoverage;
    if (zero(cursor.store_id) or cursor.branch_id == 0 or cursor.branch_id == 2 or
        cursor.context.authorization_epoch == 0 or cursor.context.catalog_version == 0 or
        cursor.snapshot_sequence > cursor.applied_sequence) return error.InvalidFeedCursor;
    if (!std.mem.eql(u8, &cursor.store_id, &coverage.store_id) or cursor.branch_id != coverage.branch_id or
        !std.mem.eql(u8, &cursor.selector_hash, &coverage.selector_hash)) return error.FeedBindingMismatch;
    if (cursor.context.authorization_epoch != coverage.context.authorization_epoch) return error.FeedAuthorityChanged;
    if (cursor.context.catalog_version != coverage.context.catalog_version) return error.FeedCatalogChanged;
    if (coverage.now_ms > cursor.expires_at_ms) return error.FeedCursorExpired;
    if (cursor.applied_sequence > coverage.committed_sequence) return error.FeedCursorAhead;
    if (cursor.applied_sequence < coverage.floor) return error.FeedHistoryGone;
    return .{ .from_exclusive = cursor.applied_sequence, .through_inclusive = coverage.committed_sequence };
}
fn zero(id: [16]u8) bool {
    for (id) |byte| if (byte != 0) return false;
    return true;
}
