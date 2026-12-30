//! Shared logical coordinates. These types are not an on-disk or wire encoding.
//! Current access authority is deliberately separate from a historical data root.

pub const StoreId = [16]u8;
pub const BranchId = u64;
pub const RootId = u128;
pub const CommitSequence = u64;

pub const SnapshotCoordinate = struct {
    store_id: StoreId,
    branch_id: BranchId,
    root_id: RootId,
    commit_sequence: CommitSequence,
    catalog_version: u64,
};

pub const AuthorizationStamp = struct {
    principal_id: u128,
    current_epoch: u64,
};

/// The code that commits validates all three against authoritative state.
/// Holding this value or a snapshot is not permission to execute a transaction.
pub const CommitPrecondition = struct {
    expected_branch_head: CommitSequence,
    expected_catalog_version: u64,
    expected_authorization_epoch: u64,
};

/// Product-specific defaults are intentionally not implied by the type.
pub const WorkBudget = struct {
    input_bytes: usize,
    output_bytes: usize,
    visited_records: usize,
    visited_edges: usize,
    intermediate_bytes: usize,
};
