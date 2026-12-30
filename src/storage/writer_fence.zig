//! RU-11 online writer contract. A local directory lock only arbitrates
//! callers on one disk. An independently protected authority serializes
//! writer lives and durable decisions across replicas of this identity.
const t = @import("transaction_types.zig");
const slots = @import("transaction_slots.zig");

pub const Identity = struct {
    scope: t.Scope,
    epoch: u64,
    genesis: t.Hash,
    authority: t.Digest,
    max_replies: u64,
};

/// All callbacks run under the local owner lock. Do not reenter this store.
/// Their authority is independent of every candidate's writable files.
/// Acquisition and decision are atomic compare-and-set operations.
/// The authority must never accept a successor without recovery of its
/// entire closure according to the configured durability policy.
pub const Authority = struct {
    /// A replay-only replica cannot initiate local work, even with full
    /// host access. Its provider independently rechecks every read.
    read_only: bool = false,
    context: *anyopaque,
    current: *const fn (*anyopaque, Identity) anyerror!slots.Slot,
    acquire: *const fn (*anyopaque, Identity, slots.Slot, t.Id) anyerror!void,
    check: *const fn (*anyopaque, Identity, slots.Slot, t.Id) anyerror!bool,
    decide: *const fn (*anyopaque, Identity, slots.Slot, t.Id, slots.Slot) anyerror!void,
    /// Compare life, never release a successor. Failure can only deny service.
    release: *const fn (*anyopaque, Identity, t.Id) void,
};
