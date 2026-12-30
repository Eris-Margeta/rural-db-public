//! Logical checkpoint values, independent of map nodes and durable encoding.
//! Image borrows its arrays/bytes. Owned keeps them in one move-only arena.
//! Bounds and semantic validation belong to the producing/consuming owners.
const std = @import("std");
const epochs = @import("receipt_epochs.zig");

pub const default_max_bytes: usize = 64 * 1024 * 1024;
pub const max_total_records: usize = 1_000_000;

pub const Context = struct { authorization_epoch: u64, catalog_version: u64 };
pub const Entry = struct { key: []const u8, value: []const u8 };
pub const Kind = enum(u8) { batch = 1, fork = 2, drop = 3, advance_versions = 4, rotate_receipts = 5, complete_profile = 6 };

pub const Branch = struct {
    id: u64,
    parent_id: ?u64,
    base_head: u64,
    created_sequence: u64,
    head: u64,
    deleted: bool,
    records: []const Entry,
};

pub const Receipt = struct {
    receipt_epoch: u64,
    sequence: u64,
    branch_id: u64,
    head: u64,
    kind: Kind,
    request_id: [16]u8,
    request_hash: [32]u8,
    logical_request_hash: ?[32]u8,
};

pub const Image = struct {
    profile_anchor: ?[112]u8 = null,
    receipt_epochs: epochs.State = .{},
    receipt_sequence_floor: u64 = 1,
    sequence: u64 = 0,
    context: Context = .{ .authorization_epoch = 1, .catalog_version = 1 },
    /// Canonical order: branch ID, then bytewise record key within each branch.
    branches: []const Branch = &.{},
    /// Canonical order: dense retained suffix receipt_sequence_floor..sequence, including controls.
    receipts: []const Receipt = &.{},
};

pub const Owned = struct {
    arena: std.heap.ArenaAllocator,
    image: Image = .{},

    pub fn init(allocator: std.mem.Allocator) Owned {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    /// No allocator handle or borrow into this owner may survive deinit.
    pub fn deinit(self: *Owned) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
