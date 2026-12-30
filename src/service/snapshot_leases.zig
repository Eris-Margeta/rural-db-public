//! Service-held snapshot leases. A lease pins one (branch, head) root for
//! repeated reads; tokens carry no authority. Expiry and root reclamation
//! follow the query cursor store: the caller supplies time, and retained
//! snapshots are released when entries leave the store.
const std = @import("std");
const state = @import("../engine/state.zig");

pub const Token = u64;
/// Fixed lease lifetime from pin time. Borrowing never extends it and there
/// is no renew: an expired lease is gone and the caller pins a new one.
pub const ttl_ms: u64 = 30_000;
/// Live leases one connection may pin; borrow/release are not limited by it.
pub const max_per_connection: usize = 64;
/// Live leases the whole service holds; the store is sized with this.
pub const max_per_service: usize = 1_024;

pub const Error = error{ LeaseLimit, LeaseExpired, UnknownLease };

pub const Entry = struct {
    token: Token,
    snapshot: state.Snapshot,
    connection_id: u64,
    expires_at_ms: u64,
};

pub const Store = struct {
    allocator: std.mem.Allocator,
    entries: std.array_list.Managed(*Entry),
    max_live: usize,
    max_connection: usize,
    next_token: Token = 1,

    pub fn init(allocator: std.mem.Allocator, max_live: usize) Store {
        return .{
            .allocator = allocator,
            .entries = .init(allocator),
            .max_live = max_live,
            .max_connection = max_per_connection,
        };
    }

    pub fn deinit(self: *Store) void {
        for (self.entries.items) |entry| self.destroy(entry);
        self.entries.deinit();
        self.* = undefined;
    }

    /// Pins a retained snapshot for `ttl_ms` from `now_ms`, consuming
    /// `snapshot` on both success and failure.
    pub fn pin(self: *Store, snapshot: state.Snapshot, connection_id: u64, now_ms: u64) (Error || std.mem.Allocator.Error)!Token {
        var owned = snapshot;
        errdefer owned.deinit();
        _ = self.expire(now_ms);
        if (self.count() >= self.max_live or self.next_token == 0) return error.LeaseLimit;
        if (self.countForConnection(connection_id) >= self.max_connection) return error.LeaseLimit;

        const token = self.next_token;
        // A borrow remains valid while its lease is live, even if other entries move.
        const entry = try self.allocator.create(Entry);
        errdefer self.allocator.destroy(entry);
        entry.* = .{
            .token = token,
            .snapshot = owned,
            .connection_id = connection_id,
            .expires_at_ms = now_ms +| ttl_ms,
        };
        try self.entries.append(entry);
        self.next_token +%= 1;
        return token;
    }

    /// Reclaims owned snapshots strictly after expiry. The caller supplies time
    /// and scheduling; this store does not read a clock or run background work.
    pub fn expire(self: *Store, now_ms: u64) usize {
        var reclaimed: usize = 0;
        var index: usize = 0;
        while (index < self.entries.items.len) {
            if (now_ms > self.entries.items[index].expires_at_ms) {
                self.destroy(self.entries.orderedRemove(index));
                reclaimed += 1;
            } else {
                index += 1;
            }
        }
        return reclaimed;
    }

    pub fn release(self: *Store, token: Token, connection_id: u64, now_ms: u64) Error!void {
        _ = connection_id;
        _ = self.expire(now_ms);
        for (self.entries.items, 0..) |entry, index| {
            if (entry.token != token) continue;
            self.destroy(self.entries.orderedRemove(index));
            return;
        }
        return error.UnknownLease;
    }

    /// Borrows the retained root for its pinning connection. The pointer
    /// remains valid until this lease is removed or the store is deinitialized.
    pub fn borrow(self: *Store, token: Token, connection_id: u64, now_ms: u64) Error!*const state.Snapshot {
        const entry = try self.findLive(token, now_ms);
        if (entry.connection_id != connection_id) return error.UnknownLease;
        return &entry.snapshot;
    }

    /// The Application's process-scoped read path checks delivery authority
    /// separately and supports clients that reconnect between requests.
    pub fn borrowForProcess(self: *Store, token: Token, now_ms: u64) Error!*const state.Snapshot {
        return &(try self.findLive(token, now_ms)).snapshot;
    }

    fn findLive(self: *Store, token: Token, now_ms: u64) Error!*const Entry {
        _ = self.expire(now_ms);
        for (self.entries.items) |entry| {
            if (entry.token == token) return entry;
        }
        return error.LeaseExpired;
    }

    pub fn count(self: *const Store) usize {
        return self.entries.items.len;
    }

    pub fn countForConnection(self: *const Store, connection_id: u64) usize {
        var total: usize = 0;
        for (self.entries.items) |entry| {
            if (entry.connection_id == connection_id) total += 1;
        }
        return total;
    }
    fn destroy(self: *Store, entry: *Entry) void {
        entry.snapshot.deinit();
        self.allocator.destroy(entry);
    }
};

test "lease pin release expire and caps reclaim roots" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var store = Store.init(std.testing.allocator, 2);
    defer store.deinit();
    const first = try store.pin(try engine.snapshot(1), 7, 0);
    const second = try store.pin(try engine.snapshot(1), 7, 0);
    try std.testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(1), 7, 0));
    try store.release(first, 7, 0);
    try std.testing.expectEqual(@as(usize, 1), store.count());
    try std.testing.expectError(error.UnknownLease, store.release(first, 7, 0));
    _ = try store.borrow(second, 7, ttl_ms);
    try std.testing.expectError(error.LeaseExpired, store.borrow(second, 7, ttl_ms + 1));
    try std.testing.expectEqual(@as(usize, 0), store.count());
}

test "lease connection cap is independent of service cap" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var store = Store.init(std.testing.allocator, max_per_service);
    defer store.deinit();
    var index: usize = 0;
    while (index < max_per_connection) : (index += 1) {
        _ = try store.pin(try engine.snapshot(1), 1, 0);
    }
    try std.testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(1), 1, 0));
    const other = try store.pin(try engine.snapshot(1), 2, 0);
    _ = try store.borrow(other, 2, 0);
    try std.testing.expectEqual(@as(usize, max_per_connection + 1), store.count());
}
