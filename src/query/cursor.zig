//! Server-held cursor roots. Cursor tokens carry no authority and never select a new head.
const std = @import("std");
const state = @import("../engine/state.zig");

pub const Token = u64;
pub const Error = error{ CursorLimit, StaleCursor, Unauthorized };
pub const Entry = struct { token: Token, snapshot: state.Snapshot, plan_hash: [32]u8, principal: []u8, scope: ?[]u8, authority_epoch: u64, expires_at_ms: u64 };
pub const Store = struct {
    allocator: std.mem.Allocator,
    entries: std.array_list.Managed(Entry),
    max_live: usize,
    next_token: Token = 1,
    pub fn init(allocator: std.mem.Allocator, max_live: usize) Store {
        return .{ .allocator = allocator, .entries = .init(allocator), .max_live = max_live };
    }
    pub fn deinit(self: *Store) void {
        for (self.entries.items) |*entry| destroy(self.allocator, entry);
        self.entries.deinit();
    }
    pub fn retain(self: *Store, snapshot: state.Snapshot, plan_hash: [32]u8, principal: []const u8, scope: ?[]const u8, authority_epoch: u64, expires_at_ms: u64) !Token {
        if (self.entries.items.len == self.max_live or self.next_token == 0) return error.CursorLimit;
        const token = self.next_token;
        const owned_principal = try self.allocator.dupe(u8, principal);
        errdefer self.allocator.free(owned_principal);
        const owned_scope = if (scope) |v| try self.allocator.dupe(u8, v) else null;
        errdefer if (owned_scope) |v| self.allocator.free(v);
        // Snapshot ownership transfers only after successful insertion.
        try self.entries.append(.{ .token = token, .snapshot = snapshot, .plan_hash = plan_hash, .principal = owned_principal, .scope = owned_scope, .authority_epoch = authority_epoch, .expires_at_ms = expires_at_ms });
        // Zero is the exhausted sentinel; issue the final nonzero token once.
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
                var removed = self.entries.orderedRemove(index);
                destroy(self.allocator, &removed);
                reclaimed += 1;
            } else {
                index += 1;
            }
        }
        return reclaimed;
    }
    /// Borrow while the external service gate excludes release/expiry. The
    /// caller must not retain this pointer or invoke a mutating store method.
    pub fn borrow(self: *Store, token: Token, plan_hash: [32]u8, principal: []const u8, scope: ?[]const u8, current_epoch: u64, now_ms: u64) !*const state.Snapshot {
        _ = self.expire(now_ms);
        for (self.entries.items) |*entry| if (entry.token == token) {
            if (!std.mem.eql(u8, entry.principal, principal) or !sameScope(entry.scope, scope) or entry.authority_epoch != current_epoch or !std.mem.eql(u8, &entry.plan_hash, &plan_hash)) return error.StaleCursor;
            return &entry.snapshot;
        };
        return error.StaleCursor;
    }
    /// Consume an authorized root without transferring ownership to a caller.
    pub fn release(self: *Store, token: Token, plan_hash: [32]u8, principal: []const u8, scope: ?[]const u8, current_epoch: u64, now_ms: u64) !void {
        var owned = try self.take(token, plan_hash, principal, scope, current_epoch, now_ms);
        owned.deinit();
    }
    /// Owner-only cleanup after service expiry/close; token is not admission.
    pub fn discard(self: *Store, token: Token) bool {
        for (self.entries.items, 0..) |entry, index| if (entry.token == token) {
            var removed = self.entries.orderedRemove(index);
            destroy(self.allocator, &removed);
            return true;
        };
        return false;
    }
    /// Current delivery authorization is supplied by the service gate. A revoked
    /// credential therefore fails even though this snapshot remains retained.
    pub fn take(self: *Store, token: Token, plan_hash: [32]u8, principal: []const u8, scope: ?[]const u8, current_epoch: u64, now_ms: u64) !state.Snapshot {
        _ = self.expire(now_ms);
        for (self.entries.items, 0..) |entry, index| if (entry.token == token) {
            if (!std.mem.eql(u8, entry.principal, principal) or !sameScope(entry.scope, scope) or entry.authority_epoch != current_epoch or !std.mem.eql(u8, &entry.plan_hash, &plan_hash)) return error.StaleCursor;
            const moved = self.entries.orderedRemove(index);
            defer {
                self.allocator.free(moved.principal);
                if (moved.scope) |v| self.allocator.free(v);
            }
            return moved.snapshot;
        };
        return error.StaleCursor;
    }
};
fn sameScope(left: ?[]const u8, right: ?[]const u8) bool {
    if (left == null or right == null) return left == null and right == null;
    return std.mem.eql(u8, left.?, right.?);
}
fn destroy(allocator: std.mem.Allocator, entry: *Entry) void {
    entry.snapshot.deinit();
    allocator.free(entry.principal);
    if (entry.scope) |v| allocator.free(v);
}
