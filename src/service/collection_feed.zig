//! Gate-owned, process-local feed custody. No capture, authorization or delivery.
const std = @import("std");
const state = @import("../engine/state.zig");
const policy = @import("../product/receipt_feed_policy.zig");

pub const Binding = struct {
    store_id: [16]u8,
    open_id: u64,
    session_id: [16]u8,
    principal_id: []const u8,
    branch_id: u64,
    collection: []const u8,
    selector_hash: [32]u8,
    context: state.Context,
    authority_head: u64,
    schema_digest: [32]u8,
};
pub fn bindingMatches(a: Binding, b: Binding) bool {
    return std.mem.eql(u8, &a.store_id, &b.store_id) and a.open_id == b.open_id and
        std.mem.eql(u8, &a.session_id, &b.session_id) and std.mem.eql(u8, a.principal_id, b.principal_id) and
        a.branch_id == b.branch_id and std.mem.eql(u8, a.collection, b.collection) and
        std.mem.eql(u8, &a.selector_hash, &b.selector_hash) and
        a.context.authorization_epoch == b.context.authorization_epoch and a.context.catalog_version == b.context.catalog_version and
        a.authority_head == b.authority_head and std.mem.eql(u8, &a.schema_digest, &b.schema_digest);
}
pub const Entry = struct {
    binding: Binding,
    current: policy.Cursor,
    current_token: u64,
    last_input: ?u64 = null,
    last_payload: ?[]u8 = null,
    last_seen_ms: u64,
};
pub const Lookup = struct { index: usize, entry: *const Entry, kind: enum { fresh, cached } };
pub const PreparedOpen = struct {
    store: *Store,
    index: usize,
    token: u64,
    entry: ?Entry,
    pub fn deinit(self: *PreparedOpen) void {
        if (self.entry) |entry| {
            self.store.freeEntry(entry);
            self.store.preparing = false;
            self.entry = null;
        }
    }
};
pub const PreparedTransition = struct {
    store: *Store,
    index: usize,
    input_token: u64,
    token: u64,
    cursor: policy.Cursor,
    payload: ?[]u8,
    now_ms: u64,
    pub fn deinit(self: *PreparedTransition) void {
        if (self.payload) |payload| {
            self.store.allocator.free(payload);
            self.store.preparing = false;
            self.payload = null;
        }
    }
};
pub const Store = struct {
    allocator: std.mem.Allocator,
    entries: [4]?Entry = .{null} ** 4,
    next_token: u64 = 1,
    preparing: bool = false,
    pub fn init(a: std.mem.Allocator) Store {
        return .{ .allocator = a };
    }
    pub fn deinit(self: *Store) void {
        std.debug.assert(!self.preparing);
        for (&self.entries) |*slot| {
            if (slot.*) |entry| self.freeEntry(entry);
            slot.* = null;
        }
    }
    fn freeEntry(self: *Store, entry: Entry) void {
        self.allocator.free(entry.binding.principal_id);
        self.allocator.free(entry.binding.collection);
        if (entry.last_payload) |payload| self.allocator.free(payload);
    }
    fn owner(entry: Entry, principal: []const u8, session: [16]u8) bool {
        return std.mem.eql(u8, entry.binding.principal_id, principal) and std.mem.eql(u8, &entry.binding.session_id, &session);
    }
    pub fn lookup(self: *Store, token: u64, principal: []const u8, session: [16]u8, now: u64) !Lookup {
        std.debug.assert(!self.preparing);
        if (token == 0) return error.FeedResnapshotRequired;
        for (&self.entries, 0..) |*slot, index| {
            if (slot.*) |*entry| {
                if (entry.current_token != token and entry.last_input != token) continue;
                if (!owner(entry.*, principal, session)) return error.FeedResnapshotRequired;
                if (now < entry.last_seen_ms) return error.FeedResnapshotRequired;
                if (now > entry.current.expires_at_ms) {
                    self.freeEntry(entry.*);
                    slot.* = null;
                    return error.FeedResnapshotRequired;
                }
                return .{ .index = index, .entry = entry, .kind = if (entry.current_token == token) .fresh else .cached };
            }
        }
        return error.FeedResnapshotRequired;
    }
    pub fn release(self: *Store, token: u64, principal: []const u8, session: [16]u8, now: u64) !void {
        std.debug.assert(!self.preparing);
        for (&self.entries) |*slot| {
            if (slot.*) |entry| {
                if (entry.current_token != token and entry.last_input != token) continue;
                if (!owner(entry, principal, session)) return;
                if (now < entry.last_seen_ms) return error.FeedResnapshotRequired;
                self.freeEntry(entry);
                slot.* = null;
                return;
            }
        }
    }
    fn previewToken(self: *Store) !u64 {
        if (self.preparing) return error.InvalidFeedCursor;
        if (self.next_token == std.math.maxInt(u64)) return error.LimitExceeded;
        return self.next_token;
    }
    pub fn prepareOpen(self: *Store, binding: Binding, cursor: policy.Cursor, now: u64) !PreparedOpen {
        const proposed = try self.previewToken();
        if (binding.principal_id.len == 0 or binding.collection.len == 0) return error.InvalidFeedCursor;
        if (binding.principal_id.len > 256 or binding.collection.len > 256) return error.LimitExceeded;
        if (cursor.version != 1 or cursor.snapshot_sequence != cursor.applied_sequence or now > cursor.expires_at_ms or
            cursor.expires_at_ms - now > 30000 or !cursorBinding(binding, cursor)) return error.InvalidFeedCursor;
        var vacant: ?usize = null;
        for (&self.entries, 0..) |*slot, index| {
            if (slot.*) |entry| {
                if (now < entry.last_seen_ms) return error.FeedResnapshotRequired;
                // Expiry cleanup is safe before creating a provisional owner.
                if (now > entry.current.expires_at_ms) {
                    self.freeEntry(entry);
                    slot.* = null;
                }
            }
            if (slot.* == null and vacant == null) vacant = index;
        }
        const index = vacant orelse return error.LimitExceeded;
        var copied = binding;
        copied.principal_id = try self.allocator.dupe(u8, binding.principal_id);
        errdefer self.allocator.free(copied.principal_id);
        copied.collection = try self.allocator.dupe(u8, binding.collection);
        self.preparing = true;
        return .{ .store = self, .index = index, .token = proposed, .entry = .{
            .binding = copied,
            .current = cursor,
            .current_token = proposed,
            .last_seen_ms = now,
        } };
    }
    pub fn prepareTransition(self: *Store, index: usize, input_token: u64, cursor: policy.Cursor, payload: []const u8, now: u64) !PreparedTransition {
        const proposed = try self.previewToken();
        if (index >= self.entries.len) return error.FeedResnapshotRequired;
        const entry = self.entries[index] orelse return error.FeedResnapshotRequired;
        if (entry.current_token != input_token or now < entry.last_seen_ms or now > entry.current.expires_at_ms) return error.FeedResnapshotRequired;
        if (cursor.version != 1 or !cursorBinding(entry.binding, cursor) or
            cursor.snapshot_sequence != entry.current.snapshot_sequence or cursor.expires_at_ms != entry.current.expires_at_ms or
            cursor.applied_sequence < entry.current.applied_sequence) return error.InvalidFeedCursor;
        if (payload.len > 65536) return error.ResponseTooLarge;
        const copied = try self.allocator.dupe(u8, payload);
        self.preparing = true;
        return .{ .store = self, .index = index, .input_token = input_token, .token = proposed, .cursor = cursor, .payload = copied, .now_ms = now };
    }
    pub fn commitOpen(self: *Store, prepared: *PreparedOpen) void {
        std.debug.assert(prepared.store == self and self.preparing and prepared.token == self.next_token and self.entries[prepared.index] == null);
        self.entries[prepared.index] = prepared.entry.?;
        prepared.entry = null;
        self.next_token += 1;
        self.preparing = false;
    }
    pub fn commitTransition(self: *Store, prepared: *PreparedTransition) void {
        std.debug.assert(prepared.store == self and self.preparing and prepared.token == self.next_token);
        const entry = &self.entries[prepared.index].?;
        std.debug.assert(entry.current_token == prepared.input_token);
        if (entry.last_payload) |old| self.allocator.free(old);
        entry.last_payload = prepared.payload.?;
        prepared.payload = null;
        entry.last_input = prepared.input_token;
        entry.current_token = prepared.token;
        entry.current = prepared.cursor;
        entry.last_seen_ms = prepared.now_ms;
        self.next_token += 1;
        self.preparing = false;
    }
};
fn cursorBinding(binding: Binding, cursor: policy.Cursor) bool {
    return !zero(binding.store_id) and !zero(binding.session_id) and binding.open_id != 0 and binding.branch_id != 0 and binding.branch_id != 2 and
        binding.context.authorization_epoch != 0 and binding.context.catalog_version != 0 and
        std.mem.eql(u8, &binding.store_id, &cursor.store_id) and binding.branch_id == cursor.branch_id and
        std.mem.eql(u8, &binding.selector_hash, &cursor.selector_hash) and
        binding.context.authorization_epoch == cursor.context.authorization_epoch and binding.context.catalog_version == cursor.context.catalog_version;
}

fn zero(value: [16]u8) bool {
    for (value) |byte| if (byte != 0) return false;
    return true;
}
