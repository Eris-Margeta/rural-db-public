//! Pure bounded merge-panel decisions; transport and pending intentions belong to main.
const std = @import("std");
pub const client = @import("../client/merge.zig");
const branches = @import("../client/branches.zig");
const contracts = @import("../product/contracts.zig");
pub const mutation = @import("../client/mutation.zig");
pub const Guard = struct { store: ?[16]u8, source: u64, source_head: u64, target: u64, target_head: u64, collection: []const u8, blocked: bool, source_deleted: bool, target_deleted: bool };
pub const Panel = struct {
    generation: u64 = 0,
    mode: enum { closed, loading, compare, confirm, stale } = .closed,
    snapshot: ?client.Snapshot = null,
    selected: usize = 0,
    choices: [128]?mutation.MergeChoice = @splat(null),
    source: u64 = 0,
    source_head: u64 = 0,
    target: u64 = 0,
    target_head: u64 = 0,
    collection: [160]u8 = undefined,
    collection_len: usize = 0,
    pub fn deinit(self: *Panel) void {
        if (self.snapshot) |*s| s.deinit();
    }
    pub fn begin(self: *Panel, q: client.Query) !void {
        try client.validateQuery(q);
        if (q.collection.len > self.collection.len) return error.InvalidMerge;
        self.generation +%= 1;
        self.mode = .loading;
        self.choices = @splat(null);
        self.selected = 0;
        self.source = q.source_branch_id;
        self.source_head = q.source_head;
        self.target = q.target_branch_id;
        self.target_head = q.target_head;
        @memcpy(self.collection[0..q.collection.len], q.collection);
        self.collection_len = q.collection.len;
    }
    pub fn query(self: *const Panel) client.Query {
        return .{ .source_branch_id = self.source, .source_head = self.source_head, .target_branch_id = self.target, .target_head = self.target_head, .collection = self.collection[0..self.collection_len] };
    }
    pub fn close(self: *Panel) void {
        self.generation +%= 1;
        self.mode = .closed;
        self.choices = @splat(null);
    }
    pub fn invalidate(self: *Panel) void {
        self.generation +%= 1;
        self.choices = @splat(null);
        if (self.mode != .closed) self.mode = .stale;
    }
    pub fn accepts(self: Panel, generation: u64) bool {
        return self.mode == .loading and self.generation == generation;
    }
    pub fn accept(self: *Panel, generation: u64, value: client.Snapshot) !void {
        if (!self.accepts(generation)) return error.StaleComparison;
        const q = value.query;
        if (value.stamp.branch_id != self.target or value.stamp.snapshot != self.target_head or q.source_branch_id != self.source or q.source_head != self.source_head or q.target_branch_id != self.target or q.target_head != self.target_head or !std.mem.eql(u8, q.collection, self.collection[0..self.collection_len]) or value.changes.len > 128) return error.StaleComparison;
        if (self.snapshot) |*old| old.deinit();
        self.snapshot = value;
        self.mode = .compare;
        self.selected = 0;
        self.choices = @splat(null);
    }
    pub fn choose(self: *Panel, choice: mutation.MergeChoice) !void {
        if (self.mode != .compare) return error.StaleComparison;
        const s = self.snapshot orelse return error.NoComparison;
        if (self.selected >= s.changes.len or s.changes[self.selected].kind != .conflict) return error.NotConflict;
        self.choices[self.selected] = choice;
    }
    pub fn resolutions(self: *const Panel, output: *[128]mutation.MergeResolution) ![]const mutation.MergeResolution {
        const s = self.snapshot orelse return error.NoComparison;
        var n: usize = 0;
        for (s.changes, 0..) |change, i| if (change.kind == .conflict) {
            output[n] = .{ .id = change.id, .choice = self.choices[i] orelse return error.UnresolvedConflict };
            n += 1;
        };
        return output[0..n];
    }
    pub fn ready(self: *const Panel, g: Guard) bool {
        if (self.mode != .compare and self.mode != .confirm) return false;
        const s = self.snapshot orelse return false;
        if (g.blocked or g.source_deleted or g.target_deleted or g.store == null or !std.mem.eql(u8, &g.store.?, &s.stamp.store_id) or s.changes.len == 0) return false;
        if (g.source != self.source or g.source_head != self.source_head or g.target != self.target or g.target_head != self.target_head or !std.mem.eql(u8, g.collection, self.collection[0..self.collection_len])) return false;
        var output: [128]mutation.MergeResolution = undefined;
        _ = self.resolutions(&output) catch return false;
        return true;
    }
    pub fn confirm(self: *Panel, g: Guard) !void {
        if (!self.ready(g)) return error.MergeNotReady;
        self.mode = .confirm;
    }
};
pub fn queryFor(stamp: contracts.ViewStamp, collection: []const u8, inventory: *const branches.Snapshot, selected: usize) !client.Query {
    if (!std.mem.eql(u8, &stamp.store_id, &inventory.stamp.store_id) or selected >= inventory.entries.len) return error.InvalidMerge;
    const target = inventory.entries[selected];
    if (target.deleted or target.id == stamp.branch_id) return error.InvalidMerge;
    var cursor = stamp.branch_id;
    var first = true;
    for (0..inventory.entries.len) |_| {
        var found = false;
        for (inventory.entries) |entry| if (entry.id == cursor) {
            if (first and entry.deleted) return error.InvalidMerge;
            first = false;
            found = true;
            cursor = entry.parent_id orelse return error.InvalidMerge;
            break;
        };
        if (!found) return error.InvalidMerge;
        if (cursor == target.id) return .{ .source_branch_id = stamp.branch_id, .source_head = stamp.snapshot, .target_branch_id = target.id, .target_head = target.head, .collection = collection };
    }
    return error.InvalidMerge;
}
