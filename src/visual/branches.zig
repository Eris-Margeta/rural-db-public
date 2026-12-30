//! Renderer-neutral branch tree and merge-conflict view model.
const std = @import("std");
const catalog = @import("../branches/catalog.zig");
const merge = @import("../branches/merge.zig");

pub const Node = struct { id: u64, parent_id: u64, base_head: u64, depth: usize, deleted: bool, selected: bool, name: []u8 };
pub const Model = struct {
    allocator: std.mem.Allocator,
    selected_branch_id: u64,
    nodes: []Node,
    conflicts: []merge.Conflict,
    pub fn deinit(self: *Model) void {
        for (self.nodes) |node| self.allocator.free(node.name);
        self.allocator.free(self.nodes);
        for (self.conflicts) |conflict| self.allocator.free(conflict.id);
        self.allocator.free(self.conflicts);
        self.* = undefined;
    }
};
pub fn build(allocator: std.mem.Allocator, entries: []const catalog.Entry, selected_branch_id: u64, changes: []const merge.Change) !Model {
    var nodes = try allocator.alloc(Node, entries.len);
    errdefer allocator.free(nodes);
    var made: usize = 0;
    errdefer for (nodes[0..made]) |node| allocator.free(node.name);
    var selected = false;
    for (entries, 0..) |entry, index| {
        nodes[index] = .{ .id = entry.id, .parent_id = entry.parent_id, .base_head = entry.base_head, .depth = entry.depth, .deleted = entry.deleted, .selected = entry.id == selected_branch_id, .name = try allocator.dupe(u8, entry.name) };
        made += 1;
        selected = selected or nodes[index].selected;
    }
    if (!selected) return error.UnknownBranch;
    var conflicts = std.ArrayList(merge.Conflict).empty;
    errdefer {
        for (conflicts.items) |conflict| allocator.free(conflict.id);
        conflicts.deinit(allocator);
    }
    for (changes) |change| if (change == .conflict) {
        const id = try allocator.dupe(u8, change.conflict.id);
        errdefer allocator.free(id);
        try conflicts.append(allocator, .{ .id = id, .field = change.conflict.field });
    };
    return .{ .allocator = allocator, .selected_branch_id = selected_branch_id, .nodes = nodes, .conflicts = try conflicts.toOwnedSlice(allocator) };
}

pub const client = @import("../client/branches.zig");
/// Native selection is distinct from the highlighted inventory row and retained
/// document snapshot. A pending command always keeps its original source.
pub const Panel = struct {
    active: u64 = 1,
    visible: bool = false,
    generation: u64 = 0,
    requested: bool = false,
    selected: usize = 0,
    snapshot: ?client.Snapshot = null,
    mode: enum { list, fork, drop } = .list,
    pub fn deinit(self: *Panel) void {
        if (self.snapshot) |*s| s.deinit();
    }
    pub fn open(self: *Panel) void {
        self.visible = true;
        self.refresh();
    }
    pub fn close(self: *Panel) void {
        self.visible = false;
        self.mode = .list;
        self.generation +%= 1;
        self.requested = false;
    }
    pub fn refresh(self: *Panel) void {
        self.generation +%= 1;
        self.requested = true;
    }
    pub fn accepts(self: Panel, generation: u64) bool {
        return self.visible and self.generation == generation;
    }
    pub fn accept(self: *Panel, value: client.Snapshot) void {
        if (self.snapshot) |*old| old.deinit();
        self.snapshot = value;
        self.selected = 0;
        for (value.entries, 0..) |entry, i| if (entry.id == self.active) {
            self.selected = i;
            break;
        };
    }
    pub fn choose(self: *Panel, pending: bool) !u64 {
        if (pending) return error.PendingCommand;
        const s = self.snapshot orelse return error.NoInventory;
        if (self.selected >= s.entries.len) return error.NoSelection;
        const entry = s.entries[self.selected];
        if (entry.deleted) return error.DeletedBranch;
        self.active = entry.id;
        self.close();
        return entry.id;
    }
    pub fn activeDeleted(self: Panel) bool {
        if (self.snapshot) |s| for (s.entries) |entry| {
            if (entry.id == self.active) return entry.deleted;
        };
        return false;
    }
    pub fn canMutate(self: Panel, captured_branch: u64, ready: bool, pending: bool) bool {
        return ready and !pending and !self.activeDeleted() and captured_branch == self.active;
    }
    pub fn target(text: []const u8, source: u64) !u64 {
        if (text.len == 0 or text.len > 20 or (text.len > 1 and text[0] == '0')) return error.InvalidBranch;
        for (text) |c| if (c < '0' or c > '9') return error.InvalidBranch;
        const id = std.fmt.parseInt(u64, text, 10) catch return error.InvalidBranch;
        if (id < 3 or id == source) return error.InvalidBranch;
        return id;
    }
};

/// Called only after receipt verification, including exact recovered intentions.
pub fn afterReceipt(active: u64, pending_version: u8, source: u64, verified_branch: u64) u64 {
    // Version 3 admits only drop or fork; validated fork target differs from source.
    return if (pending_version == 3 and source == verified_branch) 1 else active;
}
