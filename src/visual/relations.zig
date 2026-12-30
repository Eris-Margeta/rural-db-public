//! Frozen outgoing selection and bounded relation draft; no transport effects.
const std = @import("std");
const input = @import("input.zig");
const client = @import("../client/relations.zig");
const editor = @import("editor.zig");
const mutation = @import("../client/mutation.zig");
pub const Mode = enum { list, create, delete_confirm };
pub const Panel = struct {
    source: []u8,
    snapshot: ?client.Snapshot = null,
    fresh: bool = false,
    selected: usize = 0,
    mode: Mode = .list,
    focus: usize = 0,
    storage: [3][4096]u8 = undefined,
    lengths: [3]usize = .{ 0, 0, 0 },
    pub fn init(a: std.mem.Allocator, source: []const u8) !Panel {
        return .{ .source = try a.dupe(u8, source) };
    }
    pub fn deinit(self: *Panel, a: std.mem.Allocator) void {
        if (self.snapshot) |*s| s.deinit();
        a.free(self.source);
    }
    pub fn accept(self: *Panel, value: client.Snapshot, store: [16]u8, branch: u64) !void {
        if (!std.mem.eql(u8, &store, &value.stamp.store_id) or branch != value.stamp.branch_id or !std.mem.eql(u8, self.source, value.source)) return error.SelectionMismatch;
        if (self.snapshot) |*s| s.deinit();
        self.snapshot = value;
        self.selected = 0;
        self.fresh = true;
    }
    pub fn beginCreate(self: *Panel) void {
        self.mode = .create;
        self.focus = 0;
        self.lengths = .{ 0, 0, 2 };
        @memcpy(self.storage[2][0..2], "{}");
    }
    pub fn buffer(self: *Panel) input.Buffer {
        return .{ .storage = self.storage[self.focus][0..if (self.focus < 2) 160 else 4096], .len = self.lengths[self.focus] };
    }
    pub fn text(self: *const Panel, index: usize) []const u8 {
        return self.storage[index][0..self.lengths[index]];
    }
    pub fn prepare(self: *Panel, a: std.mem.Allocator, scratch: std.mem.Allocator, request: [16]u8, edge_id: []const u8) !mutation.Command {
        if (!self.fresh) return error.StaleRelations;
        const snapshot = self.snapshot orelse return error.UnreadRelations;
        if (self.mode == .delete_confirm) {
            if (self.selected >= snapshot.edges.len) return error.NoSelectedEdge;
            return mutation.prepareRelation(a, snapshot.stamp, .{ .receipt_epoch = snapshot.receipt_epoch orelse return error.ReceiptEpochUnavailable, .request_id = request }, .delete, snapshot.edges[self.selected].id, null, null, null, .null);
        }
        if (self.mode != .create) return error.NoDraft;
        const properties = try editor.parseDefinition(scratch, self.text(2));
        if (properties != .object) return error.ExpectedObject;
        return mutation.prepareRelation(a, snapshot.stamp, .{ .receipt_epoch = snapshot.receipt_epoch orelse return error.ReceiptEpochUnavailable, .request_id = request }, .create, edge_id, self.source, self.text(0), self.text(1), properties);
    }
};

pub fn preview(bytes: []const u8, max: usize) []const u8 {
    var end = @min(bytes.len, max);
    while (end > 0 and end < bytes.len and (bytes[end] & 0xc0) == 0x80) : (end -= 1) {}
    return bytes[0..end];
}
/// JSON quoting distinguishes control-bearing historical identities without
/// changing the exact bytes supplied to mutation preparation.
pub fn display(buffer: []u8, bytes: []const u8) ![:0]const u8 {
    if (buffer.len == 0) return error.NoSpaceLeft;
    var writer = std.Io.Writer.fixed(buffer[0 .. buffer.len - 1]);
    try std.json.Stringify.value(bytes, .{}, &writer);
    buffer[writer.end] = 0;
    return buffer[0..writer.end :0];
}
