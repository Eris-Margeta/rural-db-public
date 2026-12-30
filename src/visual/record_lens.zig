//! Plain structured-record lens over the same owned ViewPacket record bytes.
const std = @import("std");
const contracts = @import("../product/contracts.zig");
const inspector = @import("inspector.zig");

pub const Model = struct {
    stamp: contracts.ViewStamp,
    records: []inspector.Model,
    selected_index: ?usize,

    pub fn deinit(self: *Model, allocator: std.mem.Allocator) void {
        for (self.records) |*record| record.deinit(allocator);
        allocator.free(self.records);
    }

    pub fn selected(self: *const Model) ?*const inspector.Model {
        const index = self.selected_index orelse return null;
        return &self.records[index];
    }

    /// Keyboard fallback follows packet order and never changes the packet or
    /// creates a renderer-owned selection identity.
    pub fn moveSelection(self: *Model, forward: bool) void {
        if (self.records.len == 0) {
            self.selected_index = null;
            return;
        }
        const current = self.selected_index orelse {
            self.selected_index = 0;
            return;
        };
        self.selected_index = if (forward) (current + 1) % self.records.len else if (current == 0) self.records.len - 1 else current - 1;
    }
};

pub fn build(allocator: std.mem.Allocator, packet: contracts.ViewPacket) !Model {
    var records = try allocator.alloc(inspector.Model, packet.records.len);
    var made: usize = 0;
    errdefer {
        for (records[0..made]) |*record| record.deinit(allocator);
        allocator.free(records);
    }
    var selected_index: ?usize = null;
    for (packet.records, 0..) |encoded, index| {
        records[index] = try inspector.inspect(allocator, encoded);
        made += 1;
        if (packet.selected_id) |id| {
            if (std.mem.eql(u8, id, records[index].id)) selected_index = index;
        }
    }
    return .{ .stamp = packet.stamp, .records = records, .selected_index = selected_index };
}
