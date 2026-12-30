//! Procedural 3D projection of the owned ViewPacket record bytes.  The native
//! adapter can draw its nodes without acquiring a second world representation.
const std = @import("std");
const contracts = @import("../product/contracts.zig");
const document = @import("../model/document.zig");

pub const max_visible_nodes: usize = 256;

pub const Vec3 = struct { x: f32, y: f32, z: f32 };
pub const Camera = struct {
    yaw: f32 = 0.65,
    pitch: f32 = 0.45,
    distance: f32 = 9,
    focus: Vec3 = .{ .x = 0, .y = 0, .z = 0 },

    pub fn orbit(self: *Camera, delta_yaw: f32, delta_pitch: f32) void {
        self.yaw += delta_yaw;
        self.pitch = std.math.clamp(self.pitch + delta_pitch, -1.2, 1.2);
    }
    pub fn zoom(self: *Camera, amount: f32) void {
        self.distance = std.math.clamp(self.distance - amount, 2, 40);
    }
    pub fn pan(self: *Camera, delta_x: f32, delta_y: f32, delta_z: f32) void {
        self.focus.x += delta_x;
        self.focus.y += delta_y;
        self.focus.z += delta_z;
    }
};

pub const Node = struct {
    id: []u8,
    collection: []u8,
    revision: u64,
    center: Vec3,
    selected: bool,
};

pub const Model = struct {
    stamp: contracts.ViewStamp,
    camera: Camera = .{},
    nodes: []Node,

    pub fn deinit(self: *Model, allocator: std.mem.Allocator) void {
        for (self.nodes) |node| {
            allocator.free(node.id);
            allocator.free(node.collection);
        }
        allocator.free(self.nodes);
    }
};

pub fn build(allocator: std.mem.Allocator, packet: contracts.ViewPacket) !Model {
    const count = @min(packet.records.len, max_visible_nodes);
    var nodes = try allocator.alloc(Node, count);
    errdefer allocator.free(nodes);
    var made: usize = 0;
    errdefer for (nodes[0..made]) |node| {
        allocator.free(node.id);
        allocator.free(node.collection);
    };
    var indices = try allocator.alloc(usize, count);
    defer allocator.free(indices);
    for (0..count) |index| indices[index] = index;
    if (packet.selected_id) |selected_id| {
        for (packet.records, 0..) |encoded, index| {
            var scratch = std.heap.ArenaAllocator.init(allocator);
            defer scratch.deinit();
            const decoded = try document.decode(scratch.allocator(), encoded);
            if (std.mem.eql(u8, selected_id, decoded.header.id)) {
                if (index >= count and count > 0) indices[count - 1] = index;
                break;
            }
        }
    }
    for (indices, 0..) |record_index, index| {
        const encoded = packet.records[record_index];
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const decoded = try document.decode(scratch.allocator(), encoded);
        const ordinal: f32 = @floatFromInt(index);
        const selected = if (packet.selected_id) |id| std.mem.eql(u8, id, decoded.header.id) else false;
        const id = try allocator.dupe(u8, decoded.header.id);
        errdefer allocator.free(id);
        nodes[index] = .{
            .id = id,
            .collection = try allocator.dupe(u8, decoded.header.collection),
            .revision = decoded.header.revision,
            // Five-unit grid spacing keeps dense local project sets legible at
            // the default camera distance while preserving deterministic pick
            // coordinates for the platform adapter.
            .center = .{ .x = @mod(ordinal, 4) * 5 - 7.5, .y = 0, .z = @floor(ordinal / 4) * 5 },
            .selected = selected,
        };
        made += 1;
    }
    return .{ .stamp = packet.stamp, .nodes = nodes };
}

/// Projects the procedural node centers into a platform-neutral screen plane.
pub fn pick(model: *const Model, point_x: f32, point_y: f32, width: f32, height: f32) ?[]const u8 {
    const scale = 110 / model.camera.distance;
    const cosine = @cos(model.camera.yaw);
    const sine = @sin(model.camera.yaw);
    var nearest: ?usize = null;
    var nearest_distance = @as(f32, 24 * 24);
    for (model.nodes, 0..) |node, index| {
        const dx = node.center.x - model.camera.focus.x;
        const dz = node.center.z - model.camera.focus.z;
        const screen_x = width / 2 + (dx * cosine - dz * sine) * scale;
        const screen_y = height / 2 + (dx * sine + dz * cosine) * scale - (node.center.y - model.camera.focus.y) * scale;
        const offset_x = point_x - screen_x;
        const offset_y = point_y - screen_y;
        const distance = offset_x * offset_x + offset_y * offset_y;
        // Strict comparison keeps packet order as the stable tie breaker.
        if (distance <= nearest_distance) {
            if (nearest == null or distance < nearest_distance) {
                nearest = index;
                nearest_distance = distance;
            }
        }
    }
    return if (nearest) |index| model.nodes[index].id else null;
}
