//! Data-driven 2D main-floor model. A platform adapter draws this model; no
//! graphics dependency or separate record model leaks into it.
const std = @import("std");
const contracts = @import("../product/contracts.zig");
const document = @import("../model/document.zig");

pub const Rect = struct { x: f32, y: f32, width: f32, height: f32 };
pub const minimum_viewport_width: f32 = 720;
pub const minimum_viewport_height: f32 = 480;
pub const max_visible_cards: usize = 96;
pub const Layout = struct {
    islands: Rect,
    floor: Rect,
    sky: Rect,
    inspector: Rect,
    receipt: Rect,
    pub fn forViewport(width: f32, height: f32) Layout {
        // The native window should enforce these minimums. Clamping here also
        // keeps model geometry valid while a resize event is in flight.
        const w = @max(minimum_viewport_width, width);
        const h = @max(minimum_viewport_height, height);
        const left = @min(200, @max(144, w * 0.18));
        const right = @min(280, @max(200, w * 0.25));
        const middle = w - left - right;
        return .{
            .islands = .{ .x = 0, .y = 32, .width = left, .height = h - 58 },
            .sky = .{ .x = left, .y = 0, .width = middle, .height = 32 },
            .floor = .{ .x = left, .y = 32, .width = middle, .height = h - 58 },
            .inspector = .{ .x = left + middle, .y = 32, .width = right, .height = h - 58 },
            .receipt = .{ .x = 0, .y = h - 26, .width = w, .height = 26 },
        };
    }
};
pub const Card = struct { id: []u8, collection: []u8, selected: bool, bounds: Rect };
pub const Model = struct {
    layout: Layout,
    stamp: contracts.ViewStamp,
    cards: []Card,
    receipt: []u8,
    pub fn deinit(self: *Model, allocator: std.mem.Allocator) void {
        for (self.cards) |card| {
            allocator.free(card.id);
            allocator.free(card.collection);
        }
        allocator.free(self.cards);
        allocator.free(self.receipt);
    }
};

pub fn build(allocator: std.mem.Allocator, packet: contracts.ViewPacket, width: f32, height: f32) !Model {
    const layout = Layout.forViewport(width, height);
    const columns: usize = @max(1, @as(usize, @intFromFloat(@floor((layout.floor.width - 32) / 244))));
    const rows: usize = @max(1, @as(usize, @intFromFloat(@floor((layout.floor.height - 24) / 72))));
    const capacity = @min(max_visible_cards, columns * rows);
    const count = @min(packet.records.len, capacity);
    var cards = try allocator.alloc(Card, count);
    errdefer allocator.free(cards);
    var made: usize = 0;
    errdefer for (cards[0..made]) |card| {
        allocator.free(card.id);
        allocator.free(card.collection);
    };
    var indices = try allocator.alloc(usize, count);
    defer allocator.free(indices);
    for (0..count) |index| indices[index] = index;
    if (packet.selected_id) |selected_id| {
        var found: ?usize = null;
        for (packet.records, 0..) |encoded, index| {
            var scratch = std.heap.ArenaAllocator.init(allocator);
            defer scratch.deinit();
            const decoded = try document.decode(scratch.allocator(), encoded);
            if (std.mem.eql(u8, selected_id, decoded.header.id)) {
                found = index;
                break;
            }
        }
        if (found) |selected_index| {
            var visible = false;
            for (indices) |index| if (index == selected_index) {
                visible = true;
                break;
            };
            if (!visible and count > 0) indices[count - 1] = selected_index;
        }
    }
    for (indices, 0..) |record_index, slot| {
        const encoded = packet.records[record_index];
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const decoded = try document.decode(scratch.allocator(), encoded);
        const selected = if (packet.selected_id) |id| std.mem.eql(u8, id, decoded.header.id) else false;
        const id = try allocator.dupe(u8, decoded.header.id);
        errdefer allocator.free(id);
        const collection = try allocator.dupe(u8, decoded.header.collection);
        const column = slot % columns;
        const row = slot / columns;
        cards[slot] = .{ .id = id, .collection = collection, .selected = selected, .bounds = .{ .x = layout.floor.x + 16 + @as(f32, @floatFromInt(column)) * 244, .y = layout.floor.y + 12 + @as(f32, @floatFromInt(row)) * 72, .width = @min(228, layout.floor.width - 32), .height = 60 } };
        made += 1;
    }
    const receipt = try std.fmt.allocPrint(allocator, "store {x} | branch {d} | head {d}", .{ packet.stamp.store_id, packet.stamp.branch_id, packet.stamp.snapshot });
    return .{ .layout = layout, .stamp = packet.stamp, .cards = cards, .receipt = receipt };
}

pub fn hitTest(model: *const Model, point_x: f32, point_y: f32) ?[]const u8 {
    var index = model.cards.len;
    while (index > 0) {
        index -= 1;
        const card = model.cards[index];
        if (point_x >= card.bounds.x and point_x < card.bounds.x + card.bounds.width and point_y >= card.bounds.y and point_y < card.bounds.y + card.bounds.height) return card.id;
    }
    return null;
}
