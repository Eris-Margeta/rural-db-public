//! Structured selected-record inspector backed by the same ViewPacket bytes as
//! the main floor. It intentionally preserves fields outside a visible form.
const std = @import("std");
const document = @import("../model/document.zig");
const forms = @import("forms.zig");

pub const Value = struct { name: []u8, rendered: []u8 };
pub const Model = struct {
    id: []u8,
    collection: []u8,
    revision: u64,
    values: []Value,
    fallback: bool = false,

    pub fn deinit(self: *Model, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.collection);
        for (self.values) |value| {
            allocator.free(value.name);
            allocator.free(value.rendered);
        }
        allocator.free(self.values);
    }
};

pub fn inspect(allocator: std.mem.Allocator, encoded: []const u8) !Model {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const decoded = try document.decode(scratch.allocator(), encoded);
    if (decoded.body != .object) return error.InvalidBody;
    var values = try allocator.alloc(Value, decoded.body.object.count());
    errdefer allocator.free(values);
    var iter = decoded.body.object.iterator();
    var index: usize = 0;
    errdefer for (values[0..index]) |value| {
        allocator.free(value.name);
        allocator.free(value.rendered);
    };
    while (iter.next()) |entry| : (index += 1) {
        const name = try allocator.dupe(u8, entry.key_ptr.*);
        errdefer allocator.free(name);
        values[index] = .{ .name = name, .rendered = try std.json.Stringify.valueAlloc(allocator, entry.value_ptr.*, .{}) };
    }
    const id = try allocator.dupe(u8, decoded.header.id);
    errdefer allocator.free(id);
    return .{ .id = id, .collection = try allocator.dupe(u8, decoded.header.collection), .revision = decoded.header.revision, .values = values, .fallback = decoded.header.semantics == .null };
}

pub fn controls(fields: []const forms.FieldSpec, destination: []forms.Control) []forms.Control {
    const count = @min(fields.len, destination.len);
    for (fields[0..count], 0..) |field, index| destination[index] = forms.compose(field);
    return destination[0..count];
}
