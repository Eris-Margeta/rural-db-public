//! Bounded schema-owned field drafts, independent of rendering and transport.
const std = @import("std");
const schema = @import("../model/schema.zig");
const catalog = @import("../model/catalog.zig");
const forms = @import("forms.zig");
const input = @import("input.zig");
const framing = @import("../mcp/framing.zig");
pub const max_field_bytes = 4096;
pub const Presence = enum { absent, value, null_value };
pub const Field = struct {
    spec: schema.Field,
    control: forms.Control,
    text: input.Buffer,
    presence: Presence,
    original: []const u8,
    original_presence: Presence,
    pub fn changed(self: *const Field) bool {
        return self.presence != self.original_presence or !std.mem.eql(u8, self.text.bytes(), self.original);
    }
};
pub const Values = struct { body_or_set: std.json.Value, unset: []const []const u8 };
pub const Editor = struct {
    arena: std.heap.ArenaAllocator,
    definition: schema.Definition,
    fields: []Field,
    selected: usize = 0,
    editing: bool,

    pub fn init(a: std.mem.Allocator, schema_json: []const u8, body: ?std.json.Value) !Editor {
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const definition = try catalog.decode(scratch, schema_json);
        try schema.requireWritable(definition);
        if (body) |v| if (v != .object) return error.InvalidBody;
        const fields = try scratch.alloc(Field, definition.fields.len);
        for (definition.fields, fields) |spec, *field| {
            const value = if (body) |v| v.object.get(spec.name) else null;
            const presence: Presence = if (value) |v| (if (v == .null) .null_value else .value) else .absent;
            const text = if (value) |v| (if (v == .string) try scratch.dupe(u8, v.string) else if (v == .null) "" else try std.json.Stringify.valueAlloc(scratch, v, .{})) else "";
            if (text.len > max_field_bytes) return error.FieldTooLarge;
            field.* = .{ .spec = spec, .control = forms.fromField(spec), .text = input.Buffer.init(try scratch.alloc(u8, max_field_bytes)), .presence = presence, .original = text, .original_presence = presence };
            _ = try field.text.insert(text);
        }
        return .{ .arena = arena, .definition = definition, .fields = fields, .editing = body != null };
    }
    pub fn deinit(self: *Editor) void {
        self.arena.deinit();
    }
    pub fn current(self: *Editor) ?*Field {
        return if (self.fields.len == 0) null else &self.fields[self.selected];
    }
    pub fn advance(self: *Editor) void {
        if (self.fields.len > 0) self.selected = (self.selected + 1) % self.fields.len;
    }
    pub fn cyclePresence(self: *Editor) void {
        if (self.current()) |field| field.presence = switch (field.presence) {
            .absent => .value,
            .value => if (field.spec.nullable) .null_value else .absent,
            .null_value => .absent,
        };
    }
    /// Result borrows field names/text; nested JSON allocations belong to `a`.
    /// Caller uses an arena and consumes the values before editor destruction.
    pub fn values(self: *const Editor, a: std.mem.Allocator) !Values {
        var all: std.json.ObjectMap = .{};
        var changed: std.json.ObjectMap = .{};
        var unset: std.array_list.Managed([]const u8) = .init(a);
        for (self.fields) |field| {
            if (field.presence == .absent) {
                if (self.editing and field.changed()) try unset.append(field.spec.name);
                continue;
            }
            const value: std.json.Value = if (field.presence == .null_value) .null else switch (field.spec.primitive) {
                .string => .{ .string = field.text.bytes() },
                .integer, .boolean, .object, .array => blk: {
                    framing.preflight(a, field.text.bytes(), .{ .max_message_bytes = max_field_bytes, .max_depth = 16, .max_fields = 1024, .max_values = 2048, .max_value_bytes = max_field_bytes }) catch |err| switch (err) {
                        error.ParseBudgetExceeded => return error.OutOfMemory,
                        else => return err,
                    };
                    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, field.text.bytes(), .{ .parse_numbers = false, .duplicate_field_behavior = .@"error", .max_value_len = max_field_bytes });
                    break :blk parsed;
                },
            };
            try all.put(a, field.spec.name, value);
            if (self.editing and field.changed()) try changed.put(a, field.spec.name, value);
        }
        try schema.validate(self.definition, .{ .object = all });
        if (self.editing and changed.count() == 0 and unset.items.len == 0) return error.NoChanges;
        return .{ .body_or_set = .{ .object = if (self.editing) changed else all }, .unset = try unset.toOwnedSlice() };
    }
};

/// Bounded hostile-input front door for pasted schema JSON; caller owns arena.
pub fn parseDefinition(a: std.mem.Allocator, raw: []const u8) !std.json.Value {
    framing.preflight(a, raw, .{ .max_message_bytes = 64 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 }) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        else => return err,
    };
    return std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{ .duplicate_field_behavior = .@"error", .max_value_len = 64 * 1024, .parse_numbers = false });
}
