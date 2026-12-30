//! Snapshot-owned persistent schema bytes; decoded values belong to the caller arena.
const std = @import("std");
const schema = @import("schema.zig");
const document = @import("document.zig");
const wire = @import("../product/wire.zig");
const state = @import("../engine/state.zig");
const read_view = @import("../engine/read_view.zig");
pub const max_bytes = 64 * 1024;
pub fn key(allocator: std.mem.Allocator, collection: []const u8) ![]u8 {
    const address = try document.key(allocator, collection, "s");
    defer allocator.free(address);
    return std.mem.concat(allocator, u8, &.{ "schema/", address[document.namespace.len .. address.len - 2] });
}

/// Allocations, including partial error results, are reclaimed by the caller arena.
pub fn decode(allocator: std.mem.Allocator, encoded: []const u8) !schema.Definition {
    if (encoded.len > max_bytes) return error.SchemaTooLarge;
    var probe = try std.json.parseFromSlice(std.json.Value, allocator, encoded, .{ .duplicate_field_behavior = .@"error", .max_value_len = max_bytes });
    defer probe.deinit();
    if (probe.value != .object) return error.InvalidDefinition;
    const format = probe.value.object.get("format") orelse return error.InvalidDefinition;
    if (format != .string or !std.mem.eql(u8, format.string, "3")) return error.InvalidDefinition;
    return decodeNested(allocator, probe.value);
}

/// Returns one owned byte slice; frees all temporary allocations on every path.
pub fn encode(allocator: std.mem.Allocator, definition: schema.Definition) ![]u8 {
    try schema.validateDefinition(definition);
    return encodeNested(allocator, definition);
}

pub fn load(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8) !schema.Definition {
    return loadSource(allocator, .{ .ram = snapshot }, collection, null);
}

/// Decoded definition owns its strings in the caller arena before the point
/// buffer expires. Read failures remain distinct from a missing schema.
pub fn loadSource(allocator: std.mem.Allocator, source: read_view.Source, collection: []const u8, work: ?*read_view.Work) !schema.Definition {
    const address = try key(allocator, collection);
    defer allocator.free(address);
    var buffer: [read_view.value_capacity]u8 = undefined;
    const entry = try source.getInto(address, &buffer, work) orelse return error.SchemaNotFound;
    try source.checkJson(allocator, entry.value);
    return decode(allocator, entry.value);
}

// Catalog edition 3 is canonical for shallow, semantic and nested definitions.
const NestedField = struct {
    name: []const u8,
    primitive: schema.Primitive,
    required: bool = false,
    nullable: bool = false,
    unique: bool = false,
    max_len: ?[]const u8 = null,
    min: ?[]const u8 = null,
    max: ?[]const u8 = null,
    semantic: ?schema.Semantic = null,
    object_fields: ?[]const NestedField = null,
    array_element: ?*const NestedField = null,
};

fn text(object: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = object.get(name) orelse return error.InvalidDefinition;
    if (value != .string) return error.InvalidDefinition;
    return value.string;
}
fn boolean(object: std.json.ObjectMap, name: []const u8) !bool {
    const value = object.get(name) orelse return false;
    if (value != .bool) return error.InvalidDefinition;
    return value.bool;
}
fn optionalText(object: std.json.ObjectMap, name: []const u8) !?[]const u8 {
    const value = object.get(name) orelse return null;
    if (value == .null) return null;
    if (value != .string) return error.InvalidDefinition;
    return value.string;
}
fn only(object: std.json.ObjectMap, names: []const []const u8) !void {
    for (object.keys()) |key_name| {
        var found = false;
        for (names) |name| if (std.mem.eql(u8, key_name, name)) {
            found = true;
            break;
        };
        if (!found) return error.InvalidDefinition;
    }
}
fn decodeNested(a: std.mem.Allocator, value: std.json.Value) !schema.Definition {
    try only(value.object, &.{ "format", "id", "version", "fields" });
    const version = wire.parseDecimal(try text(value.object, "version")) catch return error.InvalidDefinition;
    if (version == 0) return error.InvalidDefinition;
    const raw = value.object.get("fields") orelse return error.InvalidDefinition;
    var count: usize = 0;
    const definition: schema.Definition = .{ .id = try a.dupe(u8, try text(value.object, "id")), .version = version, .fields = try decodeRules(a, raw, 0, &count) };
    try schema.validateDefinition(definition);
    return definition;
}
fn decodeRules(a: std.mem.Allocator, raw: std.json.Value, depth: usize, count: *usize) anyerror![]const schema.Field {
    if (raw != .array) return error.InvalidDefinition;
    if (depth > schema.max_rule_depth or raw.array.items.len > 256) return error.ValidationLimitExceeded;
    const fields = try a.alloc(schema.Field, raw.array.items.len);
    for (raw.array.items, fields) |value, *field| field.* = try decodeRule(a, value, depth, count);
    return fields;
}
fn decodeRule(a: std.mem.Allocator, value: std.json.Value, depth: usize, count: *usize) anyerror!schema.Field {
    if (depth > schema.max_rule_depth or count.* == schema.max_rules) return error.ValidationLimitExceeded;
    count.* += 1;
    if (value != .object) return error.InvalidDefinition;
    const object = value.object;
    try only(object, &.{ "name", "primitive", "required", "nullable", "unique", "max_len", "min", "max", "semantic", "object_fields", "array_element" });
    const primitive = std.meta.stringToEnum(schema.Primitive, try text(object, "primitive")) orelse return error.InvalidDefinition;
    var field: schema.Field = .{ .name = try a.dupe(u8, try text(object, "name")), .primitive = primitive, .required = try boolean(object, "required"), .nullable = try boolean(object, "nullable"), .unique = try boolean(object, "unique"), .max_len = if (try optionalText(object, "max_len")) |n| std.math.cast(usize, try wire.parseDecimal(n)) orelse return error.InvalidDefinition else null, .min = if (try optionalText(object, "min")) |n| try wire.parseSignedInteger(n) else null, .max = if (try optionalText(object, "max")) |n| try wire.parseSignedInteger(n) else null };
    if (object.get("semantic")) |semantic| if (semantic != .null) {
        if (semantic != .object) return error.InvalidDefinition;
        try only(semantic.object, &.{ "role", "critical" });
        field.semantic = .{ .role = try a.dupe(u8, try text(semantic.object, "role")), .critical = try boolean(semantic.object, "critical") };
    };
    if (object.get("object_fields")) |children| if (children != .null) {
        field.object_fields = try decodeRules(a, children, depth + 1, count);
    };
    if (object.get("array_element")) |element| if (element != .null) {
        const rule = try a.create(schema.Field);
        rule.* = try decodeRule(a, element, depth + 1, count);
        field.array_element = rule;
    };
    return field;
}
fn encodeRules(a: std.mem.Allocator, fields: []const schema.Field) anyerror![]const NestedField {
    const out = try a.alloc(NestedField, fields.len);
    for (fields, out) |field, *encoded| {
        encoded.* = .{ .name = field.name, .primitive = field.primitive, .required = field.required, .nullable = field.nullable, .unique = field.unique, .semantic = field.semantic, .max_len = if (field.max_len) |n| try std.fmt.allocPrint(a, "{d}", .{n}) else null, .min = if (field.min) |n| try std.fmt.allocPrint(a, "{d}", .{n}) else null, .max = if (field.max) |n| try std.fmt.allocPrint(a, "{d}", .{n}) else null };
        if (field.object_fields) |children| encoded.object_fields = try encodeRules(a, children);
        if (field.array_element) |element| encoded.array_element = &(try encodeRules(a, &.{element.*}))[0];
    }
    return out;
}
fn encodeNested(allocator: std.mem.Allocator, definition: schema.Definition) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const version_text = try std.fmt.allocPrint(a, "{d}", .{definition.version});
    const fields = try encodeRules(a, definition.fields);
    const bytes = try std.json.Stringify.valueAlloc(allocator, .{ .format = "3", .id = definition.id, .version = version_text, .fields = fields }, .{ .emit_null_optional_fields = false });
    errdefer allocator.free(bytes);
    if (bytes.len > max_bytes) return error.SchemaTooLarge;
    return bytes;
}
