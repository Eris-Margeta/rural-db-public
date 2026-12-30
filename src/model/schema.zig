//! Bounded v1 schema validation for ordinary document bodies.

const std = @import("std");
const wire = @import("../product/wire.zig");

pub const Primitive = enum { string, integer, boolean, object, array };
pub const Semantic = struct { role: []const u8, critical: bool = false };
pub const Field = struct {
    object_fields: ?[]const Field = null,
    array_element: ?*const Field = null,
    semantic: ?Semantic = null,
    name: []const u8,
    primitive: Primitive,
    required: bool = false,
    nullable: bool = false,
    unique: bool = false,
    max_len: ?usize = null,
    min: ?i64 = null,
    max: ?i64 = null,
};
pub const Definition = struct { id: []const u8, version: u64, fields: []const Field };
pub const Error = error{ MissingRequired, TypeMismatch, NullNotAllowed, LengthOutOfRange, RangeOutOfRange, UnknownField, InvalidDefinition, UnsupportedCriticalSemantics, ValidationLimitExceeded };

pub const max_rule_depth = 8;
pub const max_rules = 512;
pub const max_value_depth = 16;
pub const max_values = 8192;

pub fn validate(definition: Definition, body: std.json.Value) Error!void {
    try validateDefinition(definition);
    if (body != .object) return error.InvalidDefinition;
    var values: usize = 0;
    // Recursive budgets apply when fields define nested rules; shallow object/array fields remain opaque.
    if (hasNested(definition.fields)) try countValues(body, 0, &values);
    try validateObject(definition.fields, body);
}

fn validateObject(fields: []const Field, body: std.json.Value) Error!void {
    if (body != .object) return error.TypeMismatch;
    for (fields) |field| {
        const value = body.object.get(field.name) orelse {
            if (field.required) return error.MissingRequired;
            continue;
        };
        try validateValue(field, value);
    }
    for (body.object.keys()) |name| {
        var known = false;
        for (fields) |field| if (std.mem.eql(u8, name, field.name)) {
            known = true;
            break;
        };
        if (!known) return error.UnknownField;
    }
}

pub fn hasNested(fields: []const Field) bool {
    for (fields) |field| if (field.object_fields != null or field.array_element != null) return true;
    return false;
}

fn countValues(value: std.json.Value, depth: usize, count: *usize) Error!void {
    if (depth > max_value_depth or count.* == max_values) return error.ValidationLimitExceeded;
    count.* += 1;
    switch (value) {
        .object => |object| for (object.values()) |child| try countValues(child, depth + 1, count),
        .array => |array| for (array.items) |child| try countValues(child, depth + 1, count),
        else => {},
    }
}

pub fn validateDefinition(definition: Definition) Error!void {
    wire.validateIdentifier(definition.id) catch return error.InvalidDefinition;
    if (definition.version == 0 or definition.fields.len > 256) return error.InvalidDefinition;
    var count: usize = 0;
    try validateRules(definition.fields, 0, &count);
}

fn validateRules(fields: []const Field, depth: usize, count: *usize) Error!void {
    if (depth > max_rule_depth or fields.len > 256) return error.ValidationLimitExceeded;
    for (fields, 0..) |field, i| {
        if (count.* == max_rules) return error.ValidationLimitExceeded;
        count.* += 1;
        if (depth != 0 and field.unique) return error.InvalidDefinition;
        if (field.object_fields != null and field.primitive != .object) return error.InvalidDefinition;
        if (field.array_element != null and field.primitive != .array) return error.InvalidDefinition;
        if (field.object_fields) |children| try validateRules(children, depth + 1, count);
        if (field.array_element) |element| {
            if (!std.mem.eql(u8, element.name, "element") or element.required) return error.InvalidDefinition;
            try validateRules(&.{element.*}, depth + 1, count);
        }
        wire.validateIdentifier(field.name) catch return error.InvalidDefinition;
        if (field.semantic) |semantic| {
            if (semantic.role.len == 0 or semantic.role.len > 64 or !std.unicode.utf8ValidateSlice(semantic.role)) return error.InvalidDefinition;
            for (semantic.role) |byte| if (byte <= 0x20 or byte == 0x7f) return error.InvalidDefinition;
            if (semanticPrimitive(semantic.role)) |primitive| if (field.primitive != primitive) return error.InvalidDefinition;
        }
        for (fields[0..i]) |prior| if (std.mem.eql(u8, prior.name, field.name)) return error.InvalidDefinition;
        if (field.primitive != .integer and (field.min != null or field.max != null)) return error.InvalidDefinition;
        if (field.min != null and field.max != null and field.min.? > field.max.?) return error.InvalidDefinition;
        if (field.max_len != null and field.primitive != .string and field.primitive != .array and field.primitive != .object) return error.InvalidDefinition;
        if (field.unique and (field.primitive == .array or field.primitive == .object)) return error.InvalidDefinition;
    }
}

pub fn integerValue(value: std.json.Value) Error!i64 {
    return switch (value) {
        .integer => |n| n,
        .number_string => |text| wire.parseSignedInteger(text) catch error.TypeMismatch,
        else => error.TypeMismatch,
    };
}

pub fn validateValue(field: Field, value: std.json.Value) Error!void {
    if (value == .null) {
        if (field.nullable) return;
        return error.NullNotAllowed;
    }
    const matches = switch (field.primitive) {
        .string => value == .string,
        .integer => value == .integer or value == .number_string,
        .boolean => value == .bool,
        .object => value == .object,
        .array => value == .array,
    };
    if (!matches) return error.TypeMismatch;
    if (field.max_len) |maximum| {
        const length = switch (value) {
            .string => |s| s.len,
            .array => |a| a.items.len,
            .object => |o| o.count(),
            else => unreachable, // validateDefinition restricts max_len to sized values.
        };
        if (length > maximum) return error.LengthOutOfRange;
    }
    if (field.object_fields) |children| try validateObject(children, value);
    if (field.array_element) |element| for (value.array.items) |child| try validateValue(element.*, child);
    if (field.primitive == .integer) {
        const number = try integerValue(value);
        if (field.min) |min| if (number < min) return error.RangeOutOfRange;
        if (field.max) |max| if (number > max) return error.RangeOutOfRange;
    }
}

/// Shared semantic interpretation never grants authority. Unknown roles remain
/// opaque; only known role/primitive compatibility is structurally checked.
pub fn semanticPrimitive(role: []const u8) ?Primitive {
    if (std.mem.eql(u8, role, "label") or std.mem.eql(u8, role, "title") or std.mem.eql(u8, role, "description")) return .string;
    if (std.mem.eql(u8, role, "quantity")) return .integer;
    if (std.mem.eql(u8, role, "flag")) return .boolean;
    return null;
}
pub fn requireWritable(definition: Definition) Error!void {
    try validateDefinition(definition);
    try writableRules(definition.fields);
}

fn writableRules(fields: []const Field) Error!void {
    for (fields) |field| {
        if (field.semantic) |semantic| if (semantic.critical and semanticPrimitive(semantic.role) == null) return error.UnsupportedCriticalSemantics;
        if (field.object_fields) |children| try writableRules(children);
        if (field.array_element) |element| try writableRules(&.{element.*});
    }
}
