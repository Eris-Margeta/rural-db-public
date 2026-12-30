//! Derived unique-index validation. The engine snapshot remains authoritative.

const std = @import("std");
const document = @import("document.zig");
const schema = @import("schema.zig");
const catalog = @import("catalog.zig");
const state = @import("../engine/state.zig");
const read = @import("../engine/read_view.zig");
pub const secondary = @import("secondary_index.zig");

pub const Error = error{UniqueViolation};
pub const Limits = struct { max_visited: usize = 100_000 };

/// The catalog bytes are read from the same pinned root as documents. Encoding
/// both definitions gives exact canonical identity across every field option.
pub fn requireStoredSchema(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8, supplied: schema.Definition) !state.Hash {
    var unused: [0]u8 = .{};
    return requireStoredSchemaSource(allocator, .{ .ram = snapshot }, collection, supplied, &unused, null);
}
pub fn requireStoredSchemaSource(allocator: std.mem.Allocator, source: read.Source, collection: []const u8, supplied: schema.Definition, point_buffer: []u8, physical: ?*read.Work) !state.Hash {
    const key = try catalog.key(allocator, collection);
    defer allocator.free(key);
    const entry = (try source.getInto(key, point_buffer, physical)) orelse return error.SchemaNotFound;
    const raw = entry.value;
    try source.checkJson(allocator, raw);
    const stored = try catalog.decode(allocator, raw);
    const stored_bytes = try catalog.encode(allocator, stored);
    defer allocator.free(stored_bytes);
    const supplied_bytes = try catalog.encode(allocator, supplied);
    defer allocator.free(supplied_bytes);
    if (!std.mem.eql(u8, stored_bytes, supplied_bytes)) return error.SchemaMismatch;
    var digest: state.Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    return digest;
}

pub fn validateUnique(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, definition: schema.Definition, collection: []const u8, id: []const u8, body: std.json.Value) !void {
    return validateUniqueBounded(allocator, snapshot, definition, collection, id, body, .{});
}

/// The caller validates definition/body first. Every iterator entry consumes
/// the scan budget, including other namespaces; no unique fields means no scan.
pub fn validateUniqueBounded(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, definition: schema.Definition, collection: []const u8, id: []const u8, body: std.json.Value, limits: Limits) !void {
    var needed = false;
    for (definition.fields) |field| if (field.unique) {
        needed = true;
        break;
    };
    if (!needed) return;
    var iterator = snapshot.iterator();
    defer iterator.deinit();
    var visited: usize = 0;
    while (iterator.next()) |entry| {
        if (visited == limits.max_visited) return error.LimitExceeded;
        visited += 1;
        if (!std.mem.startsWith(u8, entry.key, document.namespace)) continue;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const other = document.decode(arena.allocator(), entry.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        if (!std.mem.eql(u8, other.header.collection, collection) or std.mem.eql(u8, other.header.id, id) or other.header.deleted) continue;
        for (definition.fields) |field| {
            if (!field.unique) continue;
            const candidate = body.object.get(field.name) orelse continue;
            const existing = other.body.object.get(field.name) orelse continue;
            if (scalarEqual(candidate, existing)) return error.UniqueViolation;
        }
    }
}

/// Schemas permit unique indexes only on scalar fields, so composite JSON
/// equality is intentionally unavailable at this layer.
fn scalarEqual(left: std.json.Value, right: std.json.Value) bool {
    if ((left == .integer or left == .number_string) and (right == .integer or right == .number_string)) {
        const a = schema.integerValue(left) catch return false;
        const b = schema.integerValue(right) catch return false;
        return a == b;
    }
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    return switch (left) {
        .null => true,
        .bool => |value| value == right.bool,
        .integer => |value| value == right.integer,
        .float => |value| value == right.float,
        .number_string => |value| std.mem.eql(u8, value, right.number_string),
        .string => |value| std.mem.eql(u8, value, right.string),
        .object, .array => false,
    };
}
