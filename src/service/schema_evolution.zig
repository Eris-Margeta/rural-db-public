//! Expand-only schema evolution, versioned catalog codec, and upcast-on-read.
//!
//! Format-3 catalog records carry a canonical positive decimal `version` string.
//! Version 1 encodes byte-for-byte identically to `model/catalog.zig`.
//! Updating an existing collection schema is strictly expand-only:
//!   - `id` must match the active definition.
//!   - `version` must advance sequentially (`existing.version + 1`).
//!   - Every existing field must be retained with identical rules.
//!   - At least one new field must be added, and every added field must be
//!     optional (`required == false`).
//! Existing documents are not rewritten; reads preserve each document's stored
//! `schema_version` while validating/upcasting against the active schema.

const std = @import("std");
const schema = @import("../model/schema.zig");
const catalog = @import("../model/catalog.zig");
const document = @import("../model/document.zig");
const state = @import("../engine/state.zig");
const read_view = @import("../engine/read_view.zig");

pub const max_bytes = catalog.max_bytes;

pub const EvolutionError = error{
    SchemaIdMismatch,
    SchemaVersionDowngrade,
    SchemaVersionNotSequential,
    SchemaFieldRemoved,
    SchemaFieldModified,
    SchemaRequiredFieldAdded,
    SchemaNoExpansion,
    SchemaVersionMismatch,
    DocumentSchemaMismatch,
};

/// Decodes a canonical format-3 schema definition with version >= 1.
/// Allocations, including partial error results, belong to the caller arena.
pub fn decode(allocator: std.mem.Allocator, encoded: []const u8) !schema.Definition {
    return catalog.decode(allocator, encoded);
}

/// Encodes a canonical format-3 schema definition with version >= 1.
/// Returns one owned byte slice; frees all temporary allocations on every path.
pub fn encode(allocator: std.mem.Allocator, definition: schema.Definition) ![]u8 {
    return catalog.encode(allocator, definition);
}

pub fn load(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8) !schema.Definition {
    return catalog.load(allocator, snapshot, collection);
}

pub fn loadSource(allocator: std.mem.Allocator, source: read_view.Source, collection: []const u8, work: ?*read_view.Work) !schema.Definition {
    return catalog.loadSource(allocator, source, collection, work);
}

pub fn loadOptional(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, collection: []const u8) !?schema.Definition {
    return loadOptionalSource(allocator, .{ .ram = snapshot }, collection, null);
}

pub fn loadOptionalSource(allocator: std.mem.Allocator, source: read_view.Source, collection: []const u8, work: ?*read_view.Work) !?schema.Definition {
    return loadSource(allocator, source, collection, work) catch |err| switch (err) {
        error.SchemaNotFound => null,
        else => return err,
    };
}

/// Validates that transitioning from `existing` to `next` is a strictly
/// expand-only evolution: same schema ID, next sequential version, all
/// existing fields preserved identically, and at least one new optional field.
pub fn validateExpandOnly(existing: schema.Definition, next: schema.Definition) (schema.Error || EvolutionError || error{SchemaExists})!void {
    try schema.validateDefinition(existing);
    try schema.validateDefinition(next);
    if (!std.mem.eql(u8, existing.id, next.id)) return error.SchemaIdMismatch;
    if (next.version == existing.version) return error.SchemaExists;
    if (next.version < existing.version) return error.SchemaVersionDowngrade;
    const expected_version = std.math.add(u64, existing.version, 1) catch return error.SchemaVersionNotSequential;
    if (next.version != expected_version) return error.SchemaVersionNotSequential;

    for (existing.fields) |old_field| {
        const new_field = findField(next.fields, old_field.name) orelse return error.SchemaFieldRemoved;
        if (!fieldEql(old_field, new_field)) return error.SchemaFieldModified;
    }

    var added: usize = 0;
    for (next.fields) |new_field| {
        if (findField(existing.fields, new_field.name) == null) {
            if (new_field.required) return error.SchemaRequiredFieldAdded;
            added += 1;
        }
    }
    if (added == 0) return error.SchemaNoExpansion;
}

/// Upcasts/validates a decoded document for read delivery under the active
/// collection schema `definition`.
///
/// Under expand-only evolution every newly added field is optional, so an older
/// document body already conforms to `definition` without synthesizing null
/// values (which would violate non-nullable optional fields and alter `exists`
/// semantics). The stored per-document `header.schema_version` is preserved.
pub fn upcastOnRead(decoded: document.Decoded, definition: schema.Definition, projected: bool) (schema.Error || EvolutionError)!document.Decoded {
    if (decoded.header.schema_version == 0 or decoded.header.schema_version > definition.version) {
        return error.SchemaVersionMismatch;
    }
    if (decoded.header.schema_version == definition.version) {
        return decoded;
    }
    if (!std.mem.eql(u8, decoded.header.schema_id, definition.id)) {
        return error.DocumentSchemaMismatch;
    }
    if (!projected) {
        try schema.validate(definition, decoded.body);
    } else {
        try schema.validateDefinition(definition);
        if (decoded.body != .object) return error.InvalidDefinition;
        for (decoded.body.object.keys(), decoded.body.object.values()) |name, value| {
            const field = findField(definition.fields, name) orelse return error.UnknownField;
            try schema.validateValue(field, value);
        }
    }
    return decoded;
}

fn findField(fields: []const schema.Field, name: []const u8) ?schema.Field {
    for (fields) |field| {
        if (std.mem.eql(u8, field.name, name)) return field;
    }
    return null;
}

fn semanticEql(a: ?schema.Semantic, b: ?schema.Semantic) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return a.?.critical == b.?.critical and std.mem.eql(u8, a.?.role, b.?.role);
}

fn objectFieldsEql(a: ?[]const schema.Field, b: ?[]const schema.Field) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    const left = a.?;
    const right = b.?;
    if (left.len != right.len) return false;
    for (left) |lf| {
        const rf = findField(right, lf.name) orelse return false;
        if (!fieldEql(lf, rf)) return false;
    }
    return true;
}

fn arrayElementEql(a: ?*const schema.Field, b: ?*const schema.Field) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return fieldEql(a.?.*, b.?.*);
}

fn fieldEql(a: schema.Field, b: schema.Field) bool {
    return std.mem.eql(u8, a.name, b.name) and
        a.primitive == b.primitive and
        a.required == b.required and
        a.nullable == b.nullable and
        a.unique == b.unique and
        a.max_len == b.max_len and
        a.min == b.min and
        a.max == b.max and
        semanticEql(a.semantic, b.semantic) and
        objectFieldsEql(a.object_fields, b.object_fields) and
        arrayElementEql(a.array_element, b.array_element);
}

test "version 1 encoding matches catalog byte-for-byte and version 2 roundtrips" {
    const a = std.testing.allocator;
    const v1: schema.Definition = .{
        .id = "note",
        .version = 1,
        .fields = &.{.{ .name = "title", .primitive = .string, .required = true }},
    };
    const cat_bytes = try catalog.encode(a, v1);
    defer a.free(cat_bytes);
    const evo_v1 = try encode(a, v1);
    defer a.free(evo_v1);
    try std.testing.expectEqualStrings(cat_bytes, evo_v1);

    const v2: schema.Definition = .{
        .id = "note",
        .version = 2,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true },
            .{ .name = "tag", .primitive = .string, .required = false, .nullable = true, .max_len = 64 },
        },
    };
    const evo_v2 = try encode(a, v2);
    defer a.free(evo_v2);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try decode(arena.allocator(), evo_v2);
    try std.testing.expectEqualDeep(v2, decoded);

    try std.testing.expectError(error.InvalidDefinition, decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"note\",\"version\":\"0\",\"fields\":[]}"));
    try std.testing.expectError(error.InvalidDefinition, decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"note\",\"version\":\"02\",\"fields\":[]}"));
}

test "validateExpandOnly admits optional field additions and refuses all breaking changes" {
    const v1: schema.Definition = .{
        .id = "item",
        .version = 1,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 128 },
            .{ .name = "score", .primitive = .integer, .min = 0, .max = 100 },
        },
    };
    // Valid expansion: adds optional field, preserves existing fields (even reordered).
    const v2_ok: schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = &.{
            .{ .name = "score", .primitive = .integer, .min = 0, .max = 100 },
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 128 },
            .{ .name = "tag", .primitive = .string, .required = false },
        },
    };
    try validateExpandOnly(v1, v2_ok);

    // Refused: schema id changed.
    var bad = v2_ok;
    bad.id = "other";
    try std.testing.expectError(error.SchemaIdMismatch, validateExpandOnly(v1, bad));

    // Refused: same version.
    bad = v2_ok;
    bad.version = 1;
    try std.testing.expectError(error.SchemaExists, validateExpandOnly(v1, bad));

    // Refused: version downgrade.
    try std.testing.expectError(error.SchemaVersionDowngrade, validateExpandOnly(v2_ok, v1));

    // Refused: skipped version.
    bad = v2_ok;
    bad.version = 3;
    try std.testing.expectError(error.SchemaVersionNotSequential, validateExpandOnly(v1, bad));

    // Refused: field removed.
    const removed: schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 128 },
            .{ .name = "tag", .primitive = .string },
        },
    };
    try std.testing.expectError(error.SchemaFieldRemoved, validateExpandOnly(v1, removed));

    // Refused: existing field type modified.
    const type_changed: schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 128 },
            .{ .name = "score", .primitive = .string },
            .{ .name = "tag", .primitive = .string },
        },
    };
    try std.testing.expectError(error.SchemaFieldModified, validateExpandOnly(v1, type_changed));

    // Refused: existing field constraint tightened.
    const bound_changed: schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 64 },
            .{ .name = "score", .primitive = .integer, .min = 0, .max = 100 },
            .{ .name = "tag", .primitive = .string },
        },
    };
    try std.testing.expectError(error.SchemaFieldModified, validateExpandOnly(v1, bound_changed));

    // Refused: added required field.
    const added_required: schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true, .max_len = 128 },
            .{ .name = "score", .primitive = .integer, .min = 0, .max = 100 },
            .{ .name = "category", .primitive = .string, .required = true },
        },
    };
    try std.testing.expectError(error.SchemaRequiredFieldAdded, validateExpandOnly(v1, added_required));

    // Refused: no fields added.
    const no_expansion: schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = v1.fields,
    };
    try std.testing.expectError(error.SchemaNoExpansion, validateExpandOnly(v1, no_expansion));
}

test "upcastOnRead validates older version documents and preserves stored schema_version" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v2: schema.Definition = .{
        .id = "note",
        .version = 2,
        .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true },
            .{ .name = "tag", .primitive = .string, .required = false },
        },
    };
    const v1_raw = "{\"id\":\"d1\",\"collection\":\"notes\",\"schema_id\":\"note\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"notes\",\"body\":{\"title\":\"hello\"},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
    const decoded = try document.decode(a, v1_raw);
    const upcasted = try upcastOnRead(decoded, v2, false);
    try std.testing.expectEqual(@as(u64, 1), upcasted.header.schema_version);
    try std.testing.expectEqualStrings("hello", upcasted.body.object.get("title").?.string);
    try std.testing.expect(upcasted.body.object.get("tag") == null);

    // Projected v1 body omitting required field validates present fields only.
    const projected_raw = "{\"id\":\"d1\",\"collection\":\"notes\",\"schema_id\":\"note\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"notes\",\"body\":{},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
    const proj_decoded = try document.decode(a, projected_raw);
    _ = try upcastOnRead(proj_decoded, v2, true);
    try std.testing.expectError(error.MissingRequired, upcastOnRead(proj_decoded, v2, false));

    // Future schema_version > active definition is refused.
    const future_raw = "{\"id\":\"d2\",\"collection\":\"notes\",\"schema_id\":\"note\",\"schema_version\":3,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"notes\",\"body\":{\"title\":\"future\"},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
    try std.testing.expectError(error.SchemaVersionMismatch, upcastOnRead(try document.decode(a, future_raw), v2, false));

    // Mismatched schema_id on older version is refused.
    const wrong_id_raw = "{\"id\":\"d3\",\"collection\":\"notes\",\"schema_id\":\"other\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"notes\",\"body\":{\"title\":\"bad\"},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
    try std.testing.expectError(error.DocumentSchemaMismatch, upcastOnRead(try document.decode(a, wrong_id_raw), v2, false));
}
