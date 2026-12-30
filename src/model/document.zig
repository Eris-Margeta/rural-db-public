//! Canonical ordinary-document envelope. The durable engine stores its encoded
//! bytes; this module owns validation and conversion at the product boundary.

const std = @import("std");
const wire = @import("../product/wire.zig");

pub const namespace = "document/";
pub const max_document_bytes: usize = 64 * 1024;

pub const Error = error{
    ReservedNamespace,
    InvalidDocument,
    DocumentTooLarge,
    MissingBody,
};

pub const Header = struct {
    id: []const u8,
    collection: []const u8,
    schema_id: []const u8,
    schema_version: u64,
    revision: u64,
    owner_id: []const u8,
    scope_id: []const u8,
    /// Preserved verbatim across body edits. This module does not interpret it.
    semantics: std.json.Value = .null,
    /// Preserved verbatim across body edits. This module does not interpret it.
    provenance: std.json.Value = .null,
    deleted: bool = false,
};

pub fn validateAddress(collection: []const u8, id: []const u8) (wire.Error || Error)!void {
    try wire.validateIdentifier(collection);
    try wire.validateIdentifier(id);
    if (std.mem.startsWith(u8, collection, "_") or std.mem.eql(u8, collection, "schemas") or
        std.mem.eql(u8, collection, "relations") or std.mem.eql(u8, collection, "events") or
        std.mem.eql(u8, collection, "metrics") or std.mem.eql(u8, collection, "compass") or
        std.mem.eql(u8, collection, "grants") or std.mem.eql(u8, collection, "ledger") or
        std.mem.eql(u8, collection, "mandates") or std.mem.eql(u8, collection, "intentions")) return error.ReservedNamespace;
}

pub fn key(allocator: std.mem.Allocator, collection: []const u8, id: []const u8) ![]u8 {
    try validateAddress(collection, id);
    // '%' is forbidden by identifier validation, so this escape is injective.
    var size = namespace.len + collection.len + 1 + id.len;
    for (collection) |byte| if (byte == '/') {
        size += 2;
    };
    for (id) |byte| if (byte == '/') {
        size += 2;
    };
    const bytes = try allocator.alloc(u8, size);
    @memcpy(bytes[0..namespace.len], namespace);
    var offset = namespace.len;
    for ([_][]const u8{ collection, id }, 0..) |part, index| {
        if (index != 0) {
            bytes[offset] = '/';
            offset += 1;
        }
        for (part) |byte| {
            if (byte == '/') {
                @memcpy(bytes[offset..][0..3], "%2F");
                offset += 3;
            } else {
                bytes[offset] = byte;
                offset += 1;
            }
        }
    }
    std.debug.assert(offset == bytes.len);
    return bytes;
}

/// Pure canonical key validation with bounded temporary decoded addresses.
/// Only uppercase %2F is an escape; the existing encoder owns round-trip form.
pub fn validateKey(allocator: std.mem.Allocator, encoded: []const u8) !void {
    if (!std.mem.startsWith(u8, encoded, namespace) or encoded.len > namespace.len + 961) return error.InvalidDocument;
    var parts = std.mem.splitScalar(u8, encoded[namespace.len..], '/');
    const collection = parts.next() orelse return error.InvalidDocument;
    const id = parts.next() orelse return error.InvalidDocument;
    if (parts.next() != null) return error.InvalidDocument;
    var storage: [2][160]u8 = undefined;
    var lengths: [2]usize = .{ 0, 0 };
    for ([_][]const u8{ collection, id }, 0..) |part, part_index| {
        var offset: usize = 0;
        while (offset < part.len) {
            if (lengths[part_index] == storage[part_index].len) return error.InvalidIdentifier;
            const byte = part[offset];
            if (byte == '%') {
                if (!std.mem.startsWith(u8, part[offset..], "%2F")) return error.InvalidDocument;
                storage[part_index][lengths[part_index]] = '/';
                offset += 3;
            } else {
                storage[part_index][lengths[part_index]] = byte;
                offset += 1;
            }
            lengths[part_index] += 1;
        }
    }
    const canonical = try key(allocator, storage[0][0..lengths[0]], storage[1][0..lengths[1]]);
    defer allocator.free(canonical);
    if (!std.mem.eql(u8, encoded, canonical)) return error.InvalidDocument;
}

/// Checks the decoded envelope against an already validated requested address.
pub fn matchesAddress(header: Header, collection: []const u8, id: []const u8) bool {
    return std.mem.eql(u8, header.collection, collection) and std.mem.eql(u8, header.id, id);
}

pub fn parseBody(allocator: std.mem.Allocator, bytes: []const u8) !std.json.Value {
    if (bytes.len > max_document_bytes) return error.DocumentTooLarge;
    const value = try std.json.parseFromSliceLeaky(std.json.Value, allocator, bytes, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_document_bytes,
        .allocate = .alloc_always,
        .parse_numbers = false,
    });
    if (value != .object) return error.InvalidDocument;
    return value;
}

// std.json.Value asks for allocated tokens even with alloc_if_needed. This
// complete-input adapter lets its unchanged parser retain slices of `bytes`
// when no unescaping is needed; escaped tokens still use `allocator`.
const BorrowedToken = union(enum) {
    object_begin,
    object_end,
    array_begin,
    array_end,
    true,
    false,
    null,
    end_of_document,
    allocated_number: []const u8,
    allocated_string: []const u8,
};

const BorrowedSource = struct {
    scanner: std.json.Scanner,
    pub const NextError = std.json.Scanner.NextError;
    pub const PeekError = std.json.Scanner.PeekError;
    pub const AllocError = std.json.Scanner.AllocError;

    fn init(allocator: std.mem.Allocator, bytes: []const u8) BorrowedSource {
        return .{ .scanner = std.json.Scanner.initCompleteInput(allocator, bytes) };
    }

    pub fn nextAllocMax(self: *BorrowedSource, allocator: std.mem.Allocator, _: std.json.AllocWhen, max_value_len: usize) AllocError!BorrowedToken {
        const token = try self.scanner.nextAllocMax(allocator, .alloc_if_needed, max_value_len);
        return switch (token) {
            .number => |value| .{ .allocated_number = value },
            .allocated_number => |value| .{ .allocated_number = value },
            .string => |value| .{ .allocated_string = value },
            .allocated_string => |value| .{ .allocated_string = value },
            .object_begin => .object_begin,
            .object_end => .object_end,
            .array_begin => .array_begin,
            .array_end => .array_end,
            .true => .true,
            .false => .false,
            .null => .null,
            .end_of_document => .end_of_document,
            else => unreachable, // Complete-input nextAllocMax has no partial tokens.
        };
    }
};

fn parseBorrowedBody(allocator: std.mem.Allocator, bytes: []const u8) !std.json.Value {
    if (bytes.len > max_document_bytes) return error.DocumentTooLarge;
    var source = BorrowedSource.init(allocator, bytes);
    defer source.scanner.deinit();
    const value = try std.json.Value.jsonParse(allocator, &source, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_document_bytes,
        .allocate = .alloc_if_needed,
        .parse_numbers = false,
    });
    if ((try source.scanner.next()) != .end_of_document) return error.UnexpectedToken;
    if (value != .object) return error.InvalidDocument;
    return value;
}

pub fn encode(allocator: std.mem.Allocator, header: Header, body: std.json.Value) ![]u8 {
    if (body != .object) return error.InvalidDocument;
    const value = .{
        .id = header.id,
        .collection = header.collection,
        .schema_id = header.schema_id,
        .schema_version = header.schema_version,
        .revision = header.revision,
        .owner_id = header.owner_id,
        .scope_id = header.scope_id,
        .body = body,
        .semantics = header.semantics,
        .provenance = header.provenance,
        .deleted = header.deleted,
    };
    const encoded = try std.json.Stringify.valueAlloc(allocator, value, .{});
    errdefer allocator.free(encoded);
    if (encoded.len > max_document_bytes) return error.DocumentTooLarge;
    return encoded;
}

pub const Decoded = struct {
    value: std.json.Value,
    header: Header,
    body: std.json.Value,
};

pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) !Decoded {
    return decodedFromValue(try parseBody(allocator, bytes));
}

/// Decodes a complete immutable document without copying plain strings and
/// number text. `bytes` and `allocator` storage must outlive the returned
/// value; callers must copy retained fields before either storage is released.
pub fn decodeBorrowed(allocator: std.mem.Allocator, bytes: []const u8) !Decoded {
    return decodedFromValue(try parseBorrowedBody(allocator, bytes));
}

fn decodedFromValue(value: std.json.Value) !Decoded {
    const object = value.object;
    const body = object.get("body") orelse return error.MissingBody;
    if (body != .object) return error.InvalidDocument;
    const id = stringField(object, "id") orelse return error.InvalidDocument;
    const collection = stringField(object, "collection") orelse return error.InvalidDocument;
    const schema_id = stringField(object, "schema_id") orelse return error.InvalidDocument;
    const owner_id = stringField(object, "owner_id") orelse return error.InvalidDocument;
    const scope_id = stringField(object, "scope_id") orelse return error.InvalidDocument;
    const schema_version = integerField(object, "schema_version") orelse return error.InvalidDocument;
    const revision = integerField(object, "revision") orelse return error.InvalidDocument;
    const deleted = boolField(object, "deleted") orelse return error.InvalidDocument;
    return .{ .value = value, .body = body, .header = .{ .id = id, .collection = collection, .schema_id = schema_id, .schema_version = schema_version, .revision = revision, .owner_id = owner_id, .scope_id = scope_id, .semantics = object.get("semantics") orelse .null, .provenance = object.get("provenance") orelse .null, .deleted = deleted } };
}

fn stringField(object: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = object.get(name) orelse return null;
    return if (value == .string) value.string else null;
}
fn integerField(object: std.json.ObjectMap, name: []const u8) ?u64 {
    const value = object.get(name) orelse return null;
    const text = switch (value) {
        .integer => |n| return if (n >= 0) @intCast(n) else null,
        .number_string => |n| n,
        else => return null,
    };
    return std.fmt.parseInt(u64, text, 10) catch null;
}
fn boolField(object: std.json.ObjectMap, name: []const u8) ?bool {
    const value = object.get(name) orelse return null;
    return if (value == .bool) value.bool else null;
}
