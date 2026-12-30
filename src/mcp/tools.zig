//! MCP tool catalog and capability boundary. Model arguments select only a
//! pre-authorized operation; they cannot supply a credential or widen scope.

const std = @import("std");

pub const Name = enum { catalog, query, context, expand, changes, transact };

pub const Scope = struct {
    branch_id: ?u64 = null,
    collection: ?[]const u8 = null,
    can_write: bool = false,
    authority_epoch: u64,
};

pub const Invocation = struct { name: Name, arguments: std.json.Value };

pub const Dispatcher = struct {
    context: ?*anyopaque = null,
    call: *const fn (?*anyopaque, Scope, Invocation) anyerror![]const u8,
};

pub fn parseName(value: []const u8) ?Name {
    inline for (std.meta.fields(Name)) |field| if (std.mem.eql(u8, value, field.name)) return @enumFromInt(field.value);
    return null;
}

pub fn permitted(scope: Scope, name: Name) bool {
    return name != .transact or scope.can_write;
}

/// Reject a caller-selected branch or collection that falls outside the issued
/// scope. Absence means the service's scoped default, never global access.
pub fn validateArguments(scope: Scope, arguments: std.json.Value) !void {
    if (arguments != .object) return error.InvalidArguments;
    if (arguments.object.get("branch_id")) |branch| {
        const branch_id = switch (branch) {
            .integer => |value| if (value >= 0) @as(u64, @intCast(value)) else return error.ScopeEscalation,
            .number_string => |value| std.fmt.parseInt(u64, value, 10) catch return error.ScopeEscalation,
            .string => |value| std.fmt.parseInt(u64, value, 10) catch return error.ScopeEscalation,
            else => return error.ScopeEscalation,
        };
        if (scope.branch_id == null or branch_id != scope.branch_id.?) return error.ScopeEscalation;
    }
    if (arguments.object.get("collection")) |collection| {
        if (collection != .string or scope.collection == null or !std.mem.eql(u8, collection.string, scope.collection.?)) return error.ScopeEscalation;
    }
}

pub fn descriptions() []const []const u8 {
    return &.{ "catalog", "query", "context", "expand", "changes", "transact" };
}

test "read-only scope cannot select write or another collection" {
    const scope: Scope = .{ .branch_id = 1, .collection = "projects", .authority_epoch = 4 };
    try std.testing.expect(!permitted(scope, .transact));
    try std.testing.expect(permitted(scope, .query));
    try validateArguments(scope, .{ .object = .{} });
}

pub const all = [_]Name{ .catalog, .query, .context, .expand, .changes, .transact };
/// Executable tool input schemas; configured scope is injected by the adapter,
/// never accepted as a model-provided credential.
pub fn inputSchema(name: Name) []const u8 {
    return switch (name) {
        .catalog => "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"kind\"],\"properties\":{\"kind\":{\"enum\":[\"schema\",\"metric\",\"collection\"]},\"name_prefix\":{\"type\":\"string\",\"maxLength\":64},\"limit\":{\"type\":\"string\",\"pattern\":\"^([1-9]|[1-9][0-9]|1[0-9]{2}|200)$\"}}}",
        .query => "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{\"limit\":{\"type\":\"string\",\"pattern\":\"^([1-9]|[1-9][0-9]|1[0-9]{2}|200)$\"},\"predicates\":{\"type\":\"array\",\"maxItems\":32,\"items\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"operator\",\"field\"],\"if\":{\"properties\":{\"operator\":{\"const\":\"exists\"}}},\"then\":{\"not\":{\"required\":[\"value\"]}},\"else\":{\"required\":[\"value\"]},\"properties\":{\"operator\":{\"enum\":[\"exists\",\"eq\",\"ne\",\"lt\",\"lte\",\"gt\",\"gte\"]},\"field\":{\"type\":\"string\"},\"value\":{\"type\":[\"string\",\"number\",\"boolean\",\"null\"]}}}},\"projection\":{\"type\":\"array\",\"maxItems\":64,\"items\":{\"type\":\"string\"}},\"sort\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"field\"],\"properties\":{\"field\":{\"type\":\"string\"},\"descending\":{\"type\":\"boolean\"}}}}}",
        .context => "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"purpose\"],\"properties\":{\"purpose\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":256},\"limit\":{\"type\":\"string\",\"pattern\":\"^([1-9]|[1-9][0-9]|1[0-9]{2}|200)$\"},\"max_facts\":{\"type\":\"string\",\"pattern\":\"^([1-9]|[12][0-9]|3[0-2])$\"},\"max_handles\":{\"type\":\"string\",\"pattern\":\"^([1-9]|1[0-6])$\"},\"predicates\":{\"type\":\"array\",\"maxItems\":32,\"items\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"operator\",\"field\"],\"if\":{\"properties\":{\"operator\":{\"const\":\"exists\"}}},\"then\":{\"not\":{\"required\":[\"value\"]}},\"else\":{\"required\":[\"value\"]},\"properties\":{\"operator\":{\"enum\":[\"exists\",\"eq\",\"ne\",\"lt\",\"lte\",\"gt\",\"gte\"]},\"field\":{\"type\":\"string\"},\"value\":{\"type\":[\"string\",\"number\",\"boolean\",\"null\"]}}}},\"projection\":{\"type\":\"array\",\"maxItems\":64,\"items\":{\"type\":\"string\"}},\"sort\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"field\"],\"properties\":{\"field\":{\"type\":\"string\"},\"descending\":{\"type\":\"boolean\"}}}}}",
        .expand => "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"handle\"],\"properties\":{\"handle\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":128},\"limit\":{\"type\":\"string\",\"pattern\":\"^([1-9]|[1-9][0-9]|1[0-9]{2}|200)$\"}}}",
        .changes => "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"plan_id\"],\"properties\":{\"plan_id\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64},\"cursor\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":256},\"limit\":{\"type\":\"string\",\"pattern\":\"^([1-9]|[1-9][0-9]|1[0-9]{2}|200)$\"}}}",
        else => "{\"type\":\"object\"}",
    };
}
