//! Bounded, executable-code-free query representation.
const std = @import("std");
const wire = @import("../product/wire.zig");
const schema = @import("../model/schema.zig");

pub const Comparison = enum { eq, ne, lt, lte, gt, gte };
pub const Predicate = union(enum) {
    array_contains: struct { field: []const u8, value: std.json.Value },
    in: struct { field: []const u8, values: []const std.json.Value },
    compare: struct { operator: Comparison, field: []const u8, value: std.json.Value },
    exists: []const u8,
    compare_path: struct { path: []const []const u8, operator: Comparison, value: std.json.Value },
    exists_path: []const []const u8,
};
pub const Sort = struct { field: []const u8, descending: bool = false };
pub const Aggregate = enum { count, sum, group_count };
pub const Plan = struct {
    aggregate: ?Aggregate = null,
    group_field: ?[]const u8 = null,
    aggregate_field: ?[]const u8 = null,
    aggregate_path: ?[]const []const u8 = null,
    branch_id: u64,
    collection: []const u8,
    predicates: []const Predicate = &.{},
    projection: []const []const u8 = &.{},
    sort: ?Sort = null,
    limit: usize,
};
pub const Limits = struct { max_predicates: usize = 32, max_projection: usize = 64, max_limit: usize = 200 };
pub const Error = error{ InvalidBranch, InvalidPlan, InvalidPath, UnsupportedPathSemantics, LimitExceeded };

pub fn validate(value: Plan, limits: Limits) !void {
    if (value.branch_id == 0 or value.branch_id == 2) return error.InvalidBranch;
    try wire.validateIdentifier(value.collection);
    if (value.aggregate != null) {
        if (value.limit != 0 or value.sort != null or value.projection.len != 0) return error.InvalidPlan;
    } else if (value.limit == 0 or value.limit > limits.max_limit) return error.LimitExceeded;
    if (value.aggregate == .group_count) {
        try fieldName(value.group_field orelse return error.InvalidPlan);
    } else if (value.group_field != null) return error.InvalidPlan;
    if (value.aggregate == .sum) {
        if ((value.aggregate_field == null) == (value.aggregate_path == null)) return error.InvalidPlan;
        if (value.aggregate_field) |field| try fieldName(field);
        if (value.aggregate_path) |path| try validatePath(path);
    } else if (value.aggregate_field != null or value.aggregate_path != null) return error.InvalidPlan;
    if (value.predicates.len > limits.max_predicates or value.projection.len > limits.max_projection) return error.LimitExceeded;
    for (value.predicates) |predicate| switch (predicate) {
        .array_contains => |member| {
            try fieldName(member.field);
            if (!scalar(member.value)) return error.InvalidPlan;
            if (member.value == .integer or member.value == .number_string or member.value == .float) _ = try integerValue(member.value);
        },
        .in => |members| {
            try fieldName(members.field);
            if (members.values.len > 16) return error.LimitExceeded;
            for (members.values) |member| switch (member) {
                .null, .bool, .string => {},
                .integer, .number_string => {
                    _ = try integerValue(member);
                },
                .float => return error.UnsupportedNumber,
                .array, .object => return error.InvalidPlan,
            };
        },
        .exists => |field| try fieldName(field),
        .compare => |comparison| {
            try fieldName(comparison.field);
            if (!scalar(comparison.value)) return error.InvalidPlan;
            switch (comparison.value) {
                .integer, .number_string, .float => {
                    _ = try integerValue(comparison.value);
                },
                else => {},
            }
        },
        .exists_path => |path| try validatePath(path),
        .compare_path => |comparison| {
            try validatePath(comparison.path);
            if (!scalar(comparison.value)) return error.InvalidPlan;
            switch (comparison.value) {
                .integer, .number_string, .float => {
                    _ = try integerValue(comparison.value);
                },
                else => {},
            }
        },
    };
    for (value.projection) |field| try fieldName(field);
    if (value.sort) |sort| try fieldName(sort.field);
}

pub fn hash(value: Plan) [32]u8 {
    var digest = std.crypto.hash.sha2.Sha256.init(.{});
    digest.update(if (value.aggregate == .group_count) "rural/query-group-count/v1" else if (value.aggregate == .sum) "rural/query-sum/v1" else if (value.aggregate == .count) "rural/query-count/v1" else "rural/query-plan/v1");
    update(&digest, value.collection);
    updateInt(&digest, value.branch_id);
    updateInt(&digest, value.limit);
    for (value.predicates) |predicate| switch (predicate) {
        .array_contains => |member| {
            digest.update("array_contains/1");
            update(&digest, member.field);
            const canonical = if (member.value == .number_string) (if (integerValue(member.value)) |number| std.json.Value{ .integer = number } else |_| member.value) else member.value;
            hashValue(&digest, canonical);
        },
        .in => |members| {
            digest.update("I");
            update(&digest, members.field);
            updateInt(&digest, members.values.len);
            for (members.values) |member| hashValue(&digest, member);
        },
        .exists => |field| {
            digest.update("x");
            update(&digest, field);
        },
        .compare => |comparison| {
            digest.update("c");
            digest.update(@tagName(comparison.operator));
            update(&digest, comparison.field);
            hashValue(&digest, comparison.value);
        },
        .exists_path => |path| {
            digest.update("X");
            hashPath(&digest, path);
        },
        .compare_path => |comparison| {
            digest.update("C");
            digest.update(@tagName(comparison.operator));
            hashPath(&digest, comparison.path);
            hashValue(&digest, comparison.value);
        },
    };
    for (value.projection) |field| {
        digest.update("p");
        update(&digest, field);
    }
    if (value.sort) |sort| {
        digest.update("s");
        update(&digest, sort.field);
        digest.update(if (sort.descending) "1" else "0");
    }
    if (value.aggregate == .sum) {
        if (value.aggregate_field) |field| {
            digest.update("f");
            update(&digest, field);
        }
        if (value.aggregate_path) |path| {
            digest.update("P");
            hashPath(&digest, path);
        }
    }
    if (value.aggregate == .group_count) {
        digest.update("g");
        update(&digest, value.group_field.?);
    }
    return digest.finalResult();
}

pub fn hasMembership(value: Plan) bool {
    for (value.predicates) |predicate| if (predicate == .in or predicate == .array_contains) return true;
    return false;
}

pub fn hasArrayMembership(predicates: []const Predicate) bool {
    for (predicates) |predicate| if (predicate == .array_contains) return true;
    return false;
}

/// Borrowed array schema admission; the qualified proof owns these rules.
pub fn arrayField(member: @FieldType(Predicate, "array_contains"), definition: *const schema.Definition) !*const schema.Field {
    schema.validateDefinition(definition.*) catch return error.UnsupportedArraySemantics;
    for (definition.fields) |*field| if (std.mem.eql(u8, field.name, member.field)) {
        if (field.primitive != .array or field.max_len == null or field.max_len.? > 16) return error.UnsupportedArraySemantics;
        const element = field.array_element orelse return error.UnsupportedArraySemantics;
        if (element.primitive != .string and element.primitive != .integer and element.primitive != .boolean) return error.UnsupportedArraySemantics;
        if (member.value == .null) {
            if (!element.nullable) return error.UnsupportedArraySemantics;
        } else switch (element.primitive) {
            .string => if (member.value != .string) return error.UnsupportedArraySemantics,
            .boolean => if (member.value != .bool) return error.UnsupportedArraySemantics,
            .integer => {
                _ = integerValue(member.value) catch return error.UnsupportedArraySemantics;
            },
            .array, .object => unreachable,
        }
        return field;
    };
    return error.UnsupportedArraySemantics;
}

pub fn hasPaths(value: Plan) bool {
    if (value.aggregate == .sum and value.aggregate_path != null) return true;
    for (value.predicates) |predicate| switch (predicate) {
        .compare_path, .exists_path => return true,
        else => {},
    };
    return false;
}

/// Schema admission borrows the canonical definition and allocates nothing.
pub fn validatePaths(value: Plan, definition: *const schema.Definition) !void {
    if (!hasPaths(value)) return;
    schema.validateDefinition(definition.*) catch return error.UnsupportedPathSemantics;
    for (value.predicates) |predicate| {
        const path = switch (predicate) {
            .compare_path => |comparison| comparison.path,
            .exists_path => |segments| segments,
            else => continue,
        };
        try validateSchemaPath(path, definition, predicate == .exists_path, false);
    }
}

/// Scalar edit admission shares the query schema walk without retaining borrows.
pub fn validateScalarPath(path: []const []const u8, definition: *const schema.Definition) !void {
    schema.validateDefinition(definition.*) catch return error.UnsupportedPathSemantics;
    try validateSchemaPath(path, definition, false, false);
}

/// Integer selector admission borrows the canonical schema only for this call.
pub fn validateSum(value: Plan, definition: *const schema.Definition) !void {
    if (value.aggregate != .sum) return error.InvalidPlan;
    try validate(value, .{});
    schema.validateDefinition(definition.*) catch return error.UnsupportedPathSemantics;
    if (value.aggregate_path) |path| return validateSchemaPath(path, definition, false, true);
    const field = value.aggregate_field orelse return error.InvalidPlan;
    return validateSchemaPath(&.{field}, definition, false, true);
}

/// Group selectors share scalar schema admission, then require a nonnullable field.
pub fn validateGroupCount(value: Plan, definition: *const schema.Definition) !void {
    if (value.aggregate != .group_count) return error.InvalidPlan;
    try validate(value, .{});
    schema.validateDefinition(definition.*) catch return error.UnsupportedPathSemantics;
    const name = value.group_field.?;
    try validateSchemaPath(&.{name}, definition, false, false);
    for (definition.fields) |field| if (std.mem.eql(u8, name, field.name)) {
        if (!field.required or field.nullable) return error.UnsupportedPathSemantics;
        return;
    };
    return error.UnsupportedPathSemantics;
}

fn validateSchemaPath(path: []const []const u8, definition: *const schema.Definition, allow_object: bool, integer_only: bool) !void {
    try validatePath(path);
    var fields = definition.fields;
    for (path, 0..) |name, index| {
        var found: ?schema.Field = null;
        for (fields) |field| if (std.mem.eql(u8, name, field.name)) {
            found = field;
            break;
        };
        const field = found orelse return error.UnsupportedPathSemantics;
        if (index + 1 < path.len) {
            if (field.primitive != .object) return error.UnsupportedPathSemantics;
            fields = field.object_fields orelse return error.UnsupportedPathSemantics;
        } else {
            if (integer_only and field.primitive != .integer) return error.UnsupportedPathSemantics;
            switch (field.primitive) {
                .string, .integer, .boolean => {},
                .object => if (!allow_object) return error.UnsupportedPathSemantics,
                .array => return error.UnsupportedPathSemantics,
            }
        }
    }
}

fn validatePath(path: []const []const u8) !void {
    if (path.len == 0) return error.InvalidPath;
    if (path.len > 8) return error.LimitExceeded;
    for (path) |segment| wire.validateIdentifier(segment) catch return error.InvalidPath;
}
fn hashPath(digest: anytype, path: []const []const u8) void {
    updateInt(digest, path.len);
    for (path) |segment| update(digest, segment);
}

pub fn scalar(value: std.json.Value) bool {
    return switch (value) {
        .null, .bool, .integer, .float, .number_string, .string => true,
        .object, .array => false,
    };
}
fn fieldName(value: []const u8) !void {
    // Fields name literal top-level keys; a dot is not a traversal operator.
    if (value.len == 0) return error.InvalidPlan;
    try wire.validateIdentifier(value);
}
fn update(digest: anytype, value: []const u8) void {
    updateInt(digest, value.len);
    digest.update(value);
}
fn updateInt(digest: anytype, value: anytype) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, @intCast(value), .big);
    digest.update(&bytes);
}
fn hashValue(digest: anytype, value: std.json.Value) void {
    const tag: u8 = @intFromEnum(std.meta.activeTag(value));
    digest.update(&.{tag});
    switch (value) {
        .null => {},
        .bool => |v| digest.update(if (v) "1" else "0"),
        .integer => |v| {
            var buf: [32]u8 = undefined;
            digest.update(std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable);
        },
        .float => |v| {
            var buf: [64]u8 = undefined;
            digest.update(std.fmt.bufPrint(&buf, "{d}", .{v}) catch unreachable);
        },
        .number_string => |v| update(digest, v),
        .string => |v| update(digest, v),
        .object, .array => unreachable,
    }
}

/// Query arithmetic is exact signed i64; retrieval does not constrain stored JSON.
pub fn integerValue(value: std.json.Value) error{UnsupportedNumber}!i64 {
    const text = switch (value) {
        .integer => |n| return n,
        .number_string => |n| n,
        else => return error.UnsupportedNumber,
    };
    return wire.parseSignedInteger(text) catch error.UnsupportedNumber;
}

/// Internal document inventory request; raw positions confer no authority.
pub const DocumentPage = struct {
    branch_id: u64,
    collection: []const u8,
    after_key: ?[]const u8 = null,
};

/// Two collection selectors share the existing scalar predicate representation.
pub const JoinSide = struct { collection: []const u8, key: []const u8, predicates: []const Predicate = &.{} };
pub const JoinPlan = struct {
    branch_id: u64,
    left: JoinSide,
    right: JoinSide,
    /// Structural admission is also used by pure execution without schema proofs.
    pub fn validateStructure(self: JoinPlan) !void {
        if (std.mem.eql(u8, self.left.collection, self.right.collection)) return error.InvalidPlan;
        for ([_]JoinSide{ self.left, self.right }) |side| {
            try validate(.{ .branch_id = self.branch_id, .collection = side.collection, .predicates = side.predicates, .projection = &.{side.key}, .limit = 1 }, .{});
            for (side.predicates) |predicate| switch (predicate) {
                .compare, .exists, .in, .array_contains => {},
                .compare_path, .exists_path => return error.InvalidPlan,
            };
        }
    }
};
pub fn validateJoin(value: JoinPlan, left: *const schema.Definition, right: *const schema.Definition) !void {
    try value.validateStructure();
    const definitions = [_]*const schema.Definition{ left, right };
    var primitive: ?schema.Primitive = null;
    for ([_]JoinSide{ value.left, value.right }, definitions) |side, definition| {
        try validateGroupCount(.{ .branch_id = value.branch_id, .collection = side.collection, .aggregate = .group_count, .group_field = side.key, .limit = 0 }, definition);
        for (definition.fields) |field| if (std.mem.eql(u8, side.key, field.name)) {
            if (primitive) |prior| {
                if (prior != field.primitive) return error.UnsupportedPathSemantics;
            }
            primitive = field.primitive;
            break;
        };
    }
}

test "validate aggregate with non-zero limit returns InvalidPlan" {
    const plan = Plan{
        .aggregate = .count,
        .branch_id = 1,
        .collection = "c",
        .limit = 1,
    };
    try std.testing.expectError(error.InvalidPlan, validate(plan, .{}));
}

test "validate aggregate with sort returns InvalidPlan" {
    const plan = Plan{
        .aggregate = .count,
        .branch_id = 1,
        .collection = "c",
        .limit = 0,
        .sort = Sort{ .field = "f" },
    };
    try std.testing.expectError(error.InvalidPlan, validate(plan, .{}));
}

test "validate aggregate with projection returns InvalidPlan" {
    const plan = Plan{
        .aggregate = .count,
        .branch_id = 1,
        .collection = "c",
        .limit = 0,
        .projection = &.{"f"},
    };
    try std.testing.expectError(error.InvalidPlan, validate(plan, .{}));
}

test "validate aggregate with zero limit passes" {
    const plan = Plan{
        .aggregate = .count,
        .branch_id = 1,
        .collection = "c",
        .limit = 0,
    };
    try validate(plan, .{});
}
