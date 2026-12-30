//! Canonical request encoding for the versioned transaction interface.
//! The definitions below specify the transaction fields.

const std = @import("std");
const types = @import("transaction_types.zig");

const magic = "RTX1";
pub const version = types.version;
const max_request_bytes = types.max_request;
const digest_domain = "rural.transaction.request/1\x00";
pub const Error = error{ Malformed, RequestTooLarge, UnknownOperation, VersionUnsupported, MissingCompare, OutOfMemory };

/// Check an in-memory request without allocating.
pub fn validate(request: types.Request) Error!void {
    var codec: Codec(.measure) = .{};
    var value = request;
    try codec.request(&value);
}

/// The caller owns the returned buffer.
pub fn encode(a: std.mem.Allocator, request: types.Request) Error![]u8 {
    var measure: Codec(.measure) = .{};
    var value = request;
    try measure.request(&value);

    const bytes = try a.alloc(u8, measure.offset);
    errdefer a.free(bytes);
    var writer: Codec(.encode) = .{ .output = bytes };
    try writer.request(&value);
    return bytes;
}

/// Preflight the complete wire request before allocating row arrays. The input
/// bytes must remain immutable and alive while the decoded request is in use.
/// Use an arena for the decoded arrays, including after an allocation failure.
pub fn decode(a: std.mem.Allocator, bytes: []const u8) Error!types.Request {
    if (bytes.len > max_request_bytes) return error.RequestTooLarge;
    var check: Codec(.preflight) = .{ .input = bytes };
    var value: types.Request = undefined;
    try check.request(&value);

    var reader: Codec(.decode) = .{ .input = bytes, .allocator = a };
    try reader.request(&value);
    return value;
}

/// Hash the exact canonical request bytes with the request domain prefix.
pub fn digest(bytes: []const u8) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(digest_domain);
    hash.update(bytes);
    return hash.finalResult();
}

// The same field walk checks ordering and values in all four passes. Only
// encode writes the output buffer, and only decode allocates typed rows.
const Mode = enum { measure, encode, preflight, decode };

fn Codec(comptime mode: Mode) type {
    return struct {
        const Self = @This();
        const reading = mode == .preflight or mode == .decode;

        input: []const u8 = &.{},
        output: []u8 = &.{},
        allocator: ?std.mem.Allocator = null,
        offset: usize = 0,
        scope: types.Scope = undefined,
        previous_key: ?[]const u8 = null,
        previous_id: ?types.Id = null,
        previous_sequence: u64 = 0,
        // Compare/write merge and explicit ReadAt cursor validation need only
        // these borrowed key views, even in preflight.
        checked_keys: [types.max_keys][]const u8 = undefined,
        checked_count: usize = 0,
        compare_index: usize = 0,

        fn advance(self: *Self, len: usize) Error!usize {
            if (len > max_request_bytes - self.offset) return error.RequestTooLarge;
            const start = self.offset;
            self.offset += len;
            if (reading and self.offset > self.input.len) return error.Malformed;
            return start;
        }

        fn fixed(self: *Self, comptime len: usize, value: *[len]u8) Error!void {
            const start = try self.advance(len);
            if (reading) value.* = self.input[start..][0..len].*;
            if (mode == .encode) self.output[start..][0..len].* = value.*;
        }

        fn int(self: *Self, comptime T: type, value: *T) Error!void {
            const len = @sizeOf(T);
            const start = try self.advance(len);
            if (reading) value.* = std.mem.readInt(T, self.input[start..][0..len], .little);
            if (mode == .encode) std.mem.writeInt(T, self.output[start..][0..len], value.*, .little);
        }

        fn tag(self: *Self, value: anytype) Error!void {
            const T = @typeInfo(@TypeOf(value)).pointer.child;
            const Int = @typeInfo(T).@"enum".tag_type;
            var code: Int = if (reading) undefined else @intFromEnum(value.*);
            try self.int(Int, &code);
            if (reading) value.* = std.enums.fromInt(T, code) orelse return error.Malformed;
        }

        fn count(self: *Self, size: usize, max: usize) Error!usize {
            if (!reading and size > max) return error.RequestTooLarge;
            var len: u32 = if (reading) undefined else @intCast(size);
            try self.int(u32, &len);
            if (len > max) return error.RequestTooLarge;
            return len;
        }

        fn string(self: *Self, value: *[]const u8, max: usize) Error!void {
            const len = try self.count(if (reading) 0 else value.len, max);
            const start = try self.advance(len);
            if (reading) value.* = self.input[start..][0..len];
            if (mode == .encode) @memcpy(self.output[start..][0..len], value.*);
        }

        fn optional(self: *Self, comptime len: usize, value: *?[len]u8) Error!void {
            var present: u8 = if (reading) undefined else @intFromBool(value.* != null);
            try self.int(u8, &present);
            switch (present) {
                0 => if (reading) {
                    value.* = null;
                },
                1 => {
                    var bytes: [len]u8 = if (reading) undefined else value.*.?;
                    try self.fixed(len, &bytes);
                    if (reading) value.* = bytes;
                },
                else => return error.Malformed,
            }
        }

        fn vector(
            self: *Self,
            comptime T: type,
            values: *[]const T,
            max: usize,
            comptime row: fn (*Self, *T) Error!void,
        ) Error!void {
            const len = try self.count(if (reading) 0 else values.len, max);
            const items: []T = if (mode == .decode and len != 0)
                try self.allocator.?.alloc(T, len)
            else
                &.{};
            for (0..len) |i| {
                var value: T = if (reading) undefined else values.*[i];
                try row(self, &value);
                if (mode == .decode) items[i] = value;
            }
            if (reading) values.* = items;
        }

        fn request(self: *Self, value: *types.Request) Error!void {
            var label = magic.*;
            try self.fixed(magic.len, &label);
            if (!std.mem.eql(u8, &label, magic)) return error.Malformed;
            var wire_version = version;
            try self.int(u16, &wire_version);
            if (wire_version != version) return error.VersionUnsupported;
            var opcode: u16 = if (reading) undefined else @intFromEnum(std.meta.activeTag(value.*));
            try self.int(u16, &opcode);
            const operation = std.enums.fromInt(types.Operation, opcode) orelse return error.UnknownOperation;

            if (!reading) self.scope = value.scope();
            try self.fixed(16, &self.scope.store_id);
            try self.fixed(16, &self.scope.tenant_id);
            try self.fixed(16, &self.scope.domain_id);

            switch (operation) {
                inline else => |op| {
                    const name = @tagName(op);
                    const Payload = @FieldType(types.Request, name);
                    var payload: Payload = if (reading) undefined else @field(value.*, name);
                    payload.scope = self.scope;
                    try @field(Self, name)(self, &payload);
                    if (mode == .decode) value.* = @unionInit(types.Request, name, payload);
                },
            }
            if (reading and self.offset != self.input.len) return error.Malformed;
        }

        fn address(self: *Self, value: *types.Hash) Error!void {
            try self.fixed(34, value);
            try checkAddress(value);
        }

        fn optionalAddress(self: *Self, value: *?types.Hash) Error!void {
            try self.optional(34, value);
            if (value.*) |*hash| try checkAddress(hash);
        }

        fn checkAddress(value: *const types.Hash) Error!void {
            if (value[0] != 0x1e or value[1] != 0x20) return error.Malformed;
        }

        fn optionalString(self: *Self, value: *?[]const u8, max: usize) Error!void {
            var present: u8 = if (reading) undefined else @intFromBool(value.* != null);
            try self.int(u8, &present);
            switch (present) {
                0 => if (reading) {
                    value.* = null;
                },
                1 => {
                    var bytes: []const u8 = if (reading) undefined else value.*.?;
                    try self.string(&bytes, max);
                    if (reading) value.* = bytes;
                },
                else => return error.Malformed,
            }
        }

        fn increasingKey(self: *Self, value: []const u8) Error!void {
            if (value.len == 0) return error.Malformed;
            if (self.previous_key) |previous| {
                if (std.mem.order(u8, previous, value) != .lt) return error.Malformed;
            }
            self.previous_key = value;
        }

        fn increasingId(self: *Self, value: types.Id) Error!void {
            if (self.previous_id) |previous| {
                if (std.mem.order(u8, &previous, &value) != .lt) return error.Malformed;
            }
            self.previous_id = value;
        }

        fn recordKey(self: *Self, bytes: []const u8) void {
            self.checked_keys[self.checked_count] = bytes;
            self.checked_count += 1;
        }

        fn feature(self: *Self, value: *[]const u8) Error!void {
            try self.string(value, types.max_stream);
            try self.increasingKey(value.*);
        }

        fn key(self: *Self, value: *[]const u8) Error!void {
            try self.string(value, types.max_key);
            try self.increasingKey(value.*);
            self.recordKey(value.*);
        }

        fn describe(self: *Self, value: *types.Describe) Error!void {
            try self.vector([]const u8, &value.required, types.max_features, feature);
            try self.int(u16, &value.reader_floor);
            try self.int(u16, &value.writer_floor);
        }

        fn expected(self: *Self, value: *types.Expected) Error!void {
            try self.key(&value.key);
            try self.int(u64, &value.generation);
            try self.optionalAddress(&value.address);
            if (value.generation == 0 and value.address != null) return error.Malformed;
        }

        fn write(self: *Self, value: *types.Write) Error!void {
            try self.string(&value.key, types.max_key);
            try self.increasingKey(value.key);
            try self.optionalAddress(&value.address);

            while (self.compare_index < self.checked_count) : (self.compare_index += 1) {
                switch (std.mem.order(u8, self.checked_keys[self.compare_index], value.key)) {
                    .lt => continue,
                    .eq => return,
                    .gt => break,
                }
            }
            return error.MissingCompare;
        }

        fn fact(self: *Self, value: *types.Fact) Error!void {
            try self.string(&value.stream, types.max_stream);
            try self.int(u64, &value.sequence);
            try self.int(u16, &value.kind);
            try self.int(u16, &value.schema);
            try self.address(&value.payload);
            if (value.stream.len == 0 or value.sequence == 0 or value.kind == 0 or value.schema == 0)
                return error.Malformed;
            if (self.previous_key) |stream| {
                switch (std.mem.order(u8, stream, value.stream)) {
                    .lt => {},
                    .eq => if (value.sequence <= self.previous_sequence or value.sequence - self.previous_sequence != 1)
                        return error.Malformed,
                    .gt => return error.Malformed,
                }
            }
            self.previous_key = value.stream;
            self.previous_sequence = value.sequence;
        }

        fn pin(self: *Self, value: *types.Pin) Error!void {
            try self.fixed(16, &value.id);
            try self.increasingId(value.id);
            try self.tag(&value.kind);
            try self.address(&value.root);
            try self.fixed(16, &value.owner);
            try self.tag(&value.op);
        }

        fn location(self: *Self, value: *?types.grants.Location) Error!void {
            var code: u8 = if (reading) undefined else if (value.*) |present|
                switch (present) {
                    .device => 1,
                    .provider => 2,
                }
            else
                0;
            try self.int(u8, &code);
            switch (code) {
                0 => if (reading) {
                    value.* = null;
                },
                1, 2 => {
                    var id: types.Id = if (reading) undefined else switch (value.*.?) {
                        .device, .provider => |id| id,
                    };
                    try self.fixed(16, &id);
                    if (reading) value.* = if (code == 1) .{ .device = id } else .{ .provider = id };
                },
                else => return error.Malformed,
            }
        }

        const AllocationCode = enum(u8) { reserve = 1, subdivide = 2, spend = 3, return_unused = 4, close = 5 };

        fn allocation(self: *Self, value: *types.grants.Allocation) Error!void {
            if (reading) {
                value.scope = self.scope;
            } else if (!value.scope.eql(self.scope)) return error.Malformed;
            try self.fixed(16, &value.resource.account_id);
            try self.fixed(16, &value.resource.unit_id);
            try self.location(&value.resource.location);
            try self.fixed(16, &value.reservation_id);
            try self.optional(16, &value.parent_reservation_id);
            try self.int(u64, &value.previous_generation);
            var code: AllocationCode = if (reading) undefined else switch (value.operation) {
                inline else => |op| @field(AllocationCode, @tagName(op)),
            };
            try self.tag(&code);
            if (reading) value.operation = switch (code) {
                inline else => |op| @field(types.grants.Operation, @tagName(op)),
            };
            try self.int(u64, &value.quantity);
        }

        fn commit(self: *Self, value: *types.Commit) Error!void {
            try self.fixed(16, &value.client);
            try self.int(u64, &value.serial);
            try self.int(u64, &value.epoch);
            if (value.serial == 0 or value.epoch == 0) return error.Malformed;
            try self.vector(types.Expected, &value.expected, types.max_keys, expected);
            self.previous_key = null;
            try self.vector(types.Write, &value.writes, types.max_keys, write);
            self.previous_key = null;
            try self.vector(types.Fact, &value.facts, types.max_facts, fact);
            try self.vector(types.Pin, &value.pins, types.max_pins, pin);
            try self.vector(types.grants.Allocation, &value.allocations, types.max_allocations, allocation);
            try self.address(&value.reply);
        }

        fn resolve(self: *Self, value: *types.Resolve) Error!void {
            try self.fixed(16, &value.client);
            try self.int(u64, &value.serial);
            if (value.serial == 0) return error.Malformed;
            try self.fixed(32, &value.digest);
        }

        fn retire(self: *Self, value: *types.Retire) Error!void {
            try self.fixed(16, &value.client);
            try self.int(u64, &value.through);
            try self.int(u64, &value.expected_floor);
            if (value.through == 0 or value.expected_floor > value.through) return error.Malformed;
        }

        fn credit(self: *Self, value: *u32) Error!void {
            try self.int(u32, value);
            if (value.* > types.max_credit) return error.RequestTooLarge;
            if (value.* == 0) return error.Malformed;
        }

        fn watch(self: *Self, value: *types.Watch) Error!void {
            try self.fixed(16, &value.life);
            try self.int(u64, &value.after);
            try self.vector([]const u8, &value.interests, types.max_keys, key);
            try self.credit(&value.credit);
        }

        const Selector = enum(u8) { keys = 1, prefix = 2 };

        fn read_at(self: *Self, value: *types.ReadAt) Error!void {
            try self.int(u64, &value.generation);
            var selector: Selector = if (reading) undefined else if (value.prefix != null) .prefix else .keys;
            try self.tag(&selector);
            switch (selector) {
                .keys => {
                    if (reading) value.prefix = null;
                    try self.vector([]const u8, &value.keys, types.max_keys, key);
                    if (self.checked_count == 0) return error.Malformed;
                },
                .prefix => {
                    if (reading) value.keys = &.{};
                    if (value.keys.len != 0) return error.Malformed;
                    var prefix: []const u8 = if (reading) undefined else value.prefix.?;
                    try self.string(&prefix, types.max_key);
                    if (reading) value.prefix = prefix;
                },
            }
            try self.optionalString(&value.cursor, types.max_key);
            if (value.cursor) |cursor| {
                if (cursor.len == 0) return error.Malformed;
                switch (selector) {
                    .keys => for (self.checked_keys[0..self.checked_count]) |checked| {
                        if (std.mem.eql(u8, cursor, checked)) break;
                    } else return error.Malformed,
                    .prefix => if (!std.mem.startsWith(u8, cursor, value.prefix.?)) return error.Malformed,
                }
            }
            try self.credit(&value.credit);
        }

        fn floor(self: *Self, value: *types.Floor) Error!void {
            try self.fixed(16, &value.client);
            try self.increasingId(value.client);
            try self.int(u64, &value.through);
        }

        fn checkpoint(self: *Self, value: *types.Checkpoint) Error!void {
            try self.int(u64, &value.generation);
            try self.vector(types.Floor, &value.floors, types.max_floors, floor);
        }
    };
}

const test_scope: types.Scope = .{
    .store_id = @splat(1),
    .tenant_id = @splat(2),
    .domain_id = @splat(3),
};
const test_hash: types.Hash = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(0x5a));
const test_commit: types.Commit = .{
    .scope = test_scope,
    .client = @splat(4),
    .serial = 1,
    .epoch = 2,
    .expected = &.{
        .{ .key = "a", .generation = 0 },
        .{ .key = "z", .generation = 5, .address = test_hash },
    },
    .writes = &.{.{ .key = "z" }},
    .facts = &.{
        .{ .stream = "s", .sequence = 7, .kind = 2, .schema = 1, .payload = test_hash },
        .{ .stream = "s", .sequence = 8, .kind = 2, .schema = 1, .payload = test_hash },
        .{ .stream = "t", .sequence = 1, .kind = 3, .schema = 2, .payload = test_hash },
    },
    .pins = &.{.{ .id = @splat(9), .kind = .rlo1, .root = test_hash, .owner = @splat(6), .op = .acquire }},
    .allocations = &.{
        .{
            .scope = test_scope,
            .resource = .{ .account_id = @splat(5), .unit_id = @splat(6), .location = .{ .provider = @splat(7) } },
            .reservation_id = @splat(8),
            .parent_reservation_id = @splat(9),
            .previous_generation = 2,
            .operation = .spend,
            .quantity = 9876543210,
        },
        .{
            .scope = test_scope,
            .resource = .{ .account_id = @splat(5), .unit_id = @splat(6), .location = .{ .provider = @splat(7) } },
            .reservation_id = @splat(8),
            .parent_reservation_id = @splat(9),
            .previous_generation = 3,
            .operation = .return_unused,
            .quantity = 2,
        },
    },
    .reply = test_hash,
};

test "transaction wire round-trip all operations and every truncation" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const requests = [_]types.Request{
        .{ .describe = .{ .scope = test_scope, .required = &.{ "pins", "read-at" } } },
        .{ .commit = test_commit },
        .{ .resolve = .{ .scope = test_scope, .client = @splat(4), .serial = 13, .digest = @splat(8) } },
        .{ .retire = .{ .scope = test_scope, .client = @splat(4), .through = 12, .expected_floor = 8 } },
        .{ .watch = .{ .scope = test_scope, .life = @splat(5), .after = 21, .interests = &.{"xy"}, .credit = 1 } },
        .{ .read_at = .{ .scope = test_scope, .generation = 21, .keys = &.{ "aa", "z" }, .cursor = "aa", .credit = 1024 } },
        .{ .read_at = .{ .scope = test_scope, .generation = 21, .prefix = "z", .cursor = "za", .credit = 128 } },
        .{ .checkpoint = .{ .scope = test_scope, .generation = 21, .floors = &.{.{ .client = @splat(4), .through = 17 }} } },
    };
    for (requests) |request| {
        try validate(request);
        const bytes = try encode(a, request);
        defer a.free(bytes);
        for (0..bytes.len) |end| {
            try std.testing.expectError(error.Malformed, decode(std.testing.failing_allocator, bytes[0..end]));
        }
        const decoded = try decode(arena.allocator(), bytes);
        try std.testing.expectEqualDeep(request, decoded);
        const reencoded = try encode(a, decoded);
        defer a.free(reencoded);
        try std.testing.expectEqualSlices(u8, bytes, reencoded);
    }
}

test "transaction wire rejects bad headers and trailing bytes before allocation" {
    const a = std.testing.allocator;
    const bytes = try encode(a, .{ .commit = test_commit });
    defer a.free(bytes);
    var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    const check = fail.allocator();
    bytes[0] = 'r';
    try std.testing.expectError(error.Malformed, decode(check, bytes));
    bytes[0] = 'R';
    bytes[4] = 2;
    try std.testing.expectError(error.VersionUnsupported, decode(check, bytes));
    bytes[4] = 1;
    bytes[6] = 0xff;
    try std.testing.expectError(error.UnknownOperation, decode(check, bytes));
    bytes[6] = 1;
    const trailing = try std.mem.concat(a, u8, &.{ bytes, "x" });
    defer a.free(trailing);
    try std.testing.expectError(error.Malformed, decode(check, trailing));
    try std.testing.expect(!fail.has_induced_failure);
    try std.testing.expectError(error.OutOfMemory, decode(check, bytes));
    try std.testing.expect(fail.has_induced_failure);
}

test "transaction wire rejects malformed ordering, values and missing comparisons" {
    var value = test_commit;
    value.expected = &.{test_commit.expected[0]};
    try std.testing.expectError(error.MissingCompare, validate(.{ .commit = value }));
    value = test_commit;
    value.expected = &.{ test_commit.expected[1], test_commit.expected[0] };
    try std.testing.expectError(error.Malformed, validate(.{ .commit = value }));
    value = test_commit;
    value.writes = &.{ test_commit.writes[0], test_commit.writes[0] };
    try std.testing.expectError(error.Malformed, validate(.{ .commit = value }));
    value = test_commit;
    value.facts = &.{ test_commit.facts[1], test_commit.facts[0] };
    try std.testing.expectError(error.Malformed, validate(.{ .commit = value }));
    value = test_commit;
    value.pins = &.{ test_commit.pins[0], test_commit.pins[0] };
    try std.testing.expectError(error.Malformed, validate(.{ .commit = value }));
    value = test_commit;
    var wrong_scope = value.allocations[0];
    wrong_scope.scope.domain_id[0] = 0;
    value.allocations = &.{wrong_scope};
    try std.testing.expectError(error.Malformed, validate(.{ .commit = value }));
    try std.testing.expectError(error.Malformed, validate(.{
        .read_at = .{ .scope = test_scope, .generation = 1, .prefix = "z", .cursor = "a", .credit = 1 },
    }));

    const a = std.testing.allocator;
    const bytes = try encode(a, .{ .commit = test_commit });
    defer a.free(bytes);
    const expected_first_start = 8 + 48 + 16 + 8 + 8 + 4;
    const expected_second_start = expected_first_start + 4 + 1 + 8 + 1;
    const write_key = expected_second_start + 4 + 1 + 8 + 1 + 34 + 4 + 4;
    var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    bytes[write_key] = 'm';
    try std.testing.expectError(error.MissingCompare, decode(fail.allocator(), bytes));
    bytes[write_key] = 'z';
    bytes[expected_first_start + 4 + 1 + 8] = 2;
    try std.testing.expectError(error.Malformed, decode(fail.allocator(), bytes));
    bytes[expected_first_start + 4 + 1 + 8] = 0;
    bytes[bytes.len - 34] = 0x12;
    try std.testing.expectError(error.Malformed, decode(fail.allocator(), bytes));
    try std.testing.expect(!fail.has_induced_failure);
}

test "transaction wire refuses the message, collection and field limits" {
    const a = std.testing.allocator;
    const over_limit = try a.alloc(u8, types.max_request + 1);
    defer a.free(over_limit);
    try std.testing.expectError(error.RequestTooLarge, decode(std.testing.failing_allocator, over_limit));

    const bytes = try encode(a, .{ .commit = test_commit });
    defer a.free(bytes);
    const expected_count = 8 + 48 + 16 + 8 + 8;
    bytes[expected_count] = types.max_keys + 1;
    try std.testing.expectError(error.RequestTooLarge, decode(std.testing.failing_allocator, bytes));

    const key_bytes: [types.max_key + 1]u8 = @splat('x');
    try std.testing.expectError(error.RequestTooLarge, validate(.{
        .read_at = .{ .scope = test_scope, .generation = 1, .prefix = &key_bytes, .credit = 1 },
    }));
    try std.testing.expectError(error.RequestTooLarge, validate(.{
        .read_at = .{ .scope = test_scope, .generation = 1, .prefix = "", .credit = types.max_credit + 1 },
    }));
}

test "transaction wire digest binds exact bytes and has a stable domain" {
    const a = std.testing.allocator;
    const bytes = try encode(a, .{ .describe = .{ .scope = test_scope } });
    defer a.free(bytes);
    const expected = magic.* ++ .{ 1, 0, 0, 1 } ++ test_scope.store_id ++ test_scope.tenant_id ++
        test_scope.domain_id ++ .{ 0, 0, 0, 0, 1, 0, 1, 0 };
    try std.testing.expectEqualSlices(u8, &expected, bytes);
    const before = digest(bytes);
    var known: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&known, "cc5341663b438b3dc4a966e2670e2a9e7beef88fbbed519d7d5ec504040bca6f");
    try std.testing.expectEqual(known, before);
    bytes[8] ^= 1;
    try std.testing.expect(!std.mem.eql(u8, &before, &digest(bytes)));
    bytes[8] ^= 1;
    bytes[60] = 2;
    try std.testing.expect(!std.mem.eql(u8, &before, &digest(bytes)));
}
