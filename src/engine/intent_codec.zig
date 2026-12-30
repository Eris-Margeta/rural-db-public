//! Versioned, byte-preserving durable encoding of prepared state requests.
//! Payload slices borrow the input during decoding; only the mutation array is owned.

const std = @import("std");
const state = @import("state.zig");
const Allocator = std.mem.Allocator;
const magic = "RURALTX4";
const header_size = 120;

pub const Limits = struct {
    max_encoded_bytes: usize,
    max_mutations: usize,
    max_key_bytes: usize,
    max_value_bytes: usize,
};

pub const Error = Allocator.Error || error{
    TooLarge,
    InvalidHeader,
    InvalidKind,
    NonZeroReserved,
    Incomplete,
    TrailingBytes,
    TooManyMutations,
};

pub const Decoded = struct {
    allocator: Allocator,
    request: state.Request,
    mutations: ?[]state.Mutation = null,

    pub fn deinit(self: *Decoded) void {
        if (self.mutations) |mutations| self.allocator.free(mutations);
        self.* = undefined;
    }
};

pub fn encode(allocator: Allocator, request: state.Request, limits: Limits) Error![]u8 {
    if (request.receipt_epoch == 0) return error.InvalidHeader;
    var size: usize = header_size;
    switch (request.command) {
        .batch => |batch| {
            if (batch.mutations.len > limits.max_mutations or batch.mutations.len > std.math.maxInt(u32)) return error.TooManyMutations;
            size = try add(size, 20);
            for (batch.mutations) |mutation| {
                const entry = entryOf(mutation);
                try checkEntry(entry, limits);
                size = try add(size, try add(9, try add(entry.key.len, entry.value.len)));
            }
        },
        .fork => size = try add(size, 24),
        .drop, .advance_versions, .rotate_receipts, .complete_profile => size = try add(size, 16),
    }
    if (size > limits.max_encoded_bytes) return error.TooLarge;
    const bytes = try allocator.alloc(u8, size);
    @memset(bytes[0..header_size], 0);
    @memcpy(bytes[0..8], magic);
    std.mem.writeInt(u64, bytes[8..16], request.context.authorization_epoch, .little);
    std.mem.writeInt(u64, bytes[16..24], request.context.catalog_version, .little);
    @memcpy(bytes[24..40], &request.request_id);
    @memcpy(bytes[40..72], &request.request_hash);
    if (request.logical_request_hash) |logical| @memcpy(bytes[72..104], &logical);
    bytes[104] = @intFromEnum(std.meta.activeTag(request.command));
    bytes[105] = @intFromBool(request.logical_request_hash != null);
    std.mem.writeInt(u64, bytes[106..114], request.receipt_epoch, .little);
    var writer: CursorWriter = .{ .bytes = bytes, .offset = header_size };
    switch (request.command) {
        .batch => |batch| {
            writer.int(u64, batch.branch_id);
            writer.int(u64, batch.expected_head);
            writer.int(u32, @intCast(batch.mutations.len));
            for (batch.mutations) |mutation| {
                const entry = entryOf(mutation);
                writer.int(u8, @intFromEnum(std.meta.activeTag(mutation)));
                writer.int(u32, @intCast(entry.key.len));
                writer.int(u32, @intCast(entry.value.len));
                writer.slice(entry.key);
                writer.slice(entry.value);
            }
        },
        .fork => |fork| {
            writer.int(u64, fork.source_branch_id);
            writer.int(u64, fork.target_branch_id);
            writer.int(u64, fork.expected_source_head);
        },
        .drop => |drop| {
            writer.int(u64, drop.branch_id);
            writer.int(u64, drop.expected_head);
        },
        .complete_profile => |store_id| writer.slice(&store_id),
        .rotate_receipts => |rotation| {
            writer.int(u64, rotation.expected_active);
            writer.int(u64, rotation.new_floor);
        },
        .advance_versions => |versions| {
            writer.int(u64, versions.authorization_epoch);
            writer.int(u64, versions.catalog_version);
        },
    }
    std.debug.assert(writer.offset == bytes.len);
    return bytes;
}

pub fn decode(allocator: Allocator, bytes: []const u8, limits: Limits) Error!Decoded {
    if (bytes.len > limits.max_encoded_bytes) return error.TooLarge;
    if (bytes.len < header_size) return error.Incomplete;
    if (!std.mem.eql(u8, bytes[0..8], magic)) return error.InvalidHeader;
    if (bytes[105] > 1) return error.InvalidHeader;
    for (bytes[114..120]) |byte| if (byte != 0) return error.NonZeroReserved;
    const logical_hash: ?state.Hash = if (bytes[105] == 0) blk: {
        for (bytes[72..104]) |byte| if (byte != 0) return error.InvalidHeader;
        break :blk null;
    } else bytes[72..104].*;
    const epoch = std.mem.readInt(u64, bytes[106..114], .little);
    if (epoch == 0) return error.InvalidHeader;
    var request: state.Request = .{
        .receipt_epoch = epoch,
        .context = .{
            .authorization_epoch = std.mem.readInt(u64, bytes[8..16], .little),
            .catalog_version = std.mem.readInt(u64, bytes[16..24], .little),
        },
        .request_id = bytes[24..40].*,
        .request_hash = bytes[40..72].*,
        .logical_request_hash = logical_hash,
        .command = undefined,
    };
    var reader: CursorReader = .{ .bytes = bytes, .offset = header_size };
    var mutations: ?[]state.Mutation = null;
    errdefer if (mutations) |entries| allocator.free(entries);
    switch (bytes[104]) {
        1 => {
            const branch = try reader.int(u64);
            const head = try reader.int(u64);
            const count: usize = try reader.int(u32);
            if (count > limits.max_mutations) return error.TooManyMutations;
            // Every mutation has at least a nine-byte header; check before allocation.
            if (count > (bytes.len - reader.offset) / 9) return error.Incomplete;
            mutations = try allocator.alloc(state.Mutation, count);
            for (mutations.?) |*mutation| {
                const kind = try reader.int(u8);
                const key_length: usize = try reader.int(u32);
                const value_length: usize = try reader.int(u32);
                if (key_length > limits.max_key_bytes or value_length > limits.max_value_bytes) return error.TooLarge;
                const key = try reader.slice(key_length);
                const value = try reader.slice(value_length);
                mutation.* = switch (kind) {
                    1 => .{ .put = .{ .key = key, .value = value } },
                    2 => .{ .create = .{ .key = key, .value = value } },
                    3 => if (value.len == 0) .{ .delete = key } else return error.InvalidKind,
                    else => return error.InvalidKind,
                };
            }
            request.command = .{ .batch = .{ .branch_id = branch, .expected_head = head, .mutations = mutations.? } };
        },
        2 => request.command = .{ .fork = .{
            .source_branch_id = try reader.int(u64),
            .target_branch_id = try reader.int(u64),
            .expected_source_head = try reader.int(u64),
        } },
        3 => request.command = .{ .drop = .{ .branch_id = try reader.int(u64), .expected_head = try reader.int(u64) } },
        4 => request.command = .{ .advance_versions = .{
            .authorization_epoch = try reader.int(u64),
            .catalog_version = try reader.int(u64),
        } },
        6 => request.command = .{ .complete_profile = (try reader.slice(16))[0..16].* },
        5 => request.command = .{ .rotate_receipts = .{ .expected_active = try reader.int(u64), .new_floor = try reader.int(u64) } },
        else => return error.InvalidKind,
    }
    if (reader.offset != bytes.len) return error.TrailingBytes;
    return .{ .allocator = allocator, .request = request, .mutations = mutations };
}

fn add(a: usize, b: usize) Error!usize {
    return std.math.add(usize, a, b) catch error.TooLarge;
}

fn entryOf(mutation: state.Mutation) state.Entry {
    return switch (mutation) {
        .put, .create => |entry| entry,
        .delete => |key| .{ .key = key, .value = "" },
    };
}

fn checkEntry(entry: state.Entry, limits: Limits) Error!void {
    if (entry.key.len > limits.max_key_bytes or entry.value.len > limits.max_value_bytes or
        entry.key.len > std.math.maxInt(u32) or entry.value.len > std.math.maxInt(u32)) return error.TooLarge;
}

const CursorWriter = struct {
    bytes: []u8,
    offset: usize,

    fn int(self: *CursorWriter, comptime T: type, value: T) void {
        std.mem.writeInt(T, self.bytes[self.offset..][0..@sizeOf(T)], value, .little);
        self.offset += @sizeOf(T);
    }

    fn slice(self: *CursorWriter, bytes: []const u8) void {
        @memcpy(self.bytes[self.offset..][0..bytes.len], bytes);
        self.offset += bytes.len;
    }
};

const CursorReader = struct {
    bytes: []const u8,
    offset: usize,

    fn int(self: *CursorReader, comptime T: type) Error!T {
        const bytes = try self.slice(@sizeOf(T));
        return std.mem.readInt(T, bytes[0..@sizeOf(T)], .little);
    }

    fn slice(self: *CursorReader, len: usize) Error![]const u8 {
        if (len > self.bytes.len - self.offset) return error.Incomplete;
        const bytes = self.bytes[self.offset..][0..len];
        self.offset += len;
        return bytes;
    }
};

const test_limits: Limits = .{ .max_encoded_bytes = 4096, .max_mutations = 16, .max_key_bytes = 100, .max_value_bytes = 1000 };

fn testRequest(command: state.Command) state.Request {
    return .{ .receipt_epoch = 1, .context = .{ .authorization_epoch = 3, .catalog_version = 4 }, .request_id = .{9} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
}

test "intent codec preserves binary mutations and all command identities" {
    const mutations = [_]state.Mutation{
        .{ .put = .{ .key = "\x00\xff", .value = "\xff\xfe\x00" } },
        .{ .create = .{ .key = "project", .value = "{\"name\":\"RURAL\"}" } },
        .{ .delete = "removed" },
    };
    const commands = [_]state.Command{
        .{ .batch = .{ .branch_id = 7, .expected_head = 6, .mutations = &mutations } },
        .{ .fork = .{ .source_branch_id = 7, .target_branch_id = 8, .expected_source_head = 99 } },
        .{ .drop = .{ .branch_id = 8, .expected_head = 100 } },
        .{ .advance_versions = .{ .authorization_epoch = 9, .catalog_version = 10 } },
    };
    for (commands) |command| {
        const request = testRequest(command);
        const bytes = try encode(std.testing.allocator, request, test_limits);
        defer std.testing.allocator.free(bytes);
        var decoded = try decode(std.testing.allocator, bytes, test_limits);
        defer decoded.deinit();
        try std.testing.expectEqualDeep(request, decoded.request);
        try std.testing.expectEqual(request.request_hash, state.Engine.hashCommand(decoded.request.command));
        for (0..bytes.len) |len| try std.testing.expectError(error.Incomplete, decode(std.testing.allocator, bytes[0..len], test_limits));
    }
}

test "intent codec persists logical identity and rejects prior incompatible header" {
    var request = testRequest(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "island", .value = "rural" } }} } });
    request.logical_request_hash = .{5} ** 32;
    const bytes = try encode(std.testing.allocator, request, test_limits);
    defer std.testing.allocator.free(bytes);
    var decoded = try decode(std.testing.allocator, bytes, test_limits);
    defer decoded.deinit();
    try std.testing.expectEqualDeep(request, decoded.request);

    const legacy = try std.testing.allocator.dupe(u8, bytes);
    defer std.testing.allocator.free(legacy);
    @memcpy(legacy[0..8], "RURALTX1");
    try std.testing.expectError(error.InvalidHeader, decode(std.testing.allocator, legacy, test_limits));
}

test "intent codec rejects forged bounds and trailing data before applying anything" {
    const request = testRequest(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "a", .value = "b" } }} } });
    const bytes = try encode(std.testing.allocator, request, test_limits);
    defer std.testing.allocator.free(bytes);
    const appended = try std.mem.concat(std.testing.allocator, u8, &.{ bytes, "!" });
    defer std.testing.allocator.free(appended);
    try std.testing.expectError(error.TrailingBytes, decode(std.testing.allocator, appended, test_limits));
    bytes[119] = 1;
    try std.testing.expectError(error.NonZeroReserved, decode(std.testing.allocator, bytes, test_limits));
    bytes[119] = 0;
    std.mem.writeInt(u32, bytes[136..140], std.math.maxInt(u32), .little);
    try std.testing.expectError(error.TooManyMutations, decode(std.testing.allocator, bytes, test_limits));
    var limits = test_limits;
    limits.max_encoded_bytes = 80;
    try std.testing.expectError(error.TooLarge, encode(std.testing.allocator, request, limits));
}

test "intent codec allocation failures release all owned bytes" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, codecAllocationExercise, .{});
}

fn codecAllocationExercise(allocator: Allocator) !void {
    const request = testRequest(.{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "a", .value = "v" } }} } });
    const bytes = try encode(allocator, request, test_limits);
    defer allocator.free(bytes);
    var decoded = try decode(allocator, bytes, test_limits);
    defer decoded.deinit();
    try std.testing.expectEqualDeep(request, decoded.request);
}
