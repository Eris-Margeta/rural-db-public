//! Shared logical request digest; unchanged rural/logical/1 semantics.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub fn logicalHash(a: Allocator, principal: []const u8, value: Value) ![32]u8 {
    if (value != .object) return error.InvalidRequest;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("rural/logical/1");
    hashBytes(&hash, principal);
    var logical = value;
    logical.object = try value.object.clone(a);
    defer logical.object.deinit(a);
    _ = logical.object.swapRemove("session_id");
    try hashValue(a, &hash, logical);
    return hash.finalResult();
}
fn hashBytes(hash: anytype, bytes: []const u8) void {
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, bytes.len, .big);
    hash.update(&length);
    hash.update(bytes);
}
fn hashValue(a: Allocator, hash: anytype, value: Value) !void {
    hash.update(&.{@intFromEnum(std.meta.activeTag(value))});
    switch (value) {
        .null => {},
        .bool => |v| hash.update(if (v) "1" else "0"),
        .string, .number_string => |v| hashBytes(hash, v),
        .array => |v| {
            var length: [8]u8 = undefined;
            std.mem.writeInt(u64, &length, v.items.len, .big);
            hash.update(&length);
            for (v.items) |item| try hashValue(a, hash, item);
        },
        .object => |v| {
            const keys = try a.dupe([]const u8, v.keys());
            defer a.free(keys);
            std.mem.sort([]const u8, keys, {}, struct {
                fn less(_: void, l: []const u8, r: []const u8) bool {
                    return std.mem.order(u8, l, r) == .lt;
                }
            }.less);
            var length: [8]u8 = undefined;
            std.mem.writeInt(u64, &length, keys.len, .big);
            hash.update(&length);
            for (keys) |key| {
                hashBytes(hash, key);
                try hashValue(a, hash, v.get(key).?);
            }
        },
        else => return error.InvalidRequest,
    }
}

test "logicalHash rejects non-object values" {
    const alloc = std.testing.allocator;

    try std.testing.expectError(error.InvalidRequest, logicalHash(alloc, "p", .null));
    try std.testing.expectError(error.InvalidRequest, logicalHash(alloc, "p", .{ .bool = true }));
    try std.testing.expectError(error.InvalidRequest, logicalHash(alloc, "p", .{ .string = "x" }));
    try std.testing.expectError(error.InvalidRequest, logicalHash(alloc, "p", .{ .integer = 42 }));

    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, "{}", .{});
    defer parsed.deinit();
    const digest = try logicalHash(alloc, "p", parsed.value);
    try std.testing.expectEqual(@as(usize, 32), digest.len);
}
