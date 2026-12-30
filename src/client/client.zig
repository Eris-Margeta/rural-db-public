//! Bounded decoder for replies from the sole local RURAL service.

const std = @import("std");

pub const protocol = "rural.prototype/2";
pub const max_response_bytes: usize = 1024 * 1024;

pub const Response = struct {
    parsed: std.json.Parsed(std.json.Value),
    ok: bool,
    request_id: []const u8,

    pub fn deinit(self: *Response) void {
        self.parsed.deinit();
    }

    pub fn errorCode(self: *const Response) ?[]const u8 {
        if (self.ok or self.parsed.value != .object) return null;
        const failure = self.parsed.value.object.get("error") orelse return null;
        if (failure != .object) return null;
        const code = failure.object.get("code") orelse return null;
        return if (code == .string) code.string else null;
    }
};

/// Rejects malformed replies before callers can inspect result data. The parsed
/// value owns all returned slices and must be deinitialized by the caller.
pub fn decode(allocator: std.mem.Allocator, bytes: []const u8, expected_request_id: []const u8) !Response {
    if (bytes.len == 0 or bytes.len > max_response_bytes) return error.ResponseTooLarge;
    try validateRequestId(expected_request_id);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_response_bytes,
        .allocate = .alloc_always,
        .parse_numbers = false,
    });
    errdefer parsed.deinit();
    if (parsed.value != .object) return error.InvalidResponse;
    const object = parsed.value.object;
    try only(object, &.{ "protocol", "request_id", "ok", "result", "error", "receipt", "view", "delivery_authority_epoch" });
    try expectString(object.get("protocol") orelse return error.InvalidResponse, protocol);
    const request_id = try string(object.get("request_id") orelse return error.InvalidResponse);
    try validateRequestId(request_id);
    if (!std.mem.eql(u8, request_id, expected_request_id)) return error.ResponseIdentityMismatch;
    const ok_value = object.get("ok") orelse return error.InvalidResponse;
    if (ok_value != .bool) return error.InvalidResponse;
    if (ok_value.bool and object.get("error") != null) return error.InvalidResponse;
    if (!ok_value.bool and object.get("error") == null) return error.InvalidResponse;
    if (object.get("delivery_authority_epoch")) |epoch| try validateDecimal(epoch);
    return .{ .parsed = parsed, .ok = ok_value.bool, .request_id = request_id };
}

pub fn validateRequestId(request_id: []const u8) !void {
    if (request_id.len != 32) return error.InvalidRequestIdentity;
    for (request_id) |byte| if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f')))
        return error.InvalidRequestIdentity;
}

fn only(object: std.json.ObjectMap, names: []const []const u8) !void {
    for (object.keys()) |key| {
        var allowed = false;
        for (names) |name| if (std.mem.eql(u8, key, name)) {
            allowed = true;
            break;
        };
        if (!allowed) return error.UnknownResponseField;
    }
}

fn string(value: std.json.Value) ![]const u8 {
    return if (value == .string) value.string else error.InvalidResponse;
}

fn expectString(value: std.json.Value, expected: []const u8) !void {
    if (!std.mem.eql(u8, try string(value), expected)) return error.UnsupportedProtocol;
}

fn validateDecimal(value: std.json.Value) !void {
    const text = try string(value);
    if (text.len == 0 or (text.len > 1 and text[0] == '0')) return error.InvalidResponse;
    for (text) |byte| if (byte < '0' or byte > '9') return error.InvalidResponse;
}

test "expectString accepts exact and rejects mismatched protocol values" {
    const expected: []const u8 = protocol;
    const shorter: std.json.Value = .{ .string = "rural.prototype/" };
    const longer: std.json.Value = .{ .string = "rural.prototype/22" };
    const different: std.json.Value = .{ .string = "rural.prototype/3" };
    try std.testing.expectError(error.UnsupportedProtocol, expectString(shorter, expected));
    try std.testing.expectError(error.UnsupportedProtocol, expectString(longer, expected));
    try std.testing.expectError(error.UnsupportedProtocol, expectString(different, expected));
    try expectString(.{ .string = expected }, expected);
}
