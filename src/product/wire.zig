//! Canonical primitives for the product wire envelope. Full JSON decoding is a
//! service concern; this module keeps identity and integer rules independent.

const std = @import("std");
const contracts = @import("contracts.zig");

pub const Error = error{
    InvalidIdentifier,
    InvalidRequestId,
    InvalidDecimal,
    InvalidProtocol,
};

pub fn validateIdentifier(value: []const u8) Error!void {
    if (value.len == 0 or value.len > 160) return error.InvalidIdentifier;
    for (value) |byte| {
        const valid = std.ascii.isAlphanumeric(byte) or byte == '_' or byte == '-' or byte == '.' or byte == ':' or byte == '/';
        if (!valid) return error.InvalidIdentifier;
    }
}

pub fn parseRequestId(value: []const u8) Error!contracts.RequestId {
    if (value.len != 32) return error.InvalidRequestId;
    for (value) |byte| if (!std.ascii.isHex(byte) or (byte >= 'A' and byte <= 'F')) return error.InvalidRequestId;
    var result: contracts.RequestId = undefined;
    _ = std.fmt.hexToBytes(&result, value) catch return error.InvalidRequestId;
    return result;
}

pub fn parseDecimal(value: []const u8) Error!u64 {
    if (value.len == 0 or (value.len > 1 and value[0] == '0')) return error.InvalidDecimal;
    for (value) |byte| if (byte < '0' or byte > '9') return error.InvalidDecimal;
    return std.fmt.parseInt(u64, value, 10) catch error.InvalidDecimal;
}

/// Exact JSON integer token. No float conversion, exponent, fraction or plus sign.
/// JSON's -0 denotes the same signed integer as 0.
pub fn parseSignedInteger(value: []const u8) Error!i64 {
    if (value.len == 0) return error.InvalidDecimal;
    const digits = if (value[0] == '-') value[1..] else value;
    if (digits.len == 0 or (digits.len > 1 and digits[0] == '0')) return error.InvalidDecimal;
    for (digits) |digit| if (digit < '0' or digit > '9') return error.InvalidDecimal;
    return std.fmt.parseInt(i64, value, 10) catch error.InvalidDecimal;
}

pub fn protocolMatches(value: []const u8) Error!void {
    if (!std.mem.eql(u8, value, contracts.protocol)) return error.InvalidProtocol;
}

test "wire primitives reject ambiguous identities and integers" {
    _ = try parseRequestId("0123456789abcdef0123456789abcdef");
    try std.testing.expectError(error.InvalidRequestId, parseRequestId("0123456789ABCDEF0123456789abcdef"));
    try std.testing.expectEqual(@as(u64, 42), try parseDecimal("42"));
    try std.testing.expectError(error.InvalidDecimal, parseDecimal("042"));
    try validateIdentifier("island/node-1.project");
    try std.testing.expectError(error.InvalidIdentifier, validateIdentifier("contains space"));
}
