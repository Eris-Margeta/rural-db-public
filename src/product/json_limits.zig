//! Bounded JSON shape admission shared by durable codecs and protocol envelopes.
//! Scanner budget failures preserve the existing ParseBudgetExceeded contract.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Limits = struct {
    max_message_bytes: usize = 64 * 1024,
    /// Exact heap allocation for scanner scratch and the owned parsed tree.
    max_parse_bytes: usize = 256 * 1024,
    /// Container depth including the root object; hard implementation ceiling 64.
    max_depth: usize = 16,
    /// Total object members across every object, including the envelope.
    max_fields: usize = 256,
    /// Total JSON values including root, containers, and scalar values, not keys.
    max_values: usize = 1024,
    /// Decoded bytes of each key/string, or bytes of a number's JSON spelling.
    max_value_bytes: usize = 16 * 1024,
};

pub const Error = error{
    InvalidLimits,
    MessageTooLong,
    InvalidUtf8,
    InvalidJson,
    TooDeep,
    TooManyFields,
    TooManyValues,
    ValueTooLong,
    ParseBudgetExceeded,
    DuplicateField,
};

const Container = struct { object: bool, expecting_key: bool };

/// Bounded JSON shape scan shared by HTTP and newline envelopes. This accepts
/// JSON whitespace; envelope-specific constraints and duplicate keys follow.
pub fn preflight(allocator: Allocator, frame: []const u8, limits: Limits) Error!void {
    if (limits.max_depth == 0 or limits.max_depth > 64 or limits.max_fields == 0 or
        limits.max_values == 0 or limits.max_value_bytes == 0) return error.InvalidLimits;
    if (frame.len > limits.max_message_bytes) return error.MessageTooLong;
    if (!std.unicode.utf8ValidateSlice(frame)) return error.InvalidUtf8;
    var scanner = std.json.Scanner.initCompleteInput(allocator, frame);
    defer scanner.deinit();
    // The first over-depth opening token is inspected without growing this stack.
    scanner.ensureTotalStackCapacity(limits.max_depth + 1) catch return error.ParseBudgetExceeded;
    var containers: [64]Container = undefined;
    var depth: usize = 0;
    var fields: usize = 0;
    var values: usize = 0;
    while (true) {
        const token = scanner.nextAllocMax(allocator, .alloc_if_needed, limits.max_value_bytes) catch |err|
            return mapParseError(err);
        defer switch (token) {
            .allocated_string, .allocated_number => |s| allocator.free(s),
            else => {},
        };
        switch (token) {
            .string, .number, .allocated_string, .allocated_number => |s| {
                // Enforce the bound also for zero-copy tokens.
                if (s.len > limits.max_value_bytes) return error.ValueTooLong;
            },
            else => {},
        }
        switch (token) {
            .end_of_document => return,
            .object_end, .array_end => depth -= 1,
            .object_begin, .array_begin => {
                try countValue(containers[0..depth], &values, limits.max_values);
                if (depth == limits.max_depth) return error.TooDeep;
                containers[depth] = .{ .object = token == .object_begin, .expecting_key = true };
                depth += 1;
            },
            .string, .allocated_string => {
                if (depth > 0 and containers[depth - 1].object and containers[depth - 1].expecting_key) {
                    if (fields == limits.max_fields) return error.TooManyFields;
                    fields += 1;
                    containers[depth - 1].expecting_key = false;
                } else try countValue(containers[0..depth], &values, limits.max_values);
            },
            .number, .allocated_number, .true, .false, .null => try countValue(containers[0..depth], &values, limits.max_values),
            // nextAllocMax joins partial tokens; this is an internal contract.
            else => unreachable,
        }
    }
}

fn countValue(containers: []Container, values: *usize, limit: usize) Error!void {
    if (values.* == limit) return error.TooManyValues;
    values.* += 1;
    if (containers.len > 0 and containers[containers.len - 1].object)
        containers[containers.len - 1].expecting_key = true;
}

pub fn mapParseError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.ParseBudgetExceeded,
        error.ValueTooLong => error.ValueTooLong,
        error.DuplicateField => error.DuplicateField,
        else => error.InvalidJson,
    };
}

test "preflight value length boundaries" {
    const allocator = std.testing.allocator;
    var limits = Limits{};
    limits.max_value_bytes = 10;
    limits.max_message_bytes = 100;

    // Boundary: Exact limit (should pass)
    const ok_json = "\"1234567890\"";
    try preflight(allocator, ok_json, limits);

    // Boundary: Limit + 1 (should fail)
    const too_long_json = "\"12345678901\"";
    try std.testing.expect(preflight(allocator, too_long_json, limits) == error.ValueTooLong);
}
