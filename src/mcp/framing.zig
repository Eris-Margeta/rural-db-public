//! Bounded local MCP line framing and JSON-RPC request-envelope validation.
//! This module does not implement a transport loop, MCP dialect, or authorization.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Limits = struct {
    /// Wire bytes before LF, including a terminal CR when CRLF is used.
    max_line_bytes: usize = 64 * 1024,
    /// Exact receive-buffer allocation, including queued LF delimiters.
    max_buffer_bytes: usize = 256 * 1024,
};

pub const FrameError = error{
    InvalidLimits,
    Closed,
    Failed,
    BufferFull,
    LineTooLong,
    EmptyFrame,
    InvalidUtf8,
    UnexpectedCarriageReturn,
    IncompleteFrame,
};

pub const Framer = struct {
    allocator: Allocator,
    limits: Limits,
    buffer: []u8,
    start: usize = 0,
    end: usize = 0,
    scan_cursor: usize = 0,
    trailing_bytes: usize = 0,
    state: enum { open, finished, failed } = .open,

    pub fn init(allocator: Allocator, limits: Limits) (Allocator.Error || FrameError)!Framer {
        // Strict comparison reserves an LF without an overflowing `line + 1`.
        if (limits.max_line_bytes == 0 or limits.max_line_bytes >= limits.max_buffer_bytes)
            return error.InvalidLimits;
        return .{
            .allocator = allocator,
            .limits = limits,
            .buffer = try allocator.alloc(u8, limits.max_buffer_bytes),
        };
    }

    pub fn deinit(self: *Framer) void {
        self.allocator.free(self.buffer);
        self.* = undefined;
    }

    /// Atomic acceptance of a chunk. BufferFull consumes nothing: drain/split/retry.
    /// All other input errors make this instance terminal. No allocation occurs.
    /// Input must not alias the receive buffer or a previously returned frame.
    pub fn feed(self: *Framer, bytes: []const u8) FrameError!void {
        switch (self.state) {
            .finished => return error.Closed,
            .failed => return error.Failed,
            .open => {},
        }
        const pending = self.end - self.start;
        if (bytes.len > self.buffer.len - pending) return error.BufferFull;

        var trailing = self.trailing_bytes;
        for (bytes) |byte| {
            if (byte == '\n') {
                trailing = 0;
            } else {
                if (trailing == self.limits.max_line_bytes)
                    return self.fail(error.LineTooLong);
                trailing += 1;
            }
        }

        if (self.buffer.len - self.end < bytes.len) {
            std.mem.copyForwards(u8, self.buffer[0..pending], self.buffer[self.start..self.end]);
            self.scan_cursor -= self.start;
            self.start = 0;
            self.end = pending;
        }
        @memcpy(self.buffer[self.end..][0..bytes.len], bytes);
        self.end += bytes.len;
        self.trailing_bytes = trailing;
    }

    /// Returns one borrowed UTF-8 frame without LF or terminal CR, or null if none.
    /// The slice is valid only until the next mutating call or deinit.
    pub fn next(self: *Framer) FrameError!?[]const u8 {
        if (self.state == .failed) return error.Failed;
        const offset = std.mem.indexOfScalar(u8, self.buffer[self.scan_cursor..self.end], '\n') orelse {
            self.scan_cursor = self.end;
            return null;
        };
        const delimiter = self.scan_cursor + offset;
        var frame = self.buffer[self.start..delimiter];
        if (std.mem.endsWith(u8, frame, "\r")) frame = frame[0 .. frame.len - 1];
        if (frame.len == 0) return self.fail(error.EmptyFrame);
        if (std.mem.indexOfScalar(u8, frame, '\r') != null)
            return self.fail(error.UnexpectedCarriageReturn);
        if (!std.unicode.utf8ValidateSlice(frame)) return self.fail(error.InvalidUtf8);
        self.start = delimiter + 1;
        self.scan_cursor = self.start;
        return frame;
    }

    /// EOF must follow an LF (or an empty stream). Complete queued frames remain
    /// readable. A nonempty unterminated tail is never promoted to a frame.
    pub fn finish(self: *Framer) FrameError!void {
        if (self.state == .failed) return error.Failed;
        if (self.trailing_bytes != 0) return self.fail(error.IncompleteFrame);
        self.state = .finished;
    }

    pub fn bufferedBytes(self: *const Framer) usize {
        return self.end - self.start;
    }

    fn fail(self: *Framer, err: FrameError) FrameError {
        self.state = .failed;
        return err;
    }
};

const json_limits = @import("../product/json_limits.zig");
pub const RequestLimits = json_limits.Limits;
pub const RequestError = json_limits.Error || error{ InvalidEnvelope, UnsupportedId, OutOfMemory };

pub const Id = union(enum) {
    string: []const u8,
    integer: i64,
};

pub const Request = struct {
    allocator: Allocator,
    storage: []u8,
    /// All strings/numbers in this tree are owned by storage, not the input frame.
    value: std.json.Value,
    method: []const u8,
    /// Absent id means notification. Explicit null is rejected by this profile.
    id: ?Id,
    params: ?std.json.Value,

    pub fn deinit(self: *Request) void {
        self.allocator.free(self.storage);
        self.* = undefined;
    }
};

/// Parses one complete frame. This is a request/notification profile, not a
/// response or batch parser. Method-specific schemas and permissions are separate.
pub fn parseRequest(allocator: Allocator, frame: []const u8, limits: RequestLimits) RequestError!Request {
    if (limits.max_message_bytes == 0 or limits.max_parse_bytes == 0 or
        limits.max_depth == 0 or limits.max_depth > 64 or limits.max_fields == 0 or
        limits.max_values == 0 or limits.max_value_bytes == 0)
        return error.InvalidLimits;
    if (frame.len > limits.max_message_bytes) return error.MessageTooLong;
    if (!std.unicode.utf8ValidateSlice(frame)) return error.InvalidUtf8;
    if (std.mem.indexOfAny(u8, frame, "\r\n") != null) return error.InvalidJson;

    const storage = try allocator.alloc(u8, limits.max_parse_bytes);
    errdefer allocator.free(storage);
    var scratch = std.heap.FixedBufferAllocator.init(storage);
    try preflight(scratch.allocator(), frame, limits);
    scratch.reset();

    const value = std.json.parseFromSliceLeaky(std.json.Value, scratch.allocator(), frame, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = limits.max_value_bytes,
        .allocate = .alloc_always,
        // Preserve params numbers without rounding; envelope IDs are checked below.
        .parse_numbers = false,
    }) catch |err| return mapParseError(err);

    if (value != .object) return error.InvalidEnvelope;
    const object = value.object;
    const version = object.get("jsonrpc") orelse return error.InvalidEnvelope;
    if (version != .string or !std.mem.eql(u8, version.string, "2.0")) return error.InvalidEnvelope;
    const method = object.get("method") orelse return error.InvalidEnvelope;
    if (method != .string) return error.InvalidEnvelope;
    if (object.contains("result") or object.contains("error")) return error.InvalidEnvelope;

    const params = object.get("params");
    if (params) |p| if (p != .object and p != .array) return error.InvalidEnvelope;
    const id: ?Id = if (object.get("id")) |raw_id| switch (raw_id) {
        .string => |s| .{ .string = s },
        .number_string => |number| blk: {
            if (!std.json.isNumberFormattedLikeAnInteger(number)) return error.UnsupportedId;
            const integer = std.fmt.parseInt(i64, number, 10) catch return error.UnsupportedId;
            // Interoperate exactly with common JSON clients using binary64 numbers.
            if (integer < -9007199254740991 or integer > 9007199254740991) return error.UnsupportedId;
            break :blk .{ .integer = integer };
        },
        else => return error.UnsupportedId,
    } else null;

    return .{
        .allocator = allocator,
        .storage = storage,
        .value = value,
        .method = method.string,
        .id = id,
        .params = params,
    };
}

/// Preserve the existing MCP-facing shape admission API.
pub fn preflight(allocator: Allocator, frame: []const u8, limits: RequestLimits) RequestError!void {
    return json_limits.preflight(allocator, frame, limits);
}
const mapParseError = json_limits.mapParseError;

const testing = std.testing;

test "fragmentation at every byte boundary preserves UTF-8 and multiple records" {
    const wire = "{\"method\":\"čitanje\"}\r\n{}\n";
    for (0..wire.len + 1) |split| {
        var framer = try Framer.init(testing.allocator, .{ .max_line_bytes = 32, .max_buffer_bytes = 64 });
        defer framer.deinit();
        try framer.feed(wire[0..split]);
        try framer.feed(wire[split..]);
        try framer.finish();
        try testing.expectEqualStrings("{\"method\":\"čitanje\"}", (try framer.next()).?);
        try testing.expectEqualStrings("{}", (try framer.next()).?);
        try testing.expectEqual(@as(?[]const u8, null), try framer.next());
    }
}

test "next can be polled between every fragmented byte" {
    var framer = try Framer.init(testing.allocator, .{ .max_line_bytes = 8, .max_buffer_bytes = 9 });
    defer framer.deinit();
    for ("\"😀\"\r") |byte| {
        try framer.feed(&.{byte});
        try testing.expectEqual(@as(?[]const u8, null), try framer.next());
    }
    try framer.feed("\n");
    try testing.expectEqualStrings("\"😀\"", (try framer.next()).?);
    try framer.finish();
}

test "buffer exhaustion is recoverable and compaction preserves partial frames" {
    var framer = try Framer.init(testing.allocator, .{ .max_line_bytes = 5, .max_buffer_bytes = 8 });
    defer framer.deinit();
    try framer.feed("ab\ncd");
    try testing.expectError(error.BufferFull, framer.feed("ef\nx"));
    try testing.expectEqual(@as(usize, 5), framer.bufferedBytes());
    try testing.expectEqualStrings("ab", (try framer.next()).?);
    try testing.expectEqual(@as(?[]const u8, null), try framer.next());
    try framer.feed("ef\nx");
    try testing.expectEqualStrings("cdef", (try framer.next()).?);
    try framer.feed("\n");
    try testing.expectEqualStrings("x", (try framer.next()).?);
}

test "wire limits include CR and reject overflow without consuming a prefix" {
    var framer = try Framer.init(testing.allocator, .{ .max_line_bytes = 3, .max_buffer_bytes = 8 });
    defer framer.deinit();
    try framer.feed("abc\n");
    try testing.expectEqualStrings("abc", (try framer.next()).?);
    try framer.feed("ab\r");
    try framer.feed("\n");
    try testing.expectEqualStrings("ab", (try framer.next()).?);
    try framer.feed("abc");
    try testing.expectError(error.LineTooLong, framer.feed("d\n"));
    try testing.expectEqual(@as(usize, 3), framer.bufferedBytes());
    try testing.expectError(error.Failed, framer.next());
    try testing.expectError(error.Failed, framer.feed("\n"));
    try testing.expectError(error.Failed, framer.finish());
}

test "exact buffer capacity is usable and empty feed preserves a partial line" {
    var framer = try Framer.init(testing.allocator, .{ .max_line_bytes = 3, .max_buffer_bytes = 4 });
    defer framer.deinit();
    try framer.feed("abc");
    try framer.feed("");
    try framer.feed("\n");
    try testing.expectEqual(@as(usize, 4), framer.bufferedBytes());
    try testing.expectEqualStrings("abc", (try framer.next()).?);
    try framer.feed("x\n");
    try testing.expectEqualStrings("x", (try framer.next()).?);
    try framer.finish();
}

test "empty frames invalid UTF-8 and bare CR are terminal" {
    const cases = .{
        .{ "\n", error.EmptyFrame },
        .{ "\r\n", error.EmptyFrame },
        .{ "\xff\n", error.InvalidUtf8 },
        .{ "\xc0\xaf\n", error.InvalidUtf8 },
        .{ "\xed\xa0\x80\n", error.InvalidUtf8 },
        .{ "\xf0\x9f\n", error.InvalidUtf8 },
        .{ "a\rb\n", error.UnexpectedCarriageReturn },
        .{ "a\r\r\n", error.UnexpectedCarriageReturn },
    };
    inline for (cases) |case| {
        var framer = try Framer.init(testing.allocator, .{ .max_line_bytes = 8, .max_buffer_bytes = 16 });
        defer framer.deinit();
        try framer.feed(case[0]);
        try testing.expectError(case[1], framer.next());
        try testing.expectError(error.Failed, framer.next());
    }
}

test "EOF drains complete records and rejects every unterminated tail" {
    var empty = try Framer.init(testing.allocator, .{});
    defer empty.deinit();
    try empty.finish();
    try empty.finish();
    try testing.expectEqual(@as(?[]const u8, null), try empty.next());
    try testing.expectError(error.Closed, empty.feed("{}\n"));
    for ([_][]const u8{ "{}", "{}\r", " ", "{}\nx" }) |tail| {
        var framer = try Framer.init(testing.allocator, .{});
        defer framer.deinit();
        try framer.feed(tail);
        try testing.expectError(error.IncompleteFrame, framer.finish());
        try testing.expectError(error.Failed, framer.next());
    }
}

test "limits are checked before allocation including usize boundary" {
    var no_memory: [0]u8 = .{};
    var allocator = std.heap.FixedBufferAllocator.init(&no_memory);
    try testing.expectError(error.InvalidLimits, Framer.init(allocator.allocator(), .{ .max_line_bytes = 0 }));
    try testing.expectError(error.InvalidLimits, Framer.init(allocator.allocator(), .{
        .max_line_bytes = std.math.maxInt(usize),
        .max_buffer_bytes = std.math.maxInt(usize),
    }));
    try testing.expectError(error.OutOfMemory, Framer.init(allocator.allocator(), .{}));
    try testing.expectError(error.InvalidLimits, parseRequest(allocator.allocator(), "{}", .{ .max_depth = 65 }));
    try testing.expectError(error.MessageTooLong, parseRequest(allocator.allocator(), "{}", .{ .max_message_bytes = 1 }));
    try testing.expectError(error.OutOfMemory, parseRequest(allocator.allocator(), "{}", .{}));
}

test "request owns decoded strings and exact parameter numbers" {
    var input = "{\"jsonrpc\":\"2.0\",\"method\":\"rural.\\u0072un\",\"id\":\"x\",\"params\":{\"n\":9007199254740993}}".*;
    var request = try parseRequest(testing.allocator, &input, .{});
    defer request.deinit();
    @memset(&input, 'x');
    try testing.expectEqualStrings("rural.run", request.method);
    try testing.expectEqualStrings("x", request.id.?.string);
    try testing.expectEqualStrings("9007199254740993", request.params.?.object.get("n").?.number_string);
}

test "notifications and exact integer ids are accepted" {
    for ([_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"params\":[]}",
    }) |frame| {
        var request = try parseRequest(testing.allocator, frame, .{});
        defer request.deinit();
        try testing.expect(request.id == null);
    }
    var request = try parseRequest(testing.allocator, "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":-9007199254740991}", .{});
    defer request.deinit();
    try testing.expectEqual(@as(i64, -9007199254740991), request.id.?.integer);
}

test "malformed envelopes and unsupported ids are rejected" {
    for ([_][]const u8{
        "[]",                                                      "null",                                      "{}",                                  "{\"method\":\"ping\"}",
        "{\"jsonrpc\":2.0,\"method\":\"ping\"}",                   "{\"jsonrpc\":\"1.0\",\"method\":\"ping\"}", "{\"jsonrpc\":\"2.0\",\"method\":42}", "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"params\":null}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"result\":42}",
    }) |frame| try testing.expectError(error.InvalidEnvelope, parseRequest(testing.allocator, frame, .{}));
    for ([_][]const u8{ "null", "true", "[]", "1.0", "1e0", "9007199254740992", "9223372036854775808" }) |id| {
        const frame = try std.fmt.allocPrint(testing.allocator, "{{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":{s}}}", .{id});
        defer testing.allocator.free(frame);
        try testing.expectError(error.UnsupportedId, parseRequest(testing.allocator, frame, .{}));
    }
    for ([_][]const u8{ "", " ", "{", "{}{}", "{\"a\":]}", "{\"a\":1,}", "\"\\ud800\"", "{\n}" }) |frame|
        try testing.expectError(error.InvalidJson, parseRequest(testing.allocator, frame, .{}));
    try testing.expectError(error.InvalidUtf8, parseRequest(testing.allocator, "\xff", .{}));
}

test "duplicate decoded keys are rejected in envelope params and extensions" {
    for ([_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"method\":\"a\",\"method\":\"b\"}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"a\",\"\\u0069d\":1,\"id\":2}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"a\",\"params\":{\"actor\":1,\"actor\":2}}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"a\",\"_meta\":{\"scope\":1,\"scope\":2}}",
    }) |frame| try testing.expectError(error.DuplicateField, parseRequest(testing.allocator, frame, .{}));
}

test "depth fields values scalar length and parse memory have independent limits" {
    const frame = "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"params\":{\"x\":[1,2]}}";
    var request = try parseRequest(testing.allocator, frame, .{
        .max_message_bytes = frame.len,
        .max_depth = 3,
        .max_fields = 4,
        .max_values = 7,
        .max_value_bytes = 7,
    });
    request.deinit();
    try testing.expectError(error.TooDeep, parseRequest(testing.allocator, frame, .{ .max_depth = 2 }));
    try testing.expectError(error.TooManyFields, parseRequest(testing.allocator, frame, .{ .max_fields = 3 }));
    try testing.expectError(error.TooManyValues, parseRequest(testing.allocator, frame, .{ .max_values = 6 }));
    try testing.expectError(error.ValueTooLong, parseRequest(testing.allocator, frame, .{ .max_value_bytes = 6 }));
    try testing.expectError(error.ParseBudgetExceeded, parseRequest(testing.allocator, frame, .{ .max_parse_bytes = 8 }));
}

test "decoded scalar limits cover escaped and multibyte text" {
    const prefix = "{\"jsonrpc\":\"2.0\",\"method\":\"";
    const suffix = "\"}";
    var escaped = try parseRequest(testing.allocator, prefix ++ "\\u0061\\u0062\\u0063\\u0064\\u0065\\u0066\\u0067" ++ suffix, .{ .max_value_bytes = 7 });
    defer escaped.deinit();
    try testing.expectEqualStrings("abcdefg", escaped.method);
    try testing.expectError(error.ValueTooLong, parseRequest(testing.allocator, prefix ++ "\\u0061\\u0062\\u0063\\u0064\\u0065\\u0066\\u0067\\u0068" ++ suffix, .{ .max_value_bytes = 7 }));
    try testing.expectError(error.ValueTooLong, parseRequest(testing.allocator, prefix ++ "😀😀" ++ suffix, .{ .max_value_bytes = 7 }));
}

fn allocationScenario(allocator: Allocator) !void {
    var framer = try Framer.init(allocator, .{ .max_line_bytes = 128, .max_buffer_bytes = 256 });
    defer framer.deinit();
    try framer.feed("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"params\":{\"n\":1}}\n");
    var request = try parseRequest(allocator, (try framer.next()).?, .{});
    defer request.deinit();
    try framer.finish();
    try testing.expectEqualStrings("ping", request.method);
}

test "allocation failures leave no owned framing or request allocations" {
    try testing.checkAllAllocationFailures(testing.allocator, allocationScenario, .{});
}
