//! Hostile framing and wire-level refusal coverage for the local HTTP listener.
//!
//! Run: zig build test-recovery -Dcase=http-hostile
const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const http = @import("transport/http.zig");
const loopback = @import("transport/loopback.zig");

const token = "hostile-test-token";
const options: loopback.Options = .{
    .token = token,
    .max_connections = 1,
    .max_requests_per_connection = 16,
    .http_limits = .{
        .max_request_bytes = 8192,
        .max_header_bytes = 512,
        .max_request_line_bytes = 128,
        .max_header_line_bytes = 128,
        .max_headers = 16,
        .max_target_bytes = 96,
        .max_body_bytes = 1024,
    },
    .max_response_bytes = 128,
    .callback_memory_bytes = 1024,
    .max_buffer_bytes = 10 * 1024,
};

const request_line = "POST /v1/status HTTP/1.1\r\n";
const host = "Host: example.invalid\r\n";
const request_head = request_line ++ host;
const length = "Content-Length: 2\r\n";
const valid = request_head ++ length ++ "\r\n{}";
const invalid_http = "{\"error\":\"invalid_http_request\"}";
const incomplete_http = "{\"error\":\"incomplete_request\"}";

const Listener = struct {
    runtime: Io.Threaded,
    budget: testing.FailingAllocator,
    server: loopback.Server,
    running: Io.Future(@typeInfo(@TypeOf(loopback.Server.run)).@"fn".return_type.?),
    calls: std.atomic.Value(usize),

    fn start(self: *Listener) !void {
        self.runtime = .init(testing.allocator, .{ .concurrent_limit = .limited(16) });
        errdefer self.runtime.deinit();
        self.calls = .init(0);
        // A single bounded startup allocation owns all listener buffers.
        self.budget = .init(testing.allocator, .{ .fail_index = 1, .resize_fail_index = 0 });
        const io = self.runtime.io();
        self.server = try .start(self.budget.allocator(), io, options);
        errdefer self.server.close();
        self.running = try io.concurrent(loopback.Server.run, .{
            &self.server, loopback.Handler{ .context = &self.calls, .function = echo },
        });
    }

    fn deinit(self: *Listener) void {
        self.running.cancel(self.runtime.io()) catch {};
        self.server.close();
        self.runtime.deinit();
    }

    fn expectBounded(self: *Listener) !void {
        try testing.expectError(error.Canceled, self.running.cancel(self.runtime.io()));
        try testing.expect(!self.budget.has_induced_failure);
        try testing.expectEqual(@as(usize, 1), self.budget.allocations);
        try testing.expect(self.budget.allocated_bytes <= options.max_buffer_bytes);
    }

    fn echo(context: ?*anyopaque, request: loopback.RequestContext) !loopback.Response {
        const calls: *std.atomic.Value(usize) = @ptrCast(@alignCast(context.?));
        _ = calls.fetchAdd(1, .monotonic);
        return .{ .body = try request.allocator.dupe(u8, request.body) };
    }

    fn exchange(self: *Listener, wire: []const u8, output: []u8) ![]const u8 {
        const io = self.runtime.io();
        const Completion = union(enum) { reply: anyerror![]const u8, timeout: Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var select: Io.Select(Completion) = .init(io, &results);
        defer select.cancelDiscard();
        const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
        try select.concurrent(.reply, exchangeUntilEof, .{ io, self.server.listener.socket.address, wire, output });
        try select.concurrent(.timeout, Io.Clock.Timestamp.wait, .{ deadline, io });
        return switch (try select.await()) {
            .reply => |reply| reply,
            .timeout => error.TestDeadlineExceeded,
        };
    }
};

fn exchangeUntilEof(io: Io, address: Io.net.IpAddress, wire: []const u8, output: []u8) ![]const u8 {
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    writer.interface.writeAll(wire) catch return writer.err orelse error.WriteFailed;
    try stream.shutdown(io, .send);

    var reader = stream.reader(io, &.{});
    var used: usize = 0;
    while (used < output.len) {
        var destination = [_][]u8{output[used..]};
        used += reader.interface.readVec(&destination) catch |err| switch (err) {
            error.EndOfStream => return output[0..used],
            error.ReadFailed => return reader.err orelse error.ReadFailed,
        };
    }
    return error.TestOutputTooSmall;
}

fn expectResponse(wire: []const u8, status: u16, body: []const u8, keep_alive: bool) ![]const u8 {
    const delimiter = std.mem.indexOf(u8, wire, "\r\n\r\n") orelse return error.TestUnexpectedResult;
    const body_start = delimiter + "\r\n\r\n".len;
    const head = try std.http.Client.Response.Head.parse(wire[0..body_start]);
    try testing.expectEqual(.@"HTTP/1.1", head.version);
    try testing.expectEqual(status, @intFromEnum(head.status));
    try testing.expect(head.reason.len != 0);
    try testing.expectEqual(.none, head.transfer_encoding);
    try testing.expectEqualStrings("application/json", head.content_type orelse return error.TestUnexpectedResult);
    try testing.expectEqual(keep_alive, head.keep_alive);
    try testing.expectEqual(@as(u64, body.len), head.content_length orelse return error.TestUnexpectedResult);
    try testing.expect(wire.len - body_start >= body.len);
    try testing.expectEqualStrings(body, wire[body_start..][0..body.len]);
    return wire[body_start + body.len ..];
}

fn expectRefusal(wire: []const u8, status: u16, body: []const u8) !void {
    var listener: Listener = undefined;
    try listener.start();
    defer listener.deinit();
    var output: [1024]u8 = undefined;
    const reply = try listener.exchange(wire, &output);
    try testing.expectEqualStrings("", try expectResponse(reply, status, body, false));
    try testing.expectEqual(@as(usize, 0), listener.calls.load(.monotonic));
    try listener.expectBounded();
}

fn expectRejected(wire: []const u8, parse_error: http.ParseError, status: u16) !void {
    var parser = try http.Parser.init(options.http_limits);
    try testing.expectError(parse_error, parser.parseFrame(wire));
    try testing.expectError(error.Failed, parser.parseFrame(valid));
    try expectRefusal(wire, status, invalid_http);
}

fn expectTruncated(wire: []const u8) !void {
    var parser = try http.Parser.init(options.http_limits);
    try testing.expectEqual(@as(?http.Frame, null), try parser.parseFrame(wire));
    try testing.expectError(error.IncompleteRequest, parser.finish());
    try testing.expectError(error.Failed, parser.parseFrame(valid));
    try expectRefusal(wire, 400, incomplete_http);
}

test "HTTP hostile: oversize request line" {
    const wire = "POST /" ++ ("x" ** options.http_limits.max_request_line_bytes) ++ " HTTP/1.1\r\n" ++ host ++ length ++ "\r\n{}";
    try expectRejected(wire, error.RequestLineTooLong, 431);
}

test "HTTP hostile: oversize header block with individually short lines" {
    const field = "X: " ++ ("x" ** 64) ++ "\r\n";
    const wire = request_head ++ length ++ (field ** 7) ++ "\r\n{}";
    try expectRejected(wire, error.HeadersTooLarge, 431);
}

test "HTTP hostile: header count one over the limit" {
    const wire = request_head ++ length ++ ("X: x\r\n" ** (options.http_limits.max_headers - 1)) ++ "\r\n{}";
    try expectRejected(wire, error.TooManyHeaders, 431);
}

test "HTTP hostile: invalid UTF-8 in a header value" {
    try expectRejected(request_head ++ length ++ "X: \xc3x\r\n\r\n{}", error.InvalidHeaderValue, 400);
}

test "HTTP hostile: missing Content-Length" {
    try expectRejected(request_head ++ "\r\n{}", error.MissingContentLength, 411);
}

test "HTTP hostile: duplicate Content-Length with the same value" {
    try expectRejected(request_head ++ length ++ "content-length: 2\r\n\r\n{}", error.DuplicateHeader, 400);
}

test "HTTP hostile: conflicting Content-Length values" {
    try expectRejected(request_head ++ length ++ "content-length: 3\r\n\r\n{}", error.DuplicateHeader, 400);
}

test "HTTP hostile: negative Content-Length" {
    try expectRejected(request_head ++ "Content-Length: -1\r\n\r\n", error.InvalidContentLength, 400);
}

test "HTTP hostile: overflowing Content-Length" {
    try expectRejected(request_head ++ "Content-Length: " ++ ("9" ** 40) ++ "\r\n\r\n", error.InvalidContentLength, 400);
}

test "HTTP hostile: malformed chunk with conflicting body framing" {
    const chunked = "Transfer-Encoding: chunked\r\n\r\nG\r\n{}\r\n0\r\n\r\n";
    var parser = try http.Parser.init(options.http_limits);
    try testing.expectError(error.UnsupportedTransferEncoding, parser.parseFrame(request_head ++ chunked));
    try expectRejected(request_head ++ length ++ chunked, error.AmbiguousLength, 400);
}

test "HTTP hostile: EOF mid-header" {
    try expectTruncated(request_head ++ length ++ "X-Part: incom");
}

test "HTTP hostile: EOF mid-body" {
    try expectTruncated(request_head ++ length ++ "\r\n{");
}

test "HTTP hostile: unknown method" {
    try expectRejected("BREW /v1/status HTTP/1.1\r\n" ++ host ++ length ++ "\r\n{}", error.UnsupportedMethod, 405);
}

test "HTTP hostile: path traversal" {
    try expectRejected("POST /v1/../status HTTP/1.1\r\n" ++ host ++ length ++ "\r\n{}", error.InvalidTarget, 400);
}

test "HTTP hostile: embedded NUL in path" {
    try expectRejected("POST /v1/status\x00suffix HTTP/1.1\r\n" ++ host ++ length ++ "\r\n{}", error.InvalidHeaderValue, 400);
}

test "HTTP hostile: one pipelined buffer drains in order up to the connection cap" {
    const count = 2 * options.max_requests_per_connection;
    var listener: Listener = undefined;
    try listener.start();
    defer listener.deinit();

    var input: [options.http_limits.max_request_bytes]u8 = undefined;
    var pipe: Io.Writer = .fixed(&input);
    var body_buffer: [32]u8 = undefined;
    for (0..count) |i| {
        const body = try std.fmt.bufPrint(&body_buffer, "{{\"n\":{d}}}", .{i});
        try pipe.print(request_line ++ "Host: {f}\r\nAuthorization: Bearer " ++ token ++
            "\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{
            listener.server.listener.socket.address, body.len, body,
        });
    }

    var remaining = pipe.buffered();
    for (0..count) |i| {
        const body = try std.fmt.bufPrint(&body_buffer, "{{\"n\":{d}}}", .{i});
        var parser = try http.Parser.init(options.http_limits);
        const frame = (try parser.parseFrame(remaining)) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings(body, frame.request.body);
        try parser.finish();
        remaining = remaining[frame.consumed..];
    }
    try testing.expectEqualStrings("", remaining);

    var output: [count * 256]u8 = undefined;
    var reply = try listener.exchange(pipe.buffered(), &output);
    for (0..options.max_requests_per_connection) |i| {
        const body = try std.fmt.bufPrint(&body_buffer, "{{\"n\":{d}}}", .{i});
        reply = try expectResponse(reply, 200, body, i + 1 < options.max_requests_per_connection);
    }
    try testing.expectEqualStrings("", reply);
    try testing.expectEqual(options.max_requests_per_connection, listener.calls.load(.monotonic));
    try listener.expectBounded();
}
