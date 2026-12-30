//! HTTP request construction and runtime identity checks for local clients.

const std = @import("std");
const runtime = @import("../service/runtime.zig");

pub const Route = enum {
    command,
    query,
    events_batch,
    status,
    changes,

    pub fn path(self: Route) []const u8 {
        return switch (self) {
            .command => "/v1/command",
            .query => "/v1/query",
            .events_batch => "/v1/events/batch",
            .status => "/v1/status",
            .changes => "/v1/changes",
        };
    }
};

pub const Connection = struct {
    descriptor: runtime.Descriptor,
    expected_store: [16]u8,
    expected_session: [16]u8,
    bearer_token: []const u8,

    pub fn verify(self: Connection) !void {
        if (self.bearer_token.len == 0 or self.bearer_token.len > 4096) return error.InvalidCredential;
        var padding = false;
        for (self.bearer_token) |c| {
            if (c == '=') {
                padding = true;
                continue;
            }
            if (padding or !(std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~+/", c) != null)) return error.InvalidCredential;
        }
        if (self.bearer_token[0] == '=') return error.InvalidCredential;
        try self.descriptor.validateFor(self.expected_store, self.expected_session);
    }

    /// One deadline covers connect, write, and reading through connection close.
    /// Cancellation drains the exchange before its borrowed buffers are freed.
    pub fn send(self: Connection, allocator: std.mem.Allocator, io: std.Io, route: Route, body: []const u8, timeout_ms: u32) ![]u8 {
        const wire = try self.formatRequest(allocator, route, body);
        defer {
            std.crypto.secureZero(u8, wire);
            allocator.free(wire);
        }
        if (timeout_ms == 0) return error.DeadlineExceeded;
        const output = try allocator.alloc(u8, 1024 * 1024 + 8192 + 1);
        defer {
            std.crypto.secureZero(u8, output);
            allocator.free(output);
        }
        const Completion = union(enum) { result: anyerror!usize, timeout: std.Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var select: std.Io.Select(Completion) = .init(io, &results);
        defer select.cancelDiscard();
        const deadline: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake });
        try select.concurrent(.timeout, waitDeadline, .{ io, deadline });
        try select.concurrent(.result, exchange, .{ io, self.descriptor.endpoint_port, wire, output });
        const used = switch (try select.await()) {
            .result => |result| try result,
            .timeout => return error.DeadlineExceeded,
        };
        return allocator.dupe(u8, try responseBody(output[0..used]));
    }

    /// The caller owns the returned request and must never log it: it contains
    /// the bearer credential. This module intentionally has no file access.
    pub fn formatRequest(self: Connection, allocator: std.mem.Allocator, route: Route, body: []const u8) ![]u8 {
        try self.verify();
        if (body.len > 1024 * 1024) return error.RequestTooLarge;
        return std.fmt.allocPrint(allocator, "POST {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ route.path(), self.descriptor.endpoint_port, self.bearer_token, body.len, body });
    }
};

/// Single-owner persistent transport. Do not copy this value; close once after
/// serial calls. A failed or timed-out exchange discards the socket, and the
/// caller alone decides whether its logical request can be retried.
pub const Session = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    stream: ?std.Io.net.Stream,
    port: u16,
    bearer_token: []u8,
    request_buffer: []u8,
    response_buffer: []u8,
    exchanges: usize = 0,
    closed: bool = false,

    pub fn open(allocator: std.mem.Allocator, io: std.Io, connection: Connection) !Session {
        return openTimed(allocator, io, connection, 10_000);
    }

    pub fn openTimed(allocator: std.mem.Allocator, io: std.Io, connection: Connection, timeout_ms: u32) !Session {
        return openTimedWithConnector(allocator, io, connection, timeout_ms, connectLoopback);
    }

    /// The connector transfers a successful stream to this call, including
    /// when connection completion races the deadline.
    fn openTimedWithConnector(allocator: std.mem.Allocator, io: std.Io, connection: Connection, timeout_ms: u32, connector: *const fn (std.Io, u16) anyerror!std.Io.net.Stream) !Session {
        try connection.verify();
        if (timeout_ms == 0) return error.DeadlineExceeded;
        const token = try allocator.dupe(u8, connection.bearer_token);
        errdefer {
            std.crypto.secureZero(u8, token);
            allocator.free(token);
        }
        const request = try allocator.alloc(u8, 1024 * 1024 + 8192);
        errdefer allocator.free(request);
        const response = try allocator.alloc(u8, 1024 * 1024 + 8192);
        errdefer allocator.free(response);
        const Completion = union(enum) { result: anyerror!std.Io.net.Stream, timeout: std.Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var select: std.Io.Select(Completion) = .init(io, &results);
        // A connect can finish just as the deadline wins. Drain every result
        // after cancellation and close any stream that was never transferred.
        defer while (select.cancel()) |pending| switch (pending) {
            .result => |result| if (result) |stream| stream.close(io) else |_| {},
            .timeout => {},
        };
        const deadline: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake });
        try select.concurrent(.result, connectTask, .{ io, connection.descriptor.endpoint_port, connector });
        try select.concurrent(.timeout, waitDeadline, .{ io, deadline });
        const stream = switch (try select.await()) {
            .result => |result| try result,
            .timeout => |result| {
                try result;
                return error.DeadlineExceeded;
            },
        };
        return .{
            .allocator = allocator,
            .io = io,
            .stream = stream,
            .port = connection.descriptor.endpoint_port,
            .bearer_token = token,
            .request_buffer = request,
            .response_buffer = response,
        };
    }

    pub fn close(self: *Session) void {
        if (self.closed) return;
        self.closed = true;
        if (self.stream) |stream| stream.close(self.io);
        self.stream = null;
        std.crypto.secureZero(u8, self.bearer_token);
        std.crypto.secureZero(u8, self.request_buffer);
        std.crypto.secureZero(u8, self.response_buffer);
        self.allocator.free(self.bearer_token);
        self.allocator.free(self.request_buffer);
        self.allocator.free(self.response_buffer);
    }

    /// The returned body is caller-owned. The deadline covers the whole serial
    /// write/read. Cancellation is joined before close touches borrowed buffers.
    pub fn send(self: *Session, allocator: std.mem.Allocator, route: Route, body: []const u8, timeout_ms: u32) ![]u8 {
        if (self.closed) return error.Closed;
        errdefer self.close();
        if (timeout_ms == 0) return error.DeadlineExceeded;
        const Completion = union(enum) { result: anyerror!ResponseFrame, timeout: std.Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var select: std.Io.Select(Completion) = .init(self.io, &results);
        defer select.cancelDiscard();
        const deadline: std.Io.Clock.Timestamp = .fromNow(self.io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake });
        try select.concurrent(.result, sendFrame, .{ self, route, body });
        try select.concurrent(.timeout, waitDeadline, .{ self.io, deadline });
        const frame = switch (try select.await()) {
            .result => |result| try result,
            .timeout => |result| {
                try result;
                return error.DeadlineExceeded;
            },
        };
        const owned = try allocator.dupe(u8, frame.body);
        self.exchanges += 1;
        if (frame.close) self.close();
        return owned;
    }

    fn sendFrame(self: *Session, route: Route, body: []const u8) !ResponseFrame {
        if (body.len > 1024 * 1024) return error.RequestTooLarge;
        const wire = std.fmt.bufPrint(
            self.request_buffer,
            "POST {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: keep-alive\r\n\r\n{s}",
            .{ route.path(), self.port, self.bearer_token, body.len, body },
        ) catch return error.RequestTooLarge;
        const stream = self.stream orelse return error.Closed;
        var writer = stream.writer(self.io, &.{});
        writer.interface.writeAll(wire) catch return writer.err orelse error.WriteFailed;
        var reader = stream.reader(self.io, &.{});
        var used: usize = 0;
        while (used < self.response_buffer.len) {
            if (try responseFrame(self.response_buffer[0..used])) |frame| return frame;
            var destination = [_][]u8{self.response_buffer[used..][0..@min(8192, self.response_buffer.len - used)]};
            const count = reader.interface.readVec(&destination) catch |err| switch (err) {
                error.EndOfStream => return error.IncompleteResponse,
                error.ReadFailed => return reader.err orelse error.ReadFailed,
            };
            if (count == 0) return error.IncompleteResponse;
            used += count;
        }
        return error.ResponseTooLarge;
    }
};

fn waitDeadline(io: std.Io, deadline: std.Io.Clock.Timestamp) std.Io.Cancelable!void {
    try deadline.wait(io);
}

fn connectLoopback(io: std.Io, port: u16) !std.Io.net.Stream {
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    return address.connect(io, .{ .mode = .stream });
}

fn connectTask(io: std.Io, port: u16, connector: *const fn (std.Io, u16) anyerror!std.Io.net.Stream) !std.Io.net.Stream {
    return connector(io, port);
}

fn exchange(io: std.Io, port: u16, wire: []const u8, output: []u8) !usize {
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    writer.interface.writeAll(wire) catch return writer.err orelse error.WriteFailed;
    var reader = stream.reader(io, &.{});
    var used: usize = 0;
    while (used < output.len) {
        var destination = [_][]u8{output[used..]};
        used += reader.interface.readVec(&destination) catch |err| switch (err) {
            error.EndOfStream => return used,
            error.ReadFailed => return reader.err orelse error.ReadFailed,
        };
        if (std.mem.indexOf(u8, output[0..used], "\r\n\r\n")) |end| {
            if (end + 4 > 8192) return error.ResponseTooLarge;
        } else if (used > 8192) return error.ResponseTooLarge;
    }
    return error.ResponseTooLarge;
}

fn responseBody(wire: []const u8) ![]const u8 {
    return (try responseFrame(wire) orelse return error.IncompleteResponse).body;
}

const ResponseFrame = struct { body: []const u8, close: bool };
fn responseFrame(wire: []const u8) !?ResponseFrame {
    if (wire.len > 1024 * 1024 + 8192) return error.ResponseTooLarge;
    const end = std.mem.indexOf(u8, wire, "\r\n\r\n") orelse {
        if (wire.len > 8192) return error.ResponseTooLarge;
        return null;
    };
    if (end + 4 > 8192) return error.ResponseTooLarge;
    var lines = std.mem.splitSequence(u8, wire[0..end], "\r\n");
    const status = lines.next() orelse return error.InvalidHttpResponse;
    if (status.len < 13 or !std.mem.startsWith(u8, status, "HTTP/1.1 ") or status[12] != ' ') return error.InvalidHttpResponse;
    for (status[9..12]) |c| if (!std.ascii.isDigit(c)) return error.InvalidHttpResponse;
    for (status[13..]) |c| if (c < 32 or c == 127) return error.InvalidHttpResponse;
    // A typed overload refusal (429/503 with Retry-After) carries a JSON body
    // for the caller's retry decision. Every other non-200 stays opaque.
    const refusal = std.mem.eql(u8, status[9..12], "429") or std.mem.eql(u8, status[9..12], "503");
    if (!refusal and !std.mem.eql(u8, status[9..12], "200")) return error.HttpStatus;
    var retry_after = false;
    var length: ?usize = null;
    var close: ?bool = null;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHttpResponse;
        if (colon == 0) return error.InvalidHttpResponse;
        const name = line[0..colon];
        for (name) |c| if (!(std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", c) != null)) return error.InvalidHttpResponse;
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        for (value) |c| if ((c < 32 and c != '\t') or c == 127) return error.InvalidHttpResponse;
        if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) return error.InvalidHttpResponse;
        if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            if (close != null) return error.InvalidHttpResponse;
            if (std.ascii.eqlIgnoreCase(value, "close")) close = true else if (std.ascii.eqlIgnoreCase(value, "keep-alive")) close = false else return error.InvalidHttpResponse;
        }
        if (refusal and std.ascii.eqlIgnoreCase(name, "Retry-After")) {
            if (retry_after or value.len == 0 or value.len > 10) return error.InvalidHttpResponse;
            for (value) |c| if (!std.ascii.isDigit(c)) return error.InvalidHttpResponse;
            retry_after = true;
        }
        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (length != null or value.len == 0) return error.InvalidHttpResponse;
            for (value) |c| if (!std.ascii.isDigit(c)) return error.InvalidHttpResponse;
            length = std.fmt.parseInt(usize, value, 10) catch return error.ResponseTooLarge;
        }
    }
    if (refusal and !retry_after) return error.HttpStatus;
    const expected = length orelse return error.InvalidHttpResponse;
    if (expected > 1024 * 1024) return error.ResponseTooLarge;
    const body = wire[end + 4 ..];
    if (body.len < expected) return null;
    if (body.len > expected) return error.InvalidHttpResponse;
    return .{ .body = body, .close = close orelse false };
}

test "typed 503 and 429 refusals expose their body only with Retry-After" {
    const refused = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: keep-alive\r\nRetry-After: 1\r\n\r\n{}";
    const frame = (try responseFrame(refused)).?;
    try std.testing.expectEqualStrings("{}", frame.body);
    try std.testing.expect(!frame.close);
    try std.testing.expect((try responseFrame("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\nRetry-After: 3\r\n\r\n{}")) != null);
    try std.testing.expectError(error.HttpStatus, responseFrame("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"));
    try std.testing.expectError(error.HttpStatus, responseFrame("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nRetry-After: 1\r\n\r\n{}"));
    try std.testing.expectError(error.InvalidHttpResponse, responseFrame("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nRetry-After: soon\r\n\r\n{}"));
}

fn testConnection(port: u16) Connection {
    return .{ .descriptor = .{ .endpoint_port = port, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "owner-token" }, .expected_store = .{1} ** 16, .expected_session = .{2} ** 16, .bearer_token = "owner-secret" };
}

fn blockedConnect(io: std.Io, _: u16) !std.Io.net.Stream {
    const until = std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(1), .clock = .awake });
    try until.wait(io);
    return error.UnexpectedConnect;
}

fn canceledAfterConnect(io: std.Io, port: u16) !std.Io.net.Stream {
    const stream = try connectLoopback(io, port);
    const until = std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(1), .clock = .awake });
    until.wait(io) catch {};
    return stream;
}

fn observePeerClose(io: std.Io, stream: std.Io.net.Stream) !void {
    var reader = stream.reader(io, &.{});
    var byte: [1]u8 = undefined;
    var target = [_][]u8{&byte};
    const count = reader.interface.readVec(&target) catch |err| switch (err) {
        error.EndOfStream => return,
        error.ReadFailed => return reader.err orelse error.ReadFailed,
    };
    if (count != 0) return error.SocketNotClosed;
}

test "PF08 persistent open bounds blocked connect and frees owned buffers" {
    var threaded_io: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer threaded_io.deinit();
    try std.testing.expectError(error.DeadlineExceeded, Session.openTimedWithConnector(std.testing.allocator, threaded_io.io(), testConnection(1), 10, blockedConnect));
}

test "PF08 timed open closes a connected socket after timeout wins" {
    var threaded_io: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer threaded_io.deinit();
    const io = threaded_io.io();
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    try std.testing.expectError(error.DeadlineExceeded, Session.openTimedWithConnector(std.testing.allocator, io, testConnection(listener.socket.address.ip4.port), 10, canceledAfterConnect));
    const peer = try listener.accept(io);
    defer peer.close(io);
    const Completion = union(enum) { closed: anyerror!void, timeout: std.Io.Cancelable!void };
    var results: [2]Completion = undefined;
    var select: std.Io.Select(Completion) = .init(io, &results);
    defer select.cancelDiscard();
    try select.concurrent(.closed, observePeerClose, .{ io, peer });
    try select.concurrent(.timeout, waitDeadline, .{ io, std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(500), .clock = .awake }) });
    switch (try select.await()) {
        .closed => |result| try result,
        .timeout => return error.SocketNotClosed,
    }
}

test "sendFrame rejects bodies larger than one MiB" {
    var threaded_io: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer threaded_io.deinit();
    var empty: [0]u8 = .{};
    var session = Session{
        .allocator = std.testing.allocator,
        .io = threaded_io.io(),
        .stream = null,
        .port = 1,
        .bearer_token = &empty,
        .request_buffer = &empty,
        .response_buffer = &empty,
    };
    const oversized = try std.testing.allocator.alloc(u8, 1024 * 1024 + 1);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, 'x');
    try std.testing.expectError(error.RequestTooLarge, session.sendFrame(.command, oversized));
}

test "sendFrame accepts a one MiB body up to the size guard" {
    var threaded_io: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer threaded_io.deinit();
    const token = try std.testing.allocator.dupe(u8, "owner-secret");
    defer std.testing.allocator.free(token);
    const request_buffer = try std.testing.allocator.alloc(u8, 1024 * 1024 + 8192);
    defer std.testing.allocator.free(request_buffer);
    const response_buffer = try std.testing.allocator.alloc(u8, 1024 * 1024 + 8192);
    defer std.testing.allocator.free(response_buffer);
    const body = try std.testing.allocator.alloc(u8, 1024 * 1024);
    defer std.testing.allocator.free(body);
    @memset(body, 'x');
    var session = Session{
        .allocator = std.testing.allocator,
        .io = threaded_io.io(),
        .stream = null,
        .port = 1,
        .bearer_token = token,
        .request_buffer = request_buffer,
        .response_buffer = response_buffer,
    };
    // At exactly the limit the size guard passes; with no stream the next step
    // reports Closed rather than RequestTooLarge.
    try std.testing.expectError(error.Closed, session.sendFrame(.command, body));
}
