const std = @import("std");
const rural = @import("rural");
const Connection = rural.client_connection.Connection;
const a = std.testing.allocator;
fn connection(port: u16) Connection {
    return .{ .descriptor = .{ .endpoint_port = port, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "private-token" }, .expected_store = .{1} ** 16, .expected_session = .{2} ** 16, .bearer_token = "secret" };
}
fn reply(io: std.Io, listener: *std.Io.net.Server, wire: []const u8, stall: bool) !void {
    const stream = try listener.accept(io);
    defer stream.close(io);
    var reader = stream.reader(io, &.{});
    var buffer: [4096]u8 = undefined;
    var parts = [_][]u8{&buffer};
    _ = try reader.interface.readVec(&parts);
    if (stall) {
        const deadline: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromSeconds(10), .clock = .awake });
        try deadline.wait(io);
    }
    var writer = stream.writer(io, &.{});
    try writer.interface.writeAll(wire);
}
test "HTTP client actual socket validates response identity and rejects framing" {
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    const json = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"0123456789abcdef0123456789abcdef\",\"ok\":true,\"result\":{\"store_id\":\"01010101010101010101010101010101\",\"session_id\":\"02020202020202020202020202020202\"}}";
    const success = try std.fmt.allocPrint(a, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ json.len, json });
    defer a.free(success);
    const cases = [_]struct { wire: []const u8, failure: ?anyerror = null, stall: bool = false }{
        .{ .wire = success },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}", .failure = error.IncompleteResponse },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}x", .failure = error.InvalidHttpResponse },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}", .failure = error.InvalidHttpResponse },
        .{ .wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", .failure = error.InvalidHttpResponse },
        .{ .wire = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", .failure = error.HttpStatus },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n", .failure = error.ResponseTooLarge },
        .{ .wire = "", .failure = error.DeadlineExceeded, .stall = true },
    };
    for (cases) |case| {
        var listener = try address.listen(io, .{});
        defer listener.deinit(io);
        var responder = try io.concurrent(reply, .{ io, &listener, case.wire, case.stall });
        defer responder.cancel(io) catch {};
        const conn = connection(listener.socket.address.ip4.port);
        const result = conn.send(a, io, .status, "{}", if (case.stall) 30 else 3000);
        if (case.failure) |failure| {
            try std.testing.expectError(failure, result);
        } else {
            const body = try result;
            defer a.free(body);
            try std.testing.expectEqualStrings(json, body);
            var decoded = try rural.client.decode(a, body, "0123456789abcdef0123456789abcdef");
            defer decoded.deinit();
            try std.testing.expect(decoded.ok);
            try std.testing.expectError(error.ResponseIdentityMismatch, rural.client.decode(a, body, "ffffffffffffffffffffffffffffffff"));
        }
    }
}
test "HTTP client rejects injected bearer before allocation or I/O" {
    var conn = connection(1);
    for ([_][]const u8{ "", "secret\r\nInjected: yes", "two words", "=", "a=b" }) |token| {
        conn.bearer_token = token;
        try std.testing.expectError(error.InvalidCredential, conn.send(std.testing.failing_allocator, std.testing.io, .status, "{}", 1));
    }
}

test "session bounded replies reject whitespace wire growth before JSON decoding" {
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    const json = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"00000000000000000000000000000000\",\"ok\":true,\"result\":{}}";
    for ([_]usize{ 64 * 1024, 64 * 1024 + 1 }) |size| {
        const body = try a.alloc(u8, size);
        defer a.free(body);
        @memset(body, ' ');
        @memcpy(body[0..json.len], json);
        const wire = try std.fmt.allocPrint(a, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        defer a.free(wire);
        var listener = try address.listen(io, .{});
        defer listener.deinit(io);
        var responder = try io.concurrent(reply, .{ io, &listener, wire, false });
        defer responder.cancel(io) catch {};
        const session: rural.client_session.Session = .{ .descriptor = .{ .endpoint_port = listener.socket.address.ip4.port, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "runtime-owner-token" }, .token = .{'a'} ** 64 };
        const result = session.sendBounded(a, io, .status, "{}", 3000, 64 * 1024);
        if (size > 64 * 1024) {
            try std.testing.expectError(error.ResponseTooLarge, result);
        } else {
            var response = try result;
            defer response.deinit();
            try std.testing.expect(response.ok);
        }
        try std.testing.expectError(error.InvalidResponseLimit, session.sendBounded(std.testing.failing_allocator, io, .status, "{}", 3000, 0));
    }
}
