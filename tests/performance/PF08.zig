const std = @import("std");
const rural = @import("rural");
const http = rural.http_transport;
const loopback = rural.service_loopback;
const Connection = rural.client_connection.Connection;
const Session = rural.client_connection.Session;
const Io = std.Io;
const a = std.testing.allocator;

test "PF08 strict parse rejects a suffix while frame parse isolates both requests" {
    const first = "POST /v1/status HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}";
    const second = "POST /v1/query HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    const both = first ++ second;
    try std.testing.expectError(error.TrailingBytes, http.parseRequest(both, .{}));
    var parser = try http.Parser.init(.{});
    const frame = (try parser.parseFrame(both)).?;
    try std.testing.expectEqual(first.len, frame.consumed);
    try std.testing.expectEqualStrings("/v1/status", frame.request.target);
    try std.testing.expect(!frame.request.connection_close);
    var next = try http.Parser.init(.{});
    const following = (try next.parseFrame(both[frame.consumed..])).?;
    try std.testing.expectEqual(second.len, following.consumed);
    try std.testing.expect(following.request.connection_close);
    try std.testing.expectError(error.DuplicateHeader, http.parseRequest(
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n", .{},
    ));
    var output: [512]u8 = undefined;
    const response = try http.encodeJsonResponseMode(&output, .ok, "{}", false);
    try std.testing.expect(std.mem.indexOf(u8, response, "Connection: keep-alive\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "Content-Length: 2\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, try http.encodeJsonResponse(&output, .ok, "{}"), "Connection: close\r\n") != null);
}

const Recorder = struct {
    calls: std.atomic.Value(usize) = .init(0),
    fn handle(raw: ?*anyopaque, context: loopback.RequestContext) !loopback.Response {
        const self: *Recorder = @ptrCast(@alignCast(raw.?));
        _ = self.calls.fetchAdd(1, .acq_rel);
        try context.check();
        const route: []const u8 = switch (context.route) { .status => "status", .query => "query", .command => "command", else => "other" };
        if (!context.can_write and context.route == .command)
            return .{ .status = .forbidden, .body = "{\"error\":\"forbidden\"}" };
        return .{ .body = try std.fmt.allocPrint(context.allocator, "{{\"principal\":\"{s}\",\"route\":\"{s}\"}}", .{ context.principal_id, route }) };
    }
};
fn options() loopback.Options {
    return .{
        .token = "owner-secret",
        .credentials = &.{.{ .token = "reader-secret", .principal_id = "reader", .can_write = false }},
        .max_connections = 1,
        .request_timeout_ms = 500,
        .idle_timeout_ms = 80,
        .connection_lifetime_ms = 2_000,
        .max_requests_per_connection = 2,
    };
}
fn request(port: u16, path: []const u8, token: []const u8, extra: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "POST {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n{s}\r\n{{}}", .{ path, port, token, extra });
}
fn rawExchange(io: Io, port: u16, wire: []const u8, output: []u8) !usize {
    const address: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    writer.interface.writeAll(wire) catch return writer.err orelse error.WriteFailed;
    var reader = stream.reader(io, &.{});
    var used: usize = 0;
    while (used < output.len) {
        var target = [_][]u8{output[used..]};
        const n = reader.interface.readVec(&target) catch |err| switch (err) {
            error.EndOfStream => return used,
            error.ReadFailed => return reader.err orelse error.ReadFailed,
        };
        if (n == 0) return used;
        used += n;
    }
    return error.TestOutputTooSmall;
}
fn deadline(io: Io, when: Io.Clock.Timestamp) Io.Cancelable!void {
    try when.wait(io);
}
fn rawBounded(io: Io, port: u16, wire: []const u8, output: []u8) !usize {
    return rawBoundedWithin(io, port, wire, output, 5000);
}
fn rawBoundedWithin(io: Io, port: u16, wire: []const u8, output: []u8, timeout_ms: u32) !usize {
    const Completion = union(enum) { result: anyerror!usize, timeout: Io.Cancelable!void };
    var results: [2]Completion = undefined;
    var select: Io.Select(Completion) = .init(io, &results);
    defer select.cancelDiscard();
    try select.concurrent(.result, rawExchange, .{ io, port, wire, output });
    try select.concurrent(.timeout, deadline, .{ io, Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake }) });
    return switch (try select.await()) { .result => |result| result, .timeout => error.TestDeadlineExceeded };
}
fn connection(port: u16) Connection {
    return .{ .descriptor = .{ .endpoint_port = port, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "owner-token" }, .expected_store = .{1} ** 16, .expected_session = .{2} ** 16, .bearer_token = "owner-secret" };
}

test "PF08 persistent client rejects stale identity and injected bearer before connect" {
    var stale = connection(1);
    stale.expected_session = .{3} ** 16;
    try std.testing.expectError(error.StaleSession, Session.open(std.testing.failing_allocator, std.testing.io, stale));
    var injected = connection(1);
    injected.bearer_token = "owner-secret\r\nHost: evil";
    try std.testing.expectError(error.InvalidCredential, Session.open(std.testing.failing_allocator, std.testing.io, injected));
}

test "PF08 raw socket uses independent credentials, exact frames and closes malformed second request" {
    var runtime: Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var server = try loopback.Server.start(a, io, options());
    defer server.close();
    var recorder: Recorder = .{};
    var running = try io.concurrent(loopback.Server.run, .{ &server, loopback.Handler{ .context = &recorder, .function = Recorder.handle } });
    defer running.cancel(io) catch {};
    const one = try request(server.port(), "/v1/status", "owner-secret", "");
    defer a.free(one);
    const two = try request(server.port(), "/v1/query", "reader-secret", "Connection: close\r\n");
    defer a.free(two);
    const joined = try std.mem.concat(a, u8, &.{ one, two });
    defer a.free(joined);
    var output: [4096]u8 = undefined;
    const n = try rawBounded(io, server.port(), joined, &output);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, output[0..n], "HTTP/1.1 200"));
    try std.testing.expect(std.mem.indexOf(u8, output[0..n], "\"principal\":\"owner\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, output[0..n], "\"principal\":\"reader\"") != null);
    try std.testing.expectEqual(@as(usize, 2), recorder.calls.load(.acquire));

    const bad = try request(server.port(), "/v1/query", "owner-secret", "Content-Length: 2\r\n");
    defer a.free(bad);
    const malformed = try std.mem.concat(a, u8, &.{ one, bad });
    defer a.free(malformed);
    const malformed_n = try rawBounded(io, server.port(), malformed, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..malformed_n], "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..malformed_n], "HTTP/1.1 400"));
    try std.testing.expectEqual(@as(usize, 3), recorder.calls.load(.acquire));

    const wrong = try request(server.port(), "/v1/query", "wrong-secret", "");
    defer a.free(wrong);
    const unauthenticated = try std.mem.concat(a, u8, &.{ one, wrong });
    defer a.free(unauthenticated);
    const wrong_n = try rawBounded(io, server.port(), unauthenticated, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..wrong_n], "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..wrong_n], "HTTP/1.1 401"));
    try std.testing.expectEqual(@as(usize, 4), recorder.calls.load(.acquire));
}

test "PF08 client session reuses one socket and old one-shot client still closes" {
    var runtime: Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var server = try loopback.Server.start(a, io, options());
    defer server.close();
    var recorder: Recorder = .{};
    var running = try io.concurrent(loopback.Server.run, .{ &server, loopback.Handler{ .context = &recorder, .function = Recorder.handle } });
    defer running.cancel(io) catch {};
    var client = try Session.open(a, io, connection(server.port()));
    defer client.close();
    const first = try client.send(a, .status, "{}", 2000);
    defer a.free(first);
    try std.testing.expect(std.mem.indexOf(u8, first, "\"principal\":\"owner\"") != null);
    try std.testing.expect(!client.closed);
    const second = try client.send(a, .query, "{}", 2000);
    defer a.free(second);
    try std.testing.expect(std.mem.indexOf(u8, second, "\"route\":\"query\"") != null);
    try std.testing.expectEqual(@as(usize, 2), client.exchanges);
    try std.testing.expect(client.closed);
    try std.testing.expectError(error.Closed, client.send(a, .status, "{}", 1000));
    const old = try connection(server.port()).send(a, io, .status, "{}", 2000);
    defer a.free(old);
    try std.testing.expect(std.mem.indexOf(u8, old, "\"route\":\"status\"") != null);
    try std.testing.expectEqual(@as(usize, 3), recorder.calls.load(.acquire));
}

test "PF08 request count closes before buffered second request and releases the worker" {
    var runtime: Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var chosen = options();
    chosen.max_requests_per_connection = 1;
    chosen.idle_timeout_ms = 40;
    chosen.connection_lifetime_ms = 100;
    chosen.request_timeout_ms = 60;
    var server = try loopback.Server.start(a, io, chosen);
    defer server.close();
    var recorder: Recorder = .{};
    var running = try io.concurrent(loopback.Server.run, .{ &server, loopback.Handler{ .context = &recorder, .function = Recorder.handle } });
    defer running.cancel(io) catch {};
    const request_one = try request(server.port(), "/v1/status", "owner-secret", "");
    defer a.free(request_one);
    const joined = try std.mem.concat(a, u8, &.{ request_one, request_one });
    defer a.free(joined);
    var output: [4096]u8 = undefined;
    const used = try rawBounded(io, server.port(), joined, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..used], "HTTP/1.1 200"));
    try std.testing.expect(std.mem.indexOf(u8, output[0..used], "Connection: close\r\n") != null);
    try std.testing.expectEqual(@as(usize, 1), recorder.calls.load(.acquire));
    const next_used = try rawBounded(io, server.port(), request_one, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..next_used], "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(usize, 2), recorder.calls.load(.acquire));
}

test "PF08 idle and incomplete second frame expire without dispatch" {
    var runtime: Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var chosen = options();
    chosen.idle_timeout_ms = 40;
    chosen.connection_lifetime_ms = 200;
    chosen.request_timeout_ms = 80;
    var server = try loopback.Server.start(a, io, chosen);
    defer server.close();
    var recorder: Recorder = .{};
    var running = try io.concurrent(loopback.Server.run, .{ &server, loopback.Handler{ .context = &recorder, .function = Recorder.handle } });
    defer running.cancel(io) catch {};
    const first = try request(server.port(), "/v1/status", "owner-secret", "");
    defer a.free(first);
    var output: [4096]u8 = undefined;
    const idle_bytes = try rawBounded(io, server.port(), first, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..idle_bytes], "HTTP/1.1 200"));
    const partial = "POST /v1/query HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 10\r\n";
    const with_partial = try std.mem.concat(a, u8, &.{ first, partial });
    defer a.free(with_partial);
    const partial_bytes = try rawBounded(io, server.port(), with_partial, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..partial_bytes], "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(usize, 2), recorder.calls.load(.acquire));
    const recovered = try rawBounded(io, server.port(), first, &output);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..recovered], "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(usize, 3), recorder.calls.load(.acquire));
}

test "PF08 total lifetime closes a reused socket before the larger idle limit" {
    var runtime: Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var chosen = options();
    chosen.idle_timeout_ms = 1_000;
    chosen.connection_lifetime_ms = 100;
    chosen.request_timeout_ms = 1_000;
    var server = try loopback.Server.start(a, io, chosen);
    defer server.close();
    var recorder: Recorder = .{};
    var running = try io.concurrent(loopback.Server.run, .{ &server, loopback.Handler{ .context = &recorder, .function = Recorder.handle } });
    defer running.cancel(io) catch {};
    const first = try request(server.port(), "/v1/status", "owner-secret", "");
    defer a.free(first);
    var output: [4096]u8 = undefined;
    const n = try rawBoundedWithin(io, server.port(), first, &output, 800);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output[0..n], "HTTP/1.1 200"));
    try std.testing.expectEqual(@as(usize, 1), recorder.calls.load(.acquire));
}

fn partialReply(io: Io, listener: *Io.net.Server) !void {
    const stream = try listener.accept(io);
    defer stream.close(io);
    var reader = stream.reader(io, &.{});
    var input: [4096]u8 = undefined;
    var chunks = [_][]u8{&input};
    _ = try reader.interface.readVec(&chunks);
    var writer = stream.writer(io, &.{});
    try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\n{}");
}
test "PF08 truncated response closes the session without replay" {
    var runtime: Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    const address: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    var responder = try io.concurrent(partialReply, .{ io, &listener });
    defer responder.cancel(io) catch {};
    var client = try Session.open(a, io, connection(listener.socket.address.ip4.port));
    defer client.close();
    try std.testing.expectError(error.IncompleteResponse, client.send(a, .status, "{}", 1000));
    try std.testing.expect(client.closed);
    try std.testing.expectEqual(@as(usize, 0), client.exchanges);
    try std.testing.expectError(error.Closed, client.send(a, .status, "{}", 1000));
}
