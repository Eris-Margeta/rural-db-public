const std = @import("std");
const rural = @import("rural");
const client = rural.client;
const connection = rural.client_connection;

test "P08 client-cli rejects malformed replies and preserves runtime identity" {
    const id = "0123456789abcdef0123456789abcdef";
    const valid = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"0123456789abcdef0123456789abcdef\",\"ok\":true,\"delivery_authority_epoch\":\"7\"}";
    var decoded = try client.decode(std.testing.allocator, valid, id);
    defer decoded.deinit();
    try std.testing.expect(decoded.ok);
    try std.testing.expectError(error.ResponseIdentityMismatch, client.decode(std.testing.allocator, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"ffffffffffffffffffffffffffffffff\",\"ok\":true}", id));
    try std.testing.expectError(error.DuplicateField, client.decode(std.testing.allocator, "{\"protocol\":\"rural.prototype/2\",\"protocol\":\"rural.prototype/2\",\"request_id\":\"0123456789abcdef0123456789abcdef\",\"ok\":true}", id));

    const descriptor = rural.service_runtime.Descriptor{ .endpoint_port = 9191, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "ignored-by-client" };
    const conn = connection.Connection{ .descriptor = descriptor, .expected_store = .{1} ** 16, .expected_session = .{2} ** 16, .bearer_token = "secret-token" };
    const request = try conn.formatRequest(std.testing.allocator, .status, "{}");
    defer std.testing.allocator.free(request);
    try std.testing.expect(std.mem.indexOf(u8, request, "/v1/status") != null);
    const wrong_store = connection.Connection{ .descriptor = descriptor, .expected_store = .{3} ** 16, .expected_session = .{2} ** 16, .bearer_token = "secret-token" };
    try std.testing.expectError(error.WrongStore, wrong_store.verify());
}

fn statusHandler(_: ?*anyopaque, _: rural.service_loopback.RequestContext) !rural.service_loopback.Response {
    return .{ .body = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"0123456789abcdef0123456789abcdef\",\"ok\":true,\"delivery_authority_epoch\":\"1\"}" };
}

fn exchange(io: std.Io, port: u16, wire: []const u8, output: []u8) !usize {
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    try writer.interface.writeAll(wire);
    var reader = stream.reader(io, &.{});
    var parts = [_][]u8{output};
    return reader.interface.readVec(&parts);
}

test "P08 client-cli reaches the authenticated service dispatcher over loopback" {
    var runtime: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var server = try rural.service_loopback.Server.start(std.testing.allocator, io, .{ .token = "test-client-token", .max_connections = 1, .max_response_bytes = 2048, .callback_memory_bytes = 8192, .max_buffer_bytes = 2 * 1024 * 1024 });
    defer server.close();
    const handlers = rural.service_server.Handlers{ .status = .{ .function = statusHandler } };
    var running = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .context = @constCast(&handlers), .function = rural.service_server.dispatch } });
    defer running.cancel(io) catch {};
    const descriptor = rural.service_runtime.Descriptor{ .endpoint_port = server.port(), .store_id = .{9} ** 16, .session_id = .{8} ** 16, .owner_token_file = "runtime-owner-token" };
    const conn = connection.Connection{ .descriptor = descriptor, .expected_store = .{9} ** 16, .expected_session = .{8} ** 16, .bearer_token = "test-client-token" };
    const wire = try conn.formatRequest(std.testing.allocator, .status, "{}");
    defer std.testing.allocator.free(wire);
    var output: [4096]u8 = undefined;
    const used = try exchange(io, server.port(), wire, &output);
    const body_start = std.mem.indexOf(u8, output[0..used], "\r\n\r\n") orelse return error.MissingHttpBody;
    var reply = try client.decode(std.testing.allocator, output[body_start + 4 .. used], "0123456789abcdef0123456789abcdef");
    defer reply.deinit();
    try std.testing.expect(reply.ok);
    try std.testing.expectError(error.Canceled, running.cancel(io));
}
