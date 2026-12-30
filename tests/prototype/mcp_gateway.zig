const std = @import("std");
const rural = @import("rural");
const Gateway = rural.mcp_server.Gateway;
const tools = rural.mcp_tools;
const a = std.testing.allocator;
const init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}";
const Demo = struct {
    fn call(raw: ?*anyopaque, _: tools.Scope, _: tools.Invocation) ![]const u8 {
        const count: *usize = @ptrCast(@alignCast(raw.?));
        count.* += 1;
        return "{\"content\":[]}";
    }
};
fn response(g: *Gateway, frame: []const u8) !std.json.Parsed(std.json.Value) {
    const bytes = (try g.handle(frame)) orelse return error.MissingResponse;
    defer a.free(bytes);
    return std.json.parseFromSlice(std.json.Value, a, bytes, .{ .allocate = .alloc_always });
}
test "gateway initialization supplies implementation metadata" {
    var count: usize = 0;
    var g: Gateway = .{ .allocator = a, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .context = &count, .call = Demo.call } };
    const reply = try response(&g, init);
    defer reply.deinit();
    try std.testing.expect(reply.value.object.get("result").?.object.contains("serverInfo"));
    try std.testing.expect(reply.value.object.get("result").?.object.get("capabilities").?.object.get("tools").? == .object);
}
test "gateway malformed messages return errors and string IDs stay escaped" {
    var count: usize = 0;
    var g: Gateway = .{ .allocator = a, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .context = &count, .call = Demo.call }, .state = .ready };
    const bad = try response(&g, "{");
    defer bad.deinit();
    try std.testing.expectEqual(-32700, bad.value.object.get("error").?.object.get("code").?.integer);
    const escaped = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":\"a\\n\\u0000\\\"č\",\"method\":\"ping\"}");
    defer escaped.deinit();
    try std.testing.expectEqualStrings("a\n\x00\"č", escaped.value.object.get("id").?.string);
    try std.testing.expect(escaped.value.object.contains("result"));
}
test "gateway notifications neither dispatch tools nor advance request lifecycle" {
    var count: usize = 0;
    var g: Gateway = .{ .allocator = a, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .context = &count, .call = Demo.call }, .state = .ready };
    try std.testing.expect((try g.handle("{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"query\"}}")) == null);
    try std.testing.expectEqual(0, count);
    g.state = .awaiting_initialize;
    try std.testing.expect((try g.handle("{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}")) == null);
    try std.testing.expectEqual(rural.mcp_server.State.awaiting_initialize, g.state);
    const initialized = try response(&g, init);
    defer initialized.deinit();
    const wrong = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"notifications/initialized\"}");
    defer wrong.deinit();
    try std.testing.expect(wrong.value.object.contains("error"));
    try std.testing.expectEqual(rural.mcp_server.State.awaiting_initialized, g.state);
}
test "gateway negotiates pinned version and enforces discovery allowlist" {
    var count: usize = 0;
    var g: Gateway = .{ .allocator = a, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .context = &count, .call = Demo.call }, .available_tools = &.{.query} };
    const reply = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2099-01-01\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}");
    defer reply.deinit();
    try std.testing.expectEqualStrings("2025-11-25", reply.value.object.get("result").?.object.get("protocolVersion").?.string);
    try std.testing.expect((try g.handle("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")) == null);
    const listed = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
    defer listed.deinit();
    const rows = listed.value.object.get("result").?.object.get("tools").?.array.items;
    try std.testing.expectEqual(1, rows.len);
    try std.testing.expectEqualStrings("query", rows[0].object.get("name").?.string);
    const schema = rows[0].object.get("inputSchema").?.object;
    try std.testing.expectEqualStrings("object", schema.get("type").?.string);
    try std.testing.expect(!schema.get("additionalProperties").?.bool);
    const denied = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"catalog\"}}");
    defer denied.deinit();
    try std.testing.expect(denied.value.object.contains("error"));
    try std.testing.expectEqual(0, count);
    const called = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"query\"}}");
    defer called.deinit();
    try std.testing.expectEqual(1, count);
}
test "gateway preserves malformed envelope ID and rejects array params" {
    var count: usize = 0;
    var g: Gateway = .{ .allocator = a, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .context = &count, .call = Demo.call } };
    const reply = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":false}");
    defer reply.deinit();
    try std.testing.expectEqual(9, reply.value.object.get("id").?.integer);
    const array = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"initialize\",\"params\":[]}");
    defer array.deinit();
    try std.testing.expect(array.value.object.contains("error"));
    const missing = try response(&g, "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}");
    defer missing.deinit();
    try std.testing.expect(missing.value.object.contains("error"));
    try std.testing.expectEqual(rural.mcp_server.State.awaiting_initialize, g.state);
}
fn allocations(allocator: std.mem.Allocator) !void {
    var count: usize = 0;
    var g: Gateway = .{ .allocator = allocator, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .context = &count, .call = Demo.call } };
    const bytes = (try g.handle(init)).?;
    defer allocator.free(bytes);
}
test "gateway initialization allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, allocations, .{});
}
