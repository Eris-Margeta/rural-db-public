const std = @import("std");
const rural = @import("rural");
const server = rural.mcp_server;
const tools = rural.mcp_tools;
const stdio = rural.mcp_stdio;

test "mcp pipe lifecycle has clean stdout and scoped service calls" {
    const Demo = struct {
        fn call(_: ?*anyopaque, _: tools.Scope, invocation: tools.Invocation) ![]const u8 {
            try std.testing.expectEqual(tools.Name.catalog, invocation.name);
            return "{\"content\":[{\"type\":\"text\",\"text\":\"scoped\"}]}";
        }
    };
    var gateway = server.Gateway{ .allocator = std.testing.allocator, .scope = .{ .branch_id = 1, .collection = "islands", .authority_epoch = 8 }, .dispatcher = .{ .call = Demo.call } };
    var pipe = try stdio.Session.init(std.testing.allocator, &gateway);
    defer pipe.deinit();
    var output = std.array_list.Managed(u8).init(std.testing.allocator);
    defer output.deinit();
    try pipe.feed("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"catalog\",\"arguments\":{\"branch_id\":1,\"collection\":\"islands\"}}}\n", &output);
    try pipe.finish();
    try std.testing.expect(std.mem.indexOf(u8, output.items, "scoped") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.items, "Content-Length") == null);
}
