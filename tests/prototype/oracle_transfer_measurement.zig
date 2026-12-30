const std = @import("std");
const rural = @import("rural");
const server = rural.mcp_server;
const tools = rural.mcp_tools;
const stdio = rural.mcp_stdio;
const client_module = @import("mcp_client");
const bench = @import("oracle_bench");

test "five Oracle questions use MCP stdio discovery, scoped calls, and bounded unchanged delta" {
    const Demo = struct {
        fn call(_: ?*anyopaque, _: tools.Scope, invocation: tools.Invocation) ![]const u8 {
            const plan = invocation.arguments.object.get("plan").?.string;
            if (std.mem.eql(u8, plan, "island_signups_purchases")) return "{\"content\":[{\"type\":\"text\",\"text\":\"island-a signups 2001 purchases 7998; island-b signups 1999 purchases 7998; coverage complete\"}]}";
            if (std.mem.eql(u8, plan, "compatible_conversion_per_million")) return "{\"content\":[{\"type\":\"text\",\"text\":\"island-a 3997001; island-b 4001000; compatible coverage complete\"}]}";
            if (std.mem.eql(u8, plan, "changes_around_deployment")) return "{\"content\":[{\"type\":\"text\",\"text\":\"deployment-change; coverage complete\"}]}";
            if (std.mem.eql(u8, plan, "projects_on_older_governance")) return "{\"content\":[{\"type\":\"text\",\"text\":\"project-river; evidence governance-v1\"}]}";
            if (invocation.name == .changes) return "{\"content\":[{\"type\":\"text\",\"text\":\"unchanged\"}]}";
            return "{\"content\":[{\"type\":\"text\",\"text\":\"TEST_CREDIT scale 2 island-a 799578 island-b 800100\"}]}";
        }
    };
    var gateway = server.Gateway{ .allocator = std.testing.allocator, .scope = .{ .branch_id = 1, .collection = "islands", .authority_epoch = 9 }, .dispatcher = .{ .call = Demo.call } };
    var pipe = try stdio.Session.init(std.testing.allocator, &gateway);
    defer pipe.deinit();
    var client = client_module.Client.init(std.testing.allocator, &pipe);
    const report = try bench.run(&client);
    try pipe.finish();
    try std.testing.expectEqual(@as(usize, 5), report.exact_answers);
    try std.testing.expectEqual(@as(usize, 9), report.calls);
    try std.testing.expect(report.request_bytes + report.response_bytes < report.full_authorized_input_bytes);
    try std.testing.expect(!report.tokens_measured);
}
