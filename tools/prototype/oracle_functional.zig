//! Functional Oracle discovery, exact answers and unchanged-delta checks.
const std = @import("std");
const mcp = @import("mcp_client");

pub const Question = struct { tool: []const u8, plan: []const u8, expected: []const u8 };

pub const questions = [_]Question{
    .{ .tool = "catalog", .plan = "island_signups_purchases", .expected = "2001" },
    .{ .tool = "query", .plan = "compatible_conversion_per_million", .expected = "3997001" },
    .{ .tool = "changes", .plan = "changes_around_deployment", .expected = "deployment-change" },
    .{ .tool = "context", .plan = "projects_on_older_governance", .expected = "project-river" },
    .{ .tool = "expand", .plan = "revenue_after_refunds_by_asset", .expected = "799578" },
};

pub const Report = struct {
    request_bytes: usize,
    response_bytes: usize,
    calls: usize,
    exact_answers: usize,
    tokens_measured: bool = false,
};

pub fn run(client: *mcp.Client) !Report {
    const init = try client.initialize();
    defer client.allocator.free(init);
    if (std.mem.indexOf(u8, init, "2025-11-25") == null) return error.ProtocolNegotiationFailed;
    try client.initialized();
    const discovery = try client.listTools();
    defer client.allocator.free(discovery);
    if (std.mem.indexOf(u8, discovery, "catalog") == null or std.mem.indexOf(u8, discovery, "changes") == null) return error.DiscoveryFailed;

    var exact_answers: usize = 0;
    for (questions, 0..) |question, index| {
        var arguments: [256]u8 = undefined;
        const encoded = try std.fmt.bufPrint(&arguments, "{{\"branch_id\":1,\"collection\":\"islands\",\"plan\":\"{s}\",\"delta\":{s}}}", .{ question.plan, if (index == questions.len - 1) "true" else "false" });
        const response = try client.call(question.tool, encoded);
        defer client.allocator.free(response);
        if (std.mem.indexOf(u8, response, question.expected) != null) exact_answers += 1;
    }
    const unchanged = try client.call("changes", "{\"branch_id\":1,\"collection\":\"islands\",\"plan\":\"revenue_after_refunds_by_asset\",\"delta\":true}");
    defer client.allocator.free(unchanged);
    if (std.mem.indexOf(u8, unchanged, "unchanged") == null) return error.UnchangedDeltaFailed;

    return .{
        .request_bytes = client.stats.request_bytes,
        .response_bytes = client.stats.response_bytes,
        .calls = client.stats.calls,
        .exact_answers = exact_answers,
    };
}
