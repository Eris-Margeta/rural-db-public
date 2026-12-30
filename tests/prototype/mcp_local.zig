const std = @import("std");
const local = @import("rural").mcp_local;
const a = std.testing.allocator;
fn build(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer parsed.deinit();
    return local.buildQuery(allocator, "projects", @splat(7), parsed.value);
}
fn allocations(allocator: std.mem.Allocator) !void {
    const bytes = try build(allocator, "{\"predicates\":[{\"operator\":\"eq\",\"field\":\"title\",\"value\":\"čć\"}],\"projection\":[\"title\"],\"sort\":{\"field\":\"title\",\"descending\":true},\"limit\":\"20\"}");
    defer allocator.free(bytes);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "\"branch_id\":\"1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "\"collection\":\"projects\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "07070707070707070707070707070707") != null);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "čć") != null);
}
test "local MCP query binds launch scope and owns output through allocation failures" {
    try allocations(a);
    try std.testing.checkAllAllocationFailures(a, allocations, .{});
}
test "local MCP denies all authority overrides even equal values" {
    for ([_][]const u8{ "{\"collection\":\"projects\"}", "{\"branch_id\":\"1\"}", "{\"operation\":\"query\"}", "{\"store_id\":\"x\"}", "{\"session_id\":\"x\"}", "{\"token\":\"x\"}", "{\"unknown\":false}" }) |raw| try std.testing.expectError(error.ScopeOverride, build(a, raw));
}
test "local MCP validates query types nested fields and bounds" {
    for ([_][]const u8{ "{\"limit\":0}", "{\"projection\":[1]}", "{\"sort\":{\"field\":\"title\",\"descending\":1}}", "{\"sort\":{\"field\":\"title\",\"collection\":\"other\"}}", "{\"predicates\":[{\"operator\":\"exists\",\"field\":\"title\",\"value\":1}]}" }) |raw| try std.testing.expectError(error.InvalidArguments, build(a, raw));
    try std.testing.expectError(error.LimitExceeded, build(a, "{\"limit\":\"201\"}"));
    try std.testing.expectError(error.LimitExceeded, build(a, "{\"limit\":\"0\"}"));
    try std.testing.expectError(error.InvalidPlan, build(a, "{\"predicates\":[{\"operator\":\"eq\",\"field\":\"title\",\"value\":{}}]}"));
}

test "local MCP rejects protected configured collections" {
    for ([_][]const u8{ "_private", "schemas", "relations", "ledger", "events", "grants" }) |collection| try std.testing.expectError(error.ReservedNamespace, local.buildQuery(a, collection, @splat(1), .{ .object = .{} }));
}
