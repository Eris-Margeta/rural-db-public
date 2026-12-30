const std = @import("std");
const rural = @import("rural");
const relations = rural.client_relations;
const a = std.testing.allocator;
const id = "00000000000000000000000000000000";
const source = "document/a%2Fb/c";
const row = "{\"id\":\"edge with space\",\"from\":\"document/a%2Fb/c\",\"to\":\"document/a%2Fb/d\",\"kind\":\"legacy kind\",\"properties\":{\"nested\":{\"tags\":[\"čć\",true]},\"large\":1844674407370955161601}}";
fn response(allocator: std.mem.Allocator, rows: []const u8) !rural.client.Response {
    const raw = try std.mem.concat(allocator, u8, &.{ "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"" ++ id ++ "\",\"ok\":true,\"delivery_authority_epoch\":\"1\",\"view\":{\"store_id\":\"" ++ id ++ "\",\"branch_id\":\"1\",\"snapshot\":\"3\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"1\",\"coverage_position\":\"3\"},\"result\":", rows, "}" });
    defer allocator.free(raw);
    return rural.client.decode(allocator, raw, id);
}
fn owned(allocator: std.mem.Allocator) !void {
    var reply = try response(allocator, "[" ++ row ++ "]");
    var released = false;
    defer if (!released) reply.deinit();
    var snapshot = try relations.decode(allocator, &reply, @splat(0), 1, source);
    defer snapshot.deinit();
    reply.deinit();
    released = true;
    try std.testing.expectEqualStrings(source, snapshot.source);
    try std.testing.expectEqualStrings("edge with space", snapshot.edges[0].id);
    try std.testing.expectEqualStrings("legacy kind", snapshot.edges[0].kind);
    try std.testing.expectEqualStrings("1844674407370955161601", snapshot.edges[0].properties.object.get("large").?.number_string);
    try std.testing.expectEqualStrings("čć", snapshot.edges[0].properties.object.get("nested").?.object.get("tags").?.array.items[0].string);
}
test "relations own exact nested properties after response release and roll back allocation failures" {
    try owned(a);
    try std.testing.checkAllAllocationFailures(a, owned, .{});
}
test "relations reject wrong identities duplicates and malformed edge shapes" {
    var reply = try response(a, "[" ++ row ++ "]");
    defer reply.deinit();
    try std.testing.expectError(error.StoreIdentityMismatch, relations.decode(a, &reply, @splat(1), 1, source));
    try std.testing.expectError(error.BranchIdentityMismatch, relations.decode(a, &reply, @splat(0), 3, source));
    try std.testing.expectError(error.InvalidRelations, relations.decode(a, &reply, @splat(0), 1, "document/a/b"));
    var duplicates = try response(a, "[" ++ row ++ "," ++ row ++ "]");
    defer duplicates.deinit();
    try std.testing.expectError(error.DuplicateIdentity, relations.decode(a, &duplicates, @splat(0), 1, source));
    const edge = &reply.parsed.value.object.getPtr("result").?.array.items[0].object;
    edge.getPtr("properties").?.* = .null;
    try std.testing.expectError(error.InvalidRelations, relations.decode(a, &reply, @splat(0), 1, source));
}
test "relations reject noncanonical and protected endpoints and invalid view stamp" {
    var reply = try response(a, "[" ++ row ++ "]");
    defer reply.deinit();
    const edge = &reply.parsed.value.object.getPtr("result").?.array.items[0].object;
    edge.getPtr("to").?.* = .{ .string = "document/a%2fb/d" };
    try std.testing.expectError(error.InvalidDocument, relations.decode(a, &reply, @splat(0), 1, source));
    edge.getPtr("to").?.* = .{ .string = "document/ledger/d" };
    try std.testing.expectError(error.ReservedNamespace, relations.decode(a, &reply, @splat(0), 1, source));
    reply.parsed.value.object.getPtr("delivery_authority_epoch").?.* = .{ .string = "2" };
    try std.testing.expectError(error.InvalidView, relations.decode(a, &reply, @splat(0), 1, source));
}
test "relations enforce edge count and summed canonical bytes" {
    var rows = std.array_list.Managed(u8).init(a);
    defer rows.deinit();
    try rows.append('[');
    for (0..201) |index| {
        if (index != 0) try rows.append(',');
        try rows.appendSlice(row);
    }
    try rows.append(']');
    var too_many = try response(a, rows.items);
    defer too_many.deinit();
    try std.testing.expectError(error.RelationsTooLarge, relations.decode(a, &too_many, @splat(0), 1, source));
    const padding = try a.alloc(u8, 33_000);
    defer a.free(padding);
    @memset(padding, 'x');
    const encoded = try std.json.Stringify.valueAlloc(a, .{
        .{ .id = "a", .from = source, .to = "document/a%2Fb/d", .kind = "relates", .properties = .{ .padding = padding } },
        .{ .id = "b", .from = source, .to = "document/a%2Fb/e", .kind = "relates", .properties = .{ .padding = padding } },
    }, .{});
    defer a.free(encoded);
    var too_large = try response(a, encoded);
    defer too_large.deinit();
    try std.testing.expectError(error.RelationsTooLarge, relations.decode(a, &too_large, @splat(0), 1, source));
}
