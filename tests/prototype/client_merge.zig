const std = @import("std");
const rural = @import("rural");
const merge = rural.client_merge;
const a = std.testing.allocator;
const q: merge.Query = .{ .source_branch_id = 3, .source_head = 8, .target_branch_id = 1, .target_head = 7, .collection = "items" };
const store = [_]u8{1} ** 16;
const row = "{\"id\":\"a\",\"kind\":\"conflict\",\"base_body\":{\"n\":0},\"source_body\":{\"n\":0.12345678901234567890123456789},\"target_body\":{\"n\":9007199254740993}}";
fn raw(allocator: std.mem.Allocator, rows: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"02020202020202020202020202020202\",\"ok\":true,\"delivery_authority_epoch\":\"2\",\"view\":{{\"store_id\":\"01010101010101010101010101010101\",\"branch_id\":\"1\",\"snapshot\":\"7\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"2\",\"coverage_position\":\"8\"}},\"result\":{{\"semantic_version\":\"1\",\"collection\":\"items\",\"source_branch_id\":\"3\",\"target_branch_id\":\"1\",\"source_head\":\"8\",\"target_head\":\"7\",\"base_head\":\"5\",\"plan_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"changes\":[{s}]}}}}", .{rows});
}
fn exercise(allocator: std.mem.Allocator) !void {
    const encoded = try raw(allocator, row);
    defer allocator.free(encoded);
    var response = try rural.client.decode(allocator, encoded, "02020202020202020202020202020202");
    var live = true;
    defer if (live) response.deinit();
    var snapshot = try merge.decode(allocator, &response, store, q);
    defer snapshot.deinit();
    response.deinit();
    live = false;
    try std.testing.expectEqualStrings("0.12345678901234567890123456789", snapshot.changes[0].source_body.object.get("n").?.number_string);
    try std.testing.expectEqualStrings("9007199254740993", snapshot.changes[0].target_body.object.get("n").?.number_string);
    try std.testing.expectEqualStrings("items", snapshot.query.collection);
}
test "merge comparison owns bodies and exact numbers after response destruction" {
    try exercise(a);
}
test "merge comparison allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, exercise, .{});
}
test "merge comparison rejects malformed shape identity ordering and positions" {
    const encoded = try raw(a, row);
    defer a.free(encoded);
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"delivery_authority_epoch\":\"2\"", .new = "\"delivery_authority_epoch\":\"3\"" },
        .{ .old = "\"semantic_version\":\"1\"", .new = "\"semantic_version\":\"2\"" },
        .{ .old = "\"source_head\":\"8\"", .new = "\"source_head\":\"08\"" },
        .{ .old = "\"target_branch_id\":\"1\"", .new = "\"target_branch_id\":\"3\"" },
        .{ .old = "\"base_head\":\"5\"", .new = "\"base_head\":\"8\"" },
        .{ .old = "\"coverage_position\":\"8\"", .new = "\"coverage_position\":\"7\"" },
        .{ .old = "\"kind\":\"conflict\"", .new = "\"kind\":\"create\"" },
        .{ .old = "\"base_body\":{\"n\":0}", .new = "\"base_body\":null" },
        .{ .old = "\"id\":\"a\"", .new = "\"extra\":true,\"id\":\"a\"" },
    }) |replacement| {
        const changed = try std.mem.replaceOwned(u8, a, encoded, replacement.old, replacement.new);
        defer a.free(changed);
        var response = try rural.client.decode(a, changed, "02020202020202020202020202020202");
        defer response.deinit();
        if (merge.decode(a, &response, store, q)) |value| {
            var unexpected = value;
            unexpected.deinit();
            return error.AcceptedMalformed;
        } else |_| {}
    }
    const duplicated = try std.fmt.allocPrint(a, "{s},{s}", .{ row, row });
    defer a.free(duplicated);
    const bytes = try raw(a, duplicated);
    defer a.free(bytes);
    var response = try rural.client.decode(a, bytes, "02020202020202020202020202020202");
    defer response.deinit();
    try std.testing.expectError(error.InvalidMerge, merge.decode(a, &response, store, q));
}

test "merge compare rejects row count depth and body byte limits" {
    var rows = std.ArrayList(u8).empty;
    defer rows.deinit(a);
    for (0..129) |i| {
        if (i > 0) try rows.append(a, ',');
        try rows.appendSlice(a, row);
    }
    const many = try raw(a, rows.items);
    defer a.free(many);
    var reply = try rural.client.decode(a, many, "02020202020202020202020202020202");
    defer reply.deinit();
    try std.testing.expectError(error.InvalidMerge, merge.decode(a, &reply, store, q));
    const encoded = try raw(a, row);
    defer a.free(encoded);
    var deep = std.ArrayList(u8).empty;
    defer deep.deinit(a);
    for (0..18) |_| try deep.appendSlice(a, "{\"x\":");
    try deep.append(a, '0');
    for (0..18) |_| try deep.append(a, '}');
    const too_deep = try std.mem.replaceOwned(u8, a, encoded, "{\"n\":0}", deep.items);
    defer a.free(too_deep);
    var nested = try rural.client.decode(a, too_deep, "02020202020202020202020202020202");
    defer nested.deinit();
    try std.testing.expectError(error.InvalidMerge, merge.decode(a, &nested, store, q));
    const large = try a.alloc(u8, 64 * 1024);
    defer a.free(large);
    @memset(large, 'x');
    const body = try std.fmt.allocPrint(a, "{{\"n\":\"{s}\"}}", .{large});
    defer a.free(body);
    const oversized = try std.mem.replaceOwned(u8, a, encoded, "{\"n\":0}", body);
    defer a.free(oversized);
    var huge = try rural.client.decode(a, oversized, "02020202020202020202020202020202");
    defer huge.deinit();
    try std.testing.expectError(error.InvalidMerge, merge.decode(a, &huge, store, q));
}

test "merge compare refuses foreign store mismatched query and malformed hash" {
    const encoded = try raw(a, row);
    defer a.free(encoded);
    var response = try rural.client.decode(a, encoded, "02020202020202020202020202020202");
    defer response.deinit();
    try std.testing.expectError(error.StoreIdentityMismatch, merge.decode(a, &response, @splat(9), q));
    var changed = q;
    changed.source_branch_id = 2;
    try std.testing.expectError(error.InvalidMerge, merge.validateQuery(changed));
    changed = q;
    changed.source_branch_id = 1;
    try std.testing.expectError(error.InvalidMerge, merge.validateQuery(changed));
    changed = q;
    changed.target_branch_id = 4;
    try std.testing.expectError(error.BranchIdentityMismatch, merge.decode(a, &response, store, changed));
    changed = q;
    changed.collection = "other";
    try std.testing.expectError(error.InvalidMerge, merge.decode(a, &response, store, changed));
    const uppercase = try std.mem.replaceOwned(u8, a, encoded, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    defer a.free(uppercase);
    var forged = try rural.client.decode(a, uppercase, "02020202020202020202020202020202");
    defer forged.deinit();
    try std.testing.expectError(error.InvalidMerge, merge.decode(a, &forged, store, q));
}

test "fresh delivery authority may exceed captured data coverage" {
    const encoded = try raw(a, row);
    defer a.free(encoded);
    const refreshed = try std.mem.replaceOwned(u8, a, encoded, "epoch\":\"2\"", "epoch\":\"9\"");
    defer a.free(refreshed);
    var response = try rural.client.decode(a, refreshed, "02020202020202020202020202020202");
    defer response.deinit();
    var snapshot = try merge.decode(a, &response, store, q);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(u64, 9), snapshot.stamp.authority_epoch);
    try std.testing.expectEqual(@as(u64, 8), snapshot.stamp.coverage_position);
}
