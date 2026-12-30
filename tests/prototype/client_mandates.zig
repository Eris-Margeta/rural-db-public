const std = @import("std");
const rural = @import("rural");
const client = rural.client_mandates;
const a = std.testing.allocator;
const id: [16]u8 = .{1} ** 16;
const store: [16]u8 = .{3} ** 16;
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = store, .branch_id = 2, .snapshot = 7, .schema_version = 1, .metric_version = 0, .authority_epoch = 7, .coverage_position = 9 };
const summary = "{\"id\":\"01010101010101010101010101010101\",\"owner\":\"fixture-a\",\"kind\":\"shared\",\"revision\":\"2\",\"status\":\"active\",\"complete\":true,\"eligible\":true}";
fn reply(allocator: std.mem.Allocator, result: []const u8) !rural.client.Response {
    const bytes = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"00000000000000000000000000000000\",\"ok\":true,\"result\":{s},\"delivery_authority_epoch\":\"7\",\"view\":{{\"store_id\":\"03030303030303030303030303030303\",\"branch_id\":\"2\",\"snapshot\":\"7\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"7\",\"coverage_position\":\"9\"}}}}", .{result});
    defer allocator.free(bytes);
    return rural.client.decode(allocator, bytes, "00000000000000000000000000000000");
}
fn record() !rural.intent_consent.Record {
    var m = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    m.permitted_actions = "test_credit_transfer";
    m.permitted_evidence = "compass_summary";
    m.resource_ceiling = 800;
    m.participants[0] = "fixture-a";
    m.participant_count = 1;
    return .{ .kind = .shared, .mandate = .{ .id = id, .compass_id = .{2} ** 16, .value = m } };
}
test "mandate views preserve captured flags and owned details after response free" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const list = try std.fmt.allocPrint(aa, "[{s}]", .{summary});
    var response = try reply(a, list);
    var decoded = try client.decode(a, &response, store, .fixture_b, .{ .shared = true });
    defer decoded.deinit();
    response.deinit();
    try std.testing.expectEqualStrings("fixture-a", decoded.entries[0].owner);
    try std.testing.expect(decoded.entries[0].eligible);
    const detail = try std.fmt.allocPrint(aa, "{{\"record\":{s},\"complete\":false,\"eligible\":false}}", .{try rural.intent_consent.encode(aa, try record())});
    response = try reply(a, detail);
    var full = try client.decode(a, &response, store, .fixture_a, .{ .id = id });
    defer full.deinit();
    response.deinit();
    try std.testing.expectEqualStrings("compass_summary", full.record.?.record.mandate.value.permitted_evidence);
    try std.testing.expect(!full.record.?.complete);
}
test "mandate view rejects duplicate IDs scope and incoherent captured flags" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var duplicate = try reply(a, try std.fmt.allocPrint(aa, "[{s},{s}]", .{ summary, summary }));
    defer duplicate.deinit();
    try std.testing.expectError(error.InvalidMandate, client.decode(a, &duplicate, store, .fixture_a, .{}));
    var normal = try reply(a, try std.fmt.allocPrint(aa, "[{s}]", .{summary}));
    defer normal.deinit();
    try std.testing.expectError(error.MandateScopeMismatch, client.decode(a, &normal, store, .fixture_b, .{}));
    try std.testing.expectError(error.MandateScopeMismatch, client.decode(a, &normal, store, .owner, .{ .shared = true }));
    var bad = try reply(a, try std.mem.replaceOwned(u8, aa, try std.fmt.allocPrint(aa, "[{s}]", .{summary}), "\"complete\":true", "\"complete\":false"));
    defer bad.deinit();
    try std.testing.expectError(error.InvalidMandate, client.decode(a, &bad, store, .fixture_a, .{}));
    var detail = try reply(a, try std.fmt.allocPrint(aa, "{{\"record\":{s},\"complete\":true,\"eligible\":true}}", .{try rural.intent_consent.encode(aa, try record())}));
    defer detail.deinit();
    try std.testing.expectError(error.InvalidMandate, client.decode(a, &detail, store, .fixture_a, .{ .id = id }));
}
const target_args = "{\"id\":\"01010101010101010101010101010101\",\"expected_revision\":\"1\"}";
test "pending6 commands preserve exact bytes principal and strict envelope" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const args = try std.json.parseFromSliceLeaky(std.json.Value, aa, target_args, .{});
    for ([_][]const u8{ "mandate_consent", "mandate_revoke", "mandate_retire" }) |op| {
        var cmd = try client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = .{4} ** 16 }, .fixture_b, op, args);
        defer cmd.deinit(a);
        try std.testing.expectEqual(@as(u8, 6), cmd.pending_version);
        try std.testing.expectEqual(rural.client_session.Principal.fixture_b, cmd.principal);
        const spaced = try std.fmt.allocPrint(aa, "  {s}\n", .{cmd.body});
        var exact = try client.fromBody(a, store, spaced, .fixture_b);
        defer exact.deinit(a);
        try std.testing.expectEqualStrings(spaced, exact.body);
        for ([_][2][]const u8{ .{ "\"branch_id\":\"2\"", "\"branch_id\":\"1\"" }, .{ "\"expected_revision\":\"1\"", "\"expected_revision\":\"0\"" }, .{ "\"expected_revision\":\"1\"", "\"expected_revision\":\"01\"" }, .{ "\"arguments\":", "\"actor\":\"owner\",\"arguments\":" } }) |change| {
            const invalid = try std.mem.replaceOwned(u8, aa, cmd.body, change[0], change[1]);
            if (client.fromBody(a, store, invalid, .fixture_b)) |v| {
                var owned = v;
                owned.deinit(a);
                return error.MalformedAccepted;
            } else |_| {}
        }
    }
    const create = try std.json.parseFromSliceLeaky(std.json.Value, aa, try std.fmt.allocPrint(aa, "{{\"record\":{s}}}", .{try rural.intent_consent.encode(aa, try record())}), .{});
    var cmd = try client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = .{5} ** 16 }, .fixture_a, "mandate_create", create);
    defer cmd.deinit(a);
    try std.testing.expectError(error.InvalidMandate, client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = .{5} ** 16 }, .fixture_b, "mandate_create", create));
}
fn allocations(allocator: std.mem.Allocator) !void {
    var response = try reply(allocator, "[" ++ summary ++ "]");
    defer response.deinit();
    var decoded = try client.decode(allocator, &response, store, .fixture_a, .{});
    defer decoded.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const args = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), target_args, .{});
    var cmd = try client.prepare(allocator, stamp, .{ .receipt_epoch = 1, .request_id = .{4} ** 16 }, .fixture_a, "mandate_revoke", args);
    defer cmd.deinit(allocator);
    const aa = arena.allocator();
    const encoded = try rural.intent_consent.encode(aa, try record());
    var detail = try reply(allocator, try std.fmt.allocPrint(aa, "{{\"record\":{s},\"complete\":false,\"eligible\":false}}", .{encoded}));
    defer detail.deinit();
    var owned = try client.decode(allocator, &detail, store, .fixture_a, .{ .id = id });
    defer owned.deinit();
    const create = try std.json.parseFromSliceLeaky(std.json.Value, aa, try std.fmt.allocPrint(aa, "{{\"record\":{s}}}", .{encoded}), .{});
    var created = try client.prepare(allocator, stamp, .{ .receipt_epoch = 1, .request_id = .{5} ** 16 }, .fixture_a, "mandate_create", create);
    defer created.deinit(allocator);
}
test "mandate client allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, allocations, .{});
}

test "control stamp and response limits remain strict" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    for ([_][2][]const u8{ .{ "snapshot", "6" }, .{ "coverage_position", "6" }, .{ "schema_version", "2" }, .{ "metric_version", "1" }, .{ "branch_id", "1" } }) |change| {
        var response = try reply(a, "[]");
        defer response.deinit();
        const v = response.parsed.value.object.getPtr("view").?;
        try v.object.put(response.parsed.arena.allocator(), change[0], .{ .string = change[1] });
        if (client.decode(a, &response, store, .fixture_a, .{})) |value| {
            var invalid = value;
            invalid.deinit();
            return error.BadStampAccepted;
        } else |_| {}
    }
    var items: std.ArrayList(u8) = .empty;
    try items.appendSlice(aa, "[");
    for (0..65) |i| {
        if (i > 0) try items.append(aa, ',');
        try items.appendSlice(aa, summary);
    }
    try items.append(aa, ']');
    var large = try reply(a, items.items);
    defer large.deinit();
    try std.testing.expectError(error.InvalidMandate, client.decode(a, &large, store, .fixture_a, .{}));
    var wrong_type = try reply(a, try std.mem.replaceOwned(u8, aa, "[" ++ summary ++ "]", "\"complete\":true", "\"complete\":\"true\""));
    defer wrong_type.deinit();
    try std.testing.expectError(error.InvalidMandate, client.decode(a, &wrong_type, store, .fixture_a, .{}));
    var extra = try reply(a, try std.mem.replaceOwned(u8, aa, "[" ++ summary ++ "]", "\"status\":", "\"extra\":true,\"status\":"));
    defer extra.deinit();
    try std.testing.expectError(error.InvalidMandate, client.decode(a, &extra, store, .fixture_a, .{}));
}
