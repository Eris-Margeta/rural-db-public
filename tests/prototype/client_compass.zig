const std = @import("std");
const rural = @import("rural");
const compass = rural.client_compass;
const a = std.testing.allocator;
const store = [_]u8{1} ** 16;
const id = [_]u8{2} ** 16;
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = store, .branch_id = 1, .snapshot = 4, .schema_version = 1, .metric_version = 0, .authority_epoch = 2, .coverage_position = 4 };
fn value(aa: std.mem.Allocator, raw: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, aa, raw, .{ .parse_numbers = false });
}
fn response(allocator: std.mem.Allocator, result: std.json.Value) !rural.client.Response {
    const raw = try std.json.Stringify.valueAlloc(allocator, .{ .protocol = rural.client.protocol, .request_id = "00000000000000000000000000000000", .ok = true, .result = result, .delivery_authority_epoch = "2", .view = .{ .store_id = "01010101010101010101010101010101", .branch_id = "1", .snapshot = "4", .schema_version = "1", .metric_version = "0", .authority_epoch = "2", .coverage_position = "4" } }, .{});
    defer allocator.free(raw);
    return rural.client.decode(allocator, raw, "00000000000000000000000000000000");
}
const rows = "[{\"id\":\"02020202020202020202020202020202\",\"owner\":\"fixture-a\",\"context\":\"shared-project\",\"revision\":\"3\",\"state\":\"active\",\"disclosure\":\"shared_fragment\"}]";
const command_args = "{\"id\":\"02020202020202020202020202020202\",\"name\":\"rest\",\"expected_revision\":\"3\"}";
fn record(aa: std.mem.Allocator) !std.json.Value {
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    c.disclosure = .shared_fragment;
    return value(aa, try rural.intent_records.encodeCompass(aa, .{ .id = id, .value = c }));
}
test "owned summary and record snapshots bind store principal view and requested ID" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var reply = try response(a, try value(aa, rows));
    var snapshot = try compass.decode(a, &reply, store, .fixture_b, .{ .shared = true });
    defer snapshot.deinit();
    reply.deinit();
    try std.testing.expectEqualStrings("fixture-a", snapshot.entries[0].owner);
    try std.testing.expect(snapshot.record == null);
    var detail = try response(a, try record(aa));
    defer detail.deinit();
    var got = try compass.decode(a, &detail, store, .fixture_a, .{ .id = id });
    defer got.deinit();
    try std.testing.expectEqual(@as(usize, 0), got.entries.len);
    try std.testing.expectEqual(id, got.record.?.id);
    try std.testing.expectError(error.CompassIdentityMismatch, compass.decode(a, &detail, store, .fixture_a, .{ .id = .{3} ** 16 }));
    try std.testing.expectError(error.CompassScopeMismatch, compass.decode(a, &detail, store, .owner, .{ .id = id }));
    try std.testing.expectError(error.StoreIdentityMismatch, compass.decode(a, &detail, .{3} ** 16, .fixture_a, .{ .id = id }));
}
test "strict list shapes duplicates capacity and private data fail closed" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var list = try value(aa, rows);
    var reply = try response(a, list);
    defer reply.deinit();
    try std.testing.expectError(error.CompassScopeMismatch, compass.decode(a, &reply, store, .fixture_b, .{}));
    try list.array.append(list.array.items[0]);
    var duplicate = try response(a, list);
    defer duplicate.deinit();
    try std.testing.expectError(error.InvalidCompass, compass.decode(a, &duplicate, store, .fixture_a, .{}));
    while (list.array.items.len < 65) try list.array.append(list.array.items[0]);
    var huge = try response(a, list);
    defer huge.deinit();
    try std.testing.expectError(error.InvalidCompass, compass.decode(a, &huge, store, .fixture_a, .{}));
    var extra = try value(aa, rows);
    try extra.array.items[0].object.put(aa, "signals", .null);
    var bad = try response(a, extra);
    defer bad.deinit();
    try std.testing.expectError(error.InvalidCompass, compass.decode(a, &bad, store, .fixture_a, .{}));
}
test "pending5 command preserves exact bytes and selected principal without overrides" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var cmd = try compass.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_b, "priority_retire", try value(aa, command_args));
    defer cmd.deinit(a);
    try std.testing.expectEqual(@as(u8, 5), cmd.pending_version);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_b, cmd.principal);
    const raw = try std.fmt.allocPrint(aa, " \n{s}\n", .{cmd.body});
    var restored = try compass.fromBody(a, store, raw, .fixture_b);
    defer restored.deinit(a);
    try std.testing.expectEqualStrings(raw, restored.body);
    var parsed = try value(aa, raw);
    try parsed.object.put(aa, "principal", .{ .string = "owner" });
    try std.testing.expectError(error.InvalidCompass, compass.fromBody(a, store, try std.json.Stringify.valueAlloc(aa, parsed, .{}), .fixture_b));
    var wrong = stamp;
    wrong.branch_id = 3;
    try std.testing.expectError(error.InvalidBranch, compass.prepare(a, wrong, .{ .receipt_epoch = 1, .request_id = id }, .owner, "priority_retire", try value(aa, command_args)));
    const create = try value(aa, "{}");
    var create_args = create;
    try create_args.object.put(aa, "record", try record(aa));
    try std.testing.expectError(error.InvalidCompass, compass.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_b, "compass_create", create_args));
    var valid = try compass.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "compass_create", create_args);
    defer valid.deinit(a);
    try std.testing.expect(std.mem.indexOf(u8, valid.body, "session_id") == null);
}
fn allocations(allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var reply = try response(allocator, try value(aa, rows));
    defer reply.deinit();
    var snapshot = try compass.decode(allocator, &reply, store, .fixture_a, .{});
    defer snapshot.deinit();
    var detail_reply = try response(allocator, try record(aa));
    defer detail_reply.deinit();
    var detail = try compass.decode(allocator, &detail_reply, store, .fixture_a, .{ .id = id });
    defer detail.deinit();
    var cmd = try compass.prepare(allocator, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "priority_retire", try value(aa, command_args));
    defer cmd.deinit(allocator);
}
test "all allocation failures release response snapshots and prepared commands" {
    try std.testing.checkAllAllocationFailures(a, allocations, .{});
}
