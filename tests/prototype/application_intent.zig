const std = @import("std");
const r = @import("rural");
const App = r.service_application.Application;
const J = std.json.Value;
const Reply = std.json.Parsed(J);

fn call(app: *App, actor: []const u8, id: u8, branch: u64, expected_head: ?u64, op: []const u8, args: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const expected = if (expected_head) |v| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{v}) else "";
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), (try app.database.status()).receipt_epoch, std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, op, args });
    const response = try App.dispatch(app, .{ .allocator = a, .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (expected_head == null) .query else .command, .principal_id = actor, .can_write = true });
    return std.json.parseFromSlice(J, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}
fn head(app: *App, branch: u64) !u64 {
    return (try app.database.branchInfo(branch, (try app.database.status()).context)).head;
}
fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
}
const private_get = "{\"id\":\"11111111111111111111111111111111\",\"view\":\"personal\"}";
const shared_get = "{\"id\":\"11111111111111111111111111111111\",\"view\":\"shared\"}";

test "intent activation current ownership disclosure and original receipts compose" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    try r.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16 };
    const disabled = try call(&app, "fixture-a", 1, 1, null, "compass_list", "{\"view\":\"personal\"}");
    defer disabled.deinit();
    try failure(disabled, "forbidden");
    const denied_enable = try call(&app, "fixture-a", 2, 2, 2, "enable_intent", "{}");
    defer denied_enable.deinit();
    try failure(denied_enable, "forbidden");
    const enabled = try call(&app, "owner", 3, 2, 2, "enable_intent", "{}");
    defer enabled.deinit();
    try ok(enabled);
    const enable_retry = try call(&app, "owner", 3, 2, 2, "enable_intent", "{}");
    defer enable_retry.deinit();
    try ok(enable_retry);
    try std.testing.expect(enable_retry.value.object.get("result").?.object.get("replayed").?.bool);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var c = try r.intent_compass.Compass.init("fixture-a", "shared-project");
    try c.addPriority(.{ .name = "care", .definition = "care", .desired_outcome = "rest", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    c.revision = 1;
    const encoded = try r.intent_records.encodeCompass(a, .{ .id = .{0x11} ** 16, .value = c });
    const create_args = try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{encoded});
    const create = try call(&app, "fixture-a", 4, 1, 0, "compass_create", create_args);
    defer create.deinit();
    try ok(create);
    const private = try call(&app, "fixture-a", 5, 1, null, "compass_get", private_get);
    defer private.deinit();
    try ok(private);
    for ([_][]const u8{ "fixture-b", "owner" }) |actor| {
        const denied = try call(&app, actor, 6, 1, null, "compass_get", private_get);
        defer denied.deinit();
        try failure(denied, "forbidden");
    }
    const generic = try call(&app, "fixture-a", 7, 1, null, "list", "{\"collection\":\"projects\"}");
    defer generic.deinit();
    try failure(generic, "forbidden");
    const disclose = try call(&app, "fixture-a", 8, 1, try head(&app, 1), "compass_set_disclosure", "{\"id\":\"11111111111111111111111111111111\",\"expected_revision\":\"1\",\"disclosure\":\"shared_fragment\"}");
    defer disclose.deinit();
    try ok(disclose);
    const shared = try call(&app, "fixture-b", 9, 1, null, "compass_get", shared_get);
    defer shared.deinit();
    try ok(shared);
    const prior_head = try head(&app, 1);
    const retire_args = "{\"id\":\"11111111111111111111111111111111\",\"name\":\"care\",\"expected_revision\":\"2\"}";
    const foreign = try call(&app, "fixture-b", 10, 1, prior_head, "priority_retire", retire_args);
    defer foreign.deinit();
    try failure(foreign, "forbidden");
    const retired = try call(&app, "fixture-a", 11, 1, prior_head, "priority_retire", retire_args);
    defer retired.deinit();
    try ok(retired);
    const after = try head(&app, 1);
    const retry = try call(&app, "fixture-a", 11, 1, prior_head, "priority_retire", retire_args);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(after, try head(&app, 1));
    const no_op = try call(&app, "fixture-a", 12, 1, after, "priority_retire", "{\"id\":\"11111111111111111111111111111111\",\"name\":\"care\",\"expected_revision\":\"3\"}");
    defer no_op.deinit();
    try failure(no_op, "no_changes");
    try std.testing.expect(no_op.value.object.get("error").?.object.get("rejection_proven").?.bool);
    db.close();
    db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    try r.service_profile.bootstrap(&db);
    const reopened = try call(&app, "fixture-a", 13, 1, null, "compass_get", private_get);
    defer reopened.deinit();
    try ok(reopened);
    try std.testing.expectEqualStrings("3", reopened.value.object.get("result").?.object.get("revision").?.string);
}

// readIntent takes both snapshots before it answers error.IntentDisabled (errorCode "forbidden").
// snapshotPair(2, 1) runs before the intent_enabled check, so deleted main is error.BranchDeleted (errorCode "not_found") first.
test "deleted main is not found before intent is disabled" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    try r.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16 };
    const main_head = try head(&app, 1);
    const drop: r.state_engine.Command = .{ .drop = .{ .branch_id = 1, .expected_head = main_head } };
    const drop_id: [16]u8 = .{0xee} ** 16;
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = drop_id, .request_hash = r.state_engine.Engine.hashCommand(drop), .command = drop });
    const deleted = try call(&app, "owner", 14, 1, null, "compass_list", "{\"view\":\"personal\"}");
    defer deleted.deinit();
    try failure(deleted, "not_found");
}
