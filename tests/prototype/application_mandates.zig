const std = @import("std");
const r = @import("rural");
const App = r.service_application.Application;
const J = std.json.Value;
const Reply = std.json.Parsed(J);

fn call(app: *App, store: r.database.Status, actor: []const u8, id: u8, branch: u64, expected_head: ?u64, op: []const u8, args: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const expected = if (expected_head) |v| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ v, store.receipt_epoch }) else "";
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        r.product_contracts.protocol,
        std.fmt.bytesToHex(store.store_id, .lower),
        std.fmt.bytesToHex(app.session_id, .lower),
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        branch,
        expected,
        op,
        args,
    });
    const response = try App.dispatch(app, .{ .allocator = a, .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (expected_head == null) .query else .command, .principal_id = actor, .can_write = true });
    return std.json.parseFromSlice(J, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}
fn head(app: *App, branch: u64) !u64 {
    return (try app.database.branchInfo(branch, (try app.database.status()).context)).head;
}
fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn mismatch(expected: []const u8, actual: []const u8) ![]u8 {
    return std.fmt.allocPrint(std.testing.allocator, "expected \"{f}\", found \"{f}\"", .{ std.zig.fmtString(expected), std.zig.fmtString(actual) });
}
fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    const message = try mismatch(expected, actual);
    defer std.testing.allocator.free(message);
    std.debug.print("{s}\n", .{message});
    return error.TestExpectedEqual;
}
fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectText(code, reply.value.object.get("error").?.object.get("code").?.string);
}
fn now(_: std.Io) !u64 {
    return 10;
}
fn beforeExpiry(_: std.Io) !u64 {
    return 99;
}
fn expired(_: std.Io) !u64 {
    return 100;
}
const shared_get = "{\"id\":\"22222222222222222222222222222222\",\"view\":\"shared\"}";
fn flag(reply: Reply, name: []const u8, expected: bool) !void {
    try ok(reply);
    try std.testing.expectEqual(expected, reply.value.object.get("result").?.object.get(name).?.bool);
}
fn expectReplay(original: Reply, retry: Reply) !void {
    try flag(original, "replayed", false);
    try flag(retry, "replayed", true);
    const expected = original.value.object.get("receipt").?.object;
    const actual = retry.value.object.get("receipt").?.object;
    for ([_][]const u8{ "store_id", "receipt_epoch", "branch_id", "request_id", "committed_head", "durable_position", "logical_request_hash", "engine_command_hash" }) |field| {
        try expectText(expected.get(field).?.string, actual.get(field).?.string);
    }
}
test "authenticated consent exact receipts clock and canonical Compass compose" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: r.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
    var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16, .clock_fn = now };
    var opened = true;
    defer if (opened) {
        app.deinitLeases();
        db.close();
    };
    try r.service_profile.bootstrap(&db);
    const store = try db.status();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const enabled = try call(&app, store, "owner", 1, 2, 2, "enable_intent", "{}");
    defer enabled.deinit();
    try ok(enabled);
    var compass = try r.intent_compass.Compass.init("fixture-a", "shared-project");
    compass.disclosure = .shared_fragment;
    const encoded = try r.intent_records.encodeCompass(a, .{ .id = .{0x11} ** 16, .value = compass });
    const created = try call(&app, store, "fixture-a", 2, 1, 0, "compass_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{encoded}));
    defer created.deinit();
    try ok(created);
    var mandate = try r.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    mandate.permitted_actions = "test_credit_transfer";
    mandate.permitted_evidence = "compass_summary";
    mandate.resource_ceiling = 800;
    mandate.participants[0] = "fixture-a";
    mandate.participant_count = 1;
    const record: r.intent_consent.Record = .{ .kind = .shared, .mandate = .{ .id = .{0x22} ** 16, .compass_id = .{0x11} ** 16, .value = mandate } };
    const create_args = try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try r.intent_consent.encode(a, record)});
    const mh = try head(&app, 2);
    const made = try call(&app, store, "fixture-a", 3, 2, mh, "mandate_create", create_args);
    defer made.deinit();
    try ok(made);
    const missing = try call(&app, store, "fixture-b", 4, 2, null, "mandate_get", shared_get);
    defer missing.deinit();
    try flag(missing, "complete", false);
    try flag(missing, "eligible", false);
    const consent_args = "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"1\"}";
    const consent_head = try head(&app, 2);
    const consented = try call(&app, store, "fixture-b", 5, 2, consent_head, "mandate_consent", consent_args);
    defer consented.deinit();
    try ok(consented);
    app.clock_fn = beforeExpiry;
    const allowed = try call(&app, store, "fixture-b", 6, 2, null, "mandate_get", shared_get);
    defer allowed.deinit();
    try flag(allowed, "complete", true);
    try flag(allowed, "eligible", true);
    const denied = try call(&app, store, "owner", 7, 2, null, "mandate_get", shared_get);
    defer denied.deinit();
    try failure(denied, "forbidden");
    const wrong_branch = try call(&app, store, "fixture-b", 8, 1, null, "mandate_get", shared_get);
    defer wrong_branch.deinit();
    try failure(wrong_branch, "forbidden");
    app.clock_fn = expired;
    const at_expiry = try call(&app, store, "fixture-b", 9, 2, null, "mandate_get", shared_get);
    defer at_expiry.deinit();
    try flag(at_expiry, "eligible", false);
    const before_retry = try db.status();
    app.deinitLeases();
    db.close();
    opened = false;
    db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    app = .{ .database = &db, .session_id = .{9} ** 16, .clock_fn = expired };
    opened = true;
    try r.service_profile.bootstrap(&db);
    const retry = try call(&app, store, "fixture-b", 5, 2, consent_head, "mandate_consent", consent_args);
    defer retry.deinit();
    try expectReplay(consented, retry);
    try std.testing.expectEqual(before_retry.sequence, (try db.status()).sequence);
    const still_expired = try call(&app, store, "fixture-b", 15, 2, null, "mandate_get", shared_get);
    defer still_expired.deinit();
    try flag(still_expired, "complete", true);
    try flag(still_expired, "eligible", false);
    const revoked = try call(&app, store, "fixture-b", 10, 2, try head(&app, 2), "mandate_revoke", "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"2\"}");
    defer revoked.deinit();
    try ok(revoked);
    app.clock_fn = now;
    const reconsent = try call(&app, store, "fixture-b", 11, 2, try head(&app, 2), "mandate_consent", "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"3\"}");
    defer reconsent.deinit();
    try ok(reconsent);
    const stale = try call(&app, store, "fixture-b", 12, 2, try head(&app, 2), "mandate_revoke", "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"2\"}");
    defer stale.deinit();
    try failure(stale, "conflict");
    const renewed = try call(&app, store, "fixture-b", 19, 2, null, "mandate_get", shared_get);
    defer renewed.deinit();
    try flag(renewed, "eligible", true);
    const changed = try call(&app, store, "fixture-a", 13, 1, try head(&app, 1), "compass_set_state", "{\"id\":\"11111111111111111111111111111111\",\"expected_revision\":\"1\",\"state\":\"paused\"}");
    defer changed.deinit();
    try ok(changed);
    const no_longer = try call(&app, store, "fixture-b", 14, 2, null, "mandate_get", shared_get);
    defer no_longer.deinit();
    try flag(no_longer, "eligible", false);
    const compass_get = "{\"id\":\"11111111111111111111111111111111\",\"view\":\"personal\"}";
    const paused = try call(&app, store, "fixture-a", 16, 1, null, "compass_get", compass_get);
    defer paused.deinit();
    try ok(paused);
    const canonical = paused.value.object.get("result").?;
    try expectText("paused", canonical.object.get("state").?.string);
    try expectText("2", canonical.object.get("revision").?.string);
    const before_create_retry = try db.status();
    const original_create = try call(&app, store, "fixture-a", 3, 2, mh, "mandate_create", create_args);
    defer original_create.deinit();
    try expectReplay(made, original_create);
    try std.testing.expectEqual(before_create_retry.sequence, (try db.status()).sequence);
    const reread = try call(&app, store, "fixture-a", 17, 1, null, "compass_get", compass_get);
    defer reread.deinit();
    try ok(reread);
    const before_compass = try std.json.Stringify.valueAlloc(a, canonical, .{});
    const after_compass = try std.json.Stringify.valueAlloc(a, reread.value.object.get("result").?, .{});
    try expectText(before_compass, after_compass);
    const still_paused = try call(&app, store, "fixture-b", 18, 2, null, "mandate_get", shared_get);
    defer still_paused.deinit();
    try flag(still_paused, "complete", true);
    try flag(still_paused, "eligible", false);
}

test "mandate diagnostics quote hostile fixture text" {
    const message = try mismatch("a\n\x1b\"", "b\n\x1b\"");
    defer std.testing.allocator.free(message);
    try std.testing.expect(std.mem.eql(u8, message,
        \\expected "a\n\x1b\"", found "b\n\x1b\""
    ));
}
