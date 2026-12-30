const std = @import("std");
const r = @import("rural");
const App = r.service_application.Application;
const J = std.json.Value;
const Reply = std.json.Parsed(J);

fn call(app: *App, original: r.database.Status, actor: []const u8, id: u8, branch: u64, expected_head: ?u64, op: []const u8, args: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const expected = if (expected_head) |v| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ v, original.receipt_epoch }) else "";
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ r.product_contracts.protocol, std.fmt.bytesToHex(original.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, op, args });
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
    try std.testing.expect(std.mem.eql(u8, code, reply.value.object.get("error").?.object.get("code").?.string));
}
fn now(_: std.Io) !u64 {
    return 10;
}
fn expired(_: std.Io) !u64 {
    return 100;
}
test "proposal control transaction session quarantine and original receipt compose" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: r.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 } };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const pending = prepare: {
        var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try r.service_profile.bootstrap(&db);
        const original = try db.status();
        var app: App = .{ .database = &db, .session_id = .{8} ** 16, .clock_fn = now };
        defer app.deinitLeases();
        const enabled = try call(&app, original, "owner", 1, 2, 2, "enable_intent", "{}");
        defer enabled.deinit();
        try ok(enabled);
        const wallet = try call(&app, original, "owner", 2, 2, try head(&app, 2), "enable_wallet", "{}");
        defer wallet.deinit();
        try ok(wallet);
        const compass = try r.intent_compass.Compass.init("fixture-a", "personal");
        const created = try call(&app, original, "fixture-a", 3, 1, 0, "compass_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try r.intent_records.encodeCompass(a, .{ .id = .{0x11} ** 16, .value = compass })}));
        defer created.deinit();
        try ok(created);
        const main_head = try head(&app, 1);
        var mandate = try r.intent_mandate.Mandate.init("fixture-a", "personal", 1, 100);
        mandate.permitted_actions = "local_task_create";
        mandate.permitted_evidence = "compass_summary";
        mandate.resource_ceiling = 2;
        mandate.participants[0] = "fixture-a";
        mandate.participant_count = 1;
        const record: r.intent_consent.Record = .{ .kind = .personal, .mandate = .{ .id = .{0x22} ** 16, .compass_id = .{0x11} ** 16, .value = mandate } };
        const mandate_args = try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try r.intent_consent.encode(a, record)});
        const unsupported = try call(&app, original, "fixture-a", 4, 2, try head(&app, 2), "mandate_create", mandate_args);
        defer unsupported.deinit();
        try failure(unsupported, "forbidden");
        const activation = try call(&app, original, "owner", 5, 2, try head(&app, 2), "enable_proposals", "{}");
        defer activation.deinit();
        try ok(activation);
        const made = try call(&app, original, "fixture-a", 6, 2, try head(&app, 2), "mandate_create", mandate_args);
        defer made.deinit();
        try ok(made);
        const prepared = try call(&app, original, "fixture-a", 7, 2, try head(&app, 2), "proposal_prepare", "{\"id\":\"33333333333333333333333333333333\",\"mandate_id\":\"22222222222222222222222222222222\",\"expected_mandate_revision\":\"1\",\"title\":\"Inspect evidence\",\"rationale\":\"Unknown confidence remains visible\"}");
        defer prepared.deinit();
        try ok(prepared);
        const empty = try call(&app, original, "fixture-a", 8, 2, null, "task_list", "{}");
        defer empty.deinit();
        try ok(empty);
        try std.testing.expectEqual(@as(usize, 0), empty.value.object.get("result").?.array.items.len);
        break :prepare .{ .original = original, .main_head = main_head };
    };

    const args2 = "{\"id\":\"33333333333333333333333333333333\",\"expected_revision\":\"2\"}";
    const committed = reconcile: {
        var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        var app: App = .{ .database = &db, .session_id = .{9} ** 16, .clock_fn = now };
        defer app.deinitLeases();
        const args1 = "{\"id\":\"33333333333333333333333333333333\",\"expected_revision\":\"1\"}";
        const denied = try call(&app, pending.original, "fixture-a", 9, 2, try head(&app, 2), "proposal_apply", args1);
        defer denied.deinit();
        try failure(denied, "reconciliation_required");
        const reconciled = try call(&app, pending.original, "fixture-a", 10, 2, try head(&app, 2), "proposal_reconcile", args1);
        defer reconciled.deinit();
        try ok(reconciled);
        const original_head = try head(&app, 2);
        const applied = try call(&app, pending.original, "fixture-a", 11, 2, original_head, "proposal_apply", args2);
        defer applied.deinit();
        try ok(applied);
        try std.testing.expect(!applied.value.object.get("result").?.object.get("replayed").?.bool);
        const original_receipt = try std.json.Stringify.valueAlloc(a, applied.value.object.get("receipt").?, .{});
        const revoked = try call(&app, pending.original, "fixture-a", 12, 2, try head(&app, 2), "mandate_revoke", "{\"id\":\"22222222222222222222222222222222\",\"expected_revision\":\"1\"}");
        defer revoked.deinit();
        try ok(revoked);
        break :reconcile .{ .expected_head = original_head, .receipt = original_receipt, .revoked_head = try head(&app, 2) };
    };

    var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{10} ** 16, .clock_fn = expired };
    defer app.deinitLeases();
    const replay = try call(&app, pending.original, "fixture-a", 11, 2, committed.expected_head, "proposal_apply", args2);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    const replayed_receipt = try std.json.Stringify.valueAlloc(a, replay.value.object.get("receipt").?, .{});
    try std.testing.expect(std.mem.eql(u8, committed.receipt, replayed_receipt));
    try std.testing.expectEqual(committed.revoked_head, try head(&app, 2));
    const tasks = try call(&app, pending.original, "fixture-a", 13, 2, null, "task_list", "{}");
    defer tasks.deinit();
    try ok(tasks);
    const rows = tasks.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expect(std.mem.eql(u8, "Inspect evidence", rows[0].object.get("title").?.string));
    const private = try call(&app, pending.original, "fixture-b", 14, 2, null, "task_list", "{}");
    defer private.deinit();
    try ok(private);
    try std.testing.expectEqual(@as(usize, 0), private.value.object.get("result").?.array.items.len);
    try std.testing.expectEqual(pending.main_head, try head(&app, 1));
    const hostile_args = try std.json.Stringify.valueAlloc(a, .{ .id = "proposal\n\x1b\"" }, .{});
    const invalid = try call(&app, pending.original, "fixture-a", 15, 2, null, "proposal_get", hostile_args);
    defer invalid.deinit();
    try failure(invalid, "invalid_request");
    var snapshot = try db.snapshot(2, (try db.status()).context);
    defer snapshot.deinit();
    try r.intent_proposals.validateCatalog(a, &snapshot);
}
