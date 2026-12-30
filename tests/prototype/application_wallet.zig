const std = @import("std");
const r = @import("rural");
const App = r.service_application.Application;
const J = std.json.Value;
const Reply = std.json.Parsed(J);

const Admission = struct { store_id: [16]u8, receipt_epoch: u64 };

fn call(app: *App, admission: Admission, actor: []const u8, id: u8, branch: u64, expected_head: ?u64, op: []const u8, args: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const command_fields = if (expected_head) |v|
        try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ v, admission.receipt_epoch })
    else
        "";
    const body = try std.fmt.allocPrint(
        a,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",
        .{ r.product_contracts.protocol, std.fmt.bytesToHex(admission.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, command_fields, op, args },
    );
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
fn now(_: std.Io) !u64 {
    return 10;
}
fn expired(_: std.Io) !u64 {
    return 100;
}
test "wallet session quarantine current authority and original receipt compose" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const reserve_args = "{\"id\":\"33333333333333333333333333333333\",\"mandate_id\":\"22222222222222222222222222222222\",\"expected_mandate_revision\":\"1\",\"expected_revision\":\"1\",\"amount\":\"800\"}";
    var options: r.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 } };
    var admission: Admission = undefined;
    var original_head: u64 = undefined;
    const reserved = original: {
        var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try r.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{8} ** 16, .clock_fn = now };
        defer app.deinitLeases();
        const status = try db.status();
        admission = .{ .store_id = status.store_id, .receipt_epoch = status.receipt_epoch };
        const enabled = try call(&app, admission, "owner", 1, 2, 2, "enable_intent", "{}");
        defer enabled.deinit();
        try ok(enabled);
        const compass = try r.intent_compass.Compass.init("fixture-a", "personal");
        const created = try call(&app, admission, "fixture-a", 2, 1, 0, "compass_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try r.intent_records.encodeCompass(a, .{ .id = .{0x11} ** 16, .value = compass })}));
        defer created.deinit();
        try ok(created);
        var mandate = try r.intent_mandate.Mandate.init("fixture-a", "personal", 1, 100);
        mandate.permitted_actions = "test_credit_transfer";
        mandate.permitted_evidence = "compass_summary";
        mandate.resource_ceiling = 800;
        mandate.participants[0] = "fixture-a";
        mandate.participant_count = 1;
        const record: r.intent_consent.Record = .{ .kind = .personal, .mandate = .{ .id = .{0x22} ** 16, .compass_id = .{0x11} ** 16, .value = mandate } };
        const made = try call(&app, admission, "fixture-a", 3, 2, try head(&app, 2), "mandate_create", try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try r.intent_consent.encode(a, record)}));
        defer made.deinit();
        try ok(made);
        const wallet = try call(&app, admission, "owner", 4, 2, try head(&app, 2), "enable_wallet", "{}");
        defer wallet.deinit();
        try ok(wallet);
        original_head = try head(&app, 2);
        break :original try call(&app, admission, "fixture-a", 5, 2, original_head, "wallet_reserve", reserve_args);
    };
    defer reserved.deinit();
    try ok(reserved);
    try std.testing.expect(!reserved.value.object.get("result").?.object.get("replayed").?.bool);

    options.journal.create_if_missing = false;
    var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{9} ** 16, .clock_fn = now };
    defer app.deinitLeases();
    const view = try call(&app, admission, "fixture-a", 6, 2, null, "wallet_get", "{}");
    defer view.deinit();
    try ok(view);
    const restored = view.value.object.get("result").?.object;
    const restored_account = restored.get("account").?.object;
    try std.testing.expectEqualStrings("1000", restored_account.get("balance").?.string);
    try std.testing.expectEqualStrings("800", restored_account.get("held").?.string);
    try std.testing.expect(restored.get("intents").?.array.items[0].object.get("quarantined").?.bool);
    const replay = try call(&app, admission, "fixture-a", 5, 2, original_head, "wallet_reserve", reserve_args);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    const original_receipt = reserved.value.object.get("receipt").?.object;
    const replay_receipt = replay.value.object.get("receipt").?.object;
    try std.testing.expectEqual(original_receipt.count(), replay_receipt.count());
    for (original_receipt.keys(), original_receipt.values()) |key, value| {
        const actual = replay_receipt.get(key) orelse return error.MissingReceiptField;
        try std.testing.expect(std.mem.eql(u8, value.string, actual.string));
    }
    const capture_args = "{\"id\":\"33333333333333333333333333333333\",\"expected_revision\":\"2\",\"amount\":\"250\"}";
    const denied = try call(&app, admission, "fixture-a", 7, 2, try head(&app, 2), "wallet_capture", capture_args);
    defer denied.deinit();
    try failure(denied, "reconciliation_required");
    const reconciled = try call(&app, admission, "fixture-a", 8, 2, try head(&app, 2), "wallet_reconcile", "{\"id\":\"33333333333333333333333333333333\",\"expected_revision\":\"2\",\"resolution\":\"no_additional_effect\"}");
    defer reconciled.deinit();
    try ok(reconciled);
    app.clock_fn = expired;
    const current_capture = "{\"id\":\"33333333333333333333333333333333\",\"expected_revision\":\"3\",\"amount\":\"250\"}";
    const expired_capture = try call(&app, admission, "fixture-a", 9, 2, try head(&app, 2), "wallet_capture", current_capture);
    defer expired_capture.deinit();
    try failure(expired_capture, "conflict");
    const release = try call(&app, admission, "fixture-a", 10, 2, try head(&app, 2), "wallet_release", "{\"id\":\"33333333333333333333333333333333\",\"expected_revision\":\"3\",\"amount\":\"800\"}");
    defer release.deinit();
    try ok(release);
    const final = try call(&app, admission, "fixture-a", 11, 2, null, "wallet_get", "{}");
    defer final.deinit();
    try ok(final);
    const account = final.value.object.get("result").?.object.get("account").?.object;
    try std.testing.expectEqualStrings("0", account.get("held").?.string);
    try std.testing.expectEqualStrings("1000", account.get("balance").?.string);
}
