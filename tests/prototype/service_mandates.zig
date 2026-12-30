const std = @import("std");
const rural = @import("rural");
const adapter = rural.service_mandates;
const records = rural.intent_records;
const consent = rural.intent_consent;
const state = rural.state_engine;
fn args(a: std.mem.Allocator, raw: []const u8) !std.json.ObjectMap {
    return (try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{})).object;
}
fn write(e: *state.Engine, key: []const u8, value: []const u8) !void {
    var s = try e.snapshot(1);
    defer s.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = s.head, .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
    var id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, id[0..8], s.head + 1, .little);
    var p = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer p.deinit();
    _ = try e.commit(&p);
}
fn expectError(expected: anyerror, result: anytype) !void {
    if (result) |_| return error.TestExpectedError else |err| {
        if (err == error.OutOfMemory) return err;
        try std.testing.expectEqual(expected, err);
    }
}
fn scenario(a: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    try c.addPriority(.{ .name = "rest", .definition = "rest", .desired_outcome = "rest", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    c.revision = 1;
    c.disclosure = .shared_fragment;
    const cr: records.CompassRecord = .{ .id = .{1} ** 16, .value = c };
    try write(&e, try records.compassKey(aa, cr.id), try records.encodeCompass(aa, cr));
    var r: consent.Record = .{ .kind = .shared, .mandate = .{ .id = .{2} ** 16, .compass_id = cr.id, .value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 1000) } };
    r.mandate.value.permitted_actions = "test_credit_transfer";
    r.mandate.value.permitted_evidence = "compass_summary";
    r.mandate.value.resource_ceiling = 1;
    r.mandate.value.participants[0] = "fixture-a";
    r.mandate.value.participant_count = 1;
    var s = try e.snapshot(1);
    defer s.deinit();
    const create = try args(aa, try std.fmt.allocPrint(aa, "{{\"record\":{s}}}", .{try consent.encode(aa, r)}));
    const planned = try adapter.plan(aa, &s, &s, "fixture-a", "mandate_create", create, 1);
    try write(&e, planned.create.key, planned.create.value);
    var loaded = try e.snapshot(1);
    defer loaded.deinit();
    const action = try args(aa, "{\"id\":\"02020202020202020202020202020202\",\"expected_revision\":\"1\"}");
    try expectError(error.Forbidden, adapter.authorize(aa, &loaded, &loaded, "owner", "mandate_consent", action));
    const change = try adapter.plan(aa, &loaded, &loaded, "fixture-b", "mandate_consent", action, 1);
    const accepted = try consent.decode(aa, change.put.value);
    try std.testing.expect(consent.complete(accepted));
    try std.testing.expectEqual(@as(u64, 2), accepted.mandate.value.revision);
    try expectError(error.MandateUnavailable, adapter.plan(aa, &loaded, &loaded, "fixture-b", "mandate_consent", action, 1000));
    try adapter.authorize(aa, &loaded, &loaded, "fixture-b", "mandate_consent", action);
    const revoke = try adapter.plan(aa, &loaded, &loaded, "fixture-a", "mandate_revoke", action, 1000);
    try std.testing.expectEqual(.exited, (try consent.decode(aa, revoke.put.value)).mandate.value.status);
    const get = try args(aa, "{\"id\":\"02020202020202020202020202020202\",\"view\":\"shared\"}");
    const result = try adapter.query(aa, &loaded, &loaded, "fixture-b", "mandate_get", get, 1, null);
    try std.testing.expect(!result.object.get("complete").?.bool);
    try std.testing.expect(!result.object.get("eligible").?.bool);
    try expectError(error.Forbidden, adapter.query(aa, &loaded, &loaded, "owner", "mandate_get", get, 1, null));
    try expectError(error.NoChanges, adapter.plan(aa, &loaded, &loaded, "fixture-a", "mandate_consent", action, 1));
    const listed = try adapter.query(aa, &loaded, &loaded, "fixture-b", "mandate_list", try args(aa, "{\"view\":\"shared\"}"), 1, null);
    try std.testing.expectEqual(@as(usize, 1), listed.array.items.len);
    try std.testing.expect(!listed.array.items[0].object.contains("priorities"));
    try write(&e, change.put.key, change.put.value);
    var updated = try e.snapshot(1);
    defer updated.deinit();
    try adapter.authorize(aa, &updated, &updated, "fixture-b", "mandate_consent", action);
    try expectError(error.RevisionConflict, adapter.plan(aa, &updated, &updated, "fixture-b", "mandate_consent", action, 1));
    const malformed = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":false}");
    try expectError(error.InvalidRequest, adapter.authorize(aa, &updated, &updated, "fixture-b", "mandate_revoke", malformed));
    for ([_][]const u8{ "02020202020202020202020202020202", "03030303030303030303030303030303" }) |target_id| {
        const noncanonical = try args(aa, try std.fmt.allocPrint(aa, "{{\"id\":\"{s}\",\"expected_revision\":\"01\"}}", .{target_id}));
        _ = adapter.authorize(aa, &updated, &updated, "fixture-b", "mandate_revoke", noncanonical) catch |err| {
            if (err == error.OutOfMemory) return err;
            try std.testing.expect(err != error.Forbidden);
            continue;
        };
        return error.TestExpectedError;
    }
    r.mandate.id = .{3} ** 16;
    try write(&e, try records.mandateKey(aa, r.mandate.id), try records.encodeMandate(aa, r.mandate));
    var legacy = try e.snapshot(1);
    defer legacy.deinit();
    const legacy_args = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"1\"}");
    try expectError(error.UnsupportedConsentFormat, adapter.authorize(aa, &legacy, &legacy, "fixture-b", "mandate_revoke", legacy_args));
    const collision = try args(aa, try std.fmt.allocPrint(aa, "{{\"record\":{s}}}", .{try consent.encode(aa, r)}));
    try expectError(error.UnsupportedConsentFormat, adapter.authorize(aa, &legacy, &legacy, "fixture-a", "mandate_create", collision));
    const absent = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"1\"}");
    try expectError(error.Forbidden, adapter.authorize(aa, &loaded, &loaded, "fixture-b", "mandate_revoke", absent));
}
test "self consent current eligibility revoke after expiry and stable replay authorization" {
    try scenario(std.testing.allocator);
}
test "all allocation failures clean caller arena and immutable snapshots" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, scenario, .{});
}

test "task mandate creation requires profile5 and gathers consent before eligibility" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var main = try state.Engine.init(std.testing.allocator, .{});
    defer main.deinit();
    var control = try state.Engine.init(std.testing.allocator, .{});
    defer control.deinit();
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    c.disclosure = .shared_fragment;
    const cr: records.CompassRecord = .{ .id = .{1} ** 16, .value = c };
    try write(&main, try records.compassKey(a, cr.id), try records.encodeCompass(a, cr));
    try write(&control, "control/profile", "rural.service-profile/4");
    try write(&control, "control/intent", "rural.intent-fixtures/1");
    try write(&control, rural.economy_records.key, try rural.economy_records.encode(a, try rural.economy_records.init()));
    var r: consent.Record = .{ .kind = .shared, .mandate = .{ .id = .{2} ** 16, .compass_id = cr.id, .value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100) } };
    r.mandate.value.permitted_actions = "local_task_create";
    r.mandate.value.permitted_evidence = "compass_summary";
    r.mandate.value.resource_ceiling = 2;
    r.mandate.value.participants[0] = "fixture-a";
    r.mandate.value.participant_count = 1;
    const create = try args(a, try std.fmt.allocPrint(a, "{{\"record\":{s}}}", .{try consent.encode(a, r)}));
    var ms = try main.snapshot(1);
    defer ms.deinit();
    {
        var cs = try control.snapshot(1);
        defer cs.deinit();
        try std.testing.expectError(error.Forbidden, adapter.plan(a, &cs, &ms, "fixture-a", "mandate_create", create, 1));
    }
    try write(&control, "control/profile", "rural.service-profile/5");
    {
        var cs = try control.snapshot(1);
        defer cs.deinit();
        const result = try adapter.plan(a, &cs, &ms, "fixture-a", "mandate_create", create, 1);
        try write(&control, result.create.key, result.create.value);
    }
    const consent_args = try args(a, "{\"id\":\"02020202020202020202020202020202\",\"expected_revision\":\"1\"}");
    {
        var cs = try control.snapshot(1);
        defer cs.deinit();
        const result = try adapter.plan(a, &cs, &ms, "fixture-b", "mandate_consent", consent_args, 2);
        try write(&control, result.put.key, result.put.value);
    }
    var cs = try control.snapshot(1);
    defer cs.deinit();
    const loaded = try consent.decode(a, cs.get(try records.mandateKey(a, r.mandate.id)).?);
    try std.testing.expect(consent.eligibleAction(loaded, &c, 3, "local_task_create"));
    try std.testing.expect(!consent.eligible(loaded, &c, 3));
    const response = try adapter.query(a, &cs, &ms, "fixture-a", "mandate_get", try args(a, "{\"id\":\"02020202020202020202020202020202\",\"view\":\"personal\"}"), 3, null);
    try std.testing.expect(response.object.get("eligible").?.bool);
}


test "service_mandates standalone outer mandate refuses without rights or state effects" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(std.testing.allocator, .{});
    defer e.deinit();
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    value.permitted_actions = "test_credit_transfer";
    value.permitted_evidence = "compass_summary";
    value.resource_ceiling = 1;
    value.participants[0] = "fixture-a";
    value.participant_count = 1;
    const record: records.MandateRecord = .{ .id = .{2} ** 16, .compass_id = .{1} ** 16, .value = value };
    const key = try records.mandateKey(aa, record.id);
    const standalone = try records.encodeMandate(aa, record);
    try write(&e, key, standalone);
    var snapshot = try e.snapshot(1);
    defer snapshot.deinit();
    const before = snapshot.head;
    const receipts = e.receiptCount();
    const request = try args(aa, "{\"id\":\"02020202020202020202020202020202\",\"expected_revision\":\"1\"}");
    try expectError(error.UnsupportedConsentFormat, adapter.authorize(aa, &snapshot, &snapshot, "fixture-a", "mandate_revoke", request));
    try expectError(error.UnsupportedConsentFormat, adapter.query(aa, &snapshot, &snapshot, "fixture-a", "mandate_list", try args(aa, "{\"view\":\"shared\"}"), 1, null));
    var after = try e.snapshot(1);
    defer after.deinit();
    try std.testing.expectEqual(before, after.head);
    try std.testing.expectEqual(receipts, e.receiptCount());
    try std.testing.expectEqualSlices(u8, standalone, after.get(key).?);
}
