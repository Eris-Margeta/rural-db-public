const std = @import("std");
const rural = @import("rural");
const adapter = rural.service_wallet;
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
    var p = try e.prepare(.{
        .receipt_epoch = e.receipt_epochs.active,
        .context = e.currentContext(),
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer p.deinit();
    _ = try e.commit(&p);
}
fn expectError(expected: anyerror, result: anytype) !void {
    if (result) |_| return error.TestExpectedError else |err| {
        if (err == error.OutOfMemory) return err;
        try std.testing.expectEqual(expected, err);
    }
}
fn cancelled(_: ?*anyopaque) anyerror!void {
    return error.Cancelled;
}
fn scenario(a: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    var c = try rural.intent_compass.Compass.init("fixture-a", "shared-project");
    try c.addPriority(.{ .name = "care", .definition = "care", .desired_outcome = "care", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    c.revision = 1;
    const cr: records.CompassRecord = .{ .id = .{1} ** 16, .value = c };
    try write(&e, try records.compassKey(aa, cr.id), try records.encodeCompass(aa, cr));
    var m: consent.Record = .{ .kind = .personal, .mandate = .{ .id = .{2} ** 16, .compass_id = cr.id, .value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 10000) } };
    m.mandate.value.permitted_actions = "test_credit_transfer";
    m.mandate.value.permitted_evidence = "compass_summary";
    m.mandate.value.resource_ceiling = 800;
    m.mandate.value.participant_count = 1;
    m.mandate.value.participants[0] = "fixture-a";
    try write(&e, try records.mandateKey(aa, m.mandate.id), try consent.encode(aa, m));
    const wr = rural.economy_records;
    try write(&e, wr.key, try wr.encode(aa, try wr.init()));
    var s = try e.snapshot(1);
    defer s.deinit();
    const reserve = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"expected_revision\":\"1\",\"amount\":\"800\"}");
    const p = try adapter.plan(aa, &s, &s, "fixture-a", "wallet_reserve", reserve, 1, .{1} ** 16, .{10} ** 16);
    try write(&e, p.put.key, p.put.value);
    var reserved = try e.snapshot(1);
    defer reserved.deinit();
    const capture = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"2\",\"amount\":\"250\"}");
    try expectError(error.Forbidden, adapter.authorize(aa, &reserved, "fixture-b", "wallet_capture", capture));
    try expectError(error.WalletQuarantined, adapter.plan(aa, &reserved, &reserved, "fixture-a", "wallet_capture", capture, 1, .{2} ** 16, .{11} ** 16));
    const view = try adapter.query(aa, &reserved, "fixture-a", "wallet_get", try args(aa, "{}"), .{2} ** 16, null);
    try std.testing.expect(view.object.get("intents").?.array.items[0].object.get("quarantined").?.bool);
    const cap = try adapter.plan(aa, &reserved, &reserved, "fixture-a", "wallet_capture", capture, 1, .{1} ** 16, .{11} ** 16);
    try write(&e, cap.put.key, cap.put.value);
    var captured = try e.snapshot(1);
    defer captured.deinit();
    c.state = .paused;
    try write(&e, try records.compassKey(aa, cr.id), try records.encodeCompass(aa, .{ .id = cr.id, .value = c }));
    var paused = try e.snapshot(1);
    defer paused.deinit();
    const later_capture = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"3\",\"amount\":\"1\"}");
    try expectError(error.MandateUnavailable, adapter.plan(aa, &captured, &paused, "fixture-a", "wallet_capture", later_capture, 1, .{1} ** 16, .{16} ** 16));
    try expectError(error.Cancelled, adapter.query(aa, &captured, "fixture-a", "wallet_get", try args(aa, "{}"), .{1} ** 16, .{ .checkpoint = cancelled }));
    const release = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"3\",\"amount\":\"550\"}");
    const rel = try adapter.plan(aa, &captured, &captured, "fixture-a", "wallet_release", release, 20000, .{1} ** 16, .{12} ** 16);
    const final = try wr.decode(aa, rel.put.value);
    try std.testing.expectEqual(@as(i64, 750), final.book.find("fixture-a").?.balance);
    try std.testing.expectEqual(@as(i64, 0), final.book.find("fixture-a").?.held);
    try std.testing.expectEqual(@as(i64, 10000), try final.book.totalBalance());
    const another = try args(aa, "{\"id\":\"04040404040404040404040404040404\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"expected_revision\":\"3\",\"amount\":\"1\"}");
    try expectError(error.LimitExceeded, adapter.plan(aa, &captured, &captured, "fixture-a", "wallet_reserve", another, 1, .{1} ** 16, .{13} ** 16));
    const unknown = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"3\"}");
    const unk = try adapter.plan(aa, &captured, &captured, "fixture-a", "wallet_unknown", unknown, 1, .{1} ** 16, .{14} ** 16);
    try write(&e, unk.put.key, unk.put.value);
    var uncertain = try e.snapshot(1);
    defer uncertain.deinit();
    try adapter.authorize(aa, &uncertain, "fixture-a", "wallet_capture", capture);
    const rec = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"4\",\"resolution\":\"no_additional_effect\"}");
    const reconciled = try adapter.plan(aa, &uncertain, &uncertain, "fixture-a", "wallet_reconcile", rec, 1, .{2} ** 16, .{15} ** 16);
    const rr = try wr.decode(aa, reconciled.put.value);
    try std.testing.expectEqual(@as(i64, 550), rr.book.find("fixture-a").?.held);
    try std.testing.expectEqual(@as(i64, 250), rr.intents.intents[0].captured);
}
test "wallet conservation aggregate ceiling private isolation quarantine and explicit reconciliation" {
    try scenario(std.testing.allocator);
}
test "wallet planning allocation failures preserve owned snapshots" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, scenario, .{});
}


test "service_wallet standalone outer mandate refuses without rights or state effects" {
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
    const request = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"expected_revision\":\"1\",\"amount\":\"1\"}");
    try expectError(error.UnsupportedConsentFormat, adapter.authorize(aa, &snapshot, "fixture-a", "wallet_reserve", request));
    var after = try e.snapshot(1);
    defer after.deinit();
    try std.testing.expectEqual(before, after.head);
    try std.testing.expectEqual(receipts, e.receiptCount());
    try std.testing.expectEqualSlices(u8, standalone, after.get(key).?);
}
