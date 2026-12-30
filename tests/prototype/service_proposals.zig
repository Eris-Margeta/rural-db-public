const std = @import("std");
const rural = @import("rural");
const adapter = rural.service_proposals;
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
    try c.addPriority(.{ .name = "care", .definition = "care", .desired_outcome = "care", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    for ([_]rural.intent_compass.SignalKind{ .observation, .inference, .inference, .inference }, 0..) |kind, i| {
        try c.addSignal(.{
            .source = "journal",
            .observed_at_ms = i + 1,
            .unit = null,
            .coverage = "one day",
            .confidence_per_mille = 700,
            .kind = kind,
            .value = if (i < 2) .unmeasured else .{ .qualitative = "likely" },
        });
    }
    c.revision = 1;
    const cr: records.CompassRecord = .{ .id = .{1} ** 16, .value = c };
    try write(&e, try records.compassKey(aa, cr.id), try records.encodeCompass(aa, cr));
    var m: consent.Record = .{ .kind = .personal, .mandate = .{ .id = .{2} ** 16, .compass_id = cr.id, .value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 10000) } };
    m.mandate.value.permitted_actions = "local_task_create";
    m.mandate.value.permitted_evidence = "compass_summary";
    m.mandate.value.resource_ceiling = 1;
    m.mandate.value.participant_count = 1;
    m.mandate.value.participants[0] = "fixture-a";
    try write(&e, try records.mandateKey(aa, m.mandate.id), try consent.encode(aa, m));
    var s = try e.snapshot(1);
    defer s.deinit();
    const prepare = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"title\":\"Rest\",\"rationale\":\"Unknown cost; preserve care\"}");
    const prepared = try adapter.plan(aa, &s, &s, "fixture-a", "proposal_prepare", prepare, 1, .{1} ** 16);
    try std.testing.expectEqual(@as(usize, 1), prepared.len);
    try write(&e, prepared[0].create.key, prepared[0].create.value);
    var pending = try e.snapshot(1);
    defer pending.deinit();
    const pr = rural.intent_proposals;
    try std.testing.expect(pending.get(try pr.taskKey(aa, .{3} ** 16)) == null);
    const over = try args(aa, "{\"id\":\"04040404040404040404040404040404\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"title\":\"Second\",\"rationale\":\"Would exceed grant\"}");
    try expectError(error.LimitExceeded, adapter.plan(aa, &pending, &pending, "fixture-a", "proposal_prepare", over, 1, .{1} ** 16));
    const action = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"expected_revision\":\"1\"}");
    try expectError(error.Forbidden, adapter.authorize(aa, &pending, &pending, "fixture-b", "proposal_apply", action));
    try expectError(error.ProposalQuarantined, adapter.plan(aa, &pending, &pending, "fixture-a", "proposal_apply", action, 1, .{2} ** 16));
    const reconciled = try adapter.plan(aa, &pending, &pending, "fixture-a", "proposal_reconcile", action, 1, .{2} ** 16);
    try std.testing.expectEqual(@as(usize, 1), reconciled.len);
    const applied = try adapter.plan(aa, &pending, &pending, "fixture-a", "proposal_apply", action, 1, .{1} ** 16);
    try std.testing.expectEqual(@as(usize, 2), applied.len);
    try std.testing.expectEqual(.applied, (try pr.decodeProposal(aa, applied[0].put.value)).status);
    try std.testing.expectEqualStrings("Rest", (try pr.decodeTask(aa, applied[1].create.value)).title);
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = pending.head, .mutations = applied } };
    var transaction = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = .{99} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer transaction.deinit();
    _ = try e.commit(&transaction);
    var committed = try e.snapshot(1);
    defer committed.deinit();
    try std.testing.expect(committed.get(try pr.taskKey(aa, .{3} ** 16)) != null);
    try std.testing.expectEqual(.applied, (try pr.decodeProposal(aa, committed.get(try pr.proposalKey(aa, .{3} ** 16)).?)).status);
    c.state = .paused;
    try write(&e, try records.compassKey(aa, cr.id), try records.encodeCompass(aa, .{ .id = cr.id, .value = c }));
    var paused = try e.snapshot(1);
    defer paused.deinit();
    try adapter.authorize(aa, &pending, &paused, "fixture-a", "proposal_apply", action);
    try expectError(error.ProposalUnauthorized, adapter.plan(aa, &pending, &paused, "fixture-a", "proposal_apply", action, 1, .{1} ** 16));
    const cancelled = try adapter.plan(aa, &pending, &paused, "fixture-a", "proposal_cancel", action, 20000, .{2} ** 16);
    try std.testing.expectEqual(.cancelled, (try pr.decodeProposal(aa, cancelled[0].put.value)).status);
    const compare = try args(aa,
        \\{"compass_id":"01010101010101010101010101010101","expected_compass_revision":"1","plans":[
        \\{"name":"Rest","cost":"Time","benefit":"Care","unknown":"Recovery"},
        \\{"name":"Walk","cost":"Energy","benefit":"Fresh air","unknown":"Weather\n\u001b\""}]}
    );
    const result = try adapter.query(aa, &pending, &paused, "fixture-a", "plan_compare", compare, .{1} ** 16, null);
    try std.testing.expect(std.mem.eql(u8, "Rest", result.object.get("plans").?.array.items[0].object.get("name").?.string));
    try std.testing.expect(std.mem.eql(u8, "Weather\n\x1b\"", result.object.get("plans").?.array.items[1].object.get("unknown").?.string));
    const summary = result.object.get("summary") orelse return error.MissingSummary;
    const expected = [_]struct { field: []const u8, count: []const u8 }{
        .{ .field = "active_priorities", .count = "0" },
        .{ .field = "signals", .count = "4" },
        .{ .field = "unknown_signals", .count = "2" },
        .{ .field = "observations", .count = "1" },
        .{ .field = "inferences", .count = "3" },
    };
    try std.testing.expect(summary == .object and summary.object.count() == expected.len);
    for (expected) |entry| {
        const value = summary.object.get(entry.field) orelse return error.MissingCount;
        try std.testing.expect(value == .string and std.mem.eql(u8, entry.count, value.string));
    }
    const list = try adapter.query(aa, &pending, &pending, "fixture-b", "proposal_list", try args(aa, "{}"), .{1} ** 16, null);
    try std.testing.expectEqual(@as(usize, 0), list.array.items.len);
}
test "proposal preparation has no task, atomic apply plan, quarantine, cancellation and declared comparison" {
    try scenario(std.testing.allocator);
}
test "proposal planning all allocation failures release temporary state" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, scenario, .{});
}


test "service_proposals standalone outer mandate refuses without rights or state effects" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(std.testing.allocator, .{});
    defer e.deinit();
    var value = try rural.intent_mandate.Mandate.init("fixture-a", "shared-project", 1, 100);
    value.permitted_actions = "local_task_create";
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
    const request = try args(aa, "{\"id\":\"03030303030303030303030303030303\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"title\":\"bounded\",\"rationale\":\"owned synthetic\"}");
    try expectError(error.UnsupportedConsentFormat, adapter.authorize(aa, &snapshot, &snapshot, "fixture-a", "proposal_prepare", request));
    var after = try e.snapshot(1);
    defer after.deinit();
    try std.testing.expectEqual(before, after.head);
    try std.testing.expectEqual(receipts, e.receiptCount());
    try std.testing.expectEqualSlices(u8, standalone, after.get(key).?);
}
