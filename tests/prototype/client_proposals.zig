const std = @import("std");
const rural = @import("rural");
const client = rural.client_proposals;
const a = std.testing.allocator;
const id: [16]u8 = .{1} ** 16;
const store: [16]u8 = .{3} ** 16;
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = store, .branch_id = 2, .snapshot = 7, .schema_version = 1, .metric_version = 0, .authority_epoch = 7, .coverage_position = 9 };
fn reply(allocator: std.mem.Allocator, result: []const u8) !rural.client.Response {
    const bytes = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"00000000000000000000000000000000\",\"ok\":true,\"result\":{s},\"delivery_authority_epoch\":\"7\",\"view\":{{\"store_id\":\"03030303030303030303030303030303\",\"branch_id\":\"2\",\"snapshot\":\"7\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"7\",\"coverage_position\":\"9\"}}}}", .{result});
    defer allocator.free(bytes);
    return rural.client.decode(allocator, bytes, "00000000000000000000000000000000");
}

const records = rural.intent_proposals;
const comparison_args = "{\"compass_id\":\"01010101010101010101010101010101\",\"expected_compass_revision\":\"2\",\"plans\":[{\"name\":\"A\",\"cost\":\"time\",\"benefit\":\"rest\",\"unknown\":\"weather\"},{\"name\":\"B\",\"cost\":\"effort\",\"benefit\":\"speed\",\"unknown\":\"quality\"}]}";
fn sample() records.Proposal {
    return .{ .id = id, .owner = "fixture-a", .mandate_id = .{2} ** 16, .mandate_revision = 1, .compass_id = .{3} ** 16, .compass_revision = 1, .session_id = .{4} ** 16, .title = "Čarolija", .rationale = "Declared local task" };
}
fn list(a1: std.mem.Allocator) ![]u8 {
    return std.fmt.allocPrint(a1, "[{{\"record\":{s},\"quarantined\":true}}]", .{try records.encodeProposal(a1, sample())});
}
test "proposal projection owns record and query after caller buffers disappear" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var response = try reply(a, try list(aa));
    const query = try a.dupe(u8, " {}");
    defer a.free(query);
    var snap = try client.decode(a, &response, store, .fixture_a, .{ .arguments = query });
    defer snap.deinit();
    response.deinit();
    @memset(query, 'x');
    try std.testing.expectEqualStrings(" {}", snap.query.arguments);
    try std.testing.expectEqualStrings("Čarolija", snap.proposals[0].record.title);
    try std.testing.expect(snap.proposals[0].quarantined);
}
test "proposal query scope strict empty object and comparison matching" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    try client.validateQuery(a, .{});
    try client.validateQuery(a, .{ .mode = .compare, .arguments = comparison_args });
    for ([_][]const u8{ "[]", "{\"extra\":1}", "{\"a\":1,\"a\":2}" }) |raw| {
        if (client.validateQuery(a, .{ .arguments = raw })) |_| return error.InvalidAccepted else |_| {}
    }
    const q = try std.json.parseFromSliceLeaky(std.json.Value, aa, comparison_args, .{});
    const result = try std.json.Stringify.valueAlloc(aa, .{ .compass_id = "01010101010101010101010101010101", .compass_revision = "2", .summary = .{ .active_priorities = "1", .signals = "2", .unknown_signals = "1", .observations = "1", .inferences = "1" }, .plans = q.object.get("plans").? }, .{});
    var response = try reply(a, result);
    var snap = try client.decode(a, &response, store, .fixture_a, .{ .mode = .compare, .arguments = comparison_args });
    defer snap.deinit();
    response.deinit();
    try std.testing.expectEqualStrings("quality", snap.comparison.?.plans[1].unknown);
    for ([_][2][]const u8{ .{ "quality", "invented" }, .{ "\"compass_revision\":\"2\"", "\"compass_revision\":\"3\"" }, .{ "\"unknown_signals\":\"1\"", "\"unknown_signals\":\"3\"" }, .{ "\"inferences\":\"1\"", "\"inferences\":\"2\"" } }) |change| {
        var bad = try reply(a, try std.mem.replaceOwned(u8, aa, result, change[0], change[1]));
        defer bad.deinit();
        try std.testing.expectError(error.InvalidProposal, client.decode(a, &bad, store, .fixture_a, .{ .mode = .compare, .arguments = comparison_args }));
    }
}
test "proposal and task projection refuses foreign duplicate terminal and excessive rows" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const raw = try list(aa);
    var normal = try reply(a, raw);
    defer normal.deinit();
    try std.testing.expectError(error.ProposalScopeMismatch, client.decode(a, &normal, store, .fixture_b, .{}));
    try std.testing.expectError(error.ProposalScopeMismatch, client.decode(a, &normal, store, .owner, .{}));
    var terminal = try reply(a, try std.mem.replaceOwned(u8, aa, raw, "pending", "applied"));
    defer terminal.deinit();
    try std.testing.expectError(error.InvalidProposal, client.decode(a, &terminal, store, .fixture_a, .{}));
    const duplicate = try std.fmt.allocPrint(aa, "[{s},{s}]", .{ raw[1 .. raw.len - 1], raw[1 .. raw.len - 1] });
    var dup = try reply(a, duplicate);
    defer dup.deinit();
    try std.testing.expectError(error.InvalidProposal, client.decode(a, &dup, store, .fixture_a, .{}));
    const task: records.Task = .{ .id = id, .proposal_id = id, .owner = "fixture-a", .title = "Task", .rationale = "Reason" };
    const taskraw = try records.encodeTask(aa, task);
    var tr = try reply(a, try std.fmt.allocPrint(aa, "[{s}]", .{taskraw}));
    defer tr.deinit();
    var ts = try client.decode(a, &tr, store, .fixture_a, .{ .mode = .tasks });
    defer ts.deinit();
    try std.testing.expectEqualStrings("Reason", ts.tasks[0].rationale);
    try std.testing.expectError(error.ProposalScopeMismatch, client.decode(a, &tr, store, .fixture_b, .{ .mode = .tasks }));
    var many: std.Io.Writer.Allocating = .init(aa);
    defer many.deinit();
    for (0..65) |i| {
        if (i > 0) try many.writer.writeByte(',');
        try many.writer.writeAll(taskraw);
    }
    var cap = try reply(a, try std.fmt.allocPrint(aa, "[{s}]", .{many.written()}));
    defer cap.deinit();
    try std.testing.expectError(error.InvalidProposal, client.decode(a, &cap, store, .fixture_a, .{ .mode = .tasks }));
}
const target = "{\"id\":\"01010101010101010101010101010101\",\"expected_revision\":\"1\"}";
test "pending8 strict commands preserve exact identity bytes and fixture" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const args = try std.json.parseFromSliceLeaky(std.json.Value, aa, target, .{});
    for ([_][]const u8{ "proposal_apply", "proposal_cancel", "proposal_reconcile" }) |op| {
        var cmd = try client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, op, args);
        defer cmd.deinit(a);
        try std.testing.expectEqual(@as(u8, 8), cmd.pending_version);
        const spaced = try std.fmt.allocPrint(aa, " {s}\n", .{cmd.body});
        var restored = try client.fromBody(a, store, spaced, .fixture_a);
        defer restored.deinit(a);
        try std.testing.expectEqualStrings(spaced, restored.body);
        try std.testing.expectError(error.ProposalScopeMismatch, client.fromBody(a, store, cmd.body, .owner));
    }
    const prep = try std.json.parseFromSliceLeaky(std.json.Value, aa, "{\"id\":\"01010101010101010101010101010101\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"1\",\"title\":\"Task\",\"rationale\":\"Reason\"}", .{});
    var cmd = try client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "proposal_prepare", prep);
    defer cmd.deinit(a);
    try std.testing.expectError(error.UnsupportedOperation, client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "wallet_unknown", args));
    const bad = try std.mem.replaceOwned(u8, aa, cmd.body, "\"title\":\"Task\"", "\"title\":\"\"");
    try std.testing.expectError(error.InvalidProposal, client.fromBody(a, store, bad, .fixture_a));
}
fn oom(allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    var response = try reply(allocator, try list(aa));
    defer response.deinit();
    var snap = try client.decode(allocator, &response, store, .fixture_a, .{});
    defer snap.deinit();
    const query = try std.json.parseFromSliceLeaky(std.json.Value, aa, comparison_args, .{});
    const comparison = try std.json.Stringify.valueAlloc(aa, .{ .compass_id = "01010101010101010101010101010101", .compass_revision = "2", .summary = .{ .active_priorities = "1", .signals = "2", .unknown_signals = "1", .observations = "1", .inferences = "1" }, .plans = query.object.get("plans").? }, .{});
    var comparison_response = try reply(allocator, comparison);
    defer comparison_response.deinit();
    var comparison_snapshot = try client.decode(allocator, &comparison_response, store, .fixture_a, .{ .mode = .compare, .arguments = comparison_args });
    defer comparison_snapshot.deinit();
    const task: records.Task = .{ .id = id, .proposal_id = id, .owner = "fixture-a", .title = "Task", .rationale = "Reason" };
    var task_response = try reply(allocator, try std.fmt.allocPrint(aa, "[{s}]", .{try records.encodeTask(aa, task)}));
    defer task_response.deinit();
    var task_snapshot = try client.decode(allocator, &task_response, store, .fixture_a, .{ .mode = .tasks });
    defer task_snapshot.deinit();
    try client.validateQuery(allocator, .{ .mode = .compare, .arguments = comparison_args });
    const args = try std.json.parseFromSliceLeaky(std.json.Value, aa, target, .{});
    var cmd = try client.prepare(allocator, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "proposal_apply", args);
    defer cmd.deinit(allocator);
}
test "proposal client all allocation failures reclaim owned values" {
    try std.testing.checkAllAllocationFailures(a, oom, .{});
}

test "proposal draft parser refuses deep and oversized raw input before generic parsing" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const large = try aa.alloc(u8, 64 * 1024 + 1);
    @memset(large, ' ');
    for ([_][]const u8{ large, "[[[[[{}]]]]]", "{\"id\":1,\"id\":2}" }) |raw| {
        if (client.parseArguments(aa, raw)) |_| return error.InvalidAccepted else |_| {}
    }
    const parsed = try client.parseArguments(aa, "{\"id\":\"test\"}");
    try std.testing.expectEqualStrings("test", parsed.object.get("id").?.string);
}
