const std = @import("std");
const rural = @import("rural");
const client = rural.client_wallet;
const a = std.testing.allocator;
const id: [16]u8 = .{1} ** 16;
const store: [16]u8 = .{3} ** 16;
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = store, .branch_id = 2, .snapshot = 7, .schema_version = 1, .metric_version = 0, .authority_epoch = 7, .coverage_position = 9 };
fn reply(allocator: std.mem.Allocator, result: []const u8) !rural.client.Response {
    const bytes = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"00000000000000000000000000000000\",\"ok\":true,\"result\":{s},\"delivery_authority_epoch\":\"7\",\"view\":{{\"store_id\":\"03030303030303030303030303030303\",\"branch_id\":\"2\",\"snapshot\":\"7\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"7\",\"coverage_position\":\"9\"}}}}", .{result});
    defer allocator.free(bytes);
    return rural.client.decode(allocator, bytes, "00000000000000000000000000000000");
}

const row = "{\"id\":\"01010101010101010101010101010101\",\"reserved\":\"800\",\"captured\":\"250\",\"released\":\"0\",\"status\":\"pending\",\"mandate_id\":\"02020202020202020202020202020202\",\"mandate_revision\":\"2\",\"compass_id\":\"03030303030303030303030303030303\",\"compass_revision\":\"3\",\"quarantined\":true}";
fn projection(allocator: std.mem.Allocator, rows: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{{\"asset\":\"TEST_CREDIT\",\"scale\":\"2\",\"revision\":\"4\",\"account\":{{\"id\":\"fixture-a\",\"balance\":\"750\",\"held\":\"550\",\"available\":\"200\"}},\"intents\":[{s}]}}", .{rows});
}
test "wallet owned projection retains exact arithmetic and captured quarantine" {
    const body = try projection(a, row);
    defer a.free(body);
    var response = try reply(a, body);
    var snapshot = try client.decode(a, &response, store, .fixture_a);
    defer snapshot.deinit();
    response.deinit();
    try std.testing.expectEqual(@as(i64, 750), snapshot.account.balance);
    try std.testing.expectEqual(@as(i64, 550), snapshot.account.held);
    try std.testing.expectEqual(id, snapshot.rows[0].id);
    try std.testing.expect(snapshot.rows[0].quarantined);
}
test "wallet refuses foreign projection and inconsistent arithmetic status shape" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const body = try projection(aa, row);
    var response = try reply(a, body);
    defer response.deinit();
    try std.testing.expectError(error.WalletScopeMismatch, client.decode(a, &response, store, .fixture_b));
    try std.testing.expectError(error.WalletScopeMismatch, client.decode(a, &response, store, .owner));
    for ([_][2][]const u8{ .{ "\"held\":\"550\"", "\"held\":\"551\"" }, .{ "\"available\":\"200\"", "\"available\":\"0200\"" }, .{ "\"captured\":\"250\"", "\"captured\":\"9223372036854775807\"" }, .{ "\"released\":\"0\"", "\"released\":\"801\"" }, .{ "\"status\":\"pending\"", "\"status\":\"confirmed\"" }, .{ "\"revision\":\"4\"", "\"revision\":\"0\"" }, .{ "\"scale\":\"2\"", "\"scale\":\"3\"" }, .{ "\"quarantined\":true", "\"quarantined\":true,\"private\":true" } }) |change| {
        var bad = try reply(a, try std.mem.replaceOwned(u8, aa, body, change[0], change[1]));
        defer bad.deinit();
        if (client.decode(a, &bad, store, .fixture_a)) |value| {
            var owned = value;
            owned.deinit();
            return error.InvalidAccepted;
        } else |_| {}
    }
    const duplicate = try projection(aa, try std.fmt.allocPrint(aa, "{s},{s}", .{ row, row }));
    var bad = try reply(a, duplicate);
    defer bad.deinit();
    try std.testing.expectError(error.InvalidWallet, client.decode(a, &bad, store, .fixture_a));
}
const args_text = "{\"id\":\"01010101010101010101010101010101\",\"expected_revision\":\"4\"}";
test "wallet pending7 exact bytes and strict five command arguments" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const variants = [_]struct { op: []const u8, extra: []const u8 }{ .{ .op = "wallet_unknown", .extra = "" }, .{ .op = "wallet_capture", .extra = ",\"amount\":\"250\"" }, .{ .op = "wallet_release", .extra = ",\"amount\":\"550\"" }, .{ .op = "wallet_reconcile", .extra = ",\"resolution\":\"no_additional_effect\"" }, .{ .op = "wallet_reserve", .extra = ",\"amount\":\"800\",\"mandate_id\":\"02020202020202020202020202020202\",\"expected_mandate_revision\":\"2\"" } };
    for (variants) |variant| {
        const rawargs = try std.fmt.allocPrint(aa, "{s}{s}}}", .{ args_text[0 .. args_text.len - 1], variant.extra });
        const args = try std.json.parseFromSliceLeaky(std.json.Value, aa, rawargs, .{});
        var cmd = try client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, variant.op, args);
        defer cmd.deinit(a);
        try std.testing.expectEqual(@as(u8, 7), cmd.pending_version);
        try std.testing.expectEqual(rural.client_session.Principal.fixture_a, cmd.principal);
        const spaced = try std.fmt.allocPrint(aa, " {s}\n", .{cmd.body});
        var exact = try client.fromBody(a, store, spaced, .fixture_a);
        defer exact.deinit(a);
        try std.testing.expectEqualStrings(spaced, exact.body);
        try std.testing.expectError(error.WalletScopeMismatch, client.fromBody(a, store, cmd.body, .owner));
        const bad = try std.mem.replaceOwned(u8, aa, cmd.body, "\"expected_revision\":\"4\"", "\"expected_revision\":\"0\"");
        if (client.fromBody(a, store, bad, .fixture_a)) |value| {
            var owned = value;
            owned.deinit(a);
            return error.InvalidAccepted;
        } else |_| {}
    }
}
fn oom(allocator: std.mem.Allocator) !void {
    const body = try projection(allocator, row);
    defer allocator.free(body);
    var response = try reply(allocator, body);
    defer response.deinit();
    var snap = try client.decode(allocator, &response, store, .fixture_a);
    defer snap.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const args = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), args_text, .{});
    var cmd = try client.prepare(allocator, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "wallet_unknown", args);
    defer cmd.deinit(allocator);
}
test "wallet allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, oom, .{});
}

test "wallet row cap terminal quarantine and stamp are enforced" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const body = try projection(aa, row);
    var terminal = try std.mem.replaceOwned(u8, aa, body, "\"released\":\"0\"", "\"released\":\"550\"");
    terminal = try std.mem.replaceOwned(u8, aa, terminal, "\"held\":\"550\"", "\"held\":\"0\"");
    terminal = try std.mem.replaceOwned(u8, aa, terminal, "\"available\":\"200\"", "\"available\":\"750\"");
    terminal = try std.mem.replaceOwned(u8, aa, terminal, "\"status\":\"pending\"", "\"status\":\"cancelled\"");
    var bad = try reply(a, terminal);
    defer bad.deinit();
    try std.testing.expectError(error.InvalidWallet, client.decode(a, &bad, store, .fixture_a));
    var good = try reply(a, try std.mem.replaceOwned(u8, aa, terminal, "\"quarantined\":true", "\"quarantined\":false"));
    defer good.deinit();
    var decoded = try client.decode(a, &good, store, .fixture_a);
    defer decoded.deinit();
    var many: std.Io.Writer.Allocating = .init(aa);
    defer many.deinit();
    for (0..33) |i| {
        if (i > 0) try many.writer.writeByte(',');
        try many.writer.writeAll(row);
    }
    var capped = try reply(a, try projection(aa, many.written()));
    defer capped.deinit();
    try std.testing.expectError(error.InvalidWallet, client.decode(a, &capped, store, .fixture_a));
    const view = good.parsed.value.object.getPtr("view").?;
    view.object.getPtr("metric_version").?.* = .{ .string = "1" };
    try std.testing.expectError(error.InvalidWallet, client.decode(a, &good, store, .fixture_a));
}
test "wallet malformed pending command bounds and namespace" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const args = try std.json.parseFromSliceLeaky(std.json.Value, aa, args_text, .{});
    try std.testing.expectError(error.UnsupportedOperation, client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "mandate_revoke", args));
    var wrong = stamp;
    wrong.branch_id = 1;
    try std.testing.expectError(error.InvalidBranch, client.prepare(a, wrong, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "wallet_unknown", args));
    for ([_][]const u8{ "0", "1000000001", "01", "-1" }) |amount| {
        const raw = try std.fmt.allocPrint(aa, "{s},\"amount\":\"{s}\"}}", .{ args_text[0 .. args_text.len - 1], amount });
        const bad = try std.json.parseFromSliceLeaky(std.json.Value, aa, raw, .{});
        if (client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "wallet_capture", bad)) |v| {
            var owned = v;
            owned.deinit(a);
            return error.InvalidAccepted;
        } else |_| {}
    }
    var cmd = try client.prepare(a, stamp, .{ .receipt_epoch = 1, .request_id = id }, .fixture_a, "wallet_unknown", args);
    defer cmd.deinit(a);
    const duplicate = try std.fmt.allocPrint(aa, "{{\"operation\":\"wallet_unknown\",{s}", .{cmd.body[1..]});
    if (client.fromBody(a, store, duplicate, .fixture_a)) |v| {
        var owned = v;
        owned.deinit(a);
        return error.InvalidAccepted;
    } else |_| {}
    const oversized = try aa.alloc(u8, 4097);
    @memset(oversized, ' ');
    if (client.fromBody(a, store, oversized, .fixture_a)) |v| {
        var owned = v;
        owned.deinit(a);
        return error.InvalidAccepted;
    } else |_| {}
}

test "wallet query supplies an empty object accepted by service argument contract" {
    const raw = try client.queryBody(a, id);
    defer a.free(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, raw, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("arguments").? == .object);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.object.get("arguments").?.object.count());
}
