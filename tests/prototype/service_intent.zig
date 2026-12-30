const std = @import("std");
const rural = @import("rural");
const adapter = rural.service_intent;
const records = rural.intent_records;
const state = rural.state_engine;
const a = std.testing.allocator;
fn args(aa: std.mem.Allocator, bytes: []const u8) !std.json.ObjectMap {
    return (try std.json.parseFromSliceLeaky(std.json.Value, aa, bytes, .{ .parse_numbers = false })).object;
}
fn object(aa: std.mem.Allocator, value: anytype) !std.json.ObjectMap {
    return args(aa, try std.json.Stringify.valueAlloc(aa, value, .{}));
}
fn seed(aa: std.mem.Allocator, id: u8, owner: []const u8, shared: bool) !records.CompassRecord {
    var c = try rural.intent_compass.Compass.init(owner, if (shared) "shared-project" else "private");
    try c.addPriority(.{ .name = "rest", .definition = "rest", .desired_outcome = "quiet", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    c.revision = 1;
    c.disclosure = if (shared) .shared_fragment else .private;
    const r: records.CompassRecord = .{ .id = .{id} ** 16, .value = c };
    _ = try records.encodeCompass(aa, r);
    return r;
}
fn write(e: *state.Engine, mutations: []const state.Mutation) !void {
    var snapshot = try e.snapshot(1);
    defer snapshot.deinit();
    const cmd: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = snapshot.head, .mutations = mutations } };
    var id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, id[0..8], snapshot.head + 1, .little);
    var p = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = id, .request_hash = state.Engine.hashCommand(cmd), .command = cmd });
    defer p.deinit();
    _ = try e.commit(&p);
}
fn store(aa: std.mem.Allocator, e: *state.Engine, r: records.CompassRecord) !void {
    try write(e, &.{.{ .put = .{ .key = try records.compassKey(aa, r.id), .value = try records.encodeCompass(aa, r) } }});
}
const id1 = "01010101010101010101010101010101";
test "private projection and shared fixtures never grant owner administration access" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    try store(aa, &e, try seed(aa, 1, "fixture-a", false));
    try store(aa, &e, try seed(aa, 2, "fixture-b", true));
    var s = try e.snapshot(1);
    defer s.deinit();
    const personal = try args(aa, "{\"id\":\"" ++ id1 ++ "\",\"view\":\"personal\"}");
    try std.testing.expectError(error.Forbidden, adapter.query(aa, &s, "owner", "compass_get", personal, null));
    try std.testing.expectError(error.Forbidden, adapter.query(aa, &s, "fixture-b", "compass_get", personal, null));
    const own = try adapter.query(aa, &s, "fixture-a", "compass_get", personal, null);
    try std.testing.expectEqualStrings("fixture-a", own.object.get("owner_id").?.string);
    const shared = try adapter.query(aa, &s, "fixture-a", "compass_list", try args(aa, "{\"view\":\"shared\"}"), null);
    try std.testing.expectEqual(@as(usize, 1), shared.array.items.len);
    try std.testing.expect(!shared.array.items[0].object.contains("priorities"));
    try std.testing.expectError(error.Forbidden, adapter.query(aa, &s, "owner", "compass_list", try args(aa, "{\"view\":\"shared\"}"), null));
}
test "current ownership gates replay while stale revision and retired state only gate new planning" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    var r = try seed(aa, 1, "fixture-a", false);
    r.value.state = .retired;
    r.value.revision = 3;
    try store(aa, &e, r);
    var s = try e.snapshot(1);
    defer s.deinit();
    const command = try args(aa, "{\"id\":\"" ++ id1 ++ "\",\"name\":\"rest\",\"expected_revision\":\"1\"}");
    try adapter.authorize(aa, &s, "fixture-a", "priority_retire", command);
    try std.testing.expectError(error.RevisionConflict, adapter.plan(aa, &s, "fixture-a", "priority_retire", command));
    try std.testing.expectError(error.Forbidden, adapter.authorize(aa, &s, "fixture-b", "priority_retire", command));
    r.value.owner_id = "fixture-b";
    try store(aa, &e, r);
    var current = try e.snapshot(1);
    defer current.deinit();
    try std.testing.expectError(error.Forbidden, adapter.authorize(aa, &current, "fixture-a", "priority_retire", command));
}
test "plans use strict priority codec preserve identities reject noop and overflow" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    var r = try seed(aa, 1, "fixture-a", false);
    var empty = try e.snapshot(1);
    defer empty.deinit();
    const record = try std.json.parseFromSliceLeaky(std.json.Value, aa, try records.encodeCompass(aa, r), .{});
    const create = try object(aa, .{ .record = record });
    try write(&e, &.{try adapter.plan(aa, &empty, "fixture-a", "compass_create", create)});
    var s = try e.snapshot(1);
    defer s.deinit();
    const replace = try args(aa, "{\"id\":\"" ++ id1 ++ "\",\"name\":\"rest\",\"expected_revision\":\"1\",\"priority\":{\"name\":\"rest\",\"definition\":\"rest\",\"desired_outcome\":\"changed\",\"preferred_tradeoff\":\"time\",\"hard_boundary\":\"consent\",\"value\":{\"kind\":\"unmeasured\"},\"retired\":false}}");
    const mutation = try adapter.plan(aa, &s, "fixture-a", "priority_replace", replace);
    const decoded = try records.decodeCompass(aa, mutation.put.value);
    try std.testing.expectEqual(@as(u64, 2), decoded.value.revision);
    try std.testing.expectEqualStrings("changed", decoded.value.priorities[0].desired_outcome);
    try std.testing.expectEqualStrings("fixture-a", decoded.value.owner_id);
    const no_op = try args(aa, "{\"id\":\"" ++ id1 ++ "\",\"state\":\"active\",\"expected_revision\":\"1\"}");
    try std.testing.expectError(error.NoChanges, adapter.plan(aa, &s, "fixture-a", "compass_set_state", no_op));
    try std.testing.expectError(error.UnknownField, records.decodePriority(aa, "{\"name\":\"x\",\"definition\":\"x\",\"desired_outcome\":\"\",\"preferred_tradeoff\":\"\",\"hard_boundary\":\"x\",\"value\":{\"kind\":\"unmeasured\"},\"retired\":false,\"extra\":true}"));
    r.value.revision = std.math.maxInt(u64);
    try store(aa, &e, r);
    var last = try e.snapshot(1);
    defer last.deinit();
    try std.testing.expectError(error.RevisionOverflow, adapter.plan(aa, &last, "fixture-a", "compass_set_state", try args(aa, "{\"id\":\"" ++ id1 ++ "\",\"state\":\"paused\",\"expected_revision\":\"18446744073709551615\"}")));
    try std.testing.expectEqualStrings(try records.encodeCompass(aa, r), last.get(try records.compassKey(aa, r.id)).?);
}
const Stop = struct {
    fn check(_: ?*anyopaque) !void {
        return error.Canceled;
    }
};
test "store cap includes private records and query checkpoint cancels" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    for (1..65) |i| try store(aa, &e, try seed(aa, @intCast(i), "fixture-b", false));
    var s = try e.snapshot(1);
    defer s.deinit();
    const r = try seed(aa, 65, "fixture-a", false);
    const value = try std.json.parseFromSliceLeaky(std.json.Value, aa, try records.encodeCompass(aa, r), .{});
    try std.testing.expectError(error.LimitExceeded, adapter.plan(aa, &s, "fixture-a", "compass_create", try object(aa, .{ .record = value })));
    const listing = try args(aa, "{\"view\":\"personal\"}");
    try std.testing.expectEqual(@as(usize, 0), (try adapter.query(aa, &s, "fixture-a", "compass_list", listing, null)).array.items.len);
    try std.testing.expectError(error.Canceled, adapter.query(aa, &s, "fixture-a", "compass_list", listing, .{ .checkpoint = Stop.check }));
}

test "create rejects owner and shared scope overrides and key mismatches fail closed" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    var r = try seed(aa, 1, "fixture-a", true);
    var empty = try e.snapshot(1);
    defer empty.deinit();
    var value = try std.json.parseFromSliceLeaky(std.json.Value, aa, try records.encodeCompass(aa, r), .{});
    try std.testing.expectError(error.Forbidden, adapter.authorize(aa, &empty, "fixture-b", "compass_create", try object(aa, .{ .record = value })));
    r.value.context = "private";
    value = try std.json.parseFromSliceLeaky(std.json.Value, aa, try records.encodeCompass(aa, r), .{});
    try std.testing.expectError(error.Forbidden, adapter.plan(aa, &empty, "fixture-a", "compass_create", try object(aa, .{ .record = value })));
    r.value.context = "shared-project";
    r.value.owner_id = "owner";
    value = try std.json.parseFromSliceLeaky(std.json.Value, aa, try records.encodeCompass(aa, r), .{});
    try std.testing.expectError(error.Forbidden, adapter.plan(aa, &empty, "owner", "compass_create", try object(aa, .{ .record = value })));
    try write(&e, &.{.{ .put = .{ .key = try records.compassKey(aa, .{2} ** 16), .value = try records.encodeCompass(aa, r) } }});
    var s = try e.snapshot(1);
    defer s.deinit();
    try std.testing.expectError(error.InvalidIntentRecord, adapter.query(aa, &s, "fixture-a", "compass_list", try args(aa, "{\"view\":\"shared\"}"), null));
    try std.testing.expectError(error.InvalidRequest, adapter.authorize(aa, &s, "fixture-a", "compass_list", try args(aa, "{\"view\":\"personal\",\"owner\":\"fixture-b\"}")));
}

test "target authorization makes absent and foreign IDs indistinguishable" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    try store(aa, &e, try seed(aa, 1, "fixture-a", false));
    var s = try e.snapshot(1);
    defer s.deinit();
    for ([_][]const u8{ "owner", "fixture-b" }) |principal| {
        for ([_][]const u8{ id1, "ffffffffffffffffffffffffffffffff" }) |id| {
            try std.testing.expectError(error.Forbidden, adapter.authorize(aa, &s, principal, "compass_get", try object(aa, .{ .id = id, .view = "personal" })));
            try std.testing.expectError(error.Forbidden, adapter.authorize(aa, &s, principal, "priority_retire", try object(aa, .{ .id = id, .name = "rest", .expected_revision = "1" })));
        }
    }
    try std.testing.expectError(error.InvalidRequest, adapter.authorize(aa, &s, "fixture-a", "compass_get", try object(aa, .{ .id = "ffffffffffffffffffffffffffffffff", .view = "invalid" })));
}
