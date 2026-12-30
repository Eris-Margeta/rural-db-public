const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema_args = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";
const create_args = "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"first\"}}";
const get_args = "{\"collection\":\"notes\",\"id\":\"a\"}";

fn raw(app: *App, body: []const u8, query: bool, can_write: bool) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (query) .query else .command, .principal_id = "owner", .can_write = can_write });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}
fn envelope(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const expected = if (head) |h| try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\"", .{h}) else try std.testing.allocator.dupe(u8, "");
    defer std.testing.allocator.free(expected);
    const status = try app.database.status();
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), status.receipt_epoch, std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, operation, args });
}
fn send(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(app, id, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    return raw(app, bytes, head == null, true);
}
fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
}
fn change(app: *App, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, id, branch, head, operation, args);
    defer reply.deinit();
    try ok(reply);
}
fn branchHead(db: *Database, branch: u64) !u64 {
    return (try db.branchInfo(branch, (try db.status()).context)).head;
}
fn currentChange(app: *App, id: u8, branch: u64, operation: []const u8, args: []const u8) !void {
    try change(app, id, branch, try branchHead(app.database, branch), operation, args);
}
fn compare(app: *App, id: u8) !Reply {
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"source_branch_id\":\"4\",\"source_head\":\"{d}\",\"target_head\":\"{d}\",\"collection\":\"notes\"}}", .{ try branchHead(app.database, 4), try branchHead(app.database, 1) });
    defer std.testing.allocator.free(args);
    return send(app, id, 1, null, "compare", args);
}
fn mergeArgs(a: std.mem.Allocator, app: *App, hash: []const u8, resolutions: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{{\"source_branch_id\":\"4\",\"source_head\":\"{d}\",\"collection\":\"notes\",\"plan_hash\":\"{s}\",\"resolutions\":{s}}}", .{ try branchHead(app.database, 4), hash, resolutions });
}
fn fixture(app: *App) !void {
    try currentChange(app, 1, 1, "define_schema", schema_args);
    try currentChange(app, 2, 1, "create", create_args);
    try currentChange(app, 3, 1, "fork", "{\"target_branch_id\":\"3\"}");
    try currentChange(app, 4, 3, "fork", "{\"target_branch_id\":\"4\"}");
    try currentChange(app, 5, 3, "drop", "{}");
    try currentChange(app, 6, 4, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"source\"}}");
}
test "authenticated compare merge target commit and original retry after source drop restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    var opened = true;
    defer if (opened) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try fixture(&app);
    const plan = try compare(&app, 10);
    defer plan.deinit();
    try ok(plan);
    const result = plan.value.object.get("result").?.object;
    const rows = result.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqualStrings("update", rows[0].object.get("kind").?.string);
    const args = try mergeArgs(std.testing.allocator, &app, result.get("plan_hash").?.string, "[]");
    defer std.testing.allocator.free(args);
    const request = try envelope(&app, 11, 1, try branchHead(&db, 1), "merge", args);
    defer std.testing.allocator.free(request);
    const source_head = try branchHead(&db, 4);
    const committed = try raw(&app, request, false, true);
    defer committed.deinit();
    try ok(committed);
    try std.testing.expectEqual(source_head, try branchHead(&db, 4));
    const target = try send(&app, 12, 1, null, "get", get_args);
    defer target.deinit();
    try ok(target);
    const repeated = try compare(&app, 13);
    defer repeated.deinit();
    try ok(repeated);
    try std.testing.expectEqual(@as(usize, 0), repeated.value.object.get("result").?.object.get("changes").?.array.items.len);
    try currentChange(&app, 14, 4, "drop", "{}");
    db.close();
    opened = false;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    opened = true;
    try rural.service_profile.bootstrap(&db);
    const before = (try db.status()).sequence;
    const replay = try raw(&app, request, false, true);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(before, (try db.status()).sequence);
}
test "conflict decisions wrong plans stale heads private sources and no-op deny atomically" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try fixture(&app);
    try currentChange(&app, 7, 1, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"target\"}}");
    const plan = try compare(&app, 10);
    defer plan.deinit();
    try ok(plan);
    const hash = plan.value.object.get("result").?.object.get("plan_hash").?.string;
    const before = (try db.status()).sequence;
    const decisions = [_]struct { text: []const u8, code: []const u8 }{ .{ .text = "[]", .code = "unresolved_conflict" }, .{ .text = "[{\"id\":\"a\",\"choice\":\"target\"}]", .code = "no_changes" }, .{ .text = "[{\"id\":\"extra\",\"choice\":\"source\"}]", .code = "invalid_resolution" }, .{ .text = "[{\"id\":\"a\",\"choice\":\"delete\"}]", .code = "invalid_resolution" } };
    for (decisions, 0..) |decision, i| {
        const args = try mergeArgs(std.testing.allocator, &app, hash, decision.text);
        defer std.testing.allocator.free(args);
        const reply = try send(&app, @intCast(20 + i), 1, try branchHead(&db, 1), "merge", args);
        defer reply.deinit();
        try failure(reply, decision.code);
    }
    const wrong = try mergeArgs(std.testing.allocator, &app, "00", "[]");
    defer std.testing.allocator.free(wrong);
    const rejected = try send(&app, 30, 1, try branchHead(&db, 1), "merge", wrong);
    defer rejected.deinit();
    try failure(rejected, "stale_plan");
    const stale = try send(&app, 31, 1, null, "compare", "{\"source_branch_id\":\"4\",\"source_head\":\"0\",\"target_head\":\"0\",\"collection\":\"notes\"}");
    defer stale.deinit();
    try failure(stale, "stale_head");
    const private = try send(&app, 32, 1, null, "compare", "{\"source_branch_id\":\"2\",\"source_head\":\"0\",\"target_head\":\"0\",\"collection\":\"notes\"}");
    defer private.deinit();
    try failure(private, "forbidden");
    try std.testing.expectEqual(before, (try db.status()).sequence);
    const chosen = try mergeArgs(std.testing.allocator, &app, hash, "[{\"id\":\"a\",\"choice\":\"source\"}]");
    defer std.testing.allocator.free(chosen);
    const success = try send(&app, 33, 1, try branchHead(&db, 1), "merge", chosen);
    defer success.deinit();
    try ok(success);
}
fn allocationCompare(a: std.mem.Allocator, app: *App, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{});
    defer parsed.deinit();
    try ok(parsed);
}
test "application compare allocation failures do not mutate or strand admission gate" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try fixture(&app);
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"source_branch_id\":\"4\",\"source_head\":\"{d}\",\"target_head\":\"{d}\",\"collection\":\"notes\"}}", .{ try branchHead(&db, 4), try branchHead(&db, 1) });
    defer std.testing.allocator.free(args);
    const body = try envelope(&app, 19, 1, null, "compare", args);
    defer std.testing.allocator.free(body);
    const before = (try db.status()).sequence;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationCompare, .{ &app, body });
    try std.testing.expectEqual(before, (try db.status()).sequence);
    const reply = try compare(&app, 20);
    defer reply.deinit();
    try ok(reply);
}
const SyncFault = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (target == file.handle) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};
test "merge sync uncertainty retains original receipt identity through reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    defer SyncFault.target = null;
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try fixture(&app);
    const plan = try compare(&app, 15);
    defer plan.deinit();
    try ok(plan);
    const args = try mergeArgs(std.testing.allocator, &app, plan.value.object.get("result").?.object.get("plan_hash").?.string, "[]");
    defer std.testing.allocator.free(args);
    const body = try envelope(&app, 16, 1, try branchHead(&db, 1), "merge", args);
    defer std.testing.allocator.free(body);
    const before = (try db.status()).sequence;
    SyncFault.target = db.backend.wal.journal.file.handle;
    const unknown = try raw(&app, body, false, true);
    defer unknown.deinit();
    try failure(unknown, "outcome_unknown");
    try std.testing.expect(!unknown.value.object.get("error").?.object.get("rejection_proven").?.bool);
    try std.testing.expectEqual(before, (try db.status()).sequence);
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    const replay = try raw(&app, body, false, true);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(before + 1, (try db.status()).sequence);
}
