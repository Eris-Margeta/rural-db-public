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
const Request = struct {
    store_id: [16]u8,
    receipt_epoch: u64,
    id: u8,
    branch: u64,
    head: ?u64,
    operation: []const u8,
    args: []const u8,

    fn encode(self: Request, session_id: [16]u8) ![]u8 {
        var fields: [96]u8 = undefined;
        const admission = if (self.head) |head|
            try std.fmt.bufPrint(&fields, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ head, self.receipt_epoch })
        else
            "";
        return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
            rural.product_contracts.protocol, std.fmt.bytesToHex(self.store_id, .lower), std.fmt.bytesToHex(session_id, .lower),
            std.fmt.bytesToHex([_]u8{self.id} ** 16, .lower), self.branch, admission, self.operation, self.args,
        });
    }

    fn dispatch(self: Request, app: *App) !Reply {
        const bytes = try self.encode(app.session_id);
        defer std.testing.allocator.free(bytes);
        return raw(app, bytes, self.head == null, true);
    }
};

fn request(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Request {
    const status = try app.database.status();
    return .{ .store_id = status.store_id, .receipt_epoch = status.receipt_epoch, .id = id, .branch = branch, .head = head, .operation = operation, .args = args };
}
fn send(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    return (try request(app, id, branch, head, operation, args)).dispatch(app);
}
fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn expectText(expected: []const u8, actual: []const u8) !void {
    try std.testing.expect(std.mem.eql(u8, expected, actual));
}
fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectText(code, reply.value.object.get("error").?.object.get("code").?.string);
}
fn change(app: *App, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, id, branch, head, operation, args);
    defer reply.deinit();
    try ok(reply);
}
test "branch inventory is sorted public lineage and read-only" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    const reply = try send(&app, 1, 1, null, "branches", "{}");
    defer reply.deinit();
    try ok(reply);
    const rows = reply.value.object.get("result").?.object.get("branches").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try expectText("1", rows[0].object.get("id").?.string);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}
fn branchHead(db: *Database, branch: u64) !u64 {
    return (try db.branchInfo(branch, (try db.status()).context)).head;
}
fn currentChange(app: *App, id: u8, branch: u64, operation: []const u8, args: []const u8) !void {
    try change(app, id, branch, try branchHead(app.database, branch), operation, args);
}
test "recursive service branches preserve schema edges isolation and receipts after parent drop restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    var opened = true;
    defer if (opened) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    try currentChange(&app, 1, 1, "define_schema", schema_args);
    try currentChange(&app, 2, 1, "create", create_args);
    try currentChange(&app, 3, 1, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    try currentChange(&app, 4, 1, "create_relation", "{\"id\":\"edge\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\"}");
    const fork = try request(&app, 5, 1, try branchHead(&db, 1), "fork", "{\"target_branch_id\":\"9\"}");
    const first = try fork.dispatch(&app);
    defer first.deinit();
    try ok(first);
    try currentChange(&app, 6, 9, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"child\"}}");
    try currentChange(&app, 7, 9, "fork", "{\"target_branch_id\":\"3\"}");
    const drop = try request(&app, 8, 9, try branchHead(&db, 9), "drop", "{}");
    const dropped = try drop.dispatch(&app);
    defer dropped.deinit();
    try ok(dropped);
    app.deinitLeases();
    db.close();
    opened = false;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    opened = true;
    app = .{ .database = &db, .session_id = .{2} ** 16 };
    try rural.service_profile.bootstrap(&db);
    const inventory = try send(&app, 10, 1, null, "branches", "{}");
    defer inventory.deinit();
    try ok(inventory);
    const result = inventory.value.object.get("result").?.object;
    const rows = result.get("branches").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), rows.len);
    try expectText("1", rows[0].object.get("id").?.string);
    try expectText("3", rows[1].object.get("id").?.string);
    try expectText("9", rows[1].object.get("parent_id").?.string);
    try expectText("9", rows[2].object.get("id").?.string);
    try expectText("1", rows[2].object.get("parent_id").?.string);
    try std.testing.expect(!rows[1].object.get("deleted").?.bool);
    try std.testing.expect(rows[2].object.get("deleted").?.bool);
    const before = try db.status();
    const replay_fork = try fork.dispatch(&app);
    defer replay_fork.deinit();
    try ok(replay_fork);
    try std.testing.expect(replay_fork.value.object.get("result").?.object.get("replayed").?.bool);
    const replay_drop = try drop.dispatch(&app);
    defer replay_drop.deinit();
    try ok(replay_drop);
    try std.testing.expect(replay_drop.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqualDeep(before, try db.status());
    var main = try db.snapshot(1, (try db.status()).context);
    defer main.deinit();
    var child = try db.snapshot(3, (try db.status()).context);
    defer child.deinit();
    try std.testing.expect(std.mem.indexOf(u8, main.get("document/notes/a").?, "first") != null);
    try std.testing.expect(std.mem.indexOf(u8, child.get("document/notes/a").?, "child") != null);
    const schema = try send(&app, 11, 3, null, "get_schema", "{\"collection\":\"notes\"}");
    defer schema.deinit();
    try ok(schema);
    const edges = try send(&app, 12, 3, null, "relations", "{\"from\":\"document/notes/a\"}");
    defer edges.deinit();
    try ok(edges);
    try std.testing.expectEqual(@as(usize, 1), edges.value.object.get("result").?.array.items.len);
}
test "branch inventory and commands reject private malformed stale and duplicate requests without mutation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    try currentChange(&app, 1, 1, "fork", "{\"target_branch_id\":\"3\"}");
    const before = try db.status();
    for ([_]u64{ 0, 2, 3 }) |branch| {
        const r = try send(&app, 2, branch, null, "branches", "{}");
        defer r.deinit();
        try failure(r, "forbidden");
    }
    const args = try send(&app, 3, 1, null, "branches", "{\"limit\":\"1\"}");
    defer args.deinit();
    try failure(args, "invalid_request");
    const hostile = try send(&app, 9, 1, null, "branches", "{\"unexpected\\n\\u001b\\\"\":true}");
    defer hostile.deinit();
    try failure(hostile, "invalid_request");
    const stale = try send(&app, 4, 3, 0, "fork", "{\"target_branch_id\":\"4\"}");
    defer stale.deinit();
    try failure(stale, "conflict");
    const duplicate = try send(&app, 5, 1, try branchHead(&db, 1), "fork", "{\"target_branch_id\":\"3\"}");
    defer duplicate.deinit();
    try failure(duplicate, "conflict");
    const target = try send(&app, 6, 1, try branchHead(&db, 1), "fork", "{\"target_branch_id\":\"2\"}");
    defer target.deinit();
    try failure(target, "forbidden");
    const drop = try send(&app, 7, 1, try branchHead(&db, 1), "drop", "{}");
    defer drop.deinit();
    try failure(drop, "forbidden");
    const body = try (try request(&app, 8, 1, null, "branches", "{}")).encode(app.session_id);
    defer std.testing.allocator.free(body);
    const denied = try raw(&app, body, true, false);
    defer denied.deinit();
    try failure(denied, "forbidden");
    try std.testing.expectEqualDeep(before, try db.status());
}

test "create receipt replays after deletion without a second effect" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    try currentChange(&app, 1, 1, "define_schema", schema_args);
    const create_body = try (try request(&app, 2, 1, try branchHead(&db, 1), "create", create_args)).encode(app.session_id);
    defer std.testing.allocator.free(create_body);
    const created = try raw(&app, create_body, false, true);
    defer created.deinit();
    try ok(created);
    const original = created.value.object.get("receipt").?;
    try currentChange(&app, 3, 1, "delete", "{\"collection\":\"notes\",\"id\":\"a\"}");
    const gone = try send(&app, 4, 1, null, "get", get_args);
    defer gone.deinit();
    try ok(gone);
    try std.testing.expect(gone.value.object.get("result").? == .null);
    const before = try db.status();
    const replay = try raw(&app, create_body, false, true);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try expectText(original.object.get("committed_head").?.string, replay.value.object.get("receipt").?.object.get("committed_head").?.string);
    try expectText(original.object.get("durable_position").?.string, replay.value.object.get("receipt").?.object.get("durable_position").?.string);
    try expectText(original.object.get("logical_request_hash").?.string, replay.value.object.get("receipt").?.object.get("logical_request_hash").?.string);
    try std.testing.expectEqualDeep(before, try db.status());
    const still_gone = try send(&app, 5, 1, null, "get", get_args);
    defer still_gone.deinit();
    try ok(still_gone);
    try std.testing.expect(still_gone.value.object.get("result").? == .null);
}
fn inventoryAllocation(a: std.mem.Allocator, db: *Database) !void {
    const inventory = try db.branchInventory(a, (try db.status()).context, 1024);
    defer a.free(inventory.infos);
    try std.testing.expectEqual(@as(usize, 2), inventory.infos.len);
}
fn queryAllocation(a: std.mem.Allocator, app: *App, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{});
    defer parsed.deinit();
    try ok(parsed);
}
test "branch inventory bounds owned allocations query OOM and freshness" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    try std.testing.expectError(error.BranchLimit, db.branchInventory(std.testing.allocator, (try db.status()).context, 1));
    var stale = (try db.status()).context;
    stale.authorization_epoch += 1;
    try std.testing.expectError(error.AuthorizationEpochMismatch, db.branchInventory(std.testing.allocator, stale, 1024));
    try std.testing.checkAllAllocationFailures(std.testing.allocator, inventoryAllocation, .{&db});
    const body = try (try request(&app, 1, 1, null, "branches", "{}")).encode(app.session_id);
    defer std.testing.allocator.free(body);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, queryAllocation, .{ &app, body });
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}
