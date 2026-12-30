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
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), (try app.database.status()).receipt_epoch, std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, operation, args });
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
const edge_args = "{\"id\":\"ab\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\"}";
test "malformed authoritative relation reports store corruption without partial results" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 4, .mutations = &.{.{ .put = .{ .key = "relation/bad", .value = "{}" } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const reply = try send(&app, 4, 1, null, "graph", "{\"start\":\"document/notes/a\"}");
    defer reply.deinit();
    try failure(reply, "corrupt_store");
    try std.testing.expect(reply.value.object.get("result") == null);
    const deleted = try send(&app, 5, 1, 5, "delete", get_args);
    defer deleted.deinit();
    try failure(deleted, "corrupt_store");
    try std.testing.expectEqual(@as(u64, 5), (try db.branchInfo(1, (try db.status()).context)).head);
}
test "graph service atomic lifecycle retries and endpoint protection" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const missing = try send(&app, 3, 1, 4, "create_relation", edge_args);
    defer missing.deinit();
    try failure(missing, "not_found");
    try change(&app, 4, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    try change(&app, 5, 1, 5, "create_relation", edge_args);
    const listed = try send(&app, 198, 1, null, "relations", "{\"from\":\"document/notes/a\"}");
    defer listed.deinit();
    try ok(listed);
    try std.testing.expectEqual(1, listed.value.object.get("result").?.array.items.len);
    try std.testing.expectEqualStrings("ab", listed.value.object.get("result").?.array.items[0].object.get("id").?.string);
    const graph = try send(&app, 200, 1, null, "graph", "{\"start\":\"document/notes/a\",\"max_hops\":\"4\"}");
    defer graph.deinit();
    try ok(graph);
    try std.testing.expectEqual(2, graph.value.object.get("result").?.array.items.len);
    const blocked = try send(&app, 6, 1, 6, "delete", get_args);
    defer blocked.deinit();
    try failure(blocked, "conflict");
    const stale = try send(&app, 7, 1, 5, "delete_relation", "{\"id\":\"ab\"}");
    defer stale.deinit();
    try failure(stale, "conflict");
    try change(&app, 8, 1, 6, "delete_relation", "{\"id\":\"ab\"}");
    {
        var snapshot = try db.snapshot(1, (try db.status()).context);
        defer snapshot.deinit();
        try std.testing.expect(snapshot.get("relation/ab") == null);
        try std.testing.expect(snapshot.get("relation-forward/document/notes/a/ab") == null);
        try std.testing.expect(snapshot.get("relation-reverse/document/notes/b/ab") == null);
    }
    try change(&app, 9, 1, 7, "delete", get_args);
    const dead = try send(&app, 10, 1, 8, "create_relation", edge_args);
    defer dead.deinit();
    try failure(dead, "not_found");
    const denied = try send(&app, 11, 2, 2, "create_relation", edge_args);
    defer denied.deinit();
    try failure(denied, "forbidden");
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    app.session_id = .{2} ** 16;
    const retry = try send(&app, 5, 1, 5, "create_relation", edge_args);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqualStrings("6", retry.value.object.get("receipt").?.object.get("committed_head").?.string);
    try std.testing.expectEqual(8, (try db.status()).sequence);
}

test "graph service validates bounds private endpoints and relation properties without mutation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    const invalid = [_][]const u8{
        "{\"id\":\"ab\",\"from\":\"schema/notes\",\"to\":\"document/notes/b\",\"kind\":\"link\"}",
        "{\"id\":\"\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\"}",
        "{\"id\":\"ab\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\",\"properties\":[]}",
    };
    for (invalid) |args| {
        const reply = try send(&app, 4, 1, 5, "create_relation", args);
        defer reply.deinit();
        try failure(reply, "invalid_request");
    }
    const excessive = try send(&app, 200, 1, null, "graph", "{\"start\":\"document/notes/a\",\"max_hops\":\"5\"}");
    defer excessive.deinit();
    try failure(excessive, "limit_exceeded");
    const missing = try send(&app, 201, 1, null, "graph", "{\"start\":\"document/notes/missing\"}");
    defer missing.deinit();
    try failure(missing, "not_found");
    const zero = try send(&app, 202, 1, null, "graph", "{\"start\":\"document/notes/a\",\"max_hops\":\"0\"}");
    defer zero.deinit();
    try ok(zero);
    try std.testing.expectEqual(1, zero.value.object.get("result").?.array.items.len);
    try std.testing.expectEqual(5, (try db.status()).sequence);
}

test "graph traversal after reopen sees authoritative edge without legacy adjacency" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    try change(&app, 4, 1, 5, "create_relation", edge_args);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    app.database = &db;
    app.session_id = .{2} ** 16;
    const current = try db.status();
    const command: rural.state_engine.Command = .{ .batch = .{
        .branch_id = 1,
        .expected_head = 6,
        .mutations = &.{.{ .delete = "relation-forward/document/notes/a/ab" }},
    } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = current.context, .request_id = .{88} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const response = try send(&app, 40, 1, null, "graph", "{\"start\":\"document/notes/a\",\"max_hops\":\"1\"}");
    defer response.deinit();
    try ok(response);
    const nodes = response.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), nodes.len);
    try std.testing.expectEqualStrings("document/notes/b", nodes[1].string);
}
const SyncFault = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (target == file.handle) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "graph service sync failure reports unknown outcome without premature state publication" {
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
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    SyncFault.target = db.backend.wal.journal.file.handle;
    const response = try send(&app, 4, 1, 5, "create_relation", edge_args);
    defer response.deinit();
    try failure(response, "outcome_unknown");
    try std.testing.expectEqual(5, (try db.status()).sequence);
    try std.testing.expect((try db.status()).recovery_required);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get("relation/ab") == null);
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    const retry = try send(&app, 4, 1, 5, "create_relation", edge_args);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(6, (try db.status()).sequence);
}

fn allocationQuery(allocator: std.mem.Allocator, app: *App, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{});
    defer parsed.deinit();
    try ok(parsed);
}

test "graph service allocation failures release traversal snapshots" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const body = try envelope(&app, 200, 1, null, "graph", "{\"start\":\"document/notes/a\"}");
    defer std.testing.allocator.free(body);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationQuery, .{ &app, body });
    try std.testing.expectEqual(4, (try db.status()).sequence);
}

test "relation inventory bounds complete output and allocation failures" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    try change(&app, 4, 1, 5, "create_relation", edge_args);
    const body = try envelope(&app, 250, 1, null, "relations", "{\"from\":\"document/notes/a\"}");
    defer std.testing.allocator.free(body);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationQuery, .{ &app, body });
    for (0..200) |i| {
        const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"id\":\"e{d}\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\",\"properties\":{{\"payload\":\"{s}\"}}}}", .{ i, "x" ** 1024 });
        defer std.testing.allocator.free(args);
        try change(&app, @intCast(i + 5), 1, i + 6, "create_relation", args);
    }
    // Scanning unrelated edges must reuse bounded scratch even when result
    // allocations are retained by the request allocator.
    const unrelated = try envelope(&app, 249, 1, null, "relations", "{\"from\":\"document/notes/b\"}");
    defer std.testing.allocator.free(unrelated);
    var bounded_bytes: [1024 * 1024]u8 = undefined;
    var bounded = std.heap.FixedBufferAllocator.init(&bounded_bytes);
    const unrelated_reply = try App.dispatch(&app, .{ .allocator = bounded.allocator(), .io = std.testing.io, .body = unrelated, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    var unrelated_json = try std.json.parseFromSlice(Value, std.testing.allocator, unrelated_reply.body, .{});
    defer unrelated_json.deinit();
    try ok(unrelated_json);
    try std.testing.expectEqual(0, unrelated_json.value.object.get("result").?.array.items.len);
    const graph_body = try envelope(&app, 248, 1, null, "graph", "{\"start\":\"document/notes/a\",\"max_hops\":\"1\"}");
    defer std.testing.allocator.free(graph_body);
    var graph_bytes: [1024 * 1024]u8 = undefined;
    var graph_allocator = std.heap.FixedBufferAllocator.init(&graph_bytes);
    const graph_response = try App.dispatch(&app, .{ .allocator = graph_allocator.allocator(), .io = std.testing.io, .body = graph_body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    var graph_json = try std.json.parseFromSlice(Value, std.testing.allocator, graph_response.body, .{});
    defer graph_json.deinit();
    try ok(graph_json);
    try std.testing.expectEqual(@as(usize, 2), graph_json.value.object.get("result").?.array.items.len);
    const excessive = try raw(&app, body, true, true);
    defer excessive.deinit();
    try failure(excessive, "limit_exceeded");
    try std.testing.expect(excessive.value.object.get("result") == null);
    const tail = try send(&app, 253, 1, null, "relations", "{\"from\":\"document/notes/a\",\"offset\":\"200\",\"limit\":\"2\"}");
    defer tail.deinit();
    try ok(tail);
    try std.testing.expectEqual(1, tail.value.object.get("result").?.array.items.len);
    const after_tail = try send(&app, 254, 1, null, "relations", "{\"from\":\"document/notes/a\",\"offset\":\"201\",\"limit\":\"2\"}");
    defer after_tail.deinit();
    try ok(after_tail);
    try std.testing.expectEqual(0, after_tail.value.object.get("result").?.array.items.len);
    const private = try send(&app, 251, 1, null, "relations", "{\"from\":\"schema/notes\"}");
    defer private.deinit();
    try failure(private, "invalid_request");
    const missing = try send(&app, 252, 1, null, "relations", "{\"from\":\"document/notes/missing\"}");
    defer missing.deinit();
    try failure(missing, "not_found");
    try std.testing.expectEqual(206, (try db.status()).sequence);
}
test "relation inventory rejects oversized output and corrupt index without partial result" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    for (0..2) |i| {
        const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"id\":\"e{d}\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\",\"properties\":{{\"large\":\"{s}\"}}}}", .{ i, "x" ** 33000 });
        defer std.testing.allocator.free(args);
        try change(&app, @intCast(4 + i), 1, 5 + i, "create_relation", args);
    }
    const excessive = try send(&app, 200, 1, null, "relations", "{\"from\":\"document/notes/a\"}");
    defer excessive.deinit();
    try failure(excessive, "limit_exceeded");
    try std.testing.expect(excessive.value.object.get("result") == null);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 7, .mutations = &.{.{ .delete = "relation-forward/document/notes/a/e0" }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{99} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const corrupt = try send(&app, 201, 1, null, "relations", "{\"from\":\"document/notes/a\"}");
    defer corrupt.deinit();
    try failure(corrupt, "corrupt_store");
    try std.testing.expect(corrupt.value.object.get("result") == null);
}
fn exactProperties(app: *App) !void {
    const body = try envelope(app, 240, 1, null, "relations", "{\"from\":\"document/notes/a\"}");
    defer std.testing.allocator.free(body);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .parse_numbers = false });
    defer parsed.deinit();
    try ok(parsed);
    const properties = parsed.value.object.get("result").?.array.items[0].object.get("properties").?.object;
    try std.testing.expectEqualStrings("1844674407370955161601", properties.get("huge").?.number_string);
    try std.testing.expectEqualStrings("0.12345678901234567890123456789", properties.get("precise").?.number_string);
}
test "relation service numeric properties survive read and restart exactly" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"second\"}}");
    try change(&app, 4, 1, 5, "create_relation", "{\"id\":\"ab\",\"from\":\"document/notes/a\",\"to\":\"document/notes/b\",\"kind\":\"link\",\"properties\":{\"huge\":1844674407370955161601,\"precise\":0.12345678901234567890123456789}}");
    try exactProperties(&app);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try exactProperties(&app);
}
