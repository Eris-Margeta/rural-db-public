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
    const store = try app.database.status();
    const expected = if (head) |h| try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, store.receipt_epoch }) else "";
    defer if (head != null) std.testing.allocator.free(expected);
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        rural.product_contracts.protocol, std.fmt.bytesToHex(store.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower),
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, operation, args,
    });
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
test "schema read exposes immutable format three and rejects unknown critical writes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"semantic\":{\"role\":\"future\",\"critical\":true}}]}}");
    const loaded = try send(&app, 2, 1, null, "get_schema", "{\"collection\":\"notes\"}");
    defer loaded.deinit();
    try ok(loaded);
    try std.testing.expectEqualStrings("3", loaded.value.object.get("result").?.object.get("format").?.string);
    try std.testing.expectEqualStrings("3", loaded.value.object.get("view").?.object.get("snapshot").?.string);
    const denied = try send(&app, 3, 1, 3, "create", create_args);
    defer denied.deinit();
    try failure(denied, "unsupported_critical_semantics");
    const rows = try send(&app, 4, 1, null, "query", "{\"collection\":\"notes\"}");
    defer rows.deinit();
    try ok(rows);
    try std.testing.expectEqual(0, rows.value.object.get("result").?.array.items.len);
    const private = try send(&app, 5, 2, null, "get_schema", "{\"collection\":\"notes\"}");
    defer private.deinit();
    try failure(private, "forbidden");
    const missing = try send(&app, 6, 1, null, "get_schema", "{\"collection\":\"absent\"}");
    defer missing.deinit();
    try failure(missing, "not_found");
    try std.testing.expectEqual(3, (try db.status()).sequence);
}

fn allocationQuery(allocator: std.mem.Allocator, app: *App, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{});
    defer parsed.deinit();
    try ok(parsed);
}

test "schema read allocation rollback and opaque noncritical ordinary edits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"semantic\":{\"role\":\"future\"}}]}}");
    try change(&app, 2, 1, 3, "create", create_args);
    try change(&app, 3, 1, 4, "merge_patch", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"title\":\"changed\"}}");
    const body = try envelope(&app, 200, 1, null, "get_schema", "{\"collection\":\"notes\"}");
    defer std.testing.allocator.free(body);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationQuery, .{ &app, body });
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    const loaded = try raw(&app, body, true, true);
    defer loaded.deinit();
    try ok(loaded);
    try std.testing.expectEqualStrings("future", loaded.value.object.get("result").?.object.get("fields").?.array.items[0].object.get("semantic").?.object.get("role").?.string);
    const projected = try send(&app, 201, 1, null, "query", "{\"collection\":\"notes\",\"projection\":[\"title\"]}");
    defer projected.deinit();
    try ok(projected);
    try std.testing.expectEqualStrings("changed", projected.value.object.get("result").?.array.items[0].object.get("body").?.object.get("title").?.string);
}
test "rejection proof is limited to authenticated receipt-miss precommit failures" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const rejected = try send(&app, 2, 1, 3, "create", "{\"collection\":\"notes\",\"id\":42,\"body\":{\"title\":\"bad\"}}");
    defer rejected.deinit();
    try failure(rejected, "invalid_request");
    try std.testing.expect(rejected.value.object.get("error").?.object.get("rejection_proven").?.bool);
    const bad_type = try send(&app, 5, 1, 3, "create", "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":42}}");
    defer bad_type.deinit();
    try failure(bad_type, "invalid_request");
    try std.testing.expect(bad_type.value.object.get("error").?.object.get("rejection_proven").?.bool);
    const huge_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"a\",\"body\":{{\"title\":\"{s}\"}}}}", .{"x" ** 65500});
    defer std.testing.allocator.free(huge_args);
    const too_large = try send(&app, 6, 1, 3, "create", huge_args);
    defer too_large.deinit();
    try failure(too_large, "limit_exceeded");
    try std.testing.expect(too_large.value.object.get("error").?.object.get("rejection_proven").?.bool);
    const read = try send(&app, 3, 1, null, "get_schema", "{\"collection\":\"missing\"}");
    defer read.deinit();
    try failure(read, "not_found");
    try std.testing.expect(!read.value.object.get("error").?.object.get("rejection_proven").?.bool);
    const denied = try send(&app, 4, 2, 2, "create", create_args);
    defer denied.deinit();
    try failure(denied, "forbidden");
    try std.testing.expect(!denied.value.object.get("error").?.object.get("rejection_proven").?.bool);
    try std.testing.expectEqual(3, (try db.status()).sequence);
}

const SyncFault = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (target == file.handle) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "rejection proof stays false for uncertain sync and original retry resolves receipt" {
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
    const request = try envelope(&app, 2, 1, 3, "create", create_args);
    defer std.testing.allocator.free(request);
    SyncFault.target = db.backend.wal.journal.file.handle;
    const response = try raw(&app, request, false, true);
    defer response.deinit();
    try failure(response, "outcome_unknown");
    try std.testing.expect(!response.value.object.get("error").?.object.get("rejection_proven").?.bool);
    try std.testing.expectEqual(3, (try db.status()).sequence);
    try std.testing.expect((try db.status()).recovery_required);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get("document/notes/a") == null);
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    const retry = try raw(&app, request, false, true);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(4, (try db.status()).sequence);
}
test "document internal replay clears caller rejection proof" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const store = try db.status();
    try change(&app, 2, 1, 3, "create", create_args);
    const original = (try db.receipt(store.store_id, store.receipt_epoch, .{2} ** 16, store.context)).?;
    const item: rural.documents.BatchItem = .{ .mode = .create, .write = .{
        .request_id = .{2} ** 16,
        .branch_id = 1,
        .expected_head = 3,
        .collection = "notes",
        .id = "a",
        .schema = .{ .id = "note", .version = 1, .fields = &.{} },
        .owner_id = "owner",
        .scope_id = "notes",
        .body_json = "{}",
    } };
    var proof = true;
    var batch_options: rural.documents.BatchOptions = .{
        .incarnation = store.store_id,
        .receipt_epoch = store.receipt_epoch,
        .logical_request_hash = original.logical_request_hash,
        .rejection_proven = &proof,
    };
    const replay = try rural.documents.batchWithOptions(std.testing.allocator, &db, .{2} ** 16, &.{item}, batch_options);
    try std.testing.expect(replay.replayed);
    try std.testing.expect(!proof);
    proof = true;
    batch_options.logical_request_hash = .{0} ** 32;
    try std.testing.expectError(error.IdempotencyConflict, rural.documents.batchWithOptions(std.testing.allocator, &db, .{2} ** 16, &.{item}, batch_options));
    try std.testing.expect(!proof);
    try std.testing.expectEqual(4, (try db.status()).sequence);
}
