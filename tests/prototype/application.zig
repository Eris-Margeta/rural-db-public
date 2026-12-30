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
fn title(app: *App, expected: []const u8) !void {
    const reply = try send(app, 200, 1, null, "get", get_args);
    defer reply.deinit();
    try ok(reply);
    try std.testing.expectEqualStrings(expected, reply.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}

test "application durable document lifecycle and required replacement revision" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    try title(&app, "first");
    const missing = try send(&app, 3, 1, 4, "replace", create_args);
    defer missing.deinit();
    try failure(missing, "invalid_request");
    try std.testing.expectEqual(4, (try db.status()).sequence);
    try change(&app, 4, 1, 4, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"second\"}}");
    try change(&app, 5, 1, 5, "delete", get_args);
    const deleted = try send(&app, 200, 1, null, "get", get_args);
    defer deleted.deinit();
    try ok(deleted);
    try std.testing.expect(deleted.value.object.get("result").? == .null);
    try change(&app, 6, 1, 6, "create", create_args);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try title(&app, "first");
    const revived = try send(&app, 202, 1, null, "get", get_args);
    defer revived.deinit();
    try std.testing.expect(revived.value.object.get("result").?.object.get("revision").? == .string);
    try std.testing.expectEqualStrings("4", revived.value.object.get("result").?.object.get("revision").?.string);
    try std.testing.expectEqualStrings("1", revived.value.object.get("result").?.object.get("schema_version").?.string);
    const rows = try send(&app, 201, 1, null, "query", "{\"collection\":\"notes\",\"limit\":\"10\"}");
    defer rows.deinit();
    try ok(rows);
    try std.testing.expectEqual(1, rows.value.object.get("result").?.array.items.len);
    const row = rows.value.object.get("result").?.array.items[0].object;
    try std.testing.expectEqualStrings("4", row.get("revision").?.string);
    try std.testing.expectEqualStrings("1", row.get("schema_version").?.string);
    const view = rows.value.object.get("view").?.object;
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex((try db.status()).store_id, .lower), view.get("store_id").?.string);
    try std.testing.expectEqualStrings("1", view.get("branch_id").?.string);
    try std.testing.expectEqualStrings("7", view.get("snapshot").?.string);
    try std.testing.expectEqualStrings("1", view.get("schema_version").?.string);
    try std.testing.expectEqualStrings("0", view.get("metric_version").?.string);
    try std.testing.expectEqualStrings("2", view.get("authority_epoch").?.string);
    try std.testing.expectEqualStrings("7", view.get("coverage_position").?.string);
    try std.testing.expectEqual(7, (try db.status()).sequence);
}

test "application retries survive changed head reopen session and object ordering" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    app.session_id = .{2} ** 16;
    const schema_retry = try send(&app, 1, 1, 0, "define_schema", schema_args);
    defer schema_retry.deinit();
    try ok(schema_retry);
    try std.testing.expect(schema_retry.value.object.get("result").?.object.get("replayed").?.bool);
    const retry = try send(&app, 2, 1, 3, "create", "{\"body\":{\"title\":\"first\"},\"id\":\"a\",\"collection\":\"notes\"}");
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqualStrings("4", retry.value.object.get("receipt").?.object.get("durable_position").?.string);
    const conflict = try send(&app, 2, 1, 3, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"first\"}}");
    defer conflict.deinit();
    try failure(conflict, "idempotency_conflict");
    try std.testing.expectEqual(4, (try db.status()).sequence);
    try title(&app, "first");
}

test "application rejects authority identity and malformed input before writes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    const body = try envelope(&app, 1, 1, 0, "define_schema", schema_args);
    defer std.testing.allocator.free(body);
    const invalid_id = try std.testing.allocator.dupe(u8, body);
    defer std.testing.allocator.free(invalid_id);
    const id_offset = std.mem.indexOf(u8, invalid_id, "\"request_id\":\"").? + "\"request_id\":\"".len;
    @memset(invalid_id[id_offset .. id_offset + 32], 'g');
    const bad_id = try raw(&app, invalid_id, false, true);
    defer bad_id.deinit();
    try failure(bad_id, "invalid_request");
    try std.testing.expectEqualStrings("00000000000000000000000000000000", bad_id.value.object.get("request_id").?.string);
    const denied = try raw(&app, body, false, false);
    defer denied.deinit();
    try failure(denied, "forbidden");
    const wrong_store = try std.testing.allocator.dupe(u8, body);
    defer std.testing.allocator.free(wrong_store);
    const store_offset = std.mem.indexOf(u8, wrong_store, "\"store_id\":\"").? + "\"store_id\":\"".len;
    wrong_store[store_offset] = if (wrong_store[store_offset] == '0') '1' else '0';
    const wrong = try raw(&app, wrong_store, false, true);
    defer wrong.deinit();
    try failure(wrong, "wrong_store");
    app.session_id = .{2} ** 16;
    const stale = try raw(&app, body, false, true);
    defer stale.deinit();
    try failure(stale, "stale_session");
    const protected = try send(&app, 1, 2, 2, "define_schema", schema_args);
    defer protected.deinit();
    try failure(protected, "forbidden");
    const malformed = [_][]const u8{ "{\"x\":1}", "{\"protocol\":\"a\",\"protocol\":\"b\"}", "[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]" };
    for (malformed) |bytes| {
        const reply = try raw(&app, bytes, false, true);
        defer reply.deinit();
        try std.testing.expect(!reply.value.object.get("ok").?.bool);
    }
    try std.testing.expectEqual(2, (try db.status()).sequence);
}

test "application batch failure rolls back and fork persists data schema with retryable drop" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const batch = try send(&app, 2, 1, 3, "batch", "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"valid\"}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"b\",\"body\":{}}}]}");
    defer batch.deinit();
    try std.testing.expect(!batch.value.object.get("ok").?.bool);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get("document/notes/a") == null);
    try std.testing.expectEqual(3, (try db.status()).sequence);
    try change(&app, 3, 1, 3, "create", create_args);
    try change(&app, 4, 1, 4, "fork", "{\"target_branch_id\":\"3\"}");
    const child = try send(&app, 200, 3, null, "get", get_args);
    defer child.deinit();
    try ok(child);
    try change(&app, 5, 3, 5, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"child\"}}");
    try change(&app, 6, 3, 6, "drop", "{}");
    try change(&app, 6, 3, 6, "drop", "{}");
    try change(&app, 4, 1, 4, "fork", "{\"target_branch_id\":\"3\"}");
    try std.testing.expectEqual(7, (try db.status()).sequence);
    const excessive = try send(&app, 201, 1, null, "query", "{\"collection\":\"notes\",\"limit\":\"201\"}");
    defer excessive.deinit();
    try std.testing.expect(!excessive.value.object.get("ok").?.bool);
}

const BeforeAppendProbe = struct {
    const key = "record";
    const payload = "accepted\n\x1b\"bytes";

    db: *Database,
    request: rural.state_engine.Request,
    old_nonce: u64,
    calls: usize = 0,
    observation: anyerror!void = error.HookNotCalled,

    fn run(context: *anyopaque) void {
        const self: *BeforeAppendProbe = @ptrCast(@alignCast(context));
        self.calls += 1;
        self.observation = self.expectOldRoot();
    }

    fn expectOldRoot(self: *const BeforeAppendProbe) !void {
        // The hook cannot reenter Database. This empty fixture has no side
        // deltas, so retaining its published engine snapshot needs no allocation.
        const db = self.db;
        if (!db.publication_mutex.tryLock()) return error.PublicationLockBusy;
        defer db.publication_mutex.unlock(db.io);
        const engine = &db.backend.wal.engine;
        var root = try engine.snapshot(1);
        defer root.deinit();
        try std.testing.expect(root.root_nonce == self.old_nonce);
        try std.testing.expect(root.observed_sequence == 0 and root.head == 0);
        try std.testing.expect((try engine.receipt(self.request.receipt_epoch, self.request.request_id)) == null);
        try std.testing.expect(root.get(key) == null);
    }
};

fn expectPublishedWrite(db: *Database, request: rural.state_engine.Request, ack: rural.state_engine.Receipt) !void {
    const status = try db.status();
    try std.testing.expectEqual(1, status.sequence);
    try std.testing.expectEqual(1, status.receipts);
    const retained = (try db.receipt(status.store_id, request.receipt_epoch, request.request_id, status.context)) orelse return error.MissingReceipt;
    try std.testing.expectEqualDeep(ack, retained);
    var root = try db.snapshot(1, status.context);
    defer root.deinit();
    try std.testing.expectEqual(ack.head, root.head);
    try std.testing.expectEqual(1, root.count());
    const value = root.get(BeforeAppendProbe.key) orelse return error.MissingPayload;
    try std.testing.expect(std.mem.eql(u8, BeforeAppendProbe.payload, value));
}

test "single write keeps its staged root private until acknowledgement and replays once after reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    const before = try db.status();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = BeforeAppendProbe.key, .value = BeforeAppendProbe.payload } },
    } } };
    const request: rural.state_engine.Request = .{
        .context = before.context,
        .receipt_epoch = before.receipt_epoch,
        .request_id = .{7} ** 16,
        .request_hash = rural.state_engine.Engine.hashCommand(command),
        .command = command,
    };
    var old = try db.snapshot(1, before.context);
    defer old.deinit();
    var probe: BeforeAppendProbe = .{ .db = &db, .request = request, .old_nonce = old.root_nonce };
    const ack = try db.transactWithHook(before.store_id, request, .{ .context = &probe, .run = BeforeAppendProbe.run });
    try probe.observation;
    try std.testing.expectEqual(1, probe.calls);
    try std.testing.expect(!ack.replayed);
    try std.testing.expectEqual(1, ack.receipt.sequence);
    try std.testing.expectEqual(1, ack.receipt.head);
    try std.testing.expectEqual(request.request_id, ack.receipt.request_id);
    try expectPublishedWrite(&db, request, ack.receipt);

    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try expectPublishedWrite(&db, request, ack.receipt);
    const retry = try db.transact(before.store_id, request);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqualDeep(ack.receipt, retry.receipt);
    try expectPublishedWrite(&db, request, ack.receipt);
}

const SyncFault = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    threadlocal var fired: bool = false;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (target == file.handle) {
            fired = true;
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "application sync failure reports unknown outcome without premature state publication" {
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
    const before = try db.status();
    SyncFault.fired = false;
    SyncFault.target = db.backend.wal.journal.file.handle;
    const response = try send(&app, 1, 1, 0, "define_schema", schema_args);
    defer response.deinit();
    try std.testing.expect(SyncFault.fired);
    try failure(response, "outcome_unknown");
    try std.testing.expect(response.value.object.get("receipt") == null);
    try std.testing.expect((try db.receipt(before.store_id, before.receipt_epoch, .{1} ** 16, before.context)) == null);
    try std.testing.expectEqual(2, (try db.status()).sequence);
    try std.testing.expect((try db.status()).recovery_required);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get("schema/notes") == null);
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    const retry = try send(&app, 1, 1, 0, "define_schema", schema_args);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(3, (try db.status()).sequence);
}

test "application bounded query refuses oversized complete result" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const large = "x" ** 34000;
    for ([_][]const u8{ "a", "b" }, 0..) |id, index| {
        const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"{s}\",\"body\":{{\"title\":\"{s}\"}}}}", .{ id, large });
        defer std.testing.allocator.free(args);
        try change(&app, @intCast(index + 2), 1, index + 3, "create", args);
    }
    const response = try send(&app, 200, 1, null, "query", "{\"collection\":\"notes\"}");
    defer response.deinit();
    try failure(response, "limit_exceeded");
    try std.testing.expect(response.value.object.get("result") == null);
    try std.testing.expectEqual(5, (try db.status()).sequence);
}

fn allocationQuery(allocator: std.mem.Allocator, app: *App, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{});
    defer parsed.deinit();
    try ok(parsed);
}

test "application request arena allocation failures release query snapshots" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const body = try envelope(&app, 200, 1, null, "query", "{\"collection\":\"notes\"}");
    defer std.testing.allocator.free(body);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationQuery, .{ &app, body });
    try std.testing.expectEqual(4, (try db.status()).sequence);
    try title(&app, "first");
}

test "application wire metadata conversion preserves integer document body and private namespaces" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", "{\"collection\":\"counts\",\"schema\":{\"format\":\"3\",\"id\":\"count\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\",\"required\":true}]}}");
    try change(&app, 2, 1, 3, "create", "{\"collection\":\"counts\",\"id\":\"a\",\"body\":{\"n\":42}}");
    const get = try send(&app, 200, 1, null, "get", "{\"collection\":\"counts\",\"id\":\"a\"}");
    defer get.deinit();
    try ok(get);
    const record = get.value.object.get("result").?.object;
    try std.testing.expect(record.get("revision").? == .string);
    try std.testing.expectEqualStrings("1", record.get("revision").?.string);
    try std.testing.expectEqualStrings("1", record.get("schema_version").?.string);
    try std.testing.expectEqual(42, record.get("body").?.object.get("n").?.integer);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    const stored = try std.json.parseFromSlice(Value, std.testing.allocator, snapshot.get("document/counts/a").?, .{});
    defer stored.deinit();
    try std.testing.expectEqual(1, stored.value.object.get("revision").?.integer);
    try std.testing.expectEqual(1, stored.value.object.get("schema_version").?.integer);
    const private = try send(&app, 201, 1, null, "query", "{\"collection\":\"grants\"}");
    defer private.deinit();
    try failure(private, "invalid_request");
    try std.testing.expectEqual(4, (try db.status()).sequence);
}


test "obsolete patch wire alias refuses without mutation or receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "alias", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const before = try db.status();
    const args = "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"title\":\"canonical\"},\"unset\":[]}";
    const refused = try send(&app, 3, 1, before.sequence, "patch", args);
    defer refused.deinit();
    try failure(refused, "unsupported_operation");
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expect((try db.receipt(db.store_id, 1, .{3} ** 16, before.context)) == null);
    try title(&app, "first");
    // Refusal allocated no identity: the canonical spelling can use that ID.
    try change(&app, 3, 1, before.sequence, "merge_patch", args);
    try title(&app, "canonical");
    const committed = try db.status();
    const replay = try send(&app, 3, 1, before.sequence, "merge_patch", args);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(committed.sequence, (try db.status()).sequence);
}

test "obsolete patch spelling cannot replay a retained original receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-alias", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const before = try db.status();
    const args = "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"title\":\"obsolete\"},\"unset\":[]}";
    const original = try envelope(&app, 3, 1, before.sequence, "patch", args);
    defer std.testing.allocator.free(original);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = try std.json.parseFromSlice(Value, a, original, .{});
    const logical = try rural.service_application.logicalHash(a, "owner", parsed.value);
    // Manufacture retained identity via the current raw owner transaction path,
    // never call the obsolete service spelling to seed this fixture.
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = before.sequence, .mutations = &.{.{ .put = .{ .key = "fixture/retained-alias", .value = "retained" } }} } };
    const seeded = try db.transact(before.store_id, .{ .receipt_epoch = before.receipt_epoch, .context = before.context, .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .logical_request_hash = logical, .command = command });
    const stable = try db.status();
    const journal = try tmp.dir.readFileAlloc(std.testing.io, "retained-alias/journal.log", a, .limited(8 * 1024 * 1024));
    const refused = try raw(&app, original, false, true);
    defer refused.deinit();
    try failure(refused, "unsupported_operation");
    const canonical = try send(&app, 3, 1, before.sequence, "merge_patch", args);
    defer canonical.deinit();
    try failure(canonical, "idempotency_conflict");
    const after = try db.status();
    try std.testing.expectEqual(stable.sequence, after.sequence);
    try std.testing.expectEqual(stable.receipts, after.receipts);
    const retained = (try db.receipt(db.store_id, 1, .{3} ** 16, after.context)).?;
    try std.testing.expectEqualDeep(seeded.receipt, retained);
    try title(&app, "first");
    try std.testing.expectEqualSlices(u8, journal, try tmp.dir.readFileAlloc(std.testing.io, "retained-alias/journal.log", a, .limited(8 * 1024 * 1024)));
}

test "obsolete batch patch item cannot replay a retained original receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-alias", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try change(&app, 2, 1, 3, "create", create_args);
    const before = try db.status();
    const args = "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"title\":\"obsolete\"},\"unset\":[]}";
    const batch_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"items\":[{{\"operation\":\"patch\",\"arguments\":{s}}}]}}", .{args});
    defer std.testing.allocator.free(batch_args);
    const fresh = try send(&app, 3, 1, before.sequence, "batch", batch_args);
    defer fresh.deinit();
    try failure(fresh, "unsupported_operation");
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expect((try db.receipt(db.store_id, 1, .{3} ** 16, before.context)) == null);
    const original = try envelope(&app, 3, 1, before.sequence, "batch", batch_args);
    defer std.testing.allocator.free(original);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = try std.json.parseFromSlice(Value, a, original, .{});
    const logical = try rural.service_application.logicalHash(a, "owner", parsed.value);
    // Manufacture retained identity via the current raw owner transaction path,
    // never call the obsolete service spelling to seed this fixture.
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = before.sequence, .mutations = &.{.{ .put = .{ .key = "fixture/retained-alias", .value = "retained" } }} } };
    const seeded = try db.transact(before.store_id, .{ .receipt_epoch = before.receipt_epoch, .context = before.context, .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .logical_request_hash = logical, .command = command });
    const stable = try db.status();
    const journal = try tmp.dir.readFileAlloc(std.testing.io, "retained-alias/journal.log", a, .limited(8 * 1024 * 1024));
    const refused = try raw(&app, original, false, true);
    defer refused.deinit();
    try failure(refused, "unsupported_operation");
    const canonical_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"items\":[{{\"operation\":\"merge_patch\",\"arguments\":{s}}}]}}", .{args});
    defer std.testing.allocator.free(canonical_args);
    const canonical = try send(&app, 3, 1, before.sequence, "batch", canonical_args);
    defer canonical.deinit();
    try failure(canonical, "idempotency_conflict");
    const after = try db.status();
    try std.testing.expectEqual(stable.sequence, after.sequence);
    try std.testing.expectEqual(stable.receipts, after.receipts);
    const retained = (try db.receipt(db.store_id, 1, .{3} ** 16, after.context)).?;
    try std.testing.expectEqualDeep(seeded.receipt, retained);
    try title(&app, "first");
    try std.testing.expectEqualSlices(u8, journal, try tmp.dir.readFileAlloc(std.testing.io, "retained-alias/journal.log", a, .limited(8 * 1024 * 1024)));
}
