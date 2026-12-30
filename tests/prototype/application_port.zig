//! D05: ServicePort adapter parity against Application.dispatch (HTTP-shaped JSON).
const std = @import("std");
const restore_checks = @import("snapshot_inventory_persistence.zig");
const assertions = @import("port_assertions.zig");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const contracts = rural.product_contracts;
const port_mod = rural.service_application_port;
const fixtureRequest = restore_checks.fixtureRequest;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);

const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

const note_schema =
    \\{"collection":"notes","schema":{"format":"3","id":"note","version":"1","fields":[
    \\{"name":"title","primitive":"string","required":true,"max_len":"200"}
    \\]}}
;

fn ownerScope() contracts.CredentialScope {
    return .{ .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true } };
}

fn release(service: assertions.AssertionPort, view: contracts.ViewPacket) void {
    service.release(service.context, view);
}

fn raw(app: *App, body: []const u8, query: bool) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (query) .query else .command,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

fn envelope(route: contracts.Route, app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    return restore_checks.envelope(route, app, .{id} ** 16, branch, head, operation, args);
}

fn send(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(if (head == null) .query else .command, app, id, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    return raw(app, bytes, head == null);
}

fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}

fn headOf(reply: Reply) !u64 {
    return try std.fmt.parseInt(u64, reply.value.object.get("receipt").?.object.get("committed_head").?.string, 10);
}

test "D05 port create get deny and same-id replay match dispatch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const service = assertions.adapter(&adapter);

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const head = try headOf(schema_reply);

    const scope = ownerScope();
    const captured = try db.status();
    const create_req: contracts.Request = .{
        .store_id = captured.store_id,
        .receipt_epoch = captured.receipt_epoch,
        .request_id = .{2} ** 16,
        .branch_id = 1,
        .expected_head = head,
        .operation = .create,
        .logical_request_hash = .{0} ** 32,
    };
    const create_cmd: contracts.Command = .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"alpha\"}",
    } };
    const dispatch_bytes = try envelope(.command, &app, 2, 1, head, "create",
        \\{"collection":"notes","id":"n1","body":{"title":"alpha"}}
    );
    defer std.testing.allocator.free(dispatch_bytes);

    const port = adapter.detailedPort();
    const created = port.submit(port.context, scope, create_req, create_cmd);
    try std.testing.expect(created == .receipt);
    const receipt = created.receipt;
    try std.testing.expectEqual(captured.store_id, receipt.store_id);
    try std.testing.expectEqual(captured.receipt_epoch, receipt.receipt_epoch);
    try std.testing.expectEqual(create_req.request_id, receipt.request_id);
    try std.testing.expectEqual(@as(u64, 1), receipt.branch_id);
    try std.testing.expect(receipt.committed_head > head);
    const committed = try db.status();
    try std.testing.expectEqual(captured.receipts + 1, committed.receipts);
    try std.testing.expectEqual(receipt.committed_head, (try db.branchInfo(1, committed.context)).head);

    const replay = port.submit(port.context, scope, create_req, create_cmd);
    try std.testing.expect(replay == .receipt);
    try expectSameReceipt(receipt, replay.receipt);
    const dispatch_replay = try raw(&app, dispatch_bytes, false);
    defer dispatch_replay.deinit();
    try ok(dispatch_replay);
    try std.testing.expect(dispatch_replay.value.object.get("result").?.object.get("replayed").?.bool);
    try receiptMatchesWire(receipt, dispatch_replay.value.object.get("receipt").?.object);

    // Changed payload same id refuses.
    const changed: contracts.Command = .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"beta\"}",
    } };
    const conflict = port.submit(port.context, scope, create_req, changed);
    try std.testing.expect(conflict == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.idempotency_conflict, conflict.refusal.code);

    const get: contracts.QueryPlan = .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "n1" } }},
        .limit = 1,
    };
    {
        const view = try service.query(service.context, scope, get);
        defer release(service, view);
        try std.testing.expectEqual(@as(usize, 1), view.records.len);

        // Both packets remain readable until their respective releases.
        const view2 = try service.query(service.context, scope, get);
        defer release(service, view2);
        try std.testing.expectEqual(@as(usize, 1), view2.records.len);
        try std.testing.expect(std.mem.indexOf(u8, view.records[0], "alpha") != null);
        try std.testing.expect(std.mem.indexOf(u8, view2.records[0], "alpha") != null);
        try std.testing.expect(view.stamp.authority_epoch != 0 or view.stamp.coverage_position != 0 or view.stamp.snapshot != 0);
    }

    // Independent HTTP-shaped get agrees.
    const got = try send(&app, 3, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer got.deinit();
    try ok(got);
    try restore_checks.expectText("alpha", got.value.object.get("result").?.object.get("body").?.object.get("title").?.string);

    // Non-owner principal refused via port.
    var denied = create_req;
    denied.expected_head = receipt.committed_head;
    denied.request_id = .{4} ** 16;
    const bad_scope = contracts.CredentialScope{ .principal = .{ .id = "reader", .capability_epoch = 1, .can_write = true } };
    try std.testing.expectError(error.Forbidden, service.submit(service.context, bad_scope, denied, .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n2",
        .body_json = "{\"title\":\"x\"}",
    } }));

    // Owner without write refused via port (submit and query).
    denied.request_id = .{5} ** 16;
    const ro_scope = contracts.CredentialScope{ .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = false } };
    try std.testing.expectError(error.Forbidden, service.submit(service.context, ro_scope, denied, .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n3",
        .body_json = "{\"title\":\"y\"}",
    } }));
    try std.testing.expectError(error.Forbidden, service.query(service.context, ro_scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    }));

    const after = try db.status();
    try std.testing.expectEqual(committed.receipts, after.receipts);
    try std.testing.expectEqual(receipt.committed_head, (try db.branchInfo(1, after.context)).head);

    // Finalized port refuses new work; all owned packets were explicitly released.
    adapter.deinit();
    try std.testing.expectError(error.PortClosed, service.submit(service.context, scope, create_req, create_cmd));
}

test "D05 wiring exposes ApplicationServicePort over initialized Application" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var owner = rural.service_wiring.ApplicationServicePort.init(&app);
    defer owner.deinit();
    const service = try assertions.owner(&owner);
    const scope = ownerScope();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const head = try headOf(schema_reply);

    const receipt = try service.submit(service.context, scope, fixtureRequest(db.store_id, 2, 1, head, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"wired\"}",
    } });
    try std.testing.expect(receipt.committed_head > head);

    const view = try service.query(service.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "n1" } }},
        .limit = 1,
    });
    try std.testing.expectEqual(@as(usize, 1), view.records.len);
    try std.testing.expect(std.mem.indexOf(u8, view.records[0], "wired") != null);
    release(service, view);

    owner.close();
    try std.testing.expectError(error.PortClosed, assertions.owner(&owner));
}

test "D05 port stale head schema mismatch protected branch list and reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const service = assertions.adapter(&adapter);
    const scope = ownerScope();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    var head = try headOf(schema_reply);

    // Seed one document for list / reopen.
    const create_req: contracts.Request = fixtureRequest(db.store_id, 2, 1, head, .create);
    const receipt = try service.submit(service.context, scope, create_req, .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"alpha\"}",
    } });
    head = receipt.committed_head;

    // Stale expected_head: Application maps document head mismatch to conflict.
    try std.testing.expectError(error.Conflict, service.submit(service.context, scope, fixtureRequest(db.store_id, 3, 1, 0, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n2",
        .body_json = "{\"title\":\"beta\"}",
    } }));

    // Schema mismatch (missing required title) refuses; branch head unchanged.
    const before_info = try app.database.branchInfo(1, (try app.database.status()).context);
    try std.testing.expectError(error.InvalidBody, service.submit(service.context, scope, fixtureRequest(db.store_id, 4, 1, head, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n3",
        .body_json = "{\"not_title\":1}",
    } }));
    const after_info = try app.database.branchInfo(1, (try app.database.status()).context);
    try std.testing.expectEqual(before_info.head, after_info.head);

    // Protected control branch refuse.
    try std.testing.expectError(error.Forbidden, service.submit(service.context, scope, fixtureRequest(db.store_id, 5, 2, 2, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n4",
        .body_json = "{\"title\":\"nope\"}",
    } }));

    // Bounded list/query via port.
    const listed = try service.query(service.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    });
    try std.testing.expectEqual(@as(usize, 1), listed.records.len);
    try std.testing.expect(std.mem.indexOf(u8, listed.records[0], "alpha") != null);
    release(service, listed);

    // HTTP-shaped query agrees on exactly one row.
    const http_list = try send(&app, 6, 1, null, "query", "{\"collection\":\"notes\",\"limit\":\"10\"}");
    defer http_list.deinit();
    try ok(http_list);
    try std.testing.expectEqual(@as(usize, 1), http_list.value.object.get("result").?.array.items.len);

    // Reopen store: new adapter still reads the document.
    adapter.deinit();
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    app = .{ .database = &db, .session_id = .{9} ** 16 };
    adapter = port_mod.Adapter.init(&app);
    const reopened = try assertions.adapter(&adapter).query(assertions.adapter(&adapter).context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "n1" } }},
        .limit = 1,
    });
    try std.testing.expectEqual(@as(usize, 1), reopened.records.len);
    try std.testing.expect(std.mem.indexOf(u8, reopened.records[0], "alpha") != null);
    release(assertions.adapter(&adapter), reopened);
}

const SyncFault = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (target == file.handle) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "D05 port capacity limit and unknown outcome" {
    // Capacity on a healthy profile.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
        var adapter = port_mod.Adapter.init(&app);
        defer adapter.deinit();
        const service = assertions.adapter(&adapter);
        const scope = ownerScope();
        const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
        defer schema_reply.deinit();
        try ok(schema_reply);
        try std.testing.expectError(error.LimitExceeded, service.query(service.context, scope, .{
            .branch_id = 1,
            .collection = "notes",
            .predicates = &.{},
            .limit = 201,
        }));
    }

    // Unknown outcome: journal sync fails during port submit; no premature success.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var vtable = std.testing.io.vtable.*;
        vtable.fileSync = SyncFault.sync;
        const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
        var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
        defer db.close();
        defer SyncFault.target = null;
        try rural.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{2} ** 16 };
        var adapter = port_mod.Adapter.init(&app);
        defer adapter.deinit();
        const service = assertions.adapter(&adapter);
        const scope = ownerScope();

        const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
        defer schema_reply.deinit();
        try ok(schema_reply);
        const head = try headOf(schema_reply);

        SyncFault.target = db.backend.wal.journal.file.handle;
        try std.testing.expectError(error.OutcomeUnknown, service.submit(service.context, scope, fixtureRequest(db.store_id, 7, 1, head, .create), .{ .document = .{
            .operation = .create,
            .collection = "notes",
            .id = "x",
            .body_json = "{\"title\":\"x\"}",
        } }));
        try std.testing.expect((try db.status()).recovery_required);
    }
}

test "D05 port isolated profiles keep distinct store identities" {
    var tmp_a = std.testing.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = std.testing.tmpDir(.{});
    defer tmp_b.cleanup();

    var db_a = try Database.open(std.testing.allocator, std.testing.io, tmp_a.dir, "store", options);
    defer db_a.close();
    var db_b = try Database.open(std.testing.allocator, std.testing.io, tmp_b.dir, "store", options);
    defer db_b.close();
    try rural.service_profile.bootstrap(&db_a);
    try rural.service_profile.bootstrap(&db_b);

    var app_a: App = .{ .database = &db_a, .session_id = .{1} ** 16 };
    var app_b: App = .{ .database = &db_b, .session_id = .{2} ** 16 };
    var adapter_a = port_mod.Adapter.init(&app_a);
    defer adapter_a.deinit();
    var adapter_b = port_mod.Adapter.init(&app_b);
    defer adapter_b.deinit();
    const port_a = assertions.adapter(&adapter_a);
    const port_b = assertions.adapter(&adapter_b);
    const scope = ownerScope();

    const store_a = (try db_a.status()).store_id;
    const store_b = (try db_b.status()).store_id;
    try std.testing.expect(!std.mem.eql(u8, &store_a, &store_b));

    const schema_a = try send(&app_a, 1, 1, 0, "define_schema", note_schema);
    defer schema_a.deinit();
    try ok(schema_a);
    const schema_b = try send(&app_b, 1, 1, 0, "define_schema", note_schema);
    defer schema_b.deinit();
    try ok(schema_b);

    const receipt_a = try port_a.submit(port_a.context, scope, fixtureRequest(db_a.store_id, 2, 1, try headOf(schema_a), .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"alpha\"}",
    } });
    const receipt_b = try port_b.submit(port_b.context, scope, fixtureRequest(db_b.store_id, 2, 1, try headOf(schema_b), .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"alpha\"}",
    } });

    // Semantic parity under declared identity normalization: same branch/id/title,
    // never accidentally equal raw store IDs across isolated profiles.
    try std.testing.expect(!std.mem.eql(u8, &receipt_a.store_id, &receipt_b.store_id));
    try std.testing.expectEqualSlices(u8, &store_a, &receipt_a.store_id);
    try std.testing.expectEqualSlices(u8, &store_b, &receipt_b.store_id);
    try std.testing.expectEqual(receipt_a.branch_id, receipt_b.branch_id);
    try std.testing.expectEqualSlices(u8, &receipt_a.request_id, &receipt_b.request_id);

    const view_a = try port_a.query(port_a.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "n1" } }},
        .limit = 1,
    });
    const view_b = try port_b.query(port_b.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "n1" } }},
        .limit = 1,
    });
    try std.testing.expectEqual(@as(usize, 1), view_a.records.len);
    try std.testing.expectEqual(@as(usize, 1), view_b.records.len);
    try std.testing.expect(std.mem.indexOf(u8, view_a.records[0], "alpha") != null);
    try std.testing.expect(std.mem.indexOf(u8, view_b.records[0], "alpha") != null);
    try std.testing.expect(!std.mem.eql(u8, &view_a.stamp.store_id, &view_b.stamp.store_id));
    try std.testing.expectEqualSlices(u8, &store_a, &view_a.stamp.store_id);
    try std.testing.expectEqualSlices(u8, &store_b, &view_b.stamp.store_id);
    release(port_a, view_a);
    release(port_b, view_b);
}

test "D05 port refuses unsupported predicates cursors scopes and mutations" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const service = assertions.adapter(&adapter);
    const scope = ownerScope();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const head = try headOf(schema_reply);

    try std.testing.expectError(error.InvalidBody, service.submit(service.context, scope, fixtureRequest(db.store_id, 2, 1, head, .delete), .{ .document = .{
        .operation = .delete,
        .collection = "notes",
        .id = "n1",
        .body_json = null,
    } }));

    try std.testing.expectError(error.InvalidBody, service.submit(service.context, scope, fixtureRequest(db.store_id, 9, 1, head, .replace), .{ .document = .{
        .operation = .replace,
        .collection = "notes",
        .id = "n1",
        .body_json = "{\"title\":\"x\"}",
    } }));

    try std.testing.expectError(error.Unsupported, service.query(service.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "title", .value = "alpha" } }},
        .limit = 10,
    }));
    try std.testing.expectError(error.Unsupported, service.query(service.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
        .cursor = "abc",
    }));
    try std.testing.expectError(error.Unsupported, service.query(service.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{
            .{ .eq = .{ .field = "id", .value = "n1" } },
            .{ .eq = .{ .field = "title", .value = "alpha" } },
        },
        .limit = 10,
    }));

    const wrong_branch = contracts.CredentialScope{
        .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true },
        .branch_id = 3,
    };
    try std.testing.expectError(error.Forbidden, service.query(service.context, wrong_branch, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    }));

    const wrong_collection = contracts.CredentialScope{
        .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true },
        .collection = "other",
    };
    try std.testing.expectError(error.Forbidden, service.query(service.context, wrong_collection, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    }));

    const expired = contracts.CredentialScope{
        .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true },
        .expires_at_unix_ms = 1,
    };
    try std.testing.expectError(error.Expired, service.query(service.context, expired, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    }));

    const zero_epoch = contracts.CredentialScope{
        .principal = .{ .id = "owner", .capability_epoch = 0, .can_write = true },
    };
    try std.testing.expectError(error.Unsupported, service.query(service.context, zero_epoch, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    }));
}

test "D05 real HTTP listener and ServicePort agree on create get list replace and retry" {
    const a = std.testing.allocator;
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "http-port", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    var token: [64]u8 = .{'a'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{
        .token = &token,
        .max_connections = 2,
        .idle_timeout_ms = 3000,
        .max_requests_per_connection = 32,
    });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{
        &server,
        rural.service_loopback.Handler{ .context = &app, .function = App.dispatch },
    });
    defer serving.cancel(io) catch {};

    var owner = rural.service_wiring.ApplicationServicePort.init(&app);
    defer owner.deinit();
    const port = try assertions.owner(&owner);
    const scope = ownerScope();

    var session: rural.client_session.Session = .{
        .descriptor = .{
            .endpoint_port = server.port(),
            .store_id = (try db.status()).store_id,
            .session_id = app.session_id,
            .owner_token_file = "in-process",
        },
        .token = token,
    };
    var remote = try session.connect(a, io, 2000);
    defer remote.close();

    const schema_body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"expected_head\":\"0\",\"operation\":\"define_schema\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex([_]u8{1} ** 16, .lower),
        note_schema,
    });
    defer a.free(schema_body);
    var schema_reply = try remote.send(a, .command, schema_body, 2000);
    defer schema_reply.deinit();
    try std.testing.expect(schema_reply.ok);
    const head = try std.fmt.parseInt(u64, schema_reply.parsed.value.object.get("receipt").?.object.get("committed_head").?.string, 10);

    // HTTP create.
    const http_create = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"operation\":\"create\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"http1\",\"body\":{{\"title\":\"from-http\"}}}}}}", .{
        std.fmt.bytesToHex([_]u8{2} ** 16, .lower),
        head,
    });
    defer a.free(http_create);
    var http_inserted = try remote.send(a, .command, http_create, 2000);
    defer http_inserted.deinit();
    try std.testing.expect(http_inserted.ok);
    const after_http = try std.fmt.parseInt(u64, http_inserted.parsed.value.object.get("receipt").?.object.get("committed_head").?.string, 10);

    // Port create on same Application owner (not a second dispatch labeled HTTP).
    const port_receipt = try port.submit(port.context, scope, fixtureRequest(db.store_id, 3, 1, after_http, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "port1",
        .body_json = "{\"title\":\"from-port\"}",
    } });
    try std.testing.expect(port_receipt.committed_head > after_http);

    // Cross-path reads: HTTP get of port document; port get of HTTP document.
    const http_get_port = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"get\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"port1\"}}}}", .{
        std.fmt.bytesToHex([_]u8{4} ** 16, .lower),
    });
    defer a.free(http_get_port);
    var fetched_port = try remote.send(a, .query, http_get_port, 2000);
    defer fetched_port.deinit();
    try std.testing.expect(fetched_port.ok);
    try std.testing.expectEqualStrings("from-port", fetched_port.parsed.value.object.get("result").?.object.get("body").?.object.get("title").?.string);

    const port_view = try port.query(port.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "http1" } }},
        .limit = 1,
    });
    defer release(port, port_view);
    try std.testing.expectEqual(@as(usize, 1), port_view.records.len);
    try std.testing.expect(std.mem.indexOf(u8, port_view.records[0], "from-http") != null);
    try std.testing.expectEqualSlices(u8, &(try db.status()).store_id, &port_view.stamp.store_id);

    // Real HTTP list (listener/client) and port unfiltered list agree on both rows.
    const http_list_body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"query\",\"arguments\":{{\"collection\":\"notes\",\"limit\":\"10\"}}}}", .{
        std.fmt.bytesToHex([_]u8{5} ** 16, .lower),
    });
    defer a.free(http_list_body);
    var http_listed = try remote.send(a, .query, http_list_body, 2000);
    defer http_listed.deinit();
    try std.testing.expect(http_listed.ok);
    const http_rows = http_listed.parsed.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), http_rows.len);

    const port_listed = try port.query(port.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    });
    defer release(port, port_listed);
    try std.testing.expectEqual(@as(usize, 2), port_listed.records.len);
    var saw_http = false;
    var saw_port = false;
    for (port_listed.records) |row| {
        if (std.mem.indexOf(u8, row, "from-http") != null) saw_http = true;
        if (std.mem.indexOf(u8, row, "from-port") != null) saw_port = true;
    }
    try std.testing.expect(saw_http);
    try std.testing.expect(saw_port);
    try std.testing.expectEqualSlices(u8, &(try db.status()).store_id, &port_listed.stamp.store_id);

    // Edit (replace): HTTP replace then port replace; cross-path get confirms.
    const after_list_head = port_receipt.committed_head;
    const http_replace = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"operation\":\"replace\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"http1\",\"expected_revision\":\"1\",\"body\":{{\"title\":\"http-edited\"}}}}}}", .{
        std.fmt.bytesToHex([_]u8{6} ** 16, .lower),
        after_list_head,
    });
    defer a.free(http_replace);
    var http_replaced = try remote.send(a, .command, http_replace, 2000);
    defer http_replaced.deinit();
    try std.testing.expect(http_replaced.ok);
    const after_http_replace = try std.fmt.parseInt(u64, http_replaced.parsed.value.object.get("receipt").?.object.get("committed_head").?.string, 10);

    const port_replace = try port.submit(port.context, scope, fixtureRequest(db.store_id, 7, 1, after_http_replace, .replace), .{ .document = .{
        .operation = .replace,
        .collection = "notes",
        .id = "port1",
        .expected_revision = 1,
        .body_json = "{\"title\":\"port-edited\"}",
    } });
    try std.testing.expect(port_replace.committed_head > after_http_replace);

    const http_get_edited = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"get\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"port1\"}}}}", .{
        std.fmt.bytesToHex([_]u8{8} ** 16, .lower),
    });
    defer a.free(http_get_edited);
    var fetched_edited = try remote.send(a, .query, http_get_edited, 2000);
    defer fetched_edited.deinit();
    try std.testing.expect(fetched_edited.ok);
    try std.testing.expectEqualStrings("port-edited", fetched_edited.parsed.value.object.get("result").?.object.get("body").?.object.get("title").?.string);

    const port_get_http_edited = try port.query(port.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "http1" } }},
        .limit = 1,
    });
    defer release(port, port_get_http_edited);
    try std.testing.expectEqual(@as(usize, 1), port_get_http_edited.records.len);
    try std.testing.expect(std.mem.indexOf(u8, port_get_http_edited.records[0], "http-edited") != null);

    // Identical HTTP create retry: same request_id + payload → original seven-field receipt.
    const http_create_receipt = http_inserted.parsed.value.object.get("receipt").?.object;
    var http_retry = try remote.send(a, .command, http_create, 2000);
    defer http_retry.deinit();
    try std.testing.expect(http_retry.ok);
    const retry_receipt = http_retry.parsed.value.object.get("receipt").?.object;
    try std.testing.expectEqualStrings(http_create_receipt.get("committed_head").?.string, retry_receipt.get("committed_head").?.string);
    try std.testing.expectEqualStrings(http_create_receipt.get("durable_position").?.string, retry_receipt.get("durable_position").?.string);
    try std.testing.expectEqualStrings(http_create_receipt.get("logical_request_hash").?.string, retry_receipt.get("logical_request_hash").?.string);
    try std.testing.expectEqualStrings(http_create_receipt.get("engine_command_hash").?.string, retry_receipt.get("engine_command_hash").?.string);
    try std.testing.expectEqualStrings(http_create_receipt.get("request_id").?.string, retry_receipt.get("request_id").?.string);
    try std.testing.expectEqualStrings(http_create_receipt.get("store_id").?.string, retry_receipt.get("store_id").?.string);
    try std.testing.expectEqualStrings(http_create_receipt.get("branch_id").?.string, retry_receipt.get("branch_id").?.string);
    try std.testing.expect(http_retry.parsed.value.object.get("result").?.object.get("replayed").?.bool);

    // Changed payload under the same HTTP request_id → idempotency_conflict; no second effect.
    const http_changed = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"operation\":\"create\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"http1\",\"body\":{{\"title\":\"from-http-changed\"}}}}}}", .{
        std.fmt.bytesToHex([_]u8{2} ** 16, .lower),
        head,
    });
    defer a.free(http_changed);
    var http_conflict = try remote.send(a, .command, http_changed, 2000);
    defer http_conflict.deinit();
    try std.testing.expect(!http_conflict.ok);
    try std.testing.expectEqualStrings("idempotency_conflict", http_conflict.parsed.value.object.get("error").?.object.get("code").?.string);

    // Port create identical retry and changed-payload conflict on the same owner.
    const port_retry = try port.submit(port.context, scope, fixtureRequest(db.store_id, 3, 1, after_http, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "port1",
        .body_json = "{\"title\":\"from-port\"}",
    } });
    try std.testing.expectEqual(port_receipt.committed_head, port_retry.committed_head);
    try std.testing.expectEqual(port_receipt.durable_position, port_retry.durable_position);
    try std.testing.expectEqualSlices(u8, &port_receipt.logical_request_hash, &port_retry.logical_request_hash);
    try std.testing.expectEqualSlices(u8, &port_receipt.engine_command_hash, &port_retry.engine_command_hash);

    try std.testing.expectError(error.Conflict, port.submit(port.context, scope, fixtureRequest(db.store_id, 3, 1, after_http, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "port1",
        .body_json = "{\"title\":\"from-port-changed\"}",
    } }));
}

test "D05 concurrent port close while HTTP listener is live" {
    const a = std.testing.allocator;
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "http-close", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{11} ** 16 };
    var token: [64]u8 = .{'c'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{
        .token = &token,
        .max_connections = 2,
        .idle_timeout_ms = 3000,
        .max_requests_per_connection = 32,
    });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{
        &server,
        rural.service_loopback.Handler{ .context = &app, .function = App.dispatch },
    });
    // Explicit cancel before defer chain ends — proves concurrent close/cancel.
    defer serving.cancel(io) catch {};

    var owner = rural.service_wiring.ApplicationServicePort.init(&app);
    defer owner.deinit();
    const port = try assertions.owner(&owner);
    const scope = ownerScope();

    var session: rural.client_session.Session = .{
        .descriptor = .{
            .endpoint_port = server.port(),
            .store_id = (try db.status()).store_id,
            .session_id = app.session_id,
            .owner_token_file = "in-process",
        },
        .token = token,
    };
    var remote = try session.connect(a, io, 2000);
    defer remote.close();

    const schema_body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"expected_head\":\"0\",\"operation\":\"define_schema\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex([_]u8{1} ** 16, .lower),
        note_schema,
    });
    defer a.free(schema_body);
    var schema_reply = try remote.send(a, .command, schema_body, 2000);
    defer schema_reply.deinit();
    try std.testing.expect(schema_reply.ok);
    const head = try std.fmt.parseInt(u64, schema_reply.parsed.value.object.get("receipt").?.object.get("committed_head").?.string, 10);

    const http_create = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"operation\":\"create\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"live1\",\"body\":{{\"title\":\"before-close\"}}}}}}", .{
        std.fmt.bytesToHex([_]u8{2} ** 16, .lower),
        head,
    });
    defer a.free(http_create);
    var created = try remote.send(a, .command, http_create, 2000);
    defer created.deinit();
    try std.testing.expect(created.ok);

    // Hold an owned view across admission close; its bytes survive until release.
    const held = try port.query(port.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = "live1" } }},
        .limit = 1,
    });
    try std.testing.expectEqual(@as(usize, 1), held.records.len);
    // Intentionally retained across admission close.

    owner.close();
    try std.testing.expectEqual(@as(usize, 1), held.records.len);
    try std.testing.expect(std.mem.indexOf(u8, held.records[0], "before-close") != null);
    try std.testing.expectEqual(@as(u64, 1), held.stamp.branch_id);
    release(port, held);
    try std.testing.expectError(error.PortClosed, assertions.owner(&owner));
    try std.testing.expectError(error.PortClosed, port.submit(port.context, scope, fixtureRequest(db.store_id, 3, 1, head, .create), .{ .document = .{
        .operation = .create,
        .collection = "notes",
        .id = "after-close",
        .body_json = "{\"title\":\"nope\"}",
    } }));
    try std.testing.expectError(error.PortClosed, port.query(port.context, scope, .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{},
        .limit = 10,
    }));

    // Application HTTP path remains live after port close (separate admission).
    const http_get = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"get\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"live1\"}}}}", .{
        std.fmt.bytesToHex([_]u8{4} ** 16, .lower),
    });
    defer a.free(http_get);
    var fetched = try remote.send(a, .query, http_get, 2000);
    defer fetched.deinit();
    try std.testing.expect(fetched.ok);
    try std.testing.expectEqualStrings("before-close", fetched.parsed.value.object.get("result").?.object.get("body").?.object.get("title").?.string);

    // Cancel listener worker while client is still connected; further sends fail closed.
    serving.cancel(io) catch {};
    server.close();
    const after_cancel = remote.send(a, .query, http_get, 500);
    try std.testing.expect(std.meta.isError(after_cancel));
}

test "D05 backup refusal policy and supported HTTP backup" {
    // ServicePort does not advertise backup (no Command.backup). Application
    // HTTP owns supported backup when recovery is attached; otherwise refuse.
    comptime {
        const tags = @typeInfo(contracts.Command).@"union".fields;
        var has_backup = false;
        for (tags) |field| {
            if (std.mem.eql(u8, field.name, "backup")) has_backup = true;
        }
        if (has_backup) @compileError("ServicePort Command must not advertise backup without a reviewed receipt contract");
    }

    const a = std.testing.allocator;
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "backup-port", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);

    // Without recovery: Application refuses backup explicitly (command route; no expected_head).
    var app_no_recovery: App = .{ .database = &db, .session_id = .{9} ** 16 };
    {
        const bytes = try envelope(.command, &app_no_recovery, 1, 1, null, "backup", "{}");
        defer a.free(bytes);
        const refused = try raw(&app_no_recovery, bytes, false);
        defer refused.deinit();
        try std.testing.expect(!refused.value.object.get("ok").?.bool);
        try std.testing.expectEqualStrings("unsupported_operation", refused.value.object.get("error").?.object.get("code").?.string);
    }

    // Typed port still refuses unsupported document mutations (backup is not a Command).
    var adapter = port_mod.Adapter.init(&app_no_recovery);
    defer adapter.deinit();
    const service = assertions.adapter(&adapter);
    try std.testing.expectError(error.Unsupported, service.submit(service.context, ownerScope(), fixtureRequest(db.store_id, 2, 1, 0, .upsert), .{ .document = .{
        .operation = .upsert,
        .collection = "notes",
        .id = "x",
        .body_json = "{}",
    } }));

    const profile = try tmp.dir.openDir(io, "backup-port", .{});
    defer profile.close(io);
    var recovery = try rural.service_recovery.Recovery.init(a, io, profile);
    defer recovery.deinit();
    var app: App = .{ .database = &db, .session_id = .{9} ** 16, .recovery = &recovery };

    // Bad arguments refuse before capture.
    const with_head = try send(&app, 3, 1, 0, "backup", "{}");
    defer with_head.deinit();
    try std.testing.expect(!with_head.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings("invalid_request", with_head.value.object.get("error").?.object.get("code").?.string);

    {
        const bytes = try envelope(.command, &app, 4, 1, null, "backup", "{\"path\":\"nope\"}");
        defer a.free(bytes);
        const with_args = try raw(&app, bytes, false);
        defer with_args.deinit();
        try std.testing.expect(!with_args.value.object.get("ok").?.bool);
        try std.testing.expectEqualStrings("invalid_request", with_args.value.object.get("error").?.object.get("code").?.string);
    }

    {
        const bytes = try envelope(.command, &app, 5, 2, null, "backup", "{}");
        defer a.free(bytes);
        const wrong_branch = try raw(&app, bytes, false);
        defer wrong_branch.deinit();
        try std.testing.expect(!wrong_branch.value.object.get("ok").?.bool);
        try std.testing.expectEqualStrings("forbidden", wrong_branch.value.object.get("error").?.object.get("code").?.string);
    }

    // Real HTTP listener/client: supported empty-args backup on branch 1.
    var token: [64]u8 = .{'b'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{
        .token = &token,
        .max_connections = 2,
        .idle_timeout_ms = 3000,
        .max_requests_per_connection = 8,
    });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{
        &server,
        rural.service_loopback.Handler{ .context = &app, .function = App.dispatch },
    });
    defer serving.cancel(io) catch {};

    var session: rural.client_session.Session = .{
        .descriptor = .{
            .endpoint_port = server.port(),
            .store_id = (try db.status()).store_id,
            .session_id = app.session_id,
            .owner_token_file = "in-process",
        },
        .token = token,
    };
    var remote = try session.connect(a, io, 2000);
    defer remote.close();

    const backup_body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"receipt_epoch\":\"1\",\"branch_id\":\"1\",\"operation\":\"backup\",\"arguments\":{{}}}}", .{
        std.fmt.bytesToHex([_]u8{6} ** 16, .lower),
    });
    defer a.free(backup_body);
    var backed = try remote.send(a, .command, backup_body, 5000);
    defer backed.deinit();
    try std.testing.expect(backed.ok);
    const manifest = backed.parsed.value.object.get("result").?.object.get("manifest").?.object;
    try std.testing.expect(manifest.get("store_id") != null);
    try std.testing.expect(manifest.get("last_sequence") != null);
    try std.testing.expect(manifest.get("journal_bytes") != null);
    try std.testing.expect(manifest.get("checksum") != null);
    try std.testing.expect(manifest.get("artifact") != null);
    try std.testing.expect(backed.parsed.value.object.get("result").?.object.get("replayed") != null);
}

test "D05 admission close preserves held packet allocations until release" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracked = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var db = try Database.open(tracked.allocator(), std.testing.io, tmp.dir, "lifetime", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var owner = rural.service_wiring.ApplicationServicePort.init(&app);
    defer owner.deinit();
    const service = try assertions.owner(&owner);
    const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const held = try service.query(service.context, ownerScope(), .{ .branch_id = 1, .collection = "notes", .predicates = &.{}, .limit = 10 });
    const freed_before_close = tracked.freed_bytes;
    owner.close();
    // Allocation accounting is a safe oracle even on the unfixed owner, which
    // frees the packet: never dereference freed storage to demonstrate the bug.
    try std.testing.expectEqual(freed_before_close, tracked.freed_bytes);
    release(service, held);
}

fn seedLifetime(app: *App) !void {
    const schema_reply = try send(app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const created = try send(app, 2, 1, try headOf(schema_reply), "create", "{\"collection\":\"notes\",\"id\":\"held\",\"body\":{\"title\":\"retained\"}}");
    defer created.deinit();
    try ok(created);
}

fn lifetimeQuery(port: assertions.AssertionPort) !contracts.ViewPacket {
    return port.query(port.context, ownerScope(), .{ .branch_id = 1, .collection = "notes", .predicates = &.{}, .limit = 10 });
}

test "D05 finalization refuses held results and permits release after close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "finalization", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var owner = rural.service_wiring.ApplicationServicePort.init(&app);
    defer owner.deinit();
    const port = try assertions.owner(&owner);
    const held = try lifetimeQuery(port);
    const expected = try std.testing.allocator.dupe(u8, held.records[0]);
    defer std.testing.allocator.free(expected);
    const stamp = held.stamp;
    try std.testing.expectError(error.ResultsOutstanding, owner.tryDeinit());
    try std.testing.expectEqualStrings(expected, held.records[0]);
    try std.testing.expectEqualDeep(stamp, held.stamp);
    try std.testing.expectError(error.PortClosed, lifetimeQuery(port));
    release(port, held);
    try owner.tryDeinit();
    owner.deinit(); // strict compatibility wrapper remains idempotent.
}

test "D05 packet generations protect empty foreign duplicate and reinitialized results" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "identity", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    const schema_reply = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    var first = port_mod.Adapter.init(&app);
    defer first.deinit();
    var second = port_mod.Adapter.init(&app);
    defer second.deinit();
    const a = try lifetimeQuery(assertions.adapter(&first));
    const b = try lifetimeQuery(assertions.adapter(&second));
    try std.testing.expectEqual(@as(usize, 0), a.records.len);
    try std.testing.expectEqual(@as(usize, 0), b.records.len);
    try std.testing.expect(a.generation != 0 and a.generation != b.generation);
    release(assertions.adapter(&second), a); // Empty records may have indistinguishable pointers.
    try std.testing.expectError(error.ResultsOutstanding, second.tryDeinit());
    release(assertions.adapter(&second), b);
    try second.tryDeinit();
    release(assertions.adapter(&first), a);
    const newer = try lifetimeQuery(assertions.adapter(&first));
    try std.testing.expect(newer.generation != a.generation);
    release(assertions.adapter(&first), a); // stale duplicate must not release the new packet.
    try std.testing.expectError(error.ResultsOutstanding, first.tryDeinit());
    release(assertions.adapter(&first), newer);
    try first.tryDeinit();
    first = port_mod.Adapter.init(&app);
    const reinitialized = try lifetimeQuery(assertions.adapter(&first));
    try std.testing.expect(reinitialized.generation != newer.generation);
    release(assertions.adapter(&first), newer);
    try std.testing.expectError(error.ResultsOutstanding, first.tryDeinit());
    release(assertions.adapter(&first), reinitialized);
    try first.tryDeinit();
}

const LifetimeAllocator = struct {
    backing: std.mem.Allocator,
    io: std.Io,
    armed: std.atomic.Value(bool) = .init(false),
    entered: std.Io.Event = .unset,
    unblock: std.Io.Event = .unset,
    block_free: std.atomic.Value(bool) = .init(false),

    fn allocator(self: *LifetimeAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn selfOf(raw_ptr: *anyopaque) *LifetimeAllocator {
        return @ptrCast(@alignCast(raw_ptr));
    }
    fn block(self: *LifetimeAllocator) void {
        if (self.armed.swap(false, .acq_rel)) {
            self.entered.set(self.io);
            self.unblock.waitUncancelable(self.io);
        }
    }
    fn alloc(raw_ptr: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self = selfOf(raw_ptr);
        if (!self.block_free.load(.acquire)) self.block();
        return self.backing.rawAlloc(len, alignment, ra);
    }
    fn resize(raw_ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        return selfOf(raw_ptr).backing.rawResize(memory, alignment, new_len, ra);
    }
    fn remap(raw_ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        return selfOf(raw_ptr).backing.rawRemap(memory, alignment, new_len, ra);
    }
    fn free(raw_ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self = selfOf(raw_ptr);
        if (self.block_free.load(.acquire)) self.block();
        self.backing.rawFree(memory, alignment, ra);
    }
};

const LifetimeCall = struct {
    port: assertions.AssertionPort,
    packet: ?contracts.ViewPacket = null,
    failure: ?anyerror = null,
    fn run(self: *LifetimeCall) void {
        self.packet = lifetimeQuery(self.port) catch |err| {
            self.failure = err;
            return;
        };
    }
};
const LifetimeClose = struct {
    adapter: *port_mod.Adapter,
    done: std.atomic.Value(bool) = .init(false),
    fn run(self: *LifetimeClose) void {
        self.adapter.close();
        self.done.store(true, .release);
    }
};
fn waitAdmissionClosed(adapter: *port_mod.Adapter) void {
    adapter.lifecycle.lockUncancelable(adapter.io);
    defer adapter.lifecycle.unlock(adapter.io);
    while (!adapter.closed) adapter.changed.waitUncancelable(adapter.io, &adapter.lifecycle);
}

test "D05 admitted query cap refuses before dispatch and close joins the query" {
    var runtime: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var allocations: LifetimeAllocator = .{ .backing = std.testing.allocator, .io = io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocations.allocator(), io, tmp.dir, "admission", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    const before = try db.status();
    allocations.armed.store(true, .release);
    defer allocations.unblock.set(io);
    var query: LifetimeCall = .{ .port = port };
    var pending = try io.concurrent(LifetimeCall.run, .{&query});
    var pending_joined = false;
    defer {
        allocations.unblock.set(io);
        if (!pending_joined) pending.await(io);
        if (query.packet) |packet| release(query.port, packet);
    }
    allocations.entered.waitUncancelable(io); // after begin, before scratch allocation.
    try std.testing.expectError(error.LimitExceeded, lifetimeQuery(port));
    const rejected_request: contracts.Request = fixtureRequest(db.store_id, 7, 1, before.sequence, .create);
    const rejected_command: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "later", .body_json = "{\"title\":\"retry\"}" } };
    try std.testing.expectError(error.LimitExceeded, port.submit(port.context, ownerScope(), rejected_request, rejected_command));
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
    // Identical request retry after capacity becomes available must be a first
    // commit, not a fabricated duplicate or changed identity.
    allocations.unblock.set(io);
    pending.await(io);
    pending_joined = true;
    if (query.failure) |err| return err;
    release(port, query.packet.?);
    query.packet = null;
    const accepted = try port.submit(port.context, ownerScope(), rejected_request, rejected_command);
    const retried = try port.submit(port.context, ownerScope(), rejected_request, rejected_command);
    try std.testing.expectEqualDeep(accepted, retried);
    try std.testing.expectEqual(rejected_request.request_id, accepted.request_id);

    // A fresh blocked query proves actual admission-versus-close composition.
    var second_allocations: LifetimeAllocator = .{ .backing = std.testing.allocator, .io = io };
    adapter.allocator = second_allocations.allocator();
    second_allocations.armed.store(true, .release);
    defer second_allocations.unblock.set(io);
    var second_query: LifetimeCall = .{ .port = port };
    var second_pending = try io.concurrent(LifetimeCall.run, .{&second_query});
    var second_joined = false;
    defer {
        second_allocations.unblock.set(io);
        if (!second_joined) second_pending.await(io);
        if (second_query.packet) |packet| release(second_query.port, packet);
    }
    second_allocations.entered.waitUncancelable(io);
    var close: LifetimeClose = .{ .adapter = &adapter };
    var closing = try io.concurrent(LifetimeClose.run, .{&close});
    var closing_joined = false;
    defer {
        second_allocations.unblock.set(io);
        if (!closing_joined) closing.await(io);
    }
    waitAdmissionClosed(&adapter);
    try std.testing.expect(!close.done.load(.acquire));
    try std.testing.expectError(error.PortClosed, lifetimeQuery(port));
    second_allocations.unblock.set(io);
    second_pending.await(io);
    second_joined = true;
    closing.await(io);
    closing_joined = true;
    if (second_query.failure) |err| return err;
    const held = second_query.packet.?;
    try std.testing.expectEqual(@as(usize, 2), held.records.len);
    try std.testing.expect(std.mem.indexOf(u8, held.records[0], "retained") != null or std.mem.indexOf(u8, held.records[1], "retained") != null);
    release(port, held);
    second_query.packet = null;
    try adapter.tryDeinit();
}

const LifetimeCancel = struct {
    future: *std.Io.Future(void),
    io: std.Io,
    started: std.Io.Event = .unset,
    done: std.atomic.Value(bool) = .init(false),
    fn run(self: *LifetimeCancel) void {
        self.started.set(self.io);
        self.future.cancel(self.io);
        self.done.store(true, .release);
    }
};

test "D05 canceled admitted query drains before owner finalization" {
    var runtime: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var allocations: LifetimeAllocator = .{ .backing = std.testing.allocator, .io = io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocations.allocator(), io, tmp.dir, "canceled", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const before = try db.status();
    allocations.armed.store(true, .release);
    defer allocations.unblock.set(io);
    var query: LifetimeCall = .{ .port = assertions.adapter(&adapter) };
    var pending = try io.concurrent(LifetimeCall.run, .{&query});
    var cancellation_owns_pending = false;
    defer {
        allocations.unblock.set(io);
        if (!cancellation_owns_pending) pending.await(io);
        if (query.packet) |packet| release(query.port, packet);
    }
    allocations.entered.waitUncancelable(io);
    var cancellation: LifetimeCancel = .{ .future = &pending, .io = io };
    var canceling = try io.concurrent(LifetimeCancel.run, .{&cancellation});
    cancellation_owns_pending = true;
    var canceling_joined = false;
    defer {
        allocations.unblock.set(io);
        if (!canceling_joined) canceling.await(io);
    }
    cancellation.started.waitUncancelable(io);
    try std.testing.expect(!cancellation.done.load(.acquire));
    var close: LifetimeClose = .{ .adapter = &adapter };
    var closing = try io.concurrent(LifetimeClose.run, .{&close});
    var closing_joined = false;
    defer {
        allocations.unblock.set(io);
        if (!canceling_joined) {
            canceling.await(io);
            canceling_joined = true;
        }
        if (!closing_joined) closing.await(io);
    }
    waitAdmissionClosed(&adapter);
    try std.testing.expect(!close.done.load(.acquire));
    allocations.unblock.set(io);
    canceling.await(io);
    canceling_joined = true;
    closing.await(io);
    closing_joined = true;
    try std.testing.expect(cancellation.done.load(.acquire));
    if (query.packet) |packet| release(assertions.adapter(&adapter), packet);
    query.packet = null;
    try adapter.tryDeinit();
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts);
}

const LifetimeRelease = struct {
    port: assertions.AssertionPort,
    packet: contracts.ViewPacket,
    done: std.atomic.Value(bool) = .init(false),
    fn run(self: *LifetimeRelease) void {
        release(self.port, self.packet);
        self.done.store(true, .release);
    }
};
test "D05 close joins allocation callbacks of an active release" {
    var runtime: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var allocations: LifetimeAllocator = .{ .backing = std.testing.allocator, .io = io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocations.allocator(), io, tmp.dir, "release-drain", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    const packet = try lifetimeQuery(port);
    var release_owns_packet = false;
    defer {
        allocations.unblock.set(io);
        if (!release_owns_packet) release(port, packet);
    }
    allocations.block_free.store(true, .release);
    allocations.armed.store(true, .release);
    defer allocations.unblock.set(io);
    var releasing: LifetimeRelease = .{ .port = port, .packet = packet };
    var release_future = try io.concurrent(LifetimeRelease.run, .{&releasing});
    release_owns_packet = true;
    var release_joined = false;
    defer {
        allocations.unblock.set(io);
        if (!release_joined) release_future.await(io);
    }
    allocations.entered.waitUncancelable(io);
    var close: LifetimeClose = .{ .adapter = &adapter };
    var closing = try io.concurrent(LifetimeClose.run, .{&close});
    var closing_joined = false;
    defer {
        allocations.unblock.set(io);
        if (!closing_joined) closing.await(io);
    }
    waitAdmissionClosed(&adapter);
    try std.testing.expect(!releasing.done.load(.acquire));
    try std.testing.expect(!close.done.load(.acquire));
    allocations.unblock.set(io);
    release_future.await(io);
    release_joined = true;
    closing.await(io);
    closing_joined = true;
    try std.testing.expect(releasing.done.load(.acquire));
    try adapter.tryDeinit();
}

fn lifetimeAllocationFailures(a: std.mem.Allocator, app: *App, get: bool) !void {
    var adapter = try port_mod.Adapter.initWithResultLimits(app, .{ .max_packets = 1 });
    adapter.allocator = a; // All owned packet and scratch allocations injected.
    defer adapter.deinit();
    const before = try app.database.status();
    const port = assertions.adapter(&adapter);
    const packet = port.query(port.context, ownerScope(), .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = if (get) &.{.{ .eq = .{ .field = "id", .value = "held" } }} else &.{},
        .limit = 10,
    }) catch |err| {
        if (err != error.OutOfMemory) {
            const failing: *std.testing.FailingAllocator = @ptrCast(@alignCast(a.ptr));
            std.debug.print("D05 OOM diagnostic: unexpected={s} fail_index={d} alloc_index={d} induced={any}\n", .{ @errorName(err), failing.fail_index, failing.alloc_index, failing.has_induced_failure });
        }
        try std.testing.expectEqual(before.sequence, (try app.database.status()).sequence);
        try std.testing.expectEqual(before.receipts, (try app.database.status()).receipts);
        try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
        try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
        return err;
    };
    var held = true;
    defer if (held) release(assertions.adapter(&adapter), packet);
    try std.testing.expectEqual(@as(usize, 1), adapter.retained_packets);
    release(assertions.adapter(&adapter), packet);
    held = false;
    try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
    try adapter.tryDeinit();
}
test "D05 query ownership rolls back every allocation failure" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "oom-owner", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, lifetimeAllocationFailures, .{ &app, false });
    try std.testing.checkAllAllocationFailures(std.testing.allocator, lifetimeAllocationFailures, .{ &app, true });
}

// Independent preflight oracle: complete encoded size, not raw payload size.
test "D05 oversized complete command refuses before allocation and durable effects" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "input-command", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    const before = try db.status();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var adapter = port_mod.Adapter.init(&app);
    adapter.allocator = failing.allocator();
    defer adapter.deinit();
    const body = try std.testing.allocator.alloc(u8, 65_536);
    defer std.testing.allocator.free(body);
    @memset(body, ' ');
    @memcpy(body[0..2], "{}");
    const port = assertions.adapter(&adapter);
    try std.testing.expectError(error.LimitExceeded, port.submit(port.context, ownerScope(), fixtureRequest(db.store_id, 9, 1, before.sequence, .create), .{ .document = .{ .operation = .create, .collection = "notes", .id = "oversized", .body_json = body } }));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "D05 escaped get ID refuses encoded overflow before allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "input-query", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    const before = try db.status();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var adapter = port_mod.Adapter.init(&app);
    adapter.allocator = failing.allocator();
    defer adapter.deinit();
    const id = try std.testing.allocator.alloc(u8, 11_000);
    defer std.testing.allocator.free(id);
    @memset(id, 1); // JSON escapes each byte as six bytes: \u0001.
    const port = assertions.adapter(&adapter);
    try std.testing.expectError(error.LimitExceeded, port.query(port.context, ownerScope(), .{
        .branch_id = 1,
        .collection = "notes",
        .predicates = &.{.{ .eq = .{ .field = "id", .value = id } }},
        .limit = 10,
    }));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

fn paddedInputBody(app: *App, request: contracts.Request, collection: []const u8, id: []const u8, revision: ?u64, target: usize) ![]u8 {
    const a = std.testing.allocator;
    const c = try std.json.Stringify.valueAlloc(a, collection, .{});
    defer a.free(c);
    const i = try std.json.Stringify.valueAlloc(a, id, .{});
    defer a.free(i);
    const revision_text = if (revision) |r| try std.fmt.allocPrint(a, ",\"expected_revision\":\"{d}\"", .{r}) else try a.dupe(u8, "");
    defer a.free(revision_text);
    const shell_args = try std.fmt.allocPrint(a, "{{\"collection\":{s},\"id\":{s}{s},\"body\":}}", .{ c, i, revision_text });
    defer a.free(shell_args);
    const shell = try envelope(.command, app, request.request_id[0], request.branch_id, request.expected_head, if (request.operation == .replace) "replace" else "create", shell_args);
    defer a.free(shell);
    const content = "{\"title\":\"ž\"}";
    try std.testing.expect(target >= shell.len + content.len);
    const body = try a.alloc(u8, target - shell.len);
    errdefer a.free(body);
    @memset(body, ' ');
    @memcpy(body[0..content.len], content);
    // Independent full-envelope oracle, using test literals rather than adapter constants.
    const args = try std.fmt.allocPrint(a, "{{\"collection\":{s},\"id\":{s}{s},\"body\":{s}}}", .{ c, i, revision_text, body });
    defer a.free(args);
    const actual = try envelope(.command, app, request.request_id[0], request.branch_id, request.expected_head, if (request.operation == .replace) "replace" else "create", args);
    defer a.free(actual);
    try std.testing.expectEqual(target, actual.len);
    return body;
}

test "D05 complete command inclusive boundary accepts 65535 and 65536 and refuses 65537" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "input-boundary", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    for ([_]usize{ 65_535, 65_536, 65_537 }, 0..) |target, index| {
        const before = try db.status();
        const request: contracts.Request = fixtureRequest(db.store_id, @as(u8, @intCast(30 + index)), 1, before.sequence, .create);
        const id = try std.fmt.allocPrint(std.testing.allocator, "boundary-{d}", .{index});
        defer std.testing.allocator.free(id);
        const body = try paddedInputBody(&app, request, "notes", id, null, target);
        defer std.testing.allocator.free(body);
        const command: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = id, .body_json = body } };
        if (target <= 65_536) {
            const receipt = try port.submit(port.context, ownerScope(), request, command);
            try std.testing.expectEqual(request.request_id, receipt.request_id);
            try std.testing.expect((try db.status()).sequence > before.sequence);
        } else {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
            adapter.allocator = failing.allocator();
            try std.testing.expectError(error.LimitExceeded, port.submit(port.context, ownerScope(), request, command));
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
            try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
        }
    }
}

test "D05 input counting includes escaping Unicode optional fields and decimal widths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "input-parity", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    const before = try db.status();
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    for ([_]?u64{ null, 0, std.math.maxInt(u64) }) |head| {
        for ([_]?u64{ null, 0, std.math.maxInt(u64) }) |revision| {
            for ([_]usize{ 65_536, 65_537 }) |target| {
                const operation: contracts.Operation = if (revision == null) .create else .replace;
                const request: contracts.Request = fixtureRequest(db.store_id, 80, std.math.maxInt(u64), head, operation);
                const collection = "notes\"\\\x01ž";
                const id = "id\"\\\nž";
                const body = try paddedInputBody(&app, request, collection, id, revision, target);
                defer std.testing.allocator.free(body);
                var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
                adapter.allocator = failing.allocator();
                const command: contracts.Command = .{ .document = .{ .operation = operation, .collection = collection, .id = id, .expected_revision = revision, .body_json = body } };
                try std.testing.expectError(if (target == 65_536) error.OutOfMemory else error.LimitExceeded, port.submit(port.context, ownerScope(), request, command));
                try std.testing.expectEqual(target == 65_536, failing.has_induced_failure);
            }
        }
    }
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "D05 get and list input count complete query boundary before entropy and allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "query-parity", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    const before = try db.status();
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    const a = std.testing.allocator;
    for ([_]bool{ false, true }) |get| {
        for ([_]usize{ 65_535, 65_536, 65_537 }) |target| {
            const prefix = "collection\"\\\x01ž";
            const id = "id\"\\\nž";
            const encoded_prefix = try std.json.Stringify.valueAlloc(a, prefix, .{});
            defer a.free(encoded_prefix);
            const encoded_id = try std.json.Stringify.valueAlloc(a, id, .{});
            defer a.free(encoded_id);
            const initial_args = if (get) try std.fmt.allocPrint(a, "{{\"collection\":{s},\"id\":{s}}}", .{ encoded_prefix, encoded_id }) else try std.fmt.allocPrint(a, "{{\"collection\":{s},\"limit\":\"65535\"}}", .{encoded_prefix});
            defer a.free(initial_args);
            const initial = try envelope(.query, &app, 1, std.math.maxInt(u64), null, if (get) "get" else "query", initial_args);
            defer a.free(initial);
            const collection = try a.alloc(u8, prefix.len + target - initial.len);
            defer a.free(collection);
            @memset(collection, 'a');
            @memcpy(collection[0..prefix.len], prefix);
            const encoded_collection = try std.json.Stringify.valueAlloc(a, collection, .{});
            defer a.free(encoded_collection);
            const args = if (get) try std.fmt.allocPrint(a, "{{\"collection\":{s},\"id\":{s}}}", .{ encoded_collection, encoded_id }) else try std.fmt.allocPrint(a, "{{\"collection\":{s},\"limit\":\"65535\"}}", .{encoded_collection});
            defer a.free(args);
            const actual = try envelope(.query, &app, 1, std.math.maxInt(u64), null, if (get) "get" else "query", args);
            defer a.free(actual);
            try std.testing.expectEqual(target, actual.len);
            var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
            adapter.allocator = failing.allocator();
            try std.testing.expectError(if (target <= 65_536) error.OutOfMemory else error.LimitExceeded, port.query(port.context, ownerScope(), .{
                .branch_id = std.math.maxInt(u64),
                .collection = collection,
                .predicates = if (get) &.{.{ .eq = .{ .field = "id", .value = id } }} else &.{},
                .limit = std.math.maxInt(u16),
            }));
            try std.testing.expectEqual(target <= 65_536, failing.has_induced_failure);
        }
    }
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "D05 oversized inputs preserve authorization unsupported and revision refusals" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "input-precedence", options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var adapter = port_mod.Adapter.init(&app);
    adapter.allocator = failing.allocator();
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    const body = try std.testing.allocator.alloc(u8, 65_537);
    defer std.testing.allocator.free(body);
    @memset(body, 'x'); // malformed raw body remains opaque at input preflight.
    var request: contracts.Request = fixtureRequest(db.store_id, 1, 1, null, .create);
    var command: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "x", .body_json = body } };
    var scope = ownerScope();
    scope.principal.can_write = false;
    try std.testing.expectError(error.Forbidden, port.submit(port.context, scope, request, command));
    command.document.operation = .upsert;
    request.operation = .upsert;
    try std.testing.expectError(error.Unsupported, port.submit(port.context, ownerScope(), request, command));
    request.operation = .create;
    try std.testing.expectError(error.InvalidBody, port.submit(port.context, ownerScope(), request, command));
    request.operation = .replace;
    command.document.operation = .replace;
    try std.testing.expectError(error.InvalidBody, port.submit(port.context, ownerScope(), request, command));
    command.document.expected_revision = 1;
    try std.testing.expectError(error.LimitExceeded, port.submit(port.context, ownerScope(), request, command));
    try std.testing.expectError(error.Unsupported, port.query(port.context, ownerScope(), .{
        .branch_id = 1,
        .collection = body,
        .predicates = &.{.{ .exists = "title" }},
        .limit = 10,
    }));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
}

test "D05 default eight held projections refuse ninth without allocation or eviction" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-red", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    var held: [8]?contracts.ViewPacket = @splat(null);
    defer for (held) |packet| {
        if (packet) |p| release(port, p);
    };
    for (&held) |*packet| packet.* = try lifetimeQuery(port);
    const before = try db.status();
    // On the old owner, release the unexpected success before reporting only
    // a boolean refusal oracle; never format a freed packet payload.
    const refused = if (lifetimeQuery(port)) |packet| blk: {
        release(port, packet);
        break :blk false;
    } else |err| blk: {
        try std.testing.expectEqual(error.LimitExceeded, err);
        break :blk true;
    };
    try std.testing.expect(refused);
    for (held) |packet| try std.testing.expect(std.mem.indexOf(u8, packet.?.records[0], "retained") != null);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "D05 retained settings require positive downward limits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-settings", options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    const defaults: port_mod.ResultLimits = .{};
    inline for (std.meta.fields(port_mod.ResultLimits)) |field| {
        var limits = defaults;
        @field(limits, field.name) = 0;
        try std.testing.expectError(error.InvalidLimits, port_mod.Adapter.initWithResultLimits(&app, limits));
        @field(limits, field.name) = @field(defaults, field.name) + 1;
        try std.testing.expectError(error.InvalidLimits, port_mod.Adapter.initWithResultLimits(&app, limits));
        @field(limits, field.name) = 1;
        var accepted = try port_mod.Adapter.initWithResultLimits(&app, limits);
        accepted.deinit();
    }
}

test "D05 empty projections consume lower two slots and release survives close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-empty", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    const schema = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema.deinit();
    try ok(schema);
    var adapter = try port_mod.Adapter.initWithResultLimits(&app, .{ .max_packets = 2 });
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    var first: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (first) |p| release(port, p);
    var second: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (second) |p| release(port, p);
    try std.testing.expectEqual(@as(usize, 0), first.?.records.len);
    try std.testing.expectEqual(@as(usize, 0), second.?.records.len);
    try std.testing.expectEqual(@as(usize, 2), adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    adapter.allocator = failing.allocator();
    const third = lifetimeQuery(port);
    adapter.allocator = std.testing.allocator;
    try std.testing.expectError(error.LimitExceeded, third);
    try std.testing.expect(!failing.has_induced_failure);
    const stale = first.?;
    release(port, stale);
    first = null;
    var replacement: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (replacement) |p| release(port, p);
    release(port, stale); // stale empty pointer/length cannot refund a new slot.
    try std.testing.expectEqual(@as(usize, 2), adapter.retained_packets);
    adapter.close();
    try std.testing.expectError(error.ResultsOutstanding, adapter.tryDeinit());
    release(port, second.?);
    second = null;
    release(port, replacement.?);
    replacement = null;
    try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
    try adapter.tryDeinit();
}

test "D05 exact projection and aggregate byte edges preserve existing views" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-bytes", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    const reply = try send(&app, 40, 1, null, "query", "{\"collection\":\"notes\",\"limit\":\"10\"}");
    defer reply.deinit();
    try ok(reply);
    const expected = try std.json.Stringify.valueAlloc(std.testing.allocator, reply.value.object.get("result").?.array.items[0], .{});
    defer std.testing.allocator.free(expected);
    const before = try db.status();
    // Each lower bound refuses exactly one byte below the independently encoded record.
    for ([_]bool{ false, true }) |projection| {
        var limits: port_mod.ResultLimits = .{};
        if (projection) limits.max_projection_bytes = expected.len - 1 else limits.max_owned_record_bytes = expected.len - 1;
        var small = try port_mod.Adapter.initWithResultLimits(&app, limits);
        defer small.deinit();
        try std.testing.expectError(error.LimitExceeded, lifetimeQuery(assertions.adapter(&small)));
        try std.testing.expectEqual(@as(usize, 0), small.retained_packets);
        try std.testing.expectEqual(@as(usize, 0), small.owned_record_bytes);
    }
    var adapter = try port_mod.Adapter.initWithResultLimits(&app, .{ .max_projection_bytes = expected.len, .max_owned_record_bytes = expected.len * 2 });
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    var first: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (first) |p| release(port, p);
    const second: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (second) |p| release(port, p);
    try std.testing.expectEqualStrings(expected, first.?.records[0]);
    try std.testing.expectEqualStrings(expected, second.?.records[0]);
    try std.testing.expectEqual(expected.len * 2, adapter.owned_record_bytes);
    try std.testing.expectError(error.LimitExceeded, lifetimeQuery(port));
    try std.testing.expectEqual(@as(usize, 2), adapter.retained_packets);
    try std.testing.expectEqualStrings(expected, first.?.records[0]);
    release(port, first.?);
    first = null;
    const replacement: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (replacement) |p| release(port, p);
    try std.testing.expectEqual(expected.len * 2, adapter.owned_record_bytes);
    var tiny = try port_mod.Adapter.initWithResultLimits(&app, .{ .max_response_bytes = 1 });
    defer tiny.deinit();
    try std.testing.expectError(error.LimitExceeded, lifetimeQuery(assertions.adapter(&tiny)));
    try std.testing.expectEqual(@as(usize, 0), tiny.retained_packets);
    try std.testing.expectEqualStrings(expected, second.?.records[0]);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "D05 lower row containment refuses before owned copies" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "retained-rows", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    const created = try send(&app, 41, 1, (try db.status()).sequence, "create", "{\"collection\":\"notes\",\"id\":\"second\",\"body\":{\"title\":\"other\"}}");
    defer created.deinit();
    try ok(created);
    var adapter = try port_mod.Adapter.initWithResultLimits(&app, .{ .max_rows = 1 });
    defer adapter.deinit();
    try std.testing.expectError(error.LimitExceeded, lifetimeQuery(assertions.adapter(&adapter)));
    try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
    const port = assertions.adapter(&adapter);
    const single = try port.query(port.context, ownerScope(), .{ .branch_id = 1, .collection = "notes", .predicates = &.{.{ .eq = .{ .field = "id", .value = "held" } }}, .limit = 10 });
    defer release(port, single);
    try std.testing.expectEqual(@as(usize, 1), single.records.len);
}

test "D05 release free barrier keeps slot and bytes charged until actual frees" {
    var runtime: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var allocations: LifetimeAllocator = .{ .backing = std.testing.allocator, .io = io };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocations.allocator(), io, tmp.dir, "retained-release", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = try port_mod.Adapter.initWithResultLimits(&app, .{ .max_packets = 1 });
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    var held: ?contracts.ViewPacket = try lifetimeQuery(port);
    defer if (held) |p| release(port, p);
    const stale = held.?;
    const bytes = stale.records[0].len;
    allocations.block_free.store(true, .release);
    allocations.armed.store(true, .release);
    defer allocations.unblock.set(io);
    var releasing: LifetimeRelease = .{ .port = port, .packet = held.? };
    var future = try io.concurrent(LifetimeRelease.run, .{&releasing});
    held = null; // the release worker exclusively owns this packet now.
    var joined = false;
    defer {
        allocations.unblock.set(io);
        if (!joined) future.await(io);
    }
    allocations.entered.waitUncancelable(io);
    try std.testing.expectEqual(@as(usize, 1), adapter.retained_packets);
    try std.testing.expectEqual(bytes, adapter.owned_record_bytes);
    try std.testing.expectError(error.LimitExceeded, lifetimeQuery(port));
    release(port, stale); // Unlinked release in progress cannot refund twice.
    try std.testing.expectEqual(@as(usize, 1), adapter.retained_packets);
    try std.testing.expectEqual(bytes, adapter.owned_record_bytes);
    allocations.unblock.set(io);
    future.await(io);
    joined = true;
    try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
    held = try lifetimeQuery(port);
    adapter.close();
    try std.testing.expect(std.mem.indexOf(u8, held.?.records[0], "retained") != null);
    release(port, held.?);
    held = null;
    try adapter.tryDeinit();
}

test "D05 detailed busy preserves proof retry delay and exact identity reconciliation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "detailed-busy", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const before = try db.status();
    const request: contracts.Request = fixtureRequest(db.store_id, 91, 1, before.sequence, .create);
    const command: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "busy-retry", .body_json = "{\"title\":\"retry\"}" } };
    app.commit_queue.setLimits(std.testing.io, .{ .bytes = 1 });
    defer app.commit_queue.setLimits(std.testing.io, .{});
    const assertion_port = assertions.adapter(&adapter);
    // Test-only category helper does not expose structured busy metadata;
    // the direct canonical assertions below are its independent oracle.
    try std.testing.expectError(error.InvalidResponse, assertion_port.submit(assertion_port.context, ownerScope(), request, command));
    if (comptime @hasDecl(port_mod.Adapter, "detailedPort")) {
        const port = adapter.detailedPort();
        const result = port.submit(port.context, ownerScope(), request, command);
        try std.testing.expect(result == .refusal);
        const refusal = result.refusal;
        try std.testing.expectEqual(contracts.RefusalCode.busy, refusal.code);
        try std.testing.expect(refusal.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.same_identity, refusal.retry);
        try std.testing.expectEqual(contracts.DispatchPhase.response_received, refusal.phase);
        try std.testing.expectEqual(app.commit_queue.retryAfterMs(std.testing.io), refusal.retry_after_ms.?);
        try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
        try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
        app.commit_queue.setLimits(std.testing.io, .{});
        const first = port.submit(port.context, ownerScope(), request, command);
        try std.testing.expect(first == .receipt);
        const after_first = try db.status();
        try std.testing.expectEqual(before.receipts + 1, after_first.receipts);
        const replay = port.submit(port.context, ownerScope(), request, command);
        try std.testing.expect(replay == .receipt);
        try std.testing.expectEqualDeep(first.receipt, replay.receipt);
        try std.testing.expectEqual(request.request_id, first.receipt.request_id);
        try std.testing.expectEqual(after_first.sequence, (try db.status()).sequence);
        const http = try send(&app, 91, 1, request.expected_head, "create", "{\"collection\":\"notes\",\"id\":\"busy-retry\",\"body\":{\"title\":\"retry\"}}");
        defer http.deinit();
        try ok(http);
        const receipt = http.value.object.get("receipt").?.object;
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(first.receipt.store_id, .lower), receipt.get("store_id").?.string);
        try std.testing.expectEqual(first.receipt.branch_id, try std.fmt.parseInt(u64, receipt.get("branch_id").?.string, 10));
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(first.receipt.request_id, .lower), receipt.get("request_id").?.string);
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(first.receipt.logical_request_hash, .lower), receipt.get("logical_request_hash").?.string);
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(first.receipt.engine_command_hash, .lower), receipt.get("engine_command_hash").?.string);
        try std.testing.expectEqual(first.receipt.committed_head, try std.fmt.parseInt(u64, receipt.get("committed_head").?.string, 10));
        try std.testing.expectEqual(first.receipt.durable_position, try std.fmt.parseInt(u64, receipt.get("durable_position").?.string, 10));
    } else {
        std.debug.print("D05 semantic red: real busy became legacy InvalidResponse; detailed proof/retry capability is absent\\n", .{});
        try std.testing.expect(false);
    }
}

test "D05 detailed wiring explicit query identity local refusals and retained ownership" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "detailed-query", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var owner = rural.service_wiring.ApplicationServicePort.init(&app);
    owner.adapter = try port_mod.Adapter.initWithResultLimits(&app, .{ .max_packets = 1 });
    defer owner.deinit();
    const port = try rural.service_wiring.detailedApplicationServicePort(&owner);
    try std.testing.expectEqual(@as(u32, 2), port.version);
    const id: contracts.RequestId = .{95} ** 16;
    const plan: contracts.QueryPlan = .{ .branch_id = 1, .collection = "notes", .predicates = &.{}, .limit = 10 };
    const first = port.query(port.context, ownerScope(), id, plan);
    try std.testing.expect(first == .view);
    var held = true;
    defer if (held) port.release(port.context, first.view);
    const full = port.query(port.context, ownerScope(), id, plan);
    try std.testing.expect(full == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.limit_exceeded, full.refusal.code);
    try std.testing.expect(full.refusal.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.before_dispatch, full.refusal.phase);
    try std.testing.expectEqual(contracts.RetryPolicy.same_identity, full.refusal.retry);
    var scope = ownerScope();
    scope.principal.can_write = false;
    const forbidden = port.query(port.context, scope, id, plan);
    try std.testing.expect(forbidden == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.forbidden, forbidden.refusal.code);
    try std.testing.expect(forbidden.refusal.rejection_proven);
    const unsupported = port.query(port.context, ownerScope(), id, .{ .branch_id = 1, .collection = "notes", .predicates = &.{.{ .exists = "title" }}, .limit = 10 });
    try std.testing.expect(unsupported == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.unsupported_operation, unsupported.refusal.code);
    try std.testing.expect(unsupported.refusal.rejection_proven);
    owner.close();
    try std.testing.expectError(error.ResultsOutstanding, owner.tryDeinit());
    try std.testing.expect(std.mem.indexOf(u8, first.view.records[0], "retained") != null);
    const closed = port.query(port.context, ownerScope(), id, plan);
    try std.testing.expect(closed == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.port_closed, closed.refusal.code);
    try std.testing.expect(closed.refusal.rejection_proven);
    port.release(port.context, first.view);
    held = false;
    try owner.tryDeinit();
}

test "D05 detailed idempotency document head conflict and post-forward engine constraint stay distinct" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "detailed-distinct", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const port = adapter.detailedPort();
    var request: contracts.Request = fixtureRequest(db.store_id, 96, 1, (try db.status()).sequence, .create);
    var command: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "distinct", .body_json = "{\"title\":\"first\"}" } };
    const first = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(first == .receipt);
    const before = try db.status();
    request.engine_command_hash = .{9} ** 32;
    const constrained = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(constrained == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.invalid_response, constrained.refusal.code);
    try std.testing.expect(!constrained.refusal.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, constrained.refusal.phase);
    try std.testing.expectEqual(contracts.RetryPolicy.unknown, constrained.refusal.retry);
    const assertion_port = assertions.adapter(&adapter);
    try std.testing.expectError(error.InvalidResponse, assertion_port.submit(assertion_port.context, ownerScope(), request, command));
    request.engine_command_hash = null;
    try std.testing.expectEqualDeep(first.receipt, try assertion_port.submit(assertion_port.context, ownerScope(), request, command));
    command.document.body_json = "{\"title\":\"changed\"}";
    const conflict = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(conflict == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.idempotency_conflict, conflict.refusal.code);
    try std.testing.expectError(error.Conflict, assertion_port.submit(assertion_port.context, ownerScope(), request, command));
    request.request_id = .{97} ** 16;
    command.document.id = "head-conflict-new";
    const head_conflict = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(head_conflict == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.conflict, head_conflict.refusal.code);
    const direct = try send(&app, 97, 1, request.expected_head, "create", "{\"collection\":\"notes\",\"id\":\"head-conflict-new\",\"body\":{\"title\":\"changed\"}}");
    defer direct.deinit();
    try std.testing.expect(!direct.value.object.get("ok").?.bool);
    const direct_error = direct.value.object.get("error").?.object;
    try std.testing.expectEqualStrings(@tagName(head_conflict.refusal.code), direct_error.get("code").?.string);
    try std.testing.expectEqual(direct_error.get("rejection_proven").?.bool, head_conflict.refusal.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.response_received, head_conflict.refusal.phase);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

const PostCommitAllocator = struct {
    backing: std.mem.Allocator,
    armed: std.atomic.Value(bool) = .init(false),
    denied: std.atomic.Value(usize) = .init(0),
    fn allocator(self: *PostCommitAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn selfOf(raw_ptr: *anyopaque) *PostCommitAllocator {
        return @ptrCast(@alignCast(raw_ptr));
    }
    fn deny(self: *PostCommitAllocator) bool {
        if (!self.armed.load(.acquire)) return false;
        _ = self.denied.fetchAdd(1, .monotonic);
        return true;
    }
    fn alloc(raw_ptr: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self = selfOf(raw_ptr);
        if (self.deny()) return null;
        return self.backing.rawAlloc(len, alignment, ra);
    }
    fn resize(raw_ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self = selfOf(raw_ptr);
        if (new_len > memory.len and self.deny()) return false;
        return self.backing.rawResize(memory, alignment, new_len, ra);
    }
    fn remap(raw_ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self = selfOf(raw_ptr);
        if (new_len > memory.len and self.deny()) return null;
        return self.backing.rawRemap(memory, alignment, new_len, ra);
    }
    fn free(raw_ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        selfOf(raw_ptr).backing.rawFree(memory, alignment, ra);
    }
};
const PostCommitSync = struct {
    target: std.Io.File.Handle,
    allocations: *PostCommitAllocator,
    var active: ?*PostCommitSync = null;
    fn callback(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle == self.target) self.allocations.armed.store(true, .release);
    }
};

test "D05 real postcommit allocation failure remains unknown and same identity replays original durable receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = PostCommitSync.callback;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "detailed-postcommit", options);
    var db_open = true;
    defer if (db_open) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try seedLifetime(&app);
    var allocations: PostCommitAllocator = .{ .backing = std.testing.allocator };
    var adapter = port_mod.Adapter.init(&app);
    adapter.allocator = allocations.allocator();
    defer adapter.deinit();
    var sync: PostCommitSync = .{ .target = db.backend.wal.journal.file.handle, .allocations = &allocations };
    PostCommitSync.active = &sync;
    defer PostCommitSync.active = null;
    const before = try db.status();
    const request: contracts.Request = fixtureRequest(db.store_id, 92, 1, before.sequence, .create);
    const command: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "postcommit", .body_json = "{\"title\":\"durable\"}" } };
    var port = adapter.detailedPort();
    const unknown = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(unknown == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.out_of_memory, unknown.refusal.code);
    try std.testing.expect(!unknown.refusal.rejection_proven);
    try std.testing.expectEqual(contracts.RetryPolicy.unknown, unknown.refusal.retry);
    try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, unknown.refusal.phase);
    try std.testing.expect(allocations.denied.load(.acquire) > 0);
    allocations.armed.store(false, .release);
    PostCommitSync.active = null;
    const committed = try db.status();
    try std.testing.expectEqual(before.receipts + 1, committed.receipts);
    try std.testing.expect(committed.sequence > before.sequence);
    const expected = (try durableProductReceipt(&db, request)).?;
    const reconciled = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(reconciled == .receipt);
    try std.testing.expectEqualDeep(expected, reconciled.receipt);
    try std.testing.expectEqual(committed.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(committed.receipts, (try db.status()).receipts);
    const advanced = try send(&app, 94, 1, committed.sequence, "create", "{\"collection\":\"notes\",\"id\":\"later\",\"body\":{\"title\":\"later\"}}");
    defer advanced.deinit();
    try ok(advanced);
    const before_replay = try db.status();
    const old_head_replay = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(old_head_replay == .receipt);
    try std.testing.expectEqualDeep(expected, old_head_replay.receipt);
    adapter.deinit();
    db.close();
    db_open = false;
    db = try Database.open(std.testing.allocator, io, tmp.dir, "detailed-postcommit", options);
    db_open = true;
    adapter = port_mod.Adapter.init(&app);
    port = adapter.detailedPort();
    const after_reopen = port.submit(port.context, ownerScope(), request, command);
    try std.testing.expect(after_reopen == .receipt);
    try std.testing.expectEqualDeep(expected, after_reopen.receipt);
    try std.testing.expectEqual(before_replay.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before_replay.receipts, (try db.status()).receipts);
}

const numeric_body_golden = "{\"signed\":-9223372036854775808,\"payload\":{\"large\":18446744073709551615,\"fraction\":0.123456789012345678901234567890,\"lexical\":1.2300e+4}}";
const numeric_schema = "{\"collection\":\"numbers\",\"schema\":{\"format\":\"3\",\"id\":\"numeric\",\"version\":\"1\",\"fields\":[{\"name\":\"signed\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"payload\",\"primitive\":\"object\",\"required\":true}]}}";

fn expectNumericTokens(record_bytes: []const u8) !void {
    // This decoder preserves lexical tokens; the existing raw() helper would
    // repeat the adapter defect and cannot be the oracle for opaque numbers.
    const parsed = try std.json.parseFromSlice(Value, std.testing.allocator, record_bytes, .{ .parse_numbers = false, .duplicate_field_behavior = .@"error" });
    defer parsed.deinit();
    const body = parsed.value.object.get("body").?.object;
    const signed = body.get("signed").?;
    try std.testing.expect(signed == .number_string);
    try std.testing.expectEqualStrings("-9223372036854775808", signed.number_string);
    const payload = body.get("payload").?.object;
    const fields = [_][]const u8{ "large", "fraction", "lexical" };
    const goldens = [_][]const u8{ "18446744073709551615", "0.123456789012345678901234567890", "1.2300e+4" };
    for (fields, goldens) |name, golden| {
        const value = payload.get(name).?;
        try std.testing.expect(value == .number_string);
        try std.testing.expectEqualStrings(golden, value.number_string);
    }
    try std.testing.expect(std.mem.indexOf(u8, record_bytes, numeric_body_golden) != null);
}

fn numericApplicationRecord(app: *App, get: bool) ![]u8 {
    const a = std.testing.allocator;
    const bytes = try envelope(.query, app, 123, 1, null, if (get) "get" else "query", if (get) "{\"collection\":\"numbers\",\"id\":\"golden\"}" else "{\"collection\":\"numbers\",\"limit\":\"10\"}");
    defer a.free(bytes);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const reply = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = bytes,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .query,
        .principal_id = "owner",
        .can_write = true,
    });
    // Prove the actual Application response contains the independent literal
    // before decoding anything. No numeric value is reconstructed by the test.
    try std.testing.expect(std.mem.indexOf(u8, reply.body, numeric_body_golden) != null);
    const parsed = try std.json.parseFromSlice(Value, a, reply.body, .{ .parse_numbers = false, .duplicate_field_behavior = .@"error" });
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("ok").?.bool);
    const result = parsed.value.object.get("result").?;
    const record = if (get) result else result.array.items[0];
    const expected = try std.json.Stringify.valueAlloc(a, record, .{});
    errdefer a.free(expected);
    try expectNumericTokens(expected);
    return expected;
}

fn numericOwnedViewCase(get: bool, detailed: bool) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "numeric-owned", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    const schema = try send(&app, 119, 1, 0, "define_schema", numeric_schema);
    defer schema.deinit();
    try ok(schema);
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const assertion_port = assertions.adapter(&adapter);
    _ = try assertion_port.submit(assertion_port.context, ownerScope(), fixtureRequest(db.store_id, 120, 1, (try db.status()).sequence, .create), .{ .document = .{ .operation = .create, .collection = "numbers", .id = "golden", .body_json = numeric_body_golden } });
    const before = try db.status();
    const expected = try numericApplicationRecord(&app, get);
    defer std.testing.allocator.free(expected);
    const plan: contracts.QueryPlan = .{ .branch_id = 1, .collection = "numbers", .predicates = if (get) &.{.{ .eq = .{ .field = "id", .value = "golden" } }} else &.{}, .limit = 10 };
    const view = if (detailed) blk: {
        const port = adapter.detailedPort();
        const outcome = port.query(port.context, ownerScope(), .{121} ** 16, plan);
        try std.testing.expect(outcome == .view);
        break :blk outcome.view;
    } else try assertion_port.query(assertion_port.context, ownerScope(), plan);
    var held = true;
    defer if (held) assertion_port.release(assertion_port.context, view);
    try std.testing.expectEqual(@as(usize, 1), view.records.len);
    try std.testing.expectEqual(@as(usize, 1), adapter.retained_packets);
    try std.testing.expectEqual(view.records[0].len, adapter.owned_record_bytes);
    try expectNumericTokens(view.records[0]);
    try std.testing.expectEqualStrings(expected, view.records[0]);
    try std.testing.expectEqual(expected.len, adapter.owned_record_bytes);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
    assertion_port.release(assertion_port.context, view);
    held = false;
    try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
}

test "D05 assertion fixture get preserves signed and opaque numeric literal tokens" {
    try numericOwnedViewCase(true, false);
}
test "D05 assertion fixture list preserves signed and opaque numeric literal tokens" {
    try numericOwnedViewCase(false, false);
}
test "D05 canonical get preserves signed and opaque numeric literal tokens" {
    try numericOwnedViewCase(true, true);
}
test "D05 canonical list preserves signed and opaque numeric literal tokens" {
    try numericOwnedViewCase(false, true);
}

// Semantic regressions: valid edits must reach Application.
fn revisionEditRegression(operation: contracts.Operation) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const schema = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema.deinit();
    const created = try send(&app, 2, 1, try headOf(schema), "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"before\"}}");
    defer created.deinit();
    const receipt = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, ownerScope(), fixtureRequest(db.store_id, 3, 1, try headOf(created), operation), .{ .document = .{ .operation = operation, .collection = "notes", .id = "n1",
        .expected_revision = 1, .body_json = if (operation == .merge_patch) "{\"set\":{\"title\":\"after\"}}" else null,
    } });
    try std.testing.expect(receipt.committed_head > try headOf(created));
}
test "D05 revision checked patch produces receipt" { try revisionEditRegression(.merge_patch); }
test "D05 revision checked delete produces receipt" { try revisionEditRegression(.delete); }

const BranchInput = struct { request: contracts.Request, command: contracts.Command };
fn branchInput(app: *App, operation: contracts.Operation) !BranchInput {
    const main_head = (try app.database.branchInfo(1, (try app.database.status()).context)).head;
    if (operation == .drop) {
        const forked = try send(app, 10, 1, main_head, "fork", "{\"target_branch_id\":\"3\"}");
        defer forked.deinit();
        const head = try headOf(forked);
        return .{ .request = fixtureRequest(app.database.store_id, 11, 3, head, .drop), .command = .{ .drop = .{ .branch_id = 3, .expected_head = head } } };
    }
    return .{ .request = fixtureRequest(app.database.store_id, 11, 1, main_head, .fork), .command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = main_head } } };
}
fn durableProductReceipt(db: *Database, request: contracts.Request) !?contracts.Receipt {
    const status = try db.status();
    const durable = (try db.receipt(request.store_id, request.receipt_epoch, request.request_id, status.context)) orelse return null;
    return .{ .store_id = status.store_id, .receipt_epoch = durable.receipt_epoch, .branch_id = durable.branch_id, .request_id = durable.request_id, .logical_request_hash = durable.logical_request_hash.?, .engine_command_hash = durable.request_hash, .committed_head = durable.head, .durable_position = durable.sequence };
}

test "A4 fork drop finite allocation sweep preserves proof and original identity" {
    for ([_]contracts.Operation{ .fork, .drop }) |operation| {
        var covered_success = false;
        for (0..64) |fail_index| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
            defer db.close();
            try rural.service_profile.bootstrap(&db);
            var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
            const input = try branchInput(&app, operation);
            const before = try db.status();
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
            var adapter = port_mod.Adapter.init(&app);
            adapter.allocator = failing.allocator();
            defer adapter.deinit();
            const port = adapter.detailedPort();
            const outcome = port.submit(port.context, ownerScope(), input.request, input.command);
            adapter.allocator = std.testing.allocator;
            const after = try db.status();
            const durable = try durableProductReceipt(&db, input.request);
            if (outcome == .refusal and outcome.refusal.rejection_proven) {
                try std.testing.expectEqual(before.sequence, after.sequence);
                try std.testing.expectEqual(before.receipts, after.receipts);
                try std.testing.expect(durable == null);
            }
            const reconciled = port.submit(port.context, ownerScope(), input.request, input.command);
            try std.testing.expect(reconciled == .receipt);
            try std.testing.expectEqual(@as(u64, 3), reconciled.receipt.branch_id);
            if (durable) |original| {
                try std.testing.expectEqualDeep(original, reconciled.receipt);
                try std.testing.expectEqual(after.sequence, (try db.status()).sequence);
                try std.testing.expectEqual(after.receipts, (try db.status()).receipts);
            }
            const replay = port.submit(port.context, ownerScope(), input.request, input.command);
            try std.testing.expectEqualDeep(reconciled.receipt, replay.receipt);
            if (outcome == .receipt) try std.testing.expectEqualDeep(outcome.receipt, reconciled.receipt);
            if (!failing.has_induced_failure) {
                try std.testing.expect(outcome == .receipt);
                try std.testing.expect(fail_index > 0);
                covered_success = true;
                break;
            }
        }
        try std.testing.expect(covered_success); // finite ceiling cannot silently truncate coverage.
    }
}

test "A4 fork drop postcommit decoder OOM remains unknown and reconciles" {
    for ([_]contracts.Operation{ .fork, .drop }) |operation| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var vtable = std.testing.io.vtable.*;
        vtable.fileSync = PostCommitSync.callback;
        const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
        var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
        const input = try branchInput(&app, operation);
        var allocations: PostCommitAllocator = .{ .backing = std.testing.allocator };
        var adapter = port_mod.Adapter.init(&app);
        adapter.allocator = allocations.allocator();
        defer adapter.deinit();
        var sync: PostCommitSync = .{ .target = db.backend.wal.journal.file.handle, .allocations = &allocations };
        PostCommitSync.active = &sync;
        defer PostCommitSync.active = null;
        const before = try db.status();
        const port = adapter.detailedPort();
        const outcome = port.submit(port.context, ownerScope(), input.request, input.command);
        try std.testing.expect(outcome == .refusal);
        try std.testing.expectEqual(contracts.RefusalCode.out_of_memory, outcome.refusal.code);
        try std.testing.expect(!outcome.refusal.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.unknown, outcome.refusal.retry);
        try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, outcome.refusal.phase);
        allocations.armed.store(false, .release);
        PostCommitSync.active = null;
        const after = try db.status();
        try std.testing.expectEqual(before.receipts + 1, after.receipts);
        const expected = (try durableProductReceipt(&db, input.request)).?;
        const reconciled = port.submit(port.context, ownerScope(), input.request, input.command);
        try std.testing.expectEqualDeep(expected, reconciled.receipt);
        try std.testing.expectEqual(after.sequence, (try db.status()).sequence);
        try std.testing.expectEqual(after.receipts, (try db.status()).receipts);
    }
}

const BranchLifetimeCall = struct {
    port: contracts.DetailedServicePort,
    input: BranchInput,
    outcome: ?contracts.SubmitOutcome = null,
    fn run(self: *BranchLifetimeCall) void {
        self.outcome = self.port.submit(self.port.context, ownerScope(), self.input.request, self.input.command);
    }
};
test "A4 close drains admitted fork drop via barriers and retains held views" {
    for ([_]contracts.Operation{ .fork, .drop }) |operation| {
        var runtime: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
        defer runtime.deinit();
        const io = runtime.io();
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
        try seedLifetime(&app);
        const input = try branchInput(&app, operation);
        var adapter = port_mod.Adapter.init(&app);
        defer adapter.deinit();
        const held = try lifetimeQuery(assertions.adapter(&adapter));
        var held_live = true;
        defer if (held_live) assertions.adapter(&adapter).release(assertions.adapter(&adapter).context, held);
        const literal = try std.testing.allocator.dupe(u8, held.records[0]);
        defer std.testing.allocator.free(literal);
        var allocations: LifetimeAllocator = .{ .backing = std.testing.allocator, .io = io };
        adapter.allocator = allocations.allocator();
        allocations.armed.store(true, .release);
        defer allocations.unblock.set(io);
        var call: BranchLifetimeCall = .{ .port = adapter.detailedPort(), .input = input };
        var pending = try io.concurrent(BranchLifetimeCall.run, .{&call});
        var joined = false;
        defer { allocations.unblock.set(io); if (!joined) pending.await(io); }
        allocations.entered.waitUncancelable(io);
        var close: LifetimeClose = .{ .adapter = &adapter };
        var closing = try io.concurrent(LifetimeClose.run, .{&close});
        var close_joined = false;
        defer { allocations.unblock.set(io); if (!close_joined) closing.await(io); }
        waitAdmissionClosed(&adapter);
        try std.testing.expect(!close.done.load(.acquire));
        const refused = adapter.detailedPort().submit(adapter.detailedPort().context, ownerScope(), input.request, input.command);
        try std.testing.expectEqual(contracts.RefusalCode.port_closed, refused.refusal.code);
        try std.testing.expect(refused.refusal.rejection_proven);
        allocations.unblock.set(io);
        pending.await(io); joined = true;
        closing.await(io); close_joined = true;
        try std.testing.expect(call.outcome.? == .receipt);
        try std.testing.expectEqualStrings(literal, held.records[0]);
        try std.testing.expectError(error.ResultsOutstanding, adapter.tryDeinit());
        assertions.adapter(&adapter).release(assertions.adapter(&adapter).context, held); held_live = false;
        try adapter.tryDeinit();
    }
}

test "A4 unsupported combinations still refuse before allocation or effects" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var adapter = port_mod.Adapter.init(&app);
    adapter.allocator = failing.allocator();
    defer adapter.deinit();
    const before = try db.status();
    for ([_]contracts.Operation{ .upsert, .batch, .intake, .query }) |operation| {
        const outcome = adapter.detailedPort().submit(adapter.detailedPort().context, ownerScope(), fixtureRequest(db.store_id, 11, 1, 0, operation), .{ .document = .{ .operation = operation, .collection = "notes", .id = "n1", .body_json = "{}" } });
        try std.testing.expectEqual(contracts.RefusalCode.unsupported_operation, outcome.refusal.code);
        try std.testing.expect(outcome.refusal.rejection_proven);
    }
    const intake = adapter.detailedPort().submit(adapter.detailedPort().context, ownerScope(), fixtureRequest(db.store_id, 12, 1, 0, .intake), .{ .intake = .{ .source_id = "source", .event_count = 1 } });
    try std.testing.expectEqual(contracts.RefusalCode.unsupported_operation, intake.refusal.code);
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "D05 patch preserves fraction exponent and large numeric tokens" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const schema = try send(&app, 119, 1, 0, "define_schema", numeric_schema);
    defer schema.deinit();
    try ok(schema);
    const created = try send(&app, 120, 1, try headOf(schema), "create", "{\"collection\":\"numbers\",\"id\":\"golden\",\"body\":{\"signed\":0,\"payload\":{}}}");
    defer created.deinit();
    try ok(created);
    const patch = try std.fmt.allocPrint(std.testing.allocator, "{{\"s\\u0065t\":{s},\"unset\":[]}}", .{numeric_body_golden});
    defer std.testing.allocator.free(patch);
    _ = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, ownerScope(), editRequest(db.store_id, 121, try headOf(created), .merge_patch), .{ .document = .{ .operation = .merge_patch, .collection = "numbers", .id = "golden", .expected_revision = 1, .body_json = patch } });
    const view = try assertions.adapter(&adapter).query(assertions.adapter(&adapter).context, ownerScope(), .{ .branch_id = 1, .collection = "numbers", .predicates = &.{}, .limit = 10 });
    defer assertions.adapter(&adapter).release(assertions.adapter(&adapter).context, view);
    try expectNumericTokens(view.records[0]);
}

test "D05 patch delete postcommit allocation failures reconcile original identity" {
    for ([_]contracts.Operation{ .merge_patch, .delete }) |operation| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var vtable = std.testing.io.vtable.*;
        vtable.fileSync = PostCommitSync.callback;
        const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
        var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
        const schema = try send(&app, 1, 1, 0, "define_schema", note_schema);
        defer schema.deinit();
        const created = try send(&app, 2, 1, try headOf(schema), "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"before\"}}");
        defer created.deinit();
        var allocations: PostCommitAllocator = .{ .backing = std.testing.allocator };
        var adapter = port_mod.Adapter.init(&app);
        adapter.allocator = allocations.allocator();
        defer adapter.deinit();
        var sync: PostCommitSync = .{ .target = db.backend.wal.journal.file.handle, .allocations = &allocations };
        PostCommitSync.active = &sync;
        defer PostCommitSync.active = null;
        const before = try db.status();
        const request = editRequest(db.store_id, 3, before.sequence, operation);
        const command = editCommand(operation, 1, if (operation == .merge_patch) "{\"set\":{\"title\":\"after\"}}" else null);
        const port = adapter.detailedPort();
        const unknown = port.submit(port.context, ownerScope(), request, command);
        try std.testing.expect(unknown == .refusal);
        try std.testing.expectEqual(contracts.RefusalCode.out_of_memory, unknown.refusal.code);
        try std.testing.expect(!unknown.refusal.rejection_proven);
        try std.testing.expectEqual(contracts.RetryPolicy.unknown, unknown.refusal.retry);
        try std.testing.expectEqual(contracts.DispatchPhase.forwarded_unknown, unknown.refusal.phase);
        allocations.armed.store(false, .release);
        PostCommitSync.active = null;
        const committed = try db.status();
        try std.testing.expectEqual(before.receipts + 1, committed.receipts);
        const expected = (try durableProductReceipt(&db, request)).?;
        const reconciled = port.submit(port.context, ownerScope(), request, command);
        try std.testing.expect(reconciled == .receipt);
        try expectSameReceipt(expected, reconciled.receipt);
        try std.testing.expectEqual(committed.sequence, (try db.status()).sequence);
        try std.testing.expectEqual(committed.receipts, (try db.status()).receipts);
    }
}

test "D05 patch exact complete envelope cap and predispatch allocation failure" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const schema = try send(&app, 1, 1, 0, "define_schema", note_schema);
    defer schema.deinit();
    const created = try send(&app, 2, 1, try headOf(schema), "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"before\"}}");
    defer created.deinit();
    for ([_]usize{ 65_535, 65_536, 65_537 }) |target| {
        const before = try db.status();
        const request = editRequest(db.store_id, @intCast(target - 65_500), before.sequence, .merge_patch);
        const revision: u64 = target - 65_534;
        const empty_args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"{d}\",}}", .{revision});
        defer a.free(empty_args);
        const shell = try envelope(.command, &app, request.request_id[0], 1, request.expected_head, "merge_patch", empty_args);
        defer a.free(shell);
        const body = try a.alloc(u8, target - shell.len + 2);
        defer a.free(body);
        @memset(body, ' ');
        body[0] = '{';
        const content = "\"set\":{\"title\":\"ž\"},\"unset\":[]";
        @memcpy(body[1..][0..content.len], content);
        body[body.len - 1] = '}';
        const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"{d}\",{s}}}", .{ revision, body[1 .. body.len - 1] });
        defer a.free(args);
        const wire_bytes = try envelope(.command, &app, request.request_id[0], 1, request.expected_head, "merge_patch", args);
        defer a.free(wire_bytes);
        try std.testing.expectEqual(target, wire_bytes.len);
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
        if (target > 65_536) {
            adapter.allocator = failing.allocator();
            const outcome = adapter.detailedPort().submit(adapter.detailedPort().context, ownerScope(), request, editCommand(.merge_patch, revision, body));
            try std.testing.expectEqual(contracts.RefusalCode.limit_exceeded, outcome.refusal.code);
            try std.testing.expect(outcome.refusal.rejection_proven);
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
            adapter.allocator = a;
            try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
        } else {
            _ = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, ownerScope(), request, editCommand(.merge_patch, revision, body));
        }
    }
    const before = try db.status();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    adapter.allocator = failing.allocator();
    const oom = adapter.detailedPort().submit(adapter.detailedPort().context, ownerScope(), editRequest(db.store_id, 70, before.sequence, .merge_patch), editCommand(.merge_patch, 3, "{\"set\":{}}"));
    adapter.allocator = a;
    try std.testing.expectEqual(contracts.RefusalCode.out_of_memory, oom.refusal.code);
    try std.testing.expect(oom.refusal.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.before_dispatch, oom.refusal.phase);
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

fn editRequest(store_id: [16]u8, id: u8, head: ?u64, operation: contracts.Operation) contracts.Request {
    return fixtureRequest(store_id, id, 1, head, operation);
}

fn editCommand(operation: contracts.Operation, revision: ?u64, body: ?[]const u8) contracts.Command {
    return .{ .document = .{ .operation = operation, .collection = "notes", .id = "n1", .expected_revision = revision, .body_json = body } };
}

fn expectSameReceipt(left: contracts.Receipt, right: contracts.Receipt) !void {
    try std.testing.expectEqualDeep(left, right);
}

test "D05 edits validate wrapper locally and retain no effect" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = port_mod.Adapter.init(&app);
    defer adapter.deinit();
    const before = try db.status();
    const port = adapter.detailedPort();
    const bodies = [_]?[]const u8{ null, "{}", "[]", "{\"set\":null}", "{\"set\":[]}", "{\"set\":{},\"body\":{}}", "{\"set\":{},\"unset\":null}", "{\"set\":{},\"unset\":[1]}", "{\"set\":{},\"set\":{}}", "{\"set\":{},\"s\\u0065t\":{}}", "{\"set\":{\"title\":1,\"title\":2}}", "{\"set\":{}} trailing" };
    for (bodies) |body| {
        const outcome = port.submit(port.context, ownerScope(), editRequest(db.store_id, 3, before.sequence, .merge_patch), editCommand(.merge_patch, 1, body));
        try std.testing.expect(outcome == .refusal);
        try std.testing.expectEqual(contracts.RefusalCode.invalid_request, outcome.refusal.code);
        try std.testing.expect(outcome.refusal.rejection_proven);
        try std.testing.expectEqual(contracts.DispatchPhase.before_dispatch, outcome.refusal.phase);
    }
    for ([_]contracts.Operation{ .merge_patch, .delete }) |op| {
        const missing = port.submit(port.context, ownerScope(), editRequest(db.store_id, 4, before.sequence, op), editCommand(op, null, if (op == .merge_patch) "{\"set\":{}}" else null));
        try std.testing.expectEqual(contracts.RefusalCode.invalid_request, missing.refusal.code);
    }
    const irrelevant = port.submit(port.context, ownerScope(), editRequest(db.store_id, 5, before.sequence, .delete), editCommand(.delete, 1, "{}"));
    try std.testing.expectEqual(contracts.RefusalCode.invalid_request, irrelevant.refusal.code);
    const mismatch = port.submit(port.context, ownerScope(), editRequest(db.store_id, 6, before.sequence, .delete), editCommand(.merge_patch, 1, "{\"set\":{}}"));
    try std.testing.expectEqual(contracts.RefusalCode.invalid_request, mismatch.refusal.code);
    var too_many: std.array_list.Managed(u8) = .init(std.testing.allocator);
    defer too_many.deinit();
    try too_many.appendSlice("{\"set\":{},\"unset\":[");
    for (0..257) |i| try too_many.appendSlice(if (i == 0) "\"x\"" else ",\"x\"");
    try too_many.appendSlice("]}");
    const excessive = port.submit(port.context, ownerScope(), editRequest(db.store_id, 7, before.sequence, .merge_patch), editCommand(.merge_patch, 1, too_many.items));
    try std.testing.expectEqual(contracts.RefusalCode.invalid_request, excessive.refusal.code);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

const edit_schema =
    \\{"collection":"notes","schema":{"format":"3","id":"note","version":"1","fields":[
    \\{"name":"title","primitive":"string","required":true,"max_len":"200"},
    \\{"name":"keep","primitive":"string","required":false,"max_len":"200"},
    \\{"name":"optional","primitive":"string","required":false,"nullable":true,"max_len":"200"},
    \\{"name":"null_value","primitive":"string","required":false,"nullable":true},
    \\{"name":"number","primitive":"integer","required":false}
    \\]}}
;

fn receiptMatchesWire(receipt: contracts.Receipt, object: std.json.ObjectMap) !void {
    try std.testing.expectEqual(receipt.receipt_epoch, try std.fmt.parseInt(u64, object.get("receipt_epoch").?.string, 10));
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.store_id, .lower), object.get("store_id").?.string);
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.request_id, .lower), object.get("request_id").?.string);
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.logical_request_hash, .lower), object.get("logical_request_hash").?.string);
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.engine_command_hash, .lower), object.get("engine_command_hash").?.string);
    try std.testing.expectEqual(receipt.branch_id, try std.fmt.parseInt(u64, object.get("branch_id").?.string, 10));
    try std.testing.expectEqual(receipt.committed_head, try std.fmt.parseInt(u64, object.get("committed_head").?.string, 10));
    try std.testing.expectEqual(receipt.durable_position, try std.fmt.parseInt(u64, object.get("durable_position").?.string, 10));
}

fn checkEditedState(app: *App) !void {
    var adapter = port_mod.Adapter.init(app);
    defer adapter.deinit();
    const port = assertions.adapter(&adapter);
    const view = try port.query(port.context, ownerScope(), .{
        .branch_id = 1, .collection = "notes", .predicates = &.{.{ .eq = .{ .field = "id", .value = "survivor" } }}, .limit = 1,
    });
    defer port.release(port.context, view);
    try std.testing.expectEqual(@as(usize, 1), view.records.len);
    const survivor = try std.json.parseFromSlice(Value, std.testing.allocator, view.records[0], .{ .parse_numbers = false });
    defer survivor.deinit();
    try restore_checks.expectText("survivor", survivor.value.object.get("id").?.string);
    try restore_checks.expectText("2", survivor.value.object.get("revision").?.string);
    const body = survivor.value.object.get("body").?.object;
    const number = body.get("number").?;
    try std.testing.expect(number == .number_string);
    try restore_checks.expectText("9007199254740993", number.number_string);
    try restore_checks.expectText("after", body.get("title").?.string);
    try restore_checks.expectText("unseen", body.get("keep").?.string);
    try std.testing.expect(!body.contains("optional"));
    try std.testing.expect(body.get("null_value").? == .null);
    const gone = try send(app, 92, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer gone.deinit();
    try ok(gone);
    try std.testing.expect(gone.value.object.get("result").? == .null);
    var snapshot = try app.database.snapshot(1, (try app.database.status()).context);
    defer snapshot.deinit();
    const key = try rural.document.key(std.testing.allocator, "notes", "n1");
    defer std.testing.allocator.free(key);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const decoded = try rural.document.decode(arena.allocator(), snapshot.get(key).?);
    try std.testing.expect(decoded.header.deleted);
    try std.testing.expectEqual(@as(u64, 3), decoded.header.revision);
}

const edit_body = "{\"title\":\"before\",\"keep\":\"unseen\",\"optional\":\"remove\"}";
const edit_set = "{\"title\":\"after\",\"number\":9007199254740993,\"null_value\":null,\"optional\":null}";
const edit_fields = "\"set\":" ++ edit_set ++ ",\"unset\":[\"optional\"]";
const delete_n1 = "{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"2\"}";

fn createEditArgs(comptime id: []const u8) []const u8 {
    return "{\"collection\":\"notes\",\"id\":\"" ++ id ++ "\",\"body\":" ++ edit_body ++ "}";
}

fn patchEditArgs(comptime id: []const u8) []const u8 {
    return "{\"collection\":\"notes\",\"id\":\"" ++ id ++ "\",\"expected_revision\":\"1\"," ++ edit_fields ++ "}";
}

fn checkEditRestore(app: *App, dir: std.Io.Dir, originals: []const restore_checks.Original) !void {
    try checkEditedState(app);
    for (originals) |original| try original.replay(app);
    const db = app.database;
    _ = try rural.backup.create(std.testing.allocator, db.io, db, dir, "edits.rural", .{ .max_backup_bytes = 1024 * 1024 });
    var target = try restore_checks.reopenRestore(db, dir, "edits.rural", options, 1024 * 1024);
    defer target.close();
    var target_app: App = .{ .database = &target, .session_id = .{11} ** 16 };
    try checkEditedState(&target_app);
    try restore_checks.checkAdmission(db, &target_app, originals, "notes");
}

test "D05 disk backed restore preserves patch and delete with fresh retries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "edits", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    const originals = try restore_checks.recordTrace(&app, &.{
        .{ .id = 1, .operation = "define_schema", .arguments = edit_schema },
        .{ .id = 2, .operation = "create", .arguments = createEditArgs("n1") },
        .{ .id = 3, .operation = "merge_patch", .arguments = patchEditArgs("n1") },
        .{ .id = 7, .operation = "create", .arguments = createEditArgs("survivor") },
        .{ .id = 8, .operation = "merge_patch", .arguments = patchEditArgs("survivor") },
        .{ .id = 9, .operation = "delete", .arguments = delete_n1 },
    });
    defer for (originals) |original| std.testing.allocator.free(original.bytes);
    try checkEditRestore(&app, tmp.dir, &originals);
}

test "D05 patch delete actual HTTP parity replay backup restore and reopen" {
    const a = std.testing.allocator;
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "edits", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    try restore_checks.runHttpTrace(&app, 16, editWritesAndRestore, .{tmp.dir});
}

fn editWritesAndRestore(app: *App, remote: *rural.client_session.Persistent, dir: std.Io.Dir) !void {
    const a = std.testing.allocator;
    var adapter = port_mod.Adapter.init(app);
    defer adapter.deinit();
    const schema = try send(app, 1, 1, 0, "define_schema", edit_schema);
    defer schema.deinit();
    try ok(schema);
    const created = try send(app, 2, 1, try headOf(schema), "create", createEditArgs("n1"));
    defer created.deinit();
    try ok(created);
    const request = editRequest(app.database.store_id, 3, try headOf(created), .merge_patch);
    const patch = " { " ++ edit_fields ++ " } ";
    const command = editCommand(.merge_patch, 1, patch);
    const detailed = adapter.detailedPort();
    const patched = detailed.submit(detailed.context, ownerScope(), request, command);
    try std.testing.expect(patched == .receipt);
    try expectSameReceipt(patched.receipt, try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, ownerScope(), request, command));
    // Preserve exact >2^53 number bytes, not a rounded parser oracle.
    const view = try assertions.adapter(&adapter).query(assertions.adapter(&adapter).context, ownerScope(), .{ .branch_id = 1, .collection = "notes", .predicates = &.{.{ .eq = .{ .field = "id", .value = "n1" } }}, .limit = 1 });
    defer assertions.adapter(&adapter).release(assertions.adapter(&adapter).context, view);
    try std.testing.expect(std.mem.indexOf(u8, view.records[0], "9007199254740993") != null);
    try std.testing.expect(std.mem.indexOf(u8, view.records[0], "unseen") != null);
    try std.testing.expect(std.mem.indexOf(u8, view.records[0], "optional") == null);
    const stale = detailed.submit(detailed.context, ownerScope(), editRequest(app.database.store_id, 4, patched.receipt.committed_head, .merge_patch), editCommand(.merge_patch, 1, "{\"set\":{}}"));
    try std.testing.expectEqual(contracts.RefusalCode.conflict, stale.refusal.code);
    const stale_head = detailed.submit(detailed.context, ownerScope(), editRequest(app.database.store_id, 5, try headOf(created), .delete), editCommand(.delete, 2, null));
    try std.testing.expect(stale_head == .refusal);
    const changed = detailed.submit(detailed.context, ownerScope(), request, editCommand(.merge_patch, 1, "{\"set\":{\"title\":\"different\"}}"));
    try std.testing.expectEqual(contracts.RefusalCode.idempotency_conflict, changed.refusal.code);
    const bad_schema = detailed.submit(detailed.context, ownerScope(), editRequest(app.database.store_id, 6, patched.receipt.committed_head, .merge_patch), editCommand(.merge_patch, 2, "{\"set\":{\"title\":false}}"));
    try std.testing.expect(bad_schema == .refusal);
    const survivor = try send(app, 7, 1, patched.receipt.committed_head, "create", createEditArgs("survivor"));
    defer survivor.deinit();
    var survivor_command = editCommand(.merge_patch, 1, patch);
    survivor_command.document.id = "survivor";
    const survivor_request = editRequest(app.database.store_id, 8, try headOf(survivor), .merge_patch);
    const survivor_receipt = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, ownerScope(), survivor_request, survivor_command);

    const patch_wire = try envelope(.command, app, 3, 1, request.expected_head, "merge_patch", patchEditArgs("n1"));
    defer a.free(patch_wire);
    const wire_patch = try restore_checks.sendHttpCommand(remote, patch_wire);
    defer wire_patch.deinit();
    try ok(wire_patch);
    try receiptMatchesWire(patched.receipt, wire_patch.value.object.get("receipt").?.object);
    const delete_request = editRequest(app.database.store_id, 9, survivor_receipt.committed_head, .delete);
    const delete_command = editCommand(.delete, 2, null);
    const delete_wire = try envelope(.command, app, 9, 1, delete_request.expected_head, "delete", delete_n1);
    defer a.free(delete_wire);
    const wire_delete = try restore_checks.sendHttpCommand(remote, delete_wire);
    defer wire_delete.deinit();
    try ok(wire_delete);
    const deleted = detailed.submit(detailed.context, ownerScope(), delete_request, delete_command);
    try std.testing.expect(deleted == .receipt);
    try receiptMatchesWire(deleted.receipt, wire_delete.value.object.get("receipt").?.object);
    const before = try app.database.status();
    const port = assertions.adapter(&adapter);
    try expectSameReceipt(patched.receipt, try port.submit(port.context, ownerScope(), request, command));
    try expectSameReceipt(survivor_receipt, try port.submit(port.context, ownerScope(), survivor_request, survivor_command));
    try expectSameReceipt(deleted.receipt, try port.submit(port.context, ownerScope(), delete_request, delete_command));
    try std.testing.expectEqualDeep(before, try app.database.status());
    const survivor_wire = try envelope(.command, app, 8, 1, survivor_request.expected_head, "merge_patch", patchEditArgs("survivor"));
    defer a.free(survivor_wire);
    try checkEditRestore(app, dir, &.{
        .{ .bytes = patch_wire, .receipt = patched.receipt },
        .{ .bytes = survivor_wire, .receipt = survivor_receipt },
        .{ .bytes = delete_wire, .receipt = deleted.receipt },
    });
}


test "canonical detailed port has no pre-v1 public admission" {
    try std.testing.expect(!@hasDecl(contracts, "ServicePort"));
    try std.testing.expect(!@hasDecl(port_mod.Adapter, "port"));
    try std.testing.expect(!@hasDecl(rural.service_wiring.ApplicationServicePort, "port"));
    try std.testing.expect(!@hasDecl(rural.service_wiring, "applicationServicePort"));
    try std.testing.expectEqual(@as(u32, 2), contracts.detailed_interface_version);
}
