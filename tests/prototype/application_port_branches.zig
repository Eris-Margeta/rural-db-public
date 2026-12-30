//! Independent typed branch consumer oracles; no production lowering helpers.
const std = @import("std");
const restore_checks = @import("snapshot_inventory_persistence.zig");
const assertions = @import("port_assertions.zig");
const rural = @import("rural");
const contracts = rural.product_contracts;
const Database = rural.database.Database;
const App = rural.service_application.Application;
const Adapter = rural.service_application_port.Adapter;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"200\"}]}}";

fn owner() contracts.CredentialScope {
    return .{ .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true } };
}
const request = restore_checks.fixtureRequest;
fn wire(app: *App, id: u8, branch: u64, head: ?u64, op: []const u8, args: []const u8) ![]u8 {
    return restore_checks.envelope(.command, app, .{id} ** 16, branch, head, op, args);
}
fn send(app: *App, id: u8, branch: u64, head: ?u64, op: []const u8, args: []const u8) !std.json.Parsed(std.json.Value) {
    const bytes = try restore_checks.envelope(if (head == null) .query else .command, app, .{id} ** 16, branch, head, op, args);
    defer std.testing.allocator.free(bytes);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = app.database.io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always, .parse_numbers = false });
}
fn headOf(reply: std.json.Parsed(std.json.Value)) !u64 {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
    return std.fmt.parseInt(u64, reply.value.object.get("receipt").?.object.get("committed_head").?.string, 10);
}
fn seed(app: *App) !u64 {
    const defined = try send(app, 1, 1, 0, "define_schema", schema);
    defer defined.deinit();
    const created = try send(app, 2, 1, try headOf(defined), "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"parent\"}}");
    defer created.deinit();
    return headOf(created);
}
test "A1 typed fork returns target receipt and cloned literal view" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const head = try seed(&app);
    const receipt = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), request(db.store_id, 3, 1, head, .fork), .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = head } });
    try std.testing.expectEqual(@as(u64, 3), receipt.branch_id);
    const child = try send(&app, 4, 3, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer child.deinit();
    try std.testing.expect(child.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings("parent", child.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}

fn receiptEqualsWire(receipt: contracts.Receipt, object: std.json.ObjectMap) !void {
    try std.testing.expectEqual(receipt.receipt_epoch, try std.fmt.parseInt(u64, object.get("receipt_epoch").?.string, 10));
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.store_id, .lower), object.get("store_id").?.string);
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.request_id, .lower), object.get("request_id").?.string);
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.logical_request_hash, .lower), object.get("logical_request_hash").?.string);
    try restore_checks.expectText(&std.fmt.bytesToHex(receipt.engine_command_hash, .lower), object.get("engine_command_hash").?.string);
    try std.testing.expectEqual(receipt.branch_id, try std.fmt.parseInt(u64, object.get("branch_id").?.string, 10));
    try std.testing.expectEqual(receipt.committed_head, try std.fmt.parseInt(u64, object.get("committed_head").?.string, 10));
    try std.testing.expectEqual(receipt.durable_position, try std.fmt.parseInt(u64, object.get("durable_position").?.string, 10));
}
fn expectLocal(outcome: contracts.SubmitOutcome, code: contracts.RefusalCode) !void {
    try std.testing.expect(outcome == .refusal);
    try std.testing.expectEqual(code, outcome.refusal.code);
    try std.testing.expect(outcome.refusal.rejection_proven);
    try std.testing.expectEqual(contracts.DispatchPhase.before_dispatch, outcome.refusal.phase);
}
test "A1 fork real HTTP canonical detailed receipt parity isolation and changed target conflict" {
    const a = std.testing.allocator;
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const head = try seed(&app);
    const req = request(db.store_id, 3, 1, head, .fork);
    const command: contracts.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = head } };
    const port = adapter.detailedPort();
    const outcome = port.submit(port.context, owner(), req, command);
    try std.testing.expect(outcome == .receipt);
    try std.testing.expectEqual(@as(u64, 3), outcome.receipt.branch_id);
    try std.testing.expectEqualDeep(outcome.receipt, try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), req, command));
    var token: [64]u8 = .{'a'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{ .token = &token, .max_connections = 2, .max_requests_per_connection = 8 });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .context = &app, .function = App.dispatch } });
    defer serving.cancel(io) catch {};
    var session: rural.client_session.Session = .{ .descriptor = .{ .endpoint_port = server.port(), .store_id = db.store_id, .session_id = app.session_id, .owner_token_file = "in-process" }, .token = token };
    var remote = try session.connect(a, io, 2000);
    defer remote.close();
    const body = try wire(&app, 3, 1, head, "fork", "{\"target_branch_id\":\"3\"}");
    defer a.free(body);
    var reply = try remote.send(a, .command, body, 2000);
    defer reply.deinit();
    try std.testing.expect(reply.ok);
    try receiptEqualsWire(outcome.receipt, reply.parsed.value.object.get("receipt").?.object);
    const child_head = (try db.branchInfo(3, (try db.status()).context)).head;
    const edited = try send(&app, 4, 3, child_head, "replace", "{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"1\",\"body\":{\"title\":\"child\"}}");
    defer edited.deinit();
    _ = try headOf(edited);
    const parent = try send(&app, 5, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer parent.deinit();
    try std.testing.expectEqualStrings("parent", parent.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const occupied = try send(&app, 6, 1, head, "fork", "{\"target_branch_id\":\"4\"}");
    defer occupied.deinit();
    _ = try headOf(occupied);
    const settled = try db.status();
    var changed = command;
    changed.fork.target_branch_id = 4;
    const target_conflict = port.submit(port.context, owner(), req, changed);
    try std.testing.expectEqual(contracts.RefusalCode.idempotency_conflict, target_conflict.refusal.code);
    try std.testing.expectEqualDeep(settled, try db.status());
    // A request ID counts for the whole store, not per branch.
    changed = command;
    var altered_head = req;
    altered_head.expected_head = head + 1;
    changed.fork.expected_source_head = head + 1;
    const conflicted = port.submit(port.context, owner(), altered_head, changed);
    try std.testing.expectEqual(contracts.RefusalCode.idempotency_conflict, conflicted.refusal.code);
    const collision = port.submit(port.context, owner(), request(db.store_id, 7, 1, head, .fork), command);
    try std.testing.expectEqual(contracts.RefusalCode.conflict, collision.refusal.code);
}
test "A1 fork local identity authority and maximum decimal controls have no effect" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const port = adapter.detailedPort();
    const before = try db.status();
    const req = request(db.store_id, 3, 1, 0, .fork);
    const cmd: contracts.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 0 } };
    var wrong = req;
    wrong.expected_head = null;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    wrong = req; wrong.expected_head = 1;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    wrong = req; wrong.branch_id = 3;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    wrong = req; wrong.operation = .drop;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    for ([_]u64{ 0, 2 }) |source| {
        var denied = cmd; denied.fork.source_branch_id = source;
        try expectLocal(port.submit(port.context, owner(), request(db.store_id, 4, source, 0, .fork), denied), .forbidden);
    }
    for ([_]u64{ 0, 1, 2 }) |target| {
        var denied = cmd; denied.fork.target_branch_id = target;
        try expectLocal(port.submit(port.context, owner(), req, denied), .forbidden);
    }
    var scope = owner(); scope.branch_id = 1;
    try expectLocal(port.submit(port.context, scope, req, cmd), .forbidden);
    scope = owner(); scope.collection = "notes";
    try expectLocal(port.submit(port.context, scope, req, cmd), .forbidden);
    var maximal = cmd; maximal.fork.source_branch_id = std.math.maxInt(u64); maximal.fork.target_branch_id = std.math.maxInt(u64); maximal.fork.expected_source_head = std.math.maxInt(u64);
    const missing = port.submit(port.context, owner(), request(db.store_id, 8, std.math.maxInt(u64), std.math.maxInt(u64), .fork), maximal);
    try std.testing.expect(missing == .refusal);
    try std.testing.expectEqual(contracts.RefusalCode.not_found, missing.refusal.code);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
}

test "A2 typed drop yields receipt on HTTP created branch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const head = try seed(&app);
    const forked = try send(&app, 3, 1, head, "fork", "{\"target_branch_id\":\"3\"}");
    defer forked.deinit();
    const branch_head = try headOf(forked);
    const receipt = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), request(db.store_id, 4, 3, branch_head, .drop), .{ .drop = .{ .branch_id = 3, .expected_head = branch_head } });
    try std.testing.expectEqual(@as(u64, 3), receipt.branch_id);
    try std.testing.expect((try db.branchInfo(3, (try db.status()).context)).deleted);
}

test "A2 drop parent preserves child and original fork drop receipts after reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    var opened = true;
    defer if (opened) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const head = try seed(&app);
    const fork_req = request(db.store_id, 3, 1, head, .fork);
    const fork_cmd: contracts.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = head } };
    const forked = try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), fork_req, fork_cmd);
    const changed = try send(&app, 4, 3, forked.committed_head, "replace", "{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"1\",\"body\":{\"title\":\"child\"}}");
    defer changed.deinit();
    const child = try send(&app, 5, 3, try headOf(changed), "fork", "{\"target_branch_id\":\"4\"}");
    defer child.deinit();
    _ = try headOf(child);
    const drop_head = (try db.branchInfo(3, (try db.status()).context)).head;
    const req = request(db.store_id, 6, 3, drop_head, .drop);
    const cmd: contracts.Command = .{ .drop = .{ .branch_id = 3, .expected_head = drop_head } };
    var scope = owner(); scope.branch_id = 3;
    const outcome = adapter.detailedPort().submit(adapter.detailedPort().context, scope, req, cmd);
    try std.testing.expect(outcome == .receipt);
    try std.testing.expectEqual(@as(u64, 3), outcome.receipt.branch_id);
    const before_retry = try db.status();
    try std.testing.expectEqualDeep(outcome.receipt, try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), req, cmd));
    try std.testing.expectEqualDeep(forked, try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), fork_req, fork_cmd));
    try std.testing.expectEqual(before_retry.sequence, (try db.status()).sequence);
    adapter.deinit();
    db.close(); opened = false;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options); opened = true;
    app.session_id = .{2} ** 16;
    adapter = Adapter.init(&app);
    const reopened_before = try db.status();
    try std.testing.expectEqualDeep(outcome.receipt, try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, scope, req, cmd));
    try std.testing.expectEqualDeep(forked, try assertions.adapter(&adapter).submit(assertions.adapter(&adapter).context, owner(), fork_req, fork_cmd));
    try std.testing.expectEqual(reopened_before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(reopened_before.receipts, (try db.status()).receipts);
    const surviving = try send(&app, 7, 4, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer surviving.deinit();
    try std.testing.expectEqualStrings("child", surviving.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const info = try db.branchInfo(4, reopened_before.context);
    try std.testing.expectEqual(@as(?u64, 3), info.parent_id);
    try std.testing.expect((try db.branchInfo(3, reopened_before.context)).deleted);
}

test "A2 drop local identity protected scope and stale head have no effect" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const head = try seed(&app);
    const forked = try send(&app, 3, 1, head, "fork", "{\"target_branch_id\":\"3\"}");
    defer forked.deinit();
    const branch_head = try headOf(forked);
    const before = try db.status();
    const port = adapter.detailedPort();
    const req = request(db.store_id, 4, 3, branch_head, .drop);
    const cmd: contracts.Command = .{ .drop = .{ .branch_id = 3, .expected_head = branch_head } };
    var wrong = req; wrong.expected_head = null;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    wrong = req; wrong.expected_head = branch_head + 1;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    wrong = req; wrong.branch_id = 4;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    wrong = req; wrong.operation = .fork;
    try expectLocal(port.submit(port.context, owner(), wrong, cmd), .invalid_request);
    for ([_]u64{ 0, 1, 2 }) |branch| {
        try expectLocal(port.submit(port.context, owner(), request(db.store_id, 5, branch, 0, .drop), .{ .drop = .{ .branch_id = branch, .expected_head = 0 } }), .forbidden);
    }
    var scope = owner(); scope.branch_id = 4;
    try expectLocal(port.submit(port.context, scope, req, cmd), .forbidden);
    scope = owner(); scope.collection = "notes";
    try expectLocal(port.submit(port.context, scope, req, cmd), .forbidden);
    const stale = port.submit(port.context, owner(), request(db.store_id, 6, 3, 0, .drop), .{ .drop = .{ .branch_id = 3, .expected_head = 0 } });
    try std.testing.expectEqual(contracts.RefusalCode.conflict, stale.refusal.code);
    const maximal = port.submit(port.context, owner(), request(db.store_id, 7, std.math.maxInt(u64), std.math.maxInt(u64), .drop), .{ .drop = .{ .branch_id = std.math.maxInt(u64), .expected_head = std.math.maxInt(u64) } });
    try std.testing.expectEqual(contracts.RefusalCode.not_found, maximal.refusal.code);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
    try std.testing.expect(!(try db.branchInfo(3, before.context)).deleted);
}

const trace_schema = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true},{\"name\":\"keep\",\"primitive\":\"string\",\"required\":false},{\"name\":\"optional\",\"primitive\":\"string\",\"required\":false,\"nullable\":true},{\"name\":\"null_value\",\"primitive\":\"string\",\"required\":false,\"nullable\":true},{\"name\":\"payload\",\"primitive\":\"object\",\"required\":false}]}}";
const initial_body = "{\"title\":\"parent\",\"keep\":\"unseen\",\"optional\":\"remove\"}";
const patch_set = "{\"title\":\"child\",\"optional\":null,\"null_value\":null,\"payload\":{\"integer\":18446744073709551615,\"fraction\":0.123456789012345678901234567890,\"exponent\":1.2300e+4}}";
const patch_wrapper = "{\"set\":" ++ patch_set ++ ",\"unset\":[\"optional\"]}";
const Trace = struct { req: contracts.Request, cmd: contracts.Command, receipt: contracts.Receipt, op: []const u8, args: []const u8 };

fn checkTraceRecord(record: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, record, .{ .parse_numbers = false });
    defer parsed.deinit();
    const object = parsed.value.object;
    if (!std.mem.eql(u8, object.get("id").?.string, "n1") or !std.mem.eql(u8, object.get("revision").?.string, "2")) return error.TraceMismatch;
    const body = object.get("body").?.object;
    if (!std.mem.eql(u8, body.get("title").?.string, "child") or !std.mem.eql(u8, body.get("keep").?.string, "unseen") or body.contains("optional") or body.get("null_value").? != .null) return error.TraceMismatch;
    const payload = body.get("payload").?.object;
    for ([_][]const u8{ "integer", "fraction", "exponent" }, [_][]const u8{ "18446744073709551615", "0.123456789012345678901234567890", "1.2300e+4" }) |name, expected| {
        const value = payload.get(name).?;
        if (value != .number_string or !std.mem.eql(u8, value.number_string, expected)) return error.TraceMismatch;
    }
}

fn checkTraceState(app: *App, adapter: *Adapter) !void {
    const parent = try send(app, 90, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer parent.deinit();
    try restore_checks.expectText("parent", parent.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const main_second = try send(app, 91, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n2\"}");
    defer main_second.deinit();
    try restore_checks.expectText("second", main_second.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const view = try assertions.adapter(adapter).query(assertions.adapter(adapter).context, owner(), .{ .branch_id = 4, .collection = "notes", .predicates = &.{}, .limit = 10 });
    defer assertions.adapter(adapter).release(assertions.adapter(adapter).context, view);
    try std.testing.expectEqual(@as(usize, 1), view.records.len);
    try checkTraceRecord(view.records[0]);
    const deleted_parent = adapter.detailedPort().query(adapter.detailedPort().context, owner(), .{92} ** 16, .{ .branch_id = 3, .collection = "notes", .predicates = &.{}, .limit = 10 });
    try std.testing.expectEqual(contracts.RefusalCode.not_found, deleted_parent.refusal.code);
    const status = try app.database.status();
    const dropped = try app.database.branchInfo(3, status.context);
    const child = try app.database.branchInfo(4, status.context);
    try std.testing.expect(dropped.deleted);
    try std.testing.expectEqual(@as(?u64, 3), child.parent_id);
    var snapshot = try app.database.snapshot(4, status.context);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const tombstone = try rural.document.decode(arena.allocator(), snapshot.get("document/notes/n2").?);
    try std.testing.expect(tombstone.header.deleted);
    try std.testing.expectEqual(@as(u64, 2), tombstone.header.revision);
}
fn replayTrace(adapter: *Adapter, entries: []const Trace) !void {
    const before = try adapter.app.database.status();
    for (entries, 0..) |entry, i| {
        const receipt = if (i % 2 == 0) try assertions.adapter(adapter).submit(assertions.adapter(adapter).context, owner(), entry.req, entry.cmd) else blk: {
            const outcome = adapter.detailedPort().submit(adapter.detailedPort().context, owner(), entry.req, entry.cmd);
            try std.testing.expect(outcome == .receipt);
            break :blk outcome.receipt;
        };
        try std.testing.expectEqualDeep(entry.receipt, receipt);
    }
    try std.testing.expectEqual(before.sequence, (try adapter.app.database.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try adapter.app.database.status()).receipts);
}
test "A3 independent trace oracle rejects changed revision and rounded number" {
    const golden = "{\"id\":\"n1\",\"revision\":\"2\",\"body\":{\"title\":\"child\",\"keep\":\"unseen\",\"null_value\":null,\"payload\":{\"integer\":18446744073709551615,\"fraction\":0.123456789012345678901234567890,\"exponent\":1.2300e+4}}}";
    try checkTraceRecord(golden);
    const wrong_revision = try std.mem.replaceOwned(u8, std.testing.allocator, golden, "\"revision\":\"2\"", "\"revision\":\"3\"");
    defer std.testing.allocator.free(wrong_revision);
    try std.testing.expectError(error.TraceMismatch, checkTraceRecord(wrong_revision));
    const rounded = try std.mem.replaceOwned(u8, std.testing.allocator, golden, "18446744073709551615", "18446744073709552000");
    defer std.testing.allocator.free(rounded);
    try std.testing.expectError(error.TraceMismatch, checkTraceRecord(rounded));
}

const create_first = "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":" ++ initial_body ++ "}";
const second_body = "{\"title\":\"second\"}";
const create_second = "{\"collection\":\"notes\",\"id\":\"n2\",\"body\":" ++ second_body ++ "}";
const fork_child = "{\"target_branch_id\":\"3\"}";
const patch_child = "{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"1\",\"set\":" ++ patch_set ++ ",\"unset\":[\"optional\"]}";
const delete_second = "{\"collection\":\"notes\",\"id\":\"n2\",\"expected_revision\":\"1\"}";
const fork_grandchild = "{\"target_branch_id\":\"4\"}";

fn checkBranchRestore(app: *App, adapter: *Adapter, dir: std.Io.Dir, originals: []const restore_checks.Original) !Database {
    for (originals) |original| try original.replay(app);
    try checkTraceState(app, adapter);
    const db = app.database;
    const a = std.testing.allocator;
    _ = try rural.backup.create(a, db.io, db, dir, "branches.rural", .{ .max_backup_bytes = 1024 * 1024 });
    var target = try restore_checks.reopenRestore(db, dir, "branches.rural", options, 1024 * 1024);
    errdefer target.close();
    const source_context = (try db.status()).context;
    const target_context = (try target.status()).context;
    for ([_]u64{ 1, 3, 4 }) |branch| {
        try std.testing.expectEqualDeep(try db.branchInfo(branch, source_context), try target.branchInfo(branch, target_context));
    }
    var target_app: App = .{ .database = &target, .session_id = .{3} ** 16 };
    var target_adapter = Adapter.init(&target_app);
    defer target_adapter.deinit();
    try checkTraceState(&target_app, &target_adapter);
    try restore_checks.checkAdmission(db, &target_app, originals, "notes");
    return target;
}

test "A3 disk backed restore preserves branch ancestry and exact fork snapshot" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    const originals = try restore_checks.recordTrace(&app, &.{
        .{ .id = 1, .operation = "define_schema", .arguments = trace_schema },
        .{ .id = 2, .operation = "create", .arguments = create_first },
        .{ .id = 3, .operation = "create", .arguments = create_second },
        .{ .id = 4, .operation = "fork", .arguments = fork_child },
        .{ .id = 5, .branch = 3, .operation = "merge_patch", .arguments = patch_child },
        .{ .id = 6, .branch = 3, .operation = "delete", .arguments = delete_second },
        .{ .id = 7, .branch = 3, .operation = "fork", .arguments = fork_grandchild },
        .{ .id = 8, .branch = 3, .operation = "drop", .arguments = "{}" },
    });
    defer for (originals) |original| std.testing.allocator.free(original.bytes);
    var target = try checkBranchRestore(&app, &adapter, tmp.dir, &originals);
    defer target.close();
}

test "A3 persistent actual HTTP canonical detailed branch edit drop restore consumer trace" {
    const a = std.testing.allocator;
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "store", options);
    var opened = true;
    defer if (opened) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var adapter = Adapter.init(&app);
    defer adapter.deinit();
    var entries: [7]Trace = undefined;
    var originals: [7]restore_checks.Original = undefined;
    var saved: usize = 0;
    defer for (originals[0..saved]) |original| a.free(original.bytes);
    try restore_checks.runHttpTrace(&app, 32, branchWrites, .{ &adapter, &entries, &originals, &saved });
    adapter.deinit(); db.close(); opened = false;
    db = try Database.open(a, io, tmp.dir, "store", options); opened = true;
    app.session_id = .{2} ** 16; adapter = Adapter.init(&app);
    try checkTraceState(&app, &adapter);
    try replayTrace(&adapter, &entries);
    app.session_id = .{1} ** 16;
    var target = try checkBranchRestore(&app, &adapter, tmp.dir, &originals);
    defer target.close();
    var target_app: App = .{ .database = &target, .session_id = .{3} ** 16 };
    var target_adapter = Adapter.init(&target_app);
    defer target_adapter.deinit();
    const target_port = target_adapter.detailedPort();
    const before = try target.status();
    for (entries) |entry| {
        const outcome = target_port.submit(target_port.context, owner(), entry.req, entry.cmd);
        try std.testing.expect(outcome == .refusal);
        const refusal = outcome.refusal;
        try restore_checks.expectText("wrong_store", refusal.remote_code[0..refusal.remote_code_len]);
    }
    try std.testing.expectEqualDeep(before, try target.status());
}

fn branchWrites(app: *App, remote: *rural.client_session.Persistent, adapter: *Adapter, entries: *[7]Trace, originals: *[7]restore_checks.Original, saved: *usize) !void {
    const a = std.testing.allocator;
    const definition_wire = try wire(app, 1, 1, 0, "define_schema", trace_schema);
    defer a.free(definition_wire);
    const defined = try restore_checks.sendHttpCommand(remote, definition_wire);
    defer defined.deinit();
    const head = try headOf(defined);
    const create_req = request(app.database.store_id, 2, 1, head, .create);
    const create_cmd: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "n1", .body_json = initial_body } };
    entries[0] = .{ .req = create_req, .cmd = create_cmd, .receipt = try assertions.adapter(adapter).submit(assertions.adapter(adapter).context, owner(), create_req, create_cmd), .op = "create", .args = create_first };
    const second = try send(app, 3, 1, entries[0].receipt.committed_head, "create", create_second);
    defer second.deinit();
    const second_req = request(app.database.store_id, 3, 1, entries[0].receipt.committed_head, .create);
    const second_cmd: contracts.Command = .{ .document = .{ .operation = .create, .collection = "notes", .id = "n2", .body_json = second_body } };
    entries[1] = .{ .req = second_req, .cmd = second_cmd, .receipt = try restore_checks.readReceipt(second), .op = "create", .args = create_second };
    const fork_req = request(app.database.store_id, 4, 1, entries[1].receipt.committed_head, .fork);
    const fork_cmd: contracts.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = fork_req.expected_head.? } };
    const fork_outcome = adapter.detailedPort().submit(adapter.detailedPort().context, owner(), fork_req, fork_cmd);
    try std.testing.expect(fork_outcome == .receipt);
    entries[2] = .{ .req = fork_req, .cmd = fork_cmd, .receipt = fork_outcome.receipt, .op = "fork", .args = fork_child };
    const patch_req = request(app.database.store_id, 5, 3, entries[2].receipt.committed_head, .merge_patch);
    const patch_cmd: contracts.Command = .{ .document = .{ .operation = .merge_patch, .collection = "notes", .id = "n1", .expected_revision = 1, .body_json = patch_wrapper } };
    entries[3] = .{ .req = patch_req, .cmd = patch_cmd, .receipt = try assertions.adapter(adapter).submit(assertions.adapter(adapter).context, owner(), patch_req, patch_cmd), .op = "merge_patch", .args = patch_child };
    const del_req = request(app.database.store_id, 6, 3, entries[3].receipt.committed_head, .delete);
    const del_cmd: contracts.Command = .{ .document = .{ .operation = .delete, .collection = "notes", .id = "n2", .expected_revision = 1 } };
    const del_wire = try wire(app, 6, 3, del_req.expected_head, "delete", delete_second);
    defer a.free(del_wire);
    const deleted = try restore_checks.sendHttpCommand(remote, del_wire);
    defer deleted.deinit();
    try std.testing.expect(deleted.value.object.get("ok").?.bool);
    const del_outcome = adapter.detailedPort().submit(adapter.detailedPort().context, owner(), del_req, del_cmd);
    try std.testing.expect(del_outcome == .receipt);
    try receiptEqualsWire(del_outcome.receipt, deleted.value.object.get("receipt").?.object);
    entries[4] = .{ .req = del_req, .cmd = del_cmd, .receipt = del_outcome.receipt, .op = "delete", .args = delete_second };
    const nested_req = request(app.database.store_id, 7, 3, entries[4].receipt.committed_head, .fork);
    const nested_cmd: contracts.Command = .{ .fork = .{ .source_branch_id = 3, .target_branch_id = 4, .expected_source_head = nested_req.expected_head.? } };
    entries[5] = .{ .req = nested_req, .cmd = nested_cmd, .receipt = try assertions.adapter(adapter).submit(assertions.adapter(adapter).context, owner(), nested_req, nested_cmd), .op = "fork", .args = fork_grandchild };
    const drop_req = request(app.database.store_id, 8, 3, entries[4].receipt.committed_head, .drop);
    const drop_cmd: contracts.Command = .{ .drop = .{ .branch_id = 3, .expected_head = drop_req.expected_head.? } };
    const drop_wire = try wire(app, 8, 3, drop_req.expected_head, "drop", "{}");
    defer a.free(drop_wire);
    const dropped = try restore_checks.sendHttpCommand(remote, drop_wire);
    defer dropped.deinit();
    try std.testing.expect(dropped.value.object.get("ok").?.bool);
    const drop_outcome = adapter.detailedPort().submit(adapter.detailedPort().context, owner(), drop_req, drop_cmd);
    try std.testing.expect(drop_outcome == .receipt);
    entries[6] = .{ .req = drop_req, .cmd = drop_cmd, .receipt = drop_outcome.receipt, .op = "drop", .args = "{}" };
    for (entries, [_]u64{ 1, 1, 3, 3, 3, 4, 3 }) |entry, branch| {
        try std.testing.expectEqual(branch, entry.receipt.branch_id);
        const original = try wire(app, entry.req.request_id[0], entry.req.branch_id, entry.req.expected_head, entry.op, entry.args);
        originals[saved.*] = .{ .bytes = original, .receipt = entry.receipt };
        saved.* += 1;
        const replayed = try restore_checks.sendHttpCommand(remote, original);
        defer replayed.deinit();
        try std.testing.expect(replayed.value.object.get("ok").?.bool);
        try receiptEqualsWire(entry.receipt, replayed.value.object.get("receipt").?.object);
    }
    try checkTraceState(app, adapter);
    try replayTrace(adapter, entries);
}
