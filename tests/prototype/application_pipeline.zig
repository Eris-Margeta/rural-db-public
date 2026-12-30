const std = @import("std");
const r = @import("rural");
const a = std.testing.allocator;
const App = r.service_application.Application;
const options: r.database.Options = .{ .journal = .{ .max_payload = 1024*1024, .max_log_bytes = 4*1024*1024 } };
const Reply = std.json.Parsed(std.json.Value);
const diagnostic_json: std.json.Stringify.Options = .{ .escape_unicode = true };
fn call(app: *App, actor: []const u8, id: u8, head: ?u64, op: []const u8, args: []const u8) !Reply {
    const request = try requestBody(try app.database.status(), app.session_id, .{id} ** 16, head, op, args);
    defer a.free(request);
    return dispatch(app, actor, true, if (head == null) .query else .command, request);
}
fn requestBody(store: r.database.Status, session_id: [16]u8, id: [16]u8, head: ?u64, op: []const u8, args: []const u8) ![]u8 {
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, store.receipt_epoch }) else "";
    defer if (head != null) a.free(expected);
    return std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        r.product_contracts.protocol, std.fmt.bytesToHex(store.store_id, .lower), std.fmt.bytesToHex(session_id, .lower),
        std.fmt.bytesToHex(id, .lower), expected, op, args,
    });
}
fn dispatch(app: *App, actor: []const u8, can_write: bool, route: r.service_loopback.Route, request: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    const response = try App.dispatch(app, .{ .allocator = scratch, .io = std.testing.io, .body = request,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = route, .principal_id = actor, .can_write = can_write });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn replyDiagnostic(reply: std.json.Value) std.json.Formatter(std.json.Value) {
    return std.json.fmt(reply, diagnostic_json);
}
fn ok(reply: Reply) !void {
    if (!reply.value.object.get("ok").?.bool) std.debug.print("pipeline refusal: {f}\n", .{replyDiagnostic(reply.value)});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const actual = reply.value.object.get("error").?.object.get("code").?.string;
    if (!std.mem.eql(u8, code, actual)) {
        std.debug.print("expected refusal {f}, received {f}\n", .{ std.json.fmt(code, diagnostic_json), replyDiagnostic(reply.value) });
        return error.TestUnexpectedResult;
    }
}
fn sameJson(expected: std.json.Value, actual: std.json.Value) !void {
    const left = try std.json.Stringify.valueAlloc(a, expected, diagnostic_json);
    defer a.free(left);
    const right = try std.json.Stringify.valueAlloc(a, actual, diagnostic_json);
    defer a.free(right);
    try std.testing.expectEqualStrings(left, right);
}
fn summaryBody(reply: Reply) std.json.Value {
    return reply.value.object.get("result").?.object.get("body").?;
}
const summary_target = "{\"collection\":\"summaries\",\"id\":\"total\"}";
const sources = "{\"operator\":\"owner_sum_i64/1\",\"target_collection\":\"summaries\",\"target_id\":\"total\",\"sources\":[{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"field\":\"quantity\"},{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"field\":\"quantity\"}]}";
fn setup(app: *App) !void {
    const raw = try r.schema_catalog.encode(a, r.work_pipeline.summary_schema);
    defer a.free(raw);
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"summaries\",\"schema\":{s}}}", .{raw});
    defer a.free(args);
    const target = try call(app, "owner", 1, 0, "define_schema", args);
    defer target.deinit(); try ok(target);
    const source_schema = try r.schema_catalog.encode(a, .{ .id = "note", .version = 1, .fields = &.{.{ .name = "quantity", .primitive = .integer, .required = true }} });
    defer a.free(source_schema);
    const source_args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"schema\":{s}}}", .{source_schema});
    defer a.free(source_args);
    const source = try call(app, "owner", 2, 3, "define_schema", source_args);
    defer source.deinit(); try ok(source);
    const created = try call(app, "owner", 3, 4, "batch", "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"quantity\":7}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"quantity\":9}}}]}");
    defer created.deinit(); try ok(created);
}
const read_only_token = "fixture-read-only-token";
const writer_token = "fixture-writer-token";
const http_options: r.service_loopback.Options = .{
    .port = 9091,
    .token = "fixture-owner-token",
    .credentials = &.{
        .{ .token = read_only_token, .principal_id = "owner", .can_write = false },
        .{ .token = writer_token, .principal_id = "fixture-a", .can_write = true },
    },
    .max_connections = 1,
    .max_response_bytes = 8192,
};

// A Unix socket pair carries the bytes. The logical endpoint port is used only
// by the production request formatter and the server's Host check.
fn httpCommand(app: *App, token: []const u8, request: []const u8, expected_status: std.http.Status) !Reply {
    const io = std.testing.io;
    const connection: r.client_connection.Connection = .{
        .descriptor = .{ .endpoint_port = http_options.port, .store_id = app.database.store_id, .session_id = app.session_id, .owner_token_file = "unused" },
        .expected_store = app.database.store_id,
        .expected_session = app.session_id,
        .bearer_token = token,
    };
    const wire = try connection.formatRequest(a, .command, request);
    defer a.free(wire);
    var sockets: [2]std.posix.fd_t = undefined;
    if (std.posix.errno(std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &sockets)) != .SUCCESS)
        return error.SocketPairFailed;
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(http_options.port) };
    const client: std.Io.net.Stream = .{ .socket = .{ .handle = sockets[0], .address = address } };
    defer client.close(io);
    const peer: std.Io.net.Stream = .{ .socket = .{ .handle = sockets[1], .address = address } };
    defer peer.close(io);

    var writer = client.writer(io, &.{});
    try writer.interface.writeAll(wire);
    try client.shutdown(io, .send);
    try r.service_loopback.serveTestConnection(io, http_options, peer, .{ .context = app, .function = App.dispatch });
    try peer.shutdown(io, .send);
    var reader = client.reader(io, &.{});
    const response = try reader.interface.allocRemaining(a, .limited(http_options.max_response_bytes + 512));
    defer a.free(response);
    const end = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return error.IncompleteHttpHead;
    const head = try std.http.Client.Response.Head.parse(response[0 .. end + 4]);
    const body = response[end + 4 ..];
    try std.testing.expectEqual(.@"HTTP/1.1", head.version);
    try std.testing.expectEqual(expected_status, head.status);
    try std.testing.expectEqual(@as(u64, body.len), head.content_length orelse return error.MissingContentLength);
    try std.testing.expect(std.mem.eql(u8, "application/json", head.content_type orelse return error.MissingContentType));
    return std.json.parseFromSlice(std.json.Value, a, body, .{ .allocate = .alloc_always });
}

test "quantity HTTP replay preserves the receipt and rejects changed content after reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try r.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    var opened = true; defer if (opened) db.close();
    try r.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    try setup(&app);
    const original = try db.status();
    const request_id = [1]u8{4} ** 16;
    const request = try requestBody(original, app.session_id, request_id, 5, "summarize_quantities", sources);
    defer a.free(request);
    const invalid = try httpCommand(&app, "unknown-token", request, .unauthorized);
    defer invalid.deinit();
    try std.testing.expect(std.mem.eql(u8, "unauthorized", invalid.value.object.get("error").?.string));
    const made = try httpCommand(&app, http_options.token, request, .ok);
    defer made.deinit(); try ok(made);
    try std.testing.expect(!made.value.object.get("result").?.object.get("replayed").?.bool);
    const committed = try db.status();
    try std.testing.expectEqual(original.receipts + 1, committed.receipts);
    const first_receipt = (try db.receipt(original.store_id, original.receipt_epoch, request_id, committed.context)) orelse return error.MissingSummaryReceipt;
    const first_reply_receipt = made.value.object.get("receipt").?;
    try std.testing.expect(first_reply_receipt == .object);
    const read = try call(&app, "owner", 5, null, "get", summary_target);
    defer read.deinit(); try ok(read);
    const first_summary = summaryBody(read);
    const body = first_summary.object;
    try std.testing.expectEqual(@as(i64, 16), body.get("value").?.integer);
    try std.testing.expect(std.mem.eql(u8, "5", body.get("source_head").?.string));
    try std.testing.expectEqual(@as(usize, 2), body.get("sources").?.array.items.len);
    const changed = try call(&app, "owner", 6, 6, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"quantity\":99}}");
    defer changed.deinit(); try ok(changed);
    const after_mutation = try db.status();
    const head_after_mutation = (try db.branchInfo(1, after_mutation.context)).head;
    const retry = try httpCommand(&app, http_options.token, request, .ok);
    defer retry.deinit(); try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try sameJson(first_reply_receipt, retry.value.object.get("receipt").?);
    const no_write = try httpCommand(&app, read_only_token, request, .ok);
    defer no_write.deinit(); try denied(no_write, "forbidden");
    const scoped = try httpCommand(&app, writer_token, request, .ok);
    defer scoped.deinit();
    try denied(scoped, "forbidden");
    db.close(); opened = false;
    var reopened = try r.database.Database.open(a, std.testing.io, tmp.dir, "store", options); defer reopened.close();
    var restarted: App = .{ .database = &reopened, .session_id = .{8} ** 16 };
    const persisted = try reopened.status();
    try std.testing.expectEqual(original.store_id, persisted.store_id);
    try std.testing.expectEqual(original.receipt_epoch, persisted.receipt_epoch);
    try std.testing.expectEqual(after_mutation.sequence, persisted.sequence);
    const persisted_receipt = (try reopened.receipt(original.store_id, original.receipt_epoch, request_id, persisted.context)) orelse return error.MissingSummaryReceipt;
    try std.testing.expectEqualDeep(first_receipt, persisted_receipt);
    const retry_request = try requestBody(original, restarted.session_id, request_id, 5, "summarize_quantities", sources);
    defer a.free(retry_request);
    const again = try httpCommand(&restarted, http_options.token, retry_request, .ok);
    defer again.deinit(); try ok(again);
    try std.testing.expect(again.value.object.get("result").?.object.get("replayed").?.bool);
    try sameJson(first_reply_receipt, again.value.object.get("receipt").?);
    const other_target = try std.mem.replaceOwned(u8, a, sources, "\"target_id\":\"total\"", "\"target_id\":\"other\"");
    defer a.free(other_target);
    const conflict_request = try requestBody(original, restarted.session_id, request_id, 5, "summarize_quantities", other_target);
    defer a.free(conflict_request);
    const conflict = try httpCommand(&restarted, http_options.token, conflict_request, .ok);
    defer conflict.deinit();
    try denied(conflict, "idempotency_conflict");
    const missing = try call(&restarted, "owner", 8, null, "get", "{\"collection\":\"summaries\",\"id\":\"other\"}");
    defer missing.deinit(); try ok(missing);
    try std.testing.expect(missing.value.object.get("result").? == .null);
    const reread = try call(&restarted, "owner", 7, null, "get", summary_target);
    defer reread.deinit(); try ok(reread);
    try sameJson(first_summary, summaryBody(reread));
    const final = try reopened.status();
    try std.testing.expectEqual(after_mutation.sequence, final.sequence);
    try std.testing.expectEqual(after_mutation.receipts, final.receipts);
    try std.testing.expectEqual(head_after_mutation, (try reopened.branchInfo(1, final.context)).head);
    const final_receipt = (try reopened.receipt(original.store_id, original.receipt_epoch, request_id, final.context)) orelse return error.MissingSummaryReceipt;
    try std.testing.expectEqualDeep(first_receipt, final_receipt);
}
test "owner consumer refuses actor stale revision unknown selector and stale head without committing" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try r.database.Database.open(a, std.testing.io, tmp.dir, "store", options); defer db.close();
    try r.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    try setup(&app);
    const before = try db.status();
    const forbidden = try call(&app, "fixture-a", 4, 5, "summarize_quantities", sources); defer forbidden.deinit(); try denied(forbidden, "forbidden");
    const stale = try call(&app, "owner", 4, 2, "summarize_quantities", sources); defer stale.deinit(); try denied(stale, "conflict");
    const bad = try call(&app, "owner", 4, 5, "summarize_quantities", "{\"operator\":\"owner_sum_i64/1\",\"target_collection\":\"summaries\",\"target_id\":\"total\",\"sources\":[{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"2\",\"field\":\"quantity\"}]}");
    defer bad.deinit(); try denied(bad, "conflict");
    const extra = try call(&app, "owner", 4, 5, "summarize_quantities", "{\"operator\":\"owner_sum_i64/1\",\"target_collection\":\"summaries\",\"target_id\":\"total\",\"sources\":[{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"field\":\"quantity\",\"execute\":true}]}");
    defer extra.deinit(); try denied(extra, "invalid_request");
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(@as(u64, 5), (try db.branchInfo(1, after.context)).head);
    try std.testing.expect((try db.receipt(before.store_id, before.receipt_epoch, .{4} ** 16, after.context)) == null);
    const missing = try call(&app, "owner", 5, null, "get", summary_target); defer missing.deinit(); try ok(missing);
    try std.testing.expect(missing.value.object.get("result").? == .null);
}

test "pipeline refusal diagnostic escapes hostile response text" {
    const reply = try std.json.parseFromSlice(std.json.Value, a, "{\"error\":\"line\\n\\u001b[31m\\\"\"}", .{});
    defer reply.deinit();
    const rendered = try std.fmt.allocPrint(a, "{f}", .{replyDiagnostic(reply.value)});
    defer a.free(rendered);
    try std.testing.expect(std.mem.eql(u8, "{\"error\":\"line\\n\\u001b[31m\\\"\"}", rendered));
}
