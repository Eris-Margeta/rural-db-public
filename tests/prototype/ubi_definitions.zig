//! D04: ordinary Application store/read of frozen UBI definition collections.
//! Deep shape interpretation remains UBI (D03). Digest consumption is checked
//! here by an independent reader over retrieved bodies.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const Sha256 = std.crypto.hash.sha2.Sha256;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

const type_schema =
    \\{"collection":"ubi_type_defs","schema":{"format":"3","id":"ubi.type_def","version":"1","fields":[
    \\{"name":"logical_revision","primitive":"string","required":true},
    \\{"name":"content_digest","primitive":"string","required":true},
    \\{"name":"canonical_json","primitive":"string","required":true}
    \\]}}
;

const shape_schema =
    \\{"collection":"ubi_shape_defs","schema":{"format":"3","id":"ubi.shape_def","version":"1","fields":[
    \\{"name":"logical_revision","primitive":"string","required":true},
    \\{"name":"content_digest","primitive":"string","required":true},
    \\{"name":"canonical_json","primitive":"string","required":true}
    \\]}}
;

const lens_schema =
    \\{"collection":"ubi_lens_defs","schema":{"format":"3","id":"ubi.lens_def","version":"1","fields":[
    \\{"name":"logical_revision","primitive":"string","required":true},
    \\{"name":"content_digest","primitive":"string","required":true},
    \\{"name":"canonical_json","primitive":"string","required":true}
    \\]}}
;

const canon_json = "{\"fields\":[{\"name\":\"title\",\"unit\":\"text\"}]}";
const shape_canon =
    \\{"language":"ubi.shape/2","primitive":"card","bindings":[{"field":"title","op":"identity","unit":"text"}],"fallback":"readable_record","actions":["inspect"]}
;
const lens_canon =
    \\{"representation":"card","density":"comfortable","emphasis":["title"],"palette":"neutral","accessibility":{"reduce_motion":false}}
;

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

fn envelope(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const status = try app.database.status();
    const expected = if (head) |h|
        try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, status.receipt_epoch })
    else
        try std.testing.allocator.dupe(u8, "");
    defer std.testing.allocator.free(expected);
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        rural.product_contracts.protocol,
        std.fmt.bytesToHex(status.store_id, .lower),
        std.fmt.bytesToHex(app.session_id, .lower),
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        branch,
        expected,
        operation,
        args,
    });
}

fn send(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(app, id, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    return raw(app, bytes, head == null);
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

fn headOf(reply: Reply) !u64 {
    return try std.fmt.parseInt(u64, reply.value.object.get("receipt").?.object.get("committed_head").?.string, 10);
}

fn digestHex(bytes: []const u8) [64]u8 {
    var hasher = Sha256.init(.{});
    hasher.update(bytes);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return std.fmt.bytesToHex(out, .lower);
}

fn consumeDefinition(body: Value) !enum { ok, digest_mismatch, missing_fields } {
    const obj = body.object;
    const canon = obj.get("canonical_json") orelse return .missing_fields;
    const digest = obj.get("content_digest") orelse return .missing_fields;
    if (canon != .string or digest != .string) return .missing_fields;
    const actual = digestHex(canon.string);
    if (!std.mem.eql(u8, digest.string, &actual)) return .digest_mismatch;
    return .ok;
}

fn createArgs(allocator: std.mem.Allocator, collection: []const u8, id: []const u8, digest: []const u8, canonical: []const u8) ![]u8 {
    const quoted = try std.json.Stringify.valueAlloc(allocator, canonical, .{});
    defer allocator.free(quoted);
    return std.fmt.allocPrint(allocator, "{{\"collection\":\"{s}\",\"id\":\"{s}\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"{s}\",\"canonical_json\":{s}}}}}", .{ collection, id, digest, quoted });
}

fn reopen(app: *App, dir: std.Io.Dir) !void {
    const db = app.database;
    const original_store = db.store_id;
    app.deinitLeases();
    db.close();
    db.* = try Database.open(std.testing.allocator, std.testing.io, dir, "store", options);
    try std.testing.expectEqual(original_store, db.store_id);
    const credentials = try rural.service_profile.Credentials.generate(std.testing.io);
    app.* = .{ .database = db, .session_id = credentials.session_id };
}

test "D04 type definition round-trip digest reopen and protected refuse" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", type_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const after_schema = try headOf(schema_reply);

    const digest = digestHex(canon_json);
    const create_args = try createArgs(std.testing.allocator, "ubi_type_defs", "demo.type", &digest, canon_json);
    defer std.testing.allocator.free(create_args);

    const created = try send(&app, 2, 1, after_schema, "create", create_args);
    defer created.deinit();
    try ok(created);
    const head = try headOf(created);

    const got = try send(&app, 3, 1, null, "get", "{\"collection\":\"ubi_type_defs\",\"id\":\"demo.type\"}");
    defer got.deinit();
    try ok(got);
    const body = got.value.object.get("result").?.object.get("body").?;
    try std.testing.expect(std.mem.eql(u8, &digest, body.object.get("content_digest").?.string));
    try std.testing.expect(std.mem.eql(u8, canon_json, body.object.get("canonical_json").?.string));
    try std.testing.expect(try consumeDefinition(body) == .ok);
    try std.testing.expectEqualStrings("1", body.object.get("logical_revision").?.string);

    const quoted = try std.json.Stringify.valueAlloc(std.testing.allocator, canon_json, .{});
    defer std.testing.allocator.free(quoted);
    const replace_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_type_defs\",\"id\":\"demo.type\",\"expected_revision\":\"1\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"canonical_json\":{s}}}}}", .{quoted});
    defer std.testing.allocator.free(replace_args);
    const forged = try send(&app, 4, 1, head, "replace", replace_args);
    defer forged.deinit();
    try ok(forged);

    const after = try send(&app, 5, 1, null, "get", "{\"collection\":\"ubi_type_defs\",\"id\":\"demo.type\"}");
    defer after.deinit();
    try ok(after);
    try std.testing.expect(try consumeDefinition(after.value.object.get("result").?.object.get("body").?) == .digest_mismatch);

    const protected = try send(&app, 6, 2, 2, "create", create_args);
    defer protected.deinit();
    try failure(protected, "forbidden");

    try reopen(&app, tmp.dir);
    const reopened = try send(&app, 7, 1, null, "get", "{\"collection\":\"ubi_type_defs\",\"id\":\"demo.type\"}");
    defer reopened.deinit();
    try ok(reopened);
    try std.testing.expect(try consumeDefinition(reopened.value.object.get("result").?.object.get("body").?) == .digest_mismatch);
}

test "D04 shape definition round-trip digest and mismatch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", shape_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const after_schema = try headOf(schema_reply);

    const digest = digestHex(shape_canon);
    const create_args = try createArgs(std.testing.allocator, "ubi_shape_defs", "demo.card", &digest, shape_canon);
    defer std.testing.allocator.free(create_args);

    const created = try send(&app, 2, 1, after_schema, "create", create_args);
    defer created.deinit();
    try ok(created);
    const head = try headOf(created);

    const got = try send(&app, 3, 1, null, "get", "{\"collection\":\"ubi_shape_defs\",\"id\":\"demo.card\"}");
    defer got.deinit();
    try ok(got);
    const body = got.value.object.get("result").?.object.get("body").?;
    try std.testing.expect(std.mem.eql(u8, &digest, body.object.get("content_digest").?.string));
    try std.testing.expect(std.mem.eql(u8, shape_canon, body.object.get("canonical_json").?.string));
    try std.testing.expect(try consumeDefinition(body) == .ok);
    try std.testing.expectEqualStrings("1", body.object.get("logical_revision").?.string);
    try std.testing.expect(std.mem.indexOf(u8, body.object.get("canonical_json").?.string, "ubi.shape/2") != null);

    const quoted = try std.json.Stringify.valueAlloc(std.testing.allocator, shape_canon, .{});
    defer std.testing.allocator.free(quoted);
    const replace_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_shape_defs\",\"id\":\"demo.card\",\"expected_revision\":\"1\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",\"canonical_json\":{s}}}}}", .{quoted});
    defer std.testing.allocator.free(replace_args);
    const forged = try send(&app, 4, 1, head, "replace", replace_args);
    defer forged.deinit();
    try ok(forged);

    const after = try send(&app, 5, 1, null, "get", "{\"collection\":\"ubi_shape_defs\",\"id\":\"demo.card\"}");
    defer after.deinit();
    try ok(after);
    try std.testing.expect(try consumeDefinition(after.value.object.get("result").?.object.get("body").?) == .digest_mismatch);

    const protected = try send(&app, 6, 2, 2, "create", create_args);
    defer protected.deinit();
    try failure(protected, "forbidden");

    try reopen(&app, tmp.dir);
    const reopened = try send(&app, 7, 1, null, "get", "{\"collection\":\"ubi_shape_defs\",\"id\":\"demo.card\"}");
    defer reopened.deinit();
    try ok(reopened);
    try std.testing.expect(try consumeDefinition(reopened.value.object.get("result").?.object.get("body").?) == .digest_mismatch);
}

test "D04 lens definition round-trip digest and mismatch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", lens_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const after_schema = try headOf(schema_reply);

    const digest = digestHex(lens_canon);
    const create_args = try createArgs(std.testing.allocator, "ubi_lens_defs", "demo.lens", &digest, lens_canon);
    defer std.testing.allocator.free(create_args);

    const created = try send(&app, 2, 1, after_schema, "create", create_args);
    defer created.deinit();
    try ok(created);
    const head = try headOf(created);

    const got = try send(&app, 3, 1, null, "get", "{\"collection\":\"ubi_lens_defs\",\"id\":\"demo.lens\"}");
    defer got.deinit();
    try ok(got);
    const body = got.value.object.get("result").?.object.get("body").?;
    try std.testing.expect(std.mem.eql(u8, &digest, body.object.get("content_digest").?.string));
    try std.testing.expect(std.mem.eql(u8, lens_canon, body.object.get("canonical_json").?.string));
    try std.testing.expect(try consumeDefinition(body) == .ok);
    try std.testing.expectEqualStrings("1", body.object.get("logical_revision").?.string);
    try std.testing.expect(std.mem.indexOf(u8, body.object.get("canonical_json").?.string, "representation") != null);

    const quoted = try std.json.Stringify.valueAlloc(std.testing.allocator, lens_canon, .{});
    defer std.testing.allocator.free(quoted);
    const replace_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_lens_defs\",\"id\":\"demo.lens\",\"expected_revision\":\"1\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\",\"canonical_json\":{s}}}}}", .{quoted});
    defer std.testing.allocator.free(replace_args);
    const forged = try send(&app, 4, 1, head, "replace", replace_args);
    defer forged.deinit();
    try ok(forged);

    const after = try send(&app, 5, 1, null, "get", "{\"collection\":\"ubi_lens_defs\",\"id\":\"demo.lens\"}");
    defer after.deinit();
    try ok(after);
    try std.testing.expect(try consumeDefinition(after.value.object.get("result").?.object.get("body").?) == .digest_mismatch);

    const protected = try send(&app, 6, 2, 2, "create", create_args);
    defer protected.deinit();
    try failure(protected, "forbidden");

    try reopen(&app, tmp.dir);
    const reopened = try send(&app, 7, 1, null, "get", "{\"collection\":\"ubi_lens_defs\",\"id\":\"demo.lens\"}");
    defer reopened.deinit();
    try ok(reopened);
    try std.testing.expect(try consumeDefinition(reopened.value.object.get("result").?.object.get("body").?) == .digest_mismatch);
}

test "D04 oversized definition body refuses" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    const schema_reply = try send(&app, 1, 1, 0, "define_schema", type_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    const after_schema = try headOf(schema_reply);

    const big = try std.testing.allocator.alloc(u8, 70_000);
    defer std.testing.allocator.free(big);
    @memset(big, 'a');
    const args = try createArgs(std.testing.allocator, "ubi_type_defs", "huge", &digestHex("x"), big);
    defer std.testing.allocator.free(args);
    const reply = try send(&app, 2, 1, after_schema, "create", args);
    defer reply.deinit();
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
}

/// Enumerate unique type_def references from record bodies (export dependency closure).
fn collectTypeDefClosure(allocator: std.mem.Allocator, rows: []const Value) ![]const []const u8 {
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(allocator);
    for (rows) |row| {
        const body = row.object.get("body") orelse continue;
        const ref = body.object.get("type_def") orelse continue;
        if (ref != .string) continue;
        const gop = try seen.getOrPut(ref.string);
        if (gop.found_existing) continue;
        try out.append(allocator, ref.string);
    }
    return try out.toOwnedSlice(allocator);
}

test "D04 definition delete exposes missing and shared export closure" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();

    const schema_reply = try send(&app, 1, 1, 0, "define_schema", type_schema);
    defer schema_reply.deinit();
    try ok(schema_reply);
    var head = try headOf(schema_reply);

    const notes_schema =
        \\{"collection":"notes","schema":{"format":"3","id":"note","version":"1","fields":[
        \\{"name":"title","primitive":"string","required":true},
        \\{"name":"type_def","primitive":"string","required":true}
        \\]}}
    ;
    const notes_schema_reply = try send(&app, 2, 1, head, "define_schema", notes_schema);
    defer notes_schema_reply.deinit();
    try ok(notes_schema_reply);
    head = try headOf(notes_schema_reply);

    const digest = digestHex(canon_json);
    const create_args = try createArgs(std.testing.allocator, "ubi_type_defs", "shared.type", &digest, canon_json);
    defer std.testing.allocator.free(create_args);
    const created = try send(&app, 3, 1, head, "create", create_args);
    defer created.deinit();
    try ok(created);
    head = try headOf(created);

    const rec_a = try send(&app, 4, 1, head, "create", "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"A\",\"type_def\":\"shared.type\"}}");
    defer rec_a.deinit();
    try ok(rec_a);
    head = try headOf(rec_a);
    const rec_b = try send(&app, 5, 1, head, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"B\",\"type_def\":\"shared.type\"}}");
    defer rec_b.deinit();
    try ok(rec_b);
    head = try headOf(rec_b);

    const rows = try send(&app, 6, 1, null, "query", "{\"collection\":\"notes\",\"limit\":\"10\"}");
    defer rows.deinit();
    try ok(rows);
    const closure = try collectTypeDefClosure(std.testing.allocator, rows.value.object.get("result").?.array.items);
    defer std.testing.allocator.free(closure);
    try std.testing.expectEqual(@as(usize, 1), closure.len);
    try std.testing.expectEqualStrings("shared.type", closure[0]);

    const live_def = try send(&app, 7, 1, null, "get", "{\"collection\":\"ubi_type_defs\",\"id\":\"shared.type\"}");
    defer live_def.deinit();
    try ok(live_def);
    try std.testing.expect(try consumeDefinition(live_def.value.object.get("result").?.object.get("body").?) == .ok);

    const deleted = try send(&app, 8, 1, head, "delete", "{\"collection\":\"ubi_type_defs\",\"id\":\"shared.type\"}");
    defer deleted.deinit();
    try ok(deleted);

    const missing = try send(&app, 9, 1, null, "get", "{\"collection\":\"ubi_type_defs\",\"id\":\"shared.type\"}");
    defer missing.deinit();
    try ok(missing);
    try std.testing.expect(missing.value.object.get("result").? == .null);

    // Referencing records remain; consumers must treat the deleted def as missing,
    // not silently reinterpret. Closure still names the shared ref once.
    const after_rows = try send(&app, 10, 1, null, "query", "{\"collection\":\"notes\",\"limit\":\"10\"}");
    defer after_rows.deinit();
    try ok(after_rows);
    try std.testing.expectEqual(@as(usize, 2), after_rows.value.object.get("result").?.array.items.len);
    const after_items = after_rows.value.object.get("result").?.array.items;
    for (after_items) |row| {
        try std.testing.expectEqualStrings("shared.type", row.object.get("body").?.object.get("type_def").?.string);
    }
    const after_closure = try collectTypeDefClosure(std.testing.allocator, after_items);
    defer std.testing.allocator.free(after_closure);
    try std.testing.expectEqual(@as(usize, 1), after_closure.len);
    try std.testing.expectEqualStrings("shared.type", after_closure[0]);
    const still_missing = try send(&app, 11, 1, null, "get", "{\"collection\":\"ubi_type_defs\",\"id\":\"shared.type\"}");
    defer still_missing.deinit();
    try ok(still_missing);
    try std.testing.expect(still_missing.value.object.get("result").? == .null);
}

fn rawOn(app: *App, body: []const u8, query: bool, connection_id: u64) !Reply {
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
        .connection_id = connection_id,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

fn queryOn(app: *App, id: u8, branch: u64, operation: []const u8, args: []const u8, connection_id: u64) !Reply {
    const bytes = try envelope(app, id, branch, null, operation, args);
    defer std.testing.allocator.free(bytes);
    return rawOn(app, bytes, true, connection_id);
}

test "D07 leased source and type-def projection stays coherent after later writes" {
    // D07 allowlist: pin_snapshot + leased get of ordinary source and ubi_*_defs,
    // then release. Assembled under one lease so concurrent writes cannot mix heads.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "proj", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    defer app.deinitLeases();

    const type_schema_reply = try send(&app, 1, 1, 0, "define_schema", type_schema);
    defer type_schema_reply.deinit();
    try ok(type_schema_reply);
    var head = try headOf(type_schema_reply);

    const notes_schema =
        \\{"collection":"notes","schema":{"format":"3","id":"note","version":"1","fields":[
        \\{"name":"title","primitive":"string","required":true},
        \\{"name":"type_def","primitive":"string","required":true}
        \\]}}
    ;
    const notes_schema_reply = try send(&app, 2, 1, head, "define_schema", notes_schema);
    defer notes_schema_reply.deinit();
    try ok(notes_schema_reply);
    head = try headOf(notes_schema_reply);

    const digest = digestHex(canon_json);
    const create_def = try createArgs(std.testing.allocator, "ubi_type_defs", "proj.type", &digest, canon_json);
    defer std.testing.allocator.free(create_def);
    const def_created = try send(&app, 3, 1, head, "create", create_def);
    defer def_created.deinit();
    try ok(def_created);
    head = try headOf(def_created);

    const note_created = try send(&app, 4, 1, head, "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"alpha\",\"type_def\":\"proj.type\"}}");
    defer note_created.deinit();
    try ok(note_created);
    head = try headOf(note_created);

    const pin = try queryOn(&app, 5, 1, "pin_snapshot", "{}", 42);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    const pin_snapshot = pin.value.object.get("view").?.object.get("snapshot").?.string;

    // Mutate both source and definition after the pin.
    const replaced_note = try send(&app, 6, 1, head, "replace", "{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"1\",\"body\":{\"title\":\"beta\",\"type_def\":\"proj.type\"}}");
    defer replaced_note.deinit();
    try ok(replaced_note);
    head = try headOf(replaced_note);

    const forged_digest = digestHex("{\"fields\":[{\"name\":\"title\",\"unit\":\"forged\"}]}");
    const replace_def_args = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"collection\":\"ubi_type_defs\",\"id\":\"proj.type\",\"expected_revision\":\"1\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"{s}\",\"canonical_json\":\"{{\\\"fields\\\":[{{\\\"name\\\":\\\"title\\\",\\\"unit\\\":\\\"forged\\\"}}]}}\"}}}}",
        .{forged_digest},
    );
    defer std.testing.allocator.free(replace_def_args);
    const def_replaced = try send(&app, 7, 1, head, "replace", replace_def_args);
    defer def_replaced.deinit();
    try ok(def_replaced);

    // Live reads see the new values.
    const live_note = try send(&app, 8, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer live_note.deinit();
    try ok(live_note);
    try std.testing.expectEqualStrings("beta", live_note.value.object.get("result").?.object.get("body").?.object.get("title").?.string);

    // Leased projection: source + definition from the same pin — still alpha + original digest.
    const note_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"n1\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(note_args);
    const pinned_note = try queryOn(&app, 9, 1, "get", note_args, 42);
    defer pinned_note.deinit();
    try ok(pinned_note);
    try std.testing.expectEqualStrings("alpha", pinned_note.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    try std.testing.expectEqualStrings(pin_snapshot, pinned_note.value.object.get("view").?.object.get("snapshot").?.string);

    const def_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_type_defs\",\"id\":\"proj.type\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(def_args);
    const pinned_def = try queryOn(&app, 10, 1, "get", def_args, 42);
    defer pinned_def.deinit();
    try ok(pinned_def);
    try std.testing.expectEqualStrings(pin_snapshot, pinned_def.value.object.get("view").?.object.get("snapshot").?.string);
    const body = pinned_def.value.object.get("result").?.object.get("body").?;
    try std.testing.expectEqualStrings(&digest, body.object.get("content_digest").?.string);
    try std.testing.expect(try consumeDefinition(body) == .ok);

    // Release then leased get fails closed.
    const release_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(release_args);
    const released = try queryOn(&app, 11, 1, "release", release_args, 42);
    defer released.deinit();
    try ok(released);

    const after_release = try queryOn(&app, 12, 1, "get", note_args, 42);
    defer after_release.deinit();
    try std.testing.expect(!after_release.value.object.get("ok").?.bool);
    const code = after_release.value.object.get("error").?.object.get("code").?.string;
    try std.testing.expect(std.mem.eql(u8, code, "lease_expired") or std.mem.eql(u8, code, "unknown_lease"));
}

test "D07 leased source shape and lens projection stays coherent after later writes" {
    // Same-lease matrix for ubi_shape_defs + ubi_lens_defs alongside source + type.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "shapeproj", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16 };
    defer app.deinitLeases();

    const type_schema_reply = try send(&app, 1, 1, 0, "define_schema", type_schema);
    defer type_schema_reply.deinit();
    try ok(type_schema_reply);
    var head = try headOf(type_schema_reply);

    const shape_schema_reply = try send(&app, 2, 1, head, "define_schema", shape_schema);
    defer shape_schema_reply.deinit();
    try ok(shape_schema_reply);
    head = try headOf(shape_schema_reply);

    const lens_schema_reply = try send(&app, 3, 1, head, "define_schema", lens_schema);
    defer lens_schema_reply.deinit();
    try ok(lens_schema_reply);
    head = try headOf(lens_schema_reply);

    const notes_schema =
        \\{"collection":"notes","schema":{"format":"3","id":"note","version":"1","fields":[
        \\{"name":"title","primitive":"string","required":true},
        \\{"name":"type_def","primitive":"string","required":true},
        \\{"name":"shape_def","primitive":"string","required":true},
        \\{"name":"lens_def","primitive":"string","required":true}
        \\]}}
    ;
    const notes_schema_reply = try send(&app, 4, 1, head, "define_schema", notes_schema);
    defer notes_schema_reply.deinit();
    try ok(notes_schema_reply);
    head = try headOf(notes_schema_reply);

    const type_digest = digestHex(canon_json);
    const shape_digest = digestHex(shape_canon);
    const lens_digest = digestHex(lens_canon);

    const create_type = try createArgs(std.testing.allocator, "ubi_type_defs", "proj.type", &type_digest, canon_json);
    defer std.testing.allocator.free(create_type);
    const type_created = try send(&app, 5, 1, head, "create", create_type);
    defer type_created.deinit();
    try ok(type_created);
    head = try headOf(type_created);

    const create_shape = try createArgs(std.testing.allocator, "ubi_shape_defs", "proj.card", &shape_digest, shape_canon);
    defer std.testing.allocator.free(create_shape);
    const shape_created = try send(&app, 6, 1, head, "create", create_shape);
    defer shape_created.deinit();
    try ok(shape_created);
    head = try headOf(shape_created);

    const create_lens = try createArgs(std.testing.allocator, "ubi_lens_defs", "proj.lens", &lens_digest, lens_canon);
    defer std.testing.allocator.free(create_lens);
    const lens_created = try send(&app, 7, 1, head, "create", create_lens);
    defer lens_created.deinit();
    try ok(lens_created);
    head = try headOf(lens_created);

    const note_created = try send(&app, 8, 1, head, "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"alpha\",\"type_def\":\"proj.type\",\"shape_def\":\"proj.card\",\"lens_def\":\"proj.lens\"}}");
    defer note_created.deinit();
    try ok(note_created);
    head = try headOf(note_created);

    const pin = try queryOn(&app, 9, 1, "pin_snapshot", "{}", 43);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    const pin_snapshot = pin.value.object.get("view").?.object.get("snapshot").?.string;

    const replaced_note = try send(&app, 10, 1, head, "replace", "{\"collection\":\"notes\",\"id\":\"n1\",\"expected_revision\":\"1\",\"body\":{\"title\":\"beta\",\"type_def\":\"proj.type\",\"shape_def\":\"proj.card\",\"lens_def\":\"proj.lens\"}}");
    defer replaced_note.deinit();
    try ok(replaced_note);
    head = try headOf(replaced_note);

    const forged_shape = digestHex("{\"language\":\"ubi.shape/2\",\"primitive\":\"card\",\"bindings\":[],\"fallback\":\"readable_record\",\"actions\":[]}");
    const replace_shape_args = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"collection\":\"ubi_shape_defs\",\"id\":\"proj.card\",\"expected_revision\":\"1\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"{s}\",\"canonical_json\":\"{{\\\"language\\\":\\\"ubi.shape/2\\\",\\\"primitive\\\":\\\"card\\\",\\\"bindings\\\":[],\\\"fallback\\\":\\\"readable_record\\\",\\\"actions\\\":[]}}\"}}}}",
        .{forged_shape},
    );
    defer std.testing.allocator.free(replace_shape_args);
    const shape_replaced = try send(&app, 11, 1, head, "replace", replace_shape_args);
    defer shape_replaced.deinit();
    try ok(shape_replaced);
    head = try headOf(shape_replaced);

    const forged_lens = digestHex("{\"representation\":\"list\",\"density\":\"compact\",\"emphasis\":[],\"palette\":\"warn\",\"accessibility\":{\"reduce_motion\":true}}");
    const replace_lens_args = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"collection\":\"ubi_lens_defs\",\"id\":\"proj.lens\",\"expected_revision\":\"1\",\"body\":{{\"logical_revision\":\"1\",\"content_digest\":\"{s}\",\"canonical_json\":\"{{\\\"representation\\\":\\\"list\\\",\\\"density\\\":\\\"compact\\\",\\\"emphasis\\\":[],\\\"palette\\\":\\\"warn\\\",\\\"accessibility\\\":{{\\\"reduce_motion\\\":true}}}}\"}}}}",
        .{forged_lens},
    );
    defer std.testing.allocator.free(replace_lens_args);
    const lens_replaced = try send(&app, 12, 1, head, "replace", replace_lens_args);
    defer lens_replaced.deinit();
    try ok(lens_replaced);

    const live_note = try send(&app, 13, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    defer live_note.deinit();
    try ok(live_note);
    try std.testing.expectEqualStrings("beta", live_note.value.object.get("result").?.object.get("body").?.object.get("title").?.string);

    const live_shape = try send(&app, 20, 1, null, "get", "{\"collection\":\"ubi_shape_defs\",\"id\":\"proj.card\"}");
    defer live_shape.deinit();
    try ok(live_shape);
    try std.testing.expectEqualStrings(&forged_shape, live_shape.value.object.get("result").?.object.get("body").?.object.get("content_digest").?.string);

    const live_lens = try send(&app, 21, 1, null, "get", "{\"collection\":\"ubi_lens_defs\",\"id\":\"proj.lens\"}");
    defer live_lens.deinit();
    try ok(live_lens);
    try std.testing.expectEqualStrings(&forged_lens, live_lens.value.object.get("result").?.object.get("body").?.object.get("content_digest").?.string);

    const note_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"n1\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(note_args);
    const pinned_note = try queryOn(&app, 14, 1, "get", note_args, 43);
    defer pinned_note.deinit();
    try ok(pinned_note);
    try std.testing.expectEqualStrings("alpha", pinned_note.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    try std.testing.expectEqualStrings(pin_snapshot, pinned_note.value.object.get("view").?.object.get("snapshot").?.string);

    const type_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_type_defs\",\"id\":\"proj.type\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(type_args);
    const pinned_type = try queryOn(&app, 15, 1, "get", type_args, 43);
    defer pinned_type.deinit();
    try ok(pinned_type);
    try std.testing.expectEqualStrings(pin_snapshot, pinned_type.value.object.get("view").?.object.get("snapshot").?.string);
    try std.testing.expectEqualStrings(&type_digest, pinned_type.value.object.get("result").?.object.get("body").?.object.get("content_digest").?.string);
    try std.testing.expect(try consumeDefinition(pinned_type.value.object.get("result").?.object.get("body").?) == .ok);

    const shape_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_shape_defs\",\"id\":\"proj.card\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(shape_args);
    const pinned_shape = try queryOn(&app, 16, 1, "get", shape_args, 43);
    defer pinned_shape.deinit();
    try ok(pinned_shape);
    try std.testing.expectEqualStrings(pin_snapshot, pinned_shape.value.object.get("view").?.object.get("snapshot").?.string);
    try std.testing.expectEqualStrings(&shape_digest, pinned_shape.value.object.get("result").?.object.get("body").?.object.get("content_digest").?.string);
    try std.testing.expect(try consumeDefinition(pinned_shape.value.object.get("result").?.object.get("body").?) == .ok);

    const lens_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"ubi_lens_defs\",\"id\":\"proj.lens\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(lens_args);
    const pinned_lens = try queryOn(&app, 17, 1, "get", lens_args, 43);
    defer pinned_lens.deinit();
    try ok(pinned_lens);
    try std.testing.expectEqualStrings(pin_snapshot, pinned_lens.value.object.get("view").?.object.get("snapshot").?.string);
    try std.testing.expectEqualStrings(&lens_digest, pinned_lens.value.object.get("result").?.object.get("body").?.object.get("content_digest").?.string);
    try std.testing.expect(try consumeDefinition(pinned_lens.value.object.get("result").?.object.get("body").?) == .ok);

    const release_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(release_args);
    const released = try queryOn(&app, 18, 1, "release", release_args, 43);
    defer released.deinit();
    try ok(released);

    const after_release = try queryOn(&app, 19, 1, "get", shape_args, 43);
    defer after_release.deinit();
    try std.testing.expect(!after_release.value.object.get("ok").?.bool);
    const code = after_release.value.object.get("error").?.object.get("code").?.string;
    try std.testing.expect(std.mem.eql(u8, code, "lease_expired") or std.mem.eql(u8, code, "unknown_lease"));
}
