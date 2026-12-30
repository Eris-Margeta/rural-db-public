//! Expand-only schema evolution tests (non-empty >=1000 v1 docs, per-document
//! schema_version, upcast-on-read, query on added fields, typed refusals, and
//! crash-child fault injection mid-update).

const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const evolution = rural.service_application.schema_evolution;
const PortAdapter = rural.service_application_port.Adapter;
const contracts = rural.product_contracts;
const Database = rural.database.Database;
const journal_mod = rural.journal;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const Io = std.Io;
const linux = std.os.linux;

const db_options: rural.database.Options = .{
    .journal = .{ .max_payload = 512 * 1024, .max_log_bytes = 16 * 1024 * 1024 },
};

const v1_schema_args =
    \\{"collection":"records","schema":{"format":"3","id":"record","version":"1","fields":[
    \\{"name":"title","primitive":"string","required":true,"max_len":"128"},
    \\{"name":"score","primitive":"integer","required":true,"min":"0","max":"10000"}
    \\]}}
;

const v2_schema_args =
    \\{"collection":"records","schema":{"format":"3","id":"record","version":"2","fields":[
    \\{"name":"title","primitive":"string","required":true,"max_len":"128"},
    \\{"name":"score","primitive":"integer","required":true,"min":"0","max":"10000"},
    \\{"name":"tag","primitive":"string","required":false,"max_len":"64"},
    \\{"name":"notes","primitive":"string","required":false,"nullable":true}
    \\]}}
;

const v3_schema_args =
    \\{"collection":"records","schema":{"format":"3","id":"record","version":"3","fields":[
    \\{"name":"title","primitive":"string","required":true,"max_len":"128"},
    \\{"name":"score","primitive":"integer","required":true,"min":"0","max":"10000"},
    \\{"name":"tag","primitive":"string","required":false,"max_len":"64"},
    \\{"name":"notes","primitive":"string","required":false,"nullable":true},
    \\{"name":"priority","primitive":"integer","required":false,"min":"0","max":"10"}
    \\]}}
;

fn requestIdBytes(seq: u64) [16]u8 {
    var out: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, out[8..16], seq, .big);
    out[0] = 0x5c;
    return out;
}

fn dispatchRawBytes(app: *App, io: Io, body: []const u8, is_query: bool) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = io,
        .body = body,
        .deadline = Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(30) }),
        .route = if (is_query) .query else .command,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.testing.allocator.dupe(u8, response.body);
}

fn dispatchRaw(app: *App, io: Io, body: []const u8, is_query: bool) !Reply {
    const raw = try dispatchRawBytes(app, io, body, is_query);
    defer std.testing.allocator.free(raw);
    return std.json.parseFromSlice(Value, std.testing.allocator, raw, .{ .allocate = .alloc_always });
}

fn buildEnvelope(app: *App, req_seq: u64, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const store = try app.database.status();
    const expected = if (head) |h|
        try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, store.receipt_epoch })
    else
        "";
    defer if (head != null) std.testing.allocator.free(expected);
    return std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",
        .{
            contracts.protocol,
            std.fmt.bytesToHex(store.store_id, .lower),
            std.fmt.bytesToHex(app.session_id, .lower),
            std.fmt.bytesToHex(requestIdBytes(req_seq), .lower),
            branch,
            expected,
            operation,
            args,
        },
    );
}

fn send(app: *App, req_seq: u64, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try buildEnvelope(app, req_seq, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    return dispatchRaw(app, app.database.io, bytes, head == null);
}

fn expectOk(reply: Reply) !void {
    if (!reply.value.object.get("ok").?.bool) {
        std.debug.print("unexpected failure reply: code={s}\n", .{reply.value.object.get("error").?.object.get("code").?.string});
        return error.TestUnexpectedFailure;
    }
}

fn committedHead(reply: Reply) !u64 {
    try expectOk(reply);
    return std.fmt.parseInt(u64, reply.value.object.get("receipt").?.object.get("committed_head").?.string, 10);
}

fn expectFailure(reply: Reply, code: []const u8, expect_proven: bool) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const err_obj = reply.value.object.get("error").?.object;
    try std.testing.expectEqualStrings(code, err_obj.get("code").?.string);
    try std.testing.expectEqual(expect_proven, err_obj.get("rejection_proven").?.bool);
}

fn populateV1Docs(app: *App, start_head: u64, start_req: *u64, total_docs: usize) !u64 {
    const a = std.testing.allocator;
    var head = start_head;
    var inserted: usize = 0;
    while (inserted < total_docs) {
        const batch_count = @min(@as(usize, 100), total_docs - inserted);
        var buf: std.Io.Writer.Allocating = .init(a);
        defer buf.deinit();
        try buf.writer.writeAll("{\"items\":[");
        for (0..batch_count) |j| {
            const idx = inserted + j;
            if (j != 0) try buf.writer.writeAll(",");
            try buf.writer.print(
                "{{\"operation\":\"create\",\"arguments\":{{\"collection\":\"records\",\"id\":\"rec-{d:0>4}\",\"body\":{{\"title\":\"doc-{d}\",\"score\":{d}}}}}}}",
                .{ idx, idx, idx },
            );
        }
        try buf.writer.writeAll("]}");
        start_req.* += 1;
        const reply = try send(app, start_req.*, 1, head, "batch", buf.written());
        defer reply.deinit();
        head = try committedHead(reply);
        inserted += batch_count;
    }
    return head;
}

test "expand-only v2 on 1000 v1 documents succeeds without rewrite, preserves per-document schema_version, and supports queries on added fields" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();

    var req: u64 = 1;
    const def1 = try send(&app, req, 1, 0, "define_schema", v1_schema_args);
    defer def1.deinit();
    var head = try committedHead(def1);

    // Populate >= 1000 v1 documents (DATASAFE P4).
    const v1_count: usize = 1000;
    head = try populateV1Docs(&app, head, &req, v1_count);

    // Capture raw stored bytes of sample v1 documents and journal sequence before v2.
    const seq_before_v2 = (try db.status()).sequence;
    const sample_ids = [_][]const u8{ "rec-0000", "rec-0499", "rec-0999" };
    var raw_before: [sample_ids.len][]u8 = undefined;
    {
        var snap = try db.snapshot(1, (try db.status()).context);
        defer snap.deinit();
        for (sample_ids, 0..) |doc_id, i| {
            const k = try rural.document.key(a, "records", doc_id);
            defer a.free(k);
            raw_before[i] = try a.dupe(u8, snap.get(k).?);
        }
    }
    defer for (raw_before) |bytes| a.free(bytes);

    // Define v2 (adds optional fields `tag` and `notes`) on the non-empty 1000-doc collection.
    req += 1;
    const v2_req_seq = req;
    const v2_head_before = head;
    const def2 = try send(&app, v2_req_seq, 1, v2_head_before, "define_schema", v2_schema_args);
    defer def2.deinit();
    head = try committedHead(def2);

    // Strictly one WAL commit — zero document rewrites.
    try std.testing.expectEqual(seq_before_v2 + 1, (try db.status()).sequence);
    {
        var snap = try db.snapshot(1, (try db.status()).context);
        defer snap.deinit();
        for (sample_ids, 0..) |doc_id, i| {
            const k = try rural.document.key(a, "records", doc_id);
            defer a.free(k);
            try std.testing.expectEqualStrings(raw_before[i], snap.get(k).?);
        }
    }

    // get_schema reflects v2 and view stamp carries schema_version "2".
    req += 1;
    const schema_read = try send(&app, req, 1, null, "get_schema", "{\"collection\":\"records\"}");
    defer schema_read.deinit();
    try expectOk(schema_read);
    try std.testing.expectEqualStrings("2", schema_read.value.object.get("result").?.object.get("version").?.string);
    try std.testing.expectEqual(@as(usize, 4), schema_read.value.object.get("result").?.object.get("fields").?.array.items.len);
    try std.testing.expectEqualStrings("2", schema_read.value.object.get("view").?.object.get("schema_version").?.string);

    // Verify all 1000 v1 documents remain readable with per-document schema_version "1"
    // and view.schema_version "2".
    for (0..v1_count) |idx| {
        var args_buf: [96]u8 = undefined;
        const get_args = try std.fmt.bufPrint(&args_buf, "{{\"collection\":\"records\",\"id\":\"rec-{d:0>4}\"}}", .{idx});
        req += 1;
        const got = try send(&app, req, 1, null, "get", get_args);
        defer got.deinit();
        try expectOk(got);
        const doc = got.value.object.get("result").?.object;
        try std.testing.expectEqualStrings("1", doc.get("schema_version").?.string);
        try std.testing.expectEqualStrings("1", doc.get("revision").?.string);
        const body = doc.get("body").?.object;
        try std.testing.expect(body.get("tag") == null);
        try std.testing.expect(body.get("notes") == null);
        var title_buf: [32]u8 = undefined;
        const expected_title = try std.fmt.bufPrint(&title_buf, "doc-{d}", .{idx});
        try std.testing.expectEqualStrings(expected_title, body.get("title").?.string);
        try std.testing.expectEqualStrings("2", got.value.object.get("view").?.object.get("schema_version").?.string);
    }

    // ServicePort adapter also sees view.schema_version == 2 and per-document schema_version "1".
    {
        var adapter = PortAdapter.init(&app);
        defer adapter.deinit();
        const port = adapter.detailedPort();
        const scope: contracts.CredentialScope = .{
            .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true },
        };
        const outcome = port.query(port.context, scope, requestIdBytes(req + 1), .{
            .branch_id = 1,
            .collection = "records",
            .predicates = &.{.{ .eq = .{ .field = "id", .value = "rec-0000" } }},
            .limit = 1,
        });
        req += 1;
        try std.testing.expect(outcome == .view);
        defer port.release(port.context, outcome.view);
        try std.testing.expectEqual(@as(u64, 2), outcome.view.stamp.schema_version);
        try std.testing.expectEqual(@as(usize, 1), outcome.view.records.len);
        try std.testing.expect(std.mem.indexOf(u8, outcome.view.records[0], "\"schema_version\":\"1\"") != null);
    }

    // Query on new field `tag` before any v2 document sets it returns 0 rows cleanly.
    req += 1;
    const empty_tag_q = try send(&app, req, 1, null, "query", "{\"collection\":\"records\",\"predicates\":[{\"operator\":\"exists\",\"field\":\"tag\"}]}");
    defer empty_tag_q.deinit();
    try expectOk(empty_tag_q);
    try std.testing.expectEqual(@as(usize, 0), empty_tag_q.value.object.get("result").?.array.items.len);
    try std.testing.expectEqualStrings("2", empty_tag_q.value.object.get("view").?.object.get("schema_version").?.string);

    // Create v2 documents (with and without the new optional fields).
    req += 1;
    const c1 = try send(&app, req, 1, head, "create", "{\"collection\":\"records\",\"id\":\"v2-urgent\",\"body\":{\"title\":\"alert\",\"score\":99,\"tag\":\"urgent\",\"notes\":null}}");
    defer c1.deinit();
    head = try committedHead(c1);

    req += 1;
    const c2 = try send(&app, req, 1, head, "create", "{\"collection\":\"records\",\"id\":\"v2-plain\",\"body\":{\"title\":\"plain\",\"score\":10}}");
    defer c2.deinit();
    head = try committedHead(c2);

    // Bad type for new optional field is refused with rejection_proven=true.
    req += 1;
    const bad_v2 = try send(&app, req, 1, head, "create", "{\"collection\":\"records\",\"id\":\"v2-bad\",\"body\":{\"title\":\"bad\",\"score\":1,\"tag\":123}}");
    defer bad_v2.deinit();
    try expectFailure(bad_v2, "invalid_request", true);

    // Query on new field `tag` == "urgent" finds only `v2-urgent` with schema_version "2".
    req += 1;
    const eq_tag = try send(&app, req, 1, null, "query", "{\"collection\":\"records\",\"predicates\":[{\"operator\":\"eq\",\"field\":\"tag\",\"value\":\"urgent\"}]}");
    defer eq_tag.deinit();
    try expectOk(eq_tag);
    const eq_rows = eq_tag.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), eq_rows.len);
    try std.testing.expectEqualStrings("v2-urgent", eq_rows[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("2", eq_rows[0].object.get("schema_version").?.string);
    try std.testing.expectEqualStrings("urgent", eq_rows[0].object.get("body").?.object.get("tag").?.string);

    // Patching one v1 document upgrades only that document to schema_version "2".
    req += 1;
    const patched = try send(&app, req, 1, head, "merge_patch", "{\"collection\":\"records\",\"id\":\"rec-0000\",\"expected_revision\":\"1\",\"set\":{\"tag\":\"promoted\"}}");
    defer patched.deinit();
    head = try committedHead(patched);

    req += 1;
    const exists_tag = try send(&app, req, 1, null, "query", "{\"collection\":\"records\",\"predicates\":[{\"operator\":\"exists\",\"field\":\"tag\"}],\"sort\":{\"field\":\"tag\"}}");
    defer exists_tag.deinit();
    try expectOk(exists_tag);
    const exists_rows = exists_tag.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), exists_rows.len);
    try std.testing.expectEqualStrings("rec-0000", exists_rows[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("2", exists_rows[0].object.get("schema_version").?.string);
    try std.testing.expectEqualStrings("v2-urgent", exists_rows[1].object.get("id").?.string);
    try std.testing.expectEqualStrings("2", exists_rows[1].object.get("schema_version").?.string);

    // Projection query across mixed v1 and v2 documents preserves per-document schema_version.
    req += 1;
    const proj_q = try send(&app, req, 1, null, "query", "{\"collection\":\"records\",\"predicates\":[{\"operator\":\"lte\",\"field\":\"score\",\"value\":1}],\"projection\":[\"title\",\"tag\"],\"sort\":{\"field\":\"title\"}}");
    defer proj_q.deinit();
    try expectOk(proj_q);
    const proj_rows = proj_q.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), proj_rows.len);
    // rec-0000 was patched to v2; rec-0001 stayed v1.
    try std.testing.expectEqualStrings("rec-0000", proj_rows[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("2", proj_rows[0].object.get("schema_version").?.string);
    try std.testing.expectEqualStrings("promoted", proj_rows[0].object.get("body").?.object.get("tag").?.string);
    try std.testing.expectEqualStrings("rec-0001", proj_rows[1].object.get("id").?.string);
    try std.testing.expectEqualStrings("1", proj_rows[1].object.get("schema_version").?.string);
    try std.testing.expect(proj_rows[1].object.get("body").?.object.get("tag") == null);

    // Chained evolution v2 -> v3 works without rewriting v1 or v2 docs.
    req += 1;
    const def3 = try send(&app, req, 1, head, "define_schema", v3_schema_args);
    defer def3.deinit();
    head = try committedHead(def3);

    req += 1;
    const c3 = try send(&app, req, 1, head, "create", "{\"collection\":\"records\",\"id\":\"v3-high\",\"body\":{\"title\":\"prio\",\"score\":500,\"priority\":9}}");
    defer c3.deinit();
    head = try committedHead(c3);

    req += 1;
    const prio_q = try send(&app, req, 1, null, "query", "{\"collection\":\"records\",\"predicates\":[{\"operator\":\"gte\",\"field\":\"priority\",\"value\":5}]}");
    defer prio_q.deinit();
    try expectOk(prio_q);
    try std.testing.expectEqual(@as(usize, 1), prio_q.value.object.get("result").?.array.items.len);
    try std.testing.expectEqualStrings("3", prio_q.value.object.get("result").?.array.items[0].object.get("schema_version").?.string);
    try std.testing.expectEqualStrings("3", prio_q.value.object.get("view").?.object.get("schema_version").?.string);

    // Reopen database: v3 schema, mixed v1/v2/v3 docs, and exact-identity replay of v2 all survive.
    db.close();
    db = try Database.open(a, std.testing.io, tmp.dir, "store", db_options);
    app.session_id = .{2} ** 16;

    const replay_v2 = try send(&app, v2_req_seq, 1, v2_head_before, "define_schema", v2_schema_args);
    defer replay_v2.deinit();
    try expectOk(replay_v2);
    try std.testing.expect(replay_v2.value.object.get("result").?.object.get("replayed").?.bool);

    req += 1;
    const after_reopen_v1 = try send(&app, req, 1, null, "get", "{\"collection\":\"records\",\"id\":\"rec-0999\"}");
    defer after_reopen_v1.deinit();
    try expectOk(after_reopen_v1);
    try std.testing.expectEqualStrings("1", after_reopen_v1.value.object.get("result").?.object.get("schema_version").?.string);
    try std.testing.expectEqualStrings("3", after_reopen_v1.value.object.get("view").?.object.get("schema_version").?.string);
}

test "non-expand-only schema updates return typed errors and leave existing definition intact" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };

    var req: u64 = 1;
    const def1 = try send(&app, req, 1, 0, "define_schema", v1_schema_args);
    defer def1.deinit();
    var head = try committedHead(def1);

    req += 1;
    const doc1 = try send(&app, req, 1, head, "create", "{\"collection\":\"records\",\"id\":\"d1\",\"body\":{\"title\":\"keep\",\"score\":42}}");
    defer doc1.deinit();
    head = try committedHead(doc1);

    const seq_before = (try db.status()).sequence;

    const BadCase = struct {
        code: []const u8,
        args: []const u8,
    };
    const cases = [_]BadCase{
        // Remove an existing field (`score`).
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"tag\",\"primitive\":\"string\"}]}}",
        },
        // Add a required field.
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"score\",\"primitive\":\"integer\",\"required\":true,\"min\":\"0\",\"max\":\"10000\"},{\"name\":\"must_have\",\"primitive\":\"string\",\"required\":true}]}}",
        },
        // Change an existing field primitive type (`score` integer -> string).
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"score\",\"primitive\":\"string\",\"required\":true},{\"name\":\"tag\",\"primitive\":\"string\"}]}}",
        },
        // Tighten an existing field bound (`max_len` 128 -> 64).
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"64\"},{\"name\":\"score\",\"primitive\":\"integer\",\"required\":true,\"min\":\"0\",\"max\":\"10000\"},{\"name\":\"tag\",\"primitive\":\"string\"}]}}",
        },
        // Change schema `id`.
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"different\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"score\",\"primitive\":\"integer\",\"required\":true,\"min\":\"0\",\"max\":\"10000\"},{\"name\":\"tag\",\"primitive\":\"string\"}]}}",
        },
        // Non-sequential version skip (1 -> 3).
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"record\",\"version\":\"3\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"score\",\"primitive\":\"integer\",\"required\":true,\"min\":\"0\",\"max\":\"10000\"},{\"name\":\"tag\",\"primitive\":\"string\"}]}}",
        },
        // No new fields added (no-op bump).
        .{
            .code = "schema_violation",
            .args = "{\"collection\":\"records\",\"schema\":{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"score\",\"primitive\":\"integer\",\"required\":true,\"min\":\"0\",\"max\":\"10000\"}]}}",
        },
        // Re-defining existing version 1 with a new request_id returns conflict.
        .{
            .code = "conflict",
            .args = v1_schema_args,
        },
    };

    for (cases) |c| {
        req += 1;
        const reply = try send(&app, req, 1, head, "define_schema", c.args);
        defer reply.deinit();
        try expectFailure(reply, c.code, true);
        try std.testing.expectEqual(seq_before, (try db.status()).sequence);

        // Old v1 definition remains intact after every refused update.
        req += 1;
        const check_schema = try send(&app, req, 1, null, "get_schema", "{\"collection\":\"records\"}");
        defer check_schema.deinit();
        try expectOk(check_schema);
        try std.testing.expectEqualStrings("1", check_schema.value.object.get("result").?.object.get("version").?.string);
        try std.testing.expectEqual(@as(usize, 2), check_schema.value.object.get("result").?.object.get("fields").?.array.items.len);
    }

    // Apply valid v2, then refuse downgrade v2 -> v1.
    req += 1;
    const def2 = try send(&app, req, 1, head, "define_schema", v2_schema_args);
    defer def2.deinit();
    head = try committedHead(def2);
    const seq_v2 = (try db.status()).sequence;

    req += 1;
    const downgrade = try send(&app, req, 1, head, "define_schema", v1_schema_args);
    defer downgrade.deinit();
    try expectFailure(downgrade, "schema_violation", true);
    try std.testing.expectEqual(seq_v2, (try db.status()).sequence);

    req += 1;
    const still_v2 = try send(&app, req, 1, null, "get_schema", "{\"collection\":\"records\"}");
    defer still_v2.deinit();
    try expectOk(still_v2);
    try std.testing.expectEqualStrings("2", still_v2.value.object.get("result").?.object.get("version").?.string);

    // Also prove typed Zig error set directly via schema_evolution.validateExpandOnly.
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const s1 = try evolution.decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"record\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}");
    const s2_removed = try evolution.decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"tag\",\"primitive\":\"string\"}]}");
    try std.testing.expectError(error.SchemaFieldRemoved, evolution.validateExpandOnly(s1, s2_removed));
    const s2_req = try evolution.decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"record\",\"version\":\"2\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true},{\"name\":\"req\",\"primitive\":\"string\",\"required\":true}]}");
    try std.testing.expectError(error.SchemaRequiredFieldAdded, evolution.validateExpandOnly(s1, s2_req));
}

// ---- Crash-child fault injection (DATASAFE P1) ------------------------------
// Real SIGKILL of a forked child at journal write/partial-frame/pre-sync cut
// points while executing `define_schema` v1 -> v2, matching the repo's
// commit_crash_child / kv crash_test pattern.

const CrashPhase = enum {
    before_write,
    partial_frame,
    partial_header_short,
    after_write_before_sync,
};

const partial_frame_bytes: usize = 80;
const partial_header_short_bytes: usize = 16;

const CrashArm = struct {
    phase: CrashPhase,
    armed: bool = false,
    journal_handle: ?Io.File.Handle = null,
    frame_write_done: bool = false,
    underlying: Io,
};

var crash_arm: CrashArm = undefined;
var crash_vtable: Io.VTable = undefined;

fn killSelfNow() noreturn {
    _ = linux.kill(linux.getpid(), linux.SIG.KILL);
    linux.exit_group(99);
}

fn crashOpenFile(userdata: ?*anyopaque, dir: Io.Dir, sub_path: []const u8, options: Io.Dir.OpenFileOptions) Io.File.OpenError!Io.File {
    const file = try crash_arm.underlying.vtable.dirOpenFile(userdata, dir, sub_path, options);
    if (std.mem.eql(u8, sub_path, journal_mod.file_name)) crash_arm.journal_handle = file.handle;
    return file;
}

fn crashCreateFile(userdata: ?*anyopaque, dir: Io.Dir, sub_path: []const u8, options: Io.Dir.CreateFileOptions) Io.File.OpenError!Io.File {
    const file = try crash_arm.underlying.vtable.dirCreateFile(userdata, dir, sub_path, options);
    if (std.mem.eql(u8, sub_path, journal_mod.file_name)) crash_arm.journal_handle = file.handle;
    return file;
}

fn crashWritePositional(
    userdata: ?*anyopaque,
    file: Io.File,
    header: []const u8,
    data: []const []const u8,
    splat: usize,
    offset: u64,
) Io.File.WritePositionalError!usize {
    const jh = crash_arm.journal_handle orelse return crash_arm.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    if (!crash_arm.armed or file.handle != jh) {
        return crash_arm.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }
    switch (crash_arm.phase) {
        .before_write => killSelfNow(),
        .partial_frame, .partial_header_short => {
            const cut: usize = if (crash_arm.phase == .partial_frame) partial_frame_bytes else partial_header_short_bytes;
            if (header.len >= cut) {
                _ = try crash_arm.underlying.vtable.fileWritePositional(userdata, file, header[0..cut], &.{}, 1, offset);
            } else if (header.len != 0) {
                _ = try crash_arm.underlying.vtable.fileWritePositional(userdata, file, header, &.{}, 1, offset);
                const rem = cut - header.len;
                if (data.len != 0 and data[0].len >= rem) {
                    _ = try crash_arm.underlying.vtable.fileWritePositional(userdata, file, &.{}, &.{data[0][0..rem]}, 1, offset + header.len);
                }
            } else if (data.len != 0 and data[0].len >= cut) {
                _ = try crash_arm.underlying.vtable.fileWritePositional(userdata, file, &.{}, &.{data[0][0..cut]}, 1, offset);
            }
            killSelfNow();
        },
        .after_write_before_sync => {
            const written = try crash_arm.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
            crash_arm.frame_write_done = true;
            return written;
        },
    }
}

fn crashFileSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
    const jh = crash_arm.journal_handle orelse return crash_arm.underlying.vtable.fileSync(userdata, file);
    if (crash_arm.armed and file.handle == jh and crash_arm.phase == .after_write_before_sync and crash_arm.frame_write_done) {
        killSelfNow();
    }
    return crash_arm.underlying.vtable.fileSync(userdata, file);
}

fn waitChild(pid: usize) !u32 {
    var status: u32 = 0;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (std.posix.errno(waited) == .INTR) continue;
        try std.testing.expectEqual(pid, waited);
        break;
    }
    if (linux.W.IFSIGNALED(status)) return 1000 + @as(u32, @intFromEnum(linux.W.TERMSIG(status)));
    return linux.W.EXITSTATUS(status);
}

const sigkill_status: u32 = 1000 + @as(u32, @intFromEnum(linux.SIG.KILL));

fn runCrashChild(parent_dir: Io.Dir, store_name: []const u8, head: u64, req_seq: u64, phase: CrashPhase) !u32 {
    const pid = linux.fork();
    try std.testing.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        var threaded: Io.Threaded = .init_single_threaded;
        const base_io = threaded.io();
        crash_arm = .{ .phase = phase, .underlying = base_io };
        crash_vtable = base_io.vtable.*;
        crash_vtable.dirOpenFile = crashOpenFile;
        crash_vtable.dirCreateFile = crashCreateFile;
        crash_vtable.fileWritePositional = crashWritePositional;
        crash_vtable.fileSync = crashFileSync;
        const fault_io: Io = .{ .userdata = base_io.userdata, .vtable = &crash_vtable };

        const alloc = std.heap.page_allocator;
        var db = Database.open(alloc, fault_io, parent_dir, store_name, db_options) catch linux.exit_group(90);
        var app: App = .{ .database = &db, .session_id = .{9} ** 16 };
        const store = db.status() catch linux.exit_group(91);
        const body = std.fmt.allocPrint(
            alloc,
            "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"operation\":\"define_schema\",\"arguments\":{s}}}",
            .{
                contracts.protocol,
                std.fmt.bytesToHex(store.store_id, .lower),
                std.fmt.bytesToHex(app.session_id, .lower),
                store.receipt_epoch,
                std.fmt.bytesToHex(requestIdBytes(req_seq), .lower),
                head,
                v2_schema_args,
            },
        ) catch linux.exit_group(92);

        crash_arm.armed = true;
        var arena = std.heap.ArenaAllocator.init(alloc);
        _ = App.dispatch(&app, .{
            .allocator = arena.allocator(),
            .io = fault_io,
            .body = body,
            .deadline = Io.Clock.Timestamp.now(fault_io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
            .route = .command,
            .principal_id = "owner",
            .can_write = true,
        }) catch linux.exit_group(93);
        linux.exit_group(0);
    }
    return waitChild(pid);
}

fn verifyAllV1DocsIntact(app: *App, req: *u64, count: usize, expected_view_schema: []const u8) !void {
    for (0..count) |idx| {
        var args_buf: [96]u8 = undefined;
        const get_args = try std.fmt.bufPrint(&args_buf, "{{\"collection\":\"records\",\"id\":\"rec-{d:0>4}\"}}", .{idx});
        req.* += 1;
        const got = try send(app, req.*, 1, null, "get", get_args);
        defer got.deinit();
        try expectOk(got);
        const doc = got.value.object.get("result").?.object;
        try std.testing.expectEqualStrings("1", doc.get("schema_version").?.string);
        try std.testing.expectEqualStrings("1", doc.get("revision").?.string);
        var title_buf: [32]u8 = undefined;
        const expected_title = try std.fmt.bufPrint(&title_buf, "doc-{d}", .{idx});
        try std.testing.expectEqualStrings(expected_title, doc.get("body").?.object.get("title").?.string);
        try std.testing.expectEqualStrings(expected_view_schema, got.value.object.get("view").?.object.get("schema_version").?.string);
    }
}

test "crash-child SIGKILL mid schema update leaves v1 definition and all documents intact" {
    const a = std.testing.allocator;
    const phases = [_]CrashPhase{ .before_write, .partial_frame, .partial_header_short, .after_write_before_sync };
    const doc_count: usize = 120;

    for (phases, 0..) |phase, phase_idx| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const store_name = "crash-store";
        var req: u64 = 1;
        var head: u64 = 0;
        var seq_before_crash: u64 = 0;
        {
            var db = try Database.open(a, std.testing.io, tmp.dir, store_name, db_options);
            defer db.close();
            try rural.service_profile.bootstrap(&db);
            var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
            const def1 = try send(&app, req, 1, 0, "define_schema", v1_schema_args);
            defer def1.deinit();
            head = try committedHead(def1);
            head = try populateV1Docs(&app, head, &req, doc_count);
            seq_before_crash = (try db.status()).sequence;
        }

        // Fork child and SIGKILL mid-update at `phase`.
        const crash_req = req + 100 + phase_idx;
        const status = try runCrashChild(tmp.dir, store_name, head, crash_req, phase);
        try std.testing.expectEqual(sigkill_status, status);

        if (phase == .partial_header_short) {
            // Sub-24-byte torn header safely refuses automatic open without
            // mutating the journal; all committed v1 frames up to seq_before_crash remain valid.
            try std.testing.expectError(error.RecoveryRequired, Database.open(a, std.testing.io, tmp.dir, store_name, db_options));
            var repair_opts = db_options;
            repair_opts.journal.torn_tail = .repair_unacknowledged;
            try std.testing.expectError(error.RecoveryRequired, Database.open(a, std.testing.io, tmp.dir, store_name, repair_opts));
            var j = try journal_mod.Journal.open(a, std.testing.io, tmp.dir, store_name, db_options.journal);
            defer j.close();
            try std.testing.expect(j.recovery == .required);
            try std.testing.expectEqual(seq_before_crash, j.recovery.required.last_sequence);
            continue;
        }

        // Reopen in parent and verify recovery invariants.
        var reopen_options = db_options;
        if (phase == .partial_frame) {
            // Torn unacknowledged WAL frame is detected under default `.refuse`,
            // then cleanly truncated under `.repair_unacknowledged`.
            try std.testing.expectError(error.RecoveryRequired, Database.open(a, std.testing.io, tmp.dir, store_name, db_options));
            reopen_options.journal.torn_tail = .repair_unacknowledged;
        }
        var db = try Database.open(a, std.testing.io, tmp.dir, store_name, reopen_options);
        defer db.close();
        var app: App = .{ .database = &db, .session_id = .{3} ** 16 };

        req += 1;
        const schema_after = try send(&app, req, 1, null, "get_schema", "{\"collection\":\"records\"}");
        defer schema_after.deinit();
        try expectOk(schema_after);
        const version_after = schema_after.value.object.get("result").?.object.get("version").?.string;

        if (phase == .before_write or phase == .partial_frame) {
            // Torn or unwritten WAL frame MUST roll back cleanly to v1.
            try std.testing.expectEqualStrings("1", version_after);
            try std.testing.expectEqual(@as(usize, 2), schema_after.value.object.get("result").?.object.get("fields").?.array.items.len);
            try std.testing.expectEqual(seq_before_crash, (try db.status()).sequence);
            try verifyAllV1DocsIntact(&app, &req, doc_count, "1");

            // After crash recovery, a clean v2 update succeeds cleanly.
            req += 1;
            const retry_v2 = try send(&app, req, 1, head, "define_schema", v2_schema_args);
            defer retry_v2.deinit();
            _ = try committedHead(retry_v2);
            try verifyAllV1DocsIntact(&app, &req, doc_count, "2");
        } else {
            // after_write_before_sync: atomic all-or-nothing (complete v1 or complete v2),
            // never corrupt, and all v1 documents remain intact.
            try std.testing.expect(std.mem.eql(u8, version_after, "1") or std.mem.eql(u8, version_after, "2"));
            try verifyAllV1DocsIntact(&app, &req, doc_count, version_after);
        }
    }
}

const SyncFault = struct {
    threadlocal var target: ?Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (target == file.handle) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "in-process sync failure mid schema update reports outcome_unknown and preserves v1 snapshot until recovery" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const fault_io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(a, fault_io, tmp.dir, "sync-store", db_options);
    defer db.close();
    defer SyncFault.target = null;
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };

    var req: u64 = 1;
    const def1 = try send(&app, req, 1, 0, "define_schema", v1_schema_args);
    defer def1.deinit();
    var head = try committedHead(def1);

    req += 1;
    const c1 = try send(&app, req, 1, head, "create", "{\"collection\":\"records\",\"id\":\"rec-0000\",\"body\":{\"title\":\"doc-0\",\"score\":7}}");
    defer c1.deinit();
    head = try committedHead(c1);

    req += 1;
    const v2_envelope = try buildEnvelope(&app, req, 1, head, "define_schema", v2_schema_args);
    defer a.free(v2_envelope);

    SyncFault.target = db.backend.wal.journal.file.handle;
    const failed = try dispatchRaw(&app, fault_io, v2_envelope, false);
    defer failed.deinit();
    try expectFailure(failed, "outcome_unknown", false);
    try std.testing.expect((try db.status()).recovery_required);

    // Published snapshot still holds v1 definition intact.
    {
        var snap = try db.snapshot(1, (try db.status()).context);
        defer snap.deinit();
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const loaded = try evolution.load(arena.allocator(), &snap, "records");
        try std.testing.expectEqual(@as(u64, 1), loaded.version);
    }

    // Reopen without fault and retry the exact same identity.
    SyncFault.target = null;
    db.close();
    db = try Database.open(a, fault_io, tmp.dir, "sync-store", db_options);
    const recovered = try dispatchRaw(&app, fault_io, v2_envelope, false);
    defer recovered.deinit();
    try expectOk(recovered);

    req += 1;
    const doc_after = try send(&app, req, 1, null, "get", "{\"collection\":\"records\",\"id\":\"rec-0000\"}");
    defer doc_after.deinit();
    try expectOk(doc_after);
    try std.testing.expectEqualStrings("1", doc_after.value.object.get("result").?.object.get("schema_version").?.string);
    try std.testing.expectEqualStrings("2", doc_after.value.object.get("view").?.object.get("schema_version").?.string);
}

test "v2 collection supports collection_feed open/poll, snapshot/public inventory, and client view decode" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "surfaces-store", db_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{3} ** 16 };
    defer app.deinitLeases();

    var req: u64 = 1;
    const def1 = try send(&app, req, 1, 0, "define_schema", v1_schema_args);
    defer def1.deinit();
    var head = try committedHead(def1);

    req += 1;
    const seed = try send(&app, req, 1, head, "batch",
        \\{"items":[
        \\{"operation":"create","arguments":{"collection":"records","id":"rec-0","body":{"title":"zero","score":10}}},
        \\{"operation":"create","arguments":{"collection":"records","id":"rec-1","body":{"title":"one","score":20}}}
        \\]}
    );
    defer seed.deinit();
    head = try committedHead(seed);

    // Open a v1 collection feed before evolution.
    req += 1;
    const v1_feed = try send(&app, req, 1, null, "collection_feed_open", "{\"collection\":\"records\"}");
    defer v1_feed.deinit();
    try expectOk(v1_feed);
    const v1_cursor = try a.dupe(u8, v1_feed.value.object.get("result").?.object.get("cursor").?.string);
    defer a.free(v1_cursor);
    try std.testing.expectEqualStrings("1", v1_feed.value.object.get("view").?.object.get("schema_version").?.string);

    // Evolve collection schema to v2.
    req += 1;
    const def2 = try send(&app, req, 1, head, "define_schema", v2_schema_args);
    defer def2.deinit();
    head = try committedHead(def2);

    // Prior v1 feed cursor is invalidated by the schema digest change.
    req += 1;
    const stale_poll_args = try std.fmt.allocPrint(a, "{{\"collection\":\"records\",\"cursor\":\"{s}\"}}", .{v1_cursor});
    defer a.free(stale_poll_args);
    const stale_poll = try send(&app, req, 1, null, "collection_feed_poll", stale_poll_args);
    defer stale_poll.deinit();
    try expectFailure(stale_poll, "stale_cursor", false);

    // Opening a fresh feed on the v2 collection succeeds with existing v1 documents.
    req += 1;
    const v2_feed = try send(&app, req, 1, null, "collection_feed_open", "{\"collection\":\"records\"}");
    defer v2_feed.deinit();
    try expectOk(v2_feed);
    try std.testing.expectEqualStrings("2", v2_feed.value.object.get("view").?.object.get("schema_version").?.string);
    const v2_feed_res = v2_feed.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("snapshot", v2_feed_res.get("kind").?.string);
    const v2_feed_docs = v2_feed_res.get("documents").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), v2_feed_docs.len);
    for (v2_feed_docs) |doc_val| {
        try std.testing.expectEqualStrings("1", doc_val.object.get("schema_version").?.string);
    }
    const v2_cursor = try a.dupe(u8, v2_feed_res.get("cursor").?.string);
    defer a.free(v2_cursor);

    // Write a new v2 doc and patch one v1 doc, then poll the v2 feed.
    req += 1;
    const v2_write = try send(&app, req, 1, head, "batch",
        \\{"items":[
        \\{"operation":"create","arguments":{"collection":"records","id":"rec-2","body":{"title":"two","score":30,"tag":"fresh"}}},
        \\{"operation":"merge_patch","arguments":{"collection":"records","id":"rec-0","expected_revision":"1","set":{"tag":"upgraded"}}}
        \\]}
    );
    defer v2_write.deinit();
    head = try committedHead(v2_write);

    req += 1;
    const poll_args = try std.fmt.allocPrint(a, "{{\"collection\":\"records\",\"cursor\":\"{s}\"}}", .{v2_cursor});
    defer a.free(poll_args);
    const polled = try send(&app, req, 1, null, "collection_feed_poll", poll_args);
    defer polled.deinit();
    try expectOk(polled);
    try std.testing.expectEqualStrings("2", polled.value.object.get("view").?.object.get("schema_version").?.string);
    const poll_res = polled.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("changes", poll_res.get("kind").?.string);
    const txns = poll_res.get("transactions").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), txns.len);
    const changes = txns[0].object.get("changes").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), changes.len);
    for (changes) |chg| {
        try std.testing.expectEqualStrings("2", chg.object.get("schema_version").?.string);
    }

    req += 1;
    const rel_args = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\"}}", .{poll_res.get("cursor").?.string});
    defer a.free(rel_args);
    const released = try send(&app, req, 1, null, "collection_feed_release", rel_args);
    defer released.deinit();
    try expectOk(released);

    // Snapshot inventory over the v2 store succeeds.
    {
        var snap = try db.snapshot(1, (try db.status()).context);
        defer snap.deinit();
        var page = try rural.snapshot_inventory.collectionPage(a, &snap, .{ .branch_id = 1 }, .{});
        defer page.deinit();
        try std.testing.expect(page.complete);
        try std.testing.expectEqual(@as(usize, 1), page.rows.items.len);
        try std.testing.expectEqualStrings("records", page.rows.items[0].collection);
        try std.testing.expect(page.rows.items[0].schema_present);
        try std.testing.expect(page.rows.items[0].documents_present);
    }

    // Public inventory (collections + schemas streams) over the v2 store succeeds.
    {
        req += 1;
        const inv_open = try send(&app, req, 1, null, "inventory_open", "{}");
        defer inv_open.deinit();
        try expectOk(inv_open);
        const inv_handle = try a.dupe(u8, inv_open.value.object.get("result").?.object.get("handle").?.string);
        defer a.free(inv_handle);

        req += 1;
        const cols_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"collections\",\"continuation\":null}}", .{inv_handle});
        defer a.free(cols_args);
        const cols_page = try send(&app, req, 1, null, "inventory_page", cols_args);
        defer cols_page.deinit();
        try expectOk(cols_page);
        const cols_rows = cols_page.value.object.get("result").?.object.get("rows").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), cols_rows.len);
        try std.testing.expectEqualStrings("records", cols_rows[0].object.get("collection").?.string);
        try std.testing.expect(cols_rows[0].object.get("schema_present").?.bool);

        req += 1;
        const sch_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"schemas\",\"collection\":\"records\",\"continuation\":null}}", .{inv_handle});
        defer a.free(sch_args);
        const sch_page = try send(&app, req, 1, null, "inventory_page", sch_args);
        defer sch_page.deinit();
        try expectOk(sch_page);
        const sch_rows = sch_page.value.object.get("result").?.object.get("rows").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), sch_rows.len);
        const b64 = sch_rows[0].object.get("encoded_base64").?.string;
        const raw_schema = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(b64));
        defer a.free(raw_schema);
        try std.base64.standard.Decoder.decode(raw_schema, b64);
        var dec_arena = std.heap.ArenaAllocator.init(a);
        defer dec_arena.deinit();
        const inv_def = try rural.schema_catalog.decode(dec_arena.allocator(), raw_schema);
        try std.testing.expectEqual(@as(u64, 2), inv_def.version);

        req += 1;
        const inv_rel_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\"}}", .{inv_handle});
        defer a.free(inv_rel_args);
        const inv_rel = try send(&app, req, 1, null, "inventory_release", inv_rel_args);
        defer inv_rel.deinit();
        try expectOk(inv_rel);
    }

    // Client view decode + attachSchema + client mutation prepareSchema + visual editor on v2 collection
    // with mixed v1 (rec-1) and v2 (rec-0, rec-2) documents.
    {
        const store_status = try db.status();
        req += 1;
        const list_req_id = std.fmt.bytesToHex(requestIdBytes(req), .lower);
        const list_env = try buildEnvelope(&app, req, 1, null, "list", "{\"collection\":\"records\",\"limit\":\"10\"}");
        defer a.free(list_env);
        const list_raw = try dispatchRawBytes(&app, db.io, list_env, true);
        defer a.free(list_raw);

        var client_resp = try rural.client.decode(a, list_raw, &list_req_id);
        defer client_resp.deinit();
        var view_snap = try rural.client_view.decode(a, &client_resp, store_status.store_id, 1, "records");
        defer view_snap.deinit(a);
        try std.testing.expectEqual(@as(u64, 2), view_snap.stamp.schema_version);
        try std.testing.expectEqual(@as(usize, 3), view_snap.records.len);

        // Fetch v2 schema via get_schema and attach it to the mixed v1/v2 view snapshot.
        req += 1;
        const gs_reply = try send(&app, req, 1, null, "get_schema", "{\"collection\":\"records\"}");
        defer gs_reply.deinit();
        try expectOk(gs_reply);
        const schema_json = try std.json.Stringify.valueAlloc(a, gs_reply.value.object.get("result").?, .{});
        defer a.free(schema_json);

        try rural.client_view.attachSchema(a, &view_snap, schema_json);
        try std.testing.expect(view_snap.schema_json != null);
        try std.testing.expect(view_snap.schema_error == null);

        // Downgrading the attached schema below a retained v2 record is still refused.
        const v1_only = "{\"format\":\"3\",\"id\":\"record\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"max_len\":\"128\"},{\"name\":\"score\",\"primitive\":\"integer\",\"required\":true,\"min\":\"0\",\"max\":\"10000\"}]}";
        try std.testing.expectError(error.SchemaIdentityMismatch, rural.client_view.attachSchema(a, &view_snap, v1_only));

        // Client mutation prepareSchema and visual editor both accept the v2 schema.
        var prepared_cmd = try rural.client_mutation.prepareSchema(
            a,
            view_snap.stamp,
            .{ .receipt_epoch = store_status.receipt_epoch, .request_id = requestIdBytes(req + 1) },
            "records",
            gs_reply.value.object.get("result").?,
        );
        defer prepared_cmd.deinit(a);

        var editor = try rural.visual_editor.Editor.init(a, view_snap.schema_json.?, null);
        defer editor.deinit();
        try std.testing.expectEqual(@as(u64, 2), editor.definition.version);
        try std.testing.expectEqual(@as(usize, 4), editor.fields.len);
    }
}

test "v2 collection supports unique and secondary index-backed writes, verification, and selective queries" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "indexed-store", db_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{4} ** 16 };
    defer app.deinitLeases();

    const idx_v1_args =
        \\{"collection":"indexed","schema":{"format":"3","id":"item","version":"1","fields":[
        \\{"name":"code","primitive":"string","required":true,"unique":true,"max_len":"32"},
        \\{"name":"score","primitive":"integer","required":true,"min":"0","max":"1000"}
        \\]}}
    ;
    const idx_v2_args =
        \\{"collection":"indexed","schema":{"format":"3","id":"item","version":"2","fields":[
        \\{"name":"code","primitive":"string","required":true,"unique":true,"max_len":"32"},
        \\{"name":"score","primitive":"integer","required":true,"min":"0","max":"1000"},
        \\{"name":"tag","primitive":"string","required":false,"max_len":"64"}
        \\]}}
    ;
    const idx_v2_def: rural.document_schema.Definition = .{
        .id = "item",
        .version = 2,
        .fields = &.{
            .{ .name = "code", .primitive = .string, .required = true, .unique = true, .max_len = 32 },
            .{ .name = "score", .primitive = .integer, .required = true, .min = 0, .max = 1000 },
            .{ .name = "tag", .primitive = .string, .required = false, .max_len = 64 },
        },
    };

    var req: u64 = 1;
    const d1 = try send(&app, req, 1, 0, "define_schema", idx_v1_args);
    defer d1.deinit();
    var head = try committedHead(d1);

    req += 1;
    const seed = try send(&app, req, 1, head, "batch",
        \\{"items":[
        \\{"operation":"create","arguments":{"collection":"indexed","id":"a","body":{"code":"K1","score":10}}},
        \\{"operation":"create","arguments":{"collection":"indexed","id":"b","body":{"code":"K2","score":20}}}
        \\]}
    );
    defer seed.deinit();
    head = try committedHead(seed);

    // Evolve indexed collection to v2 without rewriting existing v1 docs.
    req += 1;
    const d2 = try send(&app, req, 1, head, "define_schema", idx_v2_args);
    defer d2.deinit();
    head = try committedHead(d2);

    const st = try db.status();
    const ns: rural.documents.Namespace = .{ .incarnation = st.store_id, .receipt_epoch = st.receipt_epoch };
    const secondary = rural.document_index.secondary;

    // Backfill secondary index generation 1 over untouched v1 documents under the v2 schema.
    {
        var snap = try db.snapshot(1, (try db.status()).context);
        defer snap.deinit();
        var page = try secondary.planBackfillPage(a, &snap, "indexed", 1, null, .{ .max_visited = 128, .max_entries = 128, .max_key_bytes = 65536 }, 1024);
        defer page.deinit();
        try std.testing.expect(page.complete);
        try std.testing.expectEqual(@as(usize, 2), page.mutations.len);
        req += 1;
        const backfill_cmd: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = page.mutations } };
        const bf = try db.transact(ns.incarnation, .{
            .receipt_epoch = ns.receipt_epoch,
            .context = (try db.status()).context,
            .request_id = requestIdBytes(req),
            .request_hash = rural.state_engine.Engine.hashCommand(backfill_cmd),
            .command = backfill_cmd,
        });
        head = bf.receipt.head;
    }

    // Index-backed batch write on v2: create v2 doc "c" and upgrade v1 doc "a" to v2 while "b" stays v1.
    req += 1;
    const batch_res = try rural.documents.batchWithOptions(a, &db, requestIdBytes(req), &.{
        .{
            .mode = .create,
            .write = .{
                .request_id = requestIdBytes(req),
                .branch_id = 1,
                .expected_head = head,
                .collection = "indexed",
                .id = "c",
                .schema = idx_v2_def,
                .owner_id = "owner",
                .scope_id = "indexed",
                .body_json = "{\"code\":\"K3\",\"score\":30,\"tag\":\"v2\"}",
            },
        },
        .{
            .mode = .replace,
            .write = .{
                .request_id = requestIdBytes(req),
                .branch_id = 1,
                .expected_head = head,
                .expected_revision = 1,
                .collection = "indexed",
                .id = "a",
                .schema = idx_v2_def,
                .owner_id = "owner",
                .scope_id = "indexed",
                .body_json = "{\"code\":\"K1\",\"score\":11,\"tag\":\"upgraded\"}",
            },
        },
    }, .{ .incarnation = ns.incarnation, .receipt_epoch = ns.receipt_epoch, .index_generation = 1 });
    head = batch_res.receipt.head;

    // Duplicate unique key colliding with untouched v1 doc "b" (code="K2") is refused.
    req += 1;
    try std.testing.expectError(error.UniqueViolation, rural.documents.batchWithOptions(a, &db, requestIdBytes(req), &.{
        .{
            .mode = .create,
            .write = .{
                .request_id = requestIdBytes(req),
                .branch_id = 1,
                .expected_head = head,
                .collection = "indexed",
                .id = "dup",
                .schema = idx_v2_def,
                .owner_id = "owner",
                .scope_id = "indexed",
                .body_json = "{\"code\":\"K2\",\"score\":99,\"tag\":\"dup\"}",
            },
        },
    }, .{ .incarnation = ns.incarnation, .receipt_epoch = ns.receipt_epoch, .index_generation = 1 }));

    // Verify generation and execute selective index-backed queries against both v1 ("b") and v2 ("c") docs.
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    var verified = try secondary.verifyGeneration(a, &snap, "indexed", 1, .{ .max_visited = 256, .max_entries = 128, .max_key_bytes = 65536 });
    defer verified.deinit();
    try std.testing.expect(try verified.contains(a, "code", .{ .string = "K1" }, "a"));
    try std.testing.expect(try verified.contains(a, "code", .{ .string = "K2" }, "b"));
    try std.testing.expect(try verified.contains(a, "code", .{ .string = "K3" }, "c"));

    // Selective index query for untouched v1 doc "b".
    {
        var counters: rural.performance_contract.QueryCounters = .{};
        var rows = try rural.query_execute.run(a, &snap, .{
            .branch_id = 1,
            .collection = "indexed",
            .limit = 5,
            .predicates = &.{.{ .compare = .{ .field = "code", .operator = .eq, .value = .{ .string = "K2" } } }},
        }, .{ .counters = &counters, .max_visited = 256, .max_candidates = 64, .qualified_generation = &verified });
        defer {
            for (rows.items) |row| {
                a.free(row.id);
                a.free(row.encoded);
            }
            rows.deinit();
        }
        try std.testing.expectEqual(@as(usize, 1), rows.items.len);
        try std.testing.expectEqualStrings("b", rows.items[0].id);
        try std.testing.expect(counters.visited_keys <= 2);
        try std.testing.expect(counters.decoded_records <= 1);
    }

    // Selective index query for newly created v2 doc "c".
    {
        var counters: rural.performance_contract.QueryCounters = .{};
        var rows = try rural.query_execute.run(a, &snap, .{
            .branch_id = 1,
            .collection = "indexed",
            .limit = 5,
            .predicates = &.{.{ .compare = .{ .field = "code", .operator = .eq, .value = .{ .string = "K3" } } }},
        }, .{ .counters = &counters, .max_visited = 256, .max_candidates = 64, .qualified_generation = &verified });
        defer {
            for (rows.items) |row| {
                a.free(row.id);
                a.free(row.encoded);
            }
            rows.deinit();
        }
        try std.testing.expectEqual(@as(usize, 1), rows.items.len);
        try std.testing.expectEqualStrings("c", rows.items[0].id);
        try std.testing.expect(counters.visited_keys <= 2);
        try std.testing.expect(counters.decoded_records <= 1);
    }
}
