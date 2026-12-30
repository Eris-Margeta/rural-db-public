//! Actual Application equality reads and visible whole-operation admission work.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const secondary = rural.document_index.secondary;
const a = std.testing.allocator;
const Reply = std.json.Parsed(std.json.Value);
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
    .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
        .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 },
};
const definition = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true,\"unique\":true}]}}";
fn send(app: *App, request_id: u8, head: ?u64, operation: []const u8, arguments: []const u8) !Reply {
    return sendAuthority(app, request_id, head, operation, arguments, true);
}
fn sendAuthority(app: *App, request_id: u8, head: ?u64, operation: []const u8, arguments: []const u8, can_write: bool) !Reply {
    return sendBranch(app, request_id, 1, head, operation, arguments, can_write);
}
fn sendBranch(app: *App, request_id: u8, branch: u64, head: ?u64, operation: []const u8, arguments: []const u8, can_write: bool) !Reply {
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{h}) else try a.dupe(u8, "");
    defer a.free(expected);
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"1\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{request_id} ** 16, .lower), branch, expected, operation, arguments,
    });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const io = app.database.io;
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = can_write });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn ok(reply: *const Reply) !void {
    if (!reply.value.object.get("ok").?.bool) std.debug.print("Selective custody refusal: {s}\n", .{reply.value.object.get("error").?.object.get("code").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn command(app: *App, id: u8, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, id, head, operation, args);
    defer reply.deinit();
    try ok(&reply);
}
fn literal(app: *App, request_id: u8, predicates: []const u8, expected_id: ?[]const u8, rank: i64) !void {
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"predicates\":{s}}}", .{predicates});
    defer a.free(args);
    const reply = try send(app, request_id, null, "query", args);
    defer reply.deinit();
    try ok(&reply);
    const rows = reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, if (expected_id == null) 0 else 1), rows.len);
    if (expected_id) |id| {
        try std.testing.expectEqualStrings(id, rows[0].object.get("id").?.string);
        try std.testing.expectEqual(rank, try rural.document_schema.integerValue(rows[0].object.get("body").?.object.get("rank").?));
    }
}

// Trusted embedding seed is explicit; this test qualifies public reads only.
fn seedNative(db: *Database, count: usize) !void {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const owned = arena.allocator();
    const schema_value: rural.document_schema.Definition = .{ .id = "note", .version = 1,
        .fields = &.{.{ .name = "rank", .primitive = .integer, .required = true, .unique = true }} };
    var mutations = std.array_list.Managed(rural.state_engine.Mutation).init(owned);
    try mutations.append(.{ .create = .{ .key = try rural.schema_catalog.key(owned, "notes"),
        .value = try rural.schema_catalog.encode(owned, schema_value) } });
    for (0..count) |i| {
        const id = [_]u8{@intCast('a' + i)};
        var object: std.json.ObjectMap = .empty;
        try object.put(owned, "rank", .{ .integer = @intCast(i + 1) });
        try mutations.append(.{ .create = .{ .key = try rural.document.key(owned, "notes", &id),
            .value = try rural.document.encode(owned, .{ .id = &id, .collection = "notes", .schema_id = "note", .schema_version = 1,
                .revision = 1, .owner_id = "owner", .scope_id = "scope" }, .{ .object = object }) } });
        try mutations.append(.{ .create = .{ .key = try secondary.generationEntryKey(owned, 7, "notes", "rank", .{ .integer = @intCast(i + 1) }, &id), .value = "" } });
    }
    var offset: usize = 0;
    var batch_id: u8 = 41;
    while (offset < mutations.items.len) {
        const status = try db.status();
        const head = (try db.branchInfo(1, status.context)).head;
        const end = if (offset == 0) 1 else @min(offset + 8, mutations.items.len);
        const lowered: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations.items[offset..end] } };
        _ = try db.transact(status.store_id, .{ .receipt_epoch = 1, .context = status.context, .request_id = .{batch_id} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(lowered), .command = lowered });
        offset = end; batch_id += 1;
    }
}

test "public native equality uses pinned custody and fresh open requires counted admission" {
    for ([_]usize{2, 4}) |count| {
        var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
        try tmp.dir.createDir(std.testing.io, "public", .fromMode(0o700));
        var native_options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{21} ** 16, .incarnation = .{22} ** 16,
            .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
        var db = try Database.openNative(a, std.testing.io, tmp.dir, "public", native_options);
        var db_live = true; defer if (db_live) db.close();
        try rural.service_profile.bootstrap(&db);
        try seedNative(&db, count);
        var app: App = .{ .database = &db, .session_id = .{20} ** 16 };
        var app_live = true; defer if (app_live) app.deinitLeases();
        app.maintained_index = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
        var audit: secondary.AuditWork = .{};
        var lookup: secondary.LookupWork = .{};
        var query: rural.performance_contract.QueryCounters = .{};
        app.index_work = &audit; app.index_lookup_work = &lookup; app.index_query_work = &query;
        try literal(&app, 200, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]", "b", 2);
        try std.testing.expectEqual(@as(usize, 1 + 2 * count), audit.map_visits);
        audit = .{}; lookup = .{}; query = .{};
        try literal(&app, 201, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]", "b", 2);
        try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
        try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);
        try std.testing.expectEqual(@as(usize, 1), query.visited_keys);
        try literal(&app, 202, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":9}]", null, 0);
        try literal(&app, 203, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2},{\"field\":\"rank\",\"operator\":\"ne\",\"value\":2}]", null, 0);
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
        try std.testing.expect(db.native_budget.?.peak <= db.native_budget.?.cap);
        // Existing Application policy requires a current write-enabled owner
        // even for reads. Cached custody cannot override a revoked grant.
        audit = .{}; lookup = .{}; query = .{};
        const readonly = try sendAuthority(&app, 205, null, "query", "{\"collection\":\"notes\",\"predicates\":[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]}", false);
        defer readonly.deinit();
        try std.testing.expect(!readonly.value.object.get("ok").?.bool);
        try std.testing.expectEqualStrings("forbidden", readonly.value.object.get("error").?.object.get("code").?.string);
        try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
        try std.testing.expectEqual(@as(usize, 0), lookup.document_gets);
        try std.testing.expectEqual(@as(usize, 0), query.visited_keys);
        const before_write = try db.status();
        const current_head = (try db.branchInfo(1, before_write.context)).head;
        const refused = try sendAuthority(&app, 51, current_head, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"body\":{\"rank\":8}}", false);
        defer refused.deinit();
        try std.testing.expect(!refused.value.object.get("ok").?.bool);
        try std.testing.expectEqualStrings("forbidden", refused.value.object.get("error").?.object.get("code").?.string);
        try std.testing.expectEqual(before_write.sequence, (try db.status()).sequence);
        // Restoring the original valid grant permits the same pinned proof;
        // the optional cache did not authorize either refused request.
        audit = .{};
        try literal(&app, 206, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]", "b", 2);
        try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
        try command(&app, 52, current_head, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"body\":{\"rank\":8}}");
        audit = .{}; lookup = .{}; query = .{};
        try literal(&app, 207, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]", "b", 8);
        try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
        try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);
        try std.testing.expectEqual(@as(usize, 1), query.visited_keys);
        const count_reply = try send(&app, 208, null, "query", "{\"collection\":\"notes\",\"aggregate\":{\"operator\":\"count\"}}"); defer count_reply.deinit(); try ok(&count_reply);
        try std.testing.expectEqual(count, try std.fmt.parseInt(usize, count_reply.value.object.get("result").?.object.get("count").?.string, 10));
        const sum_reply = try send(&app, 209, null, "query", "{\"collection\":\"notes\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"rank\"}}"); defer sum_reply.deinit(); try ok(&sum_reply);
        try std.testing.expectEqual(count * (count + 1) / 2 + 6, try std.fmt.parseInt(usize, sum_reply.value.object.get("result").?.object.get("sum").?.string, 10));
        const group_reply = try send(&app, 210, null, "query", "{\"collection\":\"notes\",\"aggregate\":{\"operator\":\"group_count\",\"field\":\"rank\"}}"); defer group_reply.deinit(); try ok(&group_reply);
        const groups = group_reply.value.object.get("result").?.object.get("groups").?.array.items;
        try std.testing.expectEqual(count, groups.len);
        for (groups, 0..) |group, i| {
            const expected_rank: usize = if (i == count - 1) 8 else if (i == 0) 1 else i + 2;
            const key = group.object.get("key").?.object;
            try std.testing.expectEqualStrings("integer", key.get("kind").?.string);
            try std.testing.expectEqual(expected_rank, try std.fmt.parseInt(usize, key.get("value").?.string, 10));
            try std.testing.expectEqualStrings("1", group.object.get("count").?.string);
        }
        const projected = try send(&app, 211, null, "query", "{\"collection\":\"notes\",\"limit\":\"2\",\"projection\":[\"rank\"],\"sort\":{\"field\":\"rank\",\"descending\":true}}"); defer projected.deinit(); try ok(&projected);
        const projected_rows = projected.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), projected_rows.len);
        try std.testing.expectEqualStrings("b", projected_rows[0].object.get("id").?.string);
        try std.testing.expectEqual(@as(i64, 8), try rural.document_schema.integerValue(projected_rows[0].object.get("body").?.object.get("rank").?));
        try std.testing.expectEqualStrings(if (count == 4) "d" else "a", projected_rows[1].object.get("id").?.string);
        try std.testing.expectEqual(@as(usize, 1), projected_rows[0].object.get("body").?.object.count());
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
        app.deinitLeases(); app_live = false;
        try db.closeChecked(); db_live = false;
        native_options.mode = .existing;
        db = try Database.openNative(a, std.testing.io, tmp.dir, "public", native_options); db_live = true;
        app = .{ .database = &db, .session_id = .{23} ** 16 }; app_live = true;
        app.maintained_index = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
        audit = .{}; app.index_work = &audit;
        try literal(&app, 204, "[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]", "b", 8);
        try std.testing.expectEqual(@as(usize, 1 + 2 * count), audit.map_visits);
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
}

fn nestedArray(allocator: std.mem.Allocator, depth: usize) !std.json.Value {
    var value: std.json.Value = .null;
    for (0..depth) |_| {
        var array = std.array_list.Managed(std.json.Value).init(allocator);
        try array.append(value); value = .{ .array = array };
    }
    return value;
}

test "native stored depth16 reaches bounded public output and depth17 refuses before interpretation" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io, "depth", .fromMode(0o700));
    var db = try Database.openNative(a, std.testing.io, tmp.dir, "depth", .{ .mode = .create,
        .store_id = .{24} ** 16, .incarnation = .{25} ** 16, .receipt_cap = 64,
        .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 });
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const owned = arena.allocator();
    const schema_value: rural.document_schema.Definition = .{ .id = "note", .version = 1,
        .fields = &.{ .{ .name = "rank", .primitive = .integer, .required = true, .unique = true },
            .{ .name = "payload", .primitive = .array, .required = true } } };
    var body: std.json.ObjectMap = .empty;
    try body.put(owned, "rank", .{ .integer = 2 });
    try body.put(owned, "payload", try nestedArray(owned, 14));
    const original = try rural.document.encode(owned, .{ .id = "b", .collection = "notes", .schema_id = "note",
        .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "scope" }, .{ .object = body });
    var envelope = try rural.document.decode(owned, original);
    try envelope.value.object.put(owned, "retained", try nestedArray(owned, 15));
    const at16 = try std.json.Stringify.valueAlloc(owned, envelope.value, .{});
    const document_key = try rural.document.key(owned, "notes", "b");
    const seed: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = try rural.schema_catalog.key(owned, "notes"), .value = try rural.schema_catalog.encode(owned, schema_value) } },
        .{ .create = .{ .key = document_key, .value = at16 } },
        .{ .create = .{ .key = try secondary.generationEntryKey(owned, 7, "notes", "rank", .{ .integer = 2 }, "b"), .value = "" } },
    } } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context,
        .request_id = .{61} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(seed), .command = seed });
    var app: App = .{ .database = &db, .session_id = .{26} ** 16 }; defer app.deinitLeases();
    app.maintained_index = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
    var audit: secondary.AuditWork = .{}; app.index_work = &audit;
    const reply = try send(&app, 212, null, "query", "{\"collection\":\"notes\",\"predicates\":[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]}"); defer reply.deinit(); try ok(&reply);
    const rows = reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqualStrings("b", rows[0].object.get("id").?.string);
    var nested_payload = rows[0].object.get("body").?.object.get("payload").?;
    for (0..14) |_| { try std.testing.expect(nested_payload == .array); try std.testing.expectEqual(@as(usize, 1), nested_payload.array.items.len); nested_payload = nested_payload.array.items[0]; }
    try std.testing.expect(nested_payload == .null);
    // Existing canonical v2 client decoder has a byte bound, not depth16.
    const reply_bytes = try std.json.Stringify.valueAlloc(owned, reply.value, .{});
    var decoded_client = try rural.client.decode(a, reply_bytes, reply.value.object.get("request_id").?.string); defer decoded_client.deinit();
    try std.testing.expect(decoded_client.ok);
    const projected = try send(&app, 213, null, "query", "{\"collection\":\"notes\",\"projection\":[\"rank\"]}"); defer projected.deinit(); try ok(&projected);
    const projected_body = projected.value.object.get("result").?.array.items[0].object.get("body").?.object;
    try std.testing.expectEqual(@as(usize, 1), projected_body.count());
    try std.testing.expectEqual(@as(i64, 2), try rural.document_schema.integerValue(projected_body.get("rank").?));
    // A supplied Value must refuse before any recursive embedding encoder.
    {
        var handle = try db.nativeRead(1); defer handle.deinit();
        var lowering_arena = std.heap.ArenaAllocator.init(handle.allocator); defer lowering_arena.deinit();
        var lowering_work: secondary.AuditWork = .{};
        try std.testing.expectError(error.TooDeep, rural.documents.lowerNativeBatchObserved(lowering_arena.allocator(), &handle.view, .{}, &.{.{
            .mode = .patch, .write = .{ .request_id = .{62} ** 16, .branch_id = 1, .expected_head = handle.view.identity().head,
                .expected_revision = 1, .collection = "notes", .id = "b", .schema = schema_value, .owner_id = "owner", .scope_id = "scope", .body_json = "{}" },
            .patch = .{ .set_json = "{}", .unset = &.{}, .path_edits = &.{.{ .set = .{ .path = &.{"payload"}, .value = try nestedArray(owned, 16) } }} },
        }}, app.maintained_index, &lowering_work, null, handle.reservation));
    }
    const before = try db.status();
    try envelope.value.object.put(owned, "retained", try nestedArray(owned, 16));
    const at17 = try std.json.Stringify.valueAlloc(owned, envelope.value, .{});
    const corrupt: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = (try db.branchInfo(1, before.context)).head,
        .mutations = &.{.{ .put = .{ .key = document_key, .value = at17 } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = before.context, .request_id = .{63} ** 16,
        .request_hash = rural.state_engine.Engine.hashCommand(corrupt), .command = corrupt });
    const refused = try send(&app, 214, null, "query", "{\"collection\":\"notes\"}"); defer refused.deinit();
    try std.testing.expect(!refused.value.object.get("ok").?.bool);
    try std.testing.expect(refused.value.object.get("result") == null);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.definition_bytes);
    try std.testing.expectEqual(@as(usize, 0), db.native_budget.?.scratch);
}

fn literalBranch(app: *App, request_id: u8, branch: u64, rank: i64) !void {
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"predicates\":[{{\"field\":\"rank\",\"operator\":\"eq\",\"value\":{d}}}]}}", .{rank});
    defer a.free(args);
    const reply = try sendBranch(app, request_id, branch, null, "query", args, true);
    defer reply.deinit(); try ok(&reply);
    const rows = reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    try std.testing.expectEqualStrings("b", rows[0].object.get("id").?.string);
    try std.testing.expectEqual(rank, try rural.document_schema.integerValue(rows[0].object.get("body").?.object.get("rank").?));
}
test "native public fork retains literal child rows after parent maintained replacement" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDir(io, "fork", .fromMode(0o700));
    var db = try Database.openNative(a, io, tmp.dir, "fork", .{ .mode = .create,
        .store_id = .{31} ** 16, .incarnation = .{32} ** 16, .receipt_cap = 64,
        .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 });
    defer db.closeChecked() catch {};
    try rural.service_profile.bootstrap(&db); try seedNative(&db, 2);
    var app: App = .{ .database = &db, .session_id = .{33} ** 16 }; defer app.deinitLeases();
    app.maintained_index = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
    var audit: secondary.AuditWork = .{}; app.index_work = &audit;
    try literalBranch(&app, 220, 1, 2);
    const head = (try db.branchInfo(1, (try db.status()).context)).head;
    try command(&app, 60, head, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"body\":{\"rank\":8}}");
    const parent_head = (try db.branchInfo(1, (try db.status()).context)).head;
    const forked = try send(&app, 61, parent_head, "fork", "{\"target_branch_id\":\"3\"}"); defer forked.deinit(); try ok(&forked);
    const fork_sequence = (try db.status()).sequence;
    const replay = try send(&app, 61, parent_head, "fork", "{\"target_branch_id\":\"3\"}"); defer replay.deinit(); try ok(&replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(fork_sequence, (try db.status()).sequence);
    try literalBranch(&app, 221, 3, 8);
    audit = .{}; try literalBranch(&app, 222, 3, 8);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try command(&app, 62, parent_head, "replace", "{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"2\",\"body\":{\"rank\":9}}");
    try literalBranch(&app, 223, 1, 9);
    try literalBranch(&app, 224, 3, 8);
    audit = .{}; try literalBranch(&app, 225, 3, 8);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try std.testing.expectEqual(fork_sequence, (try db.branchInfo(3, (try db.status()).context)).head);
    // Explicit trusted schema seed only: both logical branches now share one
    // physical run while their schema fingerprints and literal rows differ.
    const child_definition: rural.document_schema.Definition = .{ .id = "note", .version = 1,
        .fields = &.{ .{ .name = "rank", .primitive = .integer, .required = true, .unique = true },
            .{ .name = "tag", .primitive = .string } } };
    const schema_key = try rural.schema_catalog.key(a, "notes"); defer a.free(schema_key);
    const schema_bytes = try rural.schema_catalog.encode(a, child_definition); defer a.free(schema_bytes);
    const schema_mutations = [_]rural.state_engine.Mutation{.{ .put = .{ .key = schema_key, .value = schema_bytes } }};
    const schema_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 3,
        .expected_head = fork_sequence, .mutations = &schema_mutations } };
    const schema_status = try db.status();
    _ = try db.transact(schema_status.store_id, .{ .receipt_epoch = 1, .context = schema_status.context,
        .request_id = .{64} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(schema_command), .command = schema_command });
    try literalBranch(&app, 226, 1, 9);
    audit = .{}; try literalBranch(&app, 227, 3, 8);
    try std.testing.expectEqual(@as(usize, 5), audit.map_visits);
    audit = .{}; try literalBranch(&app, 228, 3, 8);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    const denied = try sendBranch(&app, 229, 3, null, "query", "{\"collection\":\"notes\",\"predicates\":[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]}", false);
    defer denied.deinit();
    try std.testing.expect(!denied.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings("forbidden", denied.value.object.get("error").?.object.get("code").?.string);
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
}

test "native public maintained create upsert patch delete resurrection and late batch failure keep literal custody" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;try tmp.dir.createDir(io,"mutations",.fromMode(0o700));
 var db=try Database.openNative(a,io,tmp.dir,"mutations",.{ .mode=.create,.store_id=.{141} ** 16,.incarnation=.{142} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);try seedNative(&db,2);
 var app:App=.{ .database=&db,.session_id=.{143} ** 16 };defer app.deinitLeases();
 app.maintained_index=.{ .collection="notes",.generation=7,.audit_limits=secondary.native_admission_limits };
 var audit:secondary.AuditWork=.{};app.index_work=&audit;
 try literal(&app,180,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]","b",2);
 try command(&app,50,(try db.branchInfo(1,(try db.status()).context)).head,"create","{\"collection\":\"notes\",\"id\":\"c\",\"body\":{\"rank\":3}}");
 audit=.{};try literal(&app,181,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":3}]","c",3);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 try command(&app,51,(try db.branchInfo(1,(try db.status()).context)).head,"merge_patch","{\"collection\":\"notes\",\"id\":\"c\",\"expected_revision\":\"1\",\"set\":{\"rank\":4}}");
 audit=.{};try literal(&app,182,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":3}]",null,0);try literal(&app,183,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":4}]","c",4);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 try command(&app,52,(try db.branchInfo(1,(try db.status()).context)).head,"delete","{\"collection\":\"notes\",\"id\":\"c\",\"expected_revision\":\"2\"}");
 audit=.{};try literal(&app,184,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":4}]",null,0);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 try command(&app,53,(try db.branchInfo(1,(try db.status()).context)).head,"upsert","{\"collection\":\"notes\",\"id\":\"c\",\"expected_revision\":\"3\",\"body\":{\"rank\":5}}");
 audit=.{};try literal(&app,185,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":5}]","c",5);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 try command(&app,54,(try db.branchInfo(1,(try db.status()).context)).head,"upsert","{\"collection\":\"notes\",\"id\":\"c\",\"expected_revision\":\"4\",\"body\":{\"rank\":6}}");
 audit=.{};try literal(&app,186,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":6}]","c",6);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 try command(&app,55,(try db.branchInfo(1,(try db.status()).context)).head,"upsert","{\"collection\":\"notes\",\"id\":\"d\",\"body\":{\"rank\":7}}");
 audit=.{};try literal(&app,187,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":7}]","d",7);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 const before=try db.status();const head=(try db.branchInfo(1,before.context)).head;
 const failed=try send(&app,56,head,"batch","{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"e\",\"body\":{\"rank\":8}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"f\",\"body\":{\"rank\":2}}}]}");defer failed.deinit();
 try std.testing.expect(!failed.value.object.get("ok").?.bool);try std.testing.expectEqualStrings("unique_violation",failed.value.object.get("error").?.object.get("code").?.string);
 try std.testing.expectEqual(before.sequence,(try db.status()).sequence);try std.testing.expectEqual(head,(try db.branchInfo(1,before.context)).head);
 audit=.{};try literal(&app,188,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":8}]",null,0);try literal(&app,189,"[{\"field\":\"rank\",\"operator\":\"eq\",\"value\":2}]","b",2);try std.testing.expectEqual(@as(usize,0),audit.map_visits);
 try std.testing.expectEqual(@as(usize,0),app.index_proofs.active);try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
}

// Literal custody-capacity model: real pinned generations/borrows, with the
// canonical quota counter filled explicitly to exercise its exact boundary.
test "native full vault preserves borrowed current and pending owners and charges detached definitions" {
    const custody = rural.index_custody;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDir(io, "vault", .fromMode(0o700));
    var db = try Database.openNative(a, io, tmp.dir, "vault", .{ .mode = .create,
        .store_id = .{151} ** 16, .incarnation = .{152} ** 16, .receipt_cap = 64,
        .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 });
    defer db.close();
    try rural.service_profile.bootstrap(&db); try seedNative(&db, 2);
    var vault: custody.Store = .{}; defer vault.deinit();
    const selected: rural.documents.MaintainedIndex = .{ .collection = "notes", .generation = 7,
        .audit_limits = secondary.native_admission_limits };
    const scope: custody.Scope = .{ .store_id = db.store_id, .open_id = 1, .authority = .{0} ** 32 };
    var borrows: [4]?custody.Store.NativeBorrow = @splat(null);
    defer for (&borrows) |*borrow| if (borrow.*) |*owned| owned.deinit();
    for (0..4) |i| {
        var handle = try db.nativeRead(1); defer handle.deinit();
        var audit: secondary.AuditWork = .{};
        borrows[i] = try vault.acquireNative(handle.allocator, io, &handle.view, selected, scope, &audit, null, handle.reservation);
        if (i != 3) {
            const status = try db.status();
            const mutations = [_]rural.state_engine.Mutation{.{ .put = .{ .key = "unrelated", .value = "opaque" } }};
            const cmd: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1,
                .expected_head = (try db.branchInfo(1, status.context)).head, .mutations = &mutations } };
            _ = try db.transact(status.store_id, .{ .receipt_epoch = 1, .context = status.context,
                .request_id = .{@as(u8, @intCast(160 + i))} ** 16,
                .request_hash = rural.state_engine.Engine.hashCommand(cmd), .command = cmd });
        }
    }
    var current = try db.nativeRead(1); defer current.deinit();
    const mutations = [_]rural.state_engine.Mutation{.{ .put = .{ .key = "unrelated", .value = "next" } }};
    const cmd: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1,
        .expected_head = current.view.identity().head, .mutations = &mutations } };
    const request: rural.state_engine.Request = .{ .receipt_epoch = 1, .context = current.context,
        .request_id = .{170} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(cmd), .command = cmd };
    // Trusted-helper fixture only; this token does not publish raw effects.
    const observation: custody.NativeLowered = .{ .command_hash = request.request_hash,
        .before_root = current.view.physicalIdentity(), .branch = 1 };
    const initial = vault.definition_bytes;
    try std.testing.expectError(error.Capacity, vault.prepareNativeSuccessor(current.allocator, io, &current.view, selected, scope, observation, &request));
    try std.testing.expectEqual(initial, vault.definition_bytes);
    try std.testing.expectEqual(@as(usize, 4), vault.active);
    borrows[0].?.deinit(); borrows[0] = null;
    const retired_cost = initial / 4;
    // Explicit quota-boundary model; the extra charge represents other owned
    // canonical bytes, not a claim that this tiny schema occupies 64 KiB.
    vault.definition_bytes = 65536;
    try std.testing.expectError(error.Capacity, vault.prepareNativeSuccessor(current.allocator, io, &current.view, selected, scope, observation, &request));
    try std.testing.expectEqual(@as(usize, 65536) - retired_cost, vault.definition_bytes);
    vault.definition_bytes = initial - retired_cost;
    const pending = (try vault.prepareNativeSuccessor(current.allocator, io, &current.view, selected, scope, observation, &request)).?;
    try std.testing.expectError(error.Capacity, vault.prepareNativeSuccessor(current.allocator, io, &current.view, selected, scope, observation, &request));
    try std.testing.expect(vault.cancel(io, pending));
    try std.testing.expectEqual(initial - retired_cost, vault.definition_bytes);
    try std.testing.expectEqual(@as(usize, 3), vault.active);
    try borrows[3].?.proof.validateRoot(&current.view);
    for (&borrows) |*borrow| if (borrow.*) |*owned| { owned.deinit(); borrow.* = null; };
    try std.testing.expectEqual(@as(usize, 0), vault.active);
}
