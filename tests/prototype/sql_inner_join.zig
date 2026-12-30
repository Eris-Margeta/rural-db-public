const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const sql = rural.sql_select;
const schema = rural.document_schema;
const state = rural.state_engine;
const docs = rural.documents;
const execute = rural.query_execute;
const definition: schema.Definition = .{ .id = "joined", .version = 1, .fields = &.{
    .{ .name = "tag", .primitive = .string, .required = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
    .{ .name = "active", .primitive = .boolean, .required = true },
} };
const statement = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE left.tag = 'G' AND right.tag = 'G'";
fn request(text: []const u8) sql.JoinRequest {
    return .{ .sql = text, .version = sql.join_version, .left_collection = "left", .right_collection = "right", .branch_id = 1 };
}
fn lower(allocator: std.mem.Allocator, text: []const u8) !sql.OwnedJoinPlan {
    return sql.lowerJoin(allocator, request(text), &definition, &definition, .{});
}

test "declared SQL inner join owns both qualified sides and preserves typed literal grammar" {
    var owned = try lower(a, statement); defer owned.deinit();
    try std.testing.expectEqualStrings("left", owned.plan.left.collection);
    try std.testing.expectEqualStrings("right", owned.plan.right.collection);
    try std.testing.expectEqualStrings("tag", owned.plan.left.key);
    try std.testing.expectEqualStrings("tag", owned.plan.right.key);
    try std.testing.expectEqual(@as(usize, 1), owned.plan.left.predicates.len);
    try std.testing.expectEqual(@as(usize, 1), owned.plan.right.predicates.len);
    try std.testing.expectEqualStrings("G", owned.plan.left.predicates[0].compare.value.string);
    var reversed = try lower(a, "select * from left inner join right on right.rank = left.rank where left.rank >= -9223372036854775808 and right.rank <= 9223372036854775807 and right.active = TRUE;");
    defer reversed.deinit();
    try std.testing.expectEqualStrings("rank", reversed.plan.left.key);
    try std.testing.expectEqual(std.math.minInt(i64), reversed.plan.left.predicates[0].compare.value.integer);
    try std.testing.expectEqual(std.math.maxInt(i64), reversed.plan.right.predicates[0].compare.value.integer);
    try std.testing.expect(reversed.plan.right.predicates[1].compare.value.bool);
    var escaped = try lower(a, "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE right.tag = 'it''s'"); defer escaped.deinit();
    try std.testing.expectEqualStrings("it's", escaped.plan.right.predicates[0].compare.value.string);
    // The output outlives all allocated request/schema bytes.
    var independent: sql.OwnedJoinPlan = undefined;
    {
        const text = try a.dupe(u8, statement); defer a.free(text);
        const left_name = try a.dupe(u8, "left"); defer a.free(left_name);
        const right_name = try a.dupe(u8, "right"); defer a.free(right_name);
        const field_name = try a.dupe(u8, "tag"); defer a.free(field_name);
        const local: schema.Definition = .{ .id = "temporary", .version = 1,
            .fields = &.{.{ .name = field_name, .primitive = .string, .required = true }} };
        independent = try sql.lowerJoin(a, .{ .sql = text, .version = sql.join_version,
            .left_collection = left_name, .right_collection = right_name, .branch_id = 1 }, &local, &local, .{});
    }
    defer independent.deinit();
    try std.testing.expectEqualStrings("left", independent.plan.left.collection);
    try std.testing.expectEqualStrings("right", independent.plan.right.collection);
    try std.testing.expectEqualStrings("tag", independent.plan.left.key);
    try std.testing.expectEqualStrings("tag", independent.plan.right.predicates[0].compare.field);
    try std.testing.expectEqualStrings("G", independent.plan.right.predicates[0].compare.value.string);
    // Existing single SELECT has the same admitted output and qualified-field refusal.
    var single = try sql.lower(a, .{ .sql = "SELECT rank FROM left WHERE rank > 0 ORDER BY rank DESC LIMIT 2",
        .version = sql.version, .collection = "left", .branch_id = 1 }, &definition, .{}); defer single.deinit();
    try std.testing.expectEqualStrings("rank", single.plan.projection[0]);
    try std.testing.expect(single.plan.sort.?.descending);
    try std.testing.expectEqual(@as(usize, 2), single.plan.limit);
    try std.testing.expectError(error.InvalidSql, sql.lower(a, .{ .sql = "SELECT left.rank FROM left",
        .version = sql.version, .collection = "left", .branch_id = 1 }, &definition, .{}));
}

test "SQL join refuses undeclared syntax nullable keys foreign qualifiers and bounded admission" {
    for ([_]struct { text: []const u8, err: anyerror }{
        .{ .text = "SELECT left.rank FROM left INNER JOIN right ON left.tag = right.tag", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left JOIN right ON left.tag = right.tag", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left OUTER JOIN right ON left.tag = right.tag", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left AS l INNER JOIN right ON left.tag = right.tag", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag > right.tag", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = left.tag", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.rank", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag ORDER BY left.rank", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag LIMIT 2", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE left.tag = NULL", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE right.rank = '1'", .err = error.UnsupportedSqlSemantics },
        .{ .text = "SELECT * FROM left INNER JOIN right ON foreign.tag = right.tag", .err = error.InvalidSql },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE rank = 1", .err = error.InvalidSql },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE right.rank = 1.5", .err = error.InvalidSql },
        .{ .text = "SELECT * FROM left INNER JOIN right ON left.tag = right.tag; SELECT * FROM left", .err = error.UnsupportedSqlSemantics },
    }) |item| try std.testing.expectError(item.err, lower(a, item.text));
    for ([_]sql.Limits{ .{ .max_sql_bytes = 8 }, .{ .max_tokens = 8 }, .{ .max_predicates = 1 } }) |limits|
        try std.testing.expectError(error.LimitExceeded, sql.lowerJoin(a, request(statement), &definition, &definition, limits));
    const nullable: schema.Definition = .{ .id = "nullable", .version = 1,
        .fields = &.{.{ .name = "tag", .primitive = .string, .required = true, .nullable = true }} };
    try std.testing.expectError(error.UnsupportedSqlSemantics, sql.lowerJoin(a, request(statement), &definition, &nullable, .{}));
    const optional: schema.Definition = .{ .id = "optional", .version = 1,
        .fields = &.{.{ .name = "tag", .primitive = .string }} };
    try std.testing.expectError(error.UnsupportedSqlSemantics, sql.lowerJoin(a, request(statement), &optional, &definition, .{}));
    var invalid = request(statement); invalid.version = sql.version;
    try std.testing.expectError(error.UnsupportedSqlVersion, sql.lowerJoin(a, invalid, &definition, &definition, .{}));
    invalid = request(statement); invalid.right_collection = "left";
    try std.testing.expectError(error.UnsupportedSqlSemantics, sql.lowerJoin(a, invalid, &definition, &definition, .{}));
    const bad_utf8 = [_]u8{0xff};
    try std.testing.expectError(error.InvalidSql, lower(a, &bad_utf8));
}
fn allocationParse(allocator: std.mem.Allocator, attempts: *usize) !void {
    attempts.* += 1; if (attempts.* > 32) return error.AllocationOracleBudget;
    var owned = try lower(allocator, statement); defer owned.deinit();
    try std.testing.expectEqualStrings("G", owned.plan.right.predicates[0].compare.value.string);
}
test "SQL join arena rolls back every bounded allocation failure" {
    var attempts: usize = 0;
    try std.testing.checkAllAllocationFailures(a, allocationParse, .{&attempts});
    try std.testing.expect(attempts > 1 and attempts <= 32);
}

const ram_limits: state.Limits = .{ .max_mutations = 32, .max_records_per_branch = 32, .max_receipts = 64,
    .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 32768 };
fn config(collection: []const u8) docs.MaintainedIndex {
    return .{ .collection = collection, .generation = 7, .equality_fields = &.{"tag"} };
}
fn commit(engine: *state.Engine, id: u8, command: state.Command) !void {
    var prepared = try engine.prepare(.{ .receipt_epoch = 1, .context = engine.currentContext(), .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command }); defer prepared.deinit();
    _ = try engine.commit(&prepared);
}
fn fixture() !state.Engine {
    var engine = try state.Engine.init(a, ram_limits); errdefer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const encoded = try rural.schema_catalog.encode(arena.allocator(), definition);
    try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = try rural.schema_catalog.key(arena.allocator(), "left"), .value = encoded } },
        .{ .create = .{ .key = try rural.schema_catalog.key(arena.allocator(), "right"), .value = encoded } },
    } } });
    for ([_][]const u8{"left", "right"}, 0..) |collection, side| {
        var root = try engine.snapshot(1); defer root.deinit();
        const head: u64 = @intCast(1 + side);
        const first = if (side == 0) "l1" else "r1";
        const second = if (side == 0) "l2" else "r2";
        const items = [_]docs.BatchItem{
            .{ .mode = .create, .write = .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = head,
                .collection = collection, .id = first, .schema = definition, .owner_id = "owner", .scope_id = "local",
                .body_json = "{\"tag\":\"G\",\"rank\":1,\"active\":true}" } },
            .{ .mode = .create, .write = .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = head,
                .collection = collection, .id = second, .schema = definition, .owner_id = "owner", .scope_id = "local",
                .body_json = "{\"tag\":\"G\",\"rank\":2,\"active\":true}" } },
        };
        try commit(&engine, @intCast(2 + side), try docs.lowerMaintainedBatch(arena.allocator(), &root, ram_limits, &items, config(collection)));
    }
    return engine;
}
const tag_predicates = [_]rural.query_plan.Predicate{.{ .compare = .{ .field = "tag", .operator = .eq, .value = .{ .string = "G" } } }};
const reference_plan: rural.query_plan.JoinPlan = .{ .branch_id = 1,
    .left = .{ .collection = "left", .key = "tag", .predicates = &tag_predicates },
    .right = .{ .collection = "right", .key = "tag", .predicates = &tag_predicates } };
const Cancellation = struct {
    calls: usize = 0,
    fn check(raw: ?*anyopaque) !void {
        const self: *Cancellation = @ptrCast(@alignCast(raw.?)); self.calls += 1;
        if (self.calls == 3) return error.DeadlineExceeded;
    }
};
test "owned SQL join executes literal duplicate pairs through existing maintained selectors" {
    var engine = try fixture(); defer engine.deinit();
    var root = try engine.snapshot(1); defer root.deinit();
    var left = try docs.qualifyMaintained(a, &root, config("left")); defer left.deinit();
    var right = try docs.qualifyMaintained(a, &root, config("right")); defer right.deinit();
    var owned = try lower(a, statement); defer owned.deinit();
    var lw: rural.document_index.secondary.LookupWork = .{};
    var rw: rural.document_index.secondary.LookupWork = .{};
    const qualified: execute.JoinLimits = .{ .left_qualified = &left, .right_qualified = &right,
        .left_lookup_work = &lw, .right_lookup_work = &rw };
    var joined = try execute.innerEqualJoin(a, &root, owned.plan, qualified); defer joined.deinit();
    const left_ids = [_][]const u8{"l1", "l1", "l2", "l2"};
    const right_ids = [_][]const u8{"r1", "r2", "r1", "r2"};
    try std.testing.expectEqual(@as(usize, 4), joined.pairs.items.len);
    for (joined.pairs.items, left_ids, right_ids) |pair, l, r| {
        try std.testing.expectEqualStrings(l, pair.left_id); try std.testing.expectEqualStrings(r, pair.right_id);
    }
    try std.testing.expectEqual(@as(usize, 2), lw.document_gets);
    try std.testing.expectEqual(@as(usize, 2), rw.document_gets);
    var reference = try execute.innerEqualJoin(a, &root, reference_plan, .{}); defer reference.deinit();
    try std.testing.expectEqualDeep(reference.pairs.items, joined.pairs.items);
    var residual = try lower(a, statement ++ " AND left.rank > 1"); defer residual.deinit();
    var filtered = try execute.innerEqualJoin(a, &root, residual.plan, qualified); defer filtered.deinit();
    try std.testing.expectEqual(@as(usize, 2), filtered.pairs.items.len);
    for (filtered.pairs.items) |pair| try std.testing.expectEqualStrings("l2", pair.left_id);
    var limited = qualified; limited.max_outputs = 3;
    try std.testing.expectError(error.LimitExceeded, execute.innerEqualJoin(a, &root, owned.plan, limited));
    var cancel: Cancellation = .{}; limited = qualified;
    limited.budget = .{ .context = &cancel, .checkpoint = Cancellation.check };
    try std.testing.expectError(error.DeadlineExceeded, execute.innerEqualJoin(a, &root, owned.plan, limited));
    var retry = try execute.innerEqualJoin(a, &root, owned.plan, qualified); defer retry.deinit();
    try std.testing.expectEqual(@as(usize, 4), retry.pairs.items.len);
    try std.testing.expectEqual(@as(u64, 3), engine.sequence);
}

fn send(app: *rural.service_application.Application, id: u8, store_id: [16]u8, session_id: [16]u8,
    command: bool, operation: []const u8, arguments: []const u8) !std.json.Parsed(std.json.Value) {
    const current = try app.database.status();
    const metadata = if (command) try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"",
        .{ (try app.database.branchInfo(1, current.context)).head, current.receipt_epoch }) else try a.dupe(u8, "");
    defer a.free(metadata);
    const body = try std.fmt.allocPrint(a,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",
        .{ rural.product_contracts.protocol, std.fmt.bytesToHex(store_id, .lower), std.fmt.bytesToHex(session_id, .lower),
            std.fmt.bytesToHex([_]u8{id} ** 16, .lower), metadata, operation, arguments }); defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const response = try rural.service_application.Application.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io,
        .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (command) .command else .query, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn expectPairs(reply: std.json.Parsed(std.json.Value), count: usize) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
    const result = reply.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("inner_equal", result.get("join").?.string);
    try std.testing.expectEqual(count, result.get("pairs").?.array.items.len);
}
fn refuse(reply: std.json.Parsed(std.json.Value), code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
    try std.testing.expect(reply.value.object.get("result") == null);
}
test "authenticated WAL Application SQL join uses both maintained schemas and retains no read effects" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "sql-join", .{
        .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
        .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
            .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 } });
    defer db.close(); try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{51} ** 16 };
    defer app.deinitLeases();
    for ([_][]const u8{"left", "right"}, 0..) |collection, side| {
        app.maintained_index = config(collection);
        const schema_args = try std.fmt.allocPrint(a,
            "{{\"collection\":\"{s}\",\"schema\":{{\"format\":\"3\",\"id\":\"joined\",\"version\":\"1\",\"fields\":[{{\"name\":\"tag\",\"primitive\":\"string\",\"required\":true}},{{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true}}]}}}}", .{collection}); defer a.free(schema_args);
        {
            const reply = try send(&app, @intCast(60 + side * 3), (try db.status()).store_id, app.session_id, true, "define_schema", schema_args);
            defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
        }
        for (0..2) |index| {
            const args = try std.fmt.allocPrint(a, "{{\"collection\":\"{s}\",\"id\":\"{c}{d}\",\"body\":{{\"tag\":\"G\",\"rank\":{d}}}}}",
                .{ collection, @as(u8, if (side == 0) 'l' else 'r'), index + 1, index + 1 }); defer a.free(args);
            const reply = try send(&app, @intCast(61 + side * 3 + index), (try db.status()).store_id, app.session_id, true, "create", args);
            defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
            try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
        }
    }
    app.join_indexes = .{ .left = config("left"), .right = config("right") };
    const before = try db.status(); const head = (try db.branchInfo(1, before.context)).head;
    const sql_args = "{\"collection\":\"left\",\"join\":{\"collection\":\"right\"},\"sql_version\":\"rural.sql-inner-join/1\",\"sql\":\"SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE left.tag = 'G' AND right.tag = 'G'\"}";
    const typed_args = "{\"collection\":\"left\",\"join\":{\"collection\":\"right\",\"key\":\"tag\",\"right_key\":\"tag\"},\"predicates\":[{\"field\":\"tag\",\"operator\":\"eq\",\"value\":\"G\"}],\"right_predicates\":[{\"field\":\"tag\",\"operator\":\"eq\",\"value\":\"G\"}]}";
    const reply = try send(&app, 70, before.store_id, app.session_id, false, "query", sql_args); defer reply.deinit();
    // Historical Application may reject the new envelope before frontend version admission.
    // The positive assertion is the causal gate; no invented baseline exact code.
    try expectPairs(reply, 4);
    const pairs = reply.value.object.get("result").?.object.get("pairs").?.array.items;
    for (pairs, [_][]const u8{"l1", "l1", "l2", "l2"}, [_][]const u8{"r1", "r2", "r1", "r2"}) |pair, l, r| {
        const left = pair.object.get("left").?.object;
        const right = pair.object.get("right").?.object;
        try std.testing.expectEqualStrings(l, left.get("id").?.string);
        try std.testing.expectEqualStrings(r, right.get("id").?.string);
        try std.testing.expectEqualStrings("G", left.get("body").?.object.get("tag").?.string);
        try std.testing.expectEqualStrings("G", right.get("body").?.object.get("tag").?.string);
        try std.testing.expectEqual(@as(i64, l[1] - '0'), try schema.integerValue(left.get("body").?.object.get("rank").?));
        try std.testing.expectEqual(@as(i64, r[1] - '0'), try schema.integerValue(right.get("body").?.object.get("rank").?));
    }
    {
        const typed = try send(&app, 71, before.store_id, app.session_id, false, "query", typed_args); defer typed.deinit();
        try expectPairs(typed, 4);
        const typed_bytes = try std.json.Stringify.valueAlloc(a, typed.value.object.get("result").?, .{}); defer a.free(typed_bytes);
        const sql_bytes = try std.json.Stringify.valueAlloc(a, reply.value.object.get("result").?, .{}); defer a.free(sql_bytes);
        try std.testing.expectEqualStrings(typed_bytes, sql_bytes);
    }
    for ([_][]const u8{
        "{\"collection\":\"left\",\"join\":{\"collection\":\"right\"},\"sql_version\":\"rural.sql-inner-join/1\",\"sql\":\"SELECT * FROM left INNER JOIN right ON left.tag = right.tag WHERE right.rank = 9223372036854775808\"}",
        "{\"collection\":\"left\",\"join\":{\"collection\":\"right\",\"key\":\"tag\"},\"sql_version\":\"rural.sql-inner-join/1\",\"sql\":\"SELECT * FROM left INNER JOIN right ON left.tag = right.tag\"}",
        "{\"collection\":\"left\",\"join\":{\"collection\":\"right\"},\"predicates\":[],\"sql_version\":\"rural.sql-inner-join/1\",\"sql\":\"SELECT * FROM left INNER JOIN right ON left.tag = right.tag\"}",
    }, 0..) |invalid_args, index| {
        const denied = try send(&app, @intCast(80 + index), before.store_id, app.session_id, false, "query", invalid_args);
        defer denied.deinit(); try refuse(denied, "invalid_request");
        const unchanged = try db.status(); try std.testing.expectEqual(before.sequence, unchanged.sequence);
        try std.testing.expectEqual(before.receipts, unchanged.receipts);
        try std.testing.expectEqual(head, (try db.branchInfo(1, unchanged.context)).head);
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    for ([_]bool{ false, true }, 0..) |wrong_session, index| {
        const denied = try send(&app, @intCast(72 + index), if (wrong_session) before.store_id else .{99} ** 16,
            if (wrong_session) .{99} ** 16 else app.session_id, false, "query", sql_args); defer denied.deinit();
        try refuse(denied, if (wrong_session) "stale_session" else "wrong_store");
    }
    const after = try db.status(); try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts); try std.testing.expectEqual(head, (try db.branchInfo(1, after.context)).head);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    try nativeRefusal();
}

fn nativeRefusal() !void {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io, "native", .fromMode(0o700));
    var db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "native", .{
        .mode = .create, .store_id = .{151} ** 16, .incarnation = .{152} ** 16, .receipt_cap = 16,
        .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 16 * 1024 * 1024,
    });
    defer db.close(); try rural.service_profile.bootstrap(&db);
    {
        var captured = try db.nativeRead(1); defer captured.deinit();
        // Empty fork selected4, complete-profile selected8; each canonical
        // history is exactly one chunk. No schema/document/index seed exists.
        try std.testing.expectEqual(@as(u64, 8), captured.view.recordCount());
        var buffer: [4096]u8 = undefined;
        for ([_]u64{1, 2}) |sequence| {
            const first = rural.paged_history.key(sequence, 0);
            const extra = rural.paged_history.key(sequence, 1);
            // History keys already address the physical namespace. The query
            // Source adapter would wrap them as logical branch-local keys.
            try std.testing.expect((try captured.view.getInto(&first, &buffer, null)) != null);
            try std.testing.expect((try captured.view.getInto(&extra, &buffer, null)) == null);
        }
    }
    var audit: rural.document_index.secondary.AuditWork = .{};
    var lookup: rural.document_index.secondary.LookupWork = .{};
    var work: rural.performance_contract.QueryCounters = .{};
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{153} ** 16,
        .index_work = &audit, .index_lookup_work = &lookup, .index_query_work = &work };
    defer app.deinitLeases();
    const before = try db.status(); const head = (try db.branchInfo(1, before.context)).head;
    const dynamic = db.native_budget.?.dynamic;
    const scratch = db.native_budget.?.scratch;
    const leases = db.native_budget.?.owner_leases;
    const reply = try send(&app, 90, before.store_id, app.session_id, false, "query",
        "{\"collection\":\"left\",\"join\":{\"collection\":\"right\"},\"sql_version\":\"rural.sql-inner-join/1\",\"sql\":\"SELECT * FROM left INNER JOIN right ON left.tag = right.tag\"}");
    defer reply.deinit(); try refuse(reply, "unsupported_operation");
    // Existing authorization may read the service profile. Only query/index
    // owner work is zero, and missing join configuration must not be consulted.
    try std.testing.expectEqual(@as(usize, 0), audit.map_visits);
    try std.testing.expectEqual(@as(usize, 0), lookup.index_seeks);
    try std.testing.expectEqual(@as(usize, 0), lookup.document_gets);
    try std.testing.expectEqual(@as(usize, 0), work.visited_keys);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    const after = try db.status(); try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts); try std.testing.expectEqual(head, (try db.branchInfo(1, after.context)).head);
    try std.testing.expectEqual(dynamic, db.native_budget.?.dynamic);
    try std.testing.expectEqual(scratch, db.native_budget.?.scratch);
    try std.testing.expectEqual(leases, db.native_budget.?.owner_leases);
}
