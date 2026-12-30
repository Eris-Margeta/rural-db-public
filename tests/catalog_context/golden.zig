const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const mcp_server = rural.mcp_server;
const mcp_tools = rural.mcp_tools;
const mcp_local = rural.mcp_local;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);

const db_options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

const projects_schema = "{\"collection\":\"projects\",\"schema\":{\"format\":\"3\",\"id\":\"project\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";
const teams_schema = "{\"collection\":\"teams\",\"schema\":{\"format\":\"3\",\"id\":\"team\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true}]}}";

fn dispatchRaw(app: *App, body: []const u8, is_query: bool, principal_id: []const u8, can_write: bool) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (is_query) .query else .command,
        .principal_id = principal_id,
        .can_write = can_write,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always, .parse_numbers = false });
}

fn buildEnvelope(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const status = try app.database.status();
    var admission_buf: [96]u8 = undefined;
    const admission = if (head) |h|
        try std.fmt.bufPrint(&admission_buf, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, status.receipt_epoch })
    else
        "";
    return std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",
        .{
            rural.product_contracts.protocol,
            std.fmt.bytesToHex(status.store_id, .lower),
            std.fmt.bytesToHex(app.session_id, .lower),
            std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
            branch,
            admission,
            operation,
            args,
        },
    );
}

fn sendAs(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8, principal_id: []const u8, can_write: bool) !Reply {
    const body = try buildEnvelope(app, id, branch, head, operation, args);
    defer std.testing.allocator.free(body);
    return dispatchRaw(app, body, head == null, principal_id, can_write);
}

fn sendOwner(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    return sendAs(app, id, branch, head, operation, args, "owner", true);
}

fn branchHead(db: *Database, branch: u64) !u64 {
    const status = try db.status();
    return (try db.branchInfo(branch, status.context)).head;
}

fn expectOk(reply: Reply) !Value {
    try std.testing.expectEqual(true, reply.value.object.get("ok").?.bool);
    return reply.value.object.get("result").?;
}

fn expectErrorCode(reply: Reply, code: []const u8) !void {
    try std.testing.expectEqual(false, reply.value.object.get("ok").?.bool);
    const actual = reply.value.object.get("error").?.object.get("code").?.string;
    try std.testing.expectEqualStrings(code, actual);
}

fn expectKeysOnly(obj: std.json.ObjectMap, allowed: []const []const u8) !void {
    for (obj.keys()) |key| {
        var found = false;
        for (allowed) |name| {
            if (std.mem.eql(u8, key, name)) {
                found = true;
                break;
            }
        }
        if (!found) return error.UnexpectedJsonKey;
    }
}

fn validateCatalogResult(result: Value) !void {
    try std.testing.expect(result == .object);
    try expectKeysOnly(result.object, &.{ "entries", "omitted_detail", "coverage" });
    const entries = result.object.get("entries").?;
    try std.testing.expect(entries == .array);
    try std.testing.expect(result.object.get("omitted_detail").? == .bool);
    const cov = result.object.get("coverage").?;
    try std.testing.expect(cov == .object);
    try expectKeysOnly(cov.object, &.{ "store_id", "branch_id", "snapshot", "authority_epoch", "coverage_position", "catalog_version" });
    for (entries.array.items) |entry| {
        try std.testing.expect(entry == .object);
        try expectKeysOnly(entry.object, &.{ "name", "kind", "version", "unit", "asset", "scale", "description" });
        try std.testing.expect(entry.object.get("name").? == .string);
        try std.testing.expect(entry.object.get("kind").? == .string);
        try std.testing.expect(entry.object.get("version").? == .string);
    }
}

fn validateContextResult(result: Value) !void {
    try std.testing.expect(result == .object);
    try expectKeysOnly(result.object, &.{ "facts", "coverage", "omitted_detail", "authority_epoch" });
    const facts = result.object.get("facts").?;
    try std.testing.expect(facts == .array);
    try std.testing.expect(result.object.get("omitted_detail").? == .bool);
    try std.testing.expect(result.object.get("authority_epoch").? == .string);
    const cov = result.object.get("coverage").?;
    try std.testing.expect(cov == .object);
    try expectKeysOnly(cov.object, &.{ "store_id", "branch_id", "snapshot", "authority_epoch", "coverage_position", "schema_version" });
    for (facts.array.items) |fact| {
        try std.testing.expect(fact == .object);
        try expectKeysOnly(fact.object, &.{ "text", "conflicting", "evidence" });
        try std.testing.expect(fact.object.get("text").? == .string);
        try std.testing.expect(fact.object.get("conflicting").? == .bool);
        if (fact.object.get("evidence")) |ev| {
            try std.testing.expect(ev == .string);
            try std.testing.expect(ev.string.len > 0 and ev.string.len <= 128);
            try std.testing.expect(std.mem.startsWith(u8, ev.string, "ev_"));
        }
    }
}

fn validateExpandResult(result: Value) !void {
    try std.testing.expect(result == .object);
    try expectKeysOnly(result.object, &.{ "handle", "status", "records", "coverage", "authority_epoch" });
    try std.testing.expect(result.object.get("handle").? == .string);
    const status_val = result.object.get("status").?.string;
    try std.testing.expect(std.mem.eql(u8, status_val, "ok") or std.mem.eql(u8, status_val, "deleted"));
    try std.testing.expect(result.object.get("records").? == .array);
    try std.testing.expect(result.object.get("authority_epoch").? == .string);
    const cov = result.object.get("coverage").?;
    try std.testing.expect(cov == .object);
    try expectKeysOnly(cov.object, &.{ "store_id", "branch_id", "snapshot", "authority_epoch", "coverage_position", "schema_version" });
}

fn seedFixture(app: *App) !void {
    try rural.service_profile.bootstrap(app.database);

    var r1 = try sendOwner(app, 1, 1, try branchHead(app.database, 1), "define_schema", projects_schema);
    defer r1.deinit();
    _ = try expectOk(r1);

    var r2 = try sendOwner(app, 2, 1, try branchHead(app.database, 1), "define_schema", teams_schema);
    defer r2.deinit();
    _ = try expectOk(r2);

    var r3 = try sendOwner(app, 3, 1, try branchHead(app.database, 1), "create", "{\"collection\":\"projects\",\"id\":\"p1\",\"body\":{\"title\":\"Alpha\"}}");
    defer r3.deinit();
    _ = try expectOk(r3);

    var r4 = try sendOwner(app, 4, 1, try branchHead(app.database, 1), "create", "{\"collection\":\"projects\",\"id\":\"p2\",\"body\":{\"title\":\"Beta\"}}");
    defer r4.deinit();
    _ = try expectOk(r4);

    var r5 = try sendOwner(app, 5, 1, try branchHead(app.database, 1), "create", "{\"collection\":\"teams\",\"id\":\"t1\",\"body\":{\"name\":\"Core\"}}");
    defer r5.deinit();
    _ = try expectOk(r5);

    var r6 = try sendOwner(app, 6, 2, try branchHead(app.database, 2), "register_source", "{\"source_id\":\"s1\",\"island_id\":\"island-a\"}");
    defer r6.deinit();
    _ = try expectOk(r6);

    var r7 = try sendOwner(app, 7, 2, try branchHead(app.database, 2), "define_metric", "{\"id\":\"rev\",\"version\":\"1\",\"source_metric\":\"raw_rev\",\"aggregation\":\"sum\",\"unit\":{\"asset\":\"TEST_CREDIT\",\"scale\":\"2\"}}");
    defer r7.deinit();
    _ = try expectOk(r7);
}

test "golden 1: HTTP catalog validates frozen schema for schema, collection, metric, prefix, empty, and limit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    // Schema catalog
    var schemas = try sendOwner(&app, 10, 1, null, "catalog", "{\"kind\":\"schema\"}");
    defer schemas.deinit();
    const s_res = try expectOk(schemas);
    try validateCatalogResult(s_res);
    try std.testing.expectEqual(@as(usize, 2), s_res.object.get("entries").?.array.items.len);
    try std.testing.expectEqual(false, s_res.object.get("omitted_detail").?.bool);

    // Collection catalog with prefix filter
    var cols = try sendOwner(&app, 11, 1, null, "catalog", "{\"kind\":\"collection\",\"name_prefix\":\"pro\"}");
    defer cols.deinit();
    const c_res = try expectOk(cols);
    try validateCatalogResult(c_res);
    try std.testing.expectEqual(@as(usize, 1), c_res.object.get("entries").?.array.items.len);
    try std.testing.expectEqualStrings("projects", c_res.object.get("entries").?.array.items[0].object.get("name").?.string);

    // Metric catalog with unit/asset/scale
    var metrics = try sendOwner(&app, 12, 1, null, "catalog", "{\"kind\":\"metric\"}");
    defer metrics.deinit();
    const m_res = try expectOk(metrics);
    try validateCatalogResult(m_res);
    try std.testing.expectEqual(@as(usize, 1), m_res.object.get("entries").?.array.items.len);
    const m_entry = m_res.object.get("entries").?.array.items[0].object;
    try std.testing.expectEqualStrings("rev", m_entry.get("name").?.string);
    try std.testing.expectEqualStrings("TEST_CREDIT", m_entry.get("asset").?.string);
    try std.testing.expectEqualStrings("2", m_entry.get("scale").?.string);

    // Empty authorized set
    var empty = try sendOwner(&app, 13, 1, null, "catalog", "{\"kind\":\"schema\",\"name_prefix\":\"zzz\"}");
    defer empty.deinit();
    const e_res = try expectOk(empty);
    try validateCatalogResult(e_res);
    try std.testing.expectEqual(@as(usize, 0), e_res.object.get("entries").?.array.items.len);
    try std.testing.expectEqual(false, e_res.object.get("omitted_detail").?.bool);

    // Budget truncation sets omitted_detail
    var trunc = try sendOwner(&app, 14, 1, null, "catalog", "{\"kind\":\"schema\",\"limit\":\"1\"}");
    defer trunc.deinit();
    const t_res = try expectOk(trunc);
    try validateCatalogResult(t_res);
    try std.testing.expectEqual(@as(usize, 1), t_res.object.get("entries").?.array.items.len);
    try std.testing.expectEqual(true, t_res.object.get("omitted_detail").?.bool);
}

test "golden 2: HTTP context and expand round-trip validates frozen schemas" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    var ctx = try sendOwner(&app, 20, 1, null, "context", "{\"collection\":\"projects\",\"purpose\":\"inspect projects\",\"sort\":{\"field\":\"title\",\"descending\":false}}");
    defer ctx.deinit();
    const c_res = try expectOk(ctx);
    try validateContextResult(c_res);
    const facts = c_res.object.get("facts").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), facts.len);
    try std.testing.expectEqual(false, c_res.object.get("omitted_detail").?.bool);

    const handle = facts[0].object.get("evidence").?.string;
    const expand_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"handle\":\"{s}\"}}", .{handle});
    defer std.testing.allocator.free(expand_args);
    var exp = try sendOwner(&app, 21, 1, null, "expand", expand_args);
    defer exp.deinit();
    const e_res = try expectOk(exp);
    try validateExpandResult(e_res);
    try std.testing.expectEqualStrings("ok", e_res.object.get("status").?.string);
    const records = e_res.object.get("records").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), records.len);
    try std.testing.expectEqualStrings("p1", records[0].object.get("id").?.string);
}

test "a reader's refused query is denied before parsing and without its request id" {
    const a = std.testing.allocator;
    const zeros = "00000000000000000000000000000000";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    const plain = try buildEnvelope(&app, 70, 1, null, "query", "{\"collection\":\"projects\"}");
    defer a.free(plain);
    // An open operation named in the wrong place does not open the request.
    const nested = try buildEnvelope(&app, 71, 1, null, "query", "{\"collection\":\"projects\",\"operation\":\"catalog\"}");
    defer a.free(nested);
    const escaped = try std.mem.replaceOwned(u8, a, nested, "\"operation\":\"query\"", "\"operat\\u0069on\":\"query\"");
    defer a.free(escaped);
    try std.testing.expect(!std.mem.eql(u8, nested, escaped));
    for ([_][]const u8{ plain, nested, escaped, plain[0 .. plain.len - 1], "{", "" }) |body| {
        for ([_][]const u8{ "reader", "stranger", "owner" }) |principal| {
            var reply = try dispatchRaw(&app, body, true, principal, false);
            defer reply.deinit();
            try expectErrorCode(reply, "forbidden");
            try std.testing.expectEqualStrings(zeros, reply.value.object.get("request_id").?.string);
        }
    }

    // A served reader still gets its own id, also when a value is the word "operation".
    const open = try buildEnvelope(&app, 72, 1, null, "catalog", "{\"kind\":\"schema\",\"name_prefix\":\"operation\"}");
    defer a.free(open);
    var served = try dispatchRaw(&app, open, true, "reader", false);
    defer served.deinit();
    _ = try expectOk(served);
    try std.testing.expect(std.mem.indexOf(u8, open, served.value.object.get("request_id").?.string) != null);
}

test "golden 3: read-only credential works for catalog, context, expand and denies writes and foreign handles" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    // Read-only credential succeeds on catalog
    var cat = try sendAs(&app, 30, 1, null, "catalog", "{\"kind\":\"schema\"}", "reader", false);
    defer cat.deinit();
    try validateCatalogResult(try expectOk(cat));

    // Read-only credential succeeds on context
    var ctx = try sendAs(&app, 31, 1, null, "context", "{\"collection\":\"projects\",\"purpose\":\"read-only audit\"}", "reader", false);
    defer ctx.deinit();
    const c_res = try expectOk(ctx);
    try validateContextResult(c_res);
    const reader_handle = c_res.object.get("facts").?.array.items[0].object.get("evidence").?.string;

    // Read-only credential succeeds on expand of its own handle
    const exp_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"handle\":\"{s}\"}}", .{reader_handle});
    defer std.testing.allocator.free(exp_args);
    var exp = try sendAs(&app, 32, 1, null, "expand", exp_args, "reader", false);
    defer exp.deinit();
    const e_res = try expectOk(exp);
    try validateExpandResult(e_res);
    try std.testing.expectEqualStrings("ok", e_res.object.get("status").?.string);

    // Foreign principal cannot expand reader's handle
    var foreign = try sendAs(&app, 33, 1, null, "expand", exp_args, "owner", true);
    defer foreign.deinit();
    try expectErrorCode(foreign, "forbidden");

    // Read-only credential is still forbidden on writes
    var denied_write = try sendAs(&app, 34, 1, try branchHead(&db, 1), "create", "{\"collection\":\"projects\",\"id\":\"p9\",\"body\":{\"title\":\"Nope\"}}", "reader", false);
    defer denied_write.deinit();
    try expectErrorCode(denied_write, "forbidden");
}

test "golden 4: unknown fields, invalid kinds, and out-of-range budgets rejected on HTTP and MCP" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    // HTTP catalog rejections
    for ([_]struct { args: []const u8, code: []const u8 }{
        .{ .args = "{\"kind\":\"schema\",\"extra\":1}", .code = "invalid_request" },
        .{ .args = "{\"kind\":\"schema\",\"collection\":\"projects\"}", .code = "invalid_request" },
        .{ .args = "{\"kind\":\"unknown\"}", .code = "invalid_request" },
        .{ .args = "{\"kind\":\"schema\",\"limit\":\"0\"}", .code = "limit_exceeded" },
        .{ .args = "{\"kind\":\"schema\",\"limit\":\"201\"}", .code = "limit_exceeded" },
    }) |case| {
        var r = try sendOwner(&app, 40, 1, null, "catalog", case.args);
        defer r.deinit();
        try expectErrorCode(r, case.code);
    }

    // HTTP context rejections
    for ([_]struct { args: []const u8, code: []const u8 }{
        .{ .args = "{\"collection\":\"projects\",\"purpose\":\"ok\",\"extra\":true}", .code = "invalid_request" },
        .{ .args = "{\"collection\":\"projects\"}", .code = "invalid_request" },
        .{ .args = "{\"collection\":\"projects\",\"purpose\":\"\"}", .code = "invalid_request" },
        .{ .args = "{\"collection\":\"projects\",\"purpose\":\"ok\",\"max_facts\":\"33\"}", .code = "limit_exceeded" },
        .{ .args = "{\"collection\":\"projects\",\"purpose\":\"ok\",\"max_handles\":\"17\"}", .code = "limit_exceeded" },
    }) |case| {
        var r = try sendOwner(&app, 41, 1, null, "context", case.args);
        defer r.deinit();
        try expectErrorCode(r, case.code);
    }

    // HTTP expand rejections
    for ([_]struct { args: []const u8, code: []const u8 }{
        .{ .args = "{\"handle\":\"ev_1\",\"extra\":true}", .code = "invalid_request" },
        .{ .args = "{\"handle\":\"ev_1\",\"collection\":\"projects\"}", .code = "invalid_request" },
        .{ .args = "{\"handle\":\"\"}", .code = "invalid_request" },
        .{ .args = "{\"handle\":\"ev_1\",\"limit\":\"201\"}", .code = "limit_exceeded" },
    }) |case| {
        var r = try sendOwner(&app, 42, 1, null, "expand", case.args);
        defer r.deinit();
        try expectErrorCode(r, case.code);
    }

    // MCP builder rejections (unknown fields, scope overrides, bounds)
    const parse = struct {
        fn run(raw: []const u8) !std.json.Parsed(Value) {
            return std.json.parseFromSlice(Value, std.testing.allocator, raw, .{ .allocate = .alloc_always, .parse_numbers = false });
        }
    }.run;

    var bad_cat = try parse("{\"kind\":\"schema\",\"collection\":\"projects\"}");
    defer bad_cat.deinit();
    try std.testing.expectError(error.ScopeOverride, mcp_local.buildCatalog(std.testing.allocator, @splat(1), bad_cat.value));

    var bad_ctx = try parse("{\"purpose\":\"ok\",\"collection\":\"projects\"}");
    defer bad_ctx.deinit();
    try std.testing.expectError(error.ScopeOverride, mcp_local.buildContext(std.testing.allocator, "projects", @splat(2), bad_ctx.value));

    var bad_ctx_limit = try parse("{\"purpose\":\"ok\",\"max_facts\":\"33\"}");
    defer bad_ctx_limit.deinit();
    try std.testing.expectError(error.LimitExceeded, mcp_local.buildContext(std.testing.allocator, "projects", @splat(3), bad_ctx_limit.value));

    var bad_exp = try parse("{\"handle\":\"ev_1\",\"unknown\":true}");
    defer bad_exp.deinit();
    try std.testing.expectError(error.ScopeOverride, mcp_local.buildExpand(std.testing.allocator, @splat(4), bad_exp.value));
}

test "golden 5: context budgets enforce max_facts and max_handles with omitted_detail" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    // Add 2 more projects (total 4)
    var a1 = try sendOwner(&app, 50, 1, try branchHead(&db, 1), "create", "{\"collection\":\"projects\",\"id\":\"p3\",\"body\":{\"title\":\"Gamma\"}}");
    defer a1.deinit();
    _ = try expectOk(a1);
    var a2 = try sendOwner(&app, 51, 1, try branchHead(&db, 1), "create", "{\"collection\":\"projects\",\"id\":\"p4\",\"body\":{\"title\":\"Delta\"}}");
    defer a2.deinit();
    _ = try expectOk(a2);

    // max_facts = 2 truncates facts and marks omitted_detail
    var f_lim = try sendOwner(&app, 52, 1, null, "context", "{\"collection\":\"projects\",\"purpose\":\"fact cap\",\"max_facts\":\"2\",\"max_handles\":\"2\"}");
    defer f_lim.deinit();
    const f_res = try expectOk(f_lim);
    try validateContextResult(f_res);
    try std.testing.expectEqual(@as(usize, 2), f_res.object.get("facts").?.array.items.len);
    try std.testing.expectEqual(true, f_res.object.get("omitted_detail").?.bool);

    // max_handles = 1 with max_facts = 4 returns 4 facts, only 1 with evidence handle, omitted_detail = true
    var h_lim = try sendOwner(&app, 53, 1, null, "context", "{\"collection\":\"projects\",\"purpose\":\"handle cap\",\"max_facts\":\"4\",\"max_handles\":\"1\"}");
    defer h_lim.deinit();
    const h_res = try expectOk(h_lim);
    try validateContextResult(h_res);
    const facts = h_res.object.get("facts").?.array.items;
    try std.testing.expectEqual(@as(usize, 4), facts.len);
    try std.testing.expectEqual(true, h_res.object.get("omitted_detail").?.bool);
    var handle_count: usize = 0;
    for (facts) |fact| if (fact.object.get("evidence") != null) {
        handle_count += 1;
    };
    try std.testing.expectEqual(@as(usize, 1), handle_count);
}

test "golden 6: expand denies unknown handle, marks deleted source, and fails closed on stale authority" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    // Unknown handle
    var unk = try sendOwner(&app, 60, 1, null, "expand", "{\"handle\":\"ev_00000000000000000000000000000000\"}");
    defer unk.deinit();
    try expectErrorCode(unk, "not_found");

    // Issue handles for p1 and p2
    var ctx = try sendOwner(&app, 61, 1, null, "context", "{\"collection\":\"projects\",\"purpose\":\"lifecycle\",\"sort\":{\"field\":\"title\",\"descending\":false}}");
    defer ctx.deinit();
    const facts = (try expectOk(ctx)).object.get("facts").?.array.items;
    const h1 = facts[0].object.get("evidence").?.string;
    const h2 = facts[1].object.get("evidence").?.string;

    // Delete p1 -> expand reports explicit deleted status with empty records
    var del = try sendOwner(&app, 62, 1, try branchHead(&db, 1), "delete", "{\"collection\":\"projects\",\"id\":\"p1\"}");
    defer del.deinit();
    _ = try expectOk(del);

    const h1_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"handle\":\"{s}\"}}", .{h1});
    defer std.testing.allocator.free(h1_args);
    var exp_del = try sendOwner(&app, 63, 1, null, "expand", h1_args);
    defer exp_del.deinit();
    const d_res = try expectOk(exp_del);
    try validateExpandResult(d_res);
    try std.testing.expectEqualStrings("deleted", d_res.object.get("status").?.string);
    try std.testing.expectEqual(@as(usize, 0), d_res.object.get("records").?.array.items.len);

    // Advance branch 2 authority epoch -> expand on h2 fails closed with conflict
    var auth_adv = try sendOwner(&app, 64, 2, try branchHead(&db, 2), "register_source", "{\"source_id\":\"s2\",\"island_id\":\"island-b\"}");
    defer auth_adv.deinit();
    _ = try expectOk(auth_adv);

    const h2_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"handle\":\"{s}\"}}", .{h2});
    defer std.testing.allocator.free(h2_args);
    var exp_stale = try sendOwner(&app, 65, 1, null, "expand", h2_args);
    defer exp_stale.deinit();
    try expectErrorCode(exp_stale, "conflict");
}

test "golden 7: MCP advertises catalog, context, expand and executes them over read-only scope" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", db_options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{0xaa} ** 16 };
    defer app.deinitLeases();
    try seedFixture(&app);

    const Bridge = struct {
        app: *App,
        allocator: std.mem.Allocator,
        last_output: ?[]u8 = null,
        counter: u8 = 100,

        fn deinit(self: *@This()) void {
            if (self.last_output) |buf| self.allocator.free(buf);
            self.last_output = null;
        }

        fn call(raw: ?*anyopaque, scope: mcp_tools.Scope, invocation: mcp_tools.Invocation) ![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.last_output) |buf| self.allocator.free(buf);
            self.last_output = null;
            self.counter +%= 1;
            const id: [16]u8 = @splat(self.counter);

            const local_wire = switch (invocation.name) {
                .catalog => try mcp_local.buildCatalog(self.allocator, id, invocation.arguments),
                .context => try mcp_local.buildContext(self.allocator, scope.collection.?, id, invocation.arguments),
                .expand => try mcp_local.buildExpand(self.allocator, id, invocation.arguments),
                else => return error.UnsupportedTool,
            };
            defer self.allocator.free(local_wire);

            // Inject store_id and session_id just like Session.send does on the wire.
            var parsed_wire = try std.json.parseFromSlice(Value, self.allocator, local_wire, .{ .allocate = .alloc_always, .parse_numbers = false });
            defer parsed_wire.deinit();
            const status = try self.app.database.status();
            const store_hex = std.fmt.bytesToHex(status.store_id, .lower);
            const sess_hex = std.fmt.bytesToHex(self.app.session_id, .lower);
            try parsed_wire.value.object.put(self.allocator, "store_id", .{ .string = &store_hex });
            try parsed_wire.value.object.put(self.allocator, "session_id", .{ .string = &sess_hex });
            const service_body = try std.json.Stringify.valueAlloc(self.allocator, parsed_wire.value, .{});
            defer self.allocator.free(service_body);

            var reply = try dispatchRaw(self.app, service_body, true, "mcp-reader", scope.can_write);
            defer reply.deinit();
            const ok = reply.value.object.get("ok").?.bool;
            if (!ok) {
                const err_txt = try std.json.Stringify.valueAlloc(self.allocator, reply.value, .{});
                defer self.allocator.free(err_txt);
                self.last_output = try std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = err_txt }}, .isError = true }, .{});
                return self.last_output.?;
            }
            const res_txt = try std.json.Stringify.valueAlloc(self.allocator, reply.value.object.get("result").?, .{});
            defer self.allocator.free(res_txt);
            self.last_output = try std.json.Stringify.valueAlloc(self.allocator, .{ .content = .{.{ .type = "text", .text = res_txt }}, .isError = false }, .{});
            return self.last_output.?;
        }
    };

    var bridge: Bridge = .{ .app = &app, .allocator = std.testing.allocator };
    defer bridge.deinit();

    const auth_epoch = try branchHead(&db, 2);
    var gateway: mcp_server.Gateway = .{
        .allocator = std.testing.allocator,
        .scope = .{ .branch_id = 1, .collection = "projects", .can_write = false, .authority_epoch = auth_epoch },
        .dispatcher = .{ .context = &bridge, .call = Bridge.call },
        .available_tools = mcp_local.advertised_tools,
    };

    const init_reply = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"golden\",\"version\":\"1\"}}}")).?;
    defer std.testing.allocator.free(init_reply);
    try std.testing.expect((try gateway.handle("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")) == null);

    // tools/list advertises catalog, query, context, expand, changes (and NOT transact)
    const list_reply = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}")).?;
    defer std.testing.allocator.free(list_reply);
    var list_parsed = try std.json.parseFromSlice(Value, std.testing.allocator, list_reply, .{ .allocate = .alloc_always });
    defer list_parsed.deinit();
    const listed = list_parsed.value.object.get("result").?.object.get("tools").?.array.items;
    try std.testing.expectEqual(@as(usize, 5), listed.len);
    const expected_names = [_][]const u8{ "catalog", "query", "context", "expand", "changes" };
    for (listed, expected_names) |tool_obj, expected_name| {
        try std.testing.expectEqualStrings(expected_name, tool_obj.object.get("name").?.string);
        const schema_obj = tool_obj.object.get("inputSchema").?.object;
        try std.testing.expectEqual(false, schema_obj.get("additionalProperties").?.bool);
    }

    // tools/call catalog
    const cat_reply = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"catalog\",\"arguments\":{\"kind\":\"schema\"}}}")).?;
    defer std.testing.allocator.free(cat_reply);
    var cat_rpc = try std.json.parseFromSlice(Value, std.testing.allocator, cat_reply, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer cat_rpc.deinit();
    try std.testing.expectEqual(false, cat_rpc.value.object.get("result").?.object.get("isError").?.bool);
    const cat_text = cat_rpc.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
    var cat_payload = try std.json.parseFromSlice(Value, std.testing.allocator, cat_text, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer cat_payload.deinit();
    try validateCatalogResult(cat_payload.value);

    // tools/call context
    const ctx_reply = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"context\",\"arguments\":{\"purpose\":\"mcp golden check\",\"sort\":{\"field\":\"title\",\"descending\":false}}}}")).?;
    defer std.testing.allocator.free(ctx_reply);
    var ctx_rpc = try std.json.parseFromSlice(Value, std.testing.allocator, ctx_reply, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer ctx_rpc.deinit();
    try std.testing.expectEqual(false, ctx_rpc.value.object.get("result").?.object.get("isError").?.bool);
    const ctx_text = ctx_rpc.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
    var ctx_payload = try std.json.parseFromSlice(Value, std.testing.allocator, ctx_text, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer ctx_payload.deinit();
    try validateContextResult(ctx_payload.value);
    const handle = ctx_payload.value.object.get("facts").?.array.items[0].object.get("evidence").?.string;

    // tools/call expand
    const exp_req = try std.fmt.allocPrint(std.testing.allocator, "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"expand\",\"arguments\":{{\"handle\":\"{s}\"}}}}}}", .{handle});
    defer std.testing.allocator.free(exp_req);
    const exp_reply = (try gateway.handle(exp_req)).?;
    defer std.testing.allocator.free(exp_reply);
    var exp_rpc = try std.json.parseFromSlice(Value, std.testing.allocator, exp_reply, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer exp_rpc.deinit();
    try std.testing.expectEqual(false, exp_rpc.value.object.get("result").?.object.get("isError").?.bool);
    const exp_text = exp_rpc.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
    var exp_payload = try std.json.parseFromSlice(Value, std.testing.allocator, exp_text, .{ .allocate = .alloc_always, .parse_numbers = false });
    defer exp_payload.deinit();
    try validateExpandResult(exp_payload.value);
    try std.testing.expectEqualStrings("ok", exp_payload.value.object.get("status").?.string);
}
