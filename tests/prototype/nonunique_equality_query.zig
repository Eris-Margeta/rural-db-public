const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const secondary = rural.document_index.secondary;
const docs = rural.documents;
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .nullable = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
} };
const fields: []const []const u8 = &.{"group"};
const config: docs.MaintainedIndex = .{ .collection = "items", .generation = 7, .equality_fields = fields };
const limits: state.Limits = .{ .max_mutations = 64, .max_records_per_branch = 128, .max_receipts = 64,
    .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 65536 };
fn commit(engine: *state.Engine, id: u8, command: state.Command) !state.Receipt {
    var prepared = try engine.prepare(.{ .receipt_epoch = 1, .context = engine.currentContext(), .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit(); return engine.commit(&prepared);
}
fn fixture() !state.Engine {
    var engine = try state.Engine.init(a, limits); errdefer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    _ = try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
        .key = try rural.schema_catalog.key(arena.allocator(), "items"),
        .value = try rural.schema_catalog.encode(arena.allocator(), definition),
    } }} } });
    return engine;
}
fn item(head: u64, id: []const u8, body: []const u8, mode: docs.Mode, revision: ?u64) docs.BatchItem {
    return .{ .mode = mode, .write = .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = head,
        .expected_revision = revision, .collection = "items", .id = id, .schema = definition,
        .owner_id = "owner", .scope_id = "local", .body_json = body } };
}
fn batch(engine: *state.Engine, id: u8, items: []const docs.BatchItem) !state.Receipt {
    var root = try engine.snapshot(1); defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const command = try docs.lowerMaintainedBatch(arena.allocator(), &root, limits, items, config);
    return commit(engine, id, command);
}
const execute = rural.query_execute;
const Plan = rural.query_plan.Plan;
fn releaseRows(allocator: std.mem.Allocator, rows: *std.array_list.Managed(execute.Result)) void {
    for (rows.items) |row| { allocator.free(row.id); allocator.free(row.encoded); }
    rows.deinit();
}
fn equal(value: std.json.Value) rural.query_plan.Predicate {
    return .{ .compare = .{ .field = "group", .operator = .eq, .value = value } };
}

test "configured equality multiple hits use one bucket and preserve residual topK and aggregate semantics" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":\"A\",\"rank\":2}", .create, null),
        item(1, "b", "{\"group\":\"A\",\"rank\":1}", .create, null), item(1, "c", "{\"group\":\"B\",\"rank\":9}", .create, null)});
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
    var work: secondary.LookupWork = .{};
    var counters: rural.performance_contract.QueryCounters = .{};
    const query: Plan = .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "A" })},
        .sort = .{ .field = "rank" }, .limit = 1 };
    var rows = try execute.run(a, &root, query, .{ .qualified_generation = &proof, .lookup_work = &work, .counters = &counters });
    defer releaseRows(a, &rows);
    try std.testing.expectEqual(@as(usize, 1), rows.items.len);
    try std.testing.expectEqualStrings("b", rows.items[0].id);
    try std.testing.expectEqual(@as(usize, 2), counters.visited_keys);
    try std.testing.expectEqual(@as(usize, 2), work.document_gets);
    try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
    try std.testing.expect(work.index_entries <= 3);
    var scan = try execute.run(a, &root, query, .{}); defer releaseRows(a, &scan);
    try std.testing.expectEqualStrings(scan.items[0].encoded, rows.items[0].encoded);
    const residual: Plan = .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "A" }),
        .{ .compare = .{ .field = "rank", .operator = .gt, .value = .{ .integer = 1 } } }}, .limit = 4 };
    var filtered = try execute.run(a, &root, residual, .{ .qualified_generation = &proof }); defer releaseRows(a, &filtered);
    try std.testing.expectEqual(@as(usize, 1), filtered.items.len); try std.testing.expectEqualStrings("a", filtered.items[0].id);
    const count: Plan = .{ .branch_id = 1, .collection = "items", .predicates = query.predicates, .aggregate = .count, .limit = 0 };
    try std.testing.expectEqual(@as(u64, 2), try execute.count(a, &root, count, .{ .qualified_generation = &proof }));
    const sum: Plan = .{ .branch_id = 1, .collection = "items", .predicates = query.predicates, .aggregate = .sum, .aggregate_field = "rank", .limit = 0 };
    try std.testing.expectEqual(@as(?i64, 3), try execute.sum(a, &root, sum, .{ .qualified_generation = &proof }));
    const grouping: Plan = .{ .branch_id = 1, .collection = "items", .predicates = query.predicates, .aggregate = .group_count, .group_field = "rank", .limit = 0 };
    var groups = try execute.groupCount(a, &root, grouping, .{ .qualified_generation = &proof }); defer groups.deinit();
    try std.testing.expectEqual(@as(usize, 2), groups.groups.items.len);
    for (groups.groups.items) |group| try std.testing.expectEqual(@as(u64, 1), group.count);
    var scan_groups = try execute.groupCount(a, &root, grouping, .{}); defer scan_groups.deinit();
    try std.testing.expectEqualDeep(scan_groups.groups.items, groups.groups.items);
    var nullable_group = grouping; nullable_group.group_field = "group";
    try std.testing.expectError(error.UnsupportedPathSemantics, execute.groupCount(a, &root, nullable_group, .{ .qualified_generation = &proof }));
    try std.testing.expectError(error.LimitExceeded, execute.run(a, &root, query, .{ .qualified_generation = &proof, .max_visited = 1 }));
    work = .{}; counters = .{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .limit = 1 },
        .{ .qualified_generation = &proof, .lookup_work = &work, .counters = &counters }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), counters.visited_keys);
    work = .{};
    var missing = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "missing" })}, .limit = 4 },
        .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(a, &missing);
    try std.testing.expectEqual(@as(usize, 0), missing.items.len); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    _ = try batch(&engine, 3, &.{item(2, "a", "{\"group\":\"B\",\"rank\":2}", .replace, 1)});
    var changed = try engine.snapshot(1); defer changed.deinit();
    try std.testing.expectError(error.StaleSnapshot, execute.run(a, &changed, query, .{ .qualified_generation = &proof }));
}

test "configured equality null missing and NUL strings remain distinct selective buckets" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":null,\"rank\":0}", .create, null), item(1, "b", "{\"rank\":0}", .create, null),
        item(1, "c", "{\"group\":\"\\u0000tail\",\"rank\":0}", .create, null), item(1, "d", "{\"group\":\"\\u0000tail-extra\",\"rank\":0}", .create, null)});
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
    for ([_]std.json.Value{ .null, .{ .string = "\x00tail" }, .{ .string = "\x00tail-extra" } }, [_][]const u8{ "a", "c", "d" }) |value, id| {
        var rows = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(value)}, .limit = 4 }, .{ .qualified_generation = &proof });
        defer releaseRows(a, &rows);
        try std.testing.expectEqual(@as(usize, 1), rows.items.len); try std.testing.expectEqualStrings(id, rows.items[0].id);
    }
}

fn nativeCommit(db: *rural.database.Database, id: u8, command: state.Command) !void {
    const current = try db.status();
    _ = try db.transact(.{42} ** 16, .{ .receipt_epoch = current.receipt_epoch, .context = current.context,
        .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}
fn nativeBatch(db: *rural.database.Database, id: u8, items: []const docs.BatchItem) !void {
    var arena = std.heap.ArenaAllocator.init(db.allocator); defer arena.deinit();
    var native_config = config; native_config.audit_limits = secondary.native_admission_limits;
    var audit_work: secondary.AuditWork = .{};
    const command = block: {
        var handle = try db.nativeRead(1); defer handle.deinit();
        break :block try docs.lowerNativeBatchObserved(arena.allocator(), &handle.view, .{ .max_mutations = 8 }, items, native_config, &audit_work, null, handle.reservation);
    };
    try nativeCommit(db, id, command);
}

test "real native configured create update delete reopen multiple hits own rows and release failed reservation" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io, "equality", .fromMode(0o700));
    var options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{41} ** 16, .incarnation = .{42} ** 16,
        .receipt_cap = 16, .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 8 * 1024 * 1024 };
    var db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "equality", options);
    var live = true; defer if (live) db.close();
    {
        var arena = std.heap.ArenaAllocator.init(db.allocator); defer arena.deinit();
        try nativeCommit(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
            .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), definition) } }} } });
    }
    // 3 system/history records per commit plus metadata and five final data
    // records: 15 selected records. Conservative last-write bound is 17;
    // keep both the 16-record selected cap and 256KiB file cap unchanged.
    try nativeBatch(&db, 2, &.{item(1, "a", "{\"group\":\"B\",\"rank\":2}", .create, null)});
    try nativeBatch(&db, 3, &.{item(2, "a", "{\"group\":\"B\",\"rank\":3}", .replace, 1),
        item(2, "b", "{\"group\":\"B\",\"rank\":1}", .create, null),
        item(2, "b", "", .delete, 1), item(2, "b", "{\"group\":\"B\",\"rank\":1}", .create, null)});
    const original = try db.status(); try db.closeChecked(); live = false;
    options.mode = .existing;
    db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "equality", options); live = true;
    try std.testing.expectEqual(original.sequence, (try db.status()).sequence);
    try std.testing.expectEqualSlices(u8, &original.store_id, &(try db.status()).store_id);
    {
        var handle = try db.nativeRead(1); defer handle.deinit();
        var audit_work: secondary.AuditWork = .{};
        var proof = try secondary.verifyNativeGenerationConfiguredBudgetedObserved(handle.allocator, &handle.view, "items", 7, 0,
            &audit_work, null, handle.reservation, .{ .equality_fields = fields }); defer proof.deinit();
        var work: secondary.LookupWork = .{};
        const query: Plan = .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "B" })}, .sort = .{ .field = "rank" }, .limit = 4 };
        const query_limits: execute.Limits = .{ .qualified_native_generation = &proof, .read_reservation = handle.reservation, .lookup_work = &work };
        var rows = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, query, query_limits); defer releaseRows(handle.allocator, &rows);
        try std.testing.expectEqual(@as(usize, 2), rows.items.len);
        try std.testing.expectEqualStrings("b", rows.items[0].id); try std.testing.expectEqualStrings("a", rows.items[1].id);
        try std.testing.expectEqual(@as(usize, 2), work.document_gets); try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
        try std.testing.expect(work.index_entries <= 3);
        var point: [8192]u8 = undefined;
        var saved_row: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(rows.items[0].encoded, &saved_row, .{});
        const other = try rural.document.key(handle.allocator, "items", "a"); defer handle.allocator.free(other);
        const found = (try (rural.read_view.Source{ .disk = &handle.view }).getInto(other, &point, null)) orelse return error.MissingRecord;
        try std.testing.expect(!std.mem.eql(u8, found.value, rows.items[0].encoded));
        var after_read: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(rows.items[0].encoded, &after_read, .{});
        try std.testing.expectEqualSlices(u8, &saved_row, &after_read);
        try std.testing.expectEqualStrings("b", rows.items[0].id);
        const budget = db.native_budget.?;
        const held = budget.cap - budget.fixed - budget.dynamic - budget.scratch;
        const scratch_before = budget.scratch;
        {
            try rural.database.NativeBudget.reserve(budget, held);
            defer rural.database.NativeBudget.release(budget, held);
            try std.testing.expectError(error.WorkingCapacity, execute.runSource(handle.allocator, .{ .disk = &handle.view }, query, query_limits));
        }
        try std.testing.expectEqual(scratch_before, budget.scratch);
        work = .{};
        var retry = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, query, query_limits); defer releaseRows(handle.allocator, &retry);
        try std.testing.expectEqual(@as(usize, 2), retry.items.len);
        work = .{};
        var missing = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "missing" })}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &missing);
        try std.testing.expectEqual(@as(usize, 0), missing.items.len); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    }
    try db.closeChecked(); live = false;
}

test "native indexed value moves remove old bucket and survive qualified reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io, "move", .fromMode(0o700));
    var options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{41} ** 16, .incarnation = .{42} ** 16,
        .receipt_cap = 16, .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 8 * 1024 * 1024 };
    var db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "move", options);
    var live = true; defer if (live) db.close();
    {
        var arena = std.heap.ArenaAllocator.init(db.allocator); defer arena.deinit();
        try nativeCommit(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
            .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), definition) } }} } });
    }
    try nativeBatch(&db, 2, &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null)});
    try nativeBatch(&db, 3, &.{item(2, "a", "{\"group\":\"B\",\"rank\":2}", .replace, 1)});
    const before = try db.status(); try db.closeChecked(); live = false;
    options.mode = .existing;
    db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "move", options); live = true;
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    {
        var handle = try db.nativeRead(1); defer handle.deinit();
        var audit_work: secondary.AuditWork = .{};
        var proof = try secondary.verifyNativeGenerationConfiguredBudgetedObserved(handle.allocator, &handle.view, "items", 7, 0,
            &audit_work, null, handle.reservation, .{ .equality_fields = fields }); defer proof.deinit();
        var work: secondary.LookupWork = .{};
        const query_limits: execute.Limits = .{ .qualified_native_generation = &proof, .read_reservation = handle.reservation, .lookup_work = &work };
        var old = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "A" })}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &old);
        try std.testing.expectEqual(@as(usize, 0), old.items.len); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
        work = .{};
        var moved = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{equal(.{ .string = "B" })}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &moved);
        try std.testing.expectEqual(@as(usize, 1), moved.items.len); try std.testing.expectEqualStrings("a", moved.items[0].id);
        try std.testing.expectEqual(@as(usize, 1), work.document_gets);
        var arena = std.heap.ArenaAllocator.init(handle.allocator); defer arena.deinit();
        const decoded = try rural.document.decode(arena.allocator(), moved.items[0].encoded);
        try std.testing.expectEqualStrings("B", decoded.body.object.get("group").?.string);
        try std.testing.expectEqual(@as(i64, 2), try rural.document_schema.integerValue(decoded.body.object.get("rank").?));
        var saved: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(moved.items[0].encoded, &saved, .{});
        var point: [8192]u8 = undefined;
        const schema_key = try rural.schema_catalog.key(handle.allocator, "items"); defer handle.allocator.free(schema_key);
        try std.testing.expect((try (rural.read_view.Source{ .disk = &handle.view }).getInto(schema_key, &point, null)) != null);
        var after: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(moved.items[0].encoded, &after, .{});
        try std.testing.expectEqualSlices(u8, &saved, &after);
    }
    try db.closeChecked(); live = false;
}

test "authenticated Application configured query refusal maps to unsupported operation without effects" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "mapped", .{
        .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
        .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
            .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 } });
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    {
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        const current = try db.status();
        const main = try db.branchInfo(1, current.context);
        const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = main.head, .mutations = &.{.{ .create = .{
            .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), definition) } }} } };
        _ = try db.transact(current.store_id, .{ .receipt_epoch = current.receipt_epoch, .context = current.context,
            .request_id = .{50} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    }
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{51} ** 16, .maintained_index = config };
    defer app.deinitLeases();
    const before = try db.status(); const before_head = (try db.branchInfo(1, before.context)).head;
    const body = try std.fmt.allocPrint(a,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"query\",\"arguments\":{{\"collection\":\"items\"}}}}",
        .{ rural.product_contracts.protocol, std.fmt.bytesToHex(before.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{52} ** 16, .lower) });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const response = try rural.service_application.Application.dispatch(&app, .{ .allocator = arena.allocator(), .io = std.testing.io,
        .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .query, .principal_id = "owner", .can_write = true });
    var reply = try std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always }); defer reply.deinit();
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence); try std.testing.expectEqual(before.receipts, after.receipts);
    try std.testing.expectEqual(before_head, (try db.branchInfo(1, after.context)).head);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    try std.testing.expectEqualStrings("unsupported_operation", reply.value.object.get("error").?.object.get("code").?.string);
}
