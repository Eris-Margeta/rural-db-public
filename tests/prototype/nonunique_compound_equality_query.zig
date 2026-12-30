const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const secondary = rural.document_index.secondary;
const docs = rural.documents;
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .required = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
} };
const fields: []const []const u8 = &.{ "group", "rank" };
const config: docs.MaintainedIndex = .{ .collection = "items", .generation = 7, .compound_fields = fields };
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
fn tuple(root: *const state.Snapshot, group: []const u8, rank: i64, id: []const u8, present: bool) !void {
    const key = try secondary.compoundEntryKey(a, 7, "items", fields, .{ .{ .string = group }, .{ .integer = rank } }, id);
    defer a.free(key); const value = root.get(key);
    try std.testing.expectEqual(present, value != null); if (value) |bytes| try std.testing.expectEqual(@as(usize, 0), bytes.len);
}
fn audit(root: *const state.Snapshot) !void { var proof = try docs.qualifyMaintained(a, root, config); defer proof.deinit(); }

const execute = rural.query_execute;
const Plan = rural.query_plan.Plan;
fn eq(field: []const u8, value: std.json.Value) rural.query_plan.Predicate {
    return .{ .compare = .{ .field = field, .operator = .eq, .value = value } };
}
const pair_predicates = [_]rural.query_plan.Predicate{ eq("group", .{ .string = "A" }), eq("rank", .{ .integer = 1 }) };
fn releaseRows(allocator: std.mem.Allocator, rows: *std.array_list.Managed(execute.Result)) void {
    for (rows.items) |row| { allocator.free(row.id); allocator.free(row.encoded); } rows.deinit();
}
test "compound complete bucket has literal combinations full work and scan equivalent residuals" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null),
        item(1, "b", "{\"group\":\"A\",\"rank\":1}", .create, null),
        item(1, "c", "{\"group\":\"A\",\"rank\":2}", .create, null),
        item(1, "d", "{\"group\":\"B\",\"rank\":1}", .create, null)});
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
    var work: secondary.LookupWork = .{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, proof.compoundCursor(a,
        .{ .{ .string = "A" }, .{ .string = "1" } }, 1024, 4, &work));
    try std.testing.expectError(error.UnsupportedEqualityQuery, proof.compoundCursor(a,
        .{ .{ .string = "A" }, .null }, 1024, 4, &work));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    const query: Plan = .{ .branch_id = 1, .collection = "items", .predicates = &pair_predicates, .limit = 1 };
    var rows = try execute.run(a, &root, query, .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(a, &rows);
    try std.testing.expectEqual(@as(usize, 1), rows.items.len); try std.testing.expectEqualStrings("a", rows.items[0].id);
    try std.testing.expectEqual(@as(usize, 2), work.document_gets); try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
    var scan = try execute.run(a, &root, query, .{}); defer releaseRows(a, &scan);
    try std.testing.expectEqualStrings(scan.items[0].encoded, rows.items[0].encoded);
    try std.testing.expectEqual(@as(u64, 2), try execute.count(a, &root,
        .{ .branch_id = 1, .collection = "items", .predicates = &pair_predicates, .aggregate = .count, .limit = 0 }, .{ .qualified_generation = &proof }));
    const residual = [_]rural.query_plan.Predicate{ pair_predicates[0], pair_predicates[1], .{ .compare = .{ .field = "rank", .operator = .gt, .value = .{ .integer = 1 } } } };
    var empty = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &residual, .limit = 4 }, .{ .qualified_generation = &proof }); defer releaseRows(a, &empty);
    try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    work = .{};
    try std.testing.expectError(error.LimitExceeded, execute.run(a, &root, query, .{ .qualified_generation = &proof, .lookup_work = &work, .max_visited = 1 }));
    try std.testing.expectEqual(@as(usize, 1), work.document_gets);
    var retry = try execute.run(a, &root, query, .{ .qualified_generation = &proof }); defer releaseRows(a, &retry); try std.testing.expectEqual(@as(usize, 1), retry.items.len);
    work = .{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root,
        .{ .branch_id = 1, .collection = "items", .predicates = pair_predicates[0..1], .limit = 4 }, .{ .qualified_generation = &proof, .lookup_work = &work }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    const contradiction = [_]rural.query_plan.Predicate{ pair_predicates[0], pair_predicates[1], eq("rank", .{ .integer = 2 }) };
    var none = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &contradiction, .limit = 4 }, .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(a, &none);
    try std.testing.expectEqual(@as(usize, 0), none.items.len); try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
    const duplicates = [_]rural.query_plan.Predicate{ pair_predicates[0], pair_predicates[1], eq("rank", .{ .number_string = "1" }) };
    var twice = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &duplicates, .limit = 4 }, .{ .qualified_generation = &proof }); defer releaseRows(a, &twice);
    try std.testing.expectEqual(@as(usize, 2), twice.items.len);
    var cancellation: Cancel = .{}; work = .{};
    try std.testing.expectError(error.DeadlineExceeded, execute.run(a, &root, query,
        .{ .qualified_generation = &proof, .lookup_work = &work, .budget = .{ .context = &cancellation, .checkpoint = Cancel.check } }));
    try std.testing.expectEqual(@as(usize, 1), work.document_gets);
    var after_cancel = try execute.run(a, &root, query, .{ .qualified_generation = &proof }); defer releaseRows(a, &after_cancel);
    try std.testing.expectEqual(@as(usize, 1), after_cancel.items.len);
    const incompatible = [_]rural.query_plan.Predicate{ pair_predicates[0], eq("rank", .{ .string = "1" }) };
    work = .{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root,
        .{ .branch_id = 1, .collection = "items", .predicates = &incompatible, .limit = 4 }, .{ .qualified_generation = &proof, .lookup_work = &work }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    const null_value = [_]rural.query_plan.Predicate{ pair_predicates[0], eq("rank", .null) };
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root,
        .{ .branch_id = 1, .collection = "items", .predicates = &null_value, .limit = 4 }, .{ .qualified_generation = &proof, .lookup_work = &work }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    _ = try batch(&engine, 3, &.{item(2, "a", "{\"group\":\"C\",\"rank\":3}", .replace, 1)});
    var newer = try engine.snapshot(1); defer newer.deinit();
    try std.testing.expectError(error.StaleSnapshot, execute.run(a, &newer, query, .{ .qualified_generation = &proof }));
    var retained = try execute.run(a, &root, query, .{ .qualified_generation = &proof }); defer releaseRows(a, &retained); try std.testing.expectEqual(@as(usize, 1), retained.items.len);
}

test "compound incomplete pair preserves independently configured scalar and range buckets" {
    var engine = try fixture(); defer engine.deinit();
    var selected = config; selected.equality_fields = fields;
    {
        var root = try engine.snapshot(1); defer root.deinit();
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        const command = try docs.lowerMaintainedBatch(arena.allocator(), &root, limits,
            &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null), item(1, "b", "{\"group\":\"A\",\"rank\":2}", .create, null),
                item(1, "c", "{\"group\":\"B\",\"rank\":1}", .create, null)}, selected);
        _ = try commit(&engine, 2, command);
    }
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, selected); defer proof.deinit();
    var work: secondary.LookupWork = .{};
    var incomplete = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = pair_predicates[0..1], .limit = 4 },
        .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(a, &incomplete);
    try std.testing.expectEqual(@as(usize, 2), incomplete.items.len); try std.testing.expectEqual(@as(usize, 2), work.document_gets);
    const range = [_]rural.query_plan.Predicate{.{ .compare = .{ .field = "rank", .operator = .gte, .value = .{ .integer = 2 } } }};
    var ranged = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &range, .limit = 4 }, .{ .qualified_generation = &proof }); defer releaseRows(a, &ranged);
    try std.testing.expectEqual(@as(usize, 1), ranged.items.len); try std.testing.expectEqualStrings("b", ranged.items[0].id);
    work = .{};
    var complete = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &pair_predicates, .limit = 4 },
        .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(a, &complete);
    try std.testing.expectEqual(@as(usize, 1), complete.items.len); try std.testing.expectEqual(@as(usize, 1), work.document_gets);
    try std.testing.expectEqualStrings("a", complete.items[0].id);
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.innerEqualJoin(a, &root,
        .{ .branch_id = 1, .left = .{ .collection = "items", .key = "group" }, .right = .{ .collection = "other", .key = "group" } },
        .{ .left_qualified = &proof }));
}
fn nativeCommit(db: *rural.database.Database, id: u8, command: state.Command) !void {
    const current = try db.status();
    const request: state.Request = .{ .receipt_epoch = current.receipt_epoch, .context = current.context,
        .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
    var history = try rural.paged_history.encode(a, request, current.sequence + 1); defer history.deinit();
    try std.testing.expectEqual(@as(usize, 1), history.count);
    _ = try db.transact(.{42} ** 16, request);
}
test "native complete tuple query owns two literal rows across reopen and charged buffer reuse" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup(); try tmp.dir.createDir(std.testing.io, "pair", .fromMode(0o700));
    var options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{41} ** 16, .incarnation = .{42} ** 16,
        .receipt_cap = 16, .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 8 * 1024 * 1024 };
    var db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "pair", options);
    var live = true; defer if (live) db.close();
    {
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        try nativeCommit(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
            .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), definition) } }} } });
    }
    {
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        var selected = config; selected.audit_limits = secondary.native_admission_limits;
        var command: state.Command = undefined;
        {
            var handle = try db.nativeRead(1); defer handle.deinit(); try std.testing.expectEqual(@as(u64, 5), handle.view.recordCount());
            var work: secondary.AuditWork = .{};
            command = try docs.lowerNativeBatchObserved(arena.allocator(), &handle.view, .{ .max_mutations = 8 },
                &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null), item(1, "b", "{\"group\":\"A\",\"rank\":1}", .create, null)},
                selected, &work, null, handle.reservation);
            try std.testing.expectEqual(@as(usize, 4), command.batch.mutations.len);
        }
        try nativeCommit(&db, 2, command);
    }
    const before = try db.status(); try db.closeChecked(); live = false; options.mode = .existing;
    db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "pair", options); live = true;
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    {
        var handle = try db.nativeRead(1); defer handle.deinit(); try std.testing.expectEqual(@as(u64, 12), handle.view.recordCount());
        var work: secondary.AuditWork = .{};
        var proof = try secondary.verifyNativeGenerationConfiguredBudgetedObserved(handle.allocator, &handle.view, "items", 7, 0,
            &work, null, handle.reservation, config.configuration()); defer proof.deinit();
        try std.testing.expectEqual(@as(usize, 2), proof.compound_fields.len);
        var lookup: secondary.LookupWork = .{};
        try std.testing.expectError(error.UnsupportedEqualityQuery, proof.compoundCursorInto(handle.allocator,
            .{ .{ .string = "A" }, .{ .string = "1" } }, 1024, 4, &lookup, null, handle.reservation));
        try std.testing.expectError(error.UnsupportedEqualityQuery, proof.compoundCursorInto(handle.allocator,
            .{ .{ .string = "A" }, .null }, 1024, 4, &lookup, null, handle.reservation));
        try std.testing.expectEqual(@as(usize, 0), lookup.index_seeks); try std.testing.expectEqual(@as(usize, 0), lookup.document_gets);
        const qlimits: execute.Limits = .{ .qualified_native_generation = &proof, .read_reservation = handle.reservation, .lookup_work = &lookup };
        var rows = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &pair_predicates, .limit = 4 }, qlimits);
        defer releaseRows(handle.allocator, &rows);
        try std.testing.expectEqual(@as(usize, 2), rows.items.len); try std.testing.expectEqual(@as(usize, 2), lookup.document_gets);
        try std.testing.expectEqualStrings("a", rows.items[0].id); try std.testing.expectEqualStrings("b", rows.items[1].id);
        const first_hash = std.crypto.hash.sha2.Sha256.hash;
        var hashes: [2][32]u8 = undefined;
        for (rows.items, 0..) |row, ordinal| {
            first_hash(row.encoded, &hashes[ordinal], .{});
            var arena = std.heap.ArenaAllocator.init(handle.allocator); defer arena.deinit();
            const decoded = try rural.document.decode(arena.allocator(), row.encoded);
            try std.testing.expectEqualStrings("A", decoded.body.object.get("group").?.string);
            try std.testing.expectEqual(@as(i64, 1), try rural.document_schema.integerValue(decoded.body.object.get("rank").?));
        }
        const budget = db.native_budget.?;
        const held = budget.cap - budget.fixed - budget.dynamic - budget.scratch;
        const scratch_before = budget.scratch;
        {
            try rural.database.NativeBudget.reserve(budget, held); defer rural.database.NativeBudget.release(budget, held);
            try std.testing.expectError(error.WorkingCapacity, execute.runSource(handle.allocator, .{ .disk = &handle.view },
                .{ .branch_id = 1, .collection = "items", .predicates = &pair_predicates, .limit = 4 }, qlimits));
        }
        try std.testing.expectEqual(scratch_before, budget.scratch);
        var retry = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &pair_predicates, .limit = 4 }, qlimits);
        defer releaseRows(handle.allocator, &retry); try std.testing.expectEqual(@as(usize, 2), retry.items.len);
        const schema_key = try rural.schema_catalog.key(handle.allocator, "items"); defer handle.allocator.free(schema_key);
        var point: [4096]u8 = undefined;
        try std.testing.expect((try (rural.read_view.Source{ .disk = &handle.view }).getInto(schema_key, &point, null)) != null);
        for (rows.items, 0..) |row, ordinal| { var hash: [32]u8 = undefined; first_hash(row.encoded, &hash, .{}); try std.testing.expectEqual(hashes[ordinal], hash); }

    }
    try db.closeChecked(); live = false;
}

fn applicationSend(app: *rural.service_application.Application, id: u8, store_id: [16]u8,
    session_id: [16]u8, command: bool, operation: []const u8, arguments: []const u8) !std.json.Parsed(std.json.Value) {
    const current = try app.database.status();
    const metadata = if (command) try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"",
        .{ (try app.database.branchInfo(1, current.context)).head, current.receipt_epoch }) else try a.dupe(u8, "");
    defer a.free(metadata);
    const body = try std.fmt.allocPrint(a,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",
        .{ rural.product_contracts.protocol, std.fmt.bytesToHex(store_id, .lower), std.fmt.bytesToHex(session_id, .lower),
            std.fmt.bytesToHex([_]u8{id} ** 16, .lower), metadata, operation, arguments });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const response = try rural.service_application.Application.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io,
        .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (command) .command else .query, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
test "authenticated Application compound pair returns two literal rows and refuses incomplete or wrong authority" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "application-pair", .{
        .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
        .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
            .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 } });
    defer db.close(); try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{51} ** 16, .maintained_index = config }; defer app.deinitLeases();
    {
        const current = try db.status();
        const reply = try applicationSend(&app, 60, current.store_id, app.session_id, true, "define_schema",
            "{\"collection\":\"items\",\"schema\":{\"format\":\"3\",\"id\":\"item\",\"version\":\"1\",\"fields\":[{\"name\":\"group\",\"primitive\":\"string\",\"required\":true},{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true}]}}");
        defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
    }
    for (0..3) |index| {
        const args = try std.fmt.allocPrint(a, "{{\"collection\":\"items\",\"id\":\"{c}\",\"body\":{{\"group\":\"A\",\"rank\":{d}}}}}",
            .{ @as(u8, @intCast('a' + index)), @as(u64, if (index < 2) 1 else 2) }); defer a.free(args);
        const current = try db.status(); const reply = try applicationSend(&app, @intCast(61 + index), current.store_id, app.session_id, true, "create", args);
        defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    const before = try db.status(); const head = (try db.branchInfo(1, before.context)).head;
    const args = "{\"collection\":\"items\",\"predicates\":[{\"field\":\"group\",\"operator\":\"eq\",\"value\":\"A\"},{\"field\":\"rank\",\"operator\":\"eq\",\"value\":1}]}";
    for (0..2) |iteration| {
        const reply = try applicationSend(&app, @intCast(70 + iteration), before.store_id, app.session_id, false, "query", args); defer reply.deinit();
        try std.testing.expect(reply.value.object.get("ok").?.bool); const rows = reply.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), rows.len);
        for (rows, [_][]const u8{"a", "b"}) |row, id| {
            try std.testing.expectEqualStrings(id, row.object.get("id").?.string);
            try std.testing.expectEqualStrings("A", row.object.get("body").?.object.get("group").?.string);
            try std.testing.expectEqual(@as(i64, 1), try rural.document_schema.integerValue(row.object.get("body").?.object.get("rank").?));
        }
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    {
        const reply = try applicationSend(&app, 72, before.store_id, app.session_id, false, "query",
            "{\"collection\":\"items\",\"predicates\":[{\"field\":\"group\",\"operator\":\"eq\",\"value\":\"A\"}]}"); defer reply.deinit();
        try std.testing.expect(!reply.value.object.get("ok").?.bool); try std.testing.expectEqualStrings("unsupported_operation", reply.value.object.get("error").?.object.get("code").?.string);
    }
    for ([_]bool{false, true}, 0..) |wrong_session, index| {
        const reply = try applicationSend(&app, @intCast(73 + index), if (wrong_session) before.store_id else .{99} ** 16,
            if (wrong_session) .{99} ** 16 else app.session_id, false, "query", args); defer reply.deinit();
        try std.testing.expect(!reply.value.object.get("ok").?.bool); try std.testing.expectEqualStrings(if (wrong_session) "stale_session" else "wrong_store", reply.value.object.get("error").?.object.get("code").?.string);
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    const after = try db.status(); try std.testing.expectEqual(before.sequence, after.sequence); try std.testing.expectEqual(before.receipts, after.receipts);
    try std.testing.expectEqual(head, (try db.branchInfo(1, after.context)).head); try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
}

const Cancel = struct {
    calls: usize = 0,
    fn check(raw: ?*anyopaque) !void {
        const self: *Cancel = @ptrCast(@alignCast(raw.?)); self.calls += 1;
        if (self.calls == 3) return error.DeadlineExceeded;
    }
};

test "boolean and embedded NUL compound values select exact owned full buckets" {
    const pair_definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
        .{ .name = "flag", .primitive = .boolean, .required = true }, .{ .name = "group", .primitive = .string, .required = true } } };
    const pair_fields: []const []const u8 = &.{ "flag", "group" };
    const selected: docs.MaintainedIndex = .{ .collection = "items", .generation = 7, .compound_fields = pair_fields };
    var engine = try state.Engine.init(a, limits); defer engine.deinit();
    {
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        _ = try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
            .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), pair_definition) } }} } });
    }
    {
        var root = try engine.snapshot(1); defer root.deinit(); var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        var items = [_]docs.BatchItem{ item(1, "a", "{\"flag\":true,\"group\":\"A\\u0000B\"}", .create, null),
            item(1, "b", "{\"flag\":true,\"group\":\"A\\u0000B\"}", .create, null),
            item(1, "c", "{\"flag\":false,\"group\":\"A\\u0000B\"}", .create, null),
            item(1, "d", "{\"flag\":true,\"group\":\"A\"}", .create, null) };
        for (&items) |*entry| entry.write.schema = pair_definition;
        _ = try commit(&engine, 2, try docs.lowerMaintainedBatch(arena.allocator(), &root, limits, &items, selected));
    }
    var root = try engine.snapshot(1); defer root.deinit(); var proof = try docs.qualifyMaintained(a, &root, selected); defer proof.deinit();
    const predicates = [_]rural.query_plan.Predicate{ eq("flag", .{ .bool = true }), eq("group", .{ .string = "A\x00B" }) };
    const query: Plan = .{ .branch_id = 1, .collection = "items", .predicates = &predicates, .limit = 4 };
    var work: secondary.LookupWork = .{};
    var rows = try execute.run(a, &root, query, .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(a, &rows);
    try std.testing.expectEqual(@as(usize, 2), rows.items.len); try std.testing.expectEqualStrings("a", rows.items[0].id); try std.testing.expectEqualStrings("b", rows.items[1].id);
    try std.testing.expectEqual(@as(usize, 2), work.document_gets); try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
    var hashes: [2][32]u8 = undefined;
    for (rows.items, 0..) |row, ordinal| {
        std.crypto.hash.sha2.Sha256.hash(row.encoded, &hashes[ordinal], .{});
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit(); const decoded = try rural.document.decode(arena.allocator(), row.encoded);
        try std.testing.expect(decoded.body.object.get("flag").?.bool); try std.testing.expectEqualStrings("A\x00B", decoded.body.object.get("group").?.string);
    }
    var reference = try execute.run(a, &root, query, .{}); defer releaseRows(a, &reference);
    try std.testing.expectEqual(reference.items.len, rows.items.len);
    for (rows.items, reference.items) |row, expected| try std.testing.expectEqualStrings(expected.encoded, row.encoded);
    try std.testing.expectEqual(@as(u64, 2), try execute.count(a, &root,
        .{ .branch_id = 1, .collection = "items", .predicates = &predicates, .aggregate = .count, .limit = 0 }, .{ .qualified_generation = &proof }));
    const false_predicates = [_]rural.query_plan.Predicate{ eq("flag", .{ .bool = false }), predicates[1] };
    var false_rows = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &false_predicates, .limit = 4 }, .{ .qualified_generation = &proof }); defer releaseRows(a, &false_rows);
    try std.testing.expectEqual(@as(usize, 1), false_rows.items.len); try std.testing.expectEqualStrings("c", false_rows.items[0].id);
    const prefix_predicates = [_]rural.query_plan.Predicate{ predicates[0], eq("group", .{ .string = "A" }) };
    var prefix_rows = try execute.run(a, &root, .{ .branch_id = 1, .collection = "items", .predicates = &prefix_predicates, .limit = 4 }, .{ .qualified_generation = &proof }); defer releaseRows(a, &prefix_rows);
    try std.testing.expectEqual(@as(usize, 1), prefix_rows.items.len); try std.testing.expectEqualStrings("d", prefix_rows.items[0].id);
    for (rows.items, 0..) |row, ordinal| { var hash: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(row.encoded, &hash, .{}); try std.testing.expectEqual(hashes[ordinal], hash); }
    try std.testing.expectError(error.LimitExceeded, execute.run(a, &root, query, .{ .qualified_generation = &proof, .max_visited = 1 }));
    var retry = try execute.run(a, &root, query, .{ .qualified_generation = &proof }); defer releaseRows(a, &retry); try std.testing.expectEqual(@as(usize, 2), retry.items.len);
}
