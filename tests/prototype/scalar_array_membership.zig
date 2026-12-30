const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const docs = rural.documents;
const secondary = rural.document_index.secondary;
const plan = rural.query_plan;
const execute = rural.query_execute;
const string_element: rural.document_schema.Field = .{ .name = "element", .primitive = .string, .nullable = true };
const integer_element: rural.document_schema.Field = .{ .name = "element", .primitive = .integer, .nullable = true };
const bool_element: rural.document_schema.Field = .{ .name = "element", .primitive = .boolean, .nullable = true };
const definition: rural.document_schema.Definition = .{ .id = "arrayitem", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .required = true },
    .{ .name = "labels", .primitive = .array, .nullable = true, .max_len = 16, .array_element = &string_element },
    .{ .name = "numbers", .primitive = .array, .nullable = true, .max_len = 16, .array_element = &integer_element },
    .{ .name = "flags", .primitive = .array, .nullable = true, .max_len = 16, .array_element = &bool_element },
} };
const limits: state.Limits = .{ .max_mutations = 64, .max_records_per_branch = 128, .max_receipts = 64,
    .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 65536 };
fn config(collection: []const u8) docs.MaintainedIndex {
    return .{ .collection = collection, .generation = 7, .equality_fields = &.{"group"} };
}
fn commit(engine: *state.Engine, id: u8, command: state.Command) !void {
    var prepared = try engine.prepare(.{ .receipt_epoch = 1, .context = engine.currentContext(), .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command }); defer prepared.deinit();
    _ = try engine.commit(&prepared);
}
fn item(collection: []const u8, head: u64, id: []const u8, body: []const u8, mode: docs.Mode, revision: ?u64) docs.BatchItem {
    return .{ .mode = mode, .write = .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = head,
        .expected_revision = revision, .collection = collection, .id = id, .schema = definition,
        .owner_id = "owner", .scope_id = "local", .body_json = body } };
}
fn batch(engine: *state.Engine, id: u8, collection: []const u8, items: []const docs.BatchItem) !void {
    var root = try engine.snapshot(1); defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try commit(engine, id, try docs.lowerMaintainedBatch(arena.allocator(), &root, limits, items, config(collection)));
}
fn fixture() !state.Engine {
    var engine = try state.Engine.init(a, limits); errdefer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
        .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), definition),
    } }} } });
    try batch(&engine, 2, "items", &.{
        item("items", 1, "a", "{\"group\":\"A\",\"labels\":[\"x\",\"x\",\"\\u0000z\"],\"numbers\":[-9223372036854775808,0,9223372036854775807],\"flags\":[false,true]}", .create, null),
        item("items", 1, "b", "{\"group\":\"A\",\"labels\":[\"prefix\",null],\"numbers\":[1,null],\"flags\":[false]}", .create, null),
        item("items", 1, "c", "{\"group\":\"A\",\"labels\":[],\"numbers\":[],\"flags\":[]}", .create, null),
        item("items", 1, "d", "{\"group\":\"A\"}", .create, null),
        item("items", 1, "e", "{\"group\":\"A\",\"labels\":null,\"numbers\":null,\"flags\":null}", .create, null),
        item("items", 1, "f", "{\"group\":\"B\",\"labels\":[\"x\"]}", .create, null),
    });
    return engine;
}
fn equal() plan.Predicate { return .{ .compare = .{ .field = "group", .operator = .eq, .value = .{ .string = "A" } } }; }
fn member(field: []const u8, value: std.json.Value) plan.Predicate { return .{ .array_contains = .{ .field = field, .value = value } }; }
fn query(predicates: []const plan.Predicate) plan.Plan { return .{ .branch_id = 1, .collection = "items", .predicates = predicates, .limit = 8 }; }
fn rowsMatch(root: *const state.Snapshot, proof: *const secondary.VerifiedGeneration, field: []const u8, value: std.json.Value, ids: []const []const u8, inspections: usize) !void {
    const predicates = [_]plan.Predicate{ equal(), member(field, value) };
    var counters: rural.performance_contract.QueryCounters = .{};
    var work: secondary.LookupWork = .{};
    var rows = try execute.run(a, root, query(&predicates), .{ .qualified_generation = proof, .lookup_work = &work, .counters = &counters });
    defer execute.deinitResults(a, &rows);
    try std.testing.expectEqual(ids.len, rows.items.len);
    for (rows.items, ids) |row, id| try std.testing.expectEqualStrings(id, row.id);
    try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
    try std.testing.expectEqual(@as(usize, 5), work.document_gets);
    try std.testing.expectEqual(inspections, counters.array_elements_visited);
    var count = query(&predicates); count.aggregate = .count; count.limit = 0;
    try std.testing.expectEqual(@as(u64, @intCast(ids.len)), try execute.count(a, root, count, .{ .qualified_generation = proof }));
}

test "array predicate hash preserves old bytes and normalizes only admitted integer tokens" {
    const ordinary: plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 4 };
    try std.testing.expectEqualStrings("674e741494b27467f3ab0ff69f6ba3ee03eabe128b8d85a6ee19f4bd143301e0", &std.fmt.bytesToHex(plan.hash(ordinary), .lower));
    const integer = [_]plan.Predicate{member("numbers", .{ .integer = 1 })};
    const token = [_]plan.Predicate{member("numbers", .{ .number_string = "1" })};
    try std.testing.expectEqualSlices(u8, &plan.hash(query(&integer)), &plan.hash(query(&token)));
    const malformed = [_]plan.Predicate{member("numbers", .{ .number_string = "1oops" })};
    const first = plan.hash(query(&malformed)); const second = plan.hash(query(&malformed));
    try std.testing.expectEqualSlices(u8, &first, &second);
    try std.testing.expectError(error.UnsupportedNumber, plan.validate(query(&malformed), .{}));
    try std.testing.expect(!std.mem.eql(u8, &first, &plan.hash(query(&integer))));
}
test "literal scalar arrays retain duplicates null missing and signed element semantics in one full bucket" {
    var engine = try fixture(); defer engine.deinit();
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config("items")); defer proof.deinit();
    try rowsMatch(&root, &proof, "labels", .{ .string = "x" }, &.{"a"}, 5);
    try rowsMatch(&root, &proof, "labels", .{ .string = "prefix" }, &.{"b"}, 5);
    try rowsMatch(&root, &proof, "labels", .{ .string = "\x00z" }, &.{"a"}, 5);
    try rowsMatch(&root, &proof, "labels", .null, &.{"b"}, 5);
    try rowsMatch(&root, &proof, "labels", .{ .string = "pref" }, &.{}, 5);
    try rowsMatch(&root, &proof, "numbers", .{ .integer = std.math.minInt(i64) }, &.{"a"}, 5);
    try rowsMatch(&root, &proof, "numbers", .{ .integer = std.math.maxInt(i64) }, &.{"a"}, 5);
    try rowsMatch(&root, &proof, "numbers", .null, &.{"b"}, 5);
    try rowsMatch(&root, &proof, "flags", .{ .bool = true }, &.{"a"}, 3);
    try rowsMatch(&root, &proof, "flags", .{ .bool = false }, &.{"a","b"}, 3);
}
const Cancel = struct {
    counters: *rural.performance_contract.QueryCounters,
    fn check(raw: ?*anyopaque) !void {
        const self: *Cancel = @ptrCast(@alignCast(raw.?));
        if (self.counters.array_elements_visited == 1) return error.Canceled;
    }
};
test "array preflight no-scan cancellation and retained roots conserve owners" {
    var engine = try fixture(); defer engine.deinit();
    var old = try engine.snapshot(1); defer old.deinit();
    var proof = try docs.qualifyMaintained(a, &old, config("items")); defer proof.deinit();
    var work: secondary.LookupWork = .{};
    const wrong = [_]plan.Predicate{equal(), member("numbers", .{ .string = "1" })};
    try std.testing.expectError(error.UnsupportedArraySemantics, execute.run(a, &old, query(&wrong), .{ .qualified_generation = &proof, .lookup_work = &work }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
    try std.testing.expectError(error.UnsupportedArraySemantics, execute.explainConfigured(&old, query(&wrong), &proof, 8));
    const invalid_field = [_]plan.Predicate{equal(), member("group", .{ .string = "A" })};
    try std.testing.expectError(error.UnsupportedArraySemantics, execute.explainConfigured(&old, query(&invalid_field), &proof, 8));
    try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    const no_anchor = [_]plan.Predicate{member("labels", .{ .string = "x" })};
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &old, query(&no_anchor), .{ .qualified_generation = &proof, .lookup_work = &work }));
    try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    const predicates = [_]plan.Predicate{equal(), member("labels", .{ .string = "x" })};
    try std.testing.expectError(error.UnsupportedArraySemantics, execute.run(a, &old, query(&predicates), .{}));
    var counters: rural.performance_contract.QueryCounters = .{}; var cancel: Cancel = .{ .counters = &counters };
    try std.testing.expectError(error.Canceled, execute.run(a, &old, query(&predicates), .{ .qualified_generation = &proof, .counters = &counters,
        .budget = .{ .context = &cancel, .checkpoint = Cancel.check } }));
    try std.testing.expectEqual(@as(usize, 1), counters.array_elements_visited);
    try rowsMatch(&old, &proof, "labels", .{ .string = "x" }, &.{"a"}, 5);
    try batch(&engine, 3, "items", &.{item("items", 2, "a", "{\"group\":\"A\",\"labels\":[]}", .replace, 1), item("items", 2, "b", "", .delete, 1)});
    var fresh = try engine.snapshot(1); defer fresh.deinit();
    var fresh_proof = try docs.qualifyMaintained(a, &fresh, config("items")); defer fresh_proof.deinit();
    var changed = try execute.run(a, &fresh, query(&predicates), .{ .qualified_generation = &fresh_proof }); defer execute.deinitResults(a, &changed);
    try std.testing.expectEqual(@as(usize, 0), changed.items.len);
    try rowsMatch(&old, &proof, "labels", .{ .string = "x" }, &.{"a"}, 5);
    try std.testing.expectError(error.StaleSnapshot, execute.run(a, &fresh, query(&predicates), .{ .qualified_generation = &proof }));
}

test "shared schema admission refuses malformed arrays without manufacturing an attested root" {
    var parsed = try std.json.parseFromSlice(std.json.Value, a, "[\"x\",false]", .{}); defer parsed.deinit();
    try std.testing.expectError(error.TypeMismatch, rural.document_schema.validateValue(definition.fields[1], parsed.value));
    var oversized = std.array_list.Managed(std.json.Value).init(a); defer oversized.deinit();
    for (0..17) |_| try oversized.append(.{ .string = "x" });
    try std.testing.expectError(error.LengthOutOfRange, rural.document_schema.validateValue(definition.fields[1], .{ .array = oversized }));
    const strict_element: rural.document_schema.Field = .{ .name = "element", .primitive = .integer, .min = -1, .max = 1 };
    try std.testing.expectError(error.NullNotAllowed, rural.document_schema.validateValue(strict_element, .null));
    try std.testing.expectError(error.RangeOutOfRange, rural.document_schema.validateValue(strict_element, .{ .integer = 2 }));
    try std.testing.expectError(error.TypeMismatch, rural.document_schema.validateValue(strict_element, .{ .number_string = "1oops" }));
    var engine = try fixture(); defer engine.deinit();
    const before = engine.currentContext();
    try std.testing.expectError(error.TypeMismatch, batch(&engine, 3, "items", &.{item("items", 2, "a", "{\"group\":\"A\",\"labels\":[\"x\",false]}", .replace, 1)}));
    try std.testing.expectEqualDeep(before, engine.currentContext());
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config("items")); defer proof.deinit();
    try rowsMatch(&root, &proof, "labels", .{ .string = "x" }, &.{"a"}, 5);
}

test "native array predicates refuse before query storage and buffer admission" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io, "arrays", .fromMode(0o700));
    const options: rural.native_backend.Options = .{ .mode = .create, .store_id = .{41} ** 16, .incarnation = .{42} ** 16,
        .receipt_cap = 16, .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 16 * 1024 * 1024 };
    var db = try rural.database.Database.openNative(a, std.testing.io, tmp.dir, "arrays", options); defer db.close();
    const before = try db.status();
    {
        var handle = try db.nativeRead(1); defer handle.deinit();
        var counters: rural.performance_contract.QueryCounters = .{};
        var work: secondary.LookupWork = .{};
        const predicates = [_]plan.Predicate{equal(), member("labels", .{ .string = "x" })};
        try std.testing.expectError(error.UnsupportedNativeOperation, execute.runSource(handle.allocator, .{ .disk = &handle.view }, query(&predicates), .{ .counters = &counters, .lookup_work = &work }));
        try std.testing.expectEqual(@as(usize, 0), counters.array_elements_visited);
        try std.testing.expectEqual(@as(usize, 0), counters.decoded_records);
        try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
        try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    }
    const after = try db.status();
    try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts);
    try std.testing.expectEqualDeep(before.context, after.context);
}

test "array join residuals preserve duplicate pairs and validate right schema before left work" {
    var engine = try state.Engine.init(a, limits); defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const encoded = try rural.schema_catalog.encode(arena.allocator(), definition);
    try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = try rural.schema_catalog.key(arena.allocator(), "left"), .value = encoded } },
        .{ .create = .{ .key = try rural.schema_catalog.key(arena.allocator(), "right"), .value = encoded } },
    } } });
    try batch(&engine, 2, "left", &.{
        item("left", 1, "l1", "{\"group\":\"A\",\"labels\":[\"x\",\"x\"]}", .create, null),
        item("left", 1, "l2", "{\"group\":\"A\",\"labels\":[\"x\"]}", .create, null),
    });
    try batch(&engine, 3, "right", &.{
        item("right", 2, "r1", "{\"group\":\"A\",\"labels\":[\"x\"]}", .create, null),
        item("right", 2, "r2", "{\"group\":\"A\",\"labels\":[\"x\"]}", .create, null),
    });
    var root = try engine.snapshot(1); defer root.deinit();
    var left = try docs.qualifyMaintained(a, &root, config("left")); defer left.deinit();
    var right = try docs.qualifyMaintained(a, &root, config("right")); defer right.deinit();
    const predicates = [_]plan.Predicate{equal(), member("labels", .{ .string = "x" })};
    var joined_plan: plan.JoinPlan = .{ .branch_id = 1,
        .left = .{ .collection = "left", .key = "group", .predicates = &predicates },
        .right = .{ .collection = "right", .key = "group", .predicates = &predicates } };
    var counters: execute.JoinCounters = .{};
    var lw: secondary.LookupWork = .{}; var rw: secondary.LookupWork = .{};
    const qualified: execute.JoinLimits = .{ .left_qualified = &left, .right_qualified = &right,
        .left_lookup_work = &lw, .right_lookup_work = &rw, .counters = &counters };
    var joined = try execute.innerEqualJoin(a, &root, joined_plan, qualified); defer joined.deinit();
    try std.testing.expectEqual(@as(usize, 4), joined.pairs.items.len);
    const left_ids = [_][]const u8{"l1", "l1", "l2", "l2"};
    const right_ids = [_][]const u8{"r1", "r2", "r1", "r2"};
    for (joined.pairs.items, left_ids, right_ids) |pair, l, r| {
        try std.testing.expectEqualStrings(l, pair.left_id); try std.testing.expectEqualStrings(r, pair.right_id);
    }
    try std.testing.expectEqual(@as(usize, 3), counters.left.array_elements_visited);
    try std.testing.expectEqual(@as(usize, 2), counters.right.array_elements_visited);
    const wrong = [_]plan.Predicate{equal(), member("numbers", .{ .string = "1" })};
    joined_plan.right.predicates = &wrong; lw = .{}; rw = .{}; counters = .{};
    try std.testing.expectError(error.UnsupportedArraySemantics, execute.innerEqualJoin(a, &root, joined_plan, qualified));
    try std.testing.expectEqual(@as(usize, 0), lw.index_seeks);
    try std.testing.expectEqual(@as(usize, 0), lw.document_gets);
    try std.testing.expectEqual(@as(usize, 0), rw.index_seeks);
    try std.testing.expectEqual(@as(usize, 0), counters.left.array_elements_visited);
}

test "WAL array membership reopens with immutable receipts and retained indexed roots" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var wal_limits = limits; wal_limits.max_receipts = 1024;
    const options: rural.database.Options = .{ .state = wal_limits, .journal = .{ .max_payload = 65536, .max_log_bytes = 1024 * 1024 } };
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "arrays", options);
    var live = true; defer if (live) db.close();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const initial = try db.status(); const incarnation = initial.store_id;
    const schema_command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
        .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), definition),
    } }} } };
    _ = try db.transact(incarnation, .{ .receipt_epoch = initial.receipt_epoch, .context = initial.context, .request_id = .{1} ** 16,
        .request_hash = state.Engine.hashCommand(schema_command), .command = schema_command });
    const current = try db.status();
    var before = try db.snapshot(1, current.context);
    const command = docs.lowerMaintainedBatch(arena.allocator(), &before, wal_limits, &.{
        item("items", 1, "a", "{\"group\":\"A\",\"labels\":[\"x\",\"x\"]}", .create, null),
        item("items", 1, "b", "{\"group\":\"A\",\"labels\":[\"y\"]}", .create, null),
    }, config("items")) catch |err| { before.deinit(); return err; };
    before.deinit();
    const request: state.Request = .{ .receipt_epoch = current.receipt_epoch, .context = current.context,
        .request_id = .{2} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
    const committed = try db.transact(incarnation, request); const persisted = try db.status();
    try db.closeChecked(); live = false;
    db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "arrays", options); live = true;
    var reopened = try db.snapshot(1, (try db.status()).context); defer reopened.deinit();
    var proof = try docs.qualifyMaintained(a, &reopened, config("items")); defer proof.deinit();
    const predicates = [_]plan.Predicate{equal(), member("labels", .{ .string = "x" })};
    var counters: rural.performance_contract.QueryCounters = .{}; var work: secondary.LookupWork = .{};
    var rows = try execute.run(a, &reopened, query(&predicates), .{ .qualified_generation = &proof, .counters = &counters, .lookup_work = &work });
    defer execute.deinitResults(a, &rows);
    try std.testing.expectEqual(@as(usize, 1), rows.items.len); try std.testing.expectEqualStrings("a", rows.items[0].id);
    try std.testing.expectEqual(@as(usize, 3), counters.array_elements_visited);
    try std.testing.expectEqual(@as(usize, 2), work.document_gets);
    var count = query(&predicates); count.aggregate = .count; count.limit = 0;
    try std.testing.expectEqual(@as(u64, 1), try execute.count(a, &reopened, count, .{ .qualified_generation = &proof }));
    const replay = try db.transact(incarnation, request);
    try std.testing.expect(replay.replayed); try std.testing.expectEqual(committed.receipt, replay.receipt);
    try std.testing.expectEqual(persisted.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(persisted.receipts, (try db.status()).receipts);
    const fresh = try db.status();
    const replacement = try docs.lowerMaintainedBatch(arena.allocator(), &reopened, wal_limits,
        &.{item("items", 2, "a", "{\"group\":\"A\",\"labels\":[]}", .replace, 1)}, config("items"));
    _ = try db.transact(incarnation, .{ .receipt_epoch = fresh.receipt_epoch, .context = fresh.context, .request_id = .{3} ** 16,
        .request_hash = state.Engine.hashCommand(replacement), .command = replacement });
    var changed = try db.snapshot(1, (try db.status()).context); defer changed.deinit();
    var changed_proof = try docs.qualifyMaintained(a, &changed, config("items")); defer changed_proof.deinit();
    var empty = try execute.run(a, &changed, query(&predicates), .{ .qualified_generation = &changed_proof }); defer execute.deinitResults(a, &empty);
    try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    var retained = try execute.run(a, &reopened, query(&predicates), .{ .qualified_generation = &proof }); defer execute.deinitResults(a, &retained);
    try std.testing.expectEqual(@as(usize, 1), retained.items.len); try std.testing.expectEqualStrings("a", retained.items[0].id);
}
