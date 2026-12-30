const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const secondary = rural.document_index.secondary;
const docs = rural.documents;
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .nullable = true },
    .{ .name = "rank", .primitive = .integer },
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
fn bucket(root: *const state.Snapshot, value: std.json.Value, ids: []const []const u8) !void {
    const prefix = try secondary.equalityValuePrefix(a, 7, "items", "group", value); defer a.free(prefix);
    var iterator = root.data.iteratorFrom(prefix); defer iterator.deinit();
    var count: usize = 0;
    while (iterator.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        try std.testing.expectEqualStrings("", entry.value);
        try std.testing.expect(count < ids.len);
        const expected = try secondary.equalityEntryKey(a, 7, "items", "group", value, ids[count]); defer a.free(expected);
        try std.testing.expectEqualStrings(expected, entry.key); count += 1;
    }
    try std.testing.expectEqual(ids.len, count);
}
fn audit(root: *const state.Snapshot) !void {
    var proof = try docs.qualifyMaintained(a, root, config); defer proof.deinit();
    try std.testing.expect(secondary.equalEqualityFields(fields, proof.equality_fields));
}

test "maintained nonunique duplicate buckets update delete and same-batch overlay remain exact" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":\"A\"}", .create, null), item(1, "b", "{\"group\":\"A\"}", .create, null)});
    var original = try engine.snapshot(1); defer original.deinit();
    try audit(&original); try bucket(&original, .{ .string = "A" }, &.{"a", "b"});
    _ = try batch(&engine, 3, &.{item(2, "a", "{\"group\":\"B\"}", .replace, 1), item(2, "a", "{\"group\":\"C\"}", .replace, 2)});
    var updated = try engine.snapshot(1); defer updated.deinit();
    try audit(&updated); try bucket(&updated, .{ .string = "A" }, &.{"b"});
    try bucket(&updated, .{ .string = "B" }, &.{}); try bucket(&updated, .{ .string = "C" }, &.{"a"});
    _ = try batch(&engine, 4, &.{item(3, "a", "", .delete, 3), item(3, "a", "{\"group\":null}", .create, null), item(3, "c", "{}", .create, null)});
    var deleted = try engine.snapshot(1); defer deleted.deinit();
    try audit(&deleted); try bucket(&deleted, .{ .string = "C" }, &.{}); try bucket(&deleted, .null, &.{"a"});
    try bucket(&original, .{ .string = "A" }, &.{"a", "b"});
}

test "configured equality audit refuses missing extra corrupt entries and existing query before scanning" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":\"A\"}", .create, null)});
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
    var counters: rural.performance_contract.QueryCounters = .{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, rural.query_execute.run(a, &root,
        .{ .branch_id = 1, .collection = "items", .limit = 4 }, .{ .qualified_generation = &proof, .counters = &counters }));
    try std.testing.expectEqual(@as(usize, 0), counters.visited_keys);
    try std.testing.expectError(error.UnsupportedEqualityQuery, rural.query_execute.innerEqualJoin(a, &root,
        .{ .branch_id = 1, .left = .{ .collection = "items", .key = "group" }, .right = .{ .collection = "other", .key = "group" } },
        .{ .left_qualified = &proof }));
    const key = try secondary.equalityEntryKey(a, 7, "items", "group", .{ .string = "A" }, "a"); defer a.free(key);
    var missing = root.clone(); defer missing.deinit();
    const removed = try missing.data.remove(key); missing.data.deinit(); missing.data = removed;
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &missing, config));
    var extra = root.clone(); defer extra.deinit();
    const foreign = try secondary.equalityEntryKey(a, 7, "items", "rank", .{ .integer = 1 }, "a"); defer a.free(foreign);
    const added = try extra.data.put(foreign, ""); extra.data.deinit(); extra.data = added;
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &extra, config));
    var corrupt = root.clone(); defer corrupt.deinit();
    const changed = try corrupt.data.put(key, "bad"); corrupt.data.deinit(); corrupt.data = changed;
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &corrupt, config));
    var custody: rural.index_custody.Store = .{}; defer custody.deinit();
    const scope: rural.index_custody.Scope = .{ .store_id = .{1} ** 16, .open_id = 1, .authority = .{2} ** 32 };
    var owned = try custody.acquire(a, std.testing.io, &root, config, scope, null); owned.deinit();
    var other = config; other.equality_fields = &.{"rank"};
    try std.testing.expectError(error.IndexNotReady, custody.acquire(a, std.testing.io, &root, other, scope, null));
}

test "equality canonical value delimiters separate NUL prefix null bool and integer extrema" {
    const values: []const std.json.Value = &.{ .null, .{ .bool = false }, .{ .bool = true }, .{ .integer = std.math.minInt(i64) },
        .{ .integer = std.math.maxInt(i64) }, .{ .string = "\x00tail" }, .{ .string = "\x00tail-extra" }, .{ .string = "" } };
    for (values, 0..) |value, i| {
        const prefix = try secondary.equalityValuePrefix(a, 7, "items", "group", value); defer a.free(prefix);
        for (values, 0..) |other, j| if (i != j) {
            const key = try secondary.equalityEntryKey(a, 7, "items", "group", other, "a"); defer a.free(key);
            try std.testing.expect(!std.mem.startsWith(u8, key, prefix));
        };
    }
    try std.testing.expectError(error.UnsupportedScalar, secondary.equalityValuePrefix(a, 7, "items", "group", .{ .float = 1.0 }));
    try std.testing.expectError(error.InvalidEqualityFields, secondary.validateEqualityFields(definition, &.{ "rank", "group" }));
    try std.testing.expectError(error.InvalidEqualityFields, secondary.validateEqualityFields(definition, &.{ "group", "group" }));
}

test "actual WAL close reopen retains configured equality and immutable receipt replay" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var wal_limits = limits;
    wal_limits.max_receipts = 1024; // Smallest admitted WAL table.limits profile.
    const options: rural.database.Options = .{ .state = wal_limits, .journal = .{ .max_payload = 65536, .max_log_bytes = 1024 * 1024 } };
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "equality", options);
    var live = true; defer if (live) db.close();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const temporary = arena.allocator();
    const initial = try db.status(); const incarnation = initial.store_id;
    const schema_command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
        .key = try rural.schema_catalog.key(temporary, "items"), .value = try rural.schema_catalog.encode(temporary, definition),
    } }} } };
    _ = try db.transact(incarnation, .{ .receipt_epoch = 1, .context = initial.context, .request_id = .{1} ** 16,
        .request_hash = state.Engine.hashCommand(schema_command), .command = schema_command });
    var before = try db.snapshot(1, (try db.status()).context);
    const command = try docs.lowerMaintainedBatch(temporary, &before, limits,
        &.{item(1, "a", "{\"group\":\"A\"}", .create, null), item(1, "b", "{\"group\":\"A\"}", .create, null)}, config);
    before.deinit();
    const request: state.Request = .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{2} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command };
    const committed = try db.transact(incarnation, request);
    const after = try db.status();
    try db.closeChecked(); live = false;
    db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "equality", options); live = true;
    var reopened = try db.snapshot(1, (try db.status()).context); defer reopened.deinit();
    try audit(&reopened); try bucket(&reopened, .{ .string = "A" }, &.{"a", "b"});
    const replay = try db.transact(incarnation, request);
    try std.testing.expect(replay.replayed); try std.testing.expectEqual(committed.receipt, replay.receipt);
    try std.testing.expectEqual(after.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(after.receipts, (try db.status()).receipts);
}

test "configured backfill fully audits preexisting corpus while omitted fields refuse" {
    var engine = try fixture(); defer engine.deinit();
    var root = try engine.snapshot(1);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const command = try docs.lowerBatch(arena.allocator(), &root, limits,
        &.{item(1, "a", "{\"group\":\"A\"}", .create, null), item(1, "b", "{\"group\":\"A\"}", .create, null)}, null);
    root.deinit(); _ = try commit(&engine, 2, command);
    var old = try engine.snapshot(1); defer old.deinit();
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &old, config));
    var page = try secondary.planBackfillConfiguredPage(a, &old, "items", 7, null,
        .{ .max_visited = 16, .max_entries = 16, .max_key_bytes = 65536 }, 1024, .{ .equality_fields = fields }); defer page.deinit();
    try std.testing.expect(page.complete); try std.testing.expectEqual(@as(usize, 2), page.mutations.len);
    _ = try commit(&engine, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 2, .mutations = page.mutations } });
    var complete = try engine.snapshot(1); defer complete.deinit();
    try audit(&complete); try bucket(&complete, .{ .string = "A" }, &.{"a", "b"});
    var omitted = config; omitted.equality_fields = &.{"rank"};
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &complete, omitted));
}


test "configured proofs own field names and bounded audit failure releases all owners" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":\"A\"}", .create, null), item(1, "b", "{\"group\":\"A\"}", .create, null)});
    var root = try engine.snapshot(1); defer root.deinit();
    var name = [_]u8{'g','r','o','u','p'};
    var selected = config; selected.equality_fields = &.{&name};
    var proof = try docs.qualifyMaintained(a, &root, selected); defer proof.deinit();
    @memset(&name, 'x');
    try std.testing.expectEqualStrings("group", proof.equality_fields[0]);
    try proof.validateSnapshot(&root);
    var tight = config; tight.audit_limits.max_entries = 1;
    try std.testing.expectError(error.LimitExceeded, docs.qualifyMaintained(a, &root, tight));
    try audit(&root); try bucket(&root, .{ .string = "A" }, &.{"a", "b"});
    try std.testing.expectError(error.InvalidEqualityFields, secondary.validateEqualityShape(&.{"a", "b", "c", "d", "e"}));
}
