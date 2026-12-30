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

test "maintained compound pair preserves literal combinations overlay rollback and full owner configuration" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null),
        item(1, "b", "{\"group\":\"A\",\"rank\":2}", .create, null),
        item(1, "c", "{\"group\":\"B\",\"rank\":1}", .create, null),
        item(1, "d", "{\"group\":\"B\",\"rank\":2}", .create, null)});
    var old = try engine.snapshot(1); defer old.deinit(); try audit(&old);
    try tuple(&old, "A", 1, "a", true); try tuple(&old, "A", 2, "b", true);
    try tuple(&old, "B", 1, "c", true); try tuple(&old, "B", 2, "d", true);
    var proof = try docs.qualifyMaintained(a, &old, config); defer proof.deinit();
    try std.testing.expectEqual(@as(usize, 2), proof.compound_fields.len);
    var work: secondary.LookupWork = .{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, rural.query_execute.run(a, &old,
        .{ .branch_id = 1, .collection = "items", .limit = 4 }, .{ .qualified_generation = &proof, .lookup_work = &work }));
    try std.testing.expectError(error.UnsupportedEqualityQuery, rural.query_execute.innerEqualJoin(a, &old,
        .{ .branch_id = 1, .left = .{ .collection = "items", .key = "group" }, .right = .{ .collection = "other", .key = "group" } },
        .{ .left_qualified = &proof, .left_lookup_work = &work }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    _ = try batch(&engine, 3, &.{item(2, "a", "{\"group\":\"B\",\"rank\":2}", .replace, 1),
        item(2, "a", "{\"group\":\"C\",\"rank\":3}", .replace, 2)});
    var middle = try engine.snapshot(1); defer middle.deinit(); try audit(&middle);
    try tuple(&middle, "A", 1, "a", false); try tuple(&middle, "B", 2, "a", false); try tuple(&middle, "C", 3, "a", true);
    try std.testing.expectError(error.StaleSnapshot, proof.validateSnapshot(&middle)); try tuple(&old, "A", 1, "a", true);
    const before = engine.sequence; const head = try engine.branchHead(1); const receipts = engine.receiptCount();
    {
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        try std.testing.expectError(error.TypeMismatch, docs.lowerMaintainedBatch(arena.allocator(), &middle, limits,
            &.{item(3, "b", "{\"group\":\"C\",\"rank\":4}", .replace, 1), item(3, "d", "{\"group\":\"B\",\"rank\":\"bad\"}", .replace, 1)}, config));
    }
    try std.testing.expectEqual(before, engine.sequence); try std.testing.expectEqual(head, try engine.branchHead(1));
    try std.testing.expectEqual(receipts, engine.receiptCount()); try tuple(&middle, "A", 2, "b", true); try tuple(&middle, "C", 4, "b", false);
    _ = try batch(&engine, 4, &.{item(3, "a", "", .delete, 3), item(3, "a", "{\"group\":\"A\",\"rank\":1}", .create, null)});
    var final = try engine.snapshot(1); defer final.deinit(); try audit(&final);
    try tuple(&final, "C", 3, "a", false); try tuple(&final, "A", 1, "a", true);
    const canonical = try secondary.compoundEntryKey(a, 7, "items", fields, .{ .{ .string = "A" }, .{ .integer = 1 } }, "a"); defer a.free(canonical);
    var missing = final.clone(); defer missing.deinit();
    const removed = try missing.data.remove(canonical); missing.data.deinit(); missing.data = removed;
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &missing, config));
    var extra = final.clone(); defer extra.deinit();
    const foreign = try secondary.compoundEntryKey(a, 7, "items", &.{ "group", "zzz" }, .{ .{ .string = "A" }, .{ .integer = 1 } }, "a"); defer a.free(foreign);
    const added = try extra.data.put(foreign, ""); extra.data.deinit(); extra.data = added;
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &extra, config));
    var invalid = final.clone(); defer invalid.deinit();
    const changed = try invalid.data.put(canonical, "bad"); invalid.data.deinit(); invalid.data = changed;
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &invalid, config));
    var name = [_]u8{'g','r','o','u','p'};
    var borrowed = config; borrowed.compound_fields = &.{ &name, "rank" };
    var owned_config = try docs.qualifyMaintained(a, &final, borrowed); defer owned_config.deinit();
    name[0] = 'x'; try std.testing.expectEqualStrings("group", owned_config.compound_fields[0]); try owned_config.validateSnapshot(&final);
    var omitted = config; omitted.compound_fields = &.{};
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &final, omitted));
    var custody: rural.index_custody.Store = .{}; defer custody.deinit();
    const scope: rural.index_custody.Scope = .{ .store_id = .{9} ** 16, .open_id = 8, .authority = .{7} ** 32 };
    var owned = try custody.acquire(a, std.testing.io, &final, config, scope, null);
    try std.testing.expectEqual(owned.proof.definitionBytes(), custody.definition_bytes); owned.deinit();
    try std.testing.expectError(error.IndexNotReady, custody.acquire(a, std.testing.io, &final, omitted, scope, null));
    try std.testing.expectEqual(@as(usize, 0), custody.active);
}

test "compound canonical scalar separators and field pair schema admission are exact" {
    const one = try secondary.compoundEntryKey(a, 7, "items", fields, .{ .{ .string = "A\x00B" }, .{ .integer = -1 } }, "id"); defer a.free(one);
    const two = try secondary.compoundEntryKey(a, 7, "items", fields, .{ .{ .string = "A" }, .{ .integer = -1 } }, "Bid"); defer a.free(two);
    try std.testing.expect(!std.mem.eql(u8, one, two));
    const number = try secondary.compoundEntryKey(a, 7, "items", fields, .{ .{ .string = "A\x00B" }, .{ .number_string = "-1" } }, "id"); defer a.free(number);
    try std.testing.expectEqualSlices(u8, one, number);
    const maximum = try secondary.compoundEntryKey(a, 7, "items", fields, .{ .{ .string = "A\x00B" }, .{ .integer = std.math.maxInt(i64) } }, "id"); defer a.free(maximum);
    try std.testing.expect(!std.mem.eql(u8, one, maximum));
    try std.testing.expectError(error.InvalidCompoundFields, secondary.validateCompoundShape(&.{"rank", "group"}));
    try std.testing.expectError(error.InvalidCompoundFields, secondary.validateCompoundShape(&.{"group"}));
    try std.testing.expectError(error.UnsupportedScalar, secondary.compoundEntryKey(a, 7, "items", fields, .{ .null, .{ .integer = 1 } }, "id"));
}

test "actual WAL reopen retains compound configuration and immutable exact receipt" {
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
        &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null), item(1, "b", "{\"group\":\"A\",\"rank\":1}", .create, null)}, config);
    before.deinit();
    const request: state.Request = .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{2} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command };
    const committed = try db.transact(incarnation, request);
    const after = try db.status();
    try db.closeChecked(); live = false;
    db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "equality", options); live = true;
    var reopened = try db.snapshot(1, (try db.status()).context); defer reopened.deinit();
    try audit(&reopened); try tuple(&reopened, "A", 1, "a", true); try tuple(&reopened, "A", 1, "b", true);
    const replay = try db.transact(incarnation, request);
    try std.testing.expect(replay.replayed); try std.testing.expectEqual(committed.receipt, replay.receipt);
    try std.testing.expectEqual(after.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(after.receipts, (try db.status()).receipts);
}

test "compound backfill and addressed catch-up retain complete pair configuration" {
    var engine = try fixture(); defer engine.deinit();
    {
        var root = try engine.snapshot(1); defer root.deinit(); var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        _ = try commit(&engine, 2, try docs.lowerBatch(arena.allocator(), &root, limits,
            &.{item(1, "a", "{\"group\":\"A\",\"rank\":1}", .create, null), item(1, "b", "{\"group\":\"B\",\"rank\":2}", .create, null)}, null));
    }
    var missing = try engine.snapshot(1); defer missing.deinit();
    try std.testing.expectError(error.IndexNotReady, docs.qualifyMaintained(a, &missing, config));
    var page = try secondary.planBackfillConfiguredPage(a, &missing, "items", 7, null,
        .{ .max_visited = 16, .max_entries = 16, .max_key_bytes = 65536 }, 1024, config.configuration()); defer page.deinit();
    try std.testing.expect(page.complete); try std.testing.expectEqual(@as(usize, 2), page.compound_fields.len);
    try std.testing.expectEqual(@as(usize, 2), page.mutations.len);
    _ = try commit(&engine, 3, .{ .batch = .{ .branch_id = 1, .expected_head = 2, .mutations = page.mutations } });
    var before = try engine.snapshot(1); defer before.deinit(); try audit(&before);
    {
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        _ = try commit(&engine, 4, try docs.lowerBatch(arena.allocator(), &before, limits,
            &.{item(3, "a", "{\"group\":\"B\",\"rank\":2}", .replace, 1)}, null));
    }
    var after = try engine.snapshot(1); defer after.deinit();
    var catch_up = try secondary.planCatchUpConfigured(a, &before, &after, "items", "a", 7, 1024, config.configuration()); defer catch_up.deinit();
    try std.testing.expectEqual(@as(usize, 2), catch_up.delta.mutations.len);
    _ = try commit(&engine, 5, .{ .batch = .{ .branch_id = 1, .expected_head = 4, .mutations = catch_up.delta.mutations } });
    var complete = try engine.snapshot(1); defer complete.deinit(); try audit(&complete);
    try tuple(&complete, "A", 1, "a", false); try tuple(&complete, "B", 2, "a", true);
    try tuple(&before, "A", 1, "a", true);
}

fn nativeCommit(db: *rural.database.Database, id: u8, command: state.Command) !void {
    const current = try db.status();
    const request: state.Request = .{ .receipt_epoch = current.receipt_epoch, .context = current.context,
        .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
    var history = try rural.paged_history.encode(a, request, current.sequence + 1); defer history.deinit();
    try std.testing.expectEqual(@as(usize, 1), history.count);
    _ = try db.transact(.{42} ** 16, request);
}
test "native pair maintenance full audit and reopen refuse unqualified tuple queries before lookup" {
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
        try std.testing.expectError(error.UnsupportedEqualityQuery, rural.query_execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .limit = 4 }, .{ .qualified_native_generation = &proof, .read_reservation = handle.reservation, .lookup_work = &lookup }));
        try std.testing.expectEqual(@as(usize, 0), lookup.index_seeks); try std.testing.expectEqual(@as(usize, 0), lookup.document_gets);
    }
    try db.closeChecked(); live = false;
}

test "compound pair nullable nonrequired and omitted fields refuse before maintenance effects" {
    for ([_]bool{false, true}) |nullable| {
        var engine = try state.Engine.init(a, limits); defer engine.deinit();
        const variant_fields = [_]rural.document_schema.Field{
            .{ .name = "group", .primitive = .string, .required = nullable, .nullable = nullable },
            .{ .name = "rank", .primitive = .integer, .required = true } };
        var variant = definition; variant.fields = &variant_fields;
        {
            var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
            _ = try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
                .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), variant) } }} } });
        }
        var root = try engine.snapshot(1); defer root.deinit();
        try std.testing.expectError(error.InvalidCompoundFields, docs.qualifyMaintained(a, &root, config));
        try std.testing.expectEqual(@as(u64, 1), engine.sequence); try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
    }
    var engine = try fixture(); defer engine.deinit(); var root = try engine.snapshot(1); defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try std.testing.expectError(error.MissingRequired, docs.lowerMaintainedBatch(arena.allocator(), &root, limits,
        &.{item(1, "a", "{\"group\":\"A\"}", .create, null)}, config));
    try std.testing.expectError(error.NullNotAllowed, docs.lowerMaintainedBatch(arena.allocator(), &root, limits,
        &.{item(1, "a", "{\"group\":\"A\",\"rank\":null}", .create, null)}, config));
    try std.testing.expectEqual(@as(u64, 1), engine.sequence); try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
}
