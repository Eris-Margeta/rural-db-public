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
const fields: []const []const u8 = &.{"rank"};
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
fn bound(operator: rural.query_plan.Comparison, value: i64) rural.query_plan.Predicate {
    return .{ .compare = .{ .field = "rank", .operator = operator, .value = .{ .integer = value } } };
}

test "actual configured integer keys order signed extrema and full value prefix successors" {
    const values = [_]i64{std.math.minInt(i64), -257, -256, -1, 0, 1, 255, 256, std.math.maxInt(i64)};
    var prior: ?[]u8 = null; defer if (prior) |bytes| a.free(bytes);
    for (values) |value| {
        const key = try secondary.equalityEntryKey(a, 7, "items", "rank", .{ .integer = value }, "a");
        errdefer a.free(key);
        const prefix = try secondary.equalityValuePrefix(a, 7, "items", "rank", .{ .integer = value }); defer a.free(prefix);
        const upper = try a.dupe(u8, prefix); defer a.free(upper); upper[upper.len - 1] += 1;
        try std.testing.expect(std.mem.startsWith(u8, key, prefix));
        try std.testing.expect(std.mem.order(u8, key, upper) == .lt);
        if (prior) |bytes| { try std.testing.expect(std.mem.order(u8, bytes, key) == .lt); a.free(bytes); }
        prior = key;
    }
}

test "configured integer intervals equal scan literals and refuse whole-operation limits without fallback" {
    var engine = try fixture(); defer engine.deinit();
    _ = try batch(&engine, 2, &.{item(1, "a", "{\"rank\":-1}", .create, null),
        item(1, "b", "{\"rank\":0}", .create, null), item(1, "c", "{\"rank\":0}", .create, null),
        item(1, "d", "{\"rank\":1}", .create, null)});
    var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
    var work: secondary.LookupWork = .{};
    const q: Plan = .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, 0), bound(.lt, 1)}, .limit = 8 };
    const query_limits: execute.Limits = .{ .qualified_generation = &proof, .lookup_work = &work };
    var rows = try execute.run(a, &root, q, query_limits); defer releaseRows(a, &rows);
    var scan = try execute.run(a, &root, q, .{}); defer releaseRows(a, &scan);
    try std.testing.expectEqual(@as(usize, 2), rows.items.len);
    try std.testing.expectEqualStrings("b", rows.items[0].id); try std.testing.expectEqualStrings("c", rows.items[1].id);
    for (rows.items, scan.items) |row, expected| { try std.testing.expectEqualSlices(u8, expected.encoded, row.encoded); }
    try std.testing.expectEqual(@as(usize, 1), work.index_seeks); try std.testing.expectEqual(@as(usize, 2), work.document_gets);
    work = .{};
    var empty = q; empty.predicates = &.{bound(.gt, 0), bound(.lte, 0)};
    var none = try execute.run(a, &root, empty, query_limits); defer releaseRows(a, &none);
    try std.testing.expectEqual(@as(usize, 0), none.items.len); try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
    const cases = [_]struct { operator: rural.query_plan.Comparison, value: i64, count: usize }{
        .{ .operator = .gt, .value = -1, .count = 3 }, .{ .operator = .lte, .value = 0, .count = 3 },
        .{ .operator = .lt, .value = std.math.minInt(i64), .count = 0 },
        .{ .operator = .gte, .value = std.math.minInt(i64), .count = 4 },
        .{ .operator = .gt, .value = std.math.maxInt(i64), .count = 0 },
        .{ .operator = .lte, .value = std.math.maxInt(i64), .count = 4 } };
    for (cases) |case| {
        const predicates = [_]rural.query_plan.Predicate{bound(case.operator, case.value)};
        var selected = q; selected.predicates = &predicates;
        var actual = try execute.run(a, &root, selected, query_limits); defer releaseRows(a, &actual);
        var reference = try execute.run(a, &root, selected, .{}); defer releaseRows(a, &reference);
        try std.testing.expectEqual(case.count, actual.items.len); try std.testing.expectEqual(reference.items.len, actual.items.len);
        for (actual.items, reference.items) |row, expected| try std.testing.expectEqualSlices(u8, expected.encoded, row.encoded);
    }
    var count_query = q; count_query.aggregate = .count; count_query.limit = 0;
    try std.testing.expectEqual(@as(u64, 2), try execute.count(a, &root, count_query, query_limits));
    count_query.predicates = empty.predicates; work = .{};
    try std.testing.expectEqual(@as(u64, 0), try execute.count(a, &root, count_query, query_limits));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
    var cancellation: Cancel = .{}; var cancelled = query_limits;
    cancelled.budget = .{ .context = &cancellation, .checkpoint = Cancel.check }; work = .{};
    try std.testing.expectError(error.DeadlineExceeded, execute.run(a, &root, q, cancelled));
    try std.testing.expectEqual(@as(usize, 1), work.document_gets);
    var after_cancel = try execute.run(a, &root, q, query_limits); defer releaseRows(a, &after_cancel);
    try std.testing.expectEqual(@as(usize, 2), after_cancel.items.len);
    var small = query_limits; small.max_visited = 1;
    try std.testing.expectError(error.LimitExceeded, execute.run(a, &root, q, small));
    var invalid = q; invalid.predicates = &.{.{ .compare = .{ .field = "rank", .operator = .gt, .value = .{ .string = "0" } } }};
    work = .{}; try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root, invalid, query_limits));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
    _ = try batch(&engine, 3, &.{item(2, "d", "{\"rank\":2}", .replace, 1)});
    var current = try engine.snapshot(1); defer current.deinit();
    try std.testing.expectError(error.StaleSnapshot, execute.run(a, &current, q, query_limits));
    var retained = try execute.run(a, &root, q, query_limits); defer releaseRows(a, &retained);
    try std.testing.expectEqual(@as(usize, 2), retained.items.len);
}

fn nativeCommit(db: *rural.database.Database, id: u8, command: state.Command) !void {
    const current = try db.status();
    {
        var history = try rural.paged_history.encode(a, .{ .receipt_epoch = current.receipt_epoch, .context = current.context,
            .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command }, current.sequence + 1);
        defer history.deinit(); try std.testing.expectEqual(@as(usize, 1), history.count);
    }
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

test "native configured integer range survives value movement and reopen with owned rows" {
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
        var old = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.lt, 2)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &old);
        try std.testing.expectEqual(@as(usize, 0), old.items.len); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
        work = .{};
        var moved = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, 2)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &moved);
        try std.testing.expectEqual(@as(usize, 1), moved.items.len); try std.testing.expectEqualStrings("a", moved.items[0].id);
        try std.testing.expectEqual(@as(usize, 1), work.document_gets);
        const budget = db.native_budget.?;
        const held = budget.cap - budget.fixed - budget.dynamic - budget.scratch;
        const scratch_before = budget.scratch;
        {
            try rural.database.NativeBudget.reserve(budget, held);
            defer rural.database.NativeBudget.release(budget, held);
            try std.testing.expectError(error.WorkingCapacity, execute.runSource(handle.allocator, .{ .disk = &handle.view },
                .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, 2)}, .limit = 4 }, query_limits));
        }
        try std.testing.expectEqual(scratch_before, budget.scratch);
        var retry = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, 2)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &retry); try std.testing.expectEqual(@as(usize, 1), retry.items.len);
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


const Cancel = struct {
    calls: usize = 0,
    fn check(raw: ?*anyopaque) !void {
        const self: *Cancel = @ptrCast(@alignCast(raw.?)); self.calls += 1;
        if (self.calls == 3) return error.DeadlineExceeded;
    }
};
test "configured nullable or nonrequired integer ranges refuse before cursor and preserve owner position" {
    for ([_]bool{false, true}) |nullable| {
        var engine = try state.Engine.init(a, limits); defer engine.deinit();
        const variant_fields = [_]rural.document_schema.Field{.{ .name = "rank", .primitive = .integer,
            .required = nullable, .nullable = nullable }};
        var variant = definition; variant.fields = &variant_fields;
        {
            var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
            _ = try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
                .key = try rural.schema_catalog.key(arena.allocator(), "items"),
                .value = try rural.schema_catalog.encode(arena.allocator(), variant) } }} } });
        }
        var root = try engine.snapshot(1); defer root.deinit();
        var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
        var work: secondary.LookupWork = .{};
        const sequence = engine.sequence; const receipts = engine.receiptCount(); const head = try engine.branchHead(1);
        try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root,
            .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gt, 0)}, .limit = 4 },
            .{ .qualified_generation = &proof, .lookup_work = &work }));
        try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
        try std.testing.expectEqual(sequence, engine.sequence); try std.testing.expectEqual(receipts, engine.receiptCount());
        try std.testing.expectEqual(head, try engine.branchHead(1));
    }
}

test "native signed multi-value interval copies both hits and uses finite strict bounds" {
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
    { var handle = try db.nativeRead(1); defer handle.deinit(); try std.testing.expectEqual(@as(u64, 5), handle.view.recordCount()); }
    try nativeBatch(&db, 2, &.{item(1, "a", "{\"group\":\"A\",\"rank\":-1}", .create, null),
        item(1, "b", "{\"group\":\"B\",\"rank\":1}", .create, null)});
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
        var old = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.lt, -1)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &old);
        try std.testing.expectEqual(@as(usize, 0), old.items.len); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
        work = .{};
        var moved = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, -1), bound(.lte, 1)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &moved);
        try std.testing.expectEqual(@as(usize, 2), moved.items.len); try std.testing.expectEqualStrings("a", moved.items[0].id);
        try std.testing.expectEqual(@as(usize, 2), work.document_gets);
        try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
        try std.testing.expectEqualStrings("b", moved.items[1].id);
        try std.testing.expectEqual(@as(u64, 12), handle.view.recordCount());
        const budget = db.native_budget.?;
        const held = budget.cap - budget.fixed - budget.dynamic - budget.scratch;
        const scratch_before = budget.scratch;
        {
            try rural.database.NativeBudget.reserve(budget, held);
            defer rural.database.NativeBudget.release(budget, held);
            try std.testing.expectError(error.WorkingCapacity, execute.runSource(handle.allocator, .{ .disk = &handle.view },
                .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, -1), bound(.lte, 1)}, .limit = 4 }, query_limits));
        }
        try std.testing.expectEqual(scratch_before, budget.scratch);
        var retry = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, -1), bound(.lte, 1)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &retry); try std.testing.expectEqual(@as(usize, 2), retry.items.len);
        var arena = std.heap.ArenaAllocator.init(handle.allocator); defer arena.deinit();
        const decoded = try rural.document.decode(arena.allocator(), moved.items[0].encoded);
        try std.testing.expectEqualStrings("A", decoded.body.object.get("group").?.string);
        try std.testing.expectEqual(@as(i64, -1), try rural.document_schema.integerValue(decoded.body.object.get("rank").?));
        work = .{};
        var strict = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gt, -1), bound(.lte, 1)}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &strict);
        try std.testing.expectEqual(@as(usize, 1), strict.items.len); try std.testing.expectEqualStrings("b", strict.items[0].id);
        try std.testing.expectEqual(@as(usize, 1), work.document_gets);
        var extreme = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gte, std.math.minInt(i64)), bound(.lte, std.math.maxInt(i64))}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &extreme); try std.testing.expectEqual(@as(usize, 2), extreme.items.len);
        var beyond = try execute.runSource(handle.allocator, .{ .disk = &handle.view },
            .{ .branch_id = 1, .collection = "items", .predicates = &.{bound(.gt, std.math.maxInt(i64))}, .limit = 4 }, query_limits);
        defer releaseRows(handle.allocator, &beyond); try std.testing.expectEqual(@as(usize, 0), beyond.items.len);
        const second = try rural.document.decode(arena.allocator(), moved.items[1].encoded);
        try std.testing.expectEqualStrings("B", second.body.object.get("group").?.string);
        try std.testing.expectEqual(@as(i64, 1), try rural.document_schema.integerValue(second.body.object.get("rank").?));
        var saved_second: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(moved.items[1].encoded, &saved_second, .{});
        var saved: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(moved.items[0].encoded, &saved, .{});
        var point: [8192]u8 = undefined;
        const schema_key = try rural.schema_catalog.key(handle.allocator, "items"); defer handle.allocator.free(schema_key);
        try std.testing.expect((try (rural.read_view.Source{ .disk = &handle.view }).getInto(schema_key, &point, null)) != null);
        var after: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(moved.items[0].encoded, &after, .{});
        try std.testing.expectEqualSlices(u8, &saved, &after);
        var after_second: [32]u8 = undefined; std.crypto.hash.sha2.Sha256.hash(moved.items[1].encoded, &after_second, .{});
        try std.testing.expectEqualSlices(u8, &saved_second, &after_second);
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
test "authenticated Application configured integer range returns literal rows and drains wrong authority refusals" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "application-range", .{
        .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
        .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
            .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 } });
    defer db.close(); try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{51} ** 16, .maintained_index = config };
    defer app.deinitLeases();
    {
        const current = try db.status();
        const reply = try applicationSend(&app, 60, current.store_id, app.session_id, true, "define_schema",
            "{\"collection\":\"items\",\"schema\":{\"format\":\"3\",\"id\":\"item\",\"version\":\"1\",\"fields\":[{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true}]}}");
        defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
    }
    for ([_]i64{-1, 0, 1}, 0..) |rank, index| {
        const args = try std.fmt.allocPrint(a, "{{\"collection\":\"items\",\"id\":\"{c}\",\"body\":{{\"rank\":{d}}}}}",
            .{ @as(u8, @intCast('a' + index)), rank }); defer a.free(args);
        const current = try db.status();
        const reply = try applicationSend(&app, @intCast(61 + index), current.store_id, app.session_id, true, "create", args);
        defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    const before = try db.status(); const head = (try db.branchInfo(1, before.context)).head;
    const args = "{\"collection\":\"items\",\"predicates\":[{\"field\":\"rank\",\"operator\":\"gte\",\"value\":-1},{\"field\":\"rank\",\"operator\":\"lt\",\"value\":1}]}";
    for (0..2) |iteration| {
        const reply = try applicationSend(&app, @intCast(70 + iteration), before.store_id, app.session_id, false, "query", args);
        defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
        const rows = reply.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize, 2), rows.len);
        for (rows, [_][]const u8{"a", "b"}, [_]i64{-1, 0}) |row, id, rank| {
            try std.testing.expectEqualStrings(id, row.object.get("id").?.string);
            try std.testing.expectEqual(rank, try rural.document_schema.integerValue(row.object.get("body").?.object.get("rank").?));
        }
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    {
        const reply = try applicationSend(&app, 72, before.store_id, app.session_id, false, "query",
            "{\"collection\":\"items\",\"predicates\":[{\"field\":\"rank\",\"operator\":\"gt\",\"value\":0}]}");
        defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool);
        const rows = reply.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), rows.len); try std.testing.expectEqualStrings("c", rows[0].object.get("id").?.string);
        try std.testing.expectEqual(@as(i64, 1), try rural.document_schema.integerValue(rows[0].object.get("body").?.object.get("rank").?));
    }
    for ([_]bool{false, true}, 0..) |wrong_session, index| {
        const reply = try applicationSend(&app, @intCast(73 + index), if (wrong_session) before.store_id else .{99} ** 16,
            if (wrong_session) .{99} ** 16 else app.session_id, false, "query", args); defer reply.deinit();
        try std.testing.expect(!reply.value.object.get("ok").?.bool);
        try std.testing.expectEqualStrings(if (wrong_session) "stale_session" else "wrong_store", reply.value.object.get("error").?.object.get("code").?.string);
        try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
    }
    const after = try db.status(); try std.testing.expectEqual(before.sequence, after.sequence);
    try std.testing.expectEqual(before.receipts, after.receipts); try std.testing.expectEqual(head, (try db.branchInfo(1, after.context)).head);
    try std.testing.expectEqual(@as(usize, 0), app.index_proofs.active);
}
