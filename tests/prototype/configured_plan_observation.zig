const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const docs = rural.documents;
const secondary = rural.document_index.secondary;
const execute = rural.query_execute;
const Plan = rural.query_plan.Plan;
const Predicate = rural.query_plan.Predicate;
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .required = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
} };
const config: docs.MaintainedIndex = .{ .collection = "items", .generation = 7,
    .equality_fields = &.{ "group", "rank" }, .compound_fields = &.{ "group", "rank" } };
const limits: state.Limits = .{ .max_mutations = 64, .max_records_per_branch = 128, .max_receipts = 64,
    .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 65536 };
fn commit(engine: *state.Engine, id: u8, command: state.Command) !void {
    var prepared = try engine.prepare(.{ .receipt_epoch = 1, .context = engine.currentContext(), .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit(); _ = try engine.commit(&prepared);
}
fn position(engine: *const state.Engine) struct { sequence: u64, receipts: usize, head: u64, root_nonce: u64 } {
    return .{ .sequence = engine.sequence, .receipts = engine.receiptCount(), .head = engine.branches.get(1).?.head, .root_nonce = engine.root_nonce };
}
fn fixture() !state.Engine {
    var engine = try state.Engine.init(a, limits); errdefer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try schemaCommit(&engine, arena.allocator());
    var root = try engine.snapshot(1); defer root.deinit();
    const items = [_]docs.BatchItem{ item("a", "{\"group\":\"G\",\"rank\":1}"),
        item("b", "{\"group\":\"G\",\"rank\":2}"), item("c", "{\"group\":\"H\",\"rank\":3}") };
    try commit(&engine, 2, try docs.lowerMaintainedBatch(arena.allocator(), &root, limits, &items, config));
    return engine;
}
fn schemaCommit(engine: *state.Engine, allocator: std.mem.Allocator) !void {
    try commit(engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
        .key = try rural.schema_catalog.key(allocator, "items"), .value = try rural.schema_catalog.encode(allocator, definition),
    } }} } });
}
fn item(id: []const u8, body: []const u8) docs.BatchItem {
    return .{ .mode = .create, .write = .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = 1,
        .collection = "items", .id = id, .schema = definition, .owner_id = "owner", .scope_id = "local", .body_json = body } };
}
fn compare(field: []const u8, operator: rural.query_plan.Comparison, value: std.json.Value) Predicate {
    return .{ .compare = .{ .field = field, .operator = operator, .value = value } };
}
const pair = [_]Predicate{ compare("group", .eq, .{ .string = "G" }), compare("rank", .eq, .{ .integer = 1 }) };
const single = [_]Predicate{pair[0]};
const range = [_]Predicate{compare("rank", .gte, .{ .integer = 2 })};
fn query(predicates: []const Predicate) Plan { return .{ .branch_id = 1, .collection = "items", .predicates = predicates, .limit = 8 }; }
fn releaseRows(rows: *std.array_list.Managed(execute.Result)) void {
    for (rows.items) |row| { a.free(row.id); a.free(row.encoded); } rows.deinit();
}

test "configured semantic observation matches literal execution selection without storage or owned borrows" {
    var retained: execute.ConfiguredPlanObservation = undefined;
    {
        var engine = try fixture(); defer engine.deinit();
        var root = try engine.snapshot(1); defer root.deinit();
        try std.testing.expectEqual(@as(usize, 13), root.count());
        var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit();
        const before = position(&engine); const root_nonce = root.root_nonce;
        const selections = [_][]const Predicate{ &pair, &single, &range };
        const access = [_]execute.ConfiguredPlanObservation.Access{ .compound_equality, .scalar_equality, .integer_range };
        const ordinals = [_]u16{ 0, 0, 1 }; const counts = [_]usize{ 1, 2, 2 };
        for (selections, access, ordinals, counts) |predicates, expected_access, ordinal, count| {
            var work: secondary.LookupWork = .{};
            const observed = try execute.explainConfigured(&root, query(predicates), &proof, 8);
            try std.testing.expectEqual(expected_access, observed.access);
            try std.testing.expectEqual(ordinal, observed.field_ordinals[0]);
            try std.testing.expectEqual(root_nonce, observed.root_nonce);
            try std.testing.expectEqual(root.observed_sequence, observed.observed_sequence);
            try std.testing.expectEqual(root.catalog_version, observed.catalog_version);
            try std.testing.expectEqual(root.authorization_epoch, observed.authorization_epoch);
            try std.testing.expectEqualDeep(proof.definition_binding, observed.definition_binding);
            var rows = try execute.run(a, &root, query(predicates), .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(&rows);
            try std.testing.expectEqual(count, rows.items.len); try std.testing.expectEqual(count, work.document_gets);
            try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
            const expected_ids: []const []const u8 = if (expected_access == .compound_equality) &[_][]const u8{"a"}
                else if (expected_access == .scalar_equality) &[_][]const u8{ "a", "b" } else &[_][]const u8{ "b", "c" };
            for (rows.items, expected_ids) |row, id| try std.testing.expectEqualStrings(id, row.id);
            var reference = try execute.run(a, &root, query(predicates), .{}); defer releaseRows(&reference);
            try std.testing.expectEqualDeep(reference.items, rows.items);
            if (expected_access == .compound_equality) {
                try std.testing.expectEqual(@as(u8, 2), observed.field_count);
                try std.testing.expectEqual(@as(u16, 1), observed.field_ordinals[1]); retained = observed;
            } else try std.testing.expectEqual(@as(u8, 1), observed.field_count);
            if (expected_access == .integer_range) try std.testing.expectEqualDeep(secondary.IntegerBound{ .value = 2, .inclusive = true }, observed.bounds.lower.?);
        }
        try std.testing.expectEqualDeep(before, position(&engine));
    }
    // No proof, schema strings, predicates, root or engine remains alive here.
    try std.testing.expectEqual(execute.ConfiguredPlanObservation.Access.compound_equality, retained.access);
    try std.testing.expectEqual(@as(u8, 2), retained.field_count);
    try std.testing.expectEqual(@as(u64, 2), retained.observed_sequence);
    try std.testing.expectEqual(@as(u16, 1), retained.field_ordinals[1]);
}

test "configured observation preserves typed refusal empty domains retained root and scalar semantics" {
    var engine = try fixture(); defer engine.deinit(); var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit(); const before = position(&engine);
    const contradictory = [_]Predicate{ pair[0], pair[1], compare("rank", .eq, .{ .integer = 2 }) };
    const empty = try execute.explainConfigured(&root, query(&contradictory), &proof, 8);
    try std.testing.expect(empty.short_circuit_empty);
    var work: secondary.LookupWork = .{};
    var rows = try execute.run(a, &root, query(&contradictory), .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(&rows);
    try std.testing.expectEqual(@as(usize, 0), rows.items.len); try std.testing.expectEqual(@as(usize, 0), work.index_seeks);
    const wrong = [_]Predicate{ pair[0], compare("rank", .eq, .{ .string = "1" }) };
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.explainConfigured(&root, query(&wrong), &proof, 8));
    const null_pair = [_]Predicate{ pair[0], compare("rank", .eq, .null) };
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.explainConfigured(&root, query(&null_pair), &proof, 8));
    // An independently configured scalar keeps its historical wrong-type empty bucket.
    const scalar_string = [_]Predicate{compare("rank", .eq, .{ .string = "1" })};
    const scalar = try execute.explainConfigured(&root, query(&scalar_string), &proof, 8);
    try std.testing.expectEqual(execute.ConfiguredPlanObservation.Access.scalar_equality, scalar.access);
    var scalar_rows = try execute.run(a, &root, query(&scalar_string), .{ .qualified_generation = &proof }); defer releaseRows(&scalar_rows);
    try std.testing.expectEqual(@as(usize, 0), scalar_rows.items.len);
    var wrong_collection = query(&pair); wrong_collection.collection = "elsewhere";
    try std.testing.expectError(error.IndexCollectionMismatch, execute.explainConfigured(&root, wrong_collection, &proof, 8));
    var wrong_branch = query(&pair); wrong_branch.branch_id = 3;
    try std.testing.expectError(error.InvalidBranch, execute.explainConfigured(&root, wrong_branch, &proof, 8));
    var bad_sum = query(&single); bad_sum.limit = 0; bad_sum.aggregate = .sum; bad_sum.aggregate_field = "group";
    try std.testing.expectError(error.UnsupportedPathSemantics, execute.explainConfigured(&root, bad_sum, &proof, 8));
    try std.testing.expectEqualDeep(before, position(&engine));
    // Real logical publication creates a fresh root; the old report is retained metadata only.
    try commit(&engine, 3, .{ .batch = .{ .branch_id = 1, .expected_head = root.head, .mutations = &.{.{ .create = .{ .key = "other", .value = "value" } }} } });
    var changed = try engine.snapshot(1); defer changed.deinit();
    try std.testing.expectError(error.StaleSnapshot, execute.explainConfigured(&changed, query(&pair), &proof, 8));
    const old = try execute.explainConfigured(&root, query(&pair), &proof, 8);
    try std.testing.expectEqual(root.head, old.head);
}

test "configured observation refuses incomplete pair and nonrequired or nullable integer range before storage" {
    // Tuple-only corpus has no independently configured selector to fall back to.
    {
        var engine = try state.Engine.init(a, limits); defer engine.deinit();
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit(); try schemaCommit(&engine, arena.allocator());
        var root = try engine.snapshot(1); defer root.deinit();
        const only_pair: docs.MaintainedIndex = .{ .collection = "items", .generation = 7, .compound_fields = &.{ "group", "rank" } };
        var proof = try docs.qualifyMaintained(a, &root, only_pair); defer proof.deinit();
        const before = position(&engine);
        try std.testing.expectError(error.UnsupportedEqualityQuery, execute.explainConfigured(&root, query(&single), &proof, 8));
        try std.testing.expectEqualDeep(before, position(&engine));
    }
    for (0..2) |variant| {
        var fields = [_]rural.document_schema.Field{ definition.fields[0], definition.fields[1] };
        if (variant == 0) fields[1].required = false else fields[1].nullable = true;
        const shape: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &fields };
        var engine = try state.Engine.init(a, limits); defer engine.deinit();
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
            .key = try rural.schema_catalog.key(arena.allocator(), "items"), .value = try rural.schema_catalog.encode(arena.allocator(), shape),
        } }} } });
        var root = try engine.snapshot(1); defer root.deinit();
        const scalar_config: docs.MaintainedIndex = .{ .collection = "items", .generation = 7, .equality_fields = &.{"rank"} };
        var proof = try docs.qualifyMaintained(a, &root, scalar_config); defer proof.deinit();
        const before = position(&engine);
        try std.testing.expectError(error.UnsupportedEqualityQuery, execute.explainConfigured(&root, query(&range), &proof, 8));
        var work: secondary.LookupWork = .{};
        try std.testing.expectError(error.UnsupportedEqualityQuery, execute.run(a, &root, query(&range), .{ .qualified_generation = &proof, .lookup_work = &work }));
        try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
        try std.testing.expectEqualDeep(before, position(&engine));
    }
}

test "configured semantic observation does not admit cursor key budget and preserves counted definition walks" {
    var engine = try fixture(); defer engine.deinit(); var root = try engine.snapshot(1); defer root.deinit();
    var proof = try docs.qualifyMaintained(a, &root, config); defer proof.deinit(); const before = position(&engine);
    const observed = try execute.explainConfigured(&root, query(&pair), &proof, 8);
    try std.testing.expectEqual(execute.ConfiguredPlanObservation.Access.compound_equality, observed.access);
    var work: secondary.LookupWork = .{};
    try std.testing.expectError(error.LimitExceeded, execute.run(a, &root, query(&pair), .{
        .qualified_generation = &proof, .lookup_work = &work, .max_index_key_bytes = 1 }));
    try std.testing.expectEqual(@as(usize, 0), work.index_seeks); try std.testing.expectEqual(@as(usize, 0), work.document_gets);
    try std.testing.expectEqualDeep(before, position(&engine));
    const selections = [_][]const Predicate{ &pair, &single, &range };
    const definition_walks = [_]usize{ 0, 1, 0 }; const expected_rows = [_]usize{ 1, 2, 2 };
    for (selections, definition_walks, expected_rows) |predicates, expected_walks, expected_count| {
        work = .{};
        var rows = try execute.run(a, &root, query(predicates), .{ .qualified_generation = &proof, .lookup_work = &work }); defer releaseRows(&rows);
        try std.testing.expectEqual(expected_count, rows.items.len);
        try std.testing.expectEqual(expected_walks, work.definition_fields_visited);
        try std.testing.expectEqual(@as(usize, 1), work.index_seeks);
    }
    try std.testing.expectEqualDeep(before, position(&engine));
}
