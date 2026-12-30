const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const docs = rural.documents;
const secondary = rural.document_index.secondary;
const execute = rural.query_execute;
const definition: rural.document_schema.Definition = .{ .id = "joined", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .required = true }, .{ .name = "rank", .primitive = .integer, .required = true } } };
const limits: state.Limits = .{ .max_mutations = 64, .max_records_per_branch = 128, .max_receipts = 64,
    .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 65536 };
fn config(collection: []const u8) docs.MaintainedIndex {
    return .{ .collection = collection, .generation = 7, .compound_fields = &.{ "group", "rank" } };
}
fn commit(engine: *state.Engine, id: u8, command: state.Command) !void {
    var prepared = try engine.prepare(.{ .receipt_epoch = 1, .context = engine.currentContext(), .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command }); defer prepared.deinit();
    _ = try engine.commit(&prepared);
}
fn item(collection: []const u8, head: u64, id: []const u8, body: []const u8, mode: docs.Mode, revision: ?u64) docs.BatchItem {
    return .{ .mode = mode, .write = .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = head,
        .expected_revision = revision, .collection = collection, .id = id, .schema = definition, .owner_id = "owner", .scope_id = "local", .body_json = body } };
}
fn batch(engine: *state.Engine, id: u8, collection: []const u8, items: []const docs.BatchItem) !void {
    var root = try engine.snapshot(1); defer root.deinit(); var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    try commit(engine, id, try docs.lowerMaintainedBatch(arena.allocator(), &root, limits, items, config(collection)));
}
fn fixture() !state.Engine { return fixtureSized(false); }
fn fixtureSized(sparse: bool) !state.Engine {
    var engine = try state.Engine.init(a, limits); errdefer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const encoded = try rural.schema_catalog.encode(arena.allocator(), definition);
    try commit(&engine, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = try rural.schema_catalog.key(arena.allocator(), "left"), .value = encoded } },
        .{ .create = .{ .key = try rural.schema_catalog.key(arena.allocator(), "right"), .value = encoded } } } } });
    const left_items = [_]docs.BatchItem{item("left", 1, "l1", "{\"group\":\"G\",\"rank\":1}", .create, null),
        item("left", 1, "l2", "{\"group\":\"G\",\"rank\":1}", .create, null), item("left", 1, "lx", "{\"group\":\"H\",\"rank\":9}", .create, null)};
    const left_sparse = [_]docs.BatchItem{ left_items[0], left_items[2] };
    try batch(&engine, 2, "left", if (sparse) &left_sparse else &left_items);
    const right_items = [_]docs.BatchItem{item("right", 2, "r1", "{\"group\":\"G\",\"rank\":1}", .create, null),
        item("right", 2, "r2", "{\"group\":\"G\",\"rank\":1}", .create, null), item("right", 2, "rx", "{\"group\":\"H\",\"rank\":9}", .create, null)};
    const right_sparse = [_]docs.BatchItem{ right_items[0], right_items[2] };
    try batch(&engine, 3, "right", if (sparse) &right_sparse else &right_items);
    return engine;
}
fn eq(value: []const u8) rural.query_plan.Predicate {
    return .{ .compare = .{ .field = "group", .operator = .eq, .value = .{ .string = value } } };
}
const group_predicates = [_]rural.query_plan.Predicate{eq("G"), .{ .compare = .{ .field = "rank", .operator = .eq, .value = .{ .integer = 1 } } }};
fn query() rural.query_plan.JoinPlan {
    return .{ .branch_id = 1, .left = .{ .collection = "left", .key = "group", .predicates = &group_predicates },
        .right = .{ .collection = "right", .key = "group", .predicates = &group_predicates } };
}
const Cancel = struct {
    calls: usize = 0,
    fn check(raw: ?*anyopaque) !void {
        const self: *Cancel = @ptrCast(@alignCast(raw.?)); self.calls += 1;
        if (self.calls == 3) return error.DeadlineExceeded;
    }
};

test "compound typed join preserves literal duplicate pairs residuals and retained root" {
    var engine = try fixture(); defer engine.deinit();
    var root = try engine.snapshot(1); defer root.deinit();
    var left = try docs.qualifyMaintained(a, &root, config("left")); defer left.deinit();
    var right = try docs.qualifyMaintained(a, &root, config("right")); defer right.deinit();
    var counters: execute.JoinCounters = .{}; var lw: secondary.LookupWork = .{}; var rw: secondary.LookupWork = .{};
    const qualified: execute.JoinLimits = .{ .left_qualified = &left, .right_qualified = &right,
        .counters = &counters, .left_lookup_work = &lw, .right_lookup_work = &rw };
    var joined = try execute.innerEqualJoin(a, &root, query(), qualified); defer joined.deinit();
    const expected_left = [_][]const u8{ "l1", "l1", "l2", "l2" }; const expected_right = [_][]const u8{ "r1", "r2", "r1", "r2" };
    try std.testing.expectEqual(@as(usize, 4), joined.pairs.items.len);
    for (joined.pairs.items, expected_left, expected_right) |pair, l, r| {
        try std.testing.expectEqualStrings(l, pair.left_id); try std.testing.expectEqualStrings(r, pair.right_id);
    }
    var reference = try execute.innerEqualJoin(a, &root, query(), .{}); defer reference.deinit();
    try std.testing.expectEqualDeep(reference.pairs.items, joined.pairs.items);
    try std.testing.expectEqual(@as(usize, 2), counters.left.decoded_records); try std.testing.expectEqual(@as(usize, 2), counters.right.decoded_records);
    try std.testing.expectEqual(@as(usize, 2), lw.document_gets); try std.testing.expectEqual(@as(usize, 2), rw.document_gets);
    try std.testing.expectEqual(@as(usize, 1), lw.index_seeks); try std.testing.expect(lw.index_entries <= 3 and rw.index_entries <= 3);
    var residual = query(); residual.left.predicates = &.{group_predicates[0], group_predicates[1], .{ .compare = .{ .field = "rank", .operator = .gt, .value = .{ .integer = 1 } } }};
    var filtered = try execute.innerEqualJoin(a, &root, residual, qualified); defer filtered.deinit();
    try std.testing.expectEqual(@as(usize, 0), filtered.pairs.items.len);
    try batch(&engine, 4, "left", &.{item("left", 3, "l2", "", .delete, 1)});
    var changed = try engine.snapshot(1); defer changed.deinit();
    try std.testing.expectError(error.StaleSnapshot, execute.innerEqualJoin(a, &changed, query(), qualified));
    var retained = try execute.innerEqualJoin(a, &root, query(), qualified); defer retained.deinit();
    try std.testing.expectEqualDeep(joined.pairs.items, retained.pairs.items);
    var changed_left = try docs.qualifyMaintained(a, &changed, config("left")); defer changed_left.deinit();
    var changed_right = try docs.qualifyMaintained(a, &changed, config("right")); defer changed_right.deinit();
    var current = try execute.innerEqualJoin(a, &changed, query(), .{ .left_qualified = &changed_left, .right_qualified = &changed_right }); defer current.deinit();
    try std.testing.expectEqual(@as(usize, 2), current.pairs.items.len);
}

test "compound join both selector preflight and complete admissions refuse wrong right shape bounds and cancellation" {
    var engine = try fixture(); defer engine.deinit();
    var root = try engine.snapshot(1); defer root.deinit();
    var left = try docs.qualifyMaintained(a, &root, config("left")); defer left.deinit();
    var right = try docs.qualifyMaintained(a, &root, config("right")); defer right.deinit();
    var lw: secondary.LookupWork = .{}; var rw: secondary.LookupWork = .{};
    var qualified: execute.JoinLimits = .{ .left_qualified = &left, .right_qualified = &right, .left_lookup_work = &lw, .right_lookup_work = &rw };
    var unsupported = query(); unsupported.right.predicates = &.{};
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.innerEqualJoin(a, &root, unsupported, qualified));
    try std.testing.expectEqual(@as(usize, 0), lw.index_seeks); try std.testing.expectEqual(@as(usize, 0), rw.index_seeks);
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.innerEqualJoin(a, &root, query(), .{ .left_qualified = &left }));
    const wrong_right = [_]rural.query_plan.Predicate{ group_predicates[0], .{ .compare = .{ .field = "rank", .operator = .eq, .value = .{ .string = "1" } } } };
    var wrong = query(); wrong.right.predicates = &wrong_right;
    try std.testing.expectError(error.UnsupportedEqualityQuery, execute.innerEqualJoin(a, &root, wrong, qualified));
    try std.testing.expectEqual(@as(usize, 0), lw.index_seeks); try std.testing.expectEqual(@as(usize, 0), rw.index_seeks);
    try std.testing.expectEqual(@as(usize, 0), lw.document_gets); try std.testing.expectEqual(@as(usize, 0), rw.document_gets);

    var small = qualified; small.max_outputs = 3;
    try std.testing.expectError(error.LimitExceeded, execute.innerEqualJoin(a, &root, query(), small));
    small = qualified; small.max_pairs = 3;
    try std.testing.expectError(error.LimitExceeded, execute.innerEqualJoin(a, &root, query(), small));
    small = qualified; small.max_input_bytes = 1;
    try std.testing.expectError(error.ResponseTooLarge, execute.innerEqualJoin(a, &root, query(), small));
    small = qualified; small.max_result_bytes = 1;
    try std.testing.expectError(error.ResponseTooLarge, execute.innerEqualJoin(a, &root, query(), small));
    small = qualified; small.max_visited_per_side = 1;
    try std.testing.expectError(error.LimitExceeded, execute.innerEqualJoin(a, &root, query(), small));
    var empty = query(); empty.left.predicates = &.{eq("absent"), group_predicates[1]};
    lw = .{}; rw = .{}; small = qualified; small.max_right = 1;
    try std.testing.expectError(error.LimitExceeded, execute.innerEqualJoin(a, &root, empty, small));
    try std.testing.expectEqual(@as(usize, 0), lw.document_gets); try std.testing.expectEqual(@as(usize, 2), rw.document_gets);
    const contradictory_left = [_]rural.query_plan.Predicate{ group_predicates[0], group_predicates[1], .{ .compare = .{ .field = "rank", .operator = .eq, .value = .{ .integer = 2 } } } };
    var contradiction = query(); contradiction.left.predicates = &contradictory_left;
    lw = .{}; rw = .{}; small = qualified; small.max_right = 1;
    try std.testing.expectError(error.LimitExceeded, execute.innerEqualJoin(a, &root, contradiction, small));
    try std.testing.expectEqual(@as(usize, 0), lw.index_seeks); try std.testing.expectEqual(@as(usize, 0), lw.document_gets);
    try std.testing.expectEqual(@as(usize, 1), rw.index_seeks); try std.testing.expectEqual(@as(usize, 2), rw.document_gets);
    lw = .{}; rw = .{}; var cancellation: Cancel = .{};
    qualified.budget = .{ .context = &cancellation, .checkpoint = Cancel.check };
    try std.testing.expectError(error.DeadlineExceeded, execute.innerEqualJoin(a, &root, query(), qualified));
    try std.testing.expectEqual(@as(usize, 1), lw.document_gets);
    var clean = try execute.innerEqualJoin(a, &root, query(), .{ .left_qualified = &left, .right_qualified = &right }); defer clean.deinit();
    try std.testing.expectEqual(@as(usize, 4), clean.pairs.items.len);
}

test "compound typed join prefers complete pair and retains independent equality fallback" {
    var engine = try fixtureSized(true); defer engine.deinit();
    for ([_][]const u8{ "left", "right" }, 0..) |collection, ordinal| {
        var root = try engine.snapshot(1); defer root.deinit(); var selected = config(collection); selected.equality_fields = &.{"group"};
        var page = try secondary.planBackfillConfiguredPage(a, &root, collection, 7, null,
            .{ .max_visited = 16, .max_entries = 16, .max_key_bytes = 65536 }, 1024, selected.configuration()); defer page.deinit();
        try std.testing.expect(page.complete); try std.testing.expectEqual(@as(usize, 2), page.mutations.len);
        try commit(&engine, @intCast(4 + ordinal), .{ .batch = .{ .branch_id = 1, .expected_head = root.head, .mutations = page.mutations } });
    }
    { var admitted = try engine.snapshot(1); defer admitted.deinit();
      try std.testing.expectEqual(@as(usize, 14), admitted.data.count()); }
    for ([_][]const u8{ "left", "right" }, [_][]const u8{ "lx", "rx" }, 0..) |collection, id, ordinal| {
        var root = try engine.snapshot(1); defer root.deinit(); var selected = config(collection); selected.equality_fields = &.{"group"};
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        try commit(&engine, @intCast(6 + ordinal), try docs.lowerMaintainedBatch(arena.allocator(), &root, limits,
            &.{item(collection, root.head, id, "{\"group\":\"G\",\"rank\":9}", .replace, 1)}, selected));
    }
    var root = try engine.snapshot(1); defer root.deinit(); var lc = config("left"); lc.equality_fields = &.{"group"};
    var rc = config("right"); rc.equality_fields = &.{"group"};
    var left = try docs.qualifyMaintained(a, &root, lc); defer left.deinit(); var right = try docs.qualifyMaintained(a, &root, rc); defer right.deinit();
    var lw: secondary.LookupWork = .{}; var rw: secondary.LookupWork = .{};
    const qualified: execute.JoinLimits = .{ .left_qualified = &left, .right_qualified = &right, .left_lookup_work = &lw, .right_lookup_work = &rw };
    var complete = try execute.innerEqualJoin(a, &root, query(), qualified); defer complete.deinit();
    try std.testing.expectEqual(@as(usize, 1), complete.pairs.items.len); try std.testing.expectEqual(@as(usize, 1), lw.document_gets); try std.testing.expectEqual(@as(usize, 1), rw.document_gets);
    const incomplete_predicates = [_]rural.query_plan.Predicate{eq("G")};
    var incomplete = query(); incomplete.left.predicates = &incomplete_predicates; incomplete.right.predicates = &incomplete_predicates;
    lw = .{}; rw = .{};
    var fallback = try execute.innerEqualJoin(a, &root, incomplete, qualified); defer fallback.deinit();
    try std.testing.expectEqual(@as(usize, 4), fallback.pairs.items.len); try std.testing.expectEqual(@as(usize, 2), lw.document_gets); try std.testing.expectEqual(@as(usize, 2), rw.document_gets);
    var reference = try execute.innerEqualJoin(a, &root, incomplete, .{}); defer reference.deinit(); try std.testing.expectEqualDeep(reference.pairs.items, fallback.pairs.items);
    const ids_left = [_][]const u8{ "l1", "lx" }; const ids_right = [_][]const u8{ "r1", "rx" };
    for (fallback.pairs.items, 0..) |pair, ordinal| {
        try std.testing.expectEqualStrings(ids_left[ordinal / 2], pair.left_id); try std.testing.expectEqualStrings(ids_right[ordinal % 2], pair.right_id);
    }
}
