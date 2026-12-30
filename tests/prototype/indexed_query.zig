const std = @import("std");
const rural = @import("rural");
const secondary = rural.document_index.secondary;
const definition: rural.document_schema.Definition = .{ .id = "indexed-item", .version = 1, .fields = &.{
    .{ .name = "n", .primitive = .integer, .unique = true },
    .{ .name = "label", .primitive = .string },
    .{ .name = "tag", .primitive = .string, .nullable = true, .unique = true },
    .{ .name = "flag", .primitive = .boolean, .unique = true },
} };

fn fixture(a: std.mem.Allocator) !rural.state_engine.Engine {
    var engine = try rural.state_engine.Engine.init(a, .{ .max_mutations = 32, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 65536, .max_records_per_branch = 32, .max_branches = 2, .max_receipts = 32 });
    errdefer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const temporary = arena.allocator();
    var mutations = std.array_list.Managed(rural.state_engine.Mutation).init(temporary);
    try mutations.append(.{ .put = .{ .key = try rural.schema_catalog.key(temporary, "items"), .value = try rural.schema_catalog.encode(temporary, definition) } });
    for (0..8) |i| {
        const id = try std.fmt.allocPrint(temporary, "item-{d}", .{i});
        const extra: []const u8 = switch (i) {
            0 => ",\"tag\":null,\"flag\":false",
            1 => ",\"tag\":\"\\u0000tail\",\"flag\":true",
            2 => ",\"tag\":\"\\u0000tail-extra\"",
            else => "",
        };
        const value = try std.fmt.allocPrint(temporary, "{{\"id\":\"{s}\",\"collection\":\"items\",\"schema_id\":\"indexed-item\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"items\",\"deleted\":false,\"body\":{{\"n\":{d},\"label\":\"value-{d}\"{s}}}}}", .{id,i,i,extra});
        try mutations.append(.{ .put = .{ .key = try rural.document.key(temporary,"items",id), .value = value } });
        try mutations.append(.{ .put = .{ .key = try secondary.generationEntryKey(temporary,7,"items","n",.{.integer=@intCast(i)},id), .value = "" } });
        if (i < 3) try mutations.append(.{ .put = .{ .key = try secondary.generationEntryKey(temporary, 7, "items", "tag", switch (i) {
            0 => .null, 1 => .{ .string = "\x00tail" }, else => .{ .string = "\x00tail-extra" },
        }, id), .value = "" } });
        if (i < 2) try mutations.append(.{ .put = .{ .key = try secondary.generationEntryKey(temporary, 7, "items", "flag", .{ .bool = i == 1 }, id), .value = "" } });
    }
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = mutations.items } };
    var prepared = try engine.prepare(.{
        .context = engine.currentContext(),
        .receipt_epoch = engine.receipt_epochs.active,
        .request_id = .{111} ** 16,
        .request_hash = rural.state_engine.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    return engine;
}
fn quoted(text: []const u8) std.json.Formatter([]const u8) {
    return std.json.fmt(text, .{ .escape_unicode = true });
}

fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    std.debug.print("expected {f}, found {f}\n", .{ quoted(expected), quoted(actual) });
    return error.TestExpectedEqual;
}

test "F03 diagnostics quote fixture text" {
    try std.testing.expectFmt("\"line\\n\\u001b\\\"\"", "{f}", .{quoted("line\n\x1b\"")});
}

fn clearRows(a: std.mem.Allocator, rows: *std.array_list.Managed(rural.query_execute.Result)) void {
    for(rows.items) |row| {a.free(row.id);a.free(row.encoded);} rows.deinit();
}
fn selective(a:std.mem.Allocator,snapshot:*const rural.state_engine.Snapshot,query:rural.query_plan.Plan,qualified:*const secondary.VerifiedGeneration,counters:*rural.performance_contract.QueryCounters) !std.array_list.Managed(rural.query_execute.Result) {
    var limits: rural.query_execute.Limits = .{.counters=counters,.max_visited=256,.max_candidates=64};
    if(comptime @hasField(rural.query_execute.Limits,"qualified_generation")) limits.qualified_generation=qualified;
    return rural.query_execute.run(a,snapshot,query,limits);
}

test "F03 qualified unique equality returns independent literal answer with selective work" {
    const a=std.testing.allocator;
    var engine=try fixture(a);defer engine.deinit();
    var snapshot=try engine.snapshot(1);defer snapshot.deinit();
    var qualified=try secondary.verifyGeneration(a,&snapshot,"items",7,.{.max_visited=256,.max_entries=128,.max_key_bytes=65536});defer qualified.deinit();
    const query:rural.query_plan.Plan=.{.branch_id=1,.collection="items",.limit=2,.predicates=&.{.{.compare=.{.field="n",.operator=.eq,.value=.{.integer=3}}}},.projection=&.{"label"},.sort=.{.field="label"}};
    var counters:rural.performance_contract.QueryCounters=.{};
    var rows=try selective(a,&snapshot,query,&qualified,&counters);defer clearRows(a,&rows);
    try std.testing.expectEqual(@as(usize,1),rows.items.len);
    try expectText("item-3",rows.items[0].id);
    try expectText("{\"id\":\"item-3\",\"collection\":\"items\",\"schema_id\":\"indexed-item\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"items\",\"deleted\":false,\"body\":{\"label\":\"value-3\"}}",rows.items[0].encoded);
    // Qualification scans are separate; this exact predicate must visit only its
    // derived candidate and document, never the eight-document scan range.
    try std.testing.expect(counters.visited_keys<=2);
    try std.testing.expect(counters.decoded_records<=1);
}

test "F03 qualified path preserves residuals, empty results, fallback and exact-root refusal" {
    const a = std.testing.allocator;
    var engine = try fixture(a);
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var qualified = try secondary.verifyGeneration(a, &snapshot, "items", 7, .{ .max_visited = 256, .max_entries = 128, .max_key_bytes = 65536 });
    defer qualified.deinit();
    var counters: rural.performance_contract.QueryCounters = .{};
    var query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 2,
        .predicates = &.{.{ .compare = .{ .field = "n", .operator = .eq, .value = .{ .integer = 99 } } }} };
    var empty = try selective(a, &snapshot, query, &qualified, &counters);
    defer clearRows(a, &empty);
    try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    query.predicates = &.{ .{ .compare = .{ .field = "n", .operator = .eq, .value = .{ .number_string = "3" } } },
        .{ .compare = .{ .field = "label", .operator = .eq, .value = .{ .string = "wrong" } } } };
    var residual = try selective(a, &snapshot, query, &qualified, &counters);
    defer clearRows(a, &residual);
    try std.testing.expectEqual(@as(usize, 0), residual.items.len);
    query.predicates = &.{.{ .compare = .{ .field = "n", .operator = .ne, .value = .{ .integer = 3 } } }};
    query.sort = .{ .field = "label" };
    var fallback = try selective(a, &snapshot, query, &qualified, &counters);
    defer clearRows(a, &fallback);
    try std.testing.expectEqual(@as(usize, 8), counters.visited_keys);
    try std.testing.expectEqual(@as(usize, 2), fallback.items.len);
    try expectText("item-0", fallback.items[0].id);
    try expectText("item-1", fallback.items[1].id);
    var other_engine = try fixture(a);
    defer other_engine.deinit();
    var other_root = try other_engine.snapshot(1);
    defer other_root.deinit();
    try std.testing.expectError(error.StaleSnapshot, selective(a, &other_root, query, &qualified, &counters));
    query.predicates = &.{.{ .compare = .{ .field = "n", .operator = .eq, .value = .{ .string = "a-literal-over-the-small-configured-budget" } } }};
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.run(a, &snapshot, query,
        .{ .qualified_generation = &qualified, .max_index_key_bytes = 8 }));
    query.collection = "other";
    try std.testing.expectError(error.IndexCollectionMismatch, selective(a, &snapshot, query, &qualified, &counters));
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &snapshot, "items", 8, .{ .max_visited = 256, .max_entries = 128, .max_key_bytes = 65536 }));
}


test "F03 literal scalar lookup distinguishes escaped text NULL missing and booleans" {
    const a = std.testing.allocator;
    var engine = try fixture(a);
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var qualified = try secondary.verifyGeneration(a, &snapshot, "items", 7, .{ .max_visited = 256, .max_entries = 128, .max_key_bytes = 65536 });
    defer qualified.deinit();
    const cases = [_]struct { field: []const u8, value: std.json.Value, expected: ?[]const u8 }{
        .{ .field = "tag", .value = .{ .string = "\x00tail" }, .expected = "item-1" },
        .{ .field = "tag", .value = .{ .string = "\x00tail-more" }, .expected = null },
        .{ .field = "tag", .value = .null, .expected = "item-0" },
        .{ .field = "flag", .value = .{ .bool = false }, .expected = "item-0" },
        .{ .field = "flag", .value = .{ .bool = true }, .expected = "item-1" },
        .{ .field = "n", .value = .{ .number_string = "3" }, .expected = "item-3" },
    };
    for (cases) |case| {
        var counters: rural.performance_contract.QueryCounters = .{};
        const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 2,
            .predicates = &.{.{ .compare = .{ .field = case.field, .operator = .eq, .value = case.value } }} };
        var rows = try selective(a, &snapshot, query, &qualified, &counters);
        defer clearRows(a, &rows);
        var reference = try rural.query_execute.run(a, &snapshot, query, .{ .max_visited = 256, .max_candidates = 64 });
        defer clearRows(a, &reference);
        const expected_count: usize = if (case.expected != null) 1 else 0;
        if (rows.items.len != expected_count or reference.items.len != expected_count)
            std.debug.print("scalar field={f} type={s} indexed={d} scan={d} expected={d} visited={d} decoded={d}\n", .{ quoted(case.field), @tagName(case.value), rows.items.len, reference.items.len, expected_count, counters.visited_keys, counters.decoded_records });
        try std.testing.expectEqual(expected_count, reference.items.len);
        if (case.expected) |id| try expectText(id, reference.items[0].id);
        try std.testing.expectEqual(@as(usize, if (case.expected != null) 1 else 0), rows.items.len);
        if (case.expected) |id| try expectText(id, rows.items[0].id);
        try std.testing.expect(counters.visited_keys <= 2);
    }
}
