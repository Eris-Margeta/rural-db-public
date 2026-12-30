const std = @import("std");
const rural = @import("rural");
const Map = rural.persistent_map.Map;

fn add(map: *Map, id: []const u8, body: []const u8) !void {
    const a = std.testing.allocator;
    const key = try rural.document.key(a, "items", id);
    defer a.free(key);
    const value = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"collection\":\"items\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"extra\":{{\"preserve\":true}},\"body\":{s}}}", .{ id, body });
    defer a.free(value);
    const next = try map.put(key, value);
    map.deinit();
    map.* = next;
}

fn snapshotOf(map: *const Map) !rural.state_engine.Snapshot {
    return rural.state_engine.Snapshot.fromMap(std.testing.allocator, map, 1);
}

test "PF03 historical mixed payload selection fits a four MiB request arena" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    for (0..5628) |index| {
        const id = try std.fmt.allocPrint(a, "item-{d:0>5}", .{index});
        defer a.free(id);
        const key = try rural.document.key(a, "items", id);
        defer a.free(key);
        const payload = if (index % 3 == 0) "x" ** 4096 else "y" ** 512;
        const value = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"collection\":\"items\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{{\"score\":{d},\"payload\":\"{s}\"}}}}", .{ id, index % 17, payload });
        defer a.free(value);
        const next = try map.put(key, value);
        map.deinit();
        map = next;
    }
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 5628), snapshot.count());
    const storage = try a.alloc(u8, 4 * 1024 * 1024);
    defer a.free(storage);
    var bounded = std.heap.FixedBufferAllocator.init(storage);
    var rows = try rural.query_execute.run(bounded.allocator(), &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 20, .sort = .{ .field = "score" } }, .{});
    defer rural.query_execute.deinitResults(bounded.allocator(), &rows);
    try std.testing.expectEqual(@as(usize, 20), rows.items.len);
    // The first score group contains every multiple of 17, ordered by ID.
    for (rows.items, 0..) |row, n| {
        const expected = try std.fmt.allocPrint(a, "item-{d:0>5}", .{n * 17});
        defer a.free(expected);
        try std.testing.expectEqualStrings(expected, row.id);
    }
}

test "PF03 bounded heap agrees with an independent full sort across scalar ranks and ties" {
    const Case = struct { id: []const u8, body: []const u8, rank: u8, number: i64 = 0, string: []const u8 = "" };
    var cases = [_]Case{
        .{ .id = "s2", .body = "{\"rank\":\"z\"}", .rank = 4, .string = "z" },
        .{ .id = "n2", .body = "{\"rank\":2}", .rank = 3, .number = 2 },
        .{ .id = "missing", .body = "{}", .rank = 0 },
        .{ .id = "true", .body = "{\"rank\":true}", .rank = 2 },
        .{ .id = "null", .body = "{\"rank\":null}", .rank = 1 },
        .{ .id = "n1", .body = "{\"rank\":-5}", .rank = 3, .number = -5 },
        .{ .id = "false", .body = "{\"rank\":false}", .rank = 2, .number = -1 },
        .{ .id = "s1", .body = "{\"rank\":\"a\"}", .rank = 4, .string = "a" },
        .{ .id = "a", .body = "{\"rank\":2}", .rank = 3, .number = 2 },
    };
    var map = Map.init(std.testing.allocator);
    defer map.deinit();
    for (cases) |case| try add(&map, case.id, case.body);
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    for ([_]bool{ false, true }) |descending| {
        std.mem.sort(Case, &cases, descending, struct {
            fn before(desc: bool, a: Case, b: Case) bool {
                var order = std.math.order(a.rank, b.rank);
                if (order == .eq and (a.rank == 2 or a.rank == 3)) order = std.math.order(a.number, b.number);
                if (order == .eq and a.rank == 4) order = std.mem.order(u8, a.string, b.string);
                if (order == .eq) return std.mem.lessThan(u8, a.id, b.id);
                return order == if (desc) std.math.Order.gt else std.math.Order.lt;
            }
        }.before);
        var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 5, .sort = .{ .field = "rank", .descending = descending }, .projection = &.{"rank"} }, .{});
        defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
        for (rows.items, 0..) |row, i| {
            try std.testing.expectEqualStrings(cases[i].id, row.id);
            var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, row.encoded, .{});
            defer parsed.deinit();
            try std.testing.expect(parsed.value.object.get("extra").?.object.get("preserve").?.bool);
        }
    }
}

test "PF03 invalid non-winning value, zero limit, and counters remain truthful" {
    var map = Map.init(std.testing.allocator);
    defer map.deinit();
    try add(&map, "a", "{\"rank\":1}");
    try add(&map, "z", "{\"rank\":[]}");
    const malformed = try map.put("document/items/m", "invalid-json");
    map.deinit();
    map = malformed;
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    var counters: rural.performance_contract.QueryCounters = .{};
    try std.testing.expectError(error.UnsupportedSortValue, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1, .sort = .{ .field = "rank" } }, .{ .counters = &counters }));
    try std.testing.expectEqual(@as(usize, 3), counters.visited_keys);
    try std.testing.expectEqual(@as(usize, 3), counters.decoded_records);
    try std.testing.expectEqual(@as(usize, 2), counters.matched_records);
    try std.testing.expectEqual(@as(usize, 1), counters.retained_candidates_peak);
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 0, .sort = .{ .field = "rank" } }, .{ .counters = &counters }));
    try std.testing.expectEqual(@as(usize, 0), counters.retained_candidates_peak);
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1 }, .{ .max_visited = 1, .counters = &counters }));
    try std.testing.expectEqual(@as(usize, 2), counters.visited_keys);
}

test "PF03 replacement churn retains one candidate in a small fixed arena" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    for (0..600) |index| {
        const id = try std.fmt.allocPrint(a, "item-{d:0>4}", .{index});
        defer a.free(id);
        const body = try std.fmt.allocPrint(a, "{{\"rank\":{d},\"payload\":\"{s}\"}}", .{ 600 - index, "p" ** 1024 });
        defer a.free(body);
        try add(&map, id, body);
    }
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    const storage = try a.alloc(u8, 512 * 1024);
    defer a.free(storage);
    var bounded = std.heap.FixedBufferAllocator.init(storage);
    var counters: rural.performance_contract.QueryCounters = .{};
    var rows = try rural.query_execute.run(bounded.allocator(), &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1, .sort = .{ .field = "rank" } }, .{ .max_candidate_bytes = 512, .counters = &counters });
    defer rural.query_execute.deinitResults(bounded.allocator(), &rows);
    try std.testing.expectEqualStrings("item-0599", rows.items[0].id);
    try std.testing.expectEqual(@as(usize, 600), counters.matched_records);
    try std.testing.expectEqual(@as(usize, 1), counters.retained_candidates_peak);
    try std.testing.expect(counters.retained_candidate_bytes_peak <= 512);
    try std.testing.expectEqual(rows.items[0].encoded.len, counters.result_bytes);
}

test "PF03 escaped growing sort keys and IDs reuse bounded fixed-arena storage" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    const filler = "q" ** 512;
    const id_filler = "i" ** 512;
    for (0..120) |index| {
        const id = try std.fmt.allocPrint(a, "id-{d:0>3}-{s}", .{ index, id_filler[0..index] });
        defer a.free(id);
        // The JSON escape makes the decoded sort key scratch-owned. Its
        // decreasing prefix is an independent ordering oracle.
        const body = try std.fmt.allocPrint(a, "{{\"rank\":\"{d:0>4}\\n{s}\"}}", .{ 120 - index, filler[0 .. index * 3] });
        defer a.free(body);
        try add(&map, id, body);
    }
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    const storage = try a.alloc(u8, 320 * 1024);
    defer a.free(storage);
    var bounded = std.heap.FixedBufferAllocator.init(storage);
    var counters: rural.performance_contract.QueryCounters = .{};
    var rows = try rural.query_execute.run(bounded.allocator(), &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1, .sort = .{ .field = "rank" } }, .{ .max_candidate_bytes = 8192, .counters = &counters });
    defer rural.query_execute.deinitResults(bounded.allocator(), &rows);
    const expected = try std.fmt.allocPrint(a, "id-119-{s}", .{id_filler[0..119]});
    defer a.free(expected);
    try std.testing.expectEqualStrings(expected, rows.items[0].id);
    try std.testing.expectEqual(@as(usize, 120), counters.matched_records);
    try std.testing.expect(counters.retained_candidate_bytes_peak <= 8192);
}

const Probe = struct {
    calls: usize = 0,
    fail_at: ?usize = null,
    fn check(raw: ?*anyopaque) !void {
        const self: *Probe = @ptrCast(@alignCast(raw.?));
        self.calls += 1;
        if (self.fail_at == self.calls) return error.QueryCancelled;
    }
    fn budget(self: *Probe) rural.query_execute.Budget {
        return .{ .context = self, .checkpoint = check };
    }
};

fn ownershipFixture() !Map {
    var map = Map.init(std.testing.allocator);
    errdefer map.deinit();
    try add(&map, "a", "{\"rank\":\"z\\nlong\"}");
    try add(&map, "b", "{\"rank\":\"y\\nlonger\"}");
    try add(&map, "c", "{\"rank\":\"x\\nlongest\"}");
    try add(&map, "d", "{\"rank\":\"a\\nfinal\"}");
    return map;
}

test "PF03 every checkpoint cancels without leaking a candidate or partial row" {
    var map = try ownershipFixture();
    defer map.deinit();
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 2, .sort = .{ .field = "rank" }, .projection = &.{"rank"} };
    var complete: Probe = .{};
    var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .budget = complete.budget() });
    defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
    try std.testing.expect(complete.calls > 10);
    for (1..complete.calls + 1) |fail_at| {
        var probe: Probe = .{ .fail_at = fail_at };
        try std.testing.expectError(error.QueryCancelled, rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .budget = probe.budget() }));
        try std.testing.expectEqual(fail_at, probe.calls);
    }
}

test "PF03 projected winners own IDs and encoded values after snapshot release" {
    const a = std.testing.allocator;
    var rows = blk: {
        var map = try ownershipFixture();
        defer map.deinit();
        var snapshot = try snapshotOf(&map);
        defer snapshot.deinit();
        break :blk try rural.query_execute.run(a, &snapshot, .{
            .branch_id = 1,
            .collection = "items",
            .limit = 2,
            .sort = .{ .field = "rank" },
            .projection = &.{"rank"},
        }, .{});
    };
    defer rural.query_execute.deinitResults(a, &rows);
    try std.testing.expectEqual(@as(usize, 2), rows.items.len);
    try std.testing.expectEqualStrings("d", rows.items[0].id);
    try std.testing.expectEqualStrings("c", rows.items[1].id);
    for (rows.items, [_][]const u8{ "a\nfinal", "x\nlongest" }) |row, expected_rank| {
        var parsed = try std.json.parseFromSlice(std.json.Value, a, row.encoded, .{});
        defer parsed.deinit();
        const envelope = parsed.value.object;
        try std.testing.expectEqualStrings(row.id, envelope.get("id").?.string);
        try std.testing.expectEqualStrings(expected_rank, envelope.get("body").?.object.get("rank").?.string);
        try std.testing.expect(envelope.get("extra").?.object.get("preserve").?.bool);
    }
}

fn allocationPaths(allocator: std.mem.Allocator) !void {
    var map = try ownershipFixture();
    defer map.deinit();
    var snapshot = try snapshotOf(&map);
    defer snapshot.deinit();
    var rows = try rural.query_execute.run(allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 2, .sort = .{ .field = "rank" }, .projection = &.{"rank"} }, .{});
    defer rural.query_execute.deinitResults(allocator, &rows);
    try std.testing.expectEqualStrings("d", rows.items[0].id);
}

test "PF03 allocation failure enumeration covers heap and late materialization" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationPaths, .{});
}
