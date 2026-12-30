//! Window and merge properties over pinned Sky snapshots.
const std = @import("std");
const rural = @import("rural");
const analytics = rural.analytics;
const catalog = rural.sky_catalog;
const intake = rural.intake;
const manifest = rural.event_manifest;
const metrics = rural.analytics_metrics;
const partition = rural.sky_partition;
const windows = rural.analytics_windows;
const wire = rural.product_wire;
const testing = std.testing;
const allocator = testing.allocator;

const source_ids = [_][]const u8{ "east", "west" };
const islands = [_][]const u8{ "island-east", "island-west" };
const definitions = [_]metrics.Definition{
    .{ .id = "visits", .version = 1, .source_metric = "visits", .aggregation = .count },
    .{ .id = "visits", .version = 2, .source_metric = "visits", .aggregation = .sum, .unit = .{ .asset = "points", .scale = 0 } },
};

fn fixtureCatalog(a: std.mem.Allocator) !catalog.Catalog {
    var result: catalog.Catalog = .{};
    for (source_ids, islands) |source_id, island_id| {
        const key = try catalog.sourceKey(a, source_id);
        const value = try catalog.encodeSource(a, .{ .source_id = source_id, .island_id = island_id });
        try catalog.addRecord(a, &result, key, value);
    }
    for (definitions) |definition| {
        const key = try catalog.metricKey(a, definition.id, definition.version);
        try catalog.addRecord(a, &result, key, try catalog.encodeMetric(a, definition));
    }
    return result;
}

fn event(id: []const u8, time: i64, units: i64) intake.Event {
    return .{ .source_id = source_ids[0], .event_id = id, .metric = "visits", .units = units, .event_time_ms = time };
}

fn capture(sources: *const catalog.sources.Registry, segments: []const []const intake.Event) !analytics.Snapshot {
    var journal = intake.Intake.init(allocator, sources);
    defer journal.deinit();
    for (segments) |segment| {
        for (segment) |fact| try testing.expect((try journal.accept(fact)) == .accepted);
    }
    var pinned = try analytics.Snapshot.capture(allocator, &journal);
    errdefer pinned.deinit();
    // The pinned segment must survive a change to the original intake.
    if (journal.facts.items.len != 0) {
        const first = journal.facts.items[0];
        _ = try journal.delete(first.source_id, first.event_id);
    }
    return pinned;
}

const Totals = struct {
    count: i64 = 0,
    sum: i128 = 0,

    fn value(self: Totals, definition: metrics.Definition) i64 {
        return if (definition.aggregation == .count) self.count else @intCast(self.sum);
    }
};

fn scan(facts: []const intake.Event, bounds: windows.Bounds, source_id: ?[]const u8) Totals {
    var totals: Totals = .{};
    for (facts) |fact| {
        if (!std.mem.eql(u8, fact.metric, "visits")) continue;
        if (fact.event_time_ms < bounds.start_ms or fact.event_time_ms >= bounds.end_ms) continue;
        if (source_id) |source| {
            if (!std.mem.eql(u8, source, fact.source_id)) continue;
        }
        totals.count += 1;
        totals.sum += fact.units;
    }
    return totals;
}

fn expectRow(rows: []const analytics.Row, key: []const u8, value: i64) !void {
    for (rows) |row| {
        if (std.mem.eql(u8, key, row.key)) return testing.expectEqual(value, row.value);
    }
    std.debug.print("Missing analytics row {s}\n", .{key});
    return error.MissingRow;
}

fn expectViews(
    snapshot: *const analytics.Snapshot,
    config: *const catalog.Catalog,
    facts: []const intake.Event,
    bounds: windows.Bounds,
    bucket_ms: i64,
) !void {
    const filter: analytics.Filter = .{ .bounds = bounds, .required_sources = &source_ids };
    try testing.expectEqual(@as(u64, facts.len), snapshot.position);
    for (definitions) |expected_definition| {
        const definition = config.metrics.get(expected_definition.id, expected_definition.version) orelse return error.MissingMetric;
        try testing.expectEqualDeep(expected_definition, definition);
        var scalar = try analytics.scalar(allocator, snapshot, &config.sources, definition, filter, bounds.end_ms);
        defer scalar.deinit();
        var grouped = try analytics.groupByIsland(allocator, snapshot, &config.sources, definition, filter, bounds.end_ms);
        defer grouped.deinit();
        var bucketed = try analytics.bucket(allocator, snapshot, &config.sources, definition, filter, bucket_ms, bounds.end_ms);
        defer bucketed.deinit();

        try testing.expectEqual(@as(usize, 1), scalar.rows.items.len);
        try expectRow(scalar.rows.items, definition.id, scan(facts, bounds, null).value(definition));

        var group_count: usize = 0;
        for (source_ids, islands) |source, island| {
            const totals = scan(facts, bounds, source);
            if (totals.count == 0) continue;
            group_count += 1;
            try expectRow(grouped.rows.items, island, totals.value(definition));
        }
        try testing.expectEqual(group_count, grouped.rows.items.len);

        // Scan each candidate bucket against the flat input. Widen arithmetic
        // so the reference can also walk windows at either signed limit.
        var bucket_count: usize = 0;
        var start: i128 = @as(i128, bounds.start_ms) - @mod(bounds.start_ms, bucket_ms);
        while (start < bounds.end_ms) : (start += bucket_ms) {
            const totals = scan(facts, .{
                .start_ms = @intCast(@max(start, bounds.start_ms)),
                .end_ms = @intCast(@min(start + bucket_ms, bounds.end_ms)),
            }, null);
            if (totals.count == 0) continue;
            bucket_count += 1;
            var key: [32]u8 = undefined;
            try expectRow(bucketed.rows.items, try std.fmt.bufPrint(&key, "{d}", .{start}), totals.value(definition));
        }
        try testing.expectEqual(bucket_count, bucketed.rows.items.len);
    }
}

test "half-open rolling windows include the start and exclude the end" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const config = try fixtureCatalog(arena.allocator());
    const facts = [_]intake.Event{
        event("before-start", -11, 1),
        event("at-start", -10, 2),
        event("after-start", -9, 4),
        event("before-end", -1, 8),
        event("at-end", 0, 16),
        event("after-end", 1, 32),
    };
    const rolling: windows.Rolling = .{ .width_ms = 10, .bucket_ms = 10 };
    const bounds = try rolling.bounds(0);
    try testing.expectEqual(windows.Bounds{ .start_ms = -10, .end_ms = 0 }, bounds);
    var snapshot = try capture(&config.sources, &.{&facts});
    defer snapshot.deinit();
    try expectViews(&snapshot, &config, &facts, bounds, 10);

    for (facts, [_]i64{ -2, -1, -1, -1, 0, 0 }) |fact, expected_key| {
        const routed = try partition.route(fact.event_time_ms, 10, 0, 3, null);
        try testing.expectEqual(expected_key, routed.partition_key);
    }

    var scheduler = try windows.Scheduler.init(rolling, 0);
    try testing.expect(!try scheduler.expired(9));
    try testing.expect(try scheduler.expired(10));
    try testing.expect(!try scheduler.expired(11));
    try testing.expectEqual(@as(i64, 20), scheduler.next_expiry_ms);
}

test "an empty time window and an empty snapshot have zero scalar and no rows" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const config = try fixtureCatalog(arena.allocator());
    const facts = [_]intake.Event{event("outside", 5, 12)};
    var populated = try capture(&config.sources, &.{&facts});
    defer populated.deinit();
    var empty = try capture(&config.sources, &.{});
    defer empty.deinit();
    const bounds: windows.Bounds = .{ .start_ms = 0, .end_ms = 5 };
    try expectViews(&populated, &config, &facts, bounds, 5);
    try expectViews(&empty, &config, &.{}, bounds, 5);

    try testing.expectError(error.InvalidBounds, analytics.scalar(allocator, &empty, &config.sources, definitions[0], .{
        .bounds = .{ .start_ms = 5, .end_ms = 5 },
        .required_sources = &source_ids,
    }, 5));
}

test "signed event times and unsigned sequence positions preserve their limits" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const config = try fixtureCatalog(arena.allocator());
    const lo = std.math.minInt(i64);
    const hi = std.math.maxInt(i64);
    const last_sequence = std.math.maxInt(u64);
    const facts = [_]intake.Event{
        event("minimum", lo, 1),
        event("near-minimum", lo + 1, 2),
        event("zero", try wire.parseSignedInteger("0"), 4),
        event("near-maximum", hi - 1, 8),
        event("maximum", hi, 16),
    };
    var snapshot = try capture(&config.sources, &.{&facts});
    defer snapshot.deinit();
    const rolling: windows.Rolling = .{ .width_ms = 2, .bucket_ms = 1 };
    try expectViews(&snapshot, &config, &facts, try rolling.bounds(lo + 2), 1);
    try expectViews(&snapshot, &config, &facts, try rolling.bounds(1), 1);
    try expectViews(&snapshot, &config, &facts, try rolling.bounds(hi), 1);
    try testing.expectError(error.Overflow, rolling.bounds(lo + 1));
    try testing.expectError(error.Overflow, rolling.nextExpiry(hi));
    try testing.expectEqual(lo, (try partition.route(lo, 1, 0, 3, null)).partition_key);
    try testing.expectEqual(hi, (try partition.route(hi, 1, 0, 3, null)).partition_key);

    for ([_]u64{ 0, @as(u64, hi), @as(u64, hi) + 1, last_sequence - 1, last_sequence }) |unsigned| {
        var buffer: [20]u8 = undefined;
        const digits = try std.fmt.bufPrint(&buffer, "{d}", .{unsigned});
        try testing.expectEqual(unsigned, try wire.parseDecimal(digits));
        if (std.math.cast(i64, unsigned)) |timestamp| {
            try testing.expectEqual(timestamp, try wire.parseSignedInteger(digits));
        } else {
            try testing.expectError(error.InvalidDecimal, wire.parseSignedInteger(digits));
        }
    }

    try manifest.validateCoverage(&.{
        .{ .event_time_start_ms = hi - 2, .event_time_end_ms = hi, .sequence_start = last_sequence - 1, .sequence_end_exclusive = last_sequence },
    }, last_sequence);
}

const partition_width = 10;
const partition_orders = [_][3]usize{
    .{ 0, 1, 2 }, .{ 0, 2, 1 }, .{ 1, 0, 2 }, .{ 1, 2, 0 }, .{ 2, 0, 1 }, .{ 2, 1, 0 },
};

fn mergeTrial(config: *const catalog.Catalog, random: std.Random) !void {
    var facts: [3 * partition_width]intake.Event = undefined;
    var ids: [facts.len][16]u8 = undefined;
    var routed: [3][partition_width]intake.Event = undefined;
    var used = [_]usize{ 0, 0, 0 };
    const shift = random.intRangeAtMost(i64, -20, 20) * partition_width;
    for (&facts, &ids, 0..) |*fact, *id, index| {
        // One event per tick keeps the reference in event-time order.
        const time = shift - partition_width + @as(i64, @intCast(index));
        fact.* = event(try std.fmt.bufPrint(id, "event-{d}", .{index}), time, random.intRangeAtMost(i64, -100, 100));
        fact.source_id = source_ids[random.uintLessThan(usize, source_ids.len)];
        if (random.uintLessThan(u8, 4) == 0) fact.metric = "unrelated";
        const route = try partition.route(time, partition_width, 3, 3, fact.source_id);
        const expected_index = index / partition_width;
        const first_key = @divExact(shift, partition_width) - 1;
        try testing.expectEqual(first_key + @as(i64, @intCast(expected_index)), route.partition_key);
        const routed_index: usize = @intCast(route.partition_key - first_key);
        routed[routed_index][used[routed_index]] = fact.*;
        used[routed_index] += 1;
    }

    const rolling: windows.Rolling = .{ .width_ms = random.intRangeAtMost(i64, 1, 35), .bucket_ms = partition_width };
    const bounds = try rolling.bounds(shift + random.intRangeAtMost(i64, -10, 21));
    var in_order = try capture(&config.sources, &.{&facts});
    defer in_order.deinit();
    try expectViews(&in_order, config, &facts, bounds, partition_width);

    var pinned: [3]analytics.Snapshot = undefined;
    var pinned_count: usize = 0;
    defer for (pinned[0..pinned_count]) |*snapshot| snapshot.deinit();
    for (&routed, used, &pinned) |*storage, count, *snapshot| {
        const segment = storage[0..count];
        std.mem.reverse(intake.Event, segment);
        snapshot.* = try capture(&config.sources, &.{segment});
        pinned_count += 1;
    }

    for (partition_orders) |order| {
        const segments = [3][]const intake.Event{
            pinned[order[0]].facts.items, pinned[order[1]].facts.items, pinned[order[2]].facts.items,
        };
        var first_pair = try capture(&config.sources, segments[0..2]);
        defer first_pair.deinit();
        var last_pair = try capture(&config.sources, segments[1..3]);
        defer last_pair.deinit();

        var left = try capture(&config.sources, &.{ first_pair.facts.items, segments[2] });
        defer left.deinit();
        var right = try capture(&config.sources, &.{ segments[0], last_pair.facts.items });
        defer right.deinit();
        try expectViews(&left, config, &facts, bounds, partition_width);
        try expectViews(&right, config, &facts, bounds, partition_width);
    }
}

test "immutable partitions aggregate identically across arrival order and grouping" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const config = try fixtureCatalog(arena.allocator());
    const seed: u64 = 0x1118_534b_5957_494e;
    var prng = std.Random.DefaultPrng.init(seed);
    for (0..320) |trial| {
        mergeTrial(&config, prng.random()) catch |err| {
            std.debug.print("Sky window merge seed=0x{x}, trial={d}: {s}\n", .{ seed, trial, @errorName(err) });
            return err;
        };
    }
}

test "Sky catalog and segment manifest refuse unregistered and duplicate entries" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var config = try fixtureCatalog(a);
    const source = try catalog.encodeSource(a, .{ .source_id = source_ids[0], .island_id = islands[1] });
    try testing.expectError(error.InvalidCatalog, catalog.addRecord(a, &config, "control/partition/unknown", source));
    try testing.expectError(error.InvalidCatalog, catalog.addRecord(a, &config, "control/source/unknown", source));
    try testing.expectError(error.SourceAlreadyBound, catalog.addRecord(a, &config, "control/source/east", source));
    const metric = try catalog.encodeMetric(a, definitions[0]);
    try testing.expectError(error.MetricAlreadyDefined, catalog.addRecord(a, &config, "control/metric/visits/1", metric));
    try testing.expectEqual(source_ids.len, config.sources.count);
    try testing.expectEqual(definitions.len, config.metrics.count);
    try testing.expectEqualStrings(islands[0], config.sources.islandFor(source_ids[0]).?);

    var unknown = event("unregistered", 0, 1);
    unknown.source_id = "unknown";
    try testing.expectError(error.InvalidEvent, capture(&config.sources, &.{&.{unknown}}));

    const first: manifest.Entry = .{ .event_time_start_ms = -10, .event_time_end_ms = 0, .sequence_start = 0, .sequence_end_exclusive = 1 };
    const second: manifest.Entry = .{ .event_time_start_ms = 0, .event_time_end_ms = 10, .sequence_start = 1, .sequence_end_exclusive = 2 };
    try manifest.validateCoverage(&.{ second, first }, 2);
    try testing.expectError(error.CoverageGap, manifest.validateCoverage(&.{first}, 2));
    try testing.expectError(error.Overlap, manifest.validateCoverage(&.{ first, second, first }, 2));
}
