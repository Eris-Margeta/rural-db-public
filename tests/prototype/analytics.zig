const std = @import("std");
const rural = @import("rural");
const intake = rural.intake;
const analytics = rural.analytics;
const metrics = rural.analytics_metrics;
const windows = rural.analytics_windows;

test "analytics exact sums groups buckets coverage and immutable snapshots" {
    var sources: intake.Sources.Registry = .{};
    try sources.add(.{ .source_id = "a", .island_id = "north" });
    try sources.add(.{ .source_id = "b", .island_id = "south" });
    var facts = intake.Intake.init(std.testing.allocator, &sources);
    defer facts.deinit();
    _ = try facts.accept(.{ .source_id = "a", .event_id = "one", .metric = "revenue", .units = 100, .event_time_ms = 10 });
    _ = try facts.accept(.{ .source_id = "a", .event_id = "refund", .metric = "revenue", .units = -25, .event_time_ms = 20, .kind = .reversal });
    _ = try facts.accept(.{ .source_id = "b", .event_id = "two", .metric = "revenue", .units = 50, .event_time_ms = 110 });
    const def: metrics.Definition = .{ .id = "revenue", .version = 1, .source_metric = "revenue", .aggregation = .sum, .unit = .{ .asset = "TEST", .scale = 2 } };
    const filter: analytics.Filter = .{ .bounds = .{ .start_ms = 0, .end_ms = 100 }, .required_sources = &.{ "a", "b" } };
    var snap = try analytics.Snapshot.capture(std.testing.allocator, &facts);
    defer snap.deinit();
    var scalar = try analytics.scalar(std.testing.allocator, &snap, &sources, def, filter, 100);
    defer scalar.deinit();
    try std.testing.expectEqual(@as(i64, 75), scalar.rows.items[0].value);
    try std.testing.expectError(error.IncompleteCoverage, scalar.requireComplete());
    var grouped = try analytics.groupByIsland(std.testing.allocator, &snap, &sources, def, filter, 100);
    defer grouped.deinit();
    try std.testing.expectEqual(@as(usize, 1), grouped.rows.items.len);
    var buckets = try analytics.bucket(std.testing.allocator, &snap, &sources, def, filter, 50, 100);
    defer buckets.deinit();
    try std.testing.expectEqual(@as(usize, 1), buckets.rows.items.len);
    _ = try facts.accept(.{ .source_id = "b", .event_id = "late", .metric = "revenue", .units = 10, .event_time_ms = 30 });
    try std.testing.expectEqual(@as(i64, 75), scalar.rows.items[0].value);
}

test "rolling scheduler expires without writes and uses half-open bounds" {
    var scheduler = try windows.Scheduler.init(.{ .width_ms = 1000, .bucket_ms = 100 }, 1000);
    try std.testing.expect(!(try scheduler.expired(1099)));
    try std.testing.expect(try scheduler.expired(1100));
    try std.testing.expectEqual(@as(i64, 100), (try scheduler.rolling.bounds(1100)).start_ms);
}

test "metric definitions reject an implicit sum unit" {
    var definitions: metrics.Registry = .{};
    try std.testing.expectError(error.InvalidMetric, definitions.add(.{ .id = "ambiguous", .version = 1, .source_metric = "revenue", .aggregation = .sum }));
}
const count_definition: metrics.Definition = .{ .id = "visits", .version = 1, .source_metric = "visits", .aggregation = .count };
test "coverage requires nonempty unique bounded population matching metric island and time" {
    var sources: intake.Sources.Registry = .{};
    try sources.add(.{ .source_id = "a", .island_id = "north" });
    try sources.add(.{ .source_id = "b", .island_id = "south" });
    var snap: analytics.Snapshot = .{ .facts = .init(std.testing.allocator), .position = 3 };
    defer snap.deinit();
    try snap.facts.appendSlice(&.{
        .{ .source_id = "a", .event_id = "1", .metric = "other", .units = 1, .event_time_ms = 1 },
        .{ .source_id = "b", .event_id = "2", .metric = "visits", .units = 1, .event_time_ms = 1 },
    });
    var filter: analytics.Filter = .{ .bounds = .{ .start_ms = 0, .end_ms = 10 }, .required_sources = &.{} };
    var empty = try analytics.scalar(std.testing.allocator, &snap, &sources, count_definition, filter, 10);
    defer empty.deinit();
    try std.testing.expect(!empty.coverage.complete());
    filter.required_sources = &.{ "a", "b" };
    filter.island_id = "north";
    var mismatch = try analytics.scalar(std.testing.allocator, &snap, &sources, count_definition, filter, 10);
    defer mismatch.deinit();
    try std.testing.expectEqual(0, mismatch.coverage.covered_sources);
    filter.required_sources = &.{ "a", "a" };
    try std.testing.expectError(error.InvalidSources, analytics.scalar(std.testing.allocator, &snap, &sources, count_definition, filter, 10));
    filter.required_sources = &([_][]const u8{"a"} ** 65);
    try std.testing.expectError(error.SourceLimit, analytics.scalar(std.testing.allocator, &snap, &sources, count_definition, filter, 10));
    filter.required_sources = &.{"b"};
    filter.island_id = "south";
    var complete = try analytics.scalar(std.testing.allocator, &snap, &sources, count_definition, filter, 10);
    defer complete.deinit();
    try complete.requireComplete();
}
fn manyBuckets(a: std.mem.Allocator) !void {
    var sources: intake.Sources.Registry = .{};
    try sources.add(.{ .source_id = "a", .island_id = "north" });
    var snap: analytics.Snapshot = .{ .facts = .init(a), .position = 201 };
    defer snap.deinit();
    for (0..201) |i| try snap.facts.append(.{ .source_id = "a", .event_id = "event", .metric = "visits", .units = 1, .event_time_ms = @intCast(i) });
    const filter: analytics.Filter = .{ .bounds = .{ .start_ms = 0, .end_ms = 202 }, .required_sources = &.{"a"} };
    if (analytics.bucket(a, &snap, &sources, count_definition, filter, 1, 202)) |value| {
        var result = value;
        result.deinit();
        return error.ExpectedResultLimit;
    } else |err| if (err != error.ResultLimit) return err;
}
test "201 buckets reject once and release every owned key" {
    try manyBuckets(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, manyBuckets, .{});
}

fn overflowBuckets(a: std.mem.Allocator) !void {
    var sources: intake.Sources.Registry = .{};
    try sources.add(.{ .source_id = "a", .island_id = "north" });
    var snap: analytics.Snapshot = .{ .facts = .init(a), .position = 2 };
    defer snap.deinit();
    try snap.facts.appendSlice(&.{
        .{ .source_id = "a", .event_id = "1", .metric = "visits", .units = std.math.maxInt(i64), .event_time_ms = 1 },
        .{ .source_id = "a", .event_id = "2", .metric = "visits", .units = 1, .event_time_ms = 1 },
    });
    var definition = count_definition;
    definition.aggregation = .sum;
    definition.unit = .{ .asset = "TEST", .scale = 0 };
    const filter: analytics.Filter = .{ .bounds = .{ .start_ms = 0, .end_ms = 10 }, .required_sources = &.{"a"} };
    if (analytics.bucket(a, &snap, &sources, definition, filter, 1, 10)) |value| {
        var result = value;
        result.deinit();
        return error.ExpectedOverflow;
    } else |err| if (err != error.Overflow) return err;
}
test "bucket sum overflow and allocation failure release untransferred duplicate key" {
    try overflowBuckets(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, overflowBuckets, .{});
}
test "bucket start outside signed timestamp range returns overflow" {
    var sources: intake.Sources.Registry = .{};
    try sources.add(.{ .source_id = "a", .island_id = "north" });
    var snap: analytics.Snapshot = .{ .facts = .init(std.testing.allocator), .position = 1 };
    defer snap.deinit();
    try snap.facts.append(.{ .source_id = "a", .event_id = "1", .metric = "visits", .units = 1, .event_time_ms = std.math.minInt(i64) });
    const filter: analytics.Filter = .{ .bounds = .{ .start_ms = std.math.minInt(i64), .end_ms = std.math.minInt(i64) + 2 }, .required_sources = &.{"a"} };
    try std.testing.expectError(error.Overflow, analytics.bucket(std.testing.allocator, &snap, &sources, count_definition, filter, 3, filter.bounds.end_ms));
}
