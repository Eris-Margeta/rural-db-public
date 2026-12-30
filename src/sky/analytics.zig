//! Exact bounded analytical views over a caller-retained intake snapshot.

const std = @import("std");
const intake = @import("intake.zig");
const metrics = @import("metrics.zig");
const windows = @import("windows.zig");

pub const max_rows = 200;
pub const max_sources = 64;

pub const Coverage = struct {
    expected_sources: u16,
    covered_sources: u16,
    processed_position: u64,

    pub fn complete(self: Coverage) bool {
        return self.expected_sources != 0 and self.expected_sources == self.covered_sources;
    }
};

pub const Filter = struct {
    island_id: ?[]const u8 = null,
    bounds: windows.Bounds,
    /// Each named source is required for a complete answer. An empty list has
    /// no implied universal population and is therefore incomplete.
    required_sources: []const []const u8,
};

pub const Row = struct { key: []const u8, value: i64 };
pub const Result = struct {
    rows: std.array_list.Managed(Row),
    definition: metrics.Definition,
    bounds: windows.Bounds,
    as_of_ms: i64,
    coverage: Coverage,
    snapshot_position: u64,
    owns_row_keys: bool = false,

    pub fn deinit(self: *Result) void {
        if (self.owns_row_keys) for (self.rows.items) |row| self.rows.allocator.free(@constCast(row.key));
        self.rows.deinit();
    }
    pub fn requireComplete(self: Result) !void {
        if (!self.coverage.complete()) return error.IncompleteCoverage;
    }
};

pub const Snapshot = struct {
    facts: std.array_list.Managed(intake.Event),
    position: u64,

    /// Copy event envelopes before leaving the owner, so a later correction or
    /// delete cannot change a pinned analysis. Event identifiers/metrics remain
    /// borrowed immutable input bytes owned by the intake profile.
    pub fn capture(allocator: std.mem.Allocator, source: *const intake.Intake) !Snapshot {
        var facts = std.array_list.Managed(intake.Event).init(allocator);
        errdefer facts.deinit();
        try facts.appendSlice(source.facts.items);
        return .{ .facts = facts, .position = source.positions().query_visible };
    }
    pub fn deinit(self: *Snapshot) void {
        self.facts.deinit();
    }
};

pub fn scalar(allocator: std.mem.Allocator, snapshot: *const Snapshot, registry: *const intake.Sources.Registry, definition: metrics.Definition, filter: Filter, as_of_ms: i64) !Result {
    var result = try initResult(allocator, snapshot, definition, filter, as_of_ms);
    errdefer result.deinit();
    var value: i64 = 0;
    for (snapshot.facts.items) |fact| {
        if (matches(registry, definition, filter, fact)) {
            value = try add(value, contribution(definition, fact));
        }
    }
    try result.rows.append(.{ .key = definition.id, .value = value });
    result.coverage = coverage(snapshot, registry, definition, filter);
    return result;
}

pub fn groupByIsland(allocator: std.mem.Allocator, snapshot: *const Snapshot, registry: *const intake.Sources.Registry, definition: metrics.Definition, filter: Filter, as_of_ms: i64) !Result {
    var result = try initResult(allocator, snapshot, definition, filter, as_of_ms);
    errdefer result.deinit();
    for (snapshot.facts.items) |fact| {
        if (!matches(registry, definition, filter, fact)) continue;
        const island = registry.islandFor(fact.source_id) orelse continue;
        try addRow(&result.rows, island, contribution(definition, fact));
    }
    result.coverage = coverage(snapshot, registry, definition, filter);
    return result;
}

pub fn bucket(allocator: std.mem.Allocator, snapshot: *const Snapshot, registry: *const intake.Sources.Registry, definition: metrics.Definition, filter: Filter, bucket_ms: i64, as_of_ms: i64) !Result {
    if (bucket_ms <= 0) return error.InvalidBucket;
    var result = try initResult(allocator, snapshot, definition, filter, as_of_ms);
    errdefer result.deinit();
    result.owns_row_keys = true;
    for (snapshot.facts.items) |fact| {
        if (!matches(registry, definition, filter, fact)) continue;
        const start = std.math.mul(i64, @divFloor(fact.event_time_ms, bucket_ms), bucket_ms) catch return error.Overflow;
        var buffer: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&buffer, "{d}", .{start});
        // Result rows need owned keys because the formatting buffer is transient.
        const owned = try allocator.dupe(u8, key);
        errdefer allocator.free(owned);
        try addRowOwned(&result.rows, owned, contribution(definition, fact), allocator);
    }
    result.coverage = coverage(snapshot, registry, definition, filter);
    return result;
}

fn initResult(allocator: std.mem.Allocator, snapshot: *const Snapshot, definition: metrics.Definition, filter: Filter, as_of_ms: i64) !Result {
    if (filter.bounds.start_ms >= filter.bounds.end_ms) return error.InvalidBounds;
    if (filter.required_sources.len > max_sources) return error.SourceLimit;
    for (filter.required_sources, 0..) |source, i| {
        for (filter.required_sources[0..i]) |prior| if (std.mem.eql(u8, source, prior)) return error.InvalidSources;
    }
    return .{ .rows = .init(allocator), .definition = definition, .bounds = filter.bounds, .as_of_ms = as_of_ms, .coverage = .{ .expected_sources = 0, .covered_sources = 0, .processed_position = snapshot.position }, .snapshot_position = snapshot.position };
}

fn matches(registry: *const intake.Sources.Registry, definition: metrics.Definition, filter: Filter, fact: intake.Event) bool {
    if (!std.mem.eql(u8, fact.metric, definition.source_metric)) return false;
    if (fact.event_time_ms < filter.bounds.start_ms or fact.event_time_ms >= filter.bounds.end_ms) return false;
    if (filter.island_id) |island| if (!std.mem.eql(u8, registry.islandFor(fact.source_id) orelse return false, island)) return false;
    return true;
}

fn contribution(definition: metrics.Definition, fact: intake.Event) i64 {
    return switch (definition.aggregation) {
        .count => 1,
        .sum => fact.units,
    };
}
fn add(a: i64, b: i64) !i64 {
    return std.math.add(i64, a, b) catch error.Overflow;
}

fn addRow(rows: *std.array_list.Managed(Row), key: []const u8, value: i64) !void {
    for (rows.items) |*row| if (std.mem.eql(u8, row.key, key)) {
        row.value = try add(row.value, value);
        return;
    };
    if (rows.items.len == max_rows) return error.ResultLimit;
    try rows.append(.{ .key = key, .value = value });
}

/// Success consumes key (stores or frees it); on error caller still owns it.
fn addRowOwned(rows: *std.array_list.Managed(Row), key: []u8, value: i64, allocator: std.mem.Allocator) !void {
    for (rows.items) |*row| if (std.mem.eql(u8, row.key, key)) {
        row.value = try add(row.value, value);
        allocator.free(key);
        return;
    };
    if (rows.items.len == max_rows) return error.ResultLimit;
    try rows.append(.{ .key = key, .value = value });
}

fn coverage(snapshot: *const Snapshot, registry: *const intake.Sources.Registry, definition: metrics.Definition, filter: Filter) Coverage {
    var covered: u16 = 0;
    for (filter.required_sources) |source| {
        for (snapshot.facts.items) |fact| if (std.mem.eql(u8, fact.source_id, source) and matches(registry, definition, filter, fact)) {
            covered += 1;
            break;
        };
    }
    return .{ .expected_sources = @intCast(filter.required_sources.len), .covered_sources = covered, .processed_position = snapshot.position };
}
