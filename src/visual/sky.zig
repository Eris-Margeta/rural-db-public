//! Renderer-neutral Sky band.  It reports source positions and coverage as
//! observed; a missing source is never rendered as a zero-valued metric.
const intake = @import("../sky/intake.zig");

pub const Model = struct {
    accepted_position: u64,
    query_visible_position: u64,
    projection_position: u64,
    covered_sources: u16,
    expected_sources: u16,
    rate_per_second: ?f64 = null,
    backlog: ?u64 = null,
    stale: bool = false,

    pub fn complete(self: Model) bool {
        return self.expected_sources != 0 and self.covered_sources == self.expected_sources;
    }
    pub fn positionsMatch(self: Model) bool {
        return self.accepted_position == self.query_visible_position and self.query_visible_position == self.projection_position;
    }
};

pub fn fromPositions(positions: intake.Positions, covered_sources: u16, expected_sources: u16) Model {
    return .{ .accepted_position = positions.accepted, .query_visible_position = positions.query_visible, .projection_position = positions.projection, .covered_sources = covered_sources, .expected_sources = expected_sources };
}

const std = @import("std");
const client = @import("../client/sky.zig");
const metrics = @import("../sky/metrics.zig");
pub const refresh_ns: i96 = 30 * std.time.ns_per_s;
pub const Job = enum { none, catalog, analytics };
/// Pure UI lifecycle. Workers copy queries; completed snapshots transfer here.
pub const Panel = struct {
    visible: bool = false,
    generation: u64 = 0,
    requested: Job = .none,
    catalog: ?client.CatalogSnapshot = null,
    snapshot: ?client.Snapshot = null,
    metric: usize = 0,
    island: usize = 0,
    focus: usize = 0,
    day: bool = false,
    dirty: bool = false,
    islands: [64][]const u8 = undefined,
    island_count: usize = 0,
    last_success: ?i96 = null,
    historical: bool = true,
    message: [:0]const u8 = "Open Sky to load configuration.",

    pub fn deinit(self: *Panel) void {
        if (self.catalog) |*c| c.deinit();
        if (self.snapshot) |*s| s.deinit();
    }
    pub fn open(self: *Panel) void {
        self.visible = true;
        self.refresh();
    }
    pub fn close(self: *Panel) void {
        self.visible = false;
        self.generation +%= 1;
        self.requested = .none;
    }
    pub fn refresh(self: *Panel) void {
        self.generation +%= 1;
        self.requested = .catalog;
        self.dirty = false;
        self.historical = true;
        self.message = "Refreshing configuration and captured analytics...";
    }
    pub fn apply(self: *Panel) void {
        self.generation +%= 1;
        self.requested = .analytics;
        self.dirty = false;
        self.historical = true;
        self.message = "Applying selected metric, island and window...";
    }
    pub fn accepts(self: *const Panel, generation: u64) bool {
        return self.visible and self.generation == generation;
    }
    pub fn cycle(self: *Panel, direction: i32) void {
        const count = if (self.focus == 0) (if (self.catalog) |c| c.config.metrics.count else 0) else self.island_count;
        if (self.focus == 2) self.day = !self.day else if (count > 0) {
            const selected = if (self.focus == 0) &self.metric else &self.island;
            selected.* = if (direction < 0) (selected.* + count - 1) % count else (selected.* + 1) % count;
        }
        // Selection changes invalidate in-flight completion, but need Enter.
        self.generation +%= 1;
        self.requested = .none;
        self.dirty = true;
        self.historical = true;
        self.message = "Selection changed; Enter applies. Captured result remains historical.";
    }
    pub fn tick(self: *Panel, now: i96) void {
        if (self.last_success) |then| {
            if (now - then >= refresh_ns) self.historical = true;
        }
    }
    pub fn acceptCatalog(self: *Panel, value: client.CatalogSnapshot) void {
        var metric_index: usize = 0;
        var desired_island: ?[]const u8 = null;
        if (self.island < self.island_count) desired_island = self.islands[self.island];
        if (self.catalog) |old| if (self.metric < old.config.metrics.count) {
            const selected = old.config.metrics.entries[self.metric];
            for (value.config.metrics.entries[0..value.config.metrics.count], 0..) |entry, i| {
                if (entry.version == selected.version and std.mem.eql(u8, entry.id, selected.id)) {
                    metric_index = i;
                    break;
                }
            }
        };
        self.island_count = 0;
        self.island = 0;
        for (value.config.sources.entries[0..value.config.sources.count]) |binding| {
            var duplicate = false;
            for (self.islands[0..self.island_count]) |island| if (std.mem.eql(u8, island, binding.island_id)) {
                duplicate = true;
                break;
            };
            if (duplicate) continue;
            self.islands[self.island_count] = binding.island_id;
            if (desired_island) |island| if (std.mem.eql(u8, island, binding.island_id)) {
                self.island = self.island_count;
            };
            self.island_count += 1;
        }
        if (self.catalog) |*old| old.deinit();
        self.catalog = value;
        self.metric = metric_index;
        self.requested = if (value.config.metrics.count > 0 and self.island_count > 0) .analytics else .none;
        if (self.requested == .none) self.message = "No configured metrics/islands. Use CLI register_source and define_metric.";
    }
    pub fn query(self: *const Panel, a: std.mem.Allocator, now_ms: i64) !client.Query {
        const catalog = self.catalog orelse return error.NoConfiguration;
        if (self.metric >= catalog.config.metrics.count or self.island >= self.island_count) return error.NoConfiguration;
        const definition = catalog.config.metrics.entries[self.metric];
        const island = self.islands[self.island];
        const duration: i64 = if (self.day) 24 * 60 * 60 * 1000 else 60 * 60 * 1000;
        const start = try std.math.sub(i64, now_ms, duration);
        var count: usize = 0;
        for (catalog.config.sources.entries[0..catalog.config.sources.count]) |binding| {
            if (std.mem.eql(u8, island, binding.island_id)) count += 1;
        }
        const sources = try a.alloc([]const u8, count);
        var index: usize = 0;
        for (catalog.config.sources.entries[0..catalog.config.sources.count]) |binding| {
            if (std.mem.eql(u8, island, binding.island_id)) {
                sources[index] = binding.source_id;
                index += 1;
            }
        }
        return .{ .metric_id = definition.id, .metric_version = definition.version, .island_id = island, .required_sources = sources, .as_of_ms = now_ms, .start_ms = start, .end_ms = now_ms };
    }

    pub fn acceptSnapshot(self: *Panel, value: client.Snapshot, now: i96) !void {
        const catalog = self.catalog orelse return error.NoConfiguration;
        if (self.metric >= catalog.config.metrics.count) return error.NoConfiguration;
        const selected = catalog.config.metrics.entries[self.metric];
        if (self.island >= self.island_count or !std.mem.eql(u8, value.query.island_id, self.islands[self.island]) or !std.mem.eql(u8, value.query.metric_id, selected.id) or value.query.metric_version != selected.version) return error.SelectionMismatch;
        const actual = value.summary.definition;
        if (!std.mem.eql(u8, selected.id, actual.id) or selected.version != actual.version or !std.mem.eql(u8, selected.source_metric, actual.source_metric) or selected.aggregation != actual.aggregation) return error.DefinitionMismatch;
        if (selected.unit) |u| {
            if (actual.unit == null or !metrics.Unit.eql(u, actual.unit.?)) return error.DefinitionMismatch;
        } else if (actual.unit != null) return error.DefinitionMismatch;
        if (self.snapshot) |*old| old.deinit();
        self.snapshot = value;
        self.last_success = now;
        self.historical = false;
        self.message = "Captured result; external completeness unknown.";
    }
};
pub fn pinStore(expected: *?[16]u8, actual: [16]u8) !void {
    if (expected.*) |store| {
        if (!std.mem.eql(u8, &store, &actual)) return error.StoreIdentityMismatch;
    } else expected.* = actual;
}

/// Human-readable escaped preview only; stored/query identities stay untouched.
pub fn label(output: []u8, raw: []const u8, maximum: usize) ![:0]const u8 {
    var escaped: [1024]u8 = undefined;
    const quoted = try @import("relations.zig").display(&escaped, raw);
    if (quoted.len <= maximum) return std.fmt.bufPrintZ(output, "{s}", .{quoted});
    return std.fmt.bufPrintZ(output, "{s}... [truncated]", .{@import("relations.zig").preview(quoted, maximum)});
}
