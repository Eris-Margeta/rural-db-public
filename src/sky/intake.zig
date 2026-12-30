//! Synchronous, bounded fixture intake.  The service owns durable commit wiring;
//! this module owns validation and the facts which must be committed together.

const std = @import("std");
const sources = @import("sources.zig");
pub const Sources = sources;

pub const max_facts = 20_000;
pub const Kind = enum { raw, interval_report, reversal };
pub const Positions = struct { accepted: u64, query_visible: u64, projection: u64 };
pub const Event = struct {
    source_id: []const u8,
    event_id: []const u8,
    metric: []const u8,
    units: i64,
    event_time_ms: i64,
    kind: Kind = .raw,
    /// A correction names the earlier report and replaces its value.
    replaces_event_id: ?[]const u8 = null,
};
pub const Outcome = union(enum) { accepted: Positions, duplicate: Positions };

pub const Intake = struct {
    registry: *const sources.Registry,
    facts: std.array_list.Managed(Event),
    fences: std.array_list.Managed(Event),
    position: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, registry: *const sources.Registry) Intake {
        return .{ .registry = registry, .facts = .init(allocator), .fences = .init(allocator) };
    }
    pub fn deinit(self: *Intake) void {
        self.facts.deinit();
        self.fences.deinit();
    }

    pub fn accept(self: *Intake, event: Event) !Outcome {
        try validate(self.registry, event);
        if (self.findFence(event.source_id, event.event_id)) |old| {
            if (sameLogical(old, event)) return .{ .duplicate = self.positions() };
            return error.IdempotencyConflict;
        }
        if (self.facts.items.len == max_facts) return error.LimitExceeded;
        if (event.replaces_event_id) |old_id| {
            const old = self.findFact(event.source_id, old_id) orelse return error.ReportNotFound;
            if (old.kind != .interval_report or event.kind != .interval_report) return error.InvalidCorrection;
            self.removeFact(event.source_id, old_id);
        }
        try self.facts.append(event);
        try self.fences.append(event);
        self.position += 1;
        return .{ .accepted = self.positions() };
    }

    /// Removing an active fact retains its source/event replay fence.
    pub fn delete(self: *Intake, source_id: []const u8, event_id: []const u8) !Positions {
        _ = self.findFence(source_id, event_id) orelse return error.NotFound;
        self.removeFact(source_id, event_id);
        self.position += 1;
        return self.positions();
    }

    pub fn total(self: *const Intake, metric: []const u8, island_id: []const u8) i64 {
        var sum: i64 = 0;
        for (self.facts.items) |fact| {
            if (std.mem.eql(u8, fact.metric, metric) and std.mem.eql(u8, self.registry.islandFor(fact.source_id).?, island_id)) sum += fact.units;
        }
        return sum;
    }
    pub fn positions(self: *const Intake) Positions {
        return .{ .accepted = self.position, .query_visible = self.position, .projection = self.position };
    }

    fn findFence(self: *const Intake, source_id: []const u8, event_id: []const u8) ?Event {
        for (self.fences.items) |item| if (sameKey(item, source_id, event_id)) return item;
        return null;
    }
    fn findFact(self: *const Intake, source_id: []const u8, event_id: []const u8) ?Event {
        for (self.facts.items) |item| if (sameKey(item, source_id, event_id)) return item;
        return null;
    }
    fn removeFact(self: *Intake, source_id: []const u8, event_id: []const u8) void {
        for (self.facts.items, 0..) |item, index| if (sameKey(item, source_id, event_id)) {
            _ = self.facts.orderedRemove(index);
            return;
        };
    }
};

fn validate(registry: *const sources.Registry, event: Event) !void {
    if (registry.islandFor(event.source_id) == null or !sources.validId(event.event_id) or event.metric.len == 0) return error.InvalidEvent;
    if (event.replaces_event_id) |id| if (!sources.validId(id)) return error.InvalidEvent;
}
fn sameKey(event: Event, source_id: []const u8, event_id: []const u8) bool {
    return std.mem.eql(u8, event.source_id, source_id) and std.mem.eql(u8, event.event_id, event_id);
}
fn sameLogical(a: Event, b: Event) bool {
    return std.mem.eql(u8, a.metric, b.metric) and a.units == b.units and a.event_time_ms == b.event_time_ms and a.kind == b.kind and sameOptional(a.replaces_event_id, b.replaces_event_id);
}
fn sameOptional(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

test "correction replaces, delete fences, and positions remain honest" {
    var registry: sources.Registry = .{};
    try registry.add(.{ .source_id = "fixture", .island_id = "island-a" });
    var intake = Intake.init(std.testing.allocator, &registry);
    defer intake.deinit();
    _ = try intake.accept(.{ .source_id = "fixture", .event_id = "report-100", .metric = "revenue", .units = 100, .event_time_ms = 1, .kind = .interval_report });
    _ = try intake.accept(.{ .source_id = "fixture", .event_id = "report-103", .metric = "revenue", .units = 103, .event_time_ms = 2, .kind = .interval_report, .replaces_event_id = "report-100" });
    try std.testing.expectEqual(@as(i64, 103), intake.total("revenue", "island-a"));
    _ = try intake.delete("fixture", "report-103");
    try std.testing.expectEqual(@as(i64, 0), intake.total("revenue", "island-a"));
    try std.testing.expect((try intake.accept(.{ .source_id = "fixture", .event_id = "report-103", .metric = "revenue", .units = 103, .event_time_ms = 2, .kind = .interval_report, .replaces_event_id = "report-100" })) == .duplicate);
    const p = intake.positions();
    try std.testing.expectEqual(p.accepted, p.query_visible);
    try std.testing.expectEqual(p.query_visible, p.projection);
}
