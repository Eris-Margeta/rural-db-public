//! Owned, captured Sky configuration and exact analytics responses.
const std = @import("std");
const client = @import("client.zig");
const Session = @import("session.zig").Session;
const view = @import("view.zig");
const wire = @import("../product/wire.zig");
const catalog = @import("../sky/catalog.zig");
const events = @import("../sky/events.zig");
const A = std.mem.Allocator;
const Value = std.json.Value;
const Stamp = @import("../product/contracts.zig").ViewStamp;
pub const Query = events.Query;
pub const CatalogSnapshot = struct {
    arena: std.heap.ArenaAllocator,
    stamp: Stamp,
    control_head: u64,
    config: catalog.Catalog,
    pub fn deinit(self: *CatalogSnapshot) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    stamp: Stamp,
    query: Query,
    summary: events.Summary,
    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
fn obj(v: Value, count: usize) !std.json.ObjectMap {
    if (v != .object or v.object.count() != count) return error.InvalidSky;
    return v.object;
}
fn field(o: std.json.ObjectMap, key: []const u8) !Value {
    return o.get(key) orelse error.InvalidSky;
}
fn text(o: std.json.ObjectMap, key: []const u8) ![]const u8 {
    const v = try field(o, key);
    return if (v == .string) v.string else error.InvalidSky;
}
fn number(o: std.json.ObjectMap, key: []const u8) !u64 {
    return wire.parseDecimal(try text(o, key));
}
fn signed(o: std.json.ObjectMap, key: []const u8) !i64 {
    return wire.parseSignedInteger(try text(o, key));
}
fn same(x: []const u8, y: []const u8) bool {
    return std.mem.eql(u8, x, y);
}
fn sizeCheck(a: A, response: *const client.Response) !void {
    const bytes = try std.json.Stringify.valueAlloc(a, response.parsed.value, .{});
    defer a.free(bytes);
    if (bytes.len > 64 * 1024) return error.SkyTooLarge;
}
fn definition(a: A, value: Value, formatted: bool) !catalog.metrics.Definition {
    const o = try obj(value, if (formatted) 6 else 5);
    if (formatted and !same(try text(o, "format"), "1")) return error.InvalidSky;
    const unit = try field(o, "unit");
    const d: catalog.metrics.Definition = .{
        .id = try a.dupe(u8, try text(o, "id")),
        .version = std.math.cast(u32, try number(o, "version")) orelse return error.InvalidSky,
        .source_metric = try a.dupe(u8, try text(o, "source_metric")),
        .aggregation = std.meta.stringToEnum(catalog.metrics.Aggregation, try text(o, "aggregation")) orelse return error.InvalidSky,
        .unit = if (unit == .null) null else blk: {
            const u = try obj(unit, 2);
            break :blk .{ .asset = try a.dupe(u8, try text(u, "asset")), .scale = std.math.cast(u8, try number(u, "scale")) orelse return error.InvalidSky };
        },
    };
    try catalog.validateMetric(d);
    return d;
}
pub fn validateQuery(q: Query) !void {
    if (!catalog.sources.validId(q.metric_id) or q.metric_version == 0 or !catalog.sources.validId(q.island_id) or q.start_ms >= q.end_ms or q.required_sources.len > 64) return error.InvalidSkyQuery;
    for (q.required_sources, 0..) |source, i| {
        if (!catalog.sources.validId(source)) return error.InvalidSkyQuery;
        for (q.required_sources[0..i]) |prior| if (same(prior, source)) return error.InvalidSkyQuery;
    }
}
fn copyQuery(a: A, q: Query) !Query {
    var result = q;
    result.metric_id = try a.dupe(u8, q.metric_id);
    result.island_id = try a.dupe(u8, q.island_id);
    const sources = try a.alloc([]const u8, q.required_sources.len);
    for (q.required_sources, sources) |source, *dest| dest.* = try a.dupe(u8, source);
    result.required_sources = sources;
    return result;
}
pub fn decodeAnalytics(a: A, response: *const client.Response, store: [16]u8, q: Query) !Snapshot {
    try validateQuery(q);
    try sizeCheck(a, response);
    const stamp = try view.decodeStamp(response, store, 1);
    const o = try obj(try field(response.parsed.value.object, "result"), 11);
    if (!same(try text(o, "island_id"), q.island_id) or try signed(o, "as_of_ms") != q.as_of_ms or try signed(o, "start_ms") != q.start_ms or try signed(o, "end_ms") != q.end_ms) return error.SkyIdentityMismatch;
    const main = try number(o, "main_snapshot");
    const control = try number(o, "control_snapshot");
    const observed = try number(o, "observed_sequence");
    const processed = try number(o, "processed_position");
    if (main > observed or control > observed or main != stamp.snapshot or observed != stamp.coverage_position or processed != observed or control > stamp.authority_epoch or stamp.metric_version != q.metric_version) return error.SkyIdentityMismatch;
    const coverage = try obj(try field(o, "coverage"), 3);
    const expected = try number(coverage, "expected_sources");
    const covered = try number(coverage, "covered_sources");
    if (expected != q.required_sources.len or covered > expected or !same(try text(coverage, "external_completeness"), "unknown")) return error.InvalidSky;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const d = try definition(owned, try field(o, "metric"), false);
    if (!same(d.id, q.metric_id) or d.version != q.metric_version) return error.SkyIdentityMismatch;
    const owned_query = try copyQuery(owned, q);
    return .{ .arena = arena, .stamp = stamp, .query = owned_query, .summary = .{ .value = try signed(o, "value"), .definition = d, .main_head = main, .control_head = control, .observed_sequence = observed, .processed_position = processed, .coverage = .{ .expected_sources = @intCast(expected), .covered_sources = @intCast(covered), .processed_position = processed } } };
}
const Collector = struct {
    arena: std.heap.ArenaAllocator,
    store: [16]u8,
    config: catalog.Catalog = .{},
    stamp: ?Stamp = null,
    total: ?u64 = null,
    offset: u64 = 0,
    pages: usize = 0,
    finished: bool = false,
    fn add(self: *Collector, a: A, response: *const client.Response) !void {
        if (self.finished or self.pages == 16) return error.InvalidSkyPagination;
        try sizeCheck(a, response);
        const stamp = try view.decodeStamp(response, self.store, 2);
        const o = try obj(try field(response.parsed.value.object, "result"), 5);
        const head = try number(o, "control_snapshot");
        const total = try number(o, "total");
        if (head > stamp.coverage_position or head != stamp.snapshot or stamp.metric_version != 0 or head > stamp.authority_epoch or total > 128 or self.offset > total) return error.InvalidSkyPagination;
        if (self.stamp) |prior| if (prior.snapshot != head or self.total.? != total) return error.SkyIdentityMismatch;
        const sources = try field(o, "sources");
        const metrics = try field(o, "metrics");
        if (sources != .array or metrics != .array) return error.InvalidSky;
        const count = sources.array.items.len + metrics.array.items.len;
        if (count != @min(@as(u64, 8), total - self.offset) or (self.config.metrics.count > 0 and sources.array.items.len > 0)) return error.InvalidSkyPagination;
        const end = self.offset + count;
        const next = try field(o, "next_offset");
        if (end == total) {
            if (next != .null) return error.InvalidSkyPagination;
        } else {
            if (next != .string or try wire.parseDecimal(next.string) != end or count == 0) return error.InvalidSkyPagination;
        }
        const owned = self.arena.allocator();
        for (sources.array.items) |source| {
            const s = try obj(source, 3);
            if (!same(try text(s, "format"), "1")) return error.InvalidSky;
            const binding: catalog.sources.Binding = .{ .source_id = try text(s, "source_id"), .island_id = try text(s, "island_id") };
            try catalog.validateSource(binding);
            try self.config.sources.add(.{ .source_id = try owned.dupe(u8, binding.source_id), .island_id = try owned.dupe(u8, binding.island_id) });
        }
        for (metrics.array.items) |metric| try self.config.metrics.add(try definition(owned, metric, true));
        self.config.profile_version = if (total == 0) 1 else 2;
        self.stamp = stamp;
        self.total = total;
        self.offset = end;
        self.pages += 1;
        self.finished = end == total;
    }
    fn take(self: *Collector) !CatalogSnapshot {
        if (!self.finished) return error.IncompleteSkyCatalog;
        const result: CatalogSnapshot = .{ .arena = self.arena, .stamp = self.stamp.?, .control_head = self.stamp.?.snapshot, .config = self.config };
        self.arena = .init(self.arena.child_allocator);
        return result;
    }
};
pub fn decodeCatalog(a: A, responses: []const client.Response, store: [16]u8) !CatalogSnapshot {
    var collector: Collector = .{ .arena = .init(a), .store = store };
    defer collector.arena.deinit();
    for (responses) |*response| try collector.add(a, response);
    return collector.take();
}
fn request(a: A, io: std.Io, session: *const Session, branch: []const u8, operation: []const u8, arguments: anytype, timeout: u32) !client.Response {
    var id: [16]u8 = undefined;
    try io.randomSecure(&id);
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &std.fmt.bytesToHex(id, .lower), .branch_id = branch, .operation = operation, .arguments = arguments }, .{});
    defer a.free(raw);
    return session.sendBounded(a, io, .query, raw, timeout, 64 * 1024);
}
pub fn loadCatalog(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8) !CatalogSnapshot {
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(15_000) });
    const session = try Session.load(a, io, directory);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &session.descriptor.store_id)) return error.StoreIdentityMismatch;
    var collector: Collector = .{ .arena = .init(a), .store = session.descriptor.store_id };
    defer collector.arena.deinit();
    while (!collector.finished) {
        try io.checkCancel();
        const now = std.Io.Clock.Timestamp.now(io, .awake);
        const remaining = now.durationTo(deadline).raw.toMilliseconds();
        if (remaining <= 0) return error.DeadlineExceeded;
        var offset_buffer: [20]u8 = undefined;
        var head_buffer: [20]u8 = undefined;
        const offset = try std.fmt.bufPrint(&offset_buffer, "{d}", .{collector.offset});
        var response = if (collector.stamp) |stamp| try request(a, io, &session, "2", "intake_catalog", .{ .offset = offset, .limit = "8", .control_head = try std.fmt.bufPrint(&head_buffer, "{d}", .{stamp.snapshot}) }, @intCast(remaining)) else try request(a, io, &session, "2", "intake_catalog", .{ .offset = offset, .limit = "8" }, @intCast(remaining));
        defer response.deinit();
        try io.checkCancel();
        if (std.Io.Clock.Timestamp.compare(std.Io.Clock.Timestamp.now(io, .awake), .gte, deadline)) return error.DeadlineExceeded;
        try collector.add(a, &response);
        try io.checkCancel();
        if (std.Io.Clock.Timestamp.compare(std.Io.Clock.Timestamp.now(io, .awake), .gte, deadline)) return error.DeadlineExceeded;
    }
    return collector.take();
}
pub fn loadAnalytics(a: A, io: std.Io, directory: []const u8, expected_store: [16]u8, q: Query) !Snapshot {
    try validateQuery(q);
    const session = try Session.load(a, io, directory);
    if (!std.mem.eql(u8, &expected_store, &session.descriptor.store_id)) return error.StoreIdentityMismatch;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const temp = arena.allocator();
    var response = try request(a, io, &session, "1", "analytics", .{ .metric_id = q.metric_id, .metric_version = try std.fmt.allocPrint(temp, "{d}", .{q.metric_version}), .island_id = q.island_id, .required_sources = q.required_sources, .as_of_ms = try std.fmt.allocPrint(temp, "{d}", .{q.as_of_ms}), .start_ms = try std.fmt.allocPrint(temp, "{d}", .{q.start_ms}), .end_ms = try std.fmt.allocPrint(temp, "{d}", .{q.end_ms}) }, 10_000);
    defer response.deinit();
    return decodeAnalytics(a, &response, expected_store, q);
}
