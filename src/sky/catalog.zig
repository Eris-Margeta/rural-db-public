//! Immutable service configuration. Returned strings belong to the caller allocator.
const std = @import("std");
const state = @import("../engine/state.zig");
const wire = @import("../product/wire.zig");
const execute = @import("../query/execute.zig");
pub const sources = @import("sources.zig");
pub const metrics = @import("metrics.zig");
const A = std.mem.Allocator;
pub const Catalog = struct { sources: sources.Registry = .{}, metrics: metrics.Registry = .{}, profile_version: u8 = 1 };
const SourceWire = struct { format: []const u8, source_id: []const u8, island_id: []const u8 };
pub const UnitWire = struct { asset: []const u8, scale: []const u8 };
const MetricWire = struct { format: []const u8, id: []const u8, version: []const u8, source_metric: []const u8, aggregation: metrics.Aggregation, unit: ?UnitWire = null };
pub fn checkpoint(budget: ?execute.Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
pub fn validateSource(binding: sources.Binding) !void {
    var r: sources.Registry = .{};
    try r.add(binding);
}
pub fn validateMetric(definition: metrics.Definition) !void {
    if (!sources.validId(definition.id) or !sources.validId(definition.source_metric)) return error.InvalidMetric;
    if (definition.unit) |unit| if (unit.asset.len == 0 or unit.asset.len > 160 or !std.unicode.utf8ValidateSlice(unit.asset)) return error.InvalidMetric;
    var r: metrics.Registry = .{};
    try r.add(definition);
}
pub fn sourceKey(a: A, id: []const u8) ![]const u8 {
    if (!sources.validId(id)) return error.InvalidSource;
    return std.fmt.allocPrint(a, "control/source/{s}", .{id});
}
pub fn metricKey(a: A, id: []const u8, version: u32) ![]const u8 {
    if (!sources.validId(id) or version == 0) return error.InvalidMetric;
    return std.fmt.allocPrint(a, "control/metric/{s}/{d}", .{ id, version });
}
pub fn encodeSource(a: A, binding: sources.Binding) ![]const u8 {
    try validateSource(binding);
    return std.json.Stringify.valueAlloc(a, SourceWire{ .format = "1", .source_id = binding.source_id, .island_id = binding.island_id }, .{});
}
pub fn decodeSource(a: A, bytes: []const u8) !sources.Binding {
    if (bytes.len > 4096) return error.InvalidCatalog;
    const v = try std.json.parseFromSliceLeaky(SourceWire, a, bytes, .{ .allocate = .alloc_always });
    if (!std.mem.eql(u8, v.format, "1")) return error.UnsupportedCatalogFormat;
    const result: sources.Binding = .{ .source_id = v.source_id, .island_id = v.island_id };
    try validateSource(result);
    return result;
}
pub fn encodeMetric(a: A, d: metrics.Definition) ![]const u8 {
    try validateMetric(d);
    return std.json.Stringify.valueAlloc(a, MetricWire{ .format = "1", .id = d.id, .version = try std.fmt.allocPrint(a, "{d}", .{d.version}), .source_metric = d.source_metric, .aggregation = d.aggregation, .unit = if (d.unit) |u| .{ .asset = u.asset, .scale = try std.fmt.allocPrint(a, "{d}", .{u.scale}) } else null }, .{});
}
pub fn decodeMetric(a: A, bytes: []const u8) !metrics.Definition {
    if (bytes.len > 4096) return error.InvalidCatalog;
    const v = try std.json.parseFromSliceLeaky(MetricWire, a, bytes, .{ .allocate = .alloc_always });
    if (!std.mem.eql(u8, v.format, "1")) return error.UnsupportedCatalogFormat;
    const version = std.math.cast(u32, try wire.parseDecimal(v.version)) orelse return error.InvalidMetric;
    const d: metrics.Definition = .{ .id = v.id, .version = version, .source_metric = v.source_metric, .aggregation = v.aggregation, .unit = if (v.unit) |u| .{ .asset = u.asset, .scale = std.math.cast(u8, try wire.parseDecimal(u.scale)) orelse return error.InvalidMetric } else null };
    try validateMetric(d);
    return d;
}
pub fn load(a: A, snapshot: *const state.Snapshot, budget: ?execute.Budget) !Catalog {
    const marker = snapshot.get("control/profile") orelse return error.InvalidCatalog;
    var result: Catalog = .{};
    if (std.mem.eql(u8, marker, "rural.service-profile/2")) result.profile_version = 2 else if (!std.mem.eql(u8, marker, state.profile_marker)) return error.UnsupportedCatalogFormat;
    if (snapshot.count() > 129) return error.InvalidCatalog;
    var it = snapshot.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        try checkpoint(budget);
        const key = entry.key;
        if (std.mem.eql(u8, key, "control/profile")) continue;
        if (result.profile_version == 1) return error.InvalidCatalog;
        try addRecord(a, &result, key, entry.value);
    }
    return result;
}
test "versioned config rejects unknown fields and invalid domains" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const b = try decodeSource(a, try encodeSource(a, .{ .source_id = "s", .island_id = "i" }));
    try std.testing.expectEqualStrings("s", b.source_id);
    try std.testing.expectError(error.UnknownField, decodeSource(a, "{\"format\":\"1\",\"source_id\":\"s\",\"island_id\":\"i\",\"extra\":true}"));
    try std.testing.expectError(error.InvalidMetric, validateMetric(.{ .id = "m", .version = 1, .source_metric = "m", .aggregation = .sum }));
    const d = try decodeMetric(a, try encodeMetric(a, .{ .id = "m", .version = 1, .source_metric = "raw", .aggregation = .sum, .unit = .{ .asset = "EUR", .scale = 2 } }));
    try std.testing.expectEqual(@as(u8, 2), d.unit.?.scale);
}
fn catalogExercise(a: A) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    const mutations = [_]state.Mutation{ .{ .create = .{ .key = "control/profile", .value = "rural.service-profile/2" } }, .{ .create = .{ .key = "control/source/s", .value = try encodeSource(owned, .{ .source_id = "s", .island_id = "i" }) } }, .{ .create = .{ .key = "control/metric/m/1", .value = try encodeMetric(owned, .{ .id = "m", .version = 1, .source_metric = "raw", .aggregation = .count }) } } };
    const cmd: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } };
    var p = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = .{1} ** 16, .request_hash = state.Engine.hashCommand(cmd), .command = cmd });
    defer p.deinit();
    _ = try e.commit(&p);
    var snap = try e.snapshot(1);
    defer snap.deinit();
    const result = try load(owned, &snap, null);
    try std.testing.expectEqual(@as(u8, 2), result.profile_version);
    try std.testing.expectEqual(@as(usize, 1), result.sources.count);
    try std.testing.expectEqual(@as(usize, 1), result.metrics.count);
}
test "catalog snapshot strict loading and allocation rollback" {
    try catalogExercise(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, catalogExercise, .{});
}

/// Admit exactly one Sky record; registry limits remain independent of other namespaces.
pub fn addRecord(a: A, result: *Catalog, key: []const u8, value: []const u8) !void {
    if (std.mem.startsWith(u8, key, "control/source/")) {
        const source = decodeSource(a, value) catch |err| switch (err) {
            error.OutOfMemory, error.UnsupportedCatalogFormat => return err,
            else => return error.InvalidCatalog,
        };
        if (!std.mem.eql(u8, key, try sourceKey(a, source.source_id))) return error.InvalidCatalog;
        try result.sources.add(source);
    } else if (std.mem.startsWith(u8, key, "control/metric/")) {
        const metric = decodeMetric(a, value) catch |err| switch (err) {
            error.OutOfMemory, error.UnsupportedCatalogFormat => return err,
            else => return error.InvalidCatalog,
        };
        if (!std.mem.eql(u8, key, try metricKey(a, metric.id, metric.version))) return error.InvalidCatalog;
        try result.metrics.add(metric);
    } else return error.InvalidCatalog;
}
