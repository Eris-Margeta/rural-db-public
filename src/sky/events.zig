//! Bounded durable event lowering, revision fences and exact snapshot views.
const std = @import("std");
const state = @import("../engine/state.zig");
const wire = @import("../product/wire.zig");
const execute = @import("../query/execute.zig");
const catalog = @import("catalog.zig");
const analytics = @import("analytics.zig");
const A = std.mem.Allocator;
pub const max_events = 20_000;
pub const max_scan_records = 100_000;
pub const max_encoded_bytes = 16 * 1024 * 1024;
pub const accounting_key = "__rural/event-accounting/1";
pub const Raw = struct { event_id: []const u8, metric_id: []const u8, metric_version: u32, units: i64, event_time_ms: i64 };
pub const Counts = struct { accepted: u32 = 0, duplicates: u32 = 0 };
pub const Plan = struct { mutations: []const state.Mutation, counts: Counts, total_count: usize, total_bytes: usize };
pub const Query = struct { metric_id: []const u8, metric_version: u32, island_id: []const u8, required_sources: []const []const u8, as_of_ms: i64, start_ms: i64, end_ms: i64 };
pub const Summary = struct { value: i64, definition: catalog.metrics.Definition, coverage: analytics.Coverage, main_head: u64, control_head: u64, observed_sequence: u64, processed_position: u64, external_completeness: enum { unknown } = .unknown };
// Keep format-2 output byte compatible: older readers reject unknown fields.
const StoredV2 = struct { format: []const u8, source_id: []const u8, island_id: []const u8, event_id: []const u8, metric_id: []const u8, metric_version: []const u8, source_metric: []const u8, unit: ?catalog.UnitWire = null, units: []const u8, event_time_ms: []const u8, ingested_at_ms: []const u8, active: bool, kind: []const u8 };
const Stored = struct { format: []const u8, source_id: []const u8, island_id: []const u8, event_id: []const u8, metric_id: []const u8, metric_version: []const u8, source_metric: []const u8, unit: ?catalog.UnitWire = null, units: []const u8, event_time_ms: []const u8, ingested_at_ms: []const u8, active: bool, kind: []const u8, revision: []const u8 = "0" };
const Result = struct { format: []const u8, logical_hash: []const u8, source_id: []const u8, accepted: []const u8, duplicates: []const u8 };
const AccountingRecord = struct {
    format: []const u8,
    branch: []const u8,
    base_head: []const u8,
    base_sequence: []const u8,
    catalog_hash: []const u8,
    count: []const u8,
    bytes: []const u8,
};
pub const AccountingStatus = enum { absent, matching, stale, malformed };

/// An audited immutable root. The first audit is bounded by the existing
/// event limits; subsequent preparations on this exact root use key lookups.
/// A caller must not carry it across a successful commit as proof of the new
/// root. The persisted record is a hint, not a proof.
pub const VerifiedAccounting = struct {
    snapshot: state.Snapshot,
    count: usize,
    bytes: usize,
    catalog_hash: [32]u8,
    audited_events: usize,
    stored_status: AccountingStatus,

    pub fn deinit(self: *VerifiedAccounting) void {
        self.snapshot.deinit();
    }

    pub fn clone(self: *const VerifiedAccounting) VerifiedAccounting {
        var copy = self.*;
        copy.snapshot = self.snapshot.clone();
        return copy;
    }
};

fn hashBytes(hasher: *std.crypto.hash.sha2.Sha256, bytes: []const u8) void {
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, bytes.len, .little);
    hasher.update(&length);
    hasher.update(bytes);
}
fn hashInt(hasher: *std.crypto.hash.sha2.Sha256, value: anytype) void {
    var number_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &number_bytes, @intCast(value), .little);
    hasher.update(&number_bytes);
}
fn sourceLess(_: void, left: catalog.sources.Binding, right: catalog.sources.Binding) bool {
    return std.mem.lessThan(u8, left.source_id, right.source_id);
}
fn metricLess(_: void, left: catalog.metrics.Definition, right: catalog.metrics.Definition) bool {
    const order = std.mem.order(u8, left.id, right.id);
    return if (order == .eq) left.version < right.version else order == .lt;
}
/// Fingerprint the actual configuration, independent of insertion order.
pub fn catalogHash(c: *const catalog.Catalog) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("rural/event-accounting/catalog/1");
    hasher.update(&.{c.profile_version});
    var sources: [catalog.sources.max_sources]catalog.sources.Binding = undefined;
    @memcpy(sources[0..c.sources.count], c.sources.entries[0..c.sources.count]);
    std.mem.sort(catalog.sources.Binding, sources[0..c.sources.count], {}, sourceLess);
    hashInt(&hasher, c.sources.count);
    for (sources[0..c.sources.count]) |source| {
        hashBytes(&hasher, source.source_id);
        hashBytes(&hasher, source.island_id);
    }
    var metrics: [catalog.metrics.max_definitions]catalog.metrics.Definition = undefined;
    @memcpy(metrics[0..c.metrics.count], c.metrics.entries[0..c.metrics.count]);
    std.mem.sort(catalog.metrics.Definition, metrics[0..c.metrics.count], {}, metricLess);
    hashInt(&hasher, c.metrics.count);
    for (metrics[0..c.metrics.count]) |metric| {
        hashBytes(&hasher, metric.id);
        hashInt(&hasher, metric.version);
        hashBytes(&hasher, metric.source_metric);
        hasher.update(&.{@intFromEnum(metric.aggregation)});
        if (metric.unit) |unit| {
            hasher.update(&.{1});
            hashBytes(&hasher, unit.asset);
            hasher.update(&.{unit.scale});
        } else hasher.update(&.{0});
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return digest;
}

fn accountingStatus(a: A, main: *const state.Snapshot, hash: [32]u8, count: usize, bytes: usize) AccountingStatus {
    const encoded = main.get(accounting_key) orelse return .absent;
    if (encoded.len > 512) return .malformed;
    const r = std.json.parseFromSliceLeaky(AccountingRecord, a, encoded, .{}) catch return .malformed;
    if (!std.mem.eql(u8, r.format, "1")) return .malformed;
    const branch = wire.parseDecimal(r.branch) catch return .malformed;
    const base_head = wire.parseDecimal(r.base_head) catch return .malformed;
    const base_sequence = wire.parseDecimal(r.base_sequence) catch return .malformed;
    const stored_count = wire.parseDecimal(r.count) catch return .malformed;
    const stored_bytes = wire.parseDecimal(r.bytes) catch return .malformed;
    if (r.catalog_hash.len != 64) return .malformed;
    const expected_hash = std.fmt.bytesToHex(hash, .lower);
    if (branch != main.branch_id or base_head > main.head or base_sequence > main.observed_sequence or stored_count != count or stored_bytes != bytes or !std.mem.eql(u8, r.catalog_hash, &expected_hash)) return .stale;
    return .matching;
}

pub fn verifyAccounting(a: A, main: *const state.Snapshot, c: *const catalog.Catalog, budget: ?execute.Budget) !VerifiedAccounting {
    if (c.sources.count > catalog.sources.max_sources or c.metrics.count > catalog.metrics.max_definitions) return error.InvalidCatalog;
    const totals = try scan(a, main, c, budget);
    const hash = catalogHash(c);
    // Decode the optional hint with bounded scratch; it never authorizes a
    // skip of the authoritative audit.
    var scratch_buffer: [2048]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&scratch_buffer);
    const status = accountingStatus(scratch.allocator(), main, hash, totals.count, totals.bytes);
    return .{ .snapshot = main.clone(), .count = totals.count, .bytes = totals.bytes, .catalog_hash = hash, .audited_events = totals.count, .stored_status = status };
}

/// Resume only after the caller has proved these plain totals belong to this
/// exact committed root and catalog. Stored summary bytes confer no proof.
pub fn resumeAccounting(main: *const state.Snapshot, c: *const catalog.Catalog, count: usize, bytes: usize) !VerifiedAccounting {
    if (c.sources.count > catalog.sources.max_sources or c.metrics.count > catalog.metrics.max_definitions) return error.InvalidCatalog;
    if (main.count() > max_scan_records) return error.ScanLimit;
    if (count > max_events) return error.EventLimit;
    if (bytes > max_encoded_bytes) return error.DecodedByteLimit;
    const hash = catalogHash(c);
    var scratch_buffer: [2048]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&scratch_buffer);
    const status = accountingStatus(scratch.allocator(), main, hash, count, bytes);
    return .{ .snapshot = main.clone(), .count = count, .bytes = bytes, .catalog_hash = hash, .audited_events = 0, .stored_status = status };
}
fn number(a: A, n: anytype) ![]const u8 {
    return std.fmt.allocPrint(a, "{d}", .{n});
}
fn key(a: A, source: []const u8, event: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "__rural/event/{s}/{s}", .{ source, event });
}
fn resultKey(a: A, id: [16]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "__rural/intake-request/{s}", .{std.fmt.bytesToHex(id, .lower)});
}
fn validate(raw: Raw, c: *const catalog.Catalog) !catalog.metrics.Definition {
    if (!catalog.sources.validId(raw.event_id) or !catalog.sources.validId(raw.metric_id)) return error.InvalidEvent;
    return c.metrics.get(raw.metric_id, raw.metric_version) orelse error.UnknownMetric;
}
fn encode(a: A, c: *const catalog.Catalog, source: []const u8, raw: Raw, time: i64) ![]const u8 {
    const d = try validate(raw, c);
    const island = c.sources.islandFor(source) orelse return error.UnknownSource;
    return std.json.Stringify.valueAlloc(a, StoredV2{ .format = "2", .source_id = source, .island_id = island, .event_id = raw.event_id, .metric_id = raw.metric_id, .metric_version = try number(a, raw.metric_version), .source_metric = d.source_metric, .unit = if (d.unit) |u| .{ .asset = u.asset, .scale = try number(a, u.scale) } else null, .units = try number(a, raw.units), .event_time_ms = try number(a, raw.event_time_ms), .ingested_at_ms = try number(a, time), .active = true, .kind = "raw" }, .{});
}
fn decode(a: A, c: *const catalog.Catalog, k: []const u8, bytes: []const u8) !Stored {
    return decodeChecked(a, c, k, bytes) catch |err| switch (err) {
        error.OutOfMemory, error.UnsupportedLegacyData, error.UnsupportedEventFormat => return err,
        else => return error.InvalidEventRecord,
    };
}
fn decodeChecked(a: A, c: *const catalog.Catalog, k: []const u8, bytes: []const u8) !Stored {
    if (!std.mem.startsWith(u8, bytes, "{")) return error.UnsupportedLegacyData;
    if (bytes.len > 4096) return error.InvalidEventRecord;
    const s = try std.json.parseFromSliceLeaky(Stored, a, bytes, .{ .allocate = .alloc_always });
    const rev = try wire.parseDecimal(s.revision);
    if (std.mem.eql(u8, s.format, "2")) {
        if (rev != 0 or !s.active or !std.mem.eql(u8, s.kind, "raw")) return error.InvalidEventRecord;
    } else if (std.mem.eql(u8, s.format, "3")) {
        if (rev == 0) return error.InvalidEventRecord;
        const kind = std.meta.stringToEnum(RevisionKind, s.kind) orelse return error.InvalidEventRecord;
        if (s.active == (kind == .delete)) return error.InvalidEventRecord;
        const units = try wire.parseSignedInteger(s.units);
        if ((kind == .delete and units != 0) or (kind == .reversal and units >= 0)) return error.InvalidEventRecord;
    } else return error.UnsupportedEventFormat;
    const version = std.math.cast(u32, try wire.parseDecimal(s.metric_version)) orelse return error.InvalidEventRecord;
    const raw: Raw = .{ .event_id = s.event_id, .metric_id = s.metric_id, .metric_version = version, .units = try wire.parseSignedInteger(s.units), .event_time_ms = try wire.parseSignedInteger(s.event_time_ms) };
    _ = try wire.parseSignedInteger(s.ingested_at_ms);
    const d = try validate(raw, c);
    const island = c.sources.islandFor(s.source_id) orelse return error.InvalidEventRecord;
    if (!std.mem.eql(u8, island, s.island_id) or !std.mem.eql(u8, d.source_metric, s.source_metric) or !std.mem.eql(u8, k, try key(a, s.source_id, s.event_id))) return error.InvalidEventRecord;
    if (d.unit) |u| {
        const v = s.unit orelse return error.InvalidEventRecord;
        if (!std.mem.eql(u8, u.asset, v.asset) or u.scale != try wire.parseDecimal(v.scale)) return error.InvalidEventRecord;
    } else if (s.unit != null) return error.InvalidEventRecord;
    return s;
}
fn same(s: Stored, r: Raw) bool {
    return s.active and std.mem.eql(u8, s.kind, "raw") and std.mem.eql(u8, s.revision, "0") and std.mem.eql(u8, s.metric_id, r.metric_id) and (wire.parseDecimal(s.metric_version) catch return false) == r.metric_version and (wire.parseSignedInteger(s.units) catch return false) == r.units and (wire.parseSignedInteger(s.event_time_ms) catch return false) == r.event_time_ms;
}
fn scan(_: A, main: *const state.Snapshot, c: *const catalog.Catalog, budget: ?execute.Budget) !struct { count: usize, bytes: usize } {
    if (main.count() > max_scan_records) return error.ScanLimit;
    try catalog.checkpoint(budget);
    var count: usize = 0;
    var bytes: usize = 0;
    var buffer: [32768]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&buffer);
    var it = main.data.iteratorFrom("__rural/event/");
    defer it.deinit();
    while (it.next()) |entry| {
        try catalog.checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, "__rural/event/")) break;
        count += 1;
        bytes = std.math.add(usize, bytes, entry.value.len) catch return error.DecodedByteLimit;
        if (count > max_events) return error.EventLimit;
        if (bytes > max_encoded_bytes) return error.DecodedByteLimit;
        scratch.reset();
        _ = try decode(scratch.allocator(), c, entry.key, entry.value);
    }
    try catalog.checkpoint(budget);
    return .{ .count = count, .bytes = bytes };
}
fn admittedBytes(existing: usize, added: usize) !usize {
    if (existing > max_encoded_bytes or added > max_encoded_bytes - existing) return error.DecodedByteLimit;
    return existing + added;
}
pub fn lower(a: A, main: *const state.Snapshot, c: *const catalog.Catalog, id: [16]u8, hash: [32]u8, source: []const u8, raws: []const Raw, time: i64, budget: ?execute.Budget) !Plan {
    if (raws.len == 0 or raws.len > 64) return error.InvalidEvents;
    if (c.sources.islandFor(source) == null) return error.UnknownSource;
    var verified = try verifyAccounting(a, main, c, budget);
    defer verified.deinit();
    return lowerOnVerified(a, &verified, c, id, hash, source, raws, time, budget, false);
}

/// Prepare against an audited pinned root. The caller must commit the returned
/// mutations against this root's branch and head; an accepted predecessor
/// requires a new verified root before another preparation can publish.
pub fn lowerVerified(a: A, verified: *const VerifiedAccounting, c: *const catalog.Catalog, id: [16]u8, hash: [32]u8, source: []const u8, raws: []const Raw, time: i64, budget: ?execute.Budget) !Plan {
    return lowerOnVerified(a, verified, c, id, hash, source, raws, time, budget, true);
}

fn lowerOnVerified(a: A, verified: *const VerifiedAccounting, c: *const catalog.Catalog, id: [16]u8, hash: [32]u8, source: []const u8, raws: []const Raw, time: i64, budget: ?execute.Budget, with_summary: bool) !Plan {
    if (raws.len == 0 or raws.len > 64) return error.InvalidEvents;
    if (c.sources.islandFor(source) == null) return error.UnknownSource;
    if (!std.mem.eql(u8, &verified.catalog_hash, &catalogHash(c))) return error.AccountingCatalogChanged;
    if (verified.count > max_events) return error.EventLimit;
    if (verified.bytes > max_encoded_bytes) return error.DecodedByteLimit;
    const main = &verified.snapshot;
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    errdefer mutations.deinit();
    var counts: Counts = .{};
    var accepted_bytes: usize = verified.bytes;
    // One decode scratch per batch: safety builds fill undefined memory, so a
    // per-duplicate 32 KiB stack buffer cost a full refill for every event.
    var buffer: [32768]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&buffer);
    for (raws) |raw| {
        try catalog.checkpoint(budget);
        _ = try validate(raw, c);
        const k = try key(a, source, raw.event_id);
        var prior = main.get(k);
        if (prior == null) for (mutations.items) |m| {
            if (std.mem.eql(u8, m.create.key, k)) {
                prior = m.create.value;
                break;
            }
        };
        if (prior) |bytes| {
            scratch.reset();
            if (!same(try decode(scratch.allocator(), c, k, bytes), raw)) {
                const original = main.get(try revisionKey(a, source, raw.event_id, 0)) orelse return error.IdempotencyConflict;
                scratch.reset();
                if (!same(try decode(scratch.allocator(), c, k, original), raw)) return error.IdempotencyConflict;
            }
            counts.duplicates += 1;
        } else {
            if (counts.accepted >= max_events - verified.count) return error.EventLimit;
            const encoded = try encode(a, c, source, raw, time);
            accepted_bytes = try admittedBytes(accepted_bytes, encoded.len);
            try mutations.append(.{ .create = .{ .key = k, .value = encoded } });
            counts.accepted += 1;
        }
    }
    const rk = try resultKey(a, id);
    if (main.get(rk) != null) return error.IdempotencyConflict;
    const value = try std.json.Stringify.valueAlloc(a, Result{ .format = "1", .logical_hash = &std.fmt.bytesToHex(hash, .lower), .source_id = source, .accepted = try number(a, counts.accepted), .duplicates = try number(a, counts.duplicates) }, .{});
    try mutations.append(.{ .create = .{ .key = rk, .value = value } });
    const total_count = std.math.add(usize, verified.count, counts.accepted) catch return error.EventLimit;
    if (with_summary) {
        const summary = try std.json.Stringify.valueAlloc(a, AccountingRecord{
            .format = "1",
            .branch = try number(a, main.branch_id),
            .base_head = try number(a, main.head),
            .base_sequence = try number(a, main.observed_sequence),
            .catalog_hash = &std.fmt.bytesToHex(verified.catalog_hash, .lower),
            .count = try number(a, total_count),
            .bytes = try number(a, accepted_bytes),
        }, .{});
        try mutations.append(if (verified.stored_status == .absent)
            .{ .create = .{ .key = accounting_key, .value = summary } }
        else
            .{ .put = .{ .key = accounting_key, .value = summary } });
    }
    return .{ .mutations = try mutations.toOwnedSlice(), .counts = counts, .total_count = total_count, .total_bytes = accepted_bytes };
}
pub fn replay(a: A, main: *const state.Snapshot, id: [16]u8, hash: [32]u8) !Counts {
    return replayChecked(a, main, id, hash) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.InvalidIntakeResult,
    };
}
fn replayChecked(a: A, main: *const state.Snapshot, id: [16]u8, hash: [32]u8) !Counts {
    const bytes = main.get(try resultKey(a, id)) orelse return error.InvalidIntakeResult;
    if (bytes.len > 1024) return error.InvalidIntakeResult;
    const r = try std.json.parseFromSliceLeaky(Result, a, bytes, .{});
    if (!std.mem.eql(u8, r.format, "1") or !std.mem.eql(u8, r.logical_hash, &std.fmt.bytesToHex(hash, .lower)) or !catalog.sources.validId(r.source_id)) return error.InvalidIntakeResult;
    const accepted = try wire.parseDecimal(r.accepted);
    const duplicates = try wire.parseDecimal(r.duplicates);
    if (accepted > 64 or duplicates > 64 or accepted + duplicates == 0 or accepted + duplicates > 64) return error.InvalidIntakeResult;
    return .{ .accepted = @intCast(accepted), .duplicates = @intCast(duplicates) };
}
pub fn scalar(a: A, main: *const state.Snapshot, control_head: u64, c: *const catalog.Catalog, q: Query, budget: ?execute.Budget) !Summary {
    if (!catalog.sources.validId(q.island_id)) return error.InvalidSource;
    const d = c.metrics.get(q.metric_id, q.metric_version) orelse return error.UnknownMetric;
    if (q.required_sources.len > 64) return error.SourceLimit;
    for (q.required_sources, 0..) |source, i| {
        const island = c.sources.islandFor(source) orelse return error.UnknownSource;
        if (!std.mem.eql(u8, island, q.island_id)) return error.InvalidSources;
        for (q.required_sources[0..i]) |prior| if (std.mem.eql(u8, prior, source)) return error.InvalidSources;
    }
    if (q.start_ms >= q.end_ms) return error.InvalidBounds;
    if (main.count() > max_scan_records) return error.ScanLimit;
    _ = a;
    var value: i128 = 0;
    var covered: u64 = 0;
    var count: usize = 0;
    var bytes: usize = 0;
    var buffer: [32768]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&buffer);
    var it = main.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        try catalog.checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, "__rural/event/")) continue;
        count += 1;
        bytes += entry.value.len;
        if (count > max_events) return error.EventLimit;
        if (bytes > max_encoded_bytes) return error.DecodedByteLimit;
        scratch.reset();
        const s = try decode(scratch.allocator(), c, entry.key, entry.value);
        if (!s.active) continue;
        if (!std.mem.eql(u8, s.metric_id, q.metric_id) or try wire.parseDecimal(s.metric_version) != q.metric_version) continue;
        const event_time = try wire.parseSignedInteger(s.event_time_ms);
        if (!std.mem.eql(u8, s.island_id, q.island_id) or event_time < q.start_ms or event_time >= q.end_ms) continue;
        value = std.math.add(i128, value, if (d.aggregation == .count) @as(i64, 1) else try wire.parseSignedInteger(s.units)) catch return error.Overflow;
        for (q.required_sources, 0..) |source, i| if (std.mem.eql(u8, source, s.source_id)) {
            covered |= @as(u64, 1) << @as(u6, @intCast(i));
            break;
        };
    }
    try catalog.checkpoint(budget);
    return .{ .value = std.math.cast(i64, value) orelse return error.Overflow, .definition = d, .coverage = .{ .expected_sources = @intCast(q.required_sources.len), .covered_sources = @intCast(@popCount(covered)), .processed_position = main.observed_sequence }, .main_head = main.head, .control_head = control_head, .observed_sequence = main.observed_sequence, .processed_position = main.observed_sequence };
}
fn testCatalog() !catalog.Catalog {
    var c: catalog.Catalog = .{};
    try c.sources.add(.{ .source_id = "s", .island_id = "i" });
    try c.metrics.add(.{ .id = "m", .version = 1, .source_metric = "raw", .aggregation = .sum, .unit = .{ .asset = "EUR", .scale = 2 } });
    try c.metrics.add(.{ .id = "m", .version = 2, .source_metric = "raw", .aggregation = .count });
    return c;
}
fn commitTest(e: *state.Engine, id: u8, mutations: []const state.Mutation) !void {
    const cmd: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try e.branchHead(1), .mutations = mutations } };
    var prepared = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(cmd), .command = cmd });
    defer prepared.deinit();
    _ = try e.commit(&prepared);
}
fn exercise(a: A) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    var c = try testCatalog();
    var empty = try e.snapshot(1);
    defer empty.deinit();
    const raw = Raw{ .event_id = "e", .metric_id = "m", .metric_version = 1, .units = 9007199254740993, .event_time_ms = -1 };
    const plan = try lower(owned, &empty, &c, .{1} ** 16, .{2} ** 32, "s", &.{ raw, raw }, 10, null);
    try std.testing.expectEqual(Counts{ .accepted = 1, .duplicates = 1 }, plan.counts);
    try commitTest(&e, 1, plan.mutations);
    var snap = try e.snapshot(1);
    defer snap.deinit();
    try std.testing.expectEqual(plan.counts, try replay(owned, &snap, .{1} ** 16, .{2} ** 32));
    const duplicate = try lower(owned, &snap, &c, .{3} ** 16, .{4} ** 32, "s", &.{raw}, 99, null);
    try std.testing.expectEqual(@as(usize, 1), duplicate.mutations.len);
    try std.testing.expectEqual(@as(u32, 1), duplicate.counts.duplicates);
    var changed = raw;
    changed.units = 7;
    try std.testing.expectError(error.IdempotencyConflict, lower(owned, &snap, &c, .{4} ** 16, .{5} ** 32, "s", &.{changed}, 99, null));
    const q = Query{ .metric_id = "m", .metric_version = 1, .island_id = "i", .required_sources = &.{"s"}, .as_of_ms = 20, .start_ms = -10, .end_ms = 10 };
    const result = try scalar(owned, &snap, 2, &c, q, null);
    try std.testing.expectEqual(raw.units, result.value);
    try std.testing.expect(result.coverage.complete());
    var other = q;
    other.metric_version = 2;
    try std.testing.expectEqual(@as(i64, 0), (try scalar(owned, &snap, 2, &c, other, null)).value);
    try std.testing.expectError(error.UnsupportedLegacyData, decode(owned, &c, "__rural/event/s/e", "v1\ns|e"));
}
test "raw intake dedup identity replay and exact versioned scalar" {
    try exercise(std.testing.allocator);
}
test "raw intake allocation failure rolls back all owners" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exercise, .{});
}
fn cancelled(_: ?*anyopaque) anyerror!void {
    return error.DeadlineExceeded;
}
test "event scans reject legacy corrupted bindings and observe cancellation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var c = try testCatalog();
    var e = try state.Engine.init(std.testing.allocator, .{});
    defer e.deinit();
    var empty = try e.snapshot(1);
    defer empty.deinit();
    const q = Query{ .metric_id = "m", .metric_version = 1, .island_id = "i", .required_sources = &.{}, .as_of_ms = 0, .start_ms = -1, .end_ms = 1 };
    try std.testing.expect(!(try scalar(a, &empty, 0, &c, q, null)).coverage.complete());
    try std.testing.expectError(error.DeadlineExceeded, scalar(a, &empty, 0, &c, q, .{ .checkpoint = cancelled }));
    const raw = Raw{ .event_id = "e", .metric_id = "m", .metric_version = 1, .units = 1, .event_time_ms = 0 };
    const encoded = try encode(a, &c, "s", raw, 0);
    try std.testing.expectError(error.InvalidEventRecord, decode(a, &c, "__rural/event/s/other", encoded));
    var changed = c;
    changed.sources.entries[0].island_id = "other";
    try std.testing.expectError(error.InvalidEventRecord, decode(a, &changed, "__rural/event/s/e", encoded));
    try commitTest(&e, 1, &.{.{ .create = .{ .key = "__rural/event/s/e", .value = "1|legacy" } }});
    var snap = try e.snapshot(1);
    defer snap.deinit();
    try std.testing.expectError(error.UnsupportedLegacyData, scalar(a, &snap, 0, &c, q, null));
    try std.testing.expectError(error.UnsupportedLegacyData, lower(a, &snap, &c, .{2} ** 16, .{2} ** 32, "s", &.{raw}, 0, null));
}
test "exact scalar overflow fails and duplicate source populations reject" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var c = try testCatalog();
    var e = try state.Engine.init(std.testing.allocator, .{});
    defer e.deinit();
    var empty = try e.snapshot(1);
    defer empty.deinit();
    const plan = try lower(a, &empty, &c, .{1} ** 16, .{2} ** 32, "s", &.{ .{ .event_id = "a", .metric_id = "m", .metric_version = 1, .units = std.math.maxInt(i64), .event_time_ms = 0 }, .{ .event_id = "b", .metric_id = "m", .metric_version = 1, .units = 1, .event_time_ms = 0 } }, 0, null);
    try commitTest(&e, 1, plan.mutations);
    var snap = try e.snapshot(1);
    defer snap.deinit();
    var q = Query{ .metric_id = "m", .metric_version = 1, .island_id = "i", .required_sources = &.{"s"}, .as_of_ms = 0, .start_ms = 0, .end_ms = 1 };
    try std.testing.expectError(error.Overflow, scalar(a, &snap, 0, &c, q, null));
    q.required_sources = &.{ "s", "s" };
    try std.testing.expectError(error.InvalidSources, scalar(a, &snap, 0, &c, q, null));
}
test "admission byte cap includes newly accepted event bytes" {
    try std.testing.expectEqual(max_encoded_bytes, try admittedBytes(max_encoded_bytes - 10, 10));
    try std.testing.expectError(error.DecodedByteLimit, admittedBytes(max_encoded_bytes - 10, 11));
    try std.testing.expectError(error.DecodedByteLimit, admittedBytes(max_encoded_bytes, 1));
    try std.testing.expectError(error.DecodedByteLimit, admittedBytes(std.math.maxInt(usize), 1));
}
test "coverage includes the 64th declared source bit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var c = catalog.Catalog{};
    var required: [64][]const u8 = undefined;
    for (&required, 0..) |*id, i| {
        id.* = try std.fmt.allocPrint(a, "s{d}", .{i});
        try c.sources.add(.{ .source_id = id.*, .island_id = "i" });
    }
    try c.metrics.add(.{ .id = "m", .version = 1, .source_metric = "m", .aggregation = .count });
    var e = try state.Engine.init(std.testing.allocator, .{});
    defer e.deinit();
    var empty = try e.snapshot(1);
    defer empty.deinit();
    const plan = try lower(a, &empty, &c, .{1} ** 16, .{2} ** 32, required[63], &.{.{ .event_id = "a", .metric_id = "m", .metric_version = 1, .units = 1, .event_time_ms = 0 }}, 0, null);
    try commitTest(&e, 1, plan.mutations);
    var snap = try e.snapshot(1);
    defer snap.deinit();
    const result = try scalar(a, &snap, 0, &c, .{ .metric_id = "m", .metric_version = 1, .island_id = "i", .required_sources = &required, .as_of_ms = 0, .start_ms = 0, .end_ms = 1 }, null);
    try std.testing.expectEqual(@as(u16, 64), result.coverage.expected_sources);
    try std.testing.expectEqual(@as(u16, 1), result.coverage.covered_sources);
}

/// Revision zero belongs to the original format-2 raw fact. Positive revisions
/// are source-assigned, monotonically ordered versions of that same identity.
/// A reversal is a separate negative fact; a delete permanently fences identity.
pub const RevisionKind = enum { replacement, delete, reversal };
pub const Revision = struct { fact: Raw, revision: u64, kind: RevisionKind = .replacement };

fn revisionKey(a: A, source: []const u8, event: []const u8, revision: u64) ![]const u8 {
    return std.fmt.allocPrint(a, "__rural/event-revision/{s}/{s}/{d}", .{ source, event, revision });
}
fn sameRevision(s: Stored, r: Revision) bool {
    return (wire.parseDecimal(s.revision) catch return false) == r.revision and
        std.mem.eql(u8, s.kind, @tagName(r.kind)) and
        std.mem.eql(u8, s.metric_id, r.fact.metric_id) and
        (wire.parseDecimal(s.metric_version) catch return false) == r.fact.metric_version and
        (wire.parseSignedInteger(s.units) catch return false) == r.fact.units and
        (wire.parseSignedInteger(s.event_time_ms) catch return false) == r.fact.event_time_ms;
}
fn encodeRevision(a: A, c: *const catalog.Catalog, source: []const u8, r: Revision, time: i64) ![]const u8 {
    const d = try validate(r.fact, c);
    const island = c.sources.islandFor(source) orelse return error.UnknownSource;
    return std.json.Stringify.valueAlloc(a, Stored{
        .format = "3",
        .source_id = source,
        .island_id = island,
        .event_id = r.fact.event_id,
        .metric_id = r.fact.metric_id,
        .metric_version = try number(a, r.fact.metric_version),
        .source_metric = d.source_metric,
        .unit = if (d.unit) |u| .{ .asset = u.asset, .scale = try number(a, u.scale) } else null,
        .units = try number(a, r.fact.units),
        .event_time_ms = try number(a, r.fact.event_time_ms),
        .ingested_at_ms = try number(a, time),
        .active = r.kind != .delete,
        .kind = @tagName(r.kind),
        .revision = try number(a, r.revision),
    }, .{});
}

/// Historical envelopes have their own bounded budget; they cannot grow
/// indefinitely behind a small latest-state map. Retention is a separate seam.
pub const max_revision_records = 20_000;
pub const max_revision_bytes = 16 * 1024 * 1024;
fn auditRevisionHistory(main: *const state.Snapshot, c: *const catalog.Catalog, budget: ?execute.Budget) !struct { count: usize, bytes: usize } {
    var count: usize = 0;
    var bytes: usize = 0;
    var buffer: [32768]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&buffer);
    var it = main.data.iteratorFrom("__rural/event-revision/");
    defer it.deinit();
    while (it.next()) |entry| {
        try catalog.checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, "__rural/event-revision/")) break;
        count += 1;
        if (count > max_revision_records or entry.value.len > 4096) return error.RevisionLimit;
        bytes = std.math.add(usize, bytes, entry.value.len) catch return error.RevisionLimit;
        if (bytes > max_revision_bytes) return error.RevisionLimit;
        scratch.reset();
        const a = scratch.allocator();
        const envelope = std.json.parseFromSliceLeaky(Stored, a, entry.value, .{}) catch return error.InvalidEventRecord;
        const k = try key(a, envelope.source_id, envelope.event_id);
        const checked = try decode(a, c, k, entry.value);
        const expected = try revisionKey(a, checked.source_id, checked.event_id, try wire.parseDecimal(checked.revision));
        if (!std.mem.eql(u8, expected, entry.key)) return error.InvalidEventRecord;
        // An archive without its replay fence is not a usable history.
        const latest = main.get(k) orelse return error.InvalidEventRecord;
        const current = try decode(a, c, k, latest);
        if (try wire.parseDecimal(current.revision) <= try wire.parseDecimal(checked.revision)) return error.InvalidEventRecord;
    }
    return .{ .count = count, .bytes = bytes };
}

/// Lower against a pinned data/configuration pair; publish every mutation in
/// ONE expected-head transaction. No receipt or durable acknowledgement is
/// produced here. The caller must invalidate verified accounting on success,
/// reopen, configuration changes and uncertain publication outcomes.
///
/// Archives retain the exact superseded envelope including its original
/// ingestion time. They are never merged as additional contributions.
pub fn lowerRevisions(a: A, main: *const state.Snapshot, c: *const catalog.Catalog, id: [16]u8, hash: [32]u8, source: []const u8, revisions: []const Revision, time: i64, budget: ?execute.Budget) !Plan {
    if (revisions.len == 0 or revisions.len > 64) return error.InvalidEvents;
    if (c.sources.islandFor(source) == null) return error.UnknownSource;
    const totals = try scan(a, main, c, budget);
    var history = try auditRevisionHistory(main, c, budget);
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    errdefer mutations.deinit();
    var counts: Counts = .{};
    var total_count = totals.count;
    var total_bytes = totals.bytes;
    var buffer: [32768]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&buffer);
    for (revisions, 0..) |r, index| {
        try catalog.checkpoint(budget);
        _ = try validate(r.fact, c);
        if (r.revision == 0 or (r.kind == .delete and r.fact.units != 0) or (r.kind == .reversal and r.fact.units >= 0)) return error.InvalidRevision;
        // At most one version per identity per request; repeated identical
        // entries retain their original duplicate counts on request replay.
        var repeated = false;
        for (revisions[0..index]) |prior| {
            if (!std.mem.eql(u8, prior.fact.event_id, r.fact.event_id)) continue;
            if (prior.revision != r.revision or prior.kind != r.kind or
                prior.fact.metric_version != r.fact.metric_version or prior.fact.units != r.fact.units or
                prior.fact.event_time_ms != r.fact.event_time_ms or !std.mem.eql(u8, prior.fact.metric_id, r.fact.metric_id)) return error.InvalidEvents;
            repeated = true;
            break;
        }
        if (repeated) {
            counts.duplicates += 1;
            continue;
        }
        const k = try key(a, source, r.fact.event_id);
        const prior_bytes = main.get(k);
        if (prior_bytes) |bytes| {
            scratch.reset();
            const prior = try decode(scratch.allocator(), c, k, bytes);
            const prior_revision = try wire.parseDecimal(prior.revision);
            if (r.revision == prior_revision) {
                if (!sameRevision(prior, r)) return error.IdempotencyConflict;
                counts.duplicates += 1;
                continue;
            }
            if (r.revision < prior_revision) {
                // A known historical retry is a duplicate, never a rollback.
                if (main.get(try revisionKey(a, source, r.fact.event_id, r.revision))) |old| {
                    scratch.reset();
                    if (!sameRevision(try decode(scratch.allocator(), c, k, old), r)) return error.IdempotencyConflict;
                    counts.duplicates += 1;
                    continue;
                }
                return error.StaleRevision;
            }
            if (!prior.active) return error.DeletedEvent;
            if ((r.kind == .reversal and !std.mem.eql(u8, prior.kind, "reversal")) or
                (r.kind == .replacement and std.mem.eql(u8, prior.kind, "reversal"))) return error.InvalidRevision;
            const old_key = try revisionKey(a, source, r.fact.event_id, prior_revision);
            if (main.get(old_key)) |old| {
                if (!std.mem.eql(u8, old, bytes)) return error.InvalidEventRecord;
            } else {
                if (history.count == max_revision_records or bytes.len > max_revision_bytes - history.bytes) return error.RevisionLimit;
                history.count += 1;
                history.bytes += bytes.len;
                try mutations.append(.{ .create = .{ .key = old_key, .value = bytes } });
            }
            total_bytes -= bytes.len;
        } else {
            if (total_count == max_events) return error.EventLimit;
            total_count += 1;
        }
        const encoded = try encodeRevision(a, c, source, r, time);
        total_bytes = try admittedBytes(total_bytes, encoded.len);
        try mutations.append(if (prior_bytes == null)
            .{ .create = .{ .key = k, .value = encoded } }
        else
            .{ .put = .{ .key = k, .value = encoded } });
        counts.accepted += 1;
    }
    const rk = try resultKey(a, id);
    if (main.get(rk) != null) return error.IdempotencyConflict;
    const value = try std.json.Stringify.valueAlloc(a, Result{
        .format = "1",
        .logical_hash = &std.fmt.bytesToHex(hash, .lower),
        .source_id = source,
        .accepted = try number(a, counts.accepted),
        .duplicates = try number(a, counts.duplicates),
    }, .{});
    try mutations.append(.{ .create = .{ .key = rk, .value = value } });
    // Never leave a matching-looking hint after a correction. The service's
    // process-local cache must separately invalidate on this mutation route.
    if (main.get(accounting_key) != null) try mutations.append(.{ .delete = accounting_key });
    if (mutations.items.len > max_scan_records - main.count()) return error.ScanLimit;
    try catalog.checkpoint(budget);
    return .{ .mutations = try mutations.toOwnedSlice(), .counts = counts, .total_count = total_count, .total_bytes = total_bytes };
}

pub const ViewKind = union(enum) { scalar, island, bucket: i64 };
pub const ViewQuery = struct {
    metric_id: []const u8,
    metric_version: u32,
    island_id: ?[]const u8 = null,
    required_sources: []const []const u8,
    bounds: @import("windows.zig").Bounds,
    /// Explicit witnessed/query time, never a local-clock correctness decision.
    as_of_ms: i64,
    kind: ViewKind = .scalar,
};
pub const View = struct {
    result: analytics.Result,
    main_head: u64,
    control_head: u64,
    catalog_hash: [32]u8,
    /// These are local snapshot positions, not producer completeness receipts.
    accepted_position: u64,
    query_visible_position: u64,
    warehouse_position: ?u64 = null,
    external_completeness: enum { unknown } = .unknown,

    pub fn deinit(self: *View) void {
        self.result.deinit();
    }
};
fn viewRow(rows: *std.array_list.Managed(analytics.Row), totals: *[analytics.max_rows]i128, k: []const u8, value: i64) !void {
    for (rows.items, 0..) |row, index| if (std.mem.eql(u8, row.key, k)) {
        totals[index] += value;
        return;
    };
    if (rows.items.len == analytics.max_rows) return error.ResultLimit;
    const owned = try rows.allocator.dupe(u8, k);
    errdefer rows.allocator.free(owned);
    totals[rows.items.len] = value;
    try rows.append(.{ .key = owned, .value = 0 });
}

/// One bounded scan over the retained snapshot. Filter after resolving identity
/// so moving a replacement between windows cannot retain its old contribution.
pub fn view(a: A, main: *const state.Snapshot, control_head: u64, c: *const catalog.Catalog, q: ViewQuery, budget: ?execute.Budget) !View {
    return viewWithColumns(a, main, control_head, c, q, budget, null);
}
fn viewWithColumns(a: A, main: *const state.Snapshot, control_head: u64, c: *const catalog.Catalog, q: ViewQuery, budget: ?execute.Budget, columns: ?Columns) !View {
    const d = c.metrics.get(q.metric_id, q.metric_version) orelse return error.UnknownMetric;
    if (q.bounds.start_ms >= q.bounds.end_ms) return error.InvalidBounds;
    if (q.kind == .bucket and q.kind.bucket <= 0) return error.InvalidBucket;
    if (q.island_id) |island| if (!catalog.sources.validId(island)) return error.InvalidSource;
    if (q.required_sources.len > analytics.max_sources) return error.SourceLimit;
    for (q.required_sources, 0..) |source, i| {
        const island = c.sources.islandFor(source) orelse return error.UnknownSource;
        if (q.island_id) |selected| if (!std.mem.eql(u8, selected, island)) return error.InvalidSources;
        for (q.required_sources[0..i]) |prior| if (std.mem.eql(u8, prior, source)) return error.InvalidSources;
    }
    if (main.count() > max_scan_records) return error.ScanLimit;
    try catalog.checkpoint(budget);
    var result: analytics.Result = .{
        .rows = .init(a),
        .definition = d,
        .bounds = q.bounds,
        .as_of_ms = q.as_of_ms,
        .coverage = .{ .expected_sources = @intCast(q.required_sources.len), .covered_sources = 0, .processed_position = main.observed_sequence },
        .snapshot_position = main.observed_sequence,
        .owns_row_keys = true,
    };
    errdefer result.deinit();
    // At most 20,000 signed i64 contributions fit i128. Narrow only the
    // final total so refunds do not cause order-dependent false overflow.
    var totals: [analytics.max_rows]i128 = undefined;
    if (q.kind == .scalar) try viewRow(&result.rows, &totals, d.id, 0);
    var covered: u64 = 0;
    var count: usize = 0;
    var bytes: usize = 0;
    var buffer: [32768]u8 = undefined;
    var scratch = std.heap.FixedBufferAllocator.init(&buffer);
    var it = main.data.iteratorFrom("__rural/event/");
    defer it.deinit();
    while (it.next()) |entry| {
        try catalog.checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, "__rural/event/")) break;
        count += 1;
        if (count > max_events) return error.EventLimit;
        bytes = try admittedBytes(bytes, entry.value.len);
        scratch.reset();
        const s = blk: {
            if (columns) |cols| if (cols.find(entry.key)) |index| {
                if (std.mem.eql(u8, &projectionDigest(entry.value), &cols.hashes[index])) break :blk cols.fact(index);
            };
            break :blk try Fact.fromStored(try decode(scratch.allocator(), c, entry.key, entry.value));
        };
        if (!s.active or !std.mem.eql(u8, s.metric_id, q.metric_id) or s.metric_version != q.metric_version) continue;
        if (q.island_id) |island| if (!std.mem.eql(u8, s.island_id, island)) continue;
        const event_time = s.event_time_ms;
        if (event_time < q.bounds.start_ms or event_time >= q.bounds.end_ms) continue;
        const value = if (d.aggregation == .count) @as(i64, 1) else s.units;
        switch (q.kind) {
            .scalar => try viewRow(&result.rows, &totals, d.id, value),
            .island => try viewRow(&result.rows, &totals, s.island_id, value),
            .bucket => |width| {
                const start = std.math.mul(i64, @divFloor(event_time, width), width) catch return error.Overflow;
                var key_buffer: [32]u8 = undefined;
                try viewRow(&result.rows, &totals, try std.fmt.bufPrint(&key_buffer, "{d}", .{start}), value);
            },
        }
        for (q.required_sources, 0..) |source, i| if (std.mem.eql(u8, source, s.source_id)) {
            covered |= @as(u64, 1) << @as(u6, @intCast(i));
            break;
        };
    }
    try catalog.checkpoint(budget);
    for (result.rows.items, 0..) |*row, index| row.value = std.math.cast(i64, totals[index]) orelse return error.Overflow;
    result.coverage.covered_sources = @intCast(@popCount(covered));
    return .{ .result = result, .main_head = main.head, .control_head = control_head, .catalog_hash = catalogHash(c), .accepted_position = main.observed_sequence, .query_visible_position = main.observed_sequence };
}

pub fn rollingView(a: A, main: *const state.Snapshot, control_head: u64, c: *const catalog.Catalog, q: ViewQuery, rolling: @import("windows.zig").Rolling, budget: ?execute.Budget) !View {
    var resolved = q;
    resolved.bounds = try rolling.bounds(q.as_of_ms);
    return view(a, main, control_head, c, resolved, budget);
}

const Fact = struct {
    source_id: []const u8,
    island_id: []const u8,
    metric_id: []const u8,
    metric_version: u32,
    units: i64,
    event_time_ms: i64,
    active: bool,
    fn fromStored(s: Stored) !Fact {
        return .{ .source_id = s.source_id, .island_id = s.island_id, .metric_id = s.metric_id, .metric_version = std.math.cast(u32, try wire.parseDecimal(s.metric_version)) orelse return error.InvalidEventRecord, .units = try wire.parseSignedInteger(s.units), .event_time_ms = try wire.parseSignedInteger(s.event_time_ms), .active = s.active };
    }
};

/// Bounded immutable column arrays, not a claim of disk-scale vectorized SQL.
/// Keys are sorted and unique; byte hashes bind each cached row to its original
/// envelope. Query S walks only S's identities, using these columns for exact
/// byte matches and decoding changed/new tail envelopes otherwise. A missing
/// identity never contributes, and an old and a new version are never unioned.
const Columns = struct {
    keys: [][]const u8,
    hashes: [][32]u8,
    sources: [][]const u8,
    islands: [][]const u8,
    metrics: [][]const u8,
    versions: []u32,
    units: []i64,
    times: []i64,
    active: []bool,

    fn allocate(a: A, n: usize) !Columns {
        return .{ .keys = try a.alloc([]const u8, n), .hashes = try a.alloc([32]u8, n), .sources = try a.alloc([]const u8, n), .islands = try a.alloc([]const u8, n), .metrics = try a.alloc([]const u8, n), .versions = try a.alloc(u32, n), .units = try a.alloc(i64, n), .times = try a.alloc(i64, n), .active = try a.alloc(bool, n) };
    }
    fn fact(self: Columns, index: usize) Fact {
        return .{ .source_id = self.sources[index], .island_id = self.islands[index], .metric_id = self.metrics[index], .metric_version = self.versions[index], .units = self.units[index], .event_time_ms = self.times[index], .active = self.active[index] };
    }
    fn find(self: Columns, k: []const u8) ?usize {
        var lo: usize = 0;
        var hi = self.keys.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, self.keys[mid], k)) {
                .eq => return mid,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        return null;
    }
    fn validate(self: Columns, a: A, c: *const catalog.Catalog, budget: ?execute.Budget) !void {
        const n = self.keys.len;
        if (n > max_events or self.hashes.len != n or self.sources.len != n or self.islands.len != n or
            self.metrics.len != n or self.versions.len != n or self.units.len != n or self.times.len != n or self.active.len != n) return error.InvalidProjection;
        for (self.keys, 0..) |k, i| {
            try catalog.checkpoint(budget);
            if (i != 0 and !std.mem.lessThan(u8, self.keys[i - 1], k)) return error.InvalidProjection;
            const island = c.sources.islandFor(self.sources[i]) orelse return error.InvalidProjection;
            if (!std.mem.eql(u8, island, self.islands[i]) or c.metrics.get(self.metrics[i], self.versions[i]) == null) return error.InvalidProjection;
            const prefix = try std.fmt.allocPrint(a, "__rural/event/{s}/", .{self.sources[i]});
            if (!std.mem.startsWith(u8, k, prefix) or !catalog.sources.validId(k[prefix.len..])) return error.InvalidProjection;
        }
    }
};
pub const max_projection_bytes = 8 * 1024 * 1024;
const ProjectionManifest = struct {
    format: u32,
    catalog_hash: [32]u8,
    segment_hash: [32]u8,
    branch: u64,
    consumed_head: u64,
    consumed_position: u64,
};
pub const ProjectionPlan = struct {
    mutations: []const state.Mutation,
    expected_head: u64,
    consumed_position: u64,
};
fn projectionDigest(bytes: []const u8) [32]u8 {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &hash, .{});
    return hash;
}
fn projectionKey(a: A, id: []const u8) ![]const u8 {
    if (!catalog.sources.validId(id)) return error.InvalidProjection;
    return std.fmt.allocPrint(a, "__rural/analytics/projection/{s}", .{id});
}
fn segmentKey(a: A, hash: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "__rural/analytics/segment/{s}", .{std.fmt.bytesToHex(hash, .lower)});
}

/// Allocate with a request arena. Commit the segment and manifest together at
/// expected_head, after validating the same configuration read dependency.
/// Only a durable commit makes consumed_position a warehouse position.
pub fn lowerProjection(a: A, main: *const state.Snapshot, c: *const catalog.Catalog, id: []const u8, budget: ?execute.Budget) !ProjectionPlan {
    const manifest_key = try projectionKey(a, id);
    const totals = try scan(a, main, c, budget);
    var columns = try Columns.allocate(a, totals.count);
    var it = main.data.iteratorFrom("__rural/event/");
    defer it.deinit();
    var index: usize = 0;
    while (it.next()) |entry| {
        try catalog.checkpoint(budget);
        if (!std.mem.startsWith(u8, entry.key, "__rural/event/")) break;
        const f = try Fact.fromStored(try decode(a, c, entry.key, entry.value));
        columns.keys[index] = try a.dupe(u8, entry.key);
        columns.hashes[index] = projectionDigest(entry.value);
        columns.sources[index] = f.source_id;
        columns.islands[index] = f.island_id;
        columns.metrics[index] = f.metric_id;
        columns.versions[index] = f.metric_version;
        columns.units[index] = f.units;
        columns.times[index] = f.event_time_ms;
        columns.active[index] = f.active;
        index += 1;
    }
    const encoded = try std.json.Stringify.valueAlloc(a, columns, .{});
    if (encoded.len > max_projection_bytes) return error.ProjectionLimit;
    const hash = projectionDigest(encoded);
    const sk = try segmentKey(a, hash);
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    errdefer mutations.deinit();
    if (main.get(sk)) |prior| {
        if (!std.mem.eql(u8, prior, encoded)) return error.InvalidProjection;
    } else try mutations.append(.{ .create = .{ .key = sk, .value = encoded } });
    const manifest = try std.json.Stringify.valueAlloc(a, ProjectionManifest{ .format = 1, .catalog_hash = catalogHash(c), .segment_hash = hash, .branch = main.branch_id, .consumed_head = main.head, .consumed_position = main.observed_sequence }, .{});
    try mutations.append(if (main.get(manifest_key) == null)
        .{ .create = .{ .key = manifest_key, .value = manifest } }
    else
        .{ .put = .{ .key = manifest_key, .value = manifest } });
    if (mutations.items.len > max_scan_records - main.count()) return error.ScanLimit;
    try catalog.checkpoint(budget);
    return .{ .mutations = try mutations.toOwnedSlice(), .expected_head = main.head, .consumed_position = main.observed_sequence };
}

/// The single retained snapshot pins manifest, immutable columns and required
/// tail together. No caller-supplied completeness position can authorize reuse.
/// Config/branch mismatch and missing/corrupt segments refuse, never claim S.
pub fn projectedView(a: A, main: *const state.Snapshot, control_head: u64, c: *const catalog.Catalog, id: []const u8, q: ViewQuery, budget: ?execute.Budget) !View {
    try catalog.checkpoint(budget);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    const encoded_manifest = main.get(try projectionKey(scratch, id)) orelse return error.ProjectionUnavailable;
    if (encoded_manifest.len > 2048) return error.InvalidProjection;
    const manifest = try std.json.parseFromSliceLeaky(ProjectionManifest, scratch, encoded_manifest, .{});
    if (manifest.format != 1 or manifest.branch != main.branch_id or manifest.consumed_head > main.head or
        manifest.consumed_position > main.observed_sequence or !std.mem.eql(u8, &manifest.catalog_hash, &catalogHash(c))) return error.ProjectionMismatch;
    const encoded = main.get(try segmentKey(scratch, manifest.segment_hash)) orelse return error.ProjectionUnavailable;
    if (encoded.len > max_projection_bytes) return error.ProjectionLimit;
    if (!std.mem.eql(u8, &manifest.segment_hash, &projectionDigest(encoded))) return error.InvalidProjection;
    const columns = try std.json.parseFromSliceLeaky(Columns, scratch, encoded, .{ .max_value_len = 4096 });
    try columns.validate(scratch, c, budget);
    var result = try viewWithColumns(a, main, control_head, c, q, budget, columns);
    result.warehouse_position = manifest.consumed_position;
    return result;
}
