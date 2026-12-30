const std = @import("std");
const rural = @import("rural");
const events = rural.sky_events;
const catalog = rural.sky_catalog;
const state = rural.state_engine;
const windows = rural.analytics_windows;
const A = std.mem.Allocator;
const t = std.testing;

fn config() !catalog.Catalog {
    var c: catalog.Catalog = .{};
    try c.sources.add(.{ .source_id = "a", .island_id = "north" });
    try c.sources.add(.{ .source_id = "b", .island_id = "south" });
    try c.sources.add(.{ .source_id = "missing", .island_id = "north" });
    try c.metrics.add(.{ .id = "money", .version = 1, .source_metric = "money", .aggregation = .sum, .unit = .{ .asset = "TEST", .scale = 2 } });
    try c.metrics.add(.{ .id = "money", .version = 2, .source_metric = "money", .aggregation = .count });
    return c;
}
fn raw(id: []const u8, value: i64, time: i64) events.Raw {
    return .{ .event_id = id, .metric_id = "money", .metric_version = 1, .units = value, .event_time_ms = time };
}
fn query(kind: events.ViewKind) events.ViewQuery {
    return .{ .metric_id = "money", .metric_version = 1, .required_sources = &.{ "a", "b" }, .bounds = .{ .start_ms = 0, .end_ms = 100 }, .as_of_ms = 100, .kind = kind };
}
fn commit(e: *state.Engine, id: u8, plan: events.Plan) !void {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try e.branchHead(1), .mutations = plan.mutations } };
    var prepared = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try e.commit(&prepared);
}
fn insert(a: A, e: *state.Engine, c: *const catalog.Catalog, id: u8, source: []const u8, facts: []const events.Raw) !void {
    var s = try e.snapshot(1);
    defer s.deinit();
    try commit(e, id, try events.lower(a, &s, c, .{id} ** 16, .{id} ** 32, source, facts, id, null));
}
fn revise(a: A, e: *state.Engine, c: *const catalog.Catalog, id: u8, source: []const u8, facts: []const events.Revision) !events.Counts {
    var s = try e.snapshot(1);
    defer s.deinit();
    const plan = try events.lowerRevisions(a, &s, c, .{id} ** 16, .{id} ** 32, source, facts, id, null);
    try commit(e, id, plan);
    return plan.counts;
}
fn expectTotal(a: A, s: *const state.Snapshot, c: *const catalog.Catalog, q: events.ViewQuery, value: i64) !void {
    var v = try events.view(a, s, 7, c, q, null);
    defer v.deinit();
    try t.expectEqual(value, v.result.rows.items[0].value);
}
fn row(v: events.View, key: []const u8) ?i64 {
    for (v.result.rows.items) |r| if (std.mem.eql(u8, r.key, key)) return r.value;
    return null;
}

test "analytics promise replacement 100 to 103 is 103 with immutable prior snapshot" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{raw("report", 100, 10)});
    var held = try e.snapshot(1);
    defer held.deinit();
    _ = try revise(a, &e, &c, 2, "a", &.{.{ .fact = raw("report", 103, 10), .revision = 1 }});
    var now = try e.snapshot(1);
    defer now.deinit();
    try expectTotal(a, &held, &c, query(.scalar), 100);
    try expectTotal(a, &now, &c, query(.scalar), 103);
    try t.expect(now.get("__rural/event-revision/a/report/0") != null);
    try t.expectEqual(events.Counts{ .accepted = 1 }, try events.replay(a, &now, .{2} ** 16, .{2} ** 32));
    try t.expectEqual(@as(i64, 103), (try events.scalar(a, &now, 7, &c, .{ .metric_id = "money", .metric_version = 1, .island_id = "north", .required_sources = &.{"a"}, .start_ms = 0, .end_ms = 100, .as_of_ms = 100 }, null)).value);
}

test "analytics promise duplicates reordered revisions refunds and permanent delete fence" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{raw("report", 100, 10)});
    const first: events.Revision = .{ .fact = raw("report", 103, 10), .revision = 1 };
    try t.expectEqual(events.Counts{ .accepted = 1, .duplicates = 1 }, try revise(a, &e, &c, 2, "a", &.{ first, first }));
    _ = try revise(a, &e, &c, 3, "a", &.{.{ .fact = raw("report", 105, 10), .revision = 3 }});
    try t.expectEqual(events.Counts{ .duplicates = 1 }, try revise(a, &e, &c, 4, "a", &.{first}));
    // Replaying original raw identity must not undo the replacement.
    try insert(a, &e, &c, 5, "a", &.{raw("report", 100, 10)});
    _ = try revise(a, &e, &c, 6, "a", &.{.{ .fact = raw("refund", -5, 15), .revision = 1, .kind = .reversal }});
    var before_delete = try e.snapshot(1);
    defer before_delete.deinit();
    try expectTotal(a, &before_delete, &c, query(.scalar), 100);
    try t.expectError(error.StaleRevision, events.lowerRevisions(a, &before_delete, &c, .{7} ** 16, .{7} ** 32, "a", &.{.{ .fact = raw("report", 104, 10), .revision = 2 }}, 7, null));
    _ = try revise(a, &e, &c, 7, "a", &.{.{ .fact = raw("report", 0, 10), .revision = 4, .kind = .delete }});
    var deleted = try e.snapshot(1);
    defer deleted.deinit();
    try expectTotal(a, &deleted, &c, query(.scalar), -5);
    try t.expectError(error.DeletedEvent, events.lowerRevisions(a, &deleted, &c, .{8} ** 16, .{8} ** 32, "a", &.{.{ .fact = raw("report", 999, 10), .revision = 5 }}, 8, null));
    try t.expectError(error.IdempotencyConflict, events.lowerRevisions(a, &deleted, &c, .{8} ** 16, .{8} ** 32, "a", &.{.{ .fact = raw("report", 999, 10), .revision = 4 }}, 8, null));
}

test "analytics promise grouped buckets late dimension change half open and rolling expiry" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{ raw("start", 100, 0), raw("end", 7, 100) });
    try insert(a, &e, &c, 2, "b", &.{raw("south", 11, 50)});
    _ = try revise(a, &e, &c, 3, "a", &.{.{ .fact = raw("start", 103, -1), .revision = 1 }});
    var s = try e.snapshot(1);
    defer s.deinit();
    var q = query(.island);
    q.bounds.start_ms = -100;
    var groups = try events.view(t.allocator, &s, 7, &c, q, null);
    defer groups.deinit();
    try t.expectEqual(@as(?i64, 103), row(groups, "north"));
    try t.expectEqual(@as(?i64, 11), row(groups, "south"));
    q.kind = .{ .bucket = 50 };
    var buckets = try events.view(t.allocator, &s, 7, &c, q, null);
    defer buckets.deinit();
    try t.expectEqual(@as(?i64, 103), row(buckets, "-50"));
    try t.expectEqual(@as(?i64, null), row(buckets, "0"));
    try t.expectEqual(@as(?i64, 11), row(buckets, "50"));
    try t.expectEqual(@as(?i64, null), row(buckets, "100"));
    q = query(.scalar);
    var initial = try events.rollingView(t.allocator, &s, 7, &c, q, .{ .width_ms = 100, .bucket_ms = 50 }, null);
    defer initial.deinit();
    try t.expectEqual(@as(i64, 11), initial.result.rows.items[0].value);
    q.as_of_ms = 201;
    var expired = try events.rollingView(t.allocator, &s, 7, &c, q, .{ .width_ms = 100, .bucket_ms = 50 }, null);
    defer expired.deinit();
    try t.expectEqual(@as(i64, 0), expired.result.rows.items[0].value);
    try t.expectEqual(initial.main_head, expired.main_head);
    try t.expect(!expired.result.coverage.complete());
}

test "analytics promise zero differs from missing and unknown producer completeness" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{raw("zero", 0, 0)});
    var s = try e.snapshot(1);
    defer s.deinit();
    var q = query(.scalar);
    q.required_sources = &.{"a"};
    var zero = try events.view(t.allocator, &s, 7, &c, q, null);
    defer zero.deinit();
    try zero.result.requireComplete();
    try t.expectEqual(@as(i64, 0), zero.result.rows.items[0].value);
    try t.expectEqual(.unknown, zero.external_completeness);
    try t.expectEqual(@as(?u64, null), zero.warehouse_position);
    q.required_sources = &.{"missing"};
    var missing = try events.view(t.allocator, &s, 7, &c, q, null);
    defer missing.deinit();
    try t.expectError(error.IncompleteCoverage, missing.result.requireComplete());
    q.required_sources = &.{};
    var empty = try events.view(t.allocator, &s, 7, &c, q, null);
    defer empty.deinit();
    try t.expectError(error.IncompleteCoverage, empty.result.requireComplete());
    q.required_sources = &.{ "a", "a" };
    try t.expectError(error.InvalidSources, events.view(t.allocator, &s, 7, &c, q, null));
    q.required_sources = &.{"unknown"};
    try t.expectError(error.UnknownSource, events.view(t.allocator, &s, 7, &c, q, null));
}

test "analytics promise timestamp overflow scheduler catchup and no partial expiry" {
    const rolling: windows.Rolling = .{ .width_ms = 10, .bucket_ms = 1 };
    try t.expectError(error.Overflow, rolling.bounds(std.math.minInt(i64)));
    try t.expectError(error.Overflow, rolling.nextExpiry(std.math.maxInt(i64)));
    var scheduler = try windows.Scheduler.init(rolling, 0);
    try t.expect(try scheduler.expired(std.math.maxInt(i64) - 1));
    try t.expectEqual(std.math.maxInt(i64), scheduler.next_expiry_ms);
    try t.expectError(error.Overflow, scheduler.expired(std.math.maxInt(i64)));
    try t.expectEqual(std.math.maxInt(i64), scheduler.next_expiry_ms);
    try t.expect(!try scheduler.expired(0));
}

fn cancelled(_: ?*anyopaque) anyerror!void {
    return error.Cancelled;
}

test "analytics promise exact overflow cancellation metric isolation and bounded rows" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{ raw("max", std.math.maxInt(i64), 0), raw("one", 1, 0) });
    var s = try e.snapshot(1);
    defer s.deinit();
    try t.expectError(error.Overflow, events.view(t.allocator, &s, 7, &c, query(.scalar), null));
    try t.expectError(error.Overflow, events.view(t.allocator, &s, 7, &c, query(.island), null));
    try t.expectError(error.Overflow, events.view(t.allocator, &s, 7, &c, query(.{ .bucket = 10 }), null));
    try t.expectError(error.Cancelled, events.view(t.allocator, &s, 7, &c, query(.scalar), .{ .checkpoint = cancelled }));
    var q = query(.scalar);
    q.metric_version = 2;
    try expectTotal(a, &s, &c, q, 0);
}

// Independent oracle folds typed input by identity/revision; it never decodes
// stored envelopes, calls production aggregation or subtracts old totals.
const Fact = struct { id: []const u8, revision: u64, value: i64, time: i64, deleted: bool = false };
fn oracle(log: []const Fact, start: i64, end: i64) i64 {
    var sum: i128 = 0;
    for (log, 0..) |f, i| {
        var latest = true;
        for (log, 0..) |other, j| {
            if (std.mem.eql(u8, f.id, other.id) and (other.revision > f.revision or (other.revision == f.revision and j > i))) latest = false;
        }
        if (latest and !f.deleted and f.time >= start and f.time < end) sum += f.value;
    }
    return @intCast(sum);
}

test "analytics promise independent recomputation across 64 correction prefixes" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    var log: [64]Fact = undefined;
    const ids = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g", "h" };
    for (&log, 0..) |*f, i| {
        const revision: u64 = @intCast(i / ids.len + 1);
        const value: i64 = @as(i64, @intCast((i * 37) % 137)) - 40;
        const time: i64 = @as(i64, @intCast((i * 53) % 200)) - 50;
        f.* = .{ .id = ids[i % ids.len], .revision = revision, .value = value, .time = time, .deleted = revision == 8 };
        const r: events.Revision = .{ .fact = raw(f.id, if (f.deleted) 0 else value, time), .revision = revision, .kind = if (f.deleted) .delete else .replacement };
        _ = try revise(a, &e, &c, @intCast(i + 1), "a", &.{r});
        if (i % 16 == 0) {
            var base = try e.snapshot(1);
            defer base.deinit();
            const p = try events.lowerProjection(a, &base, &c, "oracle", null);
            try commit(&e, @intCast(80 + i / 16), .{ .mutations = p.mutations, .counts = .{}, .total_count = 0, .total_bytes = 0 });
        }
        var s = try e.snapshot(1);
        defer s.deinit();
        try expectTotal(a, &s, &c, query(.scalar), oracle(log[0 .. i + 1], 0, 100));
        var projected = try events.projectedView(t.allocator, &s, 7, &c, "oracle", query(.scalar), null);
        defer projected.deinit();
        try t.expectEqual(oracle(log[0 .. i + 1], 0, 100), projected.result.rows.items[0].value);
        try t.expect(projected.warehouse_position.? < projected.query_visible_position);
        var buckets = try events.view(t.allocator, &s, 7, &c, query(.{ .bucket = 25 }), null);
        defer buckets.deinit();
        for (0..4) |bucket| {
            var key: [32]u8 = undefined;
            const start: i64 = @intCast(bucket * 25);
            const actual = row(buckets, try std.fmt.bufPrint(&key, "{d}", .{start})) orelse 0;
            try t.expectEqual(oracle(log[0 .. i + 1], start, start + 25), actual);
        }
    }
}

fn dbCommit(db: *rural.database.Database, id: u8, plan: events.Plan, head: u64) !void {
    const status = try db.status();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = plan.mutations } };
    _ = try db.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}

test "analytics promise durable correction restart replay and stale transaction fence" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    {
        var db = try rural.database.Database.open(t.allocator, t.io, tmp.dir, "analytics", options);
        defer db.close();
        var empty = try db.snapshot(1, (try db.status()).context);
        defer empty.deinit();
        try dbCommit(&db, 1, try events.lower(a, &empty, &c, .{1} ** 16, .{1} ** 32, "a", &.{raw("report", 100, 10)}, 1, null), empty.head);
        var old = try db.snapshot(1, (try db.status()).context);
        defer old.deinit();
        const plan = try events.lowerRevisions(a, &old, &c, .{2} ** 16, .{2} ** 32, "a", &.{.{ .fact = raw("report", 103, 10), .revision = 1 }}, 2, null);
        try dbCommit(&db, 2, plan, old.head);
        try t.expectError(error.HeadConflict, dbCommit(&db, 3, plan, old.head));
        try expectTotal(a, &old, &c, query(.scalar), 100);
    }
    var db = try rural.database.Database.open(t.allocator, t.io, tmp.dir, "analytics", options);
    defer db.close();
    var s = try db.snapshot(1, (try db.status()).context);
    defer s.deinit();
    try expectTotal(a, &s, &c, query(.scalar), 103);
    try t.expectEqual(events.Counts{ .accepted = 1 }, try events.replay(a, &s, .{2} ** 16, .{2} ** 32));
    const duplicate = try events.lowerRevisions(a, &s, &c, .{4} ** 16, .{4} ** 32, "a", &.{.{ .fact = raw("report", 103, 10), .revision = 1 }}, 4, null);
    try t.expectEqual(events.Counts{ .duplicates = 1 }, duplicate.counts);
}

test "analytics promise 201st bucket and negative timestamp boundary reject cleanly" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    for (0..4) |batch| {
        var facts: [64]events.Raw = undefined;
        const len = @min(64, 201 - batch * 64);
        for (facts[0..len], 0..) |*f, i| {
            const n = batch * 64 + i;
            f.* = raw(try std.fmt.allocPrint(a, "event{d}", .{n}), 1, @intCast(n));
        }
        try insert(a, &e, &c, @intCast(batch + 1), "a", facts[0..len]);
    }
    var s = try e.snapshot(1);
    defer s.deinit();
    var q = query(.{ .bucket = 1 });
    q.bounds.end_ms = 201;
    try t.expectError(error.ResultLimit, events.view(t.allocator, &s, 7, &c, q, null));
    q.bounds.end_ms = 200;
    var allowed = try events.view(t.allocator, &s, 7, &c, q, null);
    defer allowed.deinit();
    try t.expectEqual(@as(usize, 200), allowed.result.rows.items.len);
    try insert(a, &e, &c, 5, "a", &.{raw("negative", 1, std.math.minInt(i64))});
    var negative = try e.snapshot(1);
    defer negative.deinit();
    q.bounds = .{ .start_ms = std.math.minInt(i64), .end_ms = std.math.minInt(i64) + 1 };
    q.kind = .{ .bucket = 3 };
    try t.expectError(error.Overflow, events.view(t.allocator, &negative, 7, &c, q, null));
}

fn allocationView(a: A, s: *const state.Snapshot, c: *const catalog.Catalog) !void {
    var v = try events.view(a, s, 7, c, query(.{ .bucket = 10 }), null);
    defer v.deinit();
}
fn allocationRevision(a: A, s: *const state.Snapshot, c: *const catalog.Catalog) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    _ = try events.lowerRevisions(arena.allocator(), s, c, .{2} ** 16, .{2} ** 32, "a", &.{.{ .fact = raw("one", 103, 10), .revision = 1 }}, 2, null);
}

test "analytics promise allocation failures release grouped keys and revision plans" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{ raw("one", 100, 10), raw("two", 20, 20), raw("three", 30, 20) });
    var s = try e.snapshot(1);
    defer s.deinit();
    try t.checkAllAllocationFailures(t.allocator, allocationView, .{ &s, &c });
    try t.checkAllAllocationFailures(t.allocator, allocationRevision, .{ &s, &c });
}

test "analytics promise forged archive invalid revisions and cancellation fail before admission" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{raw("one", 100, 10)});
    var s = try e.snapshot(1);
    defer s.deinit();
    const invalid = [_]events.Revision{
        .{ .fact = raw("one", 103, 10), .revision = 0 },
        .{ .fact = raw("one", 103, 10), .revision = 1, .kind = .delete },
        .{ .fact = raw("one", 103, 10), .revision = 1, .kind = .reversal },
    };
    for (invalid) |r| try t.expectError(error.InvalidRevision, events.lowerRevisions(a, &s, &c, .{2} ** 16, .{2} ** 32, "a", &.{r}, 2, null));
    try t.expectError(error.InvalidRevision, events.lowerRevisions(a, &s, &c, .{2} ** 16, .{2} ** 32, "a", &.{.{ .fact = raw("one", -3, 10), .revision = 1, .kind = .reversal }}, 2, null));
    const valid: events.Revision = .{ .fact = raw("one", 103, 10), .revision = 1 };
    try t.expectError(error.Cancelled, events.lowerRevisions(a, &s, &c, .{2} ** 16, .{2} ** 32, "a", &.{valid}, 2, .{ .checkpoint = cancelled }));
    try t.expectEqual(@as(u64, 1), try e.branchHead(1));
    try commit(&e, 3, .{ .mutations = &.{.{ .create = .{ .key = "__rural/event-revision/a/one/0", .value = "{}" } }}, .counts = .{}, .total_count = 0, .total_bytes = 0 });
    var forged = try e.snapshot(1);
    defer forged.deinit();
    try t.expectError(error.InvalidEventRecord, events.lowerRevisions(a, &forged, &c, .{4} ** 16, .{4} ** 32, "a", &.{valid}, 4, null));
}

test "analytics promise projection and tail pin replacements deletes and new identities once" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{ raw("report", 100, 10), raw("deleted", 9, 10) });
    var original = try e.snapshot(1);
    defer original.deinit();
    const plan = try events.lowerProjection(a, &original, &c, "daily", null);
    try t.expectError(error.ProjectionUnavailable, events.projectedView(t.allocator, &original, 7, &c, "daily", query(.scalar), null));
    try commit(&e, 2, .{ .mutations = plan.mutations, .counts = .{}, .total_count = 0, .total_bytes = 0 });
    var held = try e.snapshot(1);
    defer held.deinit();
    _ = try revise(a, &e, &c, 3, "a", &.{
        .{ .fact = raw("report", 103, 60), .revision = 1 },
        .{ .fact = raw("deleted", 0, 10), .revision = 1, .kind = .delete },
        .{ .fact = raw("refund", -3, 60), .revision = 1, .kind = .reversal },
    });
    try insert(a, &e, &c, 4, "b", &.{raw("new", 11, 10)});
    var s = try e.snapshot(1);
    defer s.deinit();
    var v = try events.projectedView(t.allocator, &s, 7, &c, "daily", query(.scalar), null);
    defer v.deinit();
    try t.expectEqual(@as(i64, 111), v.result.rows.items[0].value);
    try t.expectEqual(original.observed_sequence, v.warehouse_position.?);
    try t.expectEqual(s.observed_sequence, v.query_visible_position);
    try t.expectEqual(s.observed_sequence, v.accepted_position);
    var old = try events.projectedView(t.allocator, &held, 7, &c, "daily", query(.scalar), null);
    defer old.deinit();
    try t.expectEqual(@as(i64, 109), old.result.rows.items[0].value);
    var buckets = try events.projectedView(t.allocator, &s, 7, &c, "daily", query(.{ .bucket = 50 }), null);
    defer buckets.deinit();
    try t.expectEqual(@as(?i64, 11), row(buckets, "0"));
    try t.expectEqual(@as(?i64, 100), row(buckets, "50"));
    var changed = c;
    changed.metrics.entries[0].unit.?.scale = 3;
    try t.expectError(error.ProjectionMismatch, events.projectedView(t.allocator, &s, 7, &changed, "daily", query(.scalar), null));
    // A corrupt segment cannot authorize either totals or a warehouse cut.
    try commit(&e, 5, .{ .mutations = &.{.{ .put = .{ .key = plan.mutations[0].create.key, .value = "{}" } }}, .counts = .{}, .total_count = 0, .total_bytes = 0 });
    var corrupt = try e.snapshot(1);
    defer corrupt.deinit();
    try t.expectError(error.InvalidProjection, events.projectedView(t.allocator, &corrupt, 7, &c, "daily", query(.scalar), null));
    // Retained readers still hold the original segment after publication.
    var retained = try events.projectedView(t.allocator, &held, 7, &c, "daily", query(.scalar), null);
    defer retained.deinit();
    try t.expectEqual(@as(i64, 109), retained.result.rows.items[0].value);
}

test "analytics promise projection manifest and columns survive durable restart with tail" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    {
        var db = try rural.database.Database.open(t.allocator, t.io, tmp.dir, "projection", options);
        defer db.close();
        var empty = try db.snapshot(1, (try db.status()).context);
        defer empty.deinit();
        try dbCommit(&db, 1, try events.lower(a, &empty, &c, .{1} ** 16, .{1} ** 32, "a", &.{raw("report", 100, 10)}, 1, null), empty.head);
        var base = try db.snapshot(1, (try db.status()).context);
        defer base.deinit();
        const p = try events.lowerProjection(a, &base, &c, "daily", null);
        try dbCommit(&db, 2, .{ .mutations = p.mutations, .counts = .{}, .total_count = 0, .total_bytes = 0 }, p.expected_head);
        var published = try db.snapshot(1, (try db.status()).context);
        defer published.deinit();
        const correction = try events.lowerRevisions(a, &published, &c, .{3} ** 16, .{3} ** 32, "a", &.{.{ .fact = raw("report", 103, 10), .revision = 1 }}, 3, null);
        try dbCommit(&db, 3, correction, published.head);
    }
    var reopened = try rural.database.Database.open(t.allocator, t.io, tmp.dir, "projection", options);
    defer reopened.close();
    var s = try reopened.snapshot(1, (try reopened.status()).context);
    defer s.deinit();
    var v = try events.projectedView(t.allocator, &s, 7, &c, "daily", query(.scalar), null);
    defer v.deinit();
    try t.expectEqual(@as(i64, 103), v.result.rows.items[0].value);
    try t.expectEqual(@as(?u64, 1), v.warehouse_position);
    try t.expectEqual(@as(u64, 3), v.query_visible_position);
}

fn allocationProjection(a: A, s: *const state.Snapshot, c: *const catalog.Catalog) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    _ = try events.lowerProjection(arena.allocator(), s, c, "allocation", null);
}
fn allocationProjectedView(a: A, s: *const state.Snapshot, c: *const catalog.Catalog) !void {
    var v = try events.projectedView(a, s, 7, c, "allocation", query(.{ .bucket = 10 }), null);
    defer v.deinit();
}

test "analytics promise projection allocation failures missing segment and foreign branch refuse" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{ raw("one", 100, 10), raw("two", 20, 20) });
    var base = try e.snapshot(1);
    defer base.deinit();
    try t.checkAllAllocationFailures(t.allocator, allocationProjection, .{ &base, &c });
    const p = try events.lowerProjection(a, &base, &c, "allocation", null);
    try commit(&e, 2, .{ .mutations = p.mutations, .counts = .{}, .total_count = 0, .total_bytes = 0 });
    var s = try e.snapshot(1);
    defer s.deinit();
    try t.checkAllAllocationFailures(t.allocator, allocationProjectedView, .{ &s, &c });
    var foreign = s.clone();
    defer foreign.deinit();
    foreign.branch_id = 2;
    try t.expectError(error.ProjectionMismatch, events.projectedView(t.allocator, &foreign, 7, &c, "allocation", query(.scalar), null));
    try commit(&e, 3, .{ .mutations = &.{.{ .delete = p.mutations[0].create.key }}, .counts = .{}, .total_count = 0, .total_bytes = 0 });
    var missing = try e.snapshot(1);
    defer missing.deinit();
    try t.expectError(error.ProjectionUnavailable, events.projectedView(t.allocator, &missing, 7, &c, "allocation", query(.scalar), null));
}

test "analytics promise raw format two bytes remain compatible before revision activation" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{raw("one", 100, 10)});
    var s = try e.snapshot(1);
    defer s.deinit();
    const stored = s.get("__rural/event/a/one").?;
    try t.expectEqualStrings("{\"format\":\"2\",\"source_id\":\"a\",\"island_id\":\"north\",\"event_id\":\"one\",\"metric_id\":\"money\",\"metric_version\":\"1\",\"source_metric\":\"money\",\"unit\":{\"asset\":\"TEST\",\"scale\":\"2\"},\"units\":\"100\",\"event_time_ms\":\"10\",\"ingested_at_ms\":\"1\",\"active\":true,\"kind\":\"raw\"}", stored);
}

test "analytics promise refund cancellation narrows final total independent of key order" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try config();
    var e = try state.Engine.init(t.allocator, .{});
    defer e.deinit();
    try insert(a, &e, &c, 1, "a", &.{ raw("a", std.math.maxInt(i64), 10), raw("b", 1, 10) });
    _ = try revise(a, &e, &c, 2, "a", &.{.{ .fact = raw("z", -1, 10), .revision = 1, .kind = .reversal }});
    var s = try e.snapshot(1);
    defer s.deinit();
    const log = [_]Fact{
        .{ .id = "a", .revision = 0, .value = std.math.maxInt(i64), .time = 10 },
        .{ .id = "b", .revision = 0, .value = 1, .time = 10 },
        .{ .id = "z", .revision = 1, .value = -1, .time = 10 },
    };
    const expected = oracle(&log, 0, 100);
    try expectTotal(a, &s, &c, query(.scalar), expected);
    var buckets = try events.view(t.allocator, &s, 7, &c, query(.{ .bucket = 50 }), null);
    defer buckets.deinit();
    try t.expectEqual(@as(?i64, expected), row(buckets, "0"));
    try t.expectEqual(expected, (try events.scalar(a, &s, 7, &c, .{ .metric_id = "money", .metric_version = 1, .island_id = "north", .required_sources = &.{"a"}, .start_ms = 0, .end_ms = 100, .as_of_ms = 100 }, null)).value);
}
