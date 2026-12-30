const std = @import("std");
const rural = @import("rural");
const events = rural.sky_events;
const state = rural.state_engine;
const catalog = rural.sky_catalog;

fn fixtureCatalog() !catalog.Catalog {
    var c: catalog.Catalog = .{};
    try c.sources.add(.{ .source_id = "site", .island_id = "home" });
    try c.metrics.add(.{ .id = "visits", .version = 1, .source_metric = "pageview", .aggregation = .count });
    return c;
}

fn apply(e: *state.Engine, id: u8, command: state.Command) !void {
    var prepared = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try e.commit(&prepared);
}

fn commit(e: *state.Engine, id: u8, mutations: []const state.Mutation) !void {
    return apply(e, id, .{ .batch = .{ .branch_id = 1, .expected_head = try e.branchHead(1), .mutations = mutations } });
}

const Totals = struct { count: usize = 0, bytes: usize = 0 };

/// This oracle knows only the authoritative namespace, not the accounting API.
fn authoritativeTotals(snapshot: *const state.Snapshot) Totals {
    var totals: Totals = .{};
    var it = snapshot.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, "__rural/event/")) continue;
        totals.count += 1;
        totals.bytes += entry.value.len;
    }
    return totals;
}

fn assertSummary(snapshot: *const state.Snapshot, expected: Totals) !void {
    const encoded = snapshot.get(events.accounting_key) orelse return error.MissingSummary;
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, encoded, .{});
    defer parsed.deinit();
    const object = parsed.value.object;
    try std.testing.expectEqualStrings("1", object.get("format").?.string);
    try std.testing.expectEqual(@as(u64, 1), try std.fmt.parseInt(u64, object.get("branch").?.string, 10));
    try std.testing.expect(try std.fmt.parseInt(u64, object.get("base_head").?.string, 10) < snapshot.head);
    try std.testing.expect(try std.fmt.parseInt(u64, object.get("base_sequence").?.string, 10) < snapshot.observed_sequence);
    try std.testing.expectEqual(expected.count, try std.fmt.parseInt(usize, object.get("count").?.string, 10));
    try std.testing.expectEqual(expected.bytes, try std.fmt.parseInt(usize, object.get("bytes").?.string, 10));
}

test "PF05 authoritative oracle agrees with atomic accounting across inserts and duplicates" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    for (0..24) |i| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var before = try engine.snapshot(1);
        defer before.deinit();
        const event_id = try std.fmt.allocPrint(a, "event-{d}", .{i / 2});
        const raw: events.Raw = .{ .event_id = event_id, .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = @intCast(i / 2) };
        var verified_before = try events.verifyAccounting(a, &before, &c, null);
        defer verified_before.deinit();
        try std.testing.expectEqual(events.catalogHash(&c), verified_before.catalog_hash);
        var resumed = try events.resumeAccounting(&before, &c, verified_before.count, verified_before.bytes);
        defer resumed.deinit();
        try std.testing.expectEqual(@as(usize, 0), resumed.audited_events);
        try std.testing.expectEqual(verified_before.stored_status, resumed.stored_status);
        try std.testing.expectEqual(verified_before.count, resumed.count);
        try std.testing.expectEqual(verified_before.bytes, resumed.bytes);
        const plan = try events.lowerVerified(a, &verified_before, &c, .{@as(u8, @intCast(i + 1))} ** 16, .{@as(u8, @intCast(i + 31))} ** 32, "site", &.{raw}, 100, null);
        const resumed_plan = try events.lowerVerified(a, &resumed, &c, .{@as(u8, @intCast(i + 1))} ** 16, .{@as(u8, @intCast(i + 31))} ** 32, "site", &.{raw}, 100, null);
        try std.testing.expectEqualDeep(plan, resumed_plan);
        try std.testing.expectEqual(@as(u32, @intFromBool(i % 2 == 0)), plan.counts.accepted);
        try std.testing.expectEqual(@as(u32, @intFromBool(i % 2 == 1)), plan.counts.duplicates);
        try commit(&engine, @intCast(i + 1), plan.mutations);
        var after = try engine.snapshot(1);
        defer after.deinit();
        const expected = authoritativeTotals(&after);
        try std.testing.expectEqual(expected.count, plan.total_count);
        try std.testing.expectEqual(expected.bytes, plan.total_bytes);
        try std.testing.expectEqual(i / 2 + 1, expected.count);
        try assertSummary(&after, expected);
        var verified = try events.verifyAccounting(a, &after, &c, null);
        defer verified.deinit();
        try std.testing.expectEqual(events.AccountingStatus.matching, verified.stored_status);
        try std.testing.expectEqual(expected.count, verified.count);
        try std.testing.expectEqual(expected.bytes, verified.bytes);
    }
}

test "PF05 resumed proof enforces event and byte caps and ignores forged summary totals" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    try std.testing.expectError(error.EventLimit, events.resumeAccounting(&snap, &c, events.max_events + 1, 0));
    try std.testing.expectError(error.DecodedByteLimit, events.resumeAccounting(&snap, &c, 0, events.max_encoded_bytes + 1));
    var event_full = try events.resumeAccounting(&snap, &c, events.max_events, 0);
    defer event_full.deinit();
    var byte_full = try events.resumeAccounting(&snap, &c, 0, events.max_encoded_bytes);
    defer byte_full.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const raw: events.Raw = .{ .event_id = "new", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 };
    const direct = try events.lower(arena.allocator(), &snap, &c, .{2} ** 16, .{2} ** 32, "site", &.{raw}, 1, null);
    try std.testing.expectEqual(@as(usize, 2), direct.mutations.len);
    try std.testing.expectEqual(@as(usize, 1), direct.total_count);
    try std.testing.expectEqual(direct.mutations[0].create.value.len, direct.total_bytes);
    try std.testing.expectError(error.EventLimit, events.lowerVerified(arena.allocator(), &event_full, &c, .{1} ** 16, .{1} ** 32, "site", &.{raw}, 1, null));
    try std.testing.expectError(error.DecodedByteLimit, events.lowerVerified(arena.allocator(), &byte_full, &c, .{1} ** 16, .{1} ** 32, "site", &.{raw}, 1, null));
    const forged = try std.fmt.allocPrint(arena.allocator(), "{{\"format\":\"1\",\"branch\":\"1\",\"base_head\":\"0\",\"base_sequence\":\"0\",\"catalog_hash\":\"{s}\",\"count\":\"1\",\"bytes\":\"7\"}}", .{std.fmt.bytesToHex(events.catalogHash(&c), .lower)});
    try commit(&engine, 1, &.{.{ .create = .{ .key = events.accounting_key, .value = forged } }});
    var current = try engine.snapshot(1);
    defer current.deinit();
    var audited = try events.verifyAccounting(arena.allocator(), &current, &c, null);
    defer audited.deinit();
    try std.testing.expectEqual(events.AccountingStatus.stale, audited.stored_status);
    try std.testing.expectEqual(@as(usize, 0), audited.count);
    var resumed = try events.resumeAccounting(&current, &c, audited.count, audited.bytes);
    defer resumed.deinit();
    try std.testing.expectEqual(events.AccountingStatus.stale, resumed.stored_status);
    try std.testing.expectEqual(@as(usize, 0), resumed.audited_events);
}

test "PF05 resumed proof retains the whole-main-record scan cap" {
    // This cap fixture has 100,001 nodes; the non-instrumented allocator keeps
    // the correctness test below the shared build's memory ceiling.
    var engine = try state.Engine.init(std.heap.smp_allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    for (0..events.max_scan_records + 1) |i| {
        var key_buffer: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&key_buffer, "ordinary/{d}", .{i});
        const next = try snap.data.put(key, "x");
        snap.data.deinit();
        snap.data = next;
    }
    try std.testing.expectEqual(events.max_scan_records + 1, snap.count());
    try std.testing.expectError(error.ScanLimit, events.resumeAccounting(&snap, &c, 0, 0));
    try std.testing.expectError(error.ScanLimit, events.verifyAccounting(std.testing.allocator, &snap, &c, null));
}

test "PF05 stale or corrupt hint never hides raw mutation and retained root stays independent" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var empty = try engine.snapshot(1);
    defer empty.deinit();
    const raw: events.Raw = .{ .event_id = "event-1", .metric_id = "visits", .metric_version = 1, .units = 3, .event_time_ms = 5 };
    var verified_empty = try events.verifyAccounting(a, &empty, &c, null);
    defer verified_empty.deinit();
    const first = try events.lowerVerified(a, &verified_empty, &c, .{1} ** 16, .{2} ** 32, "site", &.{raw}, 9, null);
    try commit(&engine, 1, first.mutations);
    var snap = try engine.snapshot(1);
    var held = try events.verifyAccounting(a, &snap, &c, null);
    snap.deinit();
    defer held.deinit();
    const duplicate = try events.lowerVerified(a, &held, &c, .{2} ** 16, .{3} ** 32, "site", &.{raw}, 10, null);
    try std.testing.expectEqual(@as(u32, 1), duplicate.counts.duplicates);
    try std.testing.expectEqual(@as(usize, 2), duplicate.mutations.len);
    var changed = c;
    changed.metrics.entries[0].source_metric = "other";
    try std.testing.expectError(error.AccountingCatalogChanged, events.lowerVerified(a, &held, &changed, .{3} ** 16, .{4} ** 32, "site", &.{raw}, 10, null));

    try commit(&engine, 2, &.{.{ .delete = "__rural/event/site/event-1" }});
    var stale = try engine.snapshot(1);
    defer stale.deinit();
    var verified = try events.verifyAccounting(a, &stale, &c, null);
    defer verified.deinit();
    try std.testing.expectEqual(events.AccountingStatus.stale, verified.stored_status);
    try std.testing.expectEqual(@as(usize, 0), verified.count);
    const repaired = try events.lowerVerified(a, &verified, &c, .{4} ** 16, .{5} ** 32, "site", &.{raw}, 10, null);
    try std.testing.expectEqual(@as(u32, 1), repaired.counts.accepted);
    try commit(&engine, 3, repaired.mutations);
    var after = try engine.snapshot(1);
    defer after.deinit();
    try assertSummary(&after, authoritativeTotals(&after));
    const stored = after.get("__rural/event/site/event-1") orelse return error.MissingEvent;
    const tampered = try a.dupe(u8, stored);
    const units_marker = "\"units\":\"3\"";
    const units_at = std.mem.indexOf(u8, tampered, units_marker) orelse return error.MissingUnits;
    tampered[units_at + "\"units\":\"".len] = '4';
    try commit(&engine, 4, &.{.{ .put = .{ .key = "__rural/event/site/event-1", .value = tampered } }});
    var changed_event = try engine.snapshot(1);
    defer changed_event.deinit();
    var changed_view = try events.verifyAccounting(a, &changed_event, &c, null);
    defer changed_view.deinit();
    // Totals alone still agree; exact lookup detects the changed content.
    try std.testing.expectEqual(events.AccountingStatus.matching, changed_view.stored_status);
    try std.testing.expectError(error.IdempotencyConflict, events.lowerVerified(a, &changed_view, &c, .{5} ** 16, .{6} ** 32, "site", &.{raw}, 11, null));
    try commit(&engine, 5, &.{.{ .put = .{ .key = events.accounting_key, .value = "broken" } }});
    var corrupt = try engine.snapshot(1);
    defer corrupt.deinit();
    var revalidated = try events.verifyAccounting(a, &corrupt, &c, null);
    defer revalidated.deinit();
    try std.testing.expectEqual(events.AccountingStatus.malformed, revalidated.stored_status);
    try std.testing.expectEqual(@as(usize, 1), revalidated.count);
}

test "PF05 summary names predecessor even when another branch advances global sequence" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var empty = try engine.snapshot(1);
    defer empty.deinit();
    var first_view = try events.verifyAccounting(a, &empty, &c, null);
    defer first_view.deinit();
    const raw: events.Raw = .{ .event_id = "one", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 };
    const first = try events.lowerVerified(a, &first_view, &c, .{1} ** 16, .{1} ** 32, "site", &.{raw}, 1, null);
    try commit(&engine, 1, first.mutations);
    try apply(&engine, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
    try apply(&engine, 3, .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{.{ .create = .{ .key = "side", .value = "x" } }} } });
    var main = try engine.snapshot(1);
    defer main.deinit();
    try std.testing.expectEqual(@as(u64, 1), main.head);
    try std.testing.expectEqual(@as(u64, 3), main.observed_sequence);
    var view = try events.verifyAccounting(a, &main, &c, null);
    defer view.deinit();
    const second: events.Raw = .{ .event_id = "two", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 2 };
    const plan = try events.lowerVerified(a, &view, &c, .{4} ** 16, .{4} ** 32, "site", &.{second}, 4, null);
    try commit(&engine, 4, plan.mutations);
    var after = try engine.snapshot(1);
    defer after.deinit();
    try std.testing.expectEqual(@as(u64, 4), after.head);
    const bytes = after.get(events.accounting_key) orelse return error.MissingSummary;
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("1", parsed.value.object.get("base_head").?.string);
    try std.testing.expectEqualStrings("3", parsed.value.object.get("base_sequence").?.string);
    try assertSummary(&after, authoritativeTotals(&after));
}

test "PF05 public lower preserves admission error order before audit" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    try commit(&engine, 1, &.{.{ .create = .{ .key = "__rural/event/site/broken", .value = "legacy" } }});
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    const raw: events.Raw = .{ .event_id = "one", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 };
    try std.testing.expectError(error.InvalidEvents, events.lower(std.testing.allocator, &snap, &c, .{2} ** 16, .{2} ** 32, "site", &.{}, 1, null));
    try std.testing.expectError(error.UnknownSource, events.lower(std.testing.allocator, &snap, &c, .{2} ** 16, .{2} ** 32, "unknown", &.{raw}, 1, null));
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.UnsupportedLegacyData, events.lower(arena.allocator(), &snap, &c, .{2} ** 16, .{2} ** 32, "site", &.{raw}, 1, null));
}

test "PF05 accounting survives journal reopen and request replay keeps original counts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "accounting", options);
    defer db.close();
    var c = try fixtureCatalog();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const request_id = [_]u8{7} ** 16;
    const logical_hash = [_]u8{8} ** 32;
    const raw: events.Raw = .{ .event_id = "original", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 };
    const context = (try db.status()).context;
    var initial = try db.snapshot(1, context);
    var view = try events.verifyAccounting(a, &initial, &c, null);
    initial.deinit();
    const plan = try events.lowerVerified(a, &view, &c, request_id, logical_hash, "site", &.{raw}, 1, null);
    view.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = plan.mutations } };
    const request: state.Request = .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = context, .request_id = request_id, .request_hash = state.Engine.hashCommand(command), .command = command };
    const first = try db.transact(db.store_id, request);
    try std.testing.expect(!first.replayed);
    db.close();
    db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "accounting", options);
    var after = try db.snapshot(1, (try db.status()).context);
    defer after.deinit();
    try assertSummary(&after, authoritativeTotals(&after));
    var recovered = try events.verifyAccounting(a, &after, &c, null);
    defer recovered.deinit();
    try std.testing.expectEqual(events.AccountingStatus.matching, recovered.stored_status);
    try std.testing.expectEqual(events.Counts{ .accepted = 1, .duplicates = 0 }, try events.replay(a, &after, request_id, logical_hash));
    const retry = try db.transact(db.store_id, request);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(first.receipt.sequence, retry.receipt.sequence);
}

fn allocationExercise(allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var view = try events.verifyAccounting(arena.allocator(), &snapshot, &c, null);
    defer view.deinit();
    _ = try events.lowerVerified(arena.allocator(), &view, &c, .{1} ** 16, .{1} ** 32, "site", &.{.{ .event_id = "a", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 }}, 1, null);
}

test "PF05 verified preparation rolls back allocation failures" {
    try allocationExercise(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationExercise, .{});
}

const Checkpoints = struct {
    count: usize = 0,
    fn tick(context: ?*anyopaque) anyerror!void {
        const self: *Checkpoints = @ptrCast(@alignCast(context.?));
        self.count += 1;
    }
    fn budget(self: *Checkpoints) rural.query_execute.Budget {
        return .{ .context = self, .checkpoint = tick };
    }
};

fn workCounts(event_count: usize, unrelated_count: usize) !struct { audit: usize, prepare: usize } {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const unrelated = try a.alloc(state.Mutation, unrelated_count + 1);
    for (unrelated[0..unrelated_count], 0..) |*mutation, i| {
        mutation.* = .{ .create = .{ .key = try std.fmt.allocPrint(a, "aaa/{d}", .{i}), .value = "unrelated" } };
    }
    unrelated[unrelated_count] = .{ .create = .{ .key = "zzz/sentinel", .value = "unrelated" } };
    try commit(&engine, 240, unrelated);
    for (0..event_count) |i| {
        var before = try engine.snapshot(1);
        defer before.deinit();
        const event_id = try std.fmt.allocPrint(a, "id-{d}", .{i});
        const raw: events.Raw = .{ .event_id = event_id, .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = @intCast(i) };
        const plan = try events.lower(a, &before, &c, .{@as(u8, @intCast(i + 1))} ** 16, .{1} ** 32, "site", &.{raw}, 1, null);
        try commit(&engine, @intCast(i + 1), plan.mutations);
    }
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var audit: Checkpoints = .{};
    var verified = try events.verifyAccounting(a, &snapshot, &c, audit.budget());
    defer verified.deinit();
    var prepare: Checkpoints = .{};
    _ = try events.lowerVerified(a, &verified, &c, .{200} ** 16, .{2} ** 32, "site", &.{.{ .event_id = "new", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 }}, 1, prepare.budget());
    return .{ .audit = audit.count, .prepare = prepare.count };
}

test "PF05 audit visits event history once while verified preparation work stays bounded" {
    const small = try workCounts(1, 1);
    const unrelated = try workCounts(1, 128);
    const large = try workCounts(16, 128);
    try std.testing.expectEqual(@as(usize, 4), small.audit); // start + event + first non-event + finish
    try std.testing.expectEqual(small.audit, unrelated.audit);
    try std.testing.expectEqual(@as(usize, 15), large.audit - unrelated.audit);
    try std.testing.expectEqual(@as(usize, 1), small.prepare);
    try std.testing.expectEqual(small.prepare, unrelated.prepare);
    try std.testing.expectEqual(small.prepare, large.prepare);
}

test "PF05 plan from an old root cannot publish after a main-branch predecessor" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var c = try fixtureCatalog();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var original = try engine.snapshot(1);
    defer original.deinit();
    var view = try events.verifyAccounting(a, &original, &c, null);
    defer view.deinit();
    const plan = try events.lowerVerified(a, &view, &c, .{1} ** 16, .{1} ** 32, "site", &.{.{ .event_id = "new", .metric_id = "visits", .metric_version = 1, .units = 1, .event_time_ms = 1 }}, 1, null);
    try commit(&engine, 2, &.{.{ .create = .{ .key = "other", .value = "x" } }});
    const stale: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = original.head, .mutations = plan.mutations } };
    try std.testing.expectError(error.HeadConflict, engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{1} ** 16, .request_hash = state.Engine.hashCommand(stale), .command = stale }));
    var now = try engine.snapshot(1);
    defer now.deinit();
    try std.testing.expect(now.get(events.accounting_key) == null);
    try std.testing.expect(now.get("__rural/event/site/new") == null);
}
