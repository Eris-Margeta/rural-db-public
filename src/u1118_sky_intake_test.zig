//! Local owner intake, fixture intake, and producer spool regression tests.
const std = @import("std");
const db = @import("engine/database.zig");
const Application = @import("service/application.zig").Application;
const profile = @import("service/profile.zig");
const catalog = @import("sky/catalog.zig");
const durable = @import("sky/durable.zig");
const events = @import("sky/events.zig");
const intake = @import("sky/intake.zig");
const Outbox = @import("sky/outbox.zig").Outbox;
const partition = @import("sky/partition.zig");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Value = std.json.Value;

const options: db.Options = .{
    .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
};
const batch_limit = 64; // Documented local producer and intake batch size.
const Event = @import("client/producer.zig").Event;
const event: Event = .{
    .event_id = "visit",
    .metric_id = "views",
    .metric_version = "1",
    .units = "7",
    .event_time_ms = "50",
    .kind = "raw",
};
const fixture_event: intake.Event = .{
    .source_id = "site",
    .event_id = "visit",
    .metric = "views",
    .units = 7,
    .event_time_ms = 50,
};

fn localApp(owner: *db.Database) Application {
    return .{ .database = owner, .session_id = @splat(1), .checkpoint_options = .{ .enabled = false } };
}

fn command(scratch: std.mem.Allocator, app: *Application, id: u8, operation: []const u8, branch: u64, args: anytype) ![]const u8 {
    const status = try app.database.status();
    const head = if (branch == 2) (try app.database.branchInfo(branch, status.context)).head else null;
    return std.json.Stringify.valueAlloc(scratch, .{
        .protocol = "rural.prototype/2",
        .store_id = std.fmt.bytesToHex(status.store_id, .lower),
        .session_id = std.fmt.bytesToHex(app.session_id, .lower),
        .receipt_epoch = try std.fmt.allocPrint(scratch, "{d}", .{status.receipt_epoch}),
        .request_id = std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        .branch_id = if (branch == 2) "2" else "1",
        .expected_head = if (head) |value| try std.fmt.allocPrint(scratch, "{d}", .{value}) else null,
        .operation = operation,
        .arguments = args,
    }, .{ .emit_null_optional_fields = false });
}

fn batch(scratch: std.mem.Allocator, app: *Application, id: u8, rows: []const Event) ![]const u8 {
    return command(scratch, app, id, "ingest_events", 1, .{ .source_id = "site", .events = rows });
}

fn send(scratch: std.mem.Allocator, app: *Application, context_io: std.Io, body: []const u8) !Value {
    const response = try Application.dispatch(app, .{
        .allocator = scratch,
        .io = context_io,
        .body = body,
        .route = .command,
        .principal_id = "owner",
        .can_write = true,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
    });
    return std.json.parseFromSliceLeaky(Value, scratch, response.body, .{});
}

fn field(value: Value, name: []const u8) !Value {
    if (value != .object) return error.TestExpectedObject;
    return value.object.get(name) orelse return error.TestMissingField;
}

fn expectOk(reply: Value) !void {
    if (!(try field(reply, "ok")).bool) {
        std.debug.print("unexpected intake error: {s}\n", .{(try field(try field(reply, "error"), "code")).string});
        return error.TestUnexpectedIntakeError;
    }
}

fn configure(scratch: std.mem.Allocator, app: *Application) !void {
    try profile.bootstrap(app.database);
    const source = try command(scratch, app, 1, "register_source", 2, .{ .source_id = "site", .island_id = "local" });
    try expectOk(try send(scratch, app, io, source));
    const metric = try command(scratch, app, 2, "define_metric", 2, .{ .id = "views", .version = "1", .source_metric = "raw", .aggregation = "count" });
    try expectOk(try send(scratch, app, io, metric));
}

fn expectCounts(reply: Value, accepted: []const u8, duplicates: []const u8, replayed: bool) !void {
    try expectOk(reply);
    const result = try field(reply, "result");
    try t.expectEqualStrings(accepted, (try field(result, "accepted")).string);
    try t.expectEqualStrings(duplicates, (try field(result, "duplicates")).string);
    try t.expectEqual(replayed, (try field(result, "replayed")).bool);
}

fn expectRefused(scratch: std.mem.Allocator, app: *Application, body: []const u8, code: []const u8) !void {
    const before = try app.database.status();
    const head = (try app.database.branchInfo(1, before.context)).head;
    const reply = try send(scratch, app, io, body);
    try t.expectEqual(false, (try field(reply, "ok")).bool);
    try t.expectEqualStrings(code, (try field(try field(reply, "error"), "code")).string);
    const after = try app.database.status();
    try t.expectEqual(before.sequence, after.sequence);
    try t.expectEqual(before.receipts, after.receipts);
    try t.expectEqual(head, (try app.database.branchInfo(1, after.context)).head);
}

fn visitCount(owner: *db.Database, start: i64, end: i64) !i64 {
    var c: catalog.Catalog = .{};
    try c.sources.add(.{ .source_id = "site", .island_id = "local" });
    try c.metrics.add(.{ .id = "views", .version = 1, .source_metric = "raw", .aggregation = .count });
    const status = try owner.status();
    const control = try owner.branchInfo(2, status.context);
    var snap = try owner.snapshot(1, status.context);
    defer snap.deinit();
    const result = try events.scalar(a, &snap, control.head, &c, .{
        .metric_id = "views",
        .metric_version = 1,
        .island_id = "local",
        .required_sources = &.{"site"},
        .as_of_ms = 300,
        .start_ms = start,
        .end_ms = end,
    }, null);
    return result.value;
}

test "local Sky rejects an oversized event body before journal admission" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try configure(scratch, &app);
    const valid = try batch(scratch, &app, 3, &.{event});
    // A complete JSON command padded with legal trailing JSON whitespace.
    const body = try scratch.alloc(u8, 1024 * 1024 + 1);
    @memcpy(body[0..valid.len], valid);
    @memset(body[valid.len..], ' ');
    try expectRefused(scratch, &app, body, "limit_exceeded");
}

test "local Sky rejects an empty body and an empty event batch" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try profile.bootstrap(&owner);
    try expectRefused(scratch, &app, "", "invalid_request");
    try expectRefused(scratch, &app, try batch(scratch, &app, 3, &.{}), "invalid_request");
}

test "local Sky rejects invalid UTF-8 inside an event body" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try configure(scratch, &app);
    const body = try scratch.dupe(u8, try batch(scratch, &app, 3, &.{event}));
    const offset = (std.mem.indexOf(u8, body, "\"visit\"") orelse return error.TestMissingEvent) + 1;
    body[offset] = 0xff;
    try expectRefused(scratch, &app, body, "invalid_request");
    try t.expectEqual(@as(i64, 0), try visitCount(&owner, 0, 100));
}

test "local Sky deduplicates event IDs within and across requests with one analytic effect" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try configure(scratch, &app);
    try expectCounts(try send(scratch, &app, io, try batch(scratch, &app, 3, &.{ event, event })), "1", "1", false);
    try expectCounts(try send(scratch, &app, io, try batch(scratch, &app, 4, &.{event})), "0", "1", false);

    var changed = event;
    changed.units = "8";
    var fresh = event;
    fresh.event_id = "fresh";
    try expectRefused(scratch, &app, try batch(scratch, &app, 5, &.{ fresh, changed }), "idempotency_conflict");
    try t.expectEqual(@as(i64, 1), try visitCount(&owner, 0, 100));
}

test "persisted outbox replays the original durable receipt after append before ack" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    const id = std.fmt.bytesToHex([_]u8{3} ** 16, .lower);
    var payload: []const u8 = undefined;
    const first = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, "store", options);
        defer owner.close();
        var app = localApp(&owner);
        defer app.deinitLeases();
        try configure(scratch, &app);
        payload = try batch(scratch, &app, 3, &.{event});
        var box = Outbox.init(a);
        defer box.deinit();
        try box.enqueue(&id, payload);
        try box.save(io, tmp.dir, "producer.outbox");
        const reply = try send(scratch, &app, io, box.first().?.payload);
        try expectCounts(reply, "1", "0", false);
        // Discard both live owners here, before the producer can acknowledge.
        break :blk reply;
    };

    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    const recovered = try owner.status();
    var journal_before = try owner.captureLog();
    defer journal_before.deinit();
    try t.expectEqual(@as(i64, 1), try visitCount(&owner, 0, 100));
    var box = try Outbox.load(a, io, tmp.dir, "producer.outbox");
    defer box.deinit();
    const pending = box.first() orelse return error.TestMissingPending;
    try t.expectEqualStrings(&id, pending.request_id);
    try t.expectEqualStrings(payload, pending.payload);
    const replay = try send(scratch, &app, io, pending.payload);
    try expectCounts(replay, "1", "0", true);
    for ([_][]const u8{ "request_id", "committed_head", "durable_position", "logical_request_hash", "engine_command_hash" }) |name| {
        const expected = try field(try field(first, "receipt"), name);
        const actual = try field(try field(replay, "receipt"), name);
        try t.expectEqualStrings(expected.string, actual.string);
    }
    const after = try owner.status();
    try t.expectEqual(recovered.sequence, after.sequence);
    try t.expectEqual(recovered.receipts, after.receipts);
    var journal_after = try owner.captureLog();
    defer journal_after.deinit();
    try t.expectEqualSlices(u8, journal_before.bytes, journal_after.bytes);
    try t.expectEqual(@as(i64, 1), try visitCount(&owner, 0, 100));
    try box.acknowledge((try field(replay, "request_id")).string);
    try box.save(io, tmp.dir, "producer.outbox");
    var drained = try Outbox.load(a, io, tmp.dir, "producer.outbox");
    defer drained.deinit();
    try t.expect(drained.first() == null);
}

fn intakeClock(comptime milliseconds: i64) std.Io {
    const Override = struct {
        fn now(userdata: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
            if (clock == .real) return .fromNanoseconds(@as(i96, milliseconds) * std.time.ns_per_ms);
            return io.vtable.now(userdata, clock);
        }
        const vtable = blk: {
            var copy = io.vtable.*;
            copy.now = now;
            break :blk copy;
        };
    };
    return .{ .userdata = io.userdata, .vtable = &Override.vtable };
}

test "local Sky keeps commit order and event-time windows when the wall clock regresses" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try configure(scratch, &app);

    const first = try send(scratch, &app, intakeClock(200), try batch(scratch, &app, 3, &.{event}));
    try expectCounts(first, "1", "0", false);
    const before = try owner.status();
    var earlier = event;
    earlier.event_id = "earlier";
    earlier.event_time_ms = "-50";
    const second = try send(scratch, &app, intakeClock(100), try batch(scratch, &app, 4, &.{ event, earlier }));
    try expectCounts(second, "1", "1", false);
    const after = try owner.status();
    try t.expectEqual(before.sequence + 1, after.sequence);

    var snap = try owner.snapshot(1, after.context);
    defer snap.deinit();
    for ([_][]const u8{ "visit", "earlier" }, [_][]const u8{ "200", "100" }) |event_id, expected| {
        const key = try std.fmt.allocPrint(scratch, "__rural/event/site/{s}", .{event_id});
        const bytes = snap.get(key) orelse return error.TestMissingEvent;
        const stored = try std.json.parseFromSliceLeaky(Value, scratch, bytes, .{});
        try t.expectEqualStrings(expected, (try field(stored, "ingested_at_ms")).string);
    }
    try t.expectEqual(@as(i64, 1), try visitCount(&owner, -100, 0));
    try t.expectEqual(@as(i64, 1), try visitCount(&owner, 0, 100));
}

test "Sky partition routing handles signed key extremes and rejects an overflowing divisor" {
    const min = std.math.minInt(i64);
    const max = std.math.maxInt(i64);
    try t.expectEqual(min, (try partition.route(min, 1, 1, 1, null)).partition_key);
    try t.expectEqual(max, (try partition.route(max, 1, 1, 1, null)).partition_key);
    try t.expectEqual(@as(i64, -2), (try partition.route(min, max, 1, 1, null)).partition_key);
    try t.expectError(error.InvalidWindow, partition.route(min, -1, 1, 1, null));
}

test "local Sky accepts 64 events and atomically refuses 65 with limit_exceeded" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app = localApp(&owner);
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try configure(scratch, &app);
    var rows: [batch_limit + 1]Event = undefined;
    for (&rows, 0..) |*row, i| {
        row.* = event;
        row.event_id = try std.fmt.allocPrint(scratch, "visit-{d}", .{i});
    }
    try expectRefused(scratch, &app, try batch(scratch, &app, 3, &rows), "limit_exceeded");
    try t.expectEqual(@as(i64, 0), try visitCount(&owner, 0, 100));
    try expectCounts(try send(scratch, &app, io, try batch(scratch, &app, 3, rows[0..batch_limit])), "64", "0", false);
    try t.expectEqual(@as(i64, batch_limit), try visitCount(&owner, 0, 100));
    try expectRefused(scratch, &app, try batch(scratch, &app, 4, &rows), "limit_exceeded");
    try t.expectEqual(@as(i64, batch_limit), try visitCount(&owner, 0, 100));
}

test "synchronous fixture intake keeps all three positions equal on duplicate and refusal" {
    var registry: intake.Sources.Registry = .{};
    try registry.add(.{ .source_id = "site", .island_id = "local" });
    var fixture = intake.Intake.init(a, &registry);
    defer fixture.deinit();
    const positions: intake.Positions = .{ .accepted = 1, .query_visible = 1, .projection = 1 };
    try t.expectEqual(intake.Outcome{ .accepted = positions }, try fixture.accept(fixture_event));
    try t.expectEqual(intake.Outcome{ .duplicate = positions }, try fixture.accept(fixture_event));

    var invalid = fixture_event;
    for ([_][]const u8{ "", "\xff", "x" ** 161 }) |id| {
        invalid.event_id = id;
        try t.expectError(error.InvalidEvent, fixture.accept(invalid));
    }
    try t.expectEqual(positions, fixture.positions());
    try t.expectEqual(@as(i64, 7), fixture.total("views", "local"));
}

test "synchronous fixture intake refuses a new event beyond its fact limit" {
    var registry: intake.Sources.Registry = .{};
    try registry.add(.{ .source_id = "site", .island_id = "local" });
    const ids = try a.alloc([8]u8, intake.max_facts);
    defer a.free(ids);
    var fixture = intake.Intake.init(a, &registry);
    defer fixture.deinit();

    var row = fixture_event;
    row.units = 1;
    for (ids, 0..) |*id, index| {
        row.event_id = try std.fmt.bufPrint(id, "{d}", .{index});
        const result = try fixture.accept(row);
        try t.expect(result == .accepted);
    }
    const full: intake.Positions = .{
        .accepted = intake.max_facts,
        .query_visible = intake.max_facts,
        .projection = intake.max_facts,
    };
    try t.expectEqual(intake.Outcome{ .duplicate = full }, try fixture.accept(row));
    row.event_id = "overflow";
    try t.expectError(error.LimitExceeded, fixture.accept(row));
    try t.expectEqual(full, fixture.positions());
    try t.expectEqual(@as(i64, intake.max_facts), fixture.total("views", "local"));
}

test "legacy durable Sky rejects a malformed batch before fencing the valid event" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var registry: intake.Sources.Registry = .{};
    try registry.add(.{ .source_id = "site", .island_id = "local" });
    var invalid = fixture_event;
    for ([_][]const u8{ "", "\xff", "x" ** 161 }) |id| {
        invalid.event_id = id;
        try t.expectError(error.InvalidEvent, durable.commit(a, &owner, &registry, @splat(1), 0, &.{ fixture_event, invalid }));
        try t.expectEqual(@as(u64, 0), (try owner.status()).sequence);
    }
    const first = try durable.commit(a, &owner, &registry, @splat(1), 0, &.{fixture_event});
    try t.expectEqual(@as(usize, 1), first.accepted);
    const replay = try durable.commit(a, &owner, &registry, @splat(1), 0, &.{fixture_event});
    try t.expect(replay.replayed);
    try t.expectEqual(first.receipt.sequence, replay.receipt.sequence);
    try t.expectError(error.DuplicateEvent, durable.commit(a, &owner, &registry, @splat(2), first.receipt.head, &.{fixture_event}));
    const status = try owner.status();
    try t.expectEqual(first.receipt.sequence, status.sequence);
    var snap = try owner.snapshot(1, status.context);
    defer snap.deinit();
    try t.expectEqual(@as(usize, 1), snap.count());
    try t.expect(snap.get("__rural/event/site/visit") != null);
}
