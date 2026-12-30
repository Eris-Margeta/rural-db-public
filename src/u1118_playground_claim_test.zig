//! Real-engine translations of the playground's Create, Ingest, Retry and Oracle scenarios.
const std = @import("std");
const rural = @import("rural");
const db = rural.database;
const state = rural.state_engine;
const Application = rural.service_application.Application;
const Event = rural.sky_producer.Event;
const t = std.testing;
const a = t.allocator;
const io = t.io;

const options: db.Options = .{
    .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
};

const notebook: state.Entry = .{
    .key = "products/notebook",
    .value =
    \\{"title":"Field notebook","price_minor":1900,"currency":"EUR","stock":24}
    ,
};
const atlas: state.Entry = .{
    .key = "projects/atlas",
    .value =
    \\{"name":"Atlas","stage":"preview"}
    ,
};
const review: state.Entry = .{
    .key = "tasks/review",
    .value =
    \\{"title":"Review the launch","status":"open","owner":"Atlas"}
    ,
};

fn batch(owner: *db.Database, id: state.RequestId, head: u64, mutations: []const state.Mutation) !db.CommitResult {
    const status = try owner.status();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations } };
    return owner.transact(status.store_id, .{
        .context = status.context,
        .receipt_epoch = status.receipt_epoch,
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
}

fn seedDocuments(owner: *db.Database) !u64 {
    const result = try batch(owner, @splat(2), 0, &.{ .{ .create = notebook }, .{ .create = atlas } });
    return result.receipt.head;
}

fn expectRollback(owner: *db.Database, head: u64, mutations: []const state.Mutation, expected: anyerror) !void {
    const id = [1]u8{0} ** 15 ++ [1]u8{1};
    const before = try owner.status();
    var journal = try owner.captureLog();
    defer journal.deinit();

    try t.expectError(expected, batch(owner, id, head, mutations));

    const after = try owner.status();
    try t.expectEqual(before.sequence, after.sequence);
    try t.expectEqual(before.receipts, after.receipts);
    try t.expectEqual(null, try owner.receipt(after.store_id, after.receipt_epoch, id, after.context));
    var current = try owner.captureLog();
    defer current.deinit();
    try t.expectEqualSlices(u8, journal.bytes, current.bytes);
    var snap = try owner.snapshot(1, after.context);
    defer snap.deinit();
    try t.expectEqual(head, snap.head);
    try t.expectEqual(@as(usize, 2), snap.count());
    try t.expectEqualStrings(notebook.value, snap.get(notebook.key) orelse return error.MissingNotebook);
    try t.expectEqualStrings(atlas.value, snap.get(atlas.key) orelse return error.MissingAtlas);
    try t.expectEqual(null, snap.get(review.key));
}

test "playground C121: late missing delete rolls back the Create preset" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    const head = try seedDocuments(&owner);
    try expectRollback(&owner, head, &.{ .{ .create = review }, .{ .delete = "missing/record" } }, error.MissingRecord);
}

test "playground C121: late duplicate create rolls back an earlier deletion and create" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    const head = try seedDocuments(&owner);
    try expectRollback(&owner, head, &.{ .{ .delete = atlas.key }, .{ .create = review }, .{ .create = notebook } }, error.RecordExists);
}

test "playground C121: corrected batch can use the same head and request ID" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    const head = try seedDocuments(&owner);
    try expectRollback(&owner, head, &.{ .{ .create = review }, .{ .delete = "missing/record" } }, error.MissingRecord);

    const committed = try batch(&owner, [1]u8{0} ** 15 ++ [1]u8{1}, head, &.{.{ .create = review }});
    try t.expect(!committed.replayed);
    try t.expectEqual(head + 1, committed.receipt.head);
    var snap = try owner.snapshot(1, (try owner.status()).context);
    defer snap.deinit();
    try t.expectEqual(@as(usize, 3), snap.count());
    try t.expectEqualStrings(review.value, snap.get(review.key) orelse return error.MissingReview);
}

const Value = std.json.Value;
const signup: Event = .{
    .event_id = "signup-100",
    .metric_id = "signup-r17",
    .metric_version = "1",
    .units = "1",
    .event_time_ms = "50",
    .kind = "raw",
};

fn seedEvent(id: []const u8) Event {
    var event = signup;
    event.event_id = id;
    return event;
}

fn field(value: Value, name: []const u8) !Value {
    if (value != .object) return error.ExpectedObject;
    return value.object.get(name) orelse error.MissingField;
}

fn expectOk(reply: Value) !Value {
    if (!(try field(reply, "ok")).bool) {
        std.debug.print("playground scenario rejected: {f}\n", .{std.json.fmt(reply, .{})});
        return error.ScenarioRejected;
    }
    return field(reply, "result");
}

fn call(app: *Application, scratch: std.mem.Allocator, id: u8, route: rural.service_loopback.Route, branch: u64, operation: []const u8, args: anytype) !Value {
    const status = try app.database.status();
    const head = if (branch == 2) (try app.database.branchInfo(branch, status.context)).head else null;
    const body = try std.json.Stringify.valueAlloc(scratch, .{
        .protocol = "rural.prototype/2",
        .store_id = std.fmt.bytesToHex(status.store_id, .lower),
        .session_id = std.fmt.bytesToHex(app.session_id, .lower),
        .receipt_epoch = if (route == .command) try std.fmt.allocPrint(scratch, "{d}", .{status.receipt_epoch}) else null,
        .request_id = std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        .branch_id = if (branch == 2) "2" else "1",
        .expected_head = if (head) |value| try std.fmt.allocPrint(scratch, "{d}", .{value}) else null,
        .operation = operation,
        .arguments = args,
    }, .{ .emit_null_optional_fields = false });
    const response = try Application.dispatch(app, .{
        .allocator = scratch,
        .io = io,
        .body = body,
        .route = route,
        .principal_id = "owner",
        .can_write = true,
        .deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(10) }),
    });
    return std.json.parseFromSliceLeaky(Value, scratch, response.body, .{});
}

fn ingest(app: *Application, scratch: std.mem.Allocator, id: u8, source: []const u8, events: []const Event) !Value {
    return call(app, scratch, id, .command, 1, "ingest_events", .{ .source_id = source, .events = events });
}

fn expectIngest(reply: Value, accepted: []const u8, duplicates: []const u8, replayed: bool) !void {
    const result = try expectOk(reply);
    try t.expectEqualStrings(accepted, (try field(result, "accepted")).string);
    try t.expectEqualStrings(duplicates, (try field(result, "duplicates")).string);
    try t.expectEqual(replayed, (try field(result, "replayed")).bool);
}

fn seedEvents(app: *Application, scratch: std.mem.Allocator) !void {
    try rural.service_profile.bootstrap(app.database);
    _ = try expectOk(try call(app, scratch, 1, .command, 2, "register_source", .{ .source_id = "fixture", .island_id = "atlas" }));
    _ = try expectOk(try call(app, scratch, 2, .command, 2, "register_source", .{ .source_id = "website", .island_id = "atlas" }));
    _ = try expectOk(try call(app, scratch, 3, .command, 2, "define_metric", .{
        .id = signup.metric_id,
        .version = signup.metric_version,
        .source_metric = "raw",
        .aggregation = "count",
    }));
    try expectIngest(try ingest(app, scratch, 4, "fixture", &.{ seedEvent("E041"), seedEvent("E042"), seedEvent("E043") }), "3", "0", false);
}

fn expectCount(app: *Application, scratch: std.mem.Allocator, expected: []const u8) !void {
    const reply = try call(app, scratch, 99, .query, 1, "analytics", .{
        .metric_id = signup.metric_id,
        .metric_version = signup.metric_version,
        .island_id = "atlas",
        .required_sources = &.{ "fixture", "website" },
        .as_of_ms = "100",
        .start_ms = "0",
        .end_ms = "100",
    });
    try t.expectEqualStrings(expected, (try field(try expectOk(reply), "value")).string);
}

const signup_request: state.RequestId = @splat(5);

fn signupReceipt(owner: *db.Database, id: state.RequestId) !state.Receipt {
    const status = try owner.status();
    return (try owner.receipt(status.store_id, status.receipt_epoch, id, status.context)) orelse error.MissingReceipt;
}

test "playground C122: exact ingest retry returns its original receipt and count" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app: Application = .{ .database = &owner, .session_id = @splat(1), .checkpoint_options = .{ .enabled = false } };
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try seedEvents(&app, scratch);
    try expectCount(&app, scratch, "3");
    const first = try ingest(&app, scratch, 5, "website", &.{signup});
    try expectIngest(first, "1", "0", false);
    try expectCount(&app, scratch, "4");
    const before = try owner.status();

    const retry = try ingest(&app, scratch, 5, "website", &.{signup});
    try expectIngest(retry, "1", "0", true);
    try t.expectEqualStrings(
        try std.json.Stringify.valueAlloc(scratch, try field(first, "receipt"), .{}),
        try std.json.Stringify.valueAlloc(scratch, try field(retry, "receipt"), .{}),
    );
    try expectCount(&app, scratch, "4");
    const after = try owner.status();
    try t.expectEqual(before.sequence, after.sequence);
    try t.expectEqual(before.receipts, after.receipts);
}

test "playground C122: same event in a fresh request preserves count but has a fresh receipt" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app: Application = .{ .database = &owner, .session_id = @splat(1), .checkpoint_options = .{ .enabled = false } };
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try seedEvents(&app, scratch);
    try expectIngest(try ingest(&app, scratch, 5, "website", &.{signup}), "1", "0", false);
    try expectCount(&app, scratch, "4");
    const first = try signupReceipt(&owner, signup_request);

    try expectIngest(try ingest(&app, scratch, 6, "website", &.{signup}), "0", "1", false);
    const duplicate = try signupReceipt(&owner, @splat(6));
    try t.expectEqual(first.sequence + 1, duplicate.sequence);
    try t.expectEqual(first, try signupReceipt(&owner, signup_request));
    try expectCount(&app, scratch, "4");
}

test "playground C122: changed content under the same event identity is refused" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "store", options);
    defer owner.close();
    var app: Application = .{ .database = &owner, .session_id = @splat(1), .checkpoint_options = .{ .enabled = false } };
    defer app.deinitLeases();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try seedEvents(&app, scratch);
    try expectIngest(try ingest(&app, scratch, 5, "website", &.{signup}), "1", "0", false);
    const before = try owner.status();

    var changed = signup;
    changed.units = "2";
    const conflict = try ingest(&app, scratch, 6, "website", &.{changed});
    try t.expectEqual(false, (try field(conflict, "ok")).bool);
    try t.expectEqualStrings("idempotency_conflict", (try field(try field(conflict, "error"), "code")).string);
    try expectCount(&app, scratch, "4");
    const after = try owner.status();
    try t.expectEqual(before.sequence, after.sequence);
    try t.expectEqual(before.receipts, after.receipts);
}
