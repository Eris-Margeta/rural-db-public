const std = @import("std");
const rural = @import("rural");
const oracle = @import("reference_state");
const builtin = @import("builtin");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Namespace = rural.documents.Namespace;
const Allocator = std.mem.Allocator;
// The two profile commits and the schema commit precede the model sequence.
const schema_head: u64 = 3;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";

const Request = struct {
    id: u8,
    head: ?u64 = null,
    operation: []const u8,
    args: []const u8,
};

fn send(a: Allocator, app: *App, namespace: Namespace, req: Request) !Value {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const admission = if (req.head) |head| try std.fmt.allocPrint(scratch, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ head, namespace.receipt_epoch }) else "";
    const body = try std.fmt.allocPrint(scratch, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ rural.product_contracts.protocol, std.fmt.bytesToHex(namespace.incarnation, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{req.id} ** 16, .lower), admission, req.operation, req.args });
    const response = try App.dispatch(app, .{
        .allocator = scratch,
        .io = std.testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (req.head == null) .query else .command,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.json.parseFromSliceLeaky(Value, a, response.body, .{ .allocate = .alloc_always });
}

fn expectOk(reply: Value) !void {
    if (!reply.object.get("ok").?.bool) {
        std.debug.print("API failure \"{f}\"\n", .{std.zig.fmtString(reply.object.get("error").?.object.get("code").?.string)});
        return error.TestUnexpectedResult;
    }
}

fn expectErrorCode(reply: Value, code: []const u8) !void {
    try std.testing.expect(!reply.object.get("ok").?.bool);
    try std.testing.expect(std.mem.eql(u8, code, reply.object.get("error").?.object.get("code").?.string));
}

fn decimal(object: Value, name: []const u8) !u64 {
    return rural.product_wire.parseDecimal(object.object.get(name).?.string);
}

fn expectReplay(reply: Value, original: Value) !void {
    try expectOk(reply);
    try std.testing.expect(reply.object.get("result").?.object.get("replayed").?.bool);
    const receipt = reply.object.get("receipt").?.object;
    try std.testing.expectEqual(original.object.count(), receipt.count());
    var fields = original.object.iterator();
    while (fields.next()) |field| {
        const actual = receipt.get(field.key_ptr.*) orelse return error.MissingReceiptField;
        try std.testing.expect(std.mem.eql(u8, field.value_ptr.string, actual.string));
    }
}

fn currentRecord(a: Allocator, app: *App, namespace: Namespace, id: u8) !oracle.Record {
    const record_id = try std.fmt.allocPrint(a, "r{d}", .{id});
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"{s}\"}}", .{record_id});
    const reply = try send(a, app, namespace, .{ .id = 240 + id, .operation = "get", .args = args });
    try expectOk(reply);
    const result = reply.object.get("result").?;
    if (result != .null) return .{
        .present = true,
        .value = result.object.get("body").?.object.get("title").?.string,
        .revision = try decimal(result, "revision"),
    };

    // The public read hides tombstones. Verify the retained revision at its key.
    var snapshot = try app.database.snapshot(1, (try app.database.status()).context);
    defer snapshot.deinit();
    const key = try rural.document.key(a, "notes", record_id);
    const bytes = snapshot.get(key) orelse return .{};
    const stored = try rural.document.decode(a, bytes);
    try std.testing.expect(rural.document.matchesAddress(stored.header, "notes", record_id));
    try std.testing.expect(stored.header.deleted);
    return .{ .revision = stored.header.revision };
}

fn stateMatches(expected: oracle.Record, actual: oracle.Record) bool {
    return expected.present == actual.present and expected.revision == actual.revision and
        std.mem.eql(u8, expected.value, actual.value);
}

fn mismatchMessage(a: Allocator, seed: u64, index: usize, id: usize, expected: oracle.Record, actual: oracle.Record) ![]u8 {
    return std.fmt.allocPrint(a, "state-sequence mismatch seed=0x{x} operation={d} source=\"{f}\" zig=\"{f}\" id={d} " ++
        "expected=({},{d},\"{f}\") actual=({},{d},\"{f}\")", .{
        seed,
        index,
        std.zig.fmtString(@src().file),
        std.zig.fmtString(builtin.zig_version_string),
        id,
        expected.present,
        expected.revision,
        std.zig.fmtString(expected.value),
        actual.present,
        actual.revision,
        std.zig.fmtString(actual.value),
    });
}

fn compareModel(app: *App, namespace: Namespace, model: *const oracle.State, seed: u64, index: usize) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for (0..4) |id| {
        const expected = model.get(@intCast(id));
        const actual = try currentRecord(arena.allocator(), app, namespace, @intCast(id));
        if (!stateMatches(expected, actual)) {
            const message = try mismatchMessage(arena.allocator(), seed, index, id, expected, actual);
            std.debug.print("{s}\n", .{message});
            return error.TestExpectedEqual;
        }
    }
}

test "comparison rejects an intentionally wrong expected fixture" {
    try std.testing.expect(!stateMatches(.{ .present = true, .value = "expected", .revision = 1 }, .{ .present = true, .value = "wrong", .revision = 1 }));
    try std.testing.expect(!stateMatches(.{ .revision = 2 }, .{}));
}

test "state sequence diagnostics quote hostile fixture text" {
    const hostile: oracle.Record = .{ .present = true, .revision = 1, .value = "line\n\x1b\"" };
    const rendered = try mismatchMessage(std.testing.allocator, 0, 0, 0, hostile, hostile);
    defer std.testing.allocator.free(rendered);
    try std.testing.expect(std.mem.endsWith(u8, rendered,
        \\expected=(true,1,"line\n\x1b\"") actual=(true,1,"line\n\x1b\"")
    ));
}

test "fixed-seed document sequences agree with independent model across reopen and retry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    defer app.awaitPeriodicCheckpoint();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const original = try db.status();
    const namespace: Namespace = .{ .incarnation = original.store_id, .receipt_epoch = original.receipt_epoch };
    const schema_reply = try send(a, &app, namespace, .{ .id = 200, .head = 0, .operation = "define_schema", .args = schema });
    try expectOk(schema_reply);
    try std.testing.expectEqual(schema_head, try decimal(schema_reply.object.get("receipt").?, "committed_head"));

    var model: oracle.State = .{};
    const initial_seed: u64 = 0x726f7572616c;
    var seq = initial_seed;
    var request_id: u8 = 1;
    var saved: [12]struct { request: Request, receipt: Value } = undefined;
    for (0..24) |index| {
        seq = seq *% 6364136223846793005 +% 1442695040888963407;
        const id: u8 = @intCast((seq >> 32) % 4);
        const prior = model.get(id);
        const kind: oracle.Kind = if (!prior.present) .create else if ((seq & 1) == 0) .replace else .delete;
        const value = try std.fmt.allocPrint(a, "v{d}", .{index});
        const op: oracle.Operation = .{ .kind = kind, .id = id, .value = value, .expected_revision = prior.revision };
        const ops = [_]oracle.Operation{op};
        const head = schema_head + model.head;
        const expected = try model.apply(.{ .id = request_id, .expected_head = model.head, .operations = &ops });
        const operation: []const u8 = switch (kind) {
            .create => "create",
            .replace => "replace",
            .delete => "delete",
        };
        const args = switch (kind) {
            .create => try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"r{d}\",\"body\":{{\"title\":\"{s}\"}}}}", .{ id, value }),
            .replace => try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"r{d}\",\"expected_revision\":\"{d}\",\"body\":{{\"title\":\"{s}\"}}}}", .{ id, prior.revision, value }),
            .delete => try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"r{d}\",\"expected_revision\":\"{d}\"}}", .{ id, prior.revision }),
        };
        const req: Request = .{ .id = request_id, .head = head, .operation = operation, .args = args };
        const reply = try send(a, &app, namespace, req);
        try expectOk(reply);
        try std.testing.expect(!reply.object.get("result").?.object.get("replayed").?.bool);
        const receipt = reply.object.get("receipt").?;
        try std.testing.expectEqual(schema_head + expected.head, try decimal(receipt, "committed_head"));
        try std.testing.expectEqual(schema_head + expected.head, try decimal(receipt, "durable_position"));
        if (index < saved.len) saved[index] = .{ .request = req, .receipt = receipt };
        try compareModel(&app, namespace, &model, initial_seed, index);
        if (index == 0) {
            const changed_args = "{\"collection\":\"notes\",\"id\":\"other\",\"body\":{\"title\":\"changed\"}}";
            const changed = try send(a, &app, namespace, .{ .id = 1, .head = head, .operation = "create", .args = changed_args });
            try expectErrorCode(changed, "idempotency_conflict");
        }
        if (kind == .delete) try expectReplay(try send(a, &app, namespace, req), receipt);
        request_id +%= 1;
        if (index + 1 == saved.len) {
            app.awaitPeriodicCheckpoint();
            app.deinitLeases();
            db.close();
            db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
            app = .{ .database = &db, .session_id = .{2} ** 16 };
            try compareModel(&app, namespace, &model, initial_seed, index);
            for (saved) |entry| try expectReplay(try send(a, &app, namespace, entry.request), entry.receipt);
            try std.testing.expectEqual(schema_head + model.head, (try db.status()).sequence);
            try compareModel(&app, namespace, &model, initial_seed, index);
        }
    }
    const final_head = schema_head + model.head;
    const late_batch = "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"r7\",\"body\":{\"title\":\"prefix\"}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"r7\",\"body\":{\"title\":\"duplicate\"}}}]}";
    const rejected = try send(a, &app, namespace, .{ .id = 90, .head = final_head, .operation = "batch", .args = late_batch });
    try expectErrorCode(rejected, "conflict");
    try std.testing.expectEqual(final_head, (try db.status()).sequence);
    try std.testing.expect(stateMatches(model.get(7), try currentRecord(a, &app, namespace, 7)));
}
