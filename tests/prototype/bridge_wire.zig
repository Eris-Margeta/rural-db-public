//! Golden-wire conformance against existing Application/wire contracts.
//! Production Application/wire/client files are read-only. Not a companion/QML proof.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);

const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema_args = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";
const create_args = "{\"collection\":\"notes\",\"id\":\"bridge-a\",\"body\":{\"title\":\"alpha\"}}";
const create_args_changed = "{\"collection\":\"notes\",\"id\":\"bridge-a\",\"body\":{\"title\":\"changed\"}}";
const get_args = "{\"collection\":\"notes\",\"id\":\"bridge-a\"}";

const v1_receipt_fields = [_][]const u8{
    "committed_head",
    "branch_id",
    "request_id",
    "store_id",
    "logical_request_hash",
    "engine_command_hash",
    "durable_position",
};

const current_receipt_fields = v1_receipt_fields ++ [_][]const u8{"receipt_epoch"};

var test_clock_ms: u64 = 1_000;
fn testClock(_: std.Io) anyerror!u64 {
    return test_clock_ms;
}

fn loadGolden() !std.json.Parsed(Value) {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "tests/fixtures/prototype/v1/bridge-wire-golden.json", std.testing.allocator, .limited(64 * 1024));
    defer std.testing.allocator.free(bytes);
    return std.json.parseFromSlice(Value, std.testing.allocator, bytes, .{ .allocate = .alloc_always });
}

fn expectReceipt(receipt: Value, epoch: u64) !void {
    const object = receipt.object;
    try std.testing.expectEqual(current_receipt_fields.len, object.count());
    for (current_receipt_fields) |field| {
        try std.testing.expect(object.get(field) != null);
        try std.testing.expect(object.get(field).? == .string);
        try std.testing.expect(object.get(field).?.string.len > 0);
    }
    try std.testing.expectEqual(epoch, try rural.product_wire.parseDecimal(object.get("receipt_epoch").?.string));
    try std.testing.expectEqual(@as(usize, 64), object.get("logical_request_hash").?.string.len);
    try std.testing.expectEqual(@as(usize, 64), object.get("engine_command_hash").?.string.len);
}

fn dispatch(app: *App, body: []const u8, route: anytype, connection_id: u64) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = route,
        .principal_id = "owner",
        .can_write = true,
        .connection_id = connection_id,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

// Bind commands and their retries to the namespace observed when the fixture opens.
const Bridge = struct {
    app: App,
    store_id: [16]u8,
    receipt_epoch: u64,

    fn init(db: *Database) !Bridge {
        const status = try db.status();
        const credentials = try rural.service_profile.Credentials.generate(std.testing.io);
        return .{
            .app = .{ .database = db, .session_id = credentials.session_id, .clock_fn = testClock },
            .store_id = status.store_id,
            .receipt_epoch = status.receipt_epoch,
        };
    }
};

fn commandBody(bridge: *const Bridge, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8, store_override: ?[16]u8, session_override: ?[16]u8) ![]u8 {
    const store = store_override orelse bridge.store_id;
    const session = session_override orelse bridge.app.session_id;
    var buffer: [80]u8 = undefined;
    const admission = if (head) |h|
        try std.fmt.bufPrint(&buffer, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, bridge.receipt_epoch })
    else
        "";
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        rural.product_contracts.protocol,
        std.fmt.bytesToHex(store, .lower),
        std.fmt.bytesToHex(session, .lower),
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        branch,
        admission,
        operation,
        args,
    });
}

fn sendCommand(bridge: *Bridge, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !Reply {
    const body = try commandBody(bridge, id, branch, head, operation, args, null, null);
    defer std.testing.allocator.free(body);
    return dispatch(&bridge.app, body, .command, 1);
}

fn sendQuery(bridge: *Bridge, id: u8, branch: u64, operation: []const u8, args: []const u8, connection_id: u64) !Reply {
    const body = try commandBody(bridge, id, branch, null, operation, args, null, null);
    defer std.testing.allocator.free(body);
    return dispatch(&bridge.app, body, .query, connection_id);
}

fn quoted(value: []const u8) std.json.Formatter([]const u8) {
    return std.json.fmt(value, .{ .escape_unicode = true });
}

fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    std.debug.print("expected {f}, found {f}\n", .{ quoted(expected), quoted(actual) });
    return error.TestExpectedEqual;
}

test "bridge comparison diagnostics escape fixture text" {
    var buffer: [64]u8 = undefined;
    const rendered = try std.fmt.bufPrint(&buffer, "{f}", .{quoted("line\n\x1b\"end")});
    try std.testing.expect(std.mem.eql(u8, rendered, "\"line\\n\\u001b\\\"end\""));
}

fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}

fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectText(code, reply.value.object.get("error").?.object.get("code").?.string);
}

test "golden fixture declares seven receipt fields and decimal boundaries" {
    var golden = try loadGolden();
    defer golden.deinit();
    const root = golden.value.object;
    try expectText("rural-bridge-wire-golden/v1", root.get("schema").?.string);
    try expectText("rural.prototype/1", root.get("protocol").?.string);
    const fields = root.get("receipt_fields").?.array.items;
    try std.testing.expectEqual(@as(usize, 7), fields.len);
    for (v1_receipt_fields, fields) |expected, got| {
        try expectText(expected, got.string);
    }
    const decimals = root.get("decimal_boundaries").?.object;
    try expectText("18446744073709551615", decimals.get("max_u64_decimal").?.string);
    // Exact u64 boundary must round-trip through the product decimal codec.
    const max = try rural.product_wire.parseDecimal(decimals.get("max_u64_decimal").?.string);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), max);
    const zero = try rural.product_wire.parseDecimal(decimals.get("zero").?.string);
    try std.testing.expectEqual(@as(u64, 0), zero);
    // 2^53−1 / 2^53 / 2^53+1 stay exact u64 decimals (no float coercion).
    const js_max = try rural.product_wire.parseDecimal(decimals.get("js_safe_max").?.string);
    try std.testing.expectEqual(@as(u64, 9007199254740991), js_max);
    const js_mid = try rural.product_wire.parseDecimal(decimals.get("js_safe_max_plus_one").?.string);
    try std.testing.expectEqual(@as(u64, 9007199254740992), js_mid);
    const js_hi = try rural.product_wire.parseDecimal(decimals.get("js_safe_max_plus_two").?.string);
    try std.testing.expectEqual(@as(u64, 9007199254740993), js_hi);
    // -0 is not a valid unsigned decimal; signed path maps it to 0.
    try std.testing.expectError(error.InvalidDecimal, rural.product_wire.parseDecimal(decimals.get("negative_zero").?.string));
    try std.testing.expectEqual(@as(i64, 0), try rural.product_wire.parseSignedInteger(decimals.get("negative_zero").?.string));

    const cases = root.get("cases").?.array.items;
    var executable: usize = 0;
    var deferred: usize = 0;
    for (cases) |case| {
        if (case.object.get("executable")) |flag| {
            if (flag.bool) executable += 1 else deferred += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 12), executable);
    try std.testing.expectEqual(@as(usize, 1), deferred);
}

test "bridge create yields current receipt and identical retry replays it" {
    test_clock_ms = 1_000;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bridge", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var bridge = try Bridge.init(&db);
    defer bridge.app.deinitLeases();

    {
        const reply = try sendCommand(&bridge, 1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
    }
    const created = try sendCommand(&bridge, 2, 1, 3, "create", create_args);
    defer created.deinit();
    try ok(created);
    const receipt = created.value.object.get("receipt").?;
    try expectReceipt(receipt, bridge.receipt_epoch);

    const retry = try sendCommand(&bridge, 2, 1, 3, "create", create_args);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    const retry_receipt = retry.value.object.get("receipt").?;
    try expectReceipt(retry_receipt, bridge.receipt_epoch);
    for (current_receipt_fields) |field| {
        try expectText(receipt.object.get(field).?.string, retry_receipt.object.get(field).?.string);
    }

    const conflict = try sendCommand(&bridge, 2, 1, 3, "create", create_args_changed);
    defer conflict.deinit();
    try failure(conflict, "idempotency_conflict");
    const after = try sendQuery(&bridge, 9, 1, "get", get_args, 1);
    defer after.deinit();
    try ok(after);
    try expectText("alpha", after.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}

test "bridge leased read release and wrong-store or session fail closed" {
    test_clock_ms = 2_000;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bridge-lease", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var bridge = try Bridge.init(&db);
    defer bridge.app.deinitLeases();
    {
        const reply = try sendCommand(&bridge, 1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
    }
    {
        const reply = try sendCommand(&bridge, 2, 1, 3, "create", create_args);
        defer reply.deinit();
        try ok(reply);
    }
    const pin = try sendQuery(&bridge, 3, 1, "pin_snapshot", "{}", 7);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    const leased_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"bridge-a\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(leased_args);
    const got = try sendQuery(&bridge, 4, 1, "get", leased_args, 7);
    defer got.deinit();
    try ok(got);
    try expectText("alpha", got.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const release_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(release_args);
    const released = try sendQuery(&bridge, 5, 1, "release", release_args, 7);
    defer released.deinit();
    try ok(released);
    try std.testing.expect(released.value.object.get("result").?.object.get("released").?.bool);
    const after_release = try sendQuery(&bridge, 8, 1, "get", leased_args, 7);
    defer after_release.deinit();
    try failure(after_release, "lease_expired");

    const before = (try db.status()).sequence;
    const wrong_store: [16]u8 = .{9} ** 16;
    const body = try commandBody(&bridge, 6, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"evil\",\"body\":{\"title\":\"no\"}}", wrong_store, null);
    defer std.testing.allocator.free(body);
    const wrong = try dispatch(&bridge.app, body, .command, 1);
    defer wrong.deinit();
    try failure(wrong, "wrong_store");
    try std.testing.expectEqual(before, (try db.status()).sequence);

    const wrong_session: [16]u8 = .{8} ** 16;
    const session_body = try commandBody(&bridge, 7, 1, 4, "create", "{\"collection\":\"notes\",\"id\":\"evil2\",\"body\":{\"title\":\"no\"}}", null, wrong_session);
    defer std.testing.allocator.free(session_body);
    const session_reply = try dispatch(&bridge.app, session_body, .command, 1);
    defer session_reply.deinit();
    try failure(session_reply, "stale_session");
    try std.testing.expectEqual(before, (try db.status()).sequence);
}

test "bridge rejects duplicate json keys and stale lease after reopen" {
    test_clock_ms = 3_000;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const lease_id = pinned: {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bridge-stale", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        var bridge = try Bridge.init(&db);
        defer bridge.app.deinitLeases();
        {
            const reply = try sendCommand(&bridge, 1, 1, 0, "define_schema", schema_args);
            defer reply.deinit();
            try ok(reply);
        }
        {
            const reply = try sendCommand(&bridge, 2, 1, 3, "create", create_args);
            defer reply.deinit();
            try ok(reply);
        }
        const pin = try sendQuery(&bridge, 3, 1, "pin_snapshot", "{}", 4);
        defer pin.deinit();
        try ok(pin);

        const before_dup = (try db.status()).sequence;
        // Duplicate JSON key: non-canonical request must refuse before mutation.
        const dup = try std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"expected_head\":\"4\",\"receipt_epoch\":\"{d}\",\"operation\":\"create\",\"operation\":\"create\",\"arguments\":{s}}}", .{
            rural.product_contracts.protocol,
            std.fmt.bytesToHex(bridge.store_id, .lower),
            std.fmt.bytesToHex(bridge.app.session_id, .lower),
            std.fmt.bytesToHex([_]u8{8} ** 16, .lower),
            bridge.receipt_epoch,
            create_args,
        });
        defer std.testing.allocator.free(dup);
        const dup_reply = try dispatch(&bridge.app, dup, .command, 1);
        defer dup_reply.deinit();
        try failure(dup_reply, "invalid_request");
        try std.testing.expectEqual(before_dup, (try db.status()).sequence);
        break :pinned try std.testing.allocator.dupe(u8, pin.value.object.get("result").?.object.get("lease_id").?.string);
    };
    defer std.testing.allocator.free(lease_id);

    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bridge-stale", options);
    defer db.close();
    var bridge = try Bridge.init(&db);
    defer bridge.app.deinitLeases();
    const stale_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"bridge-a\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(stale_args);
    const stale = try sendQuery(&bridge, 9, 1, "get", stale_args, 4);
    defer stale.deinit();
    try failure(stale, "lease_expired");
}

test "bridge member-order create retry and unknown critical semantics refuse" {
    test_clock_ms = 4_000;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bridge-order", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var bridge = try Bridge.init(&db);
    defer bridge.app.deinitLeases();
    {
        const reply = try sendCommand(&bridge, 1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
    }
    // Same logical create with reordered object members must replay.
    const ordered = "{\"collection\":\"notes\",\"id\":\"bridge-a\",\"body\":{\"title\":\"alpha\"}}";
    const reordered = "{\"body\":{\"title\":\"alpha\"},\"id\":\"bridge-a\",\"collection\":\"notes\"}";
    const created = try sendCommand(&bridge, 2, 1, 3, "create", ordered);
    defer created.deinit();
    try ok(created);
    const receipt = created.value.object.get("receipt").?;
    try expectReceipt(receipt, bridge.receipt_epoch);
    const retry = try sendCommand(&bridge, 2, 1, 3, "create", reordered);
    defer retry.deinit();
    try ok(retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    for (current_receipt_fields) |field| {
        try expectText(receipt.object.get(field).?.string, retry.value.object.get("receipt").?.object.get(field).?.string);
    }

    // Unknown critical semantics refuse before durable effects.
    const head = try std.fmt.parseInt(u64, receipt.object.get("committed_head").?.string, 10);
    const critical_schema =
        \\{"collection":"future","schema":{"format":"3","id":"future","version":"1","fields":[{"name":"value","primitive":"string","semantic":{"role":"future-role","critical":true}}]}}
    ;
    const defined = try sendCommand(&bridge, 3, 1, head, "define_schema", critical_schema);
    defer defined.deinit();
    try ok(defined);
    const next_head = try std.fmt.parseInt(u64, defined.value.object.get("receipt").?.object.get("committed_head").?.string, 10);
    const before = (try db.status()).sequence;
    const refused = try sendCommand(&bridge, 4, 1, next_head, "create", "{\"collection\":\"future\",\"id\":\"a\",\"body\":{}}");
    defer refused.deinit();
    try failure(refused, "unsupported_critical_semantics");
    try std.testing.expectEqual(before, (try db.status()).sequence);
}
