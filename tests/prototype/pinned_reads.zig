//! Snapshot-pinned service reads: pin_snapshot / release / leased get.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema_args = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";

fn fixedClock(_: std.Io) anyerror!u64 {
    return 1_000;
}

const Client = struct {
    app: *App,
    store_id: [16]u8,

    fn query(self: Client, id: u8, branch: u64, operation: []const u8, args: []const u8, connection_id: u64) !Reply {
        return self.request(id, branch, null, operation, args, connection_id);
    }

    fn command(self: Client, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !Reply {
        return self.request(id, branch, head, operation, args, 1);
    }

    fn request(self: Client, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8, connection_id: u64) !Reply {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const admission = if (head) |expected| try std.fmt.allocPrint(a, ",\"receipt_epoch\":\"{d}\",\"expected_head\":\"{d}\"", .{
            (try self.app.database.status()).receipt_epoch, expected,
        }) else "";
        const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
            rural.product_contracts.protocol,
            std.fmt.bytesToHex(self.store_id, .lower),
            std.fmt.bytesToHex(self.app.session_id, .lower),
            std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
            branch,
            admission,
            operation,
            args,
        });
        const response = try App.dispatch(self.app, .{
            .allocator = a,
            .io = std.testing.io,
            .body = body,
            .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
            .route = if (head == null) .query else .command,
            .principal_id = "owner",
            .can_write = true,
            .connection_id = connection_id,
        });
        return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
    }
};

fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}

fn expectEscapedString(comptime expected: []const u8, actual: []const u8) !void {
    try std.testing.expectFmt(expected, "{f}", .{std.zig.fmtString(actual)});
}

fn failure(reply: Reply, comptime code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectEscapedString(code, reply.value.object.get("error").?.object.get("code").?.string);
}

test "pinned read keeps the leased value after later commits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original_store = blk: {
        var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
        defer db.close();
        try rural.service_profile.bootstrap(&db);
        var app: App = .{ .database = &db, .session_id = .{1} ** 16, .clock_fn = fixedClock };
        defer app.deinitLeases();
        const client: Client = .{ .app = &app, .store_id = (try db.status()).store_id };
        const reply = try client.command(1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
        break :blk client.store_id;
    };
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{2} ** 16, .clock_fn = fixedClock };
    defer app.deinitLeases();
    const client: Client = .{ .app = &app, .store_id = original_store };
    {
        const reply = try client.command(2, 1, 3, "create", "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"pinned\"}}");
        defer reply.deinit();
        try ok(reply);
    }
    const pin = try client.query(3, 1, "pin_snapshot", "{}", 9);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    {
        const reply = try client.command(4, 1, 4, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"live\"}}");
        defer reply.deinit();
        try ok(reply);
    }
    const live = try client.query(5, 1, "get", "{\"collection\":\"notes\",\"id\":\"a\"}", 9);
    defer live.deinit();
    try ok(live);
    try expectEscapedString("live", live.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"a\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(args);
    const pinned = try client.query(6, 1, "get", args, 9);
    defer pinned.deinit();
    try ok(pinned);
    try expectEscapedString("pinned", pinned.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    try expectEscapedString("4", pin.value.object.get("view").?.object.get("snapshot").?.string);
    try expectEscapedString("4", pinned.value.object.get("view").?.object.get("snapshot").?.string);
}

test "expired and over-cap leases return typed errors and release reclaims" {
    const Clock = struct {
        var now_ms: u64 = 5_000;
        fn read(_: std.Io) anyerror!u64 {
            return now_ms;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16, .clock_fn = Clock.read };
    defer app.deinitLeases();
    const client: Client = .{ .app = &app, .store_id = (try db.status()).store_id };
    {
        const reply = try client.command(1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
    }
    const pin = try client.query(2, 1, "pin_snapshot", "{}", 3);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    Clock.now_ms = 35_001;
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"a\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(args);
    const expired = try client.query(3, 1, "get", args, 3);
    defer expired.deinit();
    try failure(expired, "lease_expired");

    try std.testing.expectEqual(@as(usize, 0), app.leases.?.count());
    var index: u8 = 0;
    while (index < 64) : (index += 1) {
        const reply = try client.query(10 + index, 1, "pin_snapshot", "{}", 3);
        defer reply.deinit();
        try ok(reply);
    }
    const over = try client.query(200, 1, "pin_snapshot", "{}", 3);
    defer over.deinit();
    try failure(over, "lease_limit");
    const other = try client.query(201, 1, "pin_snapshot", "{}", 4);
    defer other.deinit();
    try ok(other);
    const release_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"lease_id\":\"{s}\"}}", .{other.value.object.get("result").?.object.get("lease_id").?.string});
    defer std.testing.allocator.free(release_args);
    const released = try client.query(202, 1, "release", release_args, 4);
    defer released.deinit();
    try ok(released);
    try std.testing.expectEqual(@as(usize, 64), app.leases.?.count());
}

test "lease borrow and release cross connections while retained clone is used" {
    // Freeze: pin cap is per connection; borrow/release may use any connection
    // in-process. A numeric lease_id is not authority.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16, .clock_fn = fixedClock };
    defer app.deinitLeases();
    const client: Client = .{ .app = &app, .store_id = (try db.status()).store_id };
    {
        const reply = try client.command(1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
    }
    {
        const reply = try client.command(2, 1, 3, "create", "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"owned\"}}");
        defer reply.deinit();
        try ok(reply);
    }
    const pin = try client.query(3, 1, "pin_snapshot", "{}", 11);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    try std.testing.expectEqual(@as(usize, 1), app.leases.?.countForConnection(11));
    try std.testing.expectEqual(@as(usize, 0), app.leases.?.countForConnection(22));
    {
        const reply = try client.command(4, 1, 4, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"mutated\\n\\u001b\\\"\"}}");
        defer reply.deinit();
        try ok(reply);
    }
    const live = try client.query(8, 1, "get", "{\"collection\":\"notes\",\"id\":\"a\"}", 22);
    defer live.deinit();
    try ok(live);
    try expectEscapedString("mutated\\n\\x1b\\\"", live.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"a\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(args);
    // Borrow from a different connection while the pin owner still exists.
    const pinned = try client.query(5, 1, "get", args, 22);
    defer pinned.deinit();
    try ok(pinned);
    try expectEscapedString("owned", pinned.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    try std.testing.expectEqual(@as(usize, 1), app.leases.?.count());
    const release_args = try std.fmt.allocPrint(std.testing.allocator, "{{\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(release_args);
    const released = try client.query(6, 1, "release", release_args, 22);
    defer released.deinit();
    try ok(released);
    try std.testing.expectEqual(@as(usize, 0), app.leases.?.count());
    const after = try client.query(7, 1, "get", args, 11);
    defer after.deinit();
    try failure(after, "lease_expired");
}

test "pinned lease survives unrelated branch drop then expiry reclaims root" {
    const Clock = struct {
        var now_ms: u64 = 2_000;
        fn read(_: std.Io) anyerror!u64 {
            return now_ms;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16, .clock_fn = Clock.read };
    defer app.deinitLeases();
    const client: Client = .{ .app = &app, .store_id = (try db.status()).store_id };
    {
        const reply = try client.command(1, 1, 0, "define_schema", schema_args);
        defer reply.deinit();
        try ok(reply);
    }
    {
        const reply = try client.command(2, 1, 3, "create", "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"base\"}}");
        defer reply.deinit();
        try ok(reply);
    }
    const pin = try client.query(3, 1, "pin_snapshot", "{}", 5);
    defer pin.deinit();
    try ok(pin);
    const lease_id = pin.value.object.get("result").?.object.get("lease_id").?.string;
    try expectEscapedString("32000", pin.value.object.get("result").?.object.get("expires_at_ms").?.string);
    try expectEscapedString("4", pin.value.object.get("view").?.object.get("snapshot").?.string);
    {
        const reply = try client.command(4, 1, 4, "fork", "{\"target_branch_id\":\"7\"}");
        defer reply.deinit();
        try ok(reply);
    }
    {
        const reply = try client.command(5, 7, 5, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"forked\"}}");
        defer reply.deinit();
        try ok(reply);
    }
    {
        const reply = try client.command(6, 7, 6, "drop", "{}");
        defer reply.deinit();
        try ok(reply);
    }
    const dropped = try client.query(9, 7, "get", "{\"collection\":\"notes\",\"id\":\"a\"}", 5);
    defer dropped.deinit();
    try failure(dropped, "not_found");
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"a\",\"lease_id\":\"{s}\"}}", .{lease_id});
    defer std.testing.allocator.free(args);
    Clock.now_ms = 32_000;
    const pinned = try client.query(7, 1, "get", args, 5);
    defer pinned.deinit();
    try ok(pinned);
    try expectEscapedString("base", pinned.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    try expectEscapedString("4", pinned.value.object.get("view").?.object.get("snapshot").?.string);
    try std.testing.expectEqual(@as(usize, 1), app.leases.?.count());
    Clock.now_ms += 1;
    const expired = try client.query(8, 1, "get", args, 5);
    defer expired.deinit();
    try failure(expired, "lease_expired");
    try std.testing.expectEqual(@as(usize, 0), app.leases.?.count());
}
