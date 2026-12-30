const std = @import("std");
const Session = @import("rural").client_session.Session;
const a = std.testing.allocator;
const descriptor = "{\"protocol\":\"rural.prototype/2\",\"endpoint_port\":1234,\"store_id\":\"01010101010101010101010101010101\",\"session_id\":\"02020202020202020202020202020202\",\"owner_token_file\":\"runtime-owner-token\"}";
const raw = "{\"request_id\":\"0123456789abcdef0123456789abcdef\",\"n\":18446744073709551615}";
fn session() Session {
    return .{ .descriptor = .{ .endpoint_port = 1234, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "runtime-owner-token" }, .token = .{'a'} ** 64 };
}
fn prepareOom(allocator: std.mem.Allocator) !void {
    // Existing framing preflight maps scanner allocation failures to its budget error.
    // This fixed small valid fixture cannot exhaust its semantic parse budgets.
    var prepared = session().prepare(allocator, .query, raw) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        else => return err,
    };
    defer prepared.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, prepared.body, "18446744073709551615") != null);
}
fn loadOom(allocator: std.mem.Allocator, path: []const u8) !void {
    const loaded = try Session.load(allocator, std.testing.io, path);
    try std.testing.expectEqual(@as(u16, 1234), loaded.descriptor.endpoint_port);
}
test "session preparation owns body binds identity and preserves exact numbers" {
    var prepared = try session().prepare(a, .query, raw);
    defer prepared.deinit(a);
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", &prepared.request_id);
    try std.testing.expect(std.mem.indexOf(u8, prepared.body, "18446744073709551615") != null);
    try std.testing.expect(std.mem.indexOf(u8, prepared.body, "01010101010101010101010101010101") != null);
    var status = try session().prepare(a, .status, "{}");
    defer status.deinit(a);
    try std.testing.expectEqualStrings("{}", status.body);
    try std.testing.expectEqualStrings("00000000000000000000000000000000", &status.request_id);
    var mutable = raw.*;
    var owned = try session().prepare(a, .query, &mutable);
    defer owned.deinit(a);
    try std.testing.expectEqualStrings(raw, &mutable);
    @memset(&mutable, 'x');
    try std.testing.expect(std.mem.indexOf(u8, owned.body, "18446744073709551615") != null);
    try std.testing.checkAllAllocationFailures(a, prepareOom, .{});
}
test "session preparation rejects malformed duplicate and mismatched identities" {
    try std.testing.expectError(error.InvalidRequest, session().prepare(a, .query, "{}"));
    try std.testing.expectError(error.InvalidRequest, session().prepare(a, .query, "[]"));
    try std.testing.expectError(error.DuplicateField, session().prepare(a, .query, "{\"request_id\":\"0123456789abcdef0123456789abcdef\",\"request_id\":\"0123456789abcdef0123456789abcdef\"}"));
    try std.testing.expectError(error.RuntimeIdentityMismatch, session().prepare(a, .query, "{\"request_id\":\"0123456789abcdef0123456789abcdef\",\"session_id\":\"03030303030303030303030303030303\"}"));
    try std.testing.expectError(error.RuntimeIdentityMismatch, session().prepare(a, .query, "{\"request_id\":\"0123456789abcdef0123456789abcdef\",\"store_id\":false}"));
}
test "session loads real files copies credentials and cleans allocation failures" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = descriptor });
    const private = try tmp.dir.createFile(io, "runtime-owner-token", .{ .permissions = .fromMode(0o600) });
    try private.writeStreamingAll(io, &(.{'a'} ** 64));
    private.close(io);
    const loaded = try Session.load(a, io, path);
    try std.testing.checkAllAllocationFailures(a, loadOom, .{path});
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime-owner-token", .data = "bad" });
    try std.testing.expectEqualStrings(&(.{'a'} ** 64), &loaded.token);
    try std.testing.expectError(error.InvalidCredential, Session.load(a, io, path));
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime-owner-token", .data = &(.{'A'} ** 64) });
    try std.testing.expectError(error.InvalidCredential, Session.load(a, io, path));
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime-owner-token", .data = &(.{'a'} ** 65) });
    try std.testing.expectError(error.InvalidCredential, Session.load(a, io, path));
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime-owner-token", .data = &(.{'a'} ** 64) });
    const invalid = [_]struct { from: []const u8, to: []const u8, failure: anyerror }{
        .{ .from = "1234", .to = "0   ", .failure = error.InvalidDescriptor },
        .{ .from = "runtime-owner-token", .to = "outside-owner-token", .failure = error.InvalidDescriptor },
        .{ .from = "01010101010101010101010101010101", .to = "A1010101010101010101010101010101", .failure = error.InvalidRequestId },
    };
    for (invalid) |case| {
        var changed = descriptor.*;
        const offset = std.mem.indexOf(u8, &changed, case.from).?;
        @memcpy(changed[offset..][0..case.to.len], case.to);
        try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = &changed });
        try std.testing.expectError(case.failure, Session.load(a, io, path));
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = &(.{' '} ** 8193) });
    try std.testing.expectError(error.DescriptorTooLarge, Session.load(a, io, path));
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = "{}" });
    try std.testing.expectError(error.MissingField, Session.load(a, io, path));
}

test "session rejects nonprivate credential files before use" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try tmp.dir.writeFile(io, .{ .sub_path = "runtime.json", .data = descriptor });
    const file = try tmp.dir.createFile(io, "runtime-owner-token", .{ .permissions = .fromMode(0o644) });
    defer file.close(io);
    try file.writeStreamingAll(io, &(.{'a'} ** 64));
    try std.testing.expectError(error.InvalidCredential, Session.load(a, io, path));
}

fn productRequest(id: u8, head: ?u64, operation: []const u8, arguments: []const u8) ![]u8 {
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"receipt_epoch\":\"1\",\"expected_head\":\"{d}\"", .{h}) else try a.dupe(u8, "");
    defer a.free(expected);
    return std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex([_]u8{id} ** 16, .lower), expected, operation, arguments });
}

test "persistent product client keeps database identity receipts and bounded responses across requests" {
    const rural = @import("rural");
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, io, tmp.dir, "persistent-client", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{2} ** 16 };
    var server = try rural.service_loopback.Server.start(a, io, .{ .token = &(.{'a'} ** 64), .max_connections = 1, .idle_timeout_ms = 3000, .max_requests_per_connection = 16 });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .context = &app, .function = rural.service_application.Application.dispatch } });
    defer serving.cancel(io) catch {};
    var identity = session();
    identity.descriptor.endpoint_port = server.port();
    identity.descriptor.store_id = (try db.status()).store_id;
    var remote = try identity.connect(a, io, 2000);
    defer remote.close();
    // The connection owns a copy; caller changes cannot alter its authority.
    identity.token = .{'b'} ** 64;
    identity.descriptor.session_id = .{9} ** 16;
    const schema = try productRequest(31, 0, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}");
    defer a.free(schema);
    var defined = try remote.send(a, .command, schema, 2000);
    defer defined.deinit();
    try std.testing.expect(defined.ok);
    const create = try productRequest(32, 3, "create", "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"retained\"}}");
    defer a.free(create);
    var inserted = try remote.send(a, .command, create, 2000);
    defer inserted.deinit();
    try std.testing.expect(inserted.ok);
    const committed = (try db.status()).sequence;
    var retry = try remote.send(a, .command, create, 2000);
    defer retry.deinit();
    try std.testing.expect(retry.ok);
    try std.testing.expect(retry.parsed.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(committed, (try db.status()).sequence);
    const get = try productRequest(33, null, "get", "{\"collection\":\"notes\",\"id\":\"a\"}");
    defer a.free(get);
    var fetched = try remote.send(a, .query, get, 2000);
    defer fetched.deinit();
    try std.testing.expect(fetched.ok);
    try std.testing.expectEqualStrings("retained", fetched.parsed.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    try std.testing.expectEqual(@as(usize, 4), remote.transport.exchanges);
    try std.testing.expect(!remote.transport.closed);
    try std.testing.expectError(error.RuntimeIdentityMismatch, remote.send(a, .query, "{\"request_id\":\"0123456789abcdef0123456789abcdef\",\"session_id\":\"03030303030303030303030303030303\"}", 2000));
    try std.testing.expectEqual(@as(usize, 4), remote.transport.exchanges);
    // A decoded body cap still applies when the wire buffer is reused.
    try std.testing.expectError(error.ResponseTooLarge, remote.sendBounded(a, .query, get, 2000, 32));
    try std.testing.expect(remote.transport.closed);
    try std.testing.expectError(error.Closed, remote.send(a, .query, get, 2000));
    try std.testing.expectEqual(committed, (try db.status()).sequence);
}

const WrongReply = struct {
    fn dispatch(_: ?*anyopaque, _: @import("rural").service_loopback.RequestContext) !@import("rural").service_loopback.Response {
        return .{ .body = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"ffffffffffffffffffffffffffffffff\",\"ok\":true,\"result\":{}}" };
    }
};
test "persistent product client discards wrong response identity without retry" {
    const rural = @import("rural");
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var server = try rural.service_loopback.Server.start(a, io, .{ .token = &(.{'a'} ** 64), .max_connections = 1 });
    defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .function = WrongReply.dispatch } });
    defer serving.cancel(io) catch {};
    var identity = session();
    identity.descriptor.endpoint_port = server.port();
    var remote = try identity.connect(a, io, 2000);
    defer remote.close();
    try std.testing.expectError(error.ResponseIdentityMismatch, remote.send(a, .status, "{}", 2000));
    try std.testing.expect(remote.transport.closed);
    try std.testing.expectEqual(@as(usize, 1), remote.transport.exchanges);
}

test "status epoch is exact nonzero and bound to the selected admission namespace" {
    const client = @import("rural").client;
    const prefix = "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"00000000000000000000000000000000\",\"ok\":true,\"result\":";
    const cases = [_]struct { result: []const u8, expected: ?u64 }{
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":\"2\"}", .expected = 2 },
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":\"18446744073709551615\"}", .expected = std.math.maxInt(u64) },
        .{ .result = "{\"store_id\":\"02020202020202020202020202020202\",\"receipt_epoch\":\"2\"}", .expected = null },
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":\"0\"}", .expected = null },
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":\"02\"}", .expected = null },
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":\"18446744073709551616\"}", .expected = null },
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":2}", .expected = null },
        .{ .result = "{\"store_id\":\"01010101010101010101010101010101\"}", .expected = null },
    };
    for (cases) |case| {
        const bytes = try std.fmt.allocPrint(a, "{s}{s}}}", .{ prefix, case.result });
        defer a.free(bytes);
        var response = try client.decode(a, bytes, "00000000000000000000000000000000");
        defer response.deinit();
        const identity = session();
        if (case.expected) |expected| {
            try std.testing.expectEqual(expected, try identity.receiptEpochFromStatus(&response));
        } else if (identity.receiptEpochFromStatus(&response)) |_| {
            return error.ExpectedStatusRefusal;
        } else |_| {}
    }
}
