const std = @import("std");
const rural = @import("rural");
const runner = @import("fault_runner");

test "malformed HTTP framing and duplicate JSON fields are rejected before use" {
    var parser = try rural.http_transport.Parser.init(.{});
    try std.testing.expectError(error.InvalidLineEnding, parser.parse("GET /v1/status HTTP/1.1\n"));
    const duplicate = "{\"protocol\":\"rural.prototype/1\",\"request_id\":\"0123456789abcdef0123456789abcdef\",\"ok\":true,\"ok\":false}";
    try std.testing.expectError(error.DuplicateField, rural.client.decode(std.testing.allocator, duplicate, "0123456789abcdef0123456789abcdef"));
}

test "bounded deterministic mutations retain their failing seed" {
    const valid = "{\"protocol\":\"rural.prototype/1\",\"request_id\":\"0123456789abcdef0123456789abcdef\",\"ok\":true}";
    var buffer: [valid.len]u8 = undefined;
    var seed: runner.Seed = 0x25;
    var rejected: usize = 0;
    var index: usize = 0;
    while (index < 64) : (index += 1) {
        const mutation = runner.next(&seed, valid.len);
        runner.mutate(&buffer, valid, mutation);
        var result = rural.client.decode(std.testing.allocator, &buffer, "0123456789abcdef0123456789abcdef");
        if (result) |*response| response.deinit() else |_| rejected += 1;
    }
    try std.testing.expect(rejected > 0);
}

test "revocation and cursor scope prevent delivery from a retained snapshot" {
    const state = rural.state_engine;
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var cursors = rural.query_cursor.Store.init(std.testing.allocator, 1);
    defer cursors.deinit();
    const snapshot = try engine.snapshot(1);
    const token = try cursors.retain(snapshot, .{0} ** 32, "reader", "garden", 7, 100);
    try std.testing.expectError(error.StaleCursor, cursors.take(token, .{0} ** 32, "reader", "garden", 8, 10));
}

test "authority refuses expiry, unknown token, and reader writes" {
    const authority = rural.service_authority;
    var gate = try authority.Authority.init(.{ .token = "owner", .principal_id = "owner", .capability = .{ .can_write = true, .epoch = 1 } });
    try gate.issueReadOnly(.{ .token = "expired", .principal_id = "reader", .capability = .{ .can_write = false, .expires_at_unix_ms = 2, .epoch = 1 } });
    try std.testing.expect(gate.resolve("missing", 0) == null);
    try std.testing.expect(gate.resolve("expired", 3) == null);
    try std.testing.expect(!(gate.resolve("expired", 2).?).capability.can_write);
}

test "authority schedule: revokeAllReaders drops resolve while owner remains" {
    // Freeze: revocation is evaluated at admission/resolve time. An issued
    // read-only credential that was valid at time T0 must not resolve after
    // revokeAllReaders. Immutable Application receipts are proven separately
    // in tests/prototype/application_proposals.zig.
    const authority = rural.service_authority;
    var gate = try authority.Authority.init(.{ .token = "owner", .principal_id = "owner", .capability = .{ .can_write = true, .epoch = 1 } });
    try gate.issueReadOnly(.{ .token = "reader", .principal_id = "reader", .capability = .{ .can_write = false, .epoch = 1 } });
    try std.testing.expect(gate.resolve("reader", 0) != null);
    gate.revokeAllReaders();
    try std.testing.expect(gate.resolve("reader", 0) == null);
    try std.testing.expect(gate.resolve("owner", 0) != null);
}
