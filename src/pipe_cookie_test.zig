const std = @import("std");
const testing = std.testing;
const cookie = @import("transport/pipe_cookie.zig");
const wire = @import("transport/pipe_flights.zig");

const secret = [_]u8{0x62} ** 32;
const epoch = 0x0102_0304_0506_0708;
const source: cookie.Source = .{
    .address = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 17 },
    .port = 0x3456,
};
const sender_index = 0x1234_5678;
const prefix_len = 1216;

// Only the wire structure is relevant here. The service verifies MAC1 and
// authenticates the handshake; these fixture fields carry no handshake proof.
fn helloFixture() ![wire.hello_len]u8 {
    return (wire.Hello{
        .suite = .chacha20_poly1305,
        .sender_index = sender_index,
        .e_x25519 = @splat(1),
        .kem_ct_to_responder_static = @splat(2),
        .encrypted_static = @splat(3),
        .encrypted_counter = @splat(4),
        .mac1 = @splat(5),
        .mac2 = @splat(0),
    }).encode();
}

const FixtureEntropy = struct {
    nonce_byte: u8 = 0x5a,
    calls: usize = 0,
    vtable: std.Io.VTable = std.Io.failing.vtable.*,

    fn io(self: *FixtureEntropy) std.Io {
        self.vtable.randomSecure = randomSecure;
        return .{ .userdata = self, .vtable = &self.vtable };
    }

    fn randomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
        const self: *FixtureEntropy = @ptrCast(@alignCast(userdata.?));
        if (buffer.len != 24) return error.EntropyUnavailable;
        @memset(buffer, self.nonce_byte);
        self.nonce_byte +%= 1;
        self.calls += 1;
    }
};

test "peer pipe cookie only updates MAC2 and ties a retry to the observed source" {
    var entropy: FixtureEntropy = .{};
    const hello = try helloFixture();
    const public = try std.crypto.dh.X25519.recoverPublicKey(secret);

    const response = try cookie.issue(entropy.io(), secret, epoch, source, &hello);
    try testing.expectEqualSlices(u8, &.{ 3, 0, 0, 0, 0x78, 0x56, 0x34, 0x12 }, response[0..8]);
    try testing.expectEqualSlices(u8, &([_]u8{0x5a} ** 24), response[8..32]);
    const retried = try cookie.retry(public, epoch, &hello, &response);
    try testing.expectEqualSlices(u8, hello[0..prefix_len], retried[0..prefix_len]);
    try testing.expect(!std.mem.allEqual(u8, retried[prefix_len..], 0));
    try cookie.verify(secret, epoch, source, &retried);

    const response2 = try cookie.issue(entropy.io(), secret, epoch, source, &hello);
    try testing.expectEqual(@as(usize, 2), entropy.calls);
    try testing.expectEqualSlices(u8, &([_]u8{0x5b} ** 24), response2[8..32]);
    try testing.expect(!std.mem.eql(u8, response[32..], response2[32..]));
    try testing.expectEqualSlices(u8, &retried, &(try cookie.retry(public, epoch, &hello, &response2)));

    var other_source = source;
    other_source.port += 1;
    try testing.expectError(error.InvalidCookie, cookie.verify(secret, epoch, other_source, &retried));
    other_source = source;
    other_source.address[15] += 1;
    try testing.expectError(error.InvalidCookie, cookie.verify(secret, epoch, other_source, &retried));
    try testing.expectError(error.InvalidCookie, cookie.verify(secret, epoch + 1, source, &retried));
    const other_secret = [_]u8{0x19} ** 32;
    try testing.expectError(error.InvalidCookie, cookie.verify(other_secret, epoch, source, &retried));
}

test "peer pipe cookie rejects replay on an already retried Hello and propagates entropy failure" {
    var entropy: FixtureEntropy = .{};
    const hello = try helloFixture();
    try testing.expectError(error.InvalidCookie, cookie.verify(secret, epoch, source, &hello));
    try testing.expectError(error.EntropyUnavailable, cookie.issue(.failing, secret, epoch, source, &hello));

    const public = try std.crypto.dh.X25519.recoverPublicKey(secret);
    const response = try cookie.issue(entropy.io(), secret, epoch, source, &hello);
    const retried = try cookie.retry(public, epoch, &hello, &response);
    try testing.expectError(error.InvalidCookie, cookie.retry(public, epoch, &retried, &response));
    try testing.expectError(error.InvalidCookie, cookie.issue(entropy.io(), secret, epoch, source, &retried));
    try testing.expectEqual(@as(usize, 1), entropy.calls);
}

test "peer pipe cookie validates wire shape and binds response to the whole Hello prefix" {
    var entropy: FixtureEntropy = .{};
    const hello = try helloFixture();
    const public = try std.crypto.dh.X25519.recoverPublicKey(secret);
    var response = try cookie.issue(entropy.io(), secret, epoch, source, &hello);
    try testing.expectError(error.InvalidLength, cookie.retry(public, epoch, &hello, response[0..63]));

    response[0] = 4;
    try testing.expectError(error.InvalidKind, cookie.retry(public, epoch, &hello, &response));
    response[0] = 3;
    response[1] = 1;
    try testing.expectError(error.NonzeroReserved, cookie.retry(public, epoch, &hello, &response));
    response[1] = 0;
    for ([_]usize{ 4, 8, 32, 63 }) |offset| {
        response[offset] ^= 0x01;
        try testing.expectError(error.InvalidCookie, cookie.retry(public, epoch, &hello, &response));
        response[offset] ^= 0x01;
    }
    try testing.expectError(error.InvalidCookie, cookie.retry(public, epoch + 1, &hello, &response));
    var other_public = public;
    other_public[0] ^= 1;
    try testing.expectError(error.InvalidCookie, cookie.retry(other_public, epoch, &hello, &response));

    var modified_hello = hello;
    var retried = try cookie.retry(public, epoch, &hello, &response);
    for ([_]usize{ 4, 8, 40, 1128, 1176, 1200, 1215 }) |offset| {
        modified_hello[offset] ^= 0x01;
        try testing.expectError(error.InvalidCookie, cookie.retry(public, epoch, &modified_hello, &response));
        modified_hello[offset] ^= 0x01;
        retried[offset] ^= 0x01;
        try testing.expectError(error.InvalidCookie, cookie.verify(secret, epoch, source, &retried));
        retried[offset] ^= 0x01;
    }
    retried[prefix_len] ^= 0x01;
    try testing.expectError(error.InvalidCookie, cookie.verify(secret, epoch, source, &retried));

    modified_hello[1] = 0x7f;
    try testing.expectError(error.InvalidSuite, cookie.issue(entropy.io(), secret, epoch, source, &modified_hello));
    try testing.expectEqual(@as(usize, 1), entropy.calls);
}

test "peer pipe cookie rejects unspecified IPv6 and mapped IPv4 sources and port zero" {
    const invalid_sources = [_]cookie.Source{
        .{ .address = @splat(0), .port = source.port },
        .{ .address = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0 }, .port = source.port },
        .{ .address = source.address, .port = 0 },
    };
    var entropy: FixtureEntropy = .{};
    const hello = try helloFixture();
    const public = try std.crypto.dh.X25519.recoverPublicKey(secret);
    const response = try cookie.issue(entropy.io(), secret, epoch, source, &hello);
    const retried = try cookie.retry(public, epoch, &hello, &response);

    for (invalid_sources) |invalid| {
        try testing.expectError(error.InvalidSource, cookie.issue(entropy.io(), secret, epoch, invalid, &hello));
        try testing.expectError(error.InvalidSource, cookie.verify(secret, epoch, invalid, &retried));
    }
    try testing.expectEqual(@as(usize, 1), entropy.calls);
}
