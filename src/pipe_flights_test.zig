const std = @import("std");
const flights = @import("transport/pipe_flights.zig");
const testing = std.testing;

// Synthetic opaque bytes exercise field boundaries without cryptographic fixtures.
fn pattern(comptime len: usize, start: u8) [len]u8 {
    @setEvalBranchQuota(2000);
    var result: [len]u8 = undefined;
    for (&result, 0..) |*byte, i| byte.* = start +% @as(u8, @truncate(i));
    return result;
}

const sample_hello: flights.Hello = .{
    .suite = .chacha20_poly1305,
    .sender_index = 0x78563412,
    .e_x25519 = pattern(32, 0x21),
    .kem_ct_to_responder_static = pattern(1088, 0x32),
    .encrypted_static = pattern(48, 0x43),
    .encrypted_counter = pattern(24, 0x54),
    .mac1 = pattern(16, 0x65),
    .mac2 = pattern(16, 0x76),
};

const sample_welcome: flights.Welcome = .{
    .suite = .aes_256_gcm,
    .sender_index = 0x78563412,
    .receiver_index = 0x89674523,
    .e_x25519 = pattern(32, 0x21),
    .kem_ct_to_initiator_static = pattern(1088, 0x32),
    .encrypted_empty = pattern(16, 0x43),
    .mac1 = pattern(16, 0x54),
};

const sample_cookie: flights.Cookie = .{
    .receiver_index = 0x89674523,
    .nonce = pattern(24, 0x21),
    .encrypted_cookie = pattern(32, 0x32),
};

test "peer pipe flight Hello has the specified layout" {
    const expected = [_]u8{ 0x01, 0x01, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78 } ++
        pattern(32, 0x21) ++ pattern(1088, 0x32) ++ pattern(48, 0x43) ++
        pattern(24, 0x54) ++ pattern(16, 0x65) ++ pattern(16, 0x76);
    try testing.expectEqual(1232, flights.hello_len);
    try testing.expectEqual(expected, try sample_hello.encode());
    try testing.expectEqualDeep(sample_hello, try flights.Hello.decode(&expected));
}

test "peer pipe flight Welcome has the specified layout" {
    const expected = [_]u8{ 0x02, 0x02, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x23, 0x45, 0x67, 0x89 } ++
        pattern(32, 0x21) ++ pattern(1088, 0x32) ++ pattern(16, 0x43) ++ pattern(16, 0x54);
    try testing.expectEqual(1164, flights.welcome_len);
    try testing.expectEqual(expected, try sample_welcome.encode());
    try testing.expectEqualDeep(sample_welcome, try flights.Welcome.decode(&expected));
}

test "peer pipe flight Cookie has the specified layout" {
    const expected = [_]u8{ 0x03, 0x00, 0x00, 0x00, 0x23, 0x45, 0x67, 0x89 } ++
        pattern(24, 0x21) ++ pattern(32, 0x32);
    try testing.expectEqual(64, flights.cookie_len);
    try testing.expectEqual(expected, try sample_cookie.encode());
    try testing.expectEqualDeep(sample_cookie, try flights.Cookie.decode(&expected));
}

fn expectExactLength(comptime Flight: type, wire: anytype) !void {
    for (0..wire.len) |short_len| {
        try testing.expectError(error.InvalidLength, Flight.decode(wire[0..short_len]));
    }
    const leading_byte = [_]u8{0xff} ++ wire;
    const trailing_byte = wire ++ [_]u8{0xff};
    try testing.expectError(error.InvalidLength, Flight.decode(&leading_byte));
    try testing.expectError(error.InvalidLength, Flight.decode(&trailing_byte));
    try testing.expectEqual(wire, try (try Flight.decode(leading_byte[1..])).encode());
}

test "peer pipe flight decoders require the exact byte length" {
    try expectExactLength(flights.Hello, try sample_hello.encode());
    try expectExactLength(flights.Welcome, try sample_welcome.encode());
    try expectExactLength(flights.Cookie, try sample_cookie.encode());
}

fn expectHeaderChecks(comptime Flight: type, wire: anytype, reserved_start: usize) !void {
    var wrong = wire;
    for (0..256) |byte| {
        if (byte == wire[0]) continue;
        wrong[0] = @intCast(byte);
        try testing.expectError(error.InvalidKind, Flight.decode(&wrong));
    }
    wrong[0] = wire[0];

    for (reserved_start..4) |reserved_byte| {
        wrong[reserved_byte] = 0xff;
        try testing.expectError(error.NonzeroReserved, Flight.decode(&wrong));
        wrong[reserved_byte] = 0;
    }
}

test "peer pipe flight decoders reject wrong kinds and nonzero reserved bytes" {
    try expectHeaderChecks(flights.Hello, try sample_hello.encode(), 2);
    try expectHeaderChecks(flights.Welcome, try sample_welcome.encode(), 2);
    try expectHeaderChecks(flights.Cookie, try sample_cookie.encode(), 1);
}

test "peer pipe flight Hello and Welcome accept only suites 01 and 02" {
    var hello_wire = try sample_hello.encode();
    var welcome_wire = try sample_welcome.encode();
    for (0..256) |byte| {
        hello_wire[1] = @intCast(byte);
        welcome_wire[1] = @intCast(byte);
        switch (byte) {
            0x01, 0x02 => {
                try testing.expectEqual(byte, @intFromEnum((try flights.Hello.decode(&hello_wire)).suite));
                try testing.expectEqual(byte, @intFromEnum((try flights.Welcome.decode(&welcome_wire)).suite));
            },
            else => {
                try testing.expectError(error.InvalidSuite, flights.Hello.decode(&hello_wire));
                try testing.expectError(error.InvalidSuite, flights.Welcome.decode(&welcome_wire));
            },
        }
    }
}

test "peer pipe flight codecs reject zero indices" {
    var hello_wire = try sample_hello.encode();
    var welcome_wire = try sample_welcome.encode();
    var cookie_wire = try sample_cookie.encode();
    @memset(hello_wire[4..8], 0);
    @memset(welcome_wire[4..8], 0);
    @memset(cookie_wire[4..8], 0);
    try testing.expectError(error.ZeroIndex, flights.Hello.decode(&hello_wire));
    try testing.expectError(error.ZeroIndex, flights.Welcome.decode(&welcome_wire));
    try testing.expectError(error.ZeroIndex, flights.Cookie.decode(&cookie_wire));
    welcome_wire = try sample_welcome.encode();
    @memset(welcome_wire[8..12], 0);
    try testing.expectError(error.ZeroIndex, flights.Welcome.decode(&welcome_wire));

    var hello = sample_hello;
    var welcome = sample_welcome;
    var cookie = sample_cookie;
    hello.sender_index = 0;
    welcome.sender_index = 0;
    cookie.receiver_index = 0;
    try testing.expectError(error.ZeroIndex, hello.encode());
    try testing.expectError(error.ZeroIndex, welcome.encode());
    try testing.expectError(error.ZeroIndex, cookie.encode());
    welcome = sample_welcome;
    welcome.receiver_index = 0;
    try testing.expectError(error.ZeroIndex, welcome.encode());
}

test "peer pipe flight Welcome allows equal indices from different peers" {
    var welcome = sample_welcome;
    welcome.sender_index = std.math.maxInt(u32);
    welcome.receiver_index = welcome.sender_index;
    const encoded = try welcome.encode();
    try testing.expectEqualDeep(welcome, try flights.Welcome.decode(&encoded));
}
