const std = @import("std");
const testing = std.testing;
const pipe = @import("transport/pipe_frame.zig");

const fixture_key: [32]u8 = .{
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
};
const receiver_index = 0x78563412;

// Generated with OpenSSL EVP using the spec's header, nonce and inner plaintext.
const chacha_fixture = "040000001234567800000000000000001db83044df87cad113615c61af434e27f8b1f3f5e1ad5b5cecf8fc122a35755c6ba285827b7bd7b9fab29bdbbc04f625";
const aes_fixture = "0400000012345678030000000000000021dedb5a6007d7cd2d29448496f70970d180e7ecafaf80675170fe050d539411e4721091a30977e585d52e1fb4eb0f53";

test "peer pipe frame matches independent wire fixtures for both suites" {
    const fixtures = .{
        .{ pipe.Suite.chacha, pipe.Direction.initiator_to_responder, 0, chacha_fixture },
        .{ pipe.Suite.aes, pipe.Direction.responder_to_initiator, 3, aes_fixture },
    };
    inline for (fixtures) |fixture| {
        const suite, const direction, const counter, const hex = fixture;
        var sender = try pipe.Sender.init(.udp, suite, direction, receiver_index, fixture_key);
        defer sender.deinit();
        var receiver = try pipe.Receiver.init(.udp, suite, direction, receiver_index, fixture_key);
        defer receiver.deinit();

        var wire: [64]u8 = undefined;
        for (0..counter) |_| _ = try sender.seal("", &wire);
        var expected: [64]u8 = undefined;
        try testing.expectEqualSlices(u8, try std.fmt.hexToBytes(&expected, hex), try sender.seal("rural", &wire));

        var out: [5]u8 = undefined;
        try testing.expectEqualStrings("rural", try receiver.open(&expected, &out));
    }
}

test "peer pipe frame uses the smallest bucket and an exact TCP prefix" {
    const cases = [_]struct { mode: pipe.Mode, len: usize, bucket: usize }{
        .{ .mode = .udp, .len = 0, .bucket = 64 },
        .{ .mode = .udp, .len = 30, .bucket = 64 },
        .{ .mode = .udp, .len = 31, .bucket = 256 },
        .{ .mode = .udp, .len = 222, .bucket = 256 },
        .{ .mode = .udp, .len = 223, .bucket = 1024 },
        .{ .mode = .udp, .len = 990, .bucket = 1024 },
        .{ .mode = .udp, .len = 991, .bucket = 1232 },
        .{ .mode = .udp, .len = 1198, .bucket = 1232 },
        .{ .mode = .tcp, .len = 0, .bucket = 4096 },
        .{ .mode = .tcp, .len = 4062, .bucket = 4096 },
        .{ .mode = .tcp, .len = 4063, .bucket = 16384 },
        .{ .mode = .tcp, .len = 16350, .bucket = 16384 },
    };
    var payload: [16351]u8 = undefined;
    for (&payload, 0..) |*byte, index| byte.* = @truncate(index);
    var wire: [16389]u8 = undefined;
    var out: [16350]u8 = undefined;
    for ([_]pipe.Mode{ .udp, .tcp }) |mode| {
        const prefix: usize = if (mode == .tcp) 4 else 0;
        var sender = try pipe.Sender.init(mode, .chacha, .initiator_to_responder, receiver_index, fixture_key);
        defer sender.deinit();
        var receiver = try pipe.Receiver.init(mode, .chacha, .initiator_to_responder, receiver_index, fixture_key);
        defer receiver.deinit();

        for (cases) |case| {
            if (case.mode != mode) continue;
            const sealed = try sender.seal(payload[0..case.len], &wire);
            try testing.expectEqual(prefix + case.bucket, sealed.len);
            if (mode == .tcp) {
                try testing.expectEqual(case.bucket, std.mem.readInt(u32, wire[0..4], .little));
                wire[0] = 1;
                try testing.expectError(error.InvalidFrame, receiver.open(sealed, &out));
                wire[0] = 0;
            }
            try testing.expectError(error.InvalidFrame, receiver.open(sealed[0 .. sealed.len - 1], &out));
            try testing.expectError(error.InvalidFrame, receiver.open(wire[0 .. sealed.len + 1], &out));
            try testing.expectEqualSlices(u8, payload[0..case.len], try receiver.open(sealed, &out));
        }
        const too_large: usize = if (mode == .tcp) 16351 else 1199;
        try testing.expectError(error.PayloadTooLarge, sender.seal(payload[0..too_large], &wire));
    }
}

test "peer pipe frame rejects malformed and unauthenticated frames without releasing data" {
    var wire: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&wire, chacha_fixture);
    var receiver = try pipe.Receiver.init(.udp, .chacha, .initiator_to_responder, receiver_index, fixture_key);
    defer receiver.deinit();
    var out = [_]u8{0xa5} ** 5;

    for ([_]usize{ 0, 1, 2, 3, 4 }) |offset| {
        wire[offset] ^= 1;
        try testing.expectError(error.InvalidFrame, receiver.open(&wire, &out));
        wire[offset] ^= 1;
    }
    const invalid_inners = .{
        // Inner length 31 exceeds the 30-byte payload capacity.
        "0400000012345678000000000000000007b84231ade6a6d113615c61af434e27f8b1f3f5e1ad5b5cecf8fc122a35755cfe455cc18316c223af262cfb5b543d22",
        // Last padding byte is nonzero.
        "040000001234567800000000000000001db83044df87cad113615c61af434e27f8b1f3f5e1ad5b5cecf8fc122a35755df2e27e8e90caed40546487d74e709614",
    };
    inline for (invalid_inners) |hex| {
        var malformed: [64]u8 = undefined;
        try testing.expectError(error.InvalidFrame, receiver.open(try std.fmt.hexToBytes(&malformed, hex), &out));
    }
    // A forged forward counter would evict counter zero if applied before authentication.
    for ([_]usize{ 9, 16, 63 }) |offset| {
        wire[offset] ^= 0x80;
        try testing.expectError(error.AuthenticationFailed, receiver.open(&wire, &out));
        wire[offset] ^= 0x80;
    }
    var wrong_direction = try pipe.Receiver.init(.udp, .chacha, .responder_to_initiator, receiver_index, fixture_key);
    defer wrong_direction.deinit();
    try testing.expectError(error.AuthenticationFailed, wrong_direction.open(&wire, &out));
    var wrong_suite = try pipe.Receiver.init(.udp, .aes, .initiator_to_responder, receiver_index, fixture_key);
    defer wrong_suite.deinit();
    try testing.expectError(error.AuthenticationFailed, wrong_suite.open(&wire, &out));
    try testing.expectError(error.OutputTooSmall, receiver.open(&wire, out[0..4]));
    try testing.expectEqualSlices(u8, &([_]u8{0xa5} ** 5), &out);
    try testing.expectEqualStrings("rural", try receiver.open(&wire, &out));
    try testing.expectError(error.Replay, receiver.open(&wire, &out));
}

test "peer pipe frame replay window accepts reordering and clears slots on advance" {
    var sender = try pipe.Sender.init(.udp, .chacha, .initiator_to_responder, receiver_index, fixture_key);
    defer sender.deinit();
    var receiver = try pipe.Receiver.init(.udp, .chacha, .initiator_to_responder, receiver_index, fixture_key);
    defer receiver.deinit();
    const counters = [_]u64{ 0, 1, 2047, 2048, 4095, 4096, 6143 };
    var frames: [counters.len][64]u8 = undefined;
    for (counters, &frames) |counter, *frame| {
        sender.next_counter = counter;
        _ = try sender.seal("", frame);
    }
    var out: [0]u8 = undefined;
    _ = try receiver.open(&frames[2], &out);
    _ = try receiver.open(&frames[0], &out);
    try testing.expectError(error.Replay, receiver.open(&frames[0], &out));
    _ = try receiver.open(&frames[3], &out);
    try testing.expectError(error.Replay, receiver.open(&frames[0], &out));
    _ = try receiver.open(&frames[1], &out);
    _ = try receiver.open(&frames[6], &out);
    try testing.expectError(error.Replay, receiver.open(&frames[4], &out));
    _ = try receiver.open(&frames[5], &out);
    try testing.expectError(error.Replay, receiver.open(&frames[5], &out));
    try testing.expectError(error.Replay, receiver.open(&frames[6], &out));
}

test "peer pipe frame preflights rekey limits, excluding the TCP prefix" {
    var sender = try pipe.Sender.init(.tcp, .aes, .initiator_to_responder, receiver_index, fixture_key);
    defer sender.deinit();
    var receiver = try pipe.Receiver.init(.tcp, .aes, .initiator_to_responder, receiver_index, fixture_key);
    defer receiver.deinit();
    var wire: [4096 + 4]u8 = undefined;
    var out: [1]u8 = undefined;
    const frame_limit = 1 << 20;
    const byte_limit = 1 << 30;

    sender.next_counter = frame_limit - 1;
    try testing.expectError(error.OutputTooSmall, sender.seal("x", wire[0..4096]));
    try testing.expectEqual(@as(u64, frame_limit - 1), sender.next_counter);
    const sealed = try sender.seal("x", &wire);
    try testing.expectError(error.RekeyRequired, sender.seal("x", &wire));
    std.mem.writeInt(u64, wire[12..20], frame_limit, .little);
    try testing.expectError(error.RekeyRequired, receiver.open(sealed, &out));
    std.mem.writeInt(u64, wire[12..20], frame_limit - 1, .little);
    receiver.bucket_bytes = byte_limit - 4095;
    try testing.expectError(error.RekeyRequired, receiver.open(sealed, &out));
    receiver.bucket_bytes = byte_limit - 4096;
    try testing.expectEqualStrings("x", try receiver.open(sealed, &out));
    try testing.expectEqual(@as(u64, byte_limit), receiver.bucket_bytes);

    var byte_sender = try pipe.Sender.init(.tcp, .aes, .initiator_to_responder, receiver_index, fixture_key);
    defer byte_sender.deinit();
    byte_sender.bucket_bytes = byte_limit - 4095;
    try testing.expectError(error.RekeyRequired, byte_sender.seal("y", &wire));
    byte_sender.bucket_bytes = byte_limit - 4096;
    const next = try byte_sender.seal("y", &wire);
    try testing.expectError(error.RekeyRequired, byte_sender.seal("y", &wire));
    try testing.expectEqual(@as(u64, byte_limit), byte_sender.bucket_bytes);
    try testing.expectError(error.RekeyRequired, receiver.open(next, &out));
}

test "peer pipe frame deinit clears the key and closes both directions" {
    var sender = try pipe.Sender.init(.udp, .chacha, .initiator_to_responder, receiver_index, fixture_key);
    var receiver = try pipe.Receiver.init(.udp, .chacha, .initiator_to_responder, receiver_index, fixture_key);
    sender.deinit();
    receiver.deinit();
    try testing.expect(std.mem.allEqual(u8, &sender.key, 0));
    try testing.expect(std.mem.allEqual(u8, &receiver.key, 0));
    var wire: [64]u8 = undefined;
    try testing.expectError(error.Closed, sender.seal("", &wire));
    var out: [0]u8 = undefined;
    try testing.expectError(error.Closed, receiver.open("", &out));
}
