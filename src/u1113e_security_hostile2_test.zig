//! Typed refusals at the RPQE, sealed-session, lifecycle and ML-KEM boundaries.
const std = @import("std");
const testing = std.testing;
const envelope = @import("security/envelope.zig");
const lifecycle = @import("security/key_lifecycle.zig");
const sealed = @import("security/sealed_session.zig");
const pq = @import("security/pq_provider.zig");

const allocator = testing.allocator;
const header: envelope.Header = .{
    .identity = .{ .key_id = @splat(0xA1), .namespace = @splat(0x5E) },
    .direction = .initiator_to_responder,
    .sequence = 0,
};
const outer_length = envelope.header_bytes - @sizeOf(u32);
const sealed_length = sealed.header_bytes - @sizeOf(u32);
const sealed_nonce = sealed_length - @bitSizeOf(u96) / 8;

fn expectOpenError(expected: anyerror, result: anyerror![]u8) !void {
    const plaintext = result catch |err| return testing.expectEqual(expected, err);
    allocator.free(plaintext);
    return error.TestExpectedError;
}

// ---------------------------------------------------------------- RPQE envelope

test "hostile2: every truncated RPQE prefix returns InvalidEnvelope" {
    const payload = "RPQE payload";
    var buffer: [envelope.header_bytes + payload.len]u8 = undefined;
    const frame = try envelope.encodeInto(&buffer, header, payload);
    for (0..frame.len) |end| {
        try testing.expectError(error.InvalidEnvelope, envelope.parse(frame[0..end]));
    }
}

test "hostile2: each flipped RPQE length byte is refused" {
    var frame: [envelope.header_bytes + 1]u8 = undefined;
    _ = try envelope.encodeInto(&frame, header, "x");
    for (outer_length..envelope.header_bytes) |offset| {
        var forged = frame;
        forged[offset] ^= 1;
        const expected = if (offset < outer_length + 2) error.PayloadTooLarge else error.InvalidEnvelope;
        try testing.expectError(expected, envelope.parse(&forged));
    }
}

test "hostile2: RPQE rejects prefixes above its payload limit" {
    var frame: [envelope.header_bytes]u8 = undefined;
    _ = try envelope.encodeInto(&frame, header, "");
    for ([_]u32{ envelope.max_payload + 1, std.math.maxInt(u32) }) |length| {
        std.mem.writeInt(u32, frame[outer_length..], length, .big);
        try testing.expectError(error.PayloadTooLarge, envelope.parse(&frame));
    }
}

test "hostile2: RPQE refuses a trailing byte on a zero-length payload" {
    var frame: [envelope.header_bytes + 1]u8 = undefined;
    const empty = try envelope.encodeInto(&frame, header, "");
    try testing.expectEqualSlices(u8, "", (try envelope.parse(empty)).payload);
    frame[empty.len] = 0x42;
    try testing.expectError(error.InvalidEnvelope, envelope.parse(&frame));
}

test "hostile2: RPQE accepts the maximum payload and refuses an oversize frame" {
    const payload = [_]u8{0x42} ** (envelope.max_payload + 1);
    var frame: [envelope.header_bytes + payload.len]u8 = undefined;
    const maximum = try envelope.encodeInto(&frame, header, payload[0..envelope.max_payload]);
    try testing.expectEqualSlices(u8, payload[0..envelope.max_payload], (try envelope.parse(maximum)).payload);
    try testing.expectError(error.PayloadTooLarge, envelope.encodeInto(&frame, header, &payload));
    frame[maximum.len] = payload[envelope.max_payload];
    try testing.expectError(error.InvalidEnvelope, envelope.parse(&frame));
}

// ---------------------------------------------------------------- sealed session

test "hostile2: every truncated sealed frame returns InvalidEnvelope" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, "sealed payload", "context");
    defer allocator.free(frame);
    for (0..frame.len) |end| {
        try expectOpenError(error.InvalidEnvelope, session.open(allocator, frame[0..end], "context"));
    }
}

test "hostile2: a bit flip in each sealed tag byte returns AuthenticationFailed" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, "sealed payload", "context");
    defer allocator.free(frame);
    for (frame[sealed.header_bytes + "sealed payload".len ..]) |*byte| {
        byte.* ^= 1;
        try expectOpenError(error.AuthenticationFailed, session.open(allocator, frame, "context"));
        byte.* ^= 1;
    }
}

test "hostile2: a bit flip in each sealed nonce byte returns AuthenticationFailed" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, "sealed payload", "context");
    defer allocator.free(frame);
    for (frame[sealed_nonce..sealed_length]) |*byte| {
        byte.* ^= 0x80;
        try expectOpenError(error.AuthenticationFailed, session.open(allocator, frame, "context"));
        byte.* ^= 0x80;
    }
}

test "hostile2: each flipped sealed length byte is refused" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, "x", "");
    defer allocator.free(frame);
    for (frame[sealed_length..sealed.header_bytes], 0..) |*byte, offset| {
        byte.* ^= 1;
        const expected = if (offset < 2) error.InvalidEnvelope else error.InputLimit;
        try expectOpenError(expected, session.open(allocator, frame, ""));
        byte.* ^= 1;
    }
}

test "hostile2: a maximal sealed length prefix is refused before allocation" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, "", "");
    defer allocator.free(frame);
    std.mem.writeInt(u32, frame[sealed_length..][0..4], std.math.maxInt(u32), .little);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try testing.expectError(error.InputLimit, session.open(failing.allocator(), frame, ""));
    try testing.expect(!failing.has_induced_failure);
}

test "hostile2: zero-length sealed plaintext still requires a valid tag" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, "", "context");
    defer allocator.free(frame);
    try testing.expectEqual(sealed.overhead, frame.len);
    const plaintext = try session.open(allocator, frame, "context");
    defer allocator.free(plaintext);
    try testing.expectEqualSlices(u8, "", plaintext);
    frame[frame.len - 1] ^= 0x80;
    try expectOpenError(error.AuthenticationFailed, session.open(allocator, frame, "context"));
}

test "hostile2: maximum sealed payload fits the budget and refuses an extra byte" {
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const aad = "ab";
    const max_payload = (sealed.max_bytes - sealed.overhead - aad.len) / 2;
    const payload = [_]u8{0xA5} ** (max_payload + 1);
    const frame = try session.seal(allocator, payload[0..max_payload], aad);
    defer allocator.free(frame);
    const plaintext = try session.open(allocator, frame, aad);
    defer allocator.free(plaintext);
    try testing.expectEqualSlices(u8, payload[0..max_payload], plaintext);
    try expectOpenError(error.InputLimit, session.seal(allocator, &payload, aad));
    try expectOpenError(error.InputLimit, session.open(allocator, frame, aad ++ "c"));
}

// ---------------------------------------------------------------- lifecycle

/// Follow the receive order from the RPQE composition. The encoded header
/// before the length field is the associated data for the sealed payload.
fn receive(state: *lifecycle.State, session: *sealed.Session, frame: []const u8) ![]u8 {
    const parsed = try envelope.parse(frame);
    const ticket = try state.reserveReceive(parsed.header);
    const plaintext = session.open(allocator, parsed.payload, frame[0..outer_length]) catch |err| {
        try state.finishReceive(ticket, .definite_no_effect);
        return err;
    };
    errdefer allocator.free(plaintext);
    try state.finishReceive(ticket, .authenticated_accepted);
    return plaintext;
}

fn sealFrame(session: *sealed.Session, frame: []u8, metadata: envelope.Header, plaintext: []const u8) ![]const u8 {
    _ = try envelope.encodeInto(frame, metadata, "");
    const payload = try session.seal(allocator, plaintext, frame[0..outer_length]);
    defer allocator.free(payload);
    return envelope.encodeInto(frame, metadata, payload);
}

test "hostile2: every replay of an authenticated session frame returns Replay" {
    var state = try lifecycle.State.init(header.identity, header.direction);
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    var buffer: [256]u8 = undefined;
    const frame = try sealFrame(&session, &buffer, header, "open once");
    const plaintext = try receive(&state, &session, frame);
    defer allocator.free(plaintext);
    try testing.expectEqualSlices(u8, "open once", plaintext);
    for (0..2) |_| try expectOpenError(error.Replay, receive(&state, &session, frame));
    try testing.expectEqual(@as(u64, 1), state.receive_next);
    try testing.expectEqual(null, state.pending);
}

test "hostile2: revocation refuses a fresh authenticated frame and its pending ticket" {
    var state = try lifecycle.State.init(header.identity, header.direction);
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    var buffer: [256]u8 = undefined;
    const frame = try sealFrame(&session, &buffer, header, "revoked");
    const pending = try state.reserveReceive(header);

    state.revoke();
    try expectOpenError(error.OwnerInactive, receive(&state, &session, frame));
    try testing.expectError(error.OwnerInactive, state.reserveSend());
    try testing.expectError(error.OwnerInactive, state.finishReceive(pending, .authenticated_accepted));
    try testing.expectEqual(@as(u64, 0), state.receive_next);
    try testing.expectEqual(null, state.pending);
}

test "hostile2: sequence expiry refuses the next authenticated frame and send" {
    const limit = std.math.maxInt(u64);
    var state = try lifecycle.State.init(header.identity, header.direction);
    state.send_next = limit - 1;
    state.receive_next = limit - 1;
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    var buffer: [256]u8 = undefined;
    var metadata = header;
    metadata.sequence = try state.reserveSend();
    try testing.expectEqual(@as(u64, limit - 1), metadata.sequence);
    const last = try sealFrame(&session, &buffer, metadata, "last allowed");
    const plaintext = try receive(&state, &session, last);
    defer allocator.free(plaintext);
    try testing.expectEqualSlices(u8, "last allowed", plaintext);

    metadata.sequence = limit;
    const expired = try sealFrame(&session, &buffer, metadata, "past the limit");
    try expectOpenError(error.SequenceExhausted, receive(&state, &session, expired));
    try testing.expectError(error.SequenceExhausted, state.reserveSend());
    try testing.expectEqual(@as(u64, limit), state.receive_next);
    try testing.expectEqual(null, state.pending);
}

// ---------------------------------------------------------------- PQ provider

test "hostile2: ML-KEM refuses truncated and extended key encodings" {
    const pair = try pq.Kem.KeyPair.generateDeterministic(@splat(0x51));
    const public = pair.public_key.toBytes();
    const secret = pair.secret_key.toBytes();
    for ([_]usize{ 0, 1, public.len - 1 }) |length| {
        try testing.expectError(error.InvalidKey, pq.publicKey(public[0..length]));
    }
    for ([_]usize{ 0, 1, secret.len - 1 }) |length| {
        try testing.expectError(error.InvalidKey, pq.secretKey(secret[0..length]));
    }
    try testing.expectError(error.InvalidKey, pq.publicKey(&(public ++ [_]u8{0})));
    try testing.expectError(error.InvalidKey, pq.secretKey(&(secret ++ [_]u8{0})));
}

test "hostile2: ML-KEM decapsulation refuses truncated and extended ciphertext" {
    const pair = try pq.Kem.KeyPair.generateDeterministic(@splat(0x52));
    const secret = pair.secret_key.toBytes();
    const encapsulated = pair.public_key.encapsDeterministic(&@splat(0x62));
    const ciphertext = encapsulated.ciphertext;
    try testing.expectEqual(encapsulated.shared_secret, try pq.decapsulate(&secret, &ciphertext));
    for ([_]usize{ 0, 1, ciphertext.len - 1 }) |length| {
        try testing.expectError(error.InvalidCiphertext, pq.decapsulate(&secret, ciphertext[0..length]));
    }
    try testing.expectError(error.InvalidCiphertext, pq.decapsulate(&secret, &(ciphertext ++ [_]u8{0})));
}

test "hostile2: ML-KEM refuses a key with a flipped embedded public-key digest" {
    const pair = try pq.Kem.KeyPair.generateDeterministic(@splat(0x53));
    var secret = pair.secret_key.toBytes();
    const encapsulated = pair.public_key.encapsDeterministic(&@splat(0x63));
    const digest_offset = secret.len - 2 * pq.Kem.shared_length;
    for ([_]usize{ digest_offset, digest_offset + pq.Kem.shared_length - 1 }) |offset| {
        secret[offset] ^= 1;
        try testing.expectError(error.InvalidKey, pq.secretKey(&secret));
        try testing.expectError(error.InvalidKey, pq.decapsulate(&secret, &encapsulated.ciphertext));
        secret[offset] ^= 1;
    }
}

test "hostile2: ML-KEM refuses a noncanonical public key even with a matching digest" {
    const pair = try pq.Kem.KeyPair.generateDeterministic(@splat(0x54));
    var public = pair.public_key.toBytes();
    // The first packed 12-bit coefficient becomes 4095, above the modulus 3329.
    public[0] = 0xff;
    public[1] |= 0x0f;
    try testing.expectError(error.InvalidKey, pq.publicKey(&public));

    var secret = pair.secret_key.toBytes();
    const digest_offset = secret.len - 2 * pq.Kem.shared_length;
    const public_offset = digest_offset - public.len;
    @memcpy(secret[public_offset..digest_offset], &public);
    std.crypto.hash.sha3.Sha3_256.hash(&public, secret[digest_offset..][0..32], .{});
    try testing.expectError(error.InvalidKey, pq.secretKey(&secret));
}
