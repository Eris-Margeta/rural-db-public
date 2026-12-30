//! Pinned primitive vectors and refusal checks for the local RPQE composition.
const std = @import("std");
const testing = std.testing;
const pq_vectors = @import("pq_vectors");
const rural = @import("rural");
const pq = rural.pq_provider;
const envelope = rural.security_envelope;
const lifecycle = rural.key_lifecycle;
const sealed = rural.sealed_session;

const allocator = testing.allocator;
const identity: envelope.Identity = .{ .key_id = @splat(0x41), .namespace = @splat(0x53) };
const replacement: envelope.Identity = .{ .key_id = @splat(0x42), .namespace = identity.namespace };
const direction = envelope.Direction.initiator_to_responder;
const bound_header_bytes = envelope.header_bytes - @sizeOf(u32);
const oversized = [_]u8{0} ** (64 * 1024);

test "ML-KEM-768 reproduces pinned NIST key and encapsulation bytes" {
    try pq_vectors.checkKemKeygenAndEncapsulation();
}

test "ML-KEM-768 reproduces pinned NIST decapsulation and rejection secrets" {
    try pq_vectors.checkKemDecapsulation();
}

test "ML-DSA-65 reproduces pinned NIST public and secret key bytes" {
    try pq_vectors.checkSignatureKeygen();
}

test "ML-DSA-65 verifies the pinned NIST signature and refuses the invalid vector" {
    try pq_vectors.checkSignatureVerification();
}

fn wrongLengths(comptime length: usize) [4]usize {
    return .{ 0, length - 1, length + 1, oversized.len };
}

test "ML-KEM-768 refuses wrong public key, secret key and ciphertext lengths" {
    const pair = try pq.Kem.KeyPair.generateDeterministic(@splat(0x35));
    const public_key = pair.public_key.toBytes();
    const secret_key = pair.secret_key.toBytes();
    const encapsulated = (try pq.publicKey(&public_key)).encapsDeterministic(&@splat(0x63));
    const ciphertext = encapsulated.ciphertext;
    try testing.expectEqual(encapsulated.shared_secret, try pq.decapsulate(&secret_key, &ciphertext));

    var input = oversized;
    @memcpy(input[0..public_key.len], &public_key);
    for (wrongLengths(public_key.len)) |length| {
        try testing.expectError(error.InvalidKey, pq.publicKey(input[0..length]));
    }
    @memcpy(input[0..secret_key.len], &secret_key);
    for (wrongLengths(secret_key.len)) |length| {
        try testing.expectError(error.InvalidKey, pq.secretKey(input[0..length]));
        try testing.expectError(error.InvalidKey, pq.decapsulate(input[0..length], &ciphertext));
    }
    @memcpy(input[0..ciphertext.len], &ciphertext);
    for (wrongLengths(ciphertext.len)) |length| {
        try testing.expectError(error.InvalidCiphertext, pq.decapsulate(&secret_key, input[0..length]));
    }
}

test "ML-KEM-768 single-bit ciphertext changes give only the implicit rejection secret" {
    const seed = testing.random_seed;
    errdefer std.debug.print("ML-KEM mutation seed=0x{x}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var key_seed: [pq.Kem.seed_length]u8 = undefined;
    var message: [pq.Kem.encaps_seed_length]u8 = undefined;
    random.bytes(&key_seed);
    random.bytes(&message);
    const pair = try pq.Kem.KeyPair.generateDeterministic(key_seed);
    const secret_key = pair.secret_key.toBytes();
    const encapsulated = pair.public_key.encapsDeterministic(&message);
    const original = try pq.decapsulate(&secret_key, &encapsulated.ciphertext);
    try testing.expectEqual(encapsulated.shared_secret, original);

    const positions = [_]usize{ 0, encapsulated.ciphertext.len - 1, random.uintLessThan(usize, encapsulated.ciphertext.len) };
    for (positions) |offset| {
        for (0..8) |bit| {
            var damaged = encapsulated.ciphertext;
            damaged[offset] ^= @as(u8, 1) << @intCast(bit);
            errdefer std.debug.print("ML-KEM mutation at byte {d}, bit {d}\n", .{ offset, bit });
            const rejected = try pq.decapsulate(&secret_key, &damaged);
            try testing.expect(!std.mem.eql(u8, &original, &rejected));
        }
    }
}

// The RPQE header binds the identity and sequence to the sealed payload.
// The trailing payload length is checked by the envelope parser.
fn sealFrame(state: *lifecycle.State, session: *sealed.Session, output: []u8, plaintext: []const u8) ![]u8 {
    const header: envelope.Header = .{
        .identity = state.identity,
        .direction = state.direction,
        .sequence = try state.reserveSend(),
    };
    _ = try envelope.encodeInto(output, header, "");
    const payload = try session.seal(allocator, plaintext, output[0..bound_header_bytes]);
    defer allocator.free(payload);
    return envelope.encodeInto(output, header, payload);
}

fn openFrame(state: *lifecycle.State, session: *sealed.Session, frame: []const u8) ![]u8 {
    const parsed = try envelope.parse(frame);
    const ticket = try state.reserveReceive(parsed.header);
    const plaintext = session.open(allocator, parsed.payload, frame[0..bound_header_bytes]) catch |err| {
        try state.finishReceive(ticket, .definite_no_effect);
        return err;
    };
    errdefer allocator.free(plaintext);
    try state.finishReceive(ticket, .authenticated_accepted);
    return plaintext;
}

fn expectFramePlaintext(expected: []const u8, result: anyerror![]u8) !void {
    const plaintext = try result;
    defer allocator.free(plaintext);
    try testing.expectEqualStrings(expected, plaintext);
}

test "every single-bit change to the RPQE header or sealed frame refuses plaintext" {
    const plaintext = "authenticated payload";
    var sender = try lifecycle.State.init(identity, direction);
    var receiver = try lifecycle.State.init(identity, direction);
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    var output: [envelope.header_bytes + sealed.overhead + plaintext.len]u8 = undefined;
    const frame = try sealFrame(&sender, &session, &output, plaintext);
    const ciphertext_start = envelope.header_bytes + sealed.header_bytes;
    const nonce_end = ciphertext_start - @sizeOf(u32);
    const nonce_start = nonce_end - 12;
    for (frame, 0..) |*byte, offset| {
        for (0..8) |bit| {
            const mask = @as(u8, 1) << @intCast(bit);
            byte.* ^= mask;
            defer byte.* ^= mask;
            errdefer std.debug.print("RPQE mutation at byte {d}, bit {d}\n", .{ offset, bit });
            if (openFrame(&receiver, &session, frame)) |opened| {
                allocator.free(opened);
                return error.TestExpectedRefusal;
            } else |err| {
                const in_nonce = offset >= nonce_start and offset < nonce_end;
                if (in_nonce or offset >= ciphertext_start) {
                    try testing.expectEqual(error.AuthenticationFailed, err);
                }
            }
            try testing.expectEqual(@as(u64, 0), receiver.receive_next);
            try testing.expectEqual(null, receiver.pending);
        }
    }
    try expectFramePlaintext(plaintext, openFrame(&receiver, &session, frame));
}

test "sealed frames refuse replay and reordering without consuming a receive" {
    var sender = try lifecycle.State.init(identity, direction);
    var receiver = try lifecycle.State.init(identity, direction);
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    var first_output: [256]u8 = undefined;
    var second_output: [256]u8 = undefined;
    const first = try sealFrame(&sender, &session, &first_output, "first");
    const second = try sealFrame(&sender, &session, &second_output, "second");

    try testing.expectError(error.OutOfOrder, openFrame(&receiver, &session, second));
    // Changing sequence 1 to 0 passes the ordering guard and fails AEAD.
    second[bound_header_bytes - 1] ^= 1;
    try testing.expectError(error.AuthenticationFailed, openFrame(&receiver, &session, second));
    second[bound_header_bytes - 1] ^= 1;
    try testing.expectEqual(@as(u64, 0), receiver.receive_next);
    try expectFramePlaintext("first", openFrame(&receiver, &session, first));
    try testing.expectError(error.Replay, openFrame(&receiver, &session, first));
    try expectFramePlaintext("second", openFrame(&receiver, &session, second));
    try testing.expectError(error.Replay, openFrame(&receiver, &session, second));
    try testing.expectEqual(@as(u64, 2), receiver.receive_next);
    try testing.expectEqual(null, receiver.pending);
}

test "retiring a session wipes its key and only the rotated identity can admit new frames" {
    var sender = try lifecycle.State.init(identity, direction);
    var receiver = try lifecycle.State.init(identity, direction);
    var retired: sealed.Session = .{};
    try retired.init(testing.io);
    defer retired.deinit() catch unreachable;
    var old_output: [256]u8 = undefined;
    const old_frame = try sealFrame(&sender, &retired, &old_output, "under the old key");
    const old_payload = (try envelope.parse(old_frame)).payload;
    try testing.expect(!std.mem.allEqual(u8, &retired.key, 0));

    try sender.rotate(1, replacement);
    try receiver.rotate(1, replacement);
    try retired.close();
    try testing.expect(std.mem.allEqual(u8, &retired.key, 0));
    try testing.expectError(error.SessionClosed, retired.seal(allocator, "new data", ""));
    try testing.expectError(error.SessionClosed, retired.open(allocator, old_payload, old_frame[0..bound_header_bytes]));
    try testing.expectError(error.AlreadyInitialized, retired.init(testing.io));

    var active: sealed.Session = .{};
    try active.init(testing.io);
    defer active.deinit() catch unreachable;
    try testing.expectError(error.WrongIdentity, openFrame(&receiver, &active, old_frame));
    try testing.expectError(error.WrongRevision, receiver.rotate(1, identity));
    var new_output: [256]u8 = undefined;
    const new_frame = try sealFrame(&sender, &active, &new_output, "under the new key");
    try expectFramePlaintext("under the new key", openFrame(&receiver, &active, new_frame));
    try testing.expectEqual(@as(u64, 2), receiver.revision);
}

test "closed, revoked and fenced lifecycle states refuse send, open and rotation" {
    var sender = try lifecycle.State.init(identity, direction);
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    var frame_output: [256]u8 = undefined;
    const frame = try sealFrame(&sender, &session, &frame_output, "never admitted");
    const header = (try envelope.parse(frame)).header;
    var refused_output: [256]u8 = undefined;
    for ([_]lifecycle.Mode{ .closed, .revoked, .fenced_unknown }) |terminal| {
        var state = try lifecycle.State.init(identity, direction);
        const pending = try state.reserveReceive(header);
        state.beginClose();
        try testing.expectEqual(lifecycle.Mode.closing, state.mode);
        try testing.expectError(error.ReceiveBusy, state.finishClose());
        switch (terminal) {
            .closed => {
                try state.finishReceive(pending, .definite_no_effect);
                try state.finishClose();
            },
            .revoked => {
                state.revoke();
                try testing.expectError(error.ReceiveBusy, state.finishClose());
                try state.finishReceive(pending, .definite_no_effect);
            },
            .fenced_unknown => try state.finishReceive(pending, .unknown_effect),
            else => unreachable,
        }
        try testing.expectEqual(terminal, state.mode);
        for (0..2) |_| {
            state.beginClose();
            state.revoke();
            try state.finishClose();
            try testing.expectEqual(terminal, state.mode);
            try testing.expectError(error.OwnerInactive, openFrame(&state, &session, frame));
            try testing.expectError(error.OwnerInactive, sealFrame(&state, &session, &refused_output, "refused"));
            try testing.expectError(error.OwnerInactive, state.rotate(1, replacement));
            try testing.expectError(error.StaleTicket, state.finishReceive(pending, .authenticated_accepted));
        }
        try testing.expectEqual(@as(u64, 0), state.receive_next);
        try testing.expectEqual(@as(u64, 0), state.send_next);
        try testing.expectEqual(@as(u64, 1), state.revision);
    }
}

const PlaintextProbe = struct {
    plaintext_length: usize,
    frees: usize = 0,
    zeroed_frees: usize = 0,

    fn observing(self: *PlaintextProbe) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(_: *anyopaque, length: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const bytes = allocator.rawAlloc(length, alignment, ret) orelse return null;
        @memset(bytes[0..length], 0xa5);
        return bytes;
    }

    fn free(context: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *PlaintextProbe = @ptrCast(@alignCast(context));
        if (bytes.len == self.plaintext_length) {
            self.frees += 1;
            if (std.mem.allEqual(u8, bytes, 0)) self.zeroed_frees += 1;
        }
        allocator.rawFree(bytes, alignment, ret);
    }
};

test "failed authentication and AAD allocation wipe plaintext before the allocator hook" {
    const plaintext = "wipe at reclamation";
    var session: sealed.Session = .{};
    try session.init(testing.io);
    defer session.deinit() catch unreachable;
    const frame = try session.seal(allocator, plaintext, "");
    defer allocator.free(frame);
    frame[frame.len - 1] ^= 1;
    var probe: PlaintextProbe = .{ .plaintext_length = plaintext.len };
    try testing.expectError(error.AuthenticationFailed, session.open(probe.observing(), frame, ""));
    try testing.expectEqual(@as(usize, 1), probe.frees);
    try testing.expectEqual(@as(usize, 1), probe.zeroed_frees);

    frame[frame.len - 1] ^= 1;
    var failing = testing.FailingAllocator.init(probe.observing(), .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, session.open(failing.allocator(), frame, ""));
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 2), probe.frees);
    try testing.expectEqual(@as(usize, 2), probe.zeroed_frees);
    try expectFramePlaintext(plaintext, session.open(allocator, frame, ""));
}

fn failEntropy(_: ?*anyopaque, bytes: []u8) std.Io.RandomSecureError!void {
    @memset(bytes[0..16], 0x77);
    return error.EntropyUnavailable;
}

test "entropy failure wipes the key slot and consumes the session owner" {
    var vtable = std.Io.failing.vtable.*;
    vtable.randomSecure = failEntropy;
    const io: std.Io = .{ .userdata = null, .vtable = &vtable };
    // Preload the key slot so omitting the wipe would be observable.
    var session: sealed.Session = .{ .key = @splat(0xa5) };
    try testing.expectError(error.EntropyUnavailable, session.init(io));
    defer session.deinit() catch unreachable;
    try testing.expect(std.mem.allEqual(u8, &session.key, 0));
    try testing.expectError(error.AlreadyInitialized, session.init(testing.io));
    try testing.expectError(error.SessionClosed, session.seal(allocator, "new data", ""));
}
