//! Hostile-input suite for the local security layer: the RPQE metadata
//! envelope (security/envelope.zig), the synthetic AEAD owner
//! (security/sealed_session.zig) and the volatile key lifecycle
//! (security/key_lifecycle.zig). Every forged, replayed, truncated, extended,
//! reordered or downgraded input must be refused without a panic, and key
//! material must be wiped. It sits at src/ so the files' relative imports stay
//! inside the module path; it does not import "rural".
const std = @import("std");
const testing = std.testing;
const envelope = @import("security/envelope.zig");
const sealed = @import("security/sealed_session.zig");
const lifecycle = @import("security/key_lifecycle.zig");
const Session = sealed.Session;

// ---------------------------------------------------------------- allocator

/// Counts allocations and remembers whether the last raw free of a buffer of
/// `watch_len` bytes was all zeros (the plaintext wipe seam).
const Counting = struct {
    parent: std.mem.Allocator,
    allocs: usize = 0,
    frees: usize = 0,
    watch_len: usize = std.math.maxInt(usize),
    watched_frees: usize = 0,
    watched_zeroed: usize = 0,

    fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const bytes = self.parent.rawAlloc(len, alignment, ret) orelse return null;
        self.allocs += 1;
        return bytes;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        return self.parent.rawResize(memory, alignment, len, ret);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        self.frees += 1;
        if (memory.len == self.watch_len) {
            self.watched_frees += 1;
            if (std.mem.allEqual(u8, memory, 0)) self.watched_zeroed += 1;
        }
        self.parent.rawFree(memory, alignment, ret);
    }
    fn outstanding(self: *const Counting) usize {
        return self.allocs - self.frees;
    }
};

// ---------------------------------------------------------------- composite channel

const id_a: envelope.Identity = .{ .key_id = @splat(0xA1), .namespace = @splat(0x5E) };
const id_b: envelope.Identity = .{ .key_id = @splat(0xB2), .namespace = @splat(0x5E) };
const dir = envelope.Direction.initiator_to_responder;
/// The outer header bytes bound into the inner AEAD as associated data. The
/// trailing payload length is bound by the exact-length parse instead.
const bound_header = envelope.header_bytes - 4;

/// Documented composition: lifecycle reserves a sequence, the session seals
/// the plaintext with the outer header as associated data, the RPQE envelope
/// carries it. Receiving parses, binds and reserves before opening, and
/// finishes the ticket with the authentication result.
const Channel = struct {
    session: Session = .{},
    sender: lifecycle.State,
    receiver: lifecycle.State,

    fn init(self: *Channel) !void {
        self.* = .{ .sender = try lifecycle.State.init(id_a, dir), .receiver = try lifecycle.State.init(id_a, dir) };
        try self.session.init(testing.io);
    }
    fn deinit(self: *Channel) void {
        self.session.deinit() catch unreachable;
    }

    fn send(self: *Channel, allocator: std.mem.Allocator, plaintext: []const u8) ![]u8 {
        const header: envelope.Header = .{ .identity = self.sender.identity, .direction = dir, .sequence = try self.sender.reserveSend() };
        var prefix: [envelope.header_bytes]u8 = undefined;
        _ = try envelope.encodeInto(&prefix, header, "");
        const inner = try self.session.seal(allocator, plaintext, prefix[0..bound_header]);
        defer allocator.free(inner);
        const outer = try allocator.alloc(u8, envelope.header_bytes + inner.len);
        errdefer allocator.free(outer);
        _ = try envelope.encodeInto(outer, header, inner);
        return outer;
    }

    fn receive(self: *Channel, allocator: std.mem.Allocator, outer: []const u8) ![]u8 {
        const parsed = try envelope.parse(outer);
        const ticket = try self.receiver.reserveReceive(parsed.header);
        const plaintext = self.session.open(allocator, parsed.payload, outer[0..bound_header]) catch |err| {
            try self.receiver.finishReceive(ticket, .definite_no_effect);
            return err;
        };
        errdefer allocator.free(plaintext);
        try self.receiver.finishReceive(ticket, .authenticated_accepted);
        return plaintext;
    }
};

fn expectRefused(result: anyerror![]u8) !void {
    if (result) |bytes| {
        testing.allocator.free(bytes);
        return error.TestExpectedRefusal;
    } else |_| {}
}

// ================================================================ envelope + session composite

test "hostile: flipping any byte of a composite message is refused" {
    var ch: Channel = undefined;
    try ch.init();
    defer ch.deinit();
    const outer = try ch.send(testing.allocator, "transfer 10 to bob");
    defer testing.allocator.free(outer);
    for (0..outer.len) |at| {
        for ([_]u8{ 0x01, 0x80, 0xFF }) |mask| {
            const copy = try testing.allocator.dupe(u8, outer);
            defer testing.allocator.free(copy);
            copy[at] ^= mask;
            try expectRefused(ch.receive(testing.allocator, copy));
            try testing.expect(ch.receiver.pending == null);
            try testing.expectEqual(lifecycle.Mode.active, ch.receiver.mode);
        }
    }
    // The untouched message still opens: refusals consumed nothing.
    const plain = try ch.receive(testing.allocator, outer);
    defer testing.allocator.free(plain);
    try testing.expectEqualStrings("transfer 10 to bob", plain);
}

test "hostile: every truncation of a composite message is refused without a panic" {
    var ch: Channel = undefined;
    try ch.init();
    defer ch.deinit();
    const outer = try ch.send(testing.allocator, "short");
    defer testing.allocator.free(outer);
    for (0..outer.len) |len| try expectRefused(ch.receive(testing.allocator, outer[0..len]));
    try testing.expectEqual(@as(u64, 0), ch.receiver.receive_next);
}

test "hostile: appended bytes are refused" {
    var ch: Channel = undefined;
    try ch.init();
    defer ch.deinit();
    const outer = try ch.send(testing.allocator, "body");
    defer testing.allocator.free(outer);
    for (1..65) |extra| {
        const longer = try testing.allocator.alloc(u8, outer.len + extra);
        defer testing.allocator.free(longer);
        @memcpy(longer[0..outer.len], outer);
        @memset(longer[outer.len..], 0);
        try expectRefused(ch.receive(testing.allocator, longer));
    }
}

test "hostile: a replayed composite message is refused the second time" {
    var ch: Channel = undefined;
    try ch.init();
    defer ch.deinit();
    const outer = try ch.send(testing.allocator, "once");
    defer testing.allocator.free(outer);
    const first = try ch.receive(testing.allocator, outer);
    testing.allocator.free(first);
    try testing.expectError(error.Replay, ch.receive(testing.allocator, outer));
    try testing.expectEqual(@as(u64, 1), ch.receiver.receive_next);
}

test "hostile: reordered messages are refused until the gap is filled" {
    var ch: Channel = undefined;
    try ch.init();
    defer ch.deinit();
    const m0 = try ch.send(testing.allocator, "zero");
    defer testing.allocator.free(m0);
    const m1 = try ch.send(testing.allocator, "one");
    defer testing.allocator.free(m1);
    try testing.expectError(error.OutOfOrder, ch.receive(testing.allocator, m1));
    const p0 = try ch.receive(testing.allocator, m0);
    defer testing.allocator.free(p0);
    const p1 = try ch.receive(testing.allocator, m1);
    defer testing.allocator.free(p1);
    try testing.expectEqualStrings("one", p1);
    try testing.expectError(error.Replay, ch.receive(testing.allocator, m0));
}

test "hostile: a forged sequence in a re-encoded header fails authentication and burns nothing" {
    var ch: Channel = undefined;
    try ch.init();
    defer ch.deinit();
    const m0 = try ch.send(testing.allocator, "zero");
    defer testing.allocator.free(m0);
    const m1 = try ch.send(testing.allocator, "one");
    defer testing.allocator.free(m1);
    // Attacker re-wraps message 1's sealed body under sequence 0.
    const parsed = try envelope.parse(m1);
    var forged: [256]u8 = undefined;
    const outer = try envelope.encodeInto(&forged, .{ .identity = id_a, .direction = dir, .sequence = 0 }, parsed.payload);
    try testing.expectError(error.AuthenticationFailed, ch.receive(testing.allocator, outer));
    try testing.expectEqual(@as(u64, 0), ch.receiver.receive_next);
    const p0 = try ch.receive(testing.allocator, m0);
    testing.allocator.free(p0);
}

// ================================================================ session alone

test "hostile: flipping any byte of a sealed envelope is refused with a typed error" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const env = try s.seal(testing.allocator, "secret", "aad");
    defer testing.allocator.free(env);
    for (0..env.len) |at| {
        const copy = try testing.allocator.dupe(u8, env);
        defer testing.allocator.free(copy);
        copy[at] ^= 0x01;
        const result = s.open(testing.allocator, copy, "aad");
        if (result) |bytes| {
            testing.allocator.free(bytes);
            return error.TestExpectedRefusal;
        } else |err| switch (at) {
            0...3 => try testing.expectEqual(error.InvalidEnvelope, err),
            4 => try testing.expectEqual(error.UnsupportedVersion, err),
            5 => try testing.expectEqual(error.UnsupportedAlgorithm, err),
            34...37 => try testing.expect(err == error.InvalidEnvelope or err == error.InputLimit),
            else => try testing.expectEqual(error.AuthenticationFailed, err),
        }
    }
}

test "hostile: every truncation and extension of a sealed envelope is refused" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const env = try s.seal(testing.allocator, "payload bytes", "");
    defer testing.allocator.free(env);
    for (0..env.len) |len| try expectRefused(s.open(testing.allocator, env[0..len], ""));
    const longer = try testing.allocator.alloc(u8, env.len + 1);
    defer testing.allocator.free(longer);
    @memcpy(longer[0..env.len], env);
    longer[env.len] = 0;
    try testing.expectError(error.InvalidEnvelope, s.open(testing.allocator, longer, ""));
}

test "hostile: sealed session replay is allowed by design; freshness belongs to the lifecycle" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const env = try s.seal(testing.allocator, "again", "");
    defer testing.allocator.free(env);
    for (0..2) |_| {
        const p = try s.open(testing.allocator, env, "");
        defer testing.allocator.free(p);
        try testing.expectEqualStrings("again", p);
    }
}

test "hostile: a different key or different associated data is refused" {
    var a: Session = .{};
    try a.init(testing.io);
    defer a.deinit() catch unreachable;
    var b: Session = .{};
    try b.init(testing.io);
    defer b.deinit() catch unreachable;
    const env = try a.seal(testing.allocator, "for a", "ctx");
    defer testing.allocator.free(env);
    try testing.expectError(error.AuthenticationFailed, b.open(testing.allocator, env, "ctx"));
    try testing.expectError(error.AuthenticationFailed, a.open(testing.allocator, env, "ctX"));
    try testing.expectError(error.AuthenticationFailed, a.open(testing.allocator, env, ""));
    // Even with b's epoch spliced in, b's key does not authenticate it.
    const copy = try testing.allocator.dupe(u8, env);
    defer testing.allocator.free(copy);
    @memcpy(copy[6..22], &b.epoch);
    try testing.expectError(error.AuthenticationFailed, b.open(testing.allocator, copy, "ctx"));
}

test "hostile: a replacement session (key rotation) refuses old ciphertext" {
    var old: Session = .{};
    try old.init(testing.io);
    const env = try old.seal(testing.allocator, "old era", "");
    defer testing.allocator.free(env);
    try old.deinit();
    try testing.expectError(error.SessionClosed, old.open(testing.allocator, env, ""));
    var fresh: Session = .{};
    try fresh.init(testing.io);
    defer fresh.deinit() catch unreachable;
    try testing.expectError(error.AuthenticationFailed, fresh.open(testing.allocator, env, ""));
}

test "hostile: version and algorithm downgrades are refused in both formats" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const env = try s.seal(testing.allocator, "x", "");
    defer testing.allocator.free(env);
    const copy = try testing.allocator.dupe(u8, env);
    defer testing.allocator.free(copy);
    for ([_]u8{ 0, 2, 255 }) |v| {
        @memcpy(copy, env);
        copy[4] = v;
        try testing.expectError(error.UnsupportedVersion, s.open(testing.allocator, copy, ""));
        @memcpy(copy, env);
        copy[5] = v;
        try testing.expectError(error.UnsupportedAlgorithm, s.open(testing.allocator, copy, ""));
    }
    var buf: [envelope.header_bytes + 4]u8 = undefined;
    const outer = try envelope.encodeInto(&buf, .{ .identity = id_a, .direction = dir, .sequence = 3 }, "body");
    var rpqe: [buf.len]u8 = undefined;
    for ([_]u8{ 0, 2 }) |v| {
        @memcpy(&rpqe, outer);
        rpqe[4] = v;
        try testing.expectError(error.UnsupportedVersion, envelope.parse(&rpqe));
    }
    for ([_]usize{ 6, 8, 10 }) |field| {
        @memcpy(&rpqe, outer);
        std.mem.writeInt(u16, rpqe[field..][0..2], 0, .big);
        try testing.expectError(error.UnsupportedAlgorithm, envelope.parse(&rpqe));
    }
    @memcpy(&rpqe, outer);
    std.mem.writeInt(u16, rpqe[62..64], 0, .big);
    try testing.expectError(error.UnsupportedDomain, envelope.parse(&rpqe));
    @memcpy(&rpqe, outer);
    rpqe[12] = 3;
    try testing.expectError(error.InvalidDirection, envelope.parse(&rpqe));
}

test "hostile: nonces never repeat across 10k seals" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    var seen = std.AutoHashMap([12]u8, void).init(testing.allocator);
    defer seen.deinit();
    for (0..10_000) |_| {
        const env = try s.seal(testing.allocator, "n", "");
        defer testing.allocator.free(env);
        const gop = try seen.getOrPut(env[22..34].*);
        try testing.expect(!gop.found_existing);
    }
    try testing.expectEqual(@as(u32, 10_000), seen.count());
}

test "hostile: nonce exhaustion is permanent" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    s.next_nonce = std.math.maxInt(u96) - 1;
    const last = try s.seal(testing.allocator, "last", "");
    testing.allocator.free(last);
    try testing.expectError(error.NonceExhausted, s.seal(testing.allocator, "no", ""));
    s.next_nonce = 0; // even a raw reset cannot reopen an exhausted owner
    try testing.expectError(error.NonceExhausted, s.seal(testing.allocator, "no", ""));
}

test "hostile: zero-length plaintext seals and opens; tampering is still refused" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const env = try s.seal(testing.allocator, "", "");
    defer testing.allocator.free(env);
    try testing.expectEqual(sealed.overhead, env.len);
    const p = try s.open(testing.allocator, env, "");
    defer testing.allocator.free(p);
    try testing.expectEqual(@as(usize, 0), p.len);
    const copy = try testing.allocator.dupe(u8, env);
    defer testing.allocator.free(copy);
    copy[copy.len - 1] ^= 1;
    try testing.expectError(error.AuthenticationFailed, s.open(testing.allocator, copy, ""));
}

test "hostile: maximum plaintext fits exactly and one more byte is refused" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const max = (sealed.max_bytes - sealed.overhead) / 2;
    const plain = try testing.allocator.alloc(u8, max + 1);
    defer testing.allocator.free(plain);
    for (plain, 0..) |*b, i| b.* = @truncate(i);
    const env = try s.seal(testing.allocator, plain[0..max], "");
    defer testing.allocator.free(env);
    const p = try s.open(testing.allocator, env, "");
    defer testing.allocator.free(p);
    try testing.expectEqualSlices(u8, plain[0..max], p);
    try testing.expectError(error.InputLimit, s.seal(testing.allocator, plain, ""));
    // A forged length that would exceed admission is refused before allocation.
    const copy = try testing.allocator.dupe(u8, env);
    defer testing.allocator.free(copy);
    std.mem.writeInt(u32, copy[34..38], std.math.maxInt(u32), .little);
    try testing.expectError(error.InputLimit, s.open(testing.allocator, copy, ""));
    // RPQE: exactly max_payload is accepted, one more is refused both ways.
    const big = try testing.allocator.alloc(u8, envelope.header_bytes + envelope.max_payload + 1);
    defer testing.allocator.free(big);
    const body = try testing.allocator.alloc(u8, envelope.max_payload + 1);
    defer testing.allocator.free(body);
    @memset(body, 0x42);
    const ok = try envelope.encodeInto(big, .{ .identity = id_a, .direction = dir, .sequence = 1 }, body[0..envelope.max_payload]);
    _ = try envelope.parse(ok);
    try testing.expectError(error.PayloadTooLarge, envelope.encodeInto(big, .{ .identity = id_a, .direction = dir, .sequence = 1 }, body));
    std.mem.writeInt(u32, big[72..76], envelope.max_payload + 1, .big);
    try testing.expectError(error.PayloadTooLarge, envelope.parse(big));
}

test "hostile: tag comparison relies on the constant-time helpers" {
    // Code inspection: authentication is delegated to the standard AEAD, whose
    // decrypt compares tags with std.crypto.timing_safe; no local file
    // compares a tag or digest with std.mem.eql.
    const session_src = @embedFile("security/sealed_session.zig");
    const provider_src = @embedFile("security/pq_provider.zig");
    try testing.expect(std.mem.indexOf(u8, session_src, "Aead.decrypt(") != null);
    try testing.expect(std.mem.indexOf(u8, session_src, "mem.eql(u8, envelope[header_bytes") == null);
    try testing.expect(std.mem.indexOf(u8, session_src, "tag") == null or std.mem.indexOf(u8, session_src, "mem.eql(u8, tag") == null);
    try testing.expect(std.mem.indexOf(u8, provider_src, "timing_safe.eql(") != null);
    const a: [16]u8 = @splat(7);
    var b: [16]u8 = @splat(7);
    try testing.expect(std.crypto.timing_safe.eql([16]u8, a, b));
    b[15] = 8;
    try testing.expect(!std.crypto.timing_safe.eql([16]u8, a, b));
}

test "hostile: the session key is wiped on deinit and the owner refuses afterwards" {
    var s: Session = .{};
    try s.init(testing.io);
    try testing.expect(!std.mem.allEqual(u8, &s.key, 0));
    const env = try s.seal(testing.allocator, "x", "");
    defer testing.allocator.free(env);
    try s.deinit();
    try testing.expect(std.mem.allEqual(u8, &s.key, 0));
    try testing.expectError(error.SessionClosed, s.seal(testing.allocator, "x", ""));
    try testing.expectError(error.SessionClosed, s.open(testing.allocator, env, ""));
    try testing.expectError(error.AlreadyInitialized, s.init(testing.io));
}

test "hostile: a failed open wipes the plaintext buffer before freeing it" {
    var counting: Counting = .{ .parent = testing.allocator };
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    const plain = "sensitive plaintext of distinct length 41";
    const env = try s.seal(testing.allocator, plain, "");
    defer testing.allocator.free(env);
    const copy = try testing.allocator.dupe(u8, env);
    defer testing.allocator.free(copy);
    copy[sealed.header_bytes] ^= 1; // ciphertext byte: decrypt runs and fails
    counting.watch_len = plain.len;
    try testing.expectError(error.AuthenticationFailed, s.open(counting.allocator(), copy, ""));
    try testing.expectEqual(@as(usize, 1), counting.watched_frees);
    try testing.expectEqual(@as(usize, 1), counting.watched_zeroed);
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}

test "hostile: a moved or uninitialized session is refused" {
    var s: Session = .{};
    try testing.expectError(error.SessionUninitialized, s.seal(testing.allocator, "x", ""));
    try s.init(testing.io);
    var moved = s;
    try testing.expectError(error.OwnerMoved, moved.seal(testing.allocator, "x", ""));
    try testing.expectError(error.OwnerMoved, moved.init(testing.io));
    try s.deinit();
}

// ================================================================ lifecycle

fn hdr(identity: envelope.Identity, sequence: u64) envelope.Header {
    return .{ .identity = identity, .direction = dir, .sequence = sequence };
}

test "hostile: a revoked key refuses new receives and cannot accept a pending one" {
    var st = try lifecycle.State.init(id_a, dir);
    st.revoke();
    try testing.expectError(error.OwnerInactive, st.reserveReceive(hdr(id_a, 0)));
    try testing.expectError(error.OwnerInactive, st.reserveSend());
    try testing.expectError(error.OwnerInactive, st.rotate(1, id_b));
    var live = try lifecycle.State.init(id_a, dir);
    const ticket = try live.reserveReceive(hdr(id_a, 0));
    live.revoke();
    try testing.expectError(error.OwnerInactive, live.finishReceive(ticket, .authenticated_accepted));
    try testing.expectEqual(lifecycle.Mode.fenced_unknown, live.mode);
    try testing.expectEqual(@as(u64, 0), live.receive_next);
}

test "hostile: an expired (exhausted) key refuses permanently" {
    var st = try lifecycle.State.init(id_a, dir);
    st.send_next = std.math.maxInt(u64);
    try testing.expectError(error.SequenceExhausted, st.reserveSend());
    st.send_next = 0;
    try testing.expectError(error.SequenceExhausted, st.reserveSend());
    st.receive_next = std.math.maxInt(u64);
    try testing.expectError(error.SequenceExhausted, st.reserveReceive(hdr(id_a, std.math.maxInt(u64))));
    st.receive_next = 0;
    try testing.expectError(error.SequenceExhausted, st.reserveReceive(hdr(id_a, 0)));
    var rev = try lifecycle.State.init(id_a, dir);
    rev.revision = std.math.maxInt(u64);
    try testing.expectError(error.RevisionExhausted, rev.rotate(std.math.maxInt(u64), id_b));
    var tick = try lifecycle.State.init(id_a, dir);
    tick.ticket_next = std.math.maxInt(u64);
    try testing.expectError(error.TicketExhausted, tick.reserveReceive(hdr(id_a, 0)));
}

test "hostile: rotation refuses old identities, reused keys and stale revisions" {
    var st = try lifecycle.State.init(id_a, dir);
    _ = try st.reserveSend();
    const t = try st.reserveReceive(hdr(id_a, 0));
    try testing.expectError(error.ReceiveBusy, st.rotate(1, id_b));
    try st.finishReceive(t, .authenticated_accepted);
    try testing.expectError(error.WrongRevision, st.rotate(2, id_b));
    try testing.expectError(error.ReusedKey, st.rotate(1, id_a));
    try testing.expectError(error.ReusedKey, st.rotate(1, .{ .key_id = id_a.key_id, .namespace = @splat(0x77) }));
    try testing.expectError(error.InvalidIdentity, st.rotate(1, .{ .key_id = @splat(0), .namespace = @splat(1) }));
    try st.rotate(1, id_b);
    try testing.expectEqual(@as(u64, 2), st.revision);
    // Old-key traffic is refused; new-key traffic restarts at sequence 0.
    try testing.expectError(error.WrongIdentity, st.reserveReceive(hdr(id_a, 0)));
    try testing.expectError(error.WrongIdentity, st.reserveReceive(hdr(id_a, 1)));
    const fresh = try st.reserveReceive(hdr(id_b, 0));
    try testing.expectEqual(@as(u64, 2), fresh.revision);
    // A ticket minted before rotation can never finish a later receive.
    try testing.expectError(error.StaleTicket, st.finishReceive(t, .authenticated_accepted));
    try st.finishReceive(fresh, .definite_no_effect);
}

test "hostile: wrong direction, stale tickets and busy receives are refused" {
    var st = try lifecycle.State.init(id_a, dir);
    try testing.expectError(error.WrongDirection, st.reserveReceive(.{ .identity = id_a, .direction = .responder_to_initiator, .sequence = 0 }));
    const t = try st.reserveReceive(hdr(id_a, 0));
    try testing.expectError(error.ReceiveBusy, st.reserveReceive(hdr(id_a, 0)));
    var forged = t;
    forged.nonce +%= 1;
    try testing.expectError(error.StaleTicket, st.finishReceive(forged, .authenticated_accepted));
    try st.finishReceive(t, .unknown_effect);
    try testing.expectEqual(lifecycle.Mode.fenced_unknown, st.mode);
    try testing.expectError(error.OwnerInactive, st.reserveReceive(hdr(id_a, 0)));
    try testing.expectError(error.StaleTicket, st.finishReceive(t, .authenticated_accepted));
}

test "hostile: close drains a pending receive and then refuses everything" {
    var st = try lifecycle.State.init(id_a, dir);
    const t = try st.reserveReceive(hdr(id_a, 0));
    try testing.expectError(error.ReceiveBusy, st.finishClose());
    try testing.expectEqual(lifecycle.Mode.closing, st.mode);
    try testing.expectError(error.OwnerInactive, st.reserveSend());
    try st.finishReceive(t, .authenticated_accepted);
    try st.finishClose();
    try testing.expectEqual(lifecycle.Mode.closed, st.mode);
    st.revoke();
    try testing.expectEqual(lifecycle.Mode.closed, st.mode);
    try testing.expectError(error.OwnerInactive, st.reserveReceive(hdr(id_a, 1)));
}

test "hostile: envelope identities must be non-zero and bound to the selected owner" {
    try testing.expectError(error.InvalidIdentity, lifecycle.State.init(.{ .key_id = @splat(0), .namespace = @splat(1) }, dir));
    try testing.expectError(error.InvalidIdentity, lifecycle.State.init(.{ .key_id = @splat(1), .namespace = @splat(0) }, dir));
    var buf: [envelope.header_bytes]u8 = undefined;
    const bytes = try envelope.encodeInto(&buf, hdr(id_a, 0), "");
    var zeroed = buf;
    @memset(zeroed[14..46], 0);
    try testing.expectError(error.InvalidIdentity, envelope.parse(&zeroed));
    const parsed = try envelope.parse(bytes);
    try testing.expectError(error.WrongIdentity, envelope.bind(parsed.header, id_b, dir));
    try testing.expectError(error.BufferTooSmall, envelope.encodeInto(buf[0 .. envelope.header_bytes - 1], hdr(id_a, 0), ""));
}

test "hostile: random garbage never parses as an envelope or opens a session" {
    var s: Session = .{};
    try s.init(testing.io);
    defer s.deinit() catch unreachable;
    var prng = std.Random.DefaultPrng.init(0x5EC);
    const r = prng.random();
    var buf: [512]u8 = undefined;
    for (0..20_000) |i| {
        const len = r.uintLessThan(usize, buf.len);
        r.bytes(buf[0..len]);
        // Half the inputs carry valid magic and version so deeper checks run.
        if (i % 2 == 0 and len >= 6) {
            @memcpy(buf[0..4], "RSSL");
            buf[4] = 1;
            buf[5] = 1;
        }
        try expectRefused(s.open(testing.allocator, buf[0..len], ""));
        if (envelope.parse(buf[0..len])) |p| {
            // A parse grants no authority: the owner binding still refuses it.
            try testing.expectError(error.WrongIdentity, envelope.bind(p.header, id_a, dir));
        } else |_| {}
    }
}

test "hostile: a full composite exchange leaks nothing" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    {
        var ch: Channel = undefined;
        try ch.init();
        defer ch.deinit();
        for (0..64) |i| {
            var text: [32]u8 = undefined;
            const msg = try std.fmt.bufPrint(&text, "message {d}", .{i});
            const outer = try ch.send(a, msg);
            defer a.free(outer);
            const bad = try a.dupe(u8, outer);
            defer a.free(bad);
            bad[bad.len - 1] ^= 1;
            if (ch.receive(a, bad)) |p| {
                a.free(p);
                return error.TestExpectedRefusal;
            } else |_| {}
            const p = try ch.receive(a, outer);
            defer a.free(p);
            try testing.expectEqualStrings(msg, p);
        }
        try testing.expectEqual(@as(u64, 64), ch.receiver.receive_next);
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}
