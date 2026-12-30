const std = @import("std");
const rural = @import("rural");
const sealed = rural.sealed_session;
const a = std.testing.allocator;

test "native owner seals authenticates repeat opens and outputs outlive close" {
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    const envelope = try owner.seal(a, "notebook quantity=7", "local-fixture");
    defer a.free(envelope);
    try std.testing.expectEqual(@as(usize, 54 + 19), envelope.len);
    try std.testing.expectEqualStrings("RSSL", envelope[0..4]);
    try std.testing.expectEqual(@as(u32, 19), std.mem.readInt(u32, envelope[34..38], .little));
    try std.testing.expectEqual(@as(u96, 0), std.mem.readInt(u96, envelope[22..34], .little));
    const plaintext = try owner.open(a, envelope, "local-fixture");
    defer a.free(plaintext);
    const repeated = try owner.open(a, envelope, "local-fixture");
    defer a.free(repeated);
    try std.testing.expectEqualStrings("notebook quantity=7", plaintext);
    try std.testing.expectEqualStrings(plaintext, repeated);
    try owner.close();
    try std.testing.expectEqualStrings("notebook quantity=7", plaintext);
    try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &owner.key);
    try std.testing.expectError(error.SessionClosed, owner.seal(a, "x", ""));
    try std.testing.expectError(error.SessionClosed, owner.open(a, envelope, "local-fixture"));
}

test "independent nonce progression wrong session and each authenticated component refuse" {
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    var other: sealed.Session = .{};
    try other.init(std.testing.io);
    defer other.close() catch unreachable;
    const envelope = try owner.seal(a, "payload", "scope");
    defer a.free(envelope);
    const next = try owner.seal(a, "payload", "scope");
    defer a.free(next);
    try std.testing.expectEqual(@as(u96, 1), std.mem.readInt(u96, next[22..34], .little));
    try std.testing.expect(!std.mem.eql(u8, envelope, next));
    try std.testing.expectError(error.AuthenticationFailed, other.open(a, envelope, "scope"));
    try std.testing.expectError(error.AuthenticationFailed, owner.open(a, envelope, "changed"));
    for ([_]usize{ 6, 22, 38, envelope.len - 1 }) |offset| {
        const corrupt = try a.dupe(u8, envelope);
        defer a.free(corrupt);
        corrupt[offset] ^= 1;
        try std.testing.expectError(error.AuthenticationFailed, owner.open(a, corrupt, "scope"));
    }
    const wrong_key = owner.key;
    owner.key[0] ^= 1; // Test-only hostile primitive input, not a supported API.
    try std.testing.expectError(error.AuthenticationFailed, owner.open(a, envelope, "scope"));
    owner.key = wrong_key;
}

test "malformed unsupported truncated trailing and overstated lengths refuse" {
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    const envelope = try owner.seal(a, "payload", "");
    defer a.free(envelope);
    try std.testing.expectError(error.InvalidEnvelope, owner.open(a, envelope[0..10], ""));
    try std.testing.expectError(error.InvalidEnvelope, owner.open(a, envelope[0 .. envelope.len - 1], ""));
    const corrupt = try a.dupe(u8, envelope);
    defer a.free(corrupt);
    corrupt[4] = 2;
    try std.testing.expectError(error.UnsupportedVersion, owner.open(a, corrupt, ""));
    corrupt[4] = 1; corrupt[5] = 2;
    try std.testing.expectError(error.UnsupportedAlgorithm, owner.open(a, corrupt, ""));
    corrupt[5] = 1; corrupt[0] = 'X';
    try std.testing.expectError(error.InvalidEnvelope, owner.open(a, corrupt, ""));
    corrupt[0] = 'R'; std.mem.writeInt(u32, corrupt[34..38], 8, .little);
    try std.testing.expectError(error.InvalidEnvelope, owner.open(a, corrupt, ""));
    std.mem.writeInt(u32, corrupt[34..38], std.math.maxInt(u32), .little);
    try std.testing.expectError(error.InputLimit, owner.open(a, corrupt, ""));
    const trailing = try a.alloc(u8, envelope.len + 1);
    defer a.free(trailing);
    @memcpy(trailing[0..envelope.len], envelope); trailing[envelope.len] = 0;
    try std.testing.expectError(error.InvalidEnvelope, owner.open(a, trailing, ""));
}

test "inplace owner sentinel reinit move copy and reentrant operations refuse" {
    var unused: sealed.Session = .{};
    try std.testing.expectError(error.SessionUninitialized, unused.seal(a, "x", ""));
    try unused.init(std.testing.io);
    defer unused.close() catch unreachable;
    try std.testing.expectError(error.AlreadyInitialized, unused.init(std.testing.io));
    var copied = unused;
    try std.testing.expectError(error.OwnerMoved, copied.seal(a, "x", ""));
    try std.testing.expectError(error.OwnerMoved, copied.close());
    try std.testing.expectError(error.OwnerMoved, copied.init(std.testing.io));
    std.crypto.secureZero(u8, &copied.key); // Dispose hostile test copy explicitly.
    unused.busy = true;
    try std.testing.expectError(error.SessionBusy, unused.close());
    try std.testing.expectError(error.SessionBusy, unused.seal(a, "x", ""));
    unused.busy = false;
    try unused.close();
    try std.testing.expectError(error.AlreadyInitialized, unused.init(std.testing.io));
}

fn partialEntropy(_: ?*anyopaque, bytes: []u8) std.Io.RandomSecureError!void { @memset(bytes[0..16], 0xaa); return error.EntropyUnavailable; }
fn cancelledEntropy(_: ?*anyopaque, bytes: []u8) std.Io.RandomSecureError!void { @memset(bytes[0..16], 0xaa); return error.Canceled; }
test "failed and cancelled entropy has no fallback and permanently consumes owner" {
    for ([_]*const fn (?*anyopaque, []u8) std.Io.RandomSecureError!void{ partialEntropy, cancelledEntropy }) |callback| {
        var vtable = std.Io.failing.vtable.*;
        vtable.randomSecure = callback;
        const io: std.Io = .{ .userdata = null, .vtable = &vtable };
        var owner: sealed.Session = .{};
        const expected = if (callback == partialEntropy) error.EntropyUnavailable else error.Canceled;
        try std.testing.expectError(expected, owner.init(io));
        try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &owner.key);
        try std.testing.expectError(error.SessionClosed, owner.seal(a, "x", ""));
        try std.testing.expectError(error.AlreadyInitialized, owner.init(std.testing.io));
        try owner.close();
    }
}

test "admission exact byte boundary and failed allocation burn nonce without rollback" {
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    const plaintext = try a.alloc(u8, 32741); // 2*m+54=65536.
    defer a.free(plaintext);
    @memset(plaintext, 'x');
    const boundary = try owner.seal(a, plaintext, "");
    defer a.free(boundary);
    try std.testing.expectError(error.InputLimit, owner.seal(a, plaintext, "x"));
    try std.testing.expectEqual(@as(u96, 1), owner.next_nonce);
    for ([_]usize{ 0, 1 }) |fail_index| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_index });
        try std.testing.expectError(error.OutOfMemory, owner.seal(failing.allocator(), "x", ""));
    }
    const after = try owner.seal(a, "after", "");
    defer a.free(after);
    try std.testing.expectEqual(@as(u96, 3), std.mem.readInt(u96, after[22..34], .little));
    owner.next_nonce = std.math.maxInt(u96) - 1; // Test-only exhaustion fixture.
    const last = try owner.seal(a, "last", "");
    defer a.free(last);
    try std.testing.expectError(error.NonceExhausted, owner.seal(a, "x", ""));
    try std.testing.expectError(error.NonceExhausted, owner.seal(a, "x", ""));
    const opened = try owner.open(a, last, "");
    defer a.free(opened);
    try std.testing.expectEqualStrings("last", opened);
}

fn allocationConsumer(allocator: std.mem.Allocator) !void {
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    const envelope = try owner.seal(allocator, "fixture", "aad");
    defer allocator.free(envelope);
    const plaintext = try owner.open(allocator, envelope, "aad");
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("fixture", plaintext);
}
test "all consumer allocation failures release outputs and authentication failure wipes buffer" {
    try std.testing.checkAllAllocationFailures(a, allocationConsumer, .{});
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    const envelope = try owner.seal(a, "fixture", "aad");
    defer a.free(envelope);
    envelope[envelope.len - 1] ^= 1;
    var storage: [256]u8 = .{0xaa} ** 256;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    try std.testing.expectError(error.AuthenticationFailed, owner.open(fixed.allocator(), envelope, "aad"));
    try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 7), storage[0..7]);
}

test "empty plaintext admits exact AAD-dominated budget and authenticates zero-length output" {
    var owner: sealed.Session = .{};
    try owner.init(std.testing.io);
    defer owner.close() catch unreachable;
    const aad = try a.alloc(u8, 65536 - 54 + 1);
    defer a.free(aad);
    @memset(aad, 'a');
    const envelope = try owner.seal(a, "", aad[0 .. aad.len - 1]);
    defer a.free(envelope);
    try std.testing.expectEqual(@as(usize, 54), envelope.len);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, envelope[34..38], .little));
    const plaintext = try owner.open(a, envelope, aad[0 .. aad.len - 1]);
    defer a.free(plaintext);
    try std.testing.expectEqual(@as(usize, 0), plaintext.len);
    aad[0] = 'b';
    try std.testing.expectError(error.AuthenticationFailed, owner.open(a, envelope, aad[0 .. aad.len - 1]));
    try std.testing.expectError(error.InputLimit, owner.seal(a, "", aad));
    try std.testing.expectError(error.InputLimit, owner.open(a, envelope, aad));
    try std.testing.expectEqual(@as(u96, 1), owner.next_nonce);
}
