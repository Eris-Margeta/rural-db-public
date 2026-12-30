//! Native synthetic AEAD owner. No database, peer, durable key or PQ contract.
//! Initialize a default sentinel in place. Never copy, move, fork or serialize it.
//! Pointer aliases require serialized access and may not outlive the owner.
const std = @import("std");
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
pub const max_bytes: usize = 65536;
pub const header_bytes: usize = 38;
pub const overhead: usize = header_bytes + Aead.tag_length;
const magic = "RSSL";
const Lifecycle = enum { unused, failed, active, closed };

pub const Session = struct {
    // No supported key/state export or field mutation API. Raw-memory access is
    // outside the trusted caller contract; address checks cannot sandbox Zig.
    owner_address: usize = 0,
    lifecycle: Lifecycle = .unused,
    key: [32]u8 = .{0} ** 32,
    epoch: [16]u8 = .{0} ** 16,
    next_nonce: u96 = 0,
    exhausted: bool = false,
    busy: bool = false,

    /// io must be the trusted native OS-backed provider. No RNG fallback.
    /// Entropy failure permanently consumes this sentinel and wipes partial key.
    pub fn init(self: *Session, io: std.Io) !void {
        if (self.owner_address != 0) {
            if (self.owner_address != @intFromPtr(self)) return error.OwnerMoved;
            return error.AlreadyInitialized;
        }
        if (self.lifecycle != .unused) return error.AlreadyInitialized;
        self.owner_address = @intFromPtr(self);
        self.lifecycle = .failed;
        errdefer std.crypto.secureZero(u8, &self.key);
        self.busy = true;
        defer self.busy = false;
        var entropy: [48]u8 = .{0} ** 48;
        defer std.crypto.secureZero(u8, &entropy);
        try io.randomSecure(&entropy);
        @memcpy(&self.key, entropy[0..32]);
        @memcpy(&self.epoch, entropy[32..48]);
        self.lifecycle = .active;
    }
    fn owned(self: *const Session) !void {
        if (self.owner_address == 0) return error.SessionUninitialized;
        if (self.owner_address != @intFromPtr(self)) return error.OwnerMoved;
    }
    fn enter(self: *Session) !void {
        try self.owned();
        if (self.lifecycle != .active) return error.SessionClosed;
        if (self.busy) return error.SessionBusy;
        self.busy = true;
    }
    /// Synchronous methods finish before close; reentrant admission refuses.
    /// Only this owner key is wiped. Stack/register/stdlib copies are not erased.
    pub fn close(self: *Session) !void {
        try self.owned();
        if (self.busy) return error.SessionBusy;
        std.crypto.secureZero(u8, &self.key);
        self.lifecycle = .closed;
        self.exhausted = true;
    }
    pub fn deinit(self: *Session) !void {
        try self.close();
    }

    /// Returned ciphertext envelope belongs to output_allocator. Failed output
    /// allocation still burns an admitted nonce; no caller nonce/reset API.
    pub fn seal(self: *Session, output_allocator: std.mem.Allocator, plaintext: []const u8, caller_aad: []const u8) ![]u8 {
        try self.enter();
        defer self.busy = false;
        try admission(plaintext.len, caller_aad.len);
        if (self.exhausted or self.next_nonce == std.math.maxInt(u96)) {
            self.exhausted = true;
            return error.NonceExhausted;
        }
        const nonce_value = self.next_nonce;
        self.next_nonce += 1;
        const envelope = try output_allocator.alloc(u8, overhead + plaintext.len);
        errdefer output_allocator.free(envelope);
        @memcpy(envelope[0..4], magic);
        envelope[4] = 1;
        envelope[5] = 1;
        @memcpy(envelope[6..22], &self.epoch);
        std.mem.writeInt(u96, envelope[22..34], nonce_value, .little);
        std.mem.writeInt(u32, envelope[34..38], @intCast(plaintext.len), .little);
        const aad = try authenticatedData(output_allocator, envelope[0..header_bytes], caller_aad);
        defer output_allocator.free(aad);
        Aead.encrypt(envelope[header_bytes..][0..plaintext.len], envelope[header_bytes + plaintext.len ..][0..16], plaintext, aad, envelope[22..34].*, self.key);
        return envelope;
    }
    /// Returned plaintext belongs to output_allocator. Authentication failure
    /// wipes/frees it before returning. Repeated valid opening is permitted;
    /// authenticity does not establish freshness, authorization or a receipt.
    pub fn open(self: *Session, output_allocator: std.mem.Allocator, envelope: []const u8, caller_aad: []const u8) ![]u8 {
        try self.enter();
        defer self.busy = false;
        if (envelope.len < overhead) return error.InvalidEnvelope;
        if (!std.mem.eql(u8, envelope[0..4], magic)) return error.InvalidEnvelope;
        if (envelope[4] != 1) return error.UnsupportedVersion;
        if (envelope[5] != 1) return error.UnsupportedAlgorithm;
        const length: usize = std.mem.readInt(u32, envelope[34..38], .little);
        try admission(length, caller_aad.len);
        if (envelope.len != overhead + length) return error.InvalidEnvelope;
        if (!std.mem.eql(u8, envelope[6..22], &self.epoch)) return error.AuthenticationFailed;
        const plaintext = try output_allocator.alloc(u8, length);
        errdefer {
            // Typed Allocator.free poisons the slice before reclamation.
            // Preserve the wiped bytes until the allocator itself takes ownership.
            std.crypto.secureZero(u8, plaintext);
            if (plaintext.len != 0) output_allocator.rawFree(plaintext, .fromByteUnits(@alignOf(u8)), @returnAddress());
        }
        const aad = try authenticatedData(output_allocator, envelope[0..header_bytes], caller_aad);
        defer output_allocator.free(aad);
        try Aead.decrypt(plaintext, envelope[header_bytes..][0..length], envelope[header_bytes + length ..][0..16].*, aad, envelope[22..34].*, self.key);
        return plaintext;
    }
};
fn admission(length: usize, aad_length: usize) !void {
    const doubled = std.math.mul(usize, length, 2) catch return error.InputLimit;
    const output = std.math.add(usize, doubled, overhead) catch return error.InputLimit;
    const total = std.math.add(usize, output, aad_length) catch return error.InputLimit;
    if (total > max_bytes) return error.InputLimit;
}
fn authenticatedData(allocator: std.mem.Allocator, header: []const u8, aad: []const u8) ![]u8 {
    const result = try allocator.alloc(u8, header.len + aad.len);
    @memcpy(result[0..header.len], header);
    @memcpy(result[header.len..], aad);
    return result;
}

// Deterministic primitive vectors stay private to this module's test block.
// Production constructors never accept a key, nonce or deterministic RNG helper.
test "RFC8439 section2.8.2 independently expected ciphertext and complete tag" {
    const plaintext = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    var key: [32]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(0x80 + i);
    const nonce: [12]u8 = .{ 7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
    const aad = [_]u8{ 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
    const expected_hex = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691";
    var expected: [plaintext.len + 16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, expected_hex);
    var actual: [expected.len]u8 = undefined;
    Aead.encrypt(actual[0..plaintext.len], actual[plaintext.len..][0..16], plaintext, &aad, nonce, key);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    var opened: [plaintext.len]u8 = undefined;
    try Aead.decrypt(&opened, expected[0..plaintext.len], expected[plaintext.len..][0..16].*, &aad, nonce, key);
    try std.testing.expectEqualStrings(plaintext, &opened);
}

test "open rejects mismatched envelope epoch" {
    const allocator = std.testing.allocator;
    var session: Session = .{};
    try session.init(std.testing.io);
    defer session.deinit() catch {};
    const plaintext = "epoch guard";
    const envelope = try session.seal(allocator, plaintext, "");
    defer allocator.free(envelope);

    var leading = try allocator.dupe(u8, envelope);
    defer allocator.free(leading);
    leading[6] ^= 0xff;
    try std.testing.expectError(error.AuthenticationFailed, session.open(allocator, leading, ""));

    var trailing = try allocator.dupe(u8, envelope);
    defer allocator.free(trailing);
    trailing[21] ^= 0xff;
    try std.testing.expectError(error.AuthenticationFailed, session.open(allocator, trailing, ""));

    const opened = try session.open(allocator, envelope, "");
    defer allocator.free(opened);
    try std.testing.expectEqualStrings(plaintext, opened);
}
