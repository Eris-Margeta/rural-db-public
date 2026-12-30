//! Draft RURAL-PIPE-1 overload cookies. Cookie proofs bind one Hello to its
//! observed source and witness epoch. The responder retains no cookie state.
//! The caller checks MAC1 and its configured suite before issuing or verifying
//! a cookie and still authenticates the handshake and durable counter afterward.
const std = @import("std");
const crypto = std.crypto;
const wire = @import("pipe_flights.zig");
const Blake3 = crypto.hash.Blake3;
const Aead = crypto.aead.chacha_poly.XChaCha20Poly1305;
const Key = [32]u8;
const Tag = [16]u8;
const Hello = [wire.hello_len]u8;
const Cookie = [wire.cookie_len]u8;
const hello_prefix_len = wire.hello_len - @sizeOf(Tag);
const header_len = 8;
const encrypted_offset = header_len + Aead.nonce_length;
const tag_offset = encrypted_offset + @sizeOf(Tag);
const no_mac2: Tag = @splat(0);

// Draft domain separators shared with the independent Go wire examples.
const source_label = "Rural draft pipe v1 cookie source";
const response_context = "Rural draft pipe v1 cookie response";
const mac2_context = "Rural draft pipe v1 cookie mac2";

pub const Source = struct {
    /// Network-order IPv6 bytes. Encode IPv4 addresses as IPv4-mapped IPv6.
    address: [16]u8,
    port: u16,

    fn canonical(self: Source) ![18]u8 {
        const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        const empty_address = std.mem.allEqual(u8, &self.address, 0) or
            (std.mem.eql(u8, self.address[0..12], &mapped_prefix) and std.mem.allEqual(u8, self.address[12..16], 0));
        if (self.port == 0 or empty_address) return error.InvalidSource;
        var encoded: [18]u8 = undefined;
        encoded[0..16].* = self.address;
        std.mem.writeInt(u16, encoded[16..18], self.port, .little);
        return encoded;
    }
};

/// Reply to an initial Hello whose MAC1 and suite the caller already checked.
pub fn issue(io: std.Io, secret: Key, epoch: u64, src: Source, hello: *const Hello) !Cookie {
    const message = try wire.Hello.decode(hello);
    if (!crypto.timing_safe.eql(Tag, message.mac2, no_mac2)) return error.InvalidCookie;
    const source = try src.canonical();
    const public = try crypto.dh.X25519.recoverPublicKey(secret);
    const epoch_bytes = epochBytes(epoch);
    const prefix = hello[0..hello_prefix_len];

    var nonce: [Aead.nonce_length]u8 = undefined;
    try io.randomSecure(&nonce);
    var response = try (wire.Cookie{
        .receiver_index = message.sender_index,
        .nonce = nonce,
        .encrypted_cookie = @splat(0),
    }).encode();
    var cookie: Tag = undefined;
    defer erase(&cookie);
    sourceCookie(&cookie, &secret, &epoch_bytes, &source, prefix);
    var key: Key = undefined;
    defer erase(&key);
    responseKey(&key, &public, &epoch_bytes);
    const aad = associatedData(response[0..header_len], prefix);
    Aead.encrypt(response[encrypted_offset..tag_offset], response[tag_offset..], &cookie, &aad, nonce, key);
    return response;
}

/// Return a copy of the pending Hello with MAC2 set. Keep this returned Hello
/// as the pending request for transcript binding and to prevent a second retry.
pub fn retry(public: Key, epoch: u64, hello: *const Hello, response: []const u8) !Hello {
    const message = try wire.Hello.decode(hello);
    if (!crypto.timing_safe.eql(Tag, message.mac2, no_mac2)) return error.InvalidCookie;
    const parsed = try wire.Cookie.decode(response);
    if (parsed.receiver_index != message.sender_index) return error.InvalidCookie;
    const prefix = hello[0..hello_prefix_len];
    var key: Key = undefined;
    defer erase(&key);
    responseKey(&key, &public, &epochBytes(epoch));
    const aad = associatedData(response[0..header_len], prefix);
    var cookie: Tag = undefined;
    defer erase(&cookie);
    Aead.decrypt(
        &cookie,
        parsed.encrypted_cookie[0..@sizeOf(Tag)],
        parsed.encrypted_cookie[@sizeOf(Tag)..].*,
        &aad,
        parsed.nonce,
        key,
    ) catch return error.InvalidCookie;
    var updated = hello.*;
    errdefer erase(&updated);
    mac2(updated[hello_prefix_len..], &cookie, prefix);
    if (crypto.timing_safe.eql(Tag, updated[hello_prefix_len..].*, no_mac2)) return error.InvalidCookie;
    return updated;
}

/// Check source reachability for the request. Handshake authentication and
/// counter replay checks remain the caller's responsibility.
pub fn verify(secret: Key, epoch: u64, src: Source, hello: *const Hello) !void {
    const message = try wire.Hello.decode(hello);
    if (crypto.timing_safe.eql(Tag, message.mac2, no_mac2)) return error.InvalidCookie;
    const source = try src.canonical();
    const prefix = hello[0..hello_prefix_len];
    var cookie: Tag = undefined;
    defer erase(&cookie);
    sourceCookie(&cookie, &secret, &epochBytes(epoch), &source, prefix);
    var expected: Tag = undefined;
    defer erase(&expected);
    mac2(&expected, &cookie, prefix);
    if (!crypto.timing_safe.eql(Tag, message.mac2, expected)) return error.InvalidCookie;
}

fn sourceCookie(out: *Tag, secret: *const Key, epoch: *const [8]u8, source: *const [18]u8, prefix: *const [hello_prefix_len]u8) void {
    var hash = Blake3.init(.{});
    defer erase(&hash);
    hash.update(secret);
    hash.update(epoch);
    var key: Key = undefined;
    defer erase(&key);
    hash.final(&key);
    var keyed = Blake3.init(.{ .key = key });
    defer erase(&keyed);
    keyed.update(source_label);
    keyed.update(source);
    keyed.update(prefix);
    keyed.final(out);
}

fn responseKey(out: *Key, public: *const Key, epoch: *const [8]u8) void {
    var hash = Blake3.initKdf(response_context, .{});
    defer erase(&hash);
    hash.update(public);
    hash.update(epoch);
    hash.final(out);
}

fn mac2(out: *Tag, cookie: *const Tag, prefix: *const [hello_prefix_len]u8) void {
    var hash = Blake3.initKdf(mac2_context, .{});
    defer erase(&hash);
    hash.update(cookie);
    var key: Key = undefined;
    defer erase(&key);
    hash.final(&key);
    var keyed = Blake3.init(.{ .key = key });
    defer erase(&keyed);
    keyed.update(prefix);
    keyed.final(out);
}

fn associatedData(header: *const [header_len]u8, prefix: *const [hello_prefix_len]u8) [header_len + hello_prefix_len]u8 {
    var aad: [header_len + hello_prefix_len]u8 = undefined;
    aad[0..header_len].* = header.*;
    aad[header_len..].* = prefix.*;
    return aad;
}

fn epochBytes(epoch: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, epoch, .little);
    return bytes;
}

fn erase(ptr: anytype) void {
    crypto.secureZero(u8, std.mem.asBytes(ptr));
}
