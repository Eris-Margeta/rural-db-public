//! Experimental RURAL-PIPE-1 handshake for two previously enrolled keys.
//! The caller owns the static provider and declaration. No discovery, defaults
//! for missing pins, public listener, or downgrade to a test suite. Callers must
//! durably accept the authenticated counter before generating a welcome.
//! See PEER-PROFILE.md for the draft encoding and independent test vectors.
const std = @import("std");
const c = std.crypto;
const x = c.dh.X25519;
const pq = @import("../security/pq_provider.zig");
const b3 = c.hash.Blake3;
const wire = @import("pipe_flights.zig");
const Key = [32]u8;
const Tag = [16]u8;
const HelloBytes = [wire.hello_len]u8;
const WelcomeBytes = [wire.welcome_len]u8;
pub const Suite = wire.Suite;
pub const Public = struct { x25519: Key, kem: [pq.Kem.PublicKey.encoded_length]u8 };
pub const Identity = struct {
    dh: x.KeyPair,
    kem: pq.Kem.KeyPair,

    pub fn public(self: *const Identity) Public {
        return .{ .x25519 = self.dh.public_key, .kem = self.kem.public_key.toBytes() };
    }

    pub fn deinit(self: *Identity) void {
        erase(self);
    }
};
pub const Contract = struct {
    initiator: Public,
    responder: Public,
    suite: Suite,
    witness_epoch: u64,
    // Both endpoints must derive the same digest from the approved declaration,
    // route, limits, and membership. It is never taken from an incoming packet.
    context: Key,

    fn validate(self: *const Contract, local: *const Identity, side: enum { i, r }) !void {
        const expected = if (side == .i) &self.initiator else &self.responder;
        if (!std.meta.eql(local.public(), expected.*) or
            std.mem.allEqual(u8, &self.context, 0) or
            std.mem.eql(u8, &self.initiator.x25519, &self.responder.x25519) or
            std.mem.eql(u8, &self.initiator.kem, &self.responder.kem)) return error.InvalidPipe;
        if (!std.mem.eql(u8, &try x.recoverPublicKey(local.dh.secret_key), &expected.x25519)) return error.InvalidPipe;
    }

    fn initial(self: *const Contract) Key {
        return derive("initial", &.{ "RURAL-PIPE-1/", &.{@intFromEnum(self.suite)}, &le(self.witness_epoch), &self.context, &self.initiator.x25519, &self.initiator.kem, &self.responder.x25519, &self.responder.kem });
    }
};

pub const Result = struct {
    binding: Key,
    i2r: Key,
    r2i: Key,
    initiator_index: u32,
    responder_index: u32,

    pub fn deinit(self: *Result) void {
        erase(self);
    }
};
pub const Answer = struct {
    bytes: WelcomeBytes,
    keys: Result,
};

fn erase(p: anytype) void {
    c.secureZero(u8, std.mem.asBytes(p));
}
fn le(v: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, v, .little);
    return bytes;
}
fn derive(comptime label: []const u8, parts: []const []const u8) Key {
    var h = b3.initKdf("Rural draft pipe v1 " ++ label, .{});
    defer erase(&h);
    for (parts) |p| h.update(p);
    var out: Key = undefined;
    h.final(&out);
    return out;
}
fn mix(ck: *Key, comptime label: []const u8, input: *const Key) void {
    ck.* = derive(label, &.{ ck, input });
}
fn dh(ck: *Key, comptime label: []const u8, secret: *const Key, other: *const Key) !void {
    var shared = try x.scalarmult(secret.*, other.*);
    defer erase(&shared);
    mix(ck, label, &shared);
}
fn mac1(epoch: u64, recipient: *const Key, data: []const u8) Tag {
    var h = b3.init(.{});
    h.update("rural-mac1-");
    h.update(&le(epoch));
    h.update(recipient);
    var key: Key = undefined;
    h.final(&key);
    var tag: Tag = undefined;
    b3.hash(data, &tag, .{ .key = key });
    return tag;
}
fn nonce(n: u8, from_r: bool) [12]u8 {
    var bytes: [12]u8 = @splat(0);
    bytes[0] = n;
    if (from_r) bytes[11] = 0x80;
    return bytes;
}
fn seal(suite: Suite, key: *const Key, iv: [12]u8, aad: []const u8, comptime n: usize, data: *const [n]u8) [n + 16]u8 {
    var out: [n + 16]u8 = undefined;
    switch (suite) {
        inline else => |v| cipher(v).encrypt(out[0..n], out[n..][0..16], data, aad, iv, key.*),
    }
    return out;
}
fn open(suite: Suite, key: *const Key, iv: [12]u8, aad: []const u8, comptime n: usize, data: *const [n + 16]u8) ![n]u8 {
    var out: [n]u8 = undefined;
    errdefer erase(&out);
    switch (suite) {
        inline else => |v| try cipher(v).decrypt(&out, data[0..n], data[n..][0..16].*, aad, iv, key.*),
    }
    return out;
}
fn cipher(comptime suite: Suite) type {
    return switch (suite) {
        .chacha20_poly1305 => c.aead.chacha_poly.ChaCha20Poly1305,
        .aes_256_gcm => c.aead.aes_gcm.Aes256Gcm,
    };
}
const Fresh = struct {
    ephemeral: x.KeyPair,
    kem: pq.Kem.EncapsulatedSecret,

    fn create(io: std.Io, other: *const Public) !Fresh {
        var seed: [x.seed_length + pq.Kem.encaps_seed_length]u8 = undefined;
        defer erase(&seed);
        try io.randomSecure(&seed);
        return .{
            .ephemeral = try x.KeyPair.generateDeterministic(seed[0..x.seed_length].*),
            .kem = (try pq.publicKey(&other.kem)).encapsDeterministic(seed[x.seed_length..]),
        };
    }
};
fn finish(ck: *const Key, hello: *const HelloBytes, welcome: *const WelcomeBytes, i: u32, r: u32) Result {
    const binding = derive("binding", &.{ hello, welcome });
    return .{
        .binding = binding,
        .i2r = derive("i2r", &.{ ck, &binding }),
        .r2i = derive("r2i", &.{ ck, &binding }),
        .initiator_index = i,
        .responder_index = r,
    };
}

pub const Pending = struct {
    bytes: HelloBytes,
    index: u32,
    base: Key,
    ephemeral: Key,
    ck: Key,

    pub fn deinit(self: *Pending) void {
        erase(self);
    }

    pub fn receive(self: *Pending, pair: *const Contract, local: *const Identity, bytes: []const u8) !Result {
        defer self.deinit();
        if (self.index == 0 or !std.meta.eql(pair.initial(), self.base)) return error.InvalidPipe;
        try pair.validate(local, .i);
        const w = try wire.Welcome.decode(bytes);
        if (w.receiver_index != self.index or w.suite != pair.suite or
            !c.timing_safe.eql(Tag, w.mac1, mac1(pair.witness_epoch, &pair.initiator.x25519, bytes[0..1148]))) return error.InvalidPipe;
        try dh(&self.ck, "ee", &self.ephemeral, &w.e_x25519);
        try dh(&self.ck, "se", &local.dh.secret_key, &w.e_x25519);
        var shared = try local.kem.secret_key.decaps(&w.kem_ct_to_initiator_static);
        defer erase(&shared);
        mix(&self.ck, "kem2", &shared);
        var key = derive("answer", &.{ &self.ck, &self.bytes });
        defer erase(&key);
        _ = try open(pair.suite, &key, nonce(0, true), bytes[0..1132], 0, &w.encrypted_empty);
        return finish(&self.ck, &self.bytes, bytes[0..wire.welcome_len], self.index, w.sender_index);
    }
};

pub fn begin(io: std.Io, pair: *const Contract, local: *const Identity, index: u32, counter: u64) !Pending {
    try pair.validate(local, .i);
    if (index == 0 or counter == 0) return error.InvalidPipe;
    var fresh = try Fresh.create(io, &pair.responder);
    defer erase(&fresh);
    var ck = pair.initial();
    defer erase(&ck);
    const base = ck;
    try dh(&ck, "es", &fresh.ephemeral.secret_key, &pair.responder.x25519);
    try dh(&ck, "ss", &local.dh.secret_key, &pair.responder.x25519);
    mix(&ck, "kem1", &fresh.kem.shared_secret);
    var key = derive("request", &.{&ck});
    defer erase(&key);
    var hello: wire.Hello = .{
        .suite = pair.suite,
        .sender_index = index,
        .e_x25519 = fresh.ephemeral.public_key,
        .kem_ct_to_responder_static = fresh.kem.ciphertext,
        .encrypted_static = @splat(0),
        .encrypted_counter = @splat(0),
        .mac1 = @splat(0),
        .mac2 = @splat(0),
    };
    hello.encrypted_static = seal(pair.suite, &key, nonce(0, false), (try hello.encode())[0..1128], 32, &pair.initiator.x25519);
    hello.encrypted_counter = seal(pair.suite, &key, nonce(1, false), (try hello.encode())[0..1176], 8, &le(counter));
    hello.mac1 = mac1(pair.witness_epoch, &pair.responder.x25519, (try hello.encode())[0..1200]);
    return .{ .bytes = try hello.encode(), .index = index, .base = base, .ephemeral = fresh.ephemeral.secret_key, .ck = ck };
}

pub const Authenticated = struct {
    hello: HelloBytes,
    counter: u64,
    index: u32,
    base: Key,
    ck: Key,

    pub fn deinit(self: *Authenticated) void {
        erase(self);
    }
    // Consume this value once. A failed transmission requires a new exchange.
    pub fn welcome(self: *Authenticated, io: std.Io, pair: *const Contract, index: u32) !Answer {
        defer self.deinit();
        if (index == 0 or self.index == 0 or !std.meta.eql(self.base, pair.initial())) return error.InvalidPipe;
        var fresh = try Fresh.create(io, &pair.initiator);
        defer erase(&fresh);
        const hello = try wire.Hello.decode(&self.hello);
        try dh(&self.ck, "ee", &fresh.ephemeral.secret_key, &hello.e_x25519);
        try dh(&self.ck, "se", &fresh.ephemeral.secret_key, &pair.initiator.x25519);
        mix(&self.ck, "kem2", &fresh.kem.shared_secret);
        var key = derive("answer", &.{ &self.ck, &self.hello });
        defer erase(&key);
        var w: wire.Welcome = .{
            .suite = pair.suite,
            .sender_index = index,
            .receiver_index = self.index,
            .e_x25519 = fresh.ephemeral.public_key,
            .kem_ct_to_initiator_static = fresh.kem.ciphertext,
            .encrypted_empty = @splat(0),
            .mac1 = @splat(0),
        };
        w.encrypted_empty = seal(pair.suite, &key, nonce(0, true), (try w.encode())[0..1132], 0, &.{});
        w.mac1 = mac1(pair.witness_epoch, &pair.initiator.x25519, (try w.encode())[0..1148]);
        const bytes = try w.encode();
        return .{ .bytes = bytes, .keys = finish(&self.ck, &self.hello, &bytes, self.index, index) };
    }
};

/// Without a trusted transport source, refuse overloaded and retry traffic.
pub fn authenticate(pair: *const Contract, local: *const Identity, bytes: []const u8, queued_bytes: u64) !Authenticated {
    if (queued_bytes > 1 << 20) return error.Overloaded;
    const h = try checkedPrefix(pair, bytes);
    if (!std.mem.allEqual(u8, &h.mac2, 0)) return error.InvalidPipe;
    return authenticateHello(pair, local, bytes, h);
}

fn checkedPrefix(pair: *const Contract, bytes: []const u8) !wire.Hello {
    const h = try wire.Hello.decode(bytes);
    if (h.suite != pair.suite or
        !c.timing_safe.eql(Tag, h.mac1, mac1(pair.witness_epoch, &pair.responder.x25519, bytes[0..1200]))) return error.InvalidPipe;
    return h;
}

fn authenticateHello(pair: *const Contract, local: *const Identity, bytes: []const u8, h: wire.Hello) !Authenticated {
    try pair.validate(local, .r);
    var ck = pair.initial();
    defer erase(&ck);
    const base = ck;
    try dh(&ck, "es", &local.dh.secret_key, &h.e_x25519);
    try dh(&ck, "ss", &local.dh.secret_key, &pair.initiator.x25519);
    var shared = try local.kem.secret_key.decaps(&h.kem_ct_to_responder_static);
    defer erase(&shared);
    mix(&ck, "kem1", &shared);
    var key = derive("request", &.{&ck});
    defer erase(&key);
    const identity = try open(pair.suite, &key, nonce(0, false), bytes[0..1128], 32, &h.encrypted_static);
    if (!c.timing_safe.eql(Key, identity, pair.initiator.x25519)) return error.InvalidPipe;
    const counter = std.mem.readInt(u64, &try open(pair.suite, &key, nonce(1, false), bytes[0..1176], 8, &h.encrypted_counter), .little);
    if (counter == 0) return error.InvalidPipe;
    return .{ .hello = bytes[0..wire.hello_len].*, .counter = counter, .index = h.sender_index, .base = base, .ck = ck };
}

const cookies = @import("pipe_cookie.zig");
pub const Admission = union(enum) {
    challenge: [wire.cookie_len]u8,
    authenticated: Authenticated,
};

/// A challenge never spends a handshake counter or allocates a session.
/// Check a retry even if the queue has drained since issuing the challenge.
pub fn admit(io: std.Io, pair: *const Contract, local: *const Identity, src: cookies.Source, bytes: []const u8, queued_bytes: u64) !Admission {
    const h = try checkedPrefix(pair, bytes);
    if (!std.meta.eql(local.public(), pair.responder)) return error.InvalidPipe;
    const raw = bytes[0..wire.hello_len];
    if (!std.mem.allEqual(u8, &h.mac2, 0)) {
        try cookies.verify(local.dh.secret_key, pair.witness_epoch, src, raw);
    } else if (queued_bytes > 1 << 20) {
        return .{ .challenge = try cookies.issue(io, local.dh.secret_key, pair.witness_epoch, src, raw) };
    }
    return .{ .authenticated = try authenticateHello(pair, local, bytes, h) };
}
