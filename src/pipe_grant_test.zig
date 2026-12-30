const std = @import("std");
const delivery = @import("service/pipe_grant.zig");
const codec = @import("storage/authority_grant.zig");
const identity = @import("pipe_handshake_test.zig").identity;
const Ed = std.crypto.sign.Ed25519;
const Ml = @import("security/pq_provider.zig").Signature;
const t = std.testing;
const a = t.allocator;

const Address = codec.Address;
const fixture_seed = 73;
const witness_floor = 100;
const witness_expiry = 200;
const sequence_expiry = 8;

const Signing = struct {
    ed: Ed.KeyPair,
    ml: Ml.KeyPair,
    issuer: delivery.Issuer,

    fn init(seed: u8) !Signing {
        var ed = try Ed.KeyPair.generateDeterministic(@splat(seed));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ed));
        var ml = try Ml.KeyPair.generateDeterministic(@splat(seed +% 1));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
        var transport = try identity(seed +% 2);
        defer transport.deinit();
        return .{ .ed = ed, .ml = ml, .issuer = .{
            .signing = .{ .ed25519 = ed.public_key.toBytes(), .mldsa65 = ml.public_key.toBytes() },
            .transport = transport.public(),
            .sequence = 1,
        } };
    }

    fn deinit(self: *Signing) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    fn signed(self: *const Signing, allocator: std.mem.Allocator, grant: codec.Grant) ![]u8 {
        var signed_grant = grant;
        const digest = try signed_grant.signingDigest(allocator);
        signed_grant.sig_ed25519 = (try self.ed.sign(&digest, null)).toBytes();
        signed_grant.sig_mldsa65 = (try self.ml.sign(&digest, null)).toBytes();
        return signed_grant.encode(allocator);
    }
};

fn sample(issuer: Address, subject: Address, shape: Address) codec.Grant {
    return .{
        .issuer = issuer,
        .subject = subject,
        .object = .{ .shape = shape },
        .actions = delivery.transmit,
        .audit = codec.address("fixture grant audit"),
        .from_ms = witness_floor,
        .until_ms = witness_expiry,
        .until_seq = sequence_expiry,
        .depth = 0,
        .parent = null,
        .hlc = .{ .ms = 17_000, .logical = 19 },
        .sig_ed25519 = @splat(0),
        .sig_mldsa65 = @splat(0),
    };
}

fn keyFixture(comptime label: []const u8) Address {
    @setEvalBranchQuota(10000);
    var result: Address = @splat(0);
    result[0..2].* = .{ 0x12, 0x20 };
    std.crypto.hash.sha2.Sha256.hash(label, result[2..34], .{});
    return result;
}

/// Test-only trust source and a signed, currently valid root transmit grant.
/// Keep this value alive while using the borrowing proof.
pub const Fixture = struct {
    allocator: std.mem.Allocator,
    record: []u8,
    chain: [1]delivery.Link,
    root_pin: Address,
    witnesses: [3]delivery.Witness,

    pub fn init(allocator: std.mem.Allocator, subject: Address, shape: Address) !Fixture {
        var root = try Signing.init(fixture_seed);
        defer root.deinit();
        const root_pin = root.issuer.address();
        const bytes = try root.signed(allocator, sample(root_pin, subject, shape));
        return .{
            .allocator = allocator,
            .record = bytes,
            .chain = .{.{ .record = bytes, .issuer = root.issuer }},
            .root_pin = root_pin,
            .witnesses = .{
                .{ .identity = keyFixture("witness A"), .observed_ms = 140 },
                .{ .identity = keyFixture("witness B"), .observed_ms = 120 },
                .{ .identity = keyFixture("witness C"), .observed_ms = null },
            },
        };
    }

    pub fn deinit(self: *Fixture) void {
        self.allocator.free(self.record);
        self.* = undefined;
    }

    pub fn proof(self: *const Fixture) delivery.Proof {
        return .{ .root_pin = self.root_pin, .chain = &self.chain, .witnesses = &self.witnesses, .quorum = 2 };
    }
};

const fixture_subject = keyFixture("transmitting subject");
fn fixtureShape() Address {
    return codec.address("scoped fixture shape");
}

test "peer pipe grant delivery requires the exact transmitting subject and shape" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    const proof = fixture.proof();
    try delivery.authorize(a, fixture_subject, fixtureShape(), &proof);
    try t.expectError(error.TransmitDenied, delivery.authorize(a, keyFixture("other subject"), fixtureShape(), &proof));
    try t.expectError(error.TransmitDenied, delivery.authorize(a, fixture_subject, codec.address("another shape"), &proof));

    var root = try Signing.init(fixture_seed);
    defer root.deinit();
    var grant = try codec.decode(fixture.record);
    grant.actions = 1;
    const bytes = try root.signed(a, grant);
    defer a.free(bytes);
    fixture.chain[0].record = bytes;
    try t.expectError(error.TransmitDenied, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
}

test "peer pipe grant delivery requires an independently pinned full issuer key set" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    var proof = fixture.proof();
    proof.root_pin = keyFixture("another root");
    try t.expectError(error.UntrustedIssuer, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    proof = fixture.proof();
    fixture.chain[0].issuer.transport.x25519[0] ^= 1;
    try t.expectError(error.UntrustedIssuer, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
}

test "peer pipe grant delivery marks either invalid signature as revoked" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    const proof = fixture.proof();
    for ([_]bool{ true, false }) |edwards| {
        var grant = try codec.decode(fixture.record);
        if (edwards) grant.sig_ed25519[0] ^= 1 else grant.sig_mldsa65[0] ^= 1;
        const corrupt = try grant.encode(a);
        defer a.free(corrupt);
        fixture.chain[0].record = corrupt;
        try t.expectError(error.Revoked, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    }
}

test "peer pipe grant delivery checks distinct witness quorum and exact time boundary" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    const proof = fixture.proof();
    fixture.witnesses[1].observed_ms = null;
    try t.expectError(error.Unknown, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    fixture.witnesses[0].observed_ms = witness_expiry + 1;
    fixture.witnesses[1].observed_ms = witness_floor - 1;
    try t.expectError(error.Unknown, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    fixture.witnesses[1].observed_ms = witness_floor;
    try delivery.authorize(a, fixture_subject, fixtureShape(), &proof);
    fixture.witnesses[2].observed_ms = witness_expiry;
    try t.expectError(error.Expired, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    fixture.witnesses[2].identity = fixture.witnesses[0].identity;
    try t.expectError(error.InvalidWitnessSet, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
}

test "peer pipe grant delivery expires at issuer sequence or a local revocation" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    var proof = fixture.proof();
    fixture.chain[0].issuer.sequence = sequence_expiry - 1;
    try delivery.authorize(a, fixture_subject, fixtureShape(), &proof);
    fixture.chain[0].issuer.sequence = sequence_expiry;
    try t.expectError(error.Expired, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    fixture.chain[0].issuer.sequence = 0;
    const revoked = [_]Address{codec.address(fixture.record)};
    proof.revoked = &revoked;
    try t.expectError(error.Revoked, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
}

test "peer pipe grant delivery fails closed for non-shape grants" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    var root = try Signing.init(fixture_seed);
    defer root.deinit();
    var grant = try codec.decode(fixture.record);
    grant.object = .{ .prefix = .{ .shape = fixtureShape(), .key_prefix = "foo" } };
    const bytes = try root.signed(a, grant);
    defer a.free(bytes);
    fixture.chain[0].record = bytes;
    const proof = fixture.proof();
    try t.expectError(error.UnsupportedObject, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
}

test "peer pipe grant delivery checks delegated parent content and forbids widening" {
    var fixture = try Fixture.init(a, fixture_subject, fixtureShape());
    defer fixture.deinit();
    var root = try Signing.init(fixture_seed);
    defer root.deinit();
    var child_signer = try Signing.init(51);
    defer child_signer.deinit();
    var parent = sample(fixture.root_pin, child_signer.issuer.address(), fixtureShape());
    parent.actions |= delivery.delegate;
    parent.depth = 1;
    const root_bytes = try root.signed(a, parent);
    defer a.free(root_bytes);
    const root_address = codec.address(root_bytes);
    var child = sample(child_signer.issuer.address(), fixture_subject, fixtureShape());
    child.parent = root_address;
    child.from_ms += 1;
    child.until_ms = witness_expiry - 1;
    child.until_seq = sequence_expiry - 1;
    const child_bytes = try child_signer.signed(a, child);
    defer a.free(child_bytes);
    var chain = [_]delivery.Link{ .{ .record = root_bytes, .issuer = root.issuer }, .{ .record = child_bytes, .issuer = child_signer.issuer } };
    var proof = fixture.proof();
    proof.chain = &chain;
    try delivery.authorize(a, fixture_subject, fixtureShape(), &proof);
    proof.revoked = &.{root_address};
    try t.expectError(error.Revoked, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    proof.revoked = &.{};

    for ([_]enum { address, depth, scope, actions, start, end, sequence }{ .address, .depth, .scope, .actions, .start, .end, .sequence }) |case| {
        var changed = child;
        switch (case) {
            .address => changed.parent = codec.address("different parent"),
            .depth => changed.depth = 1,
            .scope => changed.object = .{ .shape = codec.address("different shape") },
            .actions => changed.actions |= 1,
            .start => changed.from_ms = witness_floor - 1,
            .end => changed.until_ms = null,
            .sequence => changed.until_seq = sequence_expiry + 1,
        }
        const bytes = try child_signer.signed(a, changed);
        defer a.free(bytes);
        chain[1].record = bytes;
        const expected = if (case == .scope) error.TransmitDenied else error.InvalidChain;
        try t.expectError(expected, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
    }

    parent.actions &= ~delivery.delegate;
    const no_delegate = try root.signed(a, parent);
    defer a.free(no_delegate);
    child.parent = codec.address(no_delegate);
    const unauthorized = try child_signer.signed(a, child);
    defer a.free(unauthorized);
    chain[0].record = no_delegate;
    chain[1].record = unauthorized;
    try t.expectError(error.InvalidChain, delivery.authorize(a, fixture_subject, fixtureShape(), &proof));
}
