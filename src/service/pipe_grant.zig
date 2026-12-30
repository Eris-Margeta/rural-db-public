//! Shape-scoped transmit authority over an observed local grant chain.
//! The host supplies a fresh, trusted view of enrolled keys, observed chain
//! heads, revocations and verified tier-0 witness receipts at every delivery.
const std = @import("std");
const codec = @import("../storage/authority_grant.zig");
const format = @import("../storage/grove_format.zig");
const declaration = @import("pipe_declaration.zig");
const handshake = @import("../transport/pipe_handshake.zig");
const Ed = std.crypto.sign.Ed25519;
const Ml = @import("../security/pq_provider.zig").Signature;

pub const Address = codec.Address;
pub const transmit: u64 = 64;
pub const delegate: u64 = 128;
const max_chain = 32;
const max_witnesses = 32;
const max_grant_bytes = 8192;

pub const Issuer = struct {
    signing: declaration.PublicKeys,
    transport: handshake.Public,
    sequence: u64 = 0,

    pub fn address(self: *const Issuer) Address {
        return self.signing.keyAddress(&self.transport);
    }
};

pub const Link = struct { record: []const u8, issuer: Issuer };

/// One configured witness identity and its maximum verified time. Null means
/// no receipt from this identity has been observed locally.
pub const Witness = struct { identity: Address, observed_ms: ?u64 };

pub const Proof = struct {
    /// Independently installed key address of the root issuer.
    root_pin: Address,
    /// Canonical grant records in order from root to the delivered grant.
    chain: []const Link,
    witnesses: []const Witness,
    quorum: usize,
    /// Addresses of grants with verified local revocations.
    revoked: []const Address = &.{},
};

/// Re-evaluate the exact authority of one logical sender for one shape.
pub fn authorize(a: std.mem.Allocator, subject: Address, shape: Address, proof: *const Proof) !void {
    if (proof.chain.len == 0 or proof.chain.len > max_chain) return error.InvalidChain;
    if (!keyAddress(subject) or !keyAddress(proof.root_pin)) return error.InvalidChain;
    const observed = try witnessTime(proof);
    var previous: ?struct { address: Address, grant: codec.Grant } = null;
    for (proof.chain) |*link| {
        if (link.record.len > max_grant_bytes) return error.InvalidChain;
        const grant = try codec.decode(link.record);
        const address = codec.address(link.record);
        if (!same(grant.issuer, link.issuer.address())) return error.UntrustedIssuer;
        for (proof.revoked) |revoked| {
            if (same(address, revoked)) return error.Revoked;
        }
        try verify(a, &grant, &link.issuer.signing);
        const object = switch (grant.object) {
            .shape => |value| value,
            else => return error.UnsupportedObject,
        };
        if (!same(shape, object)) return error.TransmitDenied;
        if (previous) |parent| {
            if (!delegated(&grant, &parent.grant, parent.address)) return error.InvalidChain;
        } else if (grant.parent != null or !same(grant.issuer, proof.root_pin)) {
            return error.UntrustedIssuer;
        }
        const time = observed orelse return error.Unknown;
        if (grant.until_ms) |until| {
            if (time >= until) return error.Expired;
        }
        if (grant.until_seq) |until| {
            if (link.issuer.sequence >= until) return error.Expired;
        }
        if (time < grant.from_ms) return error.Unknown;
        previous = .{ .address = address, .grant = grant };
    }
    const leaf = previous.?.grant;
    if (!same(leaf.subject, subject) or leaf.actions & transmit == 0) return error.TransmitDenied;
}

fn delegated(child: *const codec.Grant, parent: *const codec.Grant, parent_address: Address) bool {
    const declared_parent = child.parent orelse return false;
    return same(declared_parent, parent_address) and same(child.issuer, parent.subject) and
        parent.actions & delegate != 0 and child.actions & ~parent.actions == 0 and
        child.depth < parent.depth and child.from_ms >= parent.from_ms and
        within(child.until_ms, parent.until_ms) and within(child.until_seq, parent.until_seq);
}

fn within(child: ?u64, parent: ?u64) bool {
    const limit = parent orelse return true;
    return if (child) |value| value <= limit else false;
}

fn verify(a: std.mem.Allocator, grant: *const codec.Grant, signing: *const declaration.PublicKeys) !void {
    const digest = try grant.signingDigest(a);
    const ed_key = Ed.PublicKey.fromBytes(signing.ed25519) catch return error.Revoked;
    Ed.Signature.fromBytes(grant.sig_ed25519).verifyStrict(&digest, ed_key) catch return error.Revoked;
    const ml_key = Ml.PublicKey.fromBytes(signing.mldsa65) catch return error.Revoked;
    const ml_signature = Ml.Signature.fromBytes(grant.sig_mldsa65) catch return error.Revoked;
    ml_signature.verify(&digest, ml_key) catch return error.Revoked;
}

fn witnessTime(proof: *const Proof) !?u64 {
    if (proof.quorum == 0 or proof.quorum > proof.witnesses.len or proof.witnesses.len > max_witnesses)
        return error.InvalidWitnessSet;
    var times: [max_witnesses]u64 = undefined;
    var observed: usize = 0;
    for (proof.witnesses, 0..) |witness, i| {
        if (!keyAddress(witness.identity)) return error.InvalidWitnessSet;
        for (proof.witnesses[0..i]) |earlier| {
            if (same(witness.identity, earlier.identity)) return error.InvalidWitnessSet;
        }
        if (witness.observed_ms) |time| {
            times[observed] = time;
            observed += 1;
        }
    }
    if (observed < proof.quorum) return null;
    std.mem.sort(u64, times[0..observed], {}, std.sort.desc(u64));
    return times[proof.quorum - 1];
}

fn keyAddress(address: Address) bool {
    format.validateAddress(address) catch return false;
    return address[0] == format.sha256_code and address[1] == format.digest_length;
}

fn same(left: Address, right: Address) bool {
    return std.mem.eql(u8, &left, &right);
}
