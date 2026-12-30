//! Finite selective-delivery model only. Authentication is a trusted assumption,
//! not implemented transport/cryptography. Revocation cannot erase prior copies.
const std = @import("std");
pub const max_sequence = 8;
pub const Mode = enum { attached, partitioned, detached, fenced_unknown };
pub const Outcome = enum { accepted, duplicate, deferred };
pub const Message = struct { namespace: u64, source: u8, sequence: u16, context: [3]u16, authority_revision: u64, content_id: u64 };
pub const Peer = struct {
    namespace: u64,
    authority_revision: u64,
    allowed_sources: u3,
    mode: Mode,
    clock: [3]u16 = .{0} ** 3,
    seen: [3][max_sequence]?Message = .{.{null} ** max_sequence} ** 3,
};
pub const Observation = struct { namespace: u64, authority_revision: u64, authentication: enum { accepted, unknown }, revoked: bool = false, lease_valid: bool = true };
fn validMessage(message: Message) bool {
    if (message.namespace == 0 or message.authority_revision == 0 or message.source >= 3 or message.sequence == 0 or message.sequence > max_sequence or message.content_id == 0) return false;
    for (message.context) |position| if (position > max_sequence) return false;
    return message.context[message.source] == message.sequence - 1;
}
fn validate(peer: *const Peer) !void {
    if (peer.namespace == 0 or peer.authority_revision == 0) return error.InvalidPeer;
    for (peer.clock, 0..) |position, source| {
        if (position > max_sequence) return error.InvalidPeer;
        for (peer.seen[source], 0..) |maybe, index| {
            if (index < position) {
                const message = maybe orelse return error.InvalidPeer;
                if (!validMessage(message) or message.namespace != peer.namespace or message.source != source or message.sequence != index + 1 or message.authority_revision > peer.authority_revision) return error.InvalidPeer;
            } else if (maybe != null) return error.InvalidPeer;
        }
    }
}
fn current(peer: *Peer, observation: Observation) !void {
    try validate(peer);
    if (observation.namespace != peer.namespace) return error.WrongNamespace;
    if (observation.authority_revision == 0 or observation.authority_revision != peer.authority_revision) return error.StaleAuthority;
    if (peer.mode == .detached) return error.Detached;
    if (peer.mode == .fenced_unknown) return error.FencedUnknown;
    if (observation.revoked) return error.Revoked;
    if (!observation.lease_valid) return error.LeaseExpired;
    if (observation.authentication == .unknown) {
        peer.mode = .fenced_unknown;
        return error.UnknownAuthentication;
    }
}
pub fn deliver(peer: *Peer, message: Message, observation: Observation) !Outcome {
    // Malformed scalar/index refuses before any array access or owner mutation.
    if (!validMessage(message)) return error.InvalidMessage;
    try validate(peer);
    if (message.namespace != peer.namespace or observation.namespace != peer.namespace) return error.WrongNamespace;
    if (message.authority_revision != peer.authority_revision or observation.authority_revision != peer.authority_revision) return error.StaleAuthority;
    try current(peer, observation);
    const source: usize = message.source;
    const bit: u3 = @as(u3, 1) << @as(u2, @intCast(source));
    if (peer.allowed_sources & bit == 0) return error.InvisibleSource;
    if (peer.mode == .partitioned) return .deferred;
    if (message.sequence <= peer.clock[source]) {
        const prior = peer.seen[source][message.sequence - 1] orelse return error.InvalidPeer;
        if (!std.meta.eql(prior, message)) return error.Equivocation;
        return .duplicate;
    }
    if (message.sequence != peer.clock[source] + 1) return .deferred;
    for (message.context, 0..) |position, origin| if (origin != source and position > peer.clock[origin]) return .deferred;
    peer.seen[source][message.sequence - 1] = message;
    peer.clock[source] = message.sequence;
    return .accepted;
}
/// Trusted modeled owner action, only narrowing existing authority; not a grant.
pub fn narrow(peer: *Peer, new_revision: u64, new_mask: u3) !void {
    try validate(peer);
    if (peer.mode == .detached) return error.Detached;
    if (peer.mode == .fenced_unknown) return error.FencedUnknown;
    if (new_revision == 0 or new_revision <= peer.authority_revision) return error.StaleAuthority;
    if (new_mask & ~peer.allowed_sources != 0) return error.AuthorityGrowth;
    peer.authority_revision = new_revision;
    peer.allowed_sources = new_mask;
}
pub fn partition(peer: *Peer, observation: Observation) !void {
    try current(peer, observation);
    peer.mode = .partitioned;
}
pub fn rejoin(peer: *Peer, observation: Observation) !void {
    try current(peer, observation);
    peer.mode = .attached;
}
/// Owner detach/shutdown never deletes the explicitly retained received copies.
pub fn detach(peer: *Peer) void {
    peer.mode = .detached;
}
