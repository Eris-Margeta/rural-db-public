//! Narrow grant exception for mandatory session bootstrap controls.
//! The caller authenticates the link and serializes its policy checks with
//! use. The role is local and direction is the fragment's actual direction.
const std = @import("std");
const peer = @import("peer_session.zig");
const frames = @import("peer_frames.zig");
const hello = @import("peer_hello.zig");
const policy = @import("peer_policy.zig");
const Direction = @import("../transport/pipe_frame.zig").Direction;

/// Decide whether a new fragment may cross a one-way grant for bootstrap.
pub fn allowed(session: *const peer.Session, direction: Direction, role: frames.Role, part: frames.Fragment) bool {
    return check(session, direction, role, part, false);
}

/// Use only with the exact bytes previously admitted and retained in this
/// life by the reliable UDP send window. A fresh frame cannot use this path.
pub fn allowedRetry(session: *const peer.Session, direction: Direction, role: frames.Role, part: frames.Fragment) bool {
    return check(session, direction, role, part, true);
}

fn check(session: *const peer.Session, direction: Direction, role: frames.Role, part: frames.Fragment, retry: bool) bool {
    const header = part.header;
    if (header.request_id != 0 or header.stream_id != 0 or header.offset != 0 or
        header.total != part.bytes.len or header.length != part.bytes.len) return false;
    const channel = session.channel orelse return false;
    return switch (header.kind) {
        .hello => validHello(session, channel, direction, role, part, retry),
        .policy => validPolicy(session, part, retry),
        else => false,
    };
}

fn validHello(session: *const peer.Session, channel: peer.AuthenticatedChannel, direction: Direction, role: frames.Role, part: frames.Fragment, retry: bool) bool {
    switch (session.phase) {
        .authenticated => {},
        .updating_policy, .negotiated, .policy_synchronized, .ready => if (!retry) return false,
        .closed, .draining => return false,
    }
    _ = part.header.encode(hello.bootstrap_version, .{ .outer_payload = channel.outer_payload }) catch return false;
    var scratch: hello.Scratch = undefined;
    const claim = hello.decode(part.bytes, &scratch) catch return false;

    const local_sender = (direction == .initiator_to_responder) == (role == .initiator);
    const sender = if (local_sender) channel.local else channel.remote;
    const recipient = if (local_sender) channel.remote else channel.local;
    if (!claim.local.eql(sender.device.node) or !claim.expected_remote.eql(recipient.device.node) or
        !std.meta.eql(claim.life, sender.life) or !std.meta.eql(claim.expected_remote_life, recipient.life) or
        !std.meta.eql(claim.store, channel.store) or claim.objects & (peer.blob | peer.rlo1) == 0) return false;

    const expected = session.policy orelse blk: {
        const authority = session.authority orelse return false;
        const durable = authority.currentPolicy(authority.context, channel.store) catch return false;
        break :blk durable.stamp(channel.store) catch return false;
    };
    return std.meta.eql(claim.policy, expected);
}

fn validPolicy(session: *const peer.Session, part: frames.Fragment, retry: bool) bool {
    switch (session.phase) {
        .negotiated => {},
        .policy_synchronized, .ready => if (!retry) return false,
        .closed, .authenticated, .updating_policy, .draining => return false,
    }
    const agreement = session.agreement orelse return false;
    const stamp = session.policy orelse return false;
    _ = part.header.encode(agreement.protocol, agreement.frameLimits()) catch return false;

    // Policy confirmation carries a table anchor only. Its life and direction
    // are established by the authenticated carrier, as for any Policy body.
    const expected: policy.Policy = .{
        .from = stamp.table.version,
        .through = stamp.table.version,
        .records = &.{},
        .digest = stamp.table.digest,
    };
    if (part.bytes.len != (expected.encodedLen() catch return false)) return false;
    var scratch: policy.Scratch = undefined;
    const claim = policy.Policy.decode(part.bytes, &scratch) catch return false;
    return claim.records.len == 0 and claim.from == expected.from and claim.through == expected.through and
        std.meta.eql(claim.digest, expected.digest);
}
