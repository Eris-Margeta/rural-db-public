const std = @import("std");
const peer = @import("service/peer_session.zig");
const codec = @import("service/peer_policy.zig");
const Confirmation = @import("service/pipe_confirmation.zig").Confirmation;
const fixture = @import("peer_session_test.zig");
const table_fixture = @import("storage/replica_codec_test.zig");
const e = std.testing;

fn negotiate(session: *peer.Session, host: *fixture.AuthorityFixture, carrier: peer.AuthenticatedChannel) !peer.Handle {
    const handle = try session.bind(carrier, host.witness());
    const hello = try fixture.hellos(carrier, host.local);
    _ = try session.negotiate(handle, hello[0], hello[1]);
    return handle;
}

test "peer pipe confirmation requires a one-time wire claim and independent durable witness" {
    const policy = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = policy };
    const carrier = fixture.carrier(policy, 1);
    var session: peer.Session = .{};
    const handle = try session.bind(carrier, host.witness());
    try e.expectError(error.WrongPhase, Confirmation.init(&session, handle));
    const hello = try fixture.hellos(carrier, policy);
    _ = try session.negotiate(handle, hello[0], hello[1]);

    var confirmation = try Confirmation.init(&session, handle);
    host.remote = policy;
    host.confirmed_binding = carrier;
    try e.expectError(error.ConfirmationRequired, confirmation.synchronize());

    var offered: [52]u8 = undefined;
    try e.expectError(error.BufferTooSmall, confirmation.encode(offered[0..51]));
    const body = try confirmation.encode(&offered);
    var scratch: codec.Scratch = undefined;
    const claim = try codec.Policy.decode(body, &scratch);
    const stamp = try policy.stamp(carrier.store);
    try e.expectEqual(stamp.table.version, claim.from);
    try e.expectEqual(stamp.table.version, claim.through);
    try e.expectEqual(stamp.table.digest, claim.digest);
    try e.expectEqual(@as(usize, 0), claim.records.len);

    try confirmation.accept(body);
    try e.expectError(error.ConfirmationReplayed, confirmation.accept(body));
    host.remote = null;
    try e.expectError(error.PolicyPending, confirmation.synchronize());
    host.remote = policy;
    host.confirmed_binding = fixture.carrier(policy, 2);
    try e.expectError(error.PolicyPending, confirmation.synchronize());
    try e.expectEqual(peer.Phase.negotiated, session.phase);
    host.confirmed_binding = carrier;
    try confirmation.synchronize();
    try e.expectEqual(peer.Phase.policy_synchronized, session.phase);
    try e.expectError(error.WrongPhase, confirmation.synchronize());
    try e.expectError(error.WrongPhase, confirmation.encode(&offered));
    try e.expectError(error.WrongPhase, Confirmation.init(&session, handle));
}

test "peer pipe confirmation rejects mismatched anchors and table installation bodies" {
    const policy = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = policy };
    const carrier = fixture.carrier(policy, 1);
    const stamp = try policy.stamp(carrier.store);
    var session: peer.Session = .{};
    const handle = try negotiate(&session, &host, carrier);
    var confirmation = try Confirmation.init(&session, handle);

    var bytes: [1024]u8 = undefined;
    const update: codec.Policy = .{
        .from = stamp.table.version - 1,
        .through = stamp.table.version,
        .records = &.{&table_fixture.example_table},
        .digest = stamp.table.digest,
    };
    try e.expectError(error.PolicyTargetMismatch, confirmation.accept(try update.encode(&bytes)));
    const wrong_version: codec.Policy = .{
        .from = stamp.table.version + 1,
        .through = stamp.table.version + 1,
        .records = &.{},
        .digest = stamp.table.digest,
    };
    try e.expectError(error.PolicyTargetMismatch, confirmation.accept(try wrong_version.encode(&bytes)));
    const exact = try confirmation.encode(&bytes);
    try e.expectError(error.Malformed, confirmation.accept(exact[0 .. exact.len - 1]));
    bytes[exact.len - 1] ^= 1;
    try e.expectError(error.PolicyTargetMismatch, confirmation.accept(exact));
    try e.expectError(error.ConfirmationRequired, confirmation.synchronize());
    bytes[exact.len - 1] ^= 1;
    try confirmation.accept(exact);
}

test "peer pipe confirmation checks the exact negotiated life, protocol, and current policy on use" {
    const policy = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = policy };
    const carrier = fixture.carrier(policy, 1);
    var session: peer.Session = .{};
    const handle = try negotiate(&session, &host, carrier);
    var confirmation = try Confirmation.init(&session, handle);
    var bytes: [52]u8 = undefined;
    const body = try confirmation.encode(&bytes);
    session.agreement.?.protocol += 1;
    try e.expectError(error.WrongVersion, confirmation.accept(body));
    session.agreement.?.protocol -= 1;
    session.policy.?.enrollment_floor += 1;
    try e.expectError(error.PolicyChanged, confirmation.accept(body));
    session.policy.?.enrollment_floor -= 1;
    session.channel.?.remote.life[0] ^= 1;
    try e.expectError(error.WrongLife, confirmation.accept(body));
    session.channel.?.remote.life[0] ^= 1;
    try confirmation.accept(body);

    const other = fixture.carrier(policy, 2);
    const fresh_handle = try negotiate(&session, &host, other);
    try e.expectError(error.WrongLife, confirmation.synchronize());
    try e.expectError(error.StaleSession, Confirmation.init(&session, handle));

    var fresh = try Confirmation.init(&session, fresh_handle);
    try fresh.accept(try fresh.encode(&bytes));
    host.local.formats.reader += 1;
    try e.expectError(error.FloorMismatch, fresh.synchronize());
    try e.expectEqual(peer.Phase.draining, session.phase);
}

test "peer pipe confirmation enforces its negotiated control limit" {
    const policy = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = policy };
    const carrier = fixture.carrier(policy, 1);
    var session: peer.Session = .{};
    const handle = try session.bind(carrier, host.witness());
    var hello = try fixture.hellos(carrier, policy);
    hello[1].limits.control_body = 51;
    _ = try session.negotiate(handle, hello[0], hello[1]);
    try e.expectError(error.PolicyTooLarge, Confirmation.init(&session, handle));
}
