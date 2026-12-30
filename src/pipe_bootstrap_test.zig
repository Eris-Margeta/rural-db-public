const std = @import("std");
const bootstrap = @import("service/pipe_bootstrap.zig");
const peer = @import("service/peer_session.zig");
const frames = @import("service/peer_frames.zig");
const hello = @import("service/peer_hello.zig");
const policy = @import("service/peer_policy.zig");
const confirmation = @import("service/pipe_confirmation.zig");
const fixture = @import("peer_session_test.zig");
const table_fixture = @import("storage/replica_codec_test.zig");
const Direction = @import("transport/pipe_frame.zig").Direction;
const e = std.testing;

fn complete(kind: frames.Kind, version: u16, bytes: []const u8) frames.Fragment {
    const len: u32 = @intCast(bytes.len);
    return .{
        .header = .{ .kind = kind, .version = version, .request_id = 0, .stream_id = 0, .offset = 0, .total = len, .length = len },
        .bytes = bytes,
    };
}

test "peer pipe bootstrap checks Hello endpoint direction in both roles" {
    const durable = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = durable };
    const original = fixture.carrier(durable, 1);
    for ([_]frames.Role{ .initiator, .responder }) |role| {
        var carrier = original;
        if (role == .responder) std.mem.swap(peer.Endpoint, &carrier.local, &carrier.remote);
        var session: peer.Session = .{};
        _ = try session.bind(carrier, host.witness());
        const offers = try fixture.hellos(carrier, durable);
        const outbound: Direction = if (role == .initiator) .initiator_to_responder else .responder_to_initiator;
        const inbound: Direction = if (role == .initiator) .responder_to_initiator else .initiator_to_responder;
        var local_bytes: [1024]u8 = undefined;
        var remote_bytes: [1024]u8 = undefined;
        const from_local = complete(.hello, hello.bootstrap_version, try hello.encodeInto(&local_bytes, offers[0]));
        const from_remote = complete(.hello, hello.bootstrap_version, try hello.encodeInto(&remote_bytes, offers[1]));

        try e.expect(bootstrap.allowed(&session, outbound, role, from_local));
        try e.expect(bootstrap.allowed(&session, inbound, role, from_remote));
        try e.expect(!bootstrap.allowed(&session, inbound, role, from_local));
        try e.expect(!bootstrap.allowed(&session, outbound, role, from_remote));
    }
}

test "peer pipe bootstrap refuses malformed Hello fields and unrelated controls" {
    const durable = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = durable };
    const carrier = fixture.carrier(durable, 1);
    var session: peer.Session = .{};
    _ = try session.bind(carrier, host.witness());
    const offer = (try fixture.hellos(carrier, durable))[0];
    const direction: Direction = .initiator_to_responder;
    const role: frames.Role = .initiator;
    var buf: [1024]u8 = undefined;
    const body = try hello.encodeInto(&buf, offer);
    const good = complete(.hello, hello.bootstrap_version, body);

    const fields = .{ "request_id", "stream_id", "offset", "total", "length", "version" };
    inline for (fields) |field| {
        var bad = good;
        @field(bad.header, field) += 1;
        try e.expect(!bootstrap.allowed(&session, direction, role, bad));
        try e.expect(!bootstrap.allowedRetry(&session, direction, role, bad));
    }
    const kinds = [_]frames.Kind{ .have, .records, .credit, .ack, .cancel, .close, .failure };
    for (kinds) |kind| try e.expect(!bootstrap.allowed(&session, direction, role, complete(kind, hello.bootstrap_version, body)));
    buf[body.len] = 0;
    try e.expect(!bootstrap.allowed(&session, direction, role, complete(.hello, hello.bootstrap_version, buf[0 .. body.len + 1])));
    buf[0] += 1;
    try e.expect(!bootstrap.allowed(&session, direction, role, good));

    const bindings = .{ "store", "life", "expected_remote_life" };
    inline for (bindings) |binding| {
        var bad = offer;
        @field(bad, binding)[0] ^= 0x80;
        try e.expect(!bootstrap.allowed(&session, direction, role, complete(.hello, hello.bootstrap_version, try hello.encodeInto(&buf, bad))));
    }
    var wrong = offer;
    wrong.policy.required_features[0] ^= 1;
    try e.expect(!bootstrap.allowed(&session, direction, role, complete(.hello, hello.bootstrap_version, try hello.encodeInto(&buf, wrong))));
    wrong = offer;
    wrong.expected_remote = try peer.Name.init("wrong-node");
    try e.expect(!bootstrap.allowed(&session, direction, role, complete(.hello, hello.bootstrap_version, try hello.encodeInto(&buf, wrong))));
}

test "peer pipe bootstrap permits only the negotiated stamp and restricts late retries" {
    const durable = try fixture.canonicalPolicy();
    var host: fixture.AuthorityFixture = .{ .local = durable };
    const carrier = fixture.carrier(durable, 1);
    var session: peer.Session = .{};
    const handle = try session.bind(carrier, host.witness());
    const offers = try fixture.hellos(carrier, durable);
    var hello_buf: [1024]u8 = undefined;
    const outbound_hello = complete(.hello, hello.bootstrap_version, try hello.encodeInto(&hello_buf, offers[0]));

    const anchor = (try durable.stamp(carrier.store)).table;
    const exact: policy.Policy = .{ .from = anchor.version, .through = anchor.version, .records = &.{}, .digest = anchor.digest };
    var stamp_buf: [1024]u8 = undefined;
    const stamp_body = try exact.encode(&stamp_buf);
    try e.expect(!bootstrap.allowed(&session, .responder_to_initiator, .initiator, complete(.policy, 1, stamp_body)));

    const agreement = try session.negotiate(handle, offers[0], offers[1]);
    const good = complete(.policy, agreement.protocol, stamp_body);
    try e.expect(bootstrap.allowed(&session, .responder_to_initiator, .initiator, good));
    try e.expect(bootstrap.allowed(&session, .initiator_to_responder, .responder, good));
    try e.expect(!bootstrap.allowed(&session, .initiator_to_responder, .initiator, outbound_hello));
    try e.expect(bootstrap.allowedRetry(&session, .initiator_to_responder, .initiator, outbound_hello));
    try e.expect(!bootstrap.allowedRetry(&session, .responder_to_initiator, .initiator, outbound_hello));

    const fields = .{ "request_id", "stream_id", "offset", "total", "length", "version" };
    inline for (fields) |field| {
        var bad = good;
        @field(bad.header, field) += 1;
        try e.expect(!bootstrap.allowed(&session, .responder_to_initiator, .initiator, bad));
    }
    var wrong = exact;
    wrong.from += 1;
    wrong.through += 1;
    try e.expect(!bootstrap.allowed(&session, .responder_to_initiator, .initiator, complete(.policy, agreement.protocol, try wrong.encode(&stamp_buf))));
    wrong = exact;
    wrong.digest[0] ^= 1;
    try e.expect(!bootstrap.allowed(&session, .responder_to_initiator, .initiator, complete(.policy, agreement.protocol, try wrong.encode(&stamp_buf))));
    const update: policy.Policy = .{
        .from = anchor.version - 1,
        .through = anchor.version,
        .records = &.{&table_fixture.example_table},
        .digest = anchor.digest,
    };
    try e.expect(!bootstrap.allowed(&session, .responder_to_initiator, .initiator, complete(.policy, agreement.protocol, try update.encode(&stamp_buf))));

    var confirm = try confirmation.Confirmation.init(&session, handle);
    const admitted = complete(.policy, agreement.protocol, try exact.encode(&stamp_buf));
    try confirm.accept(admitted.bytes);
    host.remote = durable;
    host.confirmed_binding = carrier;
    try confirm.synchronize();
    try session.ready(handle);
    try e.expect(!bootstrap.allowed(&session, .responder_to_initiator, .initiator, admitted));
    try e.expect(bootstrap.allowedRetry(&session, .responder_to_initiator, .initiator, admitted));
    try e.expect(!bootstrap.allowed(&session, .initiator_to_responder, .initiator, outbound_hello));
    try e.expect(bootstrap.allowedRetry(&session, .initiator_to_responder, .initiator, outbound_hello));
    try e.expect(!bootstrap.allowedRetry(&session, .initiator_to_responder, .initiator, complete(.records, agreement.protocol, admitted.bytes)));

    try session.close(handle);
    try e.expect(!bootstrap.allowedRetry(&session, .responder_to_initiator, .initiator, admitted));
    try e.expect(!bootstrap.allowedRetry(&session, .initiator_to_responder, .initiator, outbound_hello));
}
