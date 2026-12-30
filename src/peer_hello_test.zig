//! Independent byte vectors and framed Hello verification against Session.
const std = @import("std");
const hello = @import("service/peer_hello.zig");
const peer = @import("service/peer_session.zig");
const frame = @import("service/peer_frames.zig");
const fixture = @import("peer_session_test.zig");
const testing = std.testing;
const a = testing.allocator;

const sample: peer.Hello = .{
    .local = .{ .raw = .{ 1, 'a' } ++ @as([31]u8, @splat(0)) },
    .expected_remote = .{ .raw = .{ 1, 'b' } ++ @as([31]u8, @splat(0)) },
    .store = @splat(0x11),
    .life = @splat(0x22),
    .expected_remote_life = @splat(0x33),
    .policy = .{
        .table = .{ .version = 0x1234, .digest = @splat(0x44) },
        .enrollment_floor = 0x10,
        .formats = .{ .reader = 2, .writer = 3 },
        .required_features = @splat(0x55),
    },
    .protocols = .{ .min = 0x0100, .max = 0x0304 },
    .readable = .{ .min = 2, .max = 0x0105 },
    .writable = .{ .min = 3, .max = 0x0206 },
    .features = &.{.{ .name = "alpha", .protocols = .{ .min = 0x0102, .max = 0x0203 } }},
    .required = &.{"alpha"},
    .objects = peer.blob | peer.rlo1,
    .limits = .{ .outer_payload = 1198, .control_body = 512, .part_body = 4096, .records_body = 3072, .requests = 2, .in_flight_decoded = 8192 },
    .credit = .{ .wire = 0x0102, .decoded = 0x0304 },
};

const vector = "\x01\x00\x01\x00\x00\x00a\x01\x00\x00\x00b" ++
    [_]u8{0x11} ** 16 ++ [_]u8{0x22} ** 16 ++ [_]u8{0x33} ** 16 ++
    "\x34\x12\x00\x00\x00\x00\x00\x00" ++ [_]u8{0x44} ** 32 ++
    "\x10\x00\x00\x00\x00\x00\x00\x00\x02\x00\x03\x00" ++ [_]u8{0x55} ** 32 ++
    "\x00\x01\x04\x03\x02\x00\x05\x01\x03\x00\x06\x02" ++
    "\x01\x00\x00\x00\x05\x00\x00\x00alpha\x02\x01\x03\x02" ++
    "\x01\x00\x00\x00\x05\x00\x00\x00alpha" ++
    "\x03\x00\x00\x00\x00\x00\x00\x00\xae\x04\x00\x00\x00\x02\x00\x00" ++
    "\x00\x10\x00\x00\x00\x0c\x00\x00\x02\x00\x20\x00\x00" ++
    "\x02\x01\x00\x00\x00\x00\x00\x00\x04\x03\x00\x00\x00\x00\x00\x00" ++ [_]u8{0} ** 8;

test "peer hello exact v1 vector, wire byte order, truncation and trailing bytes" {
    const encoded = try hello.encode(a, sample);
    defer a.free(encoded);
    try testing.expectEqual(239, encoded.len);
    try testing.expectEqualSlices(u8, vector, encoded);
    var scratch: hello.Scratch = undefined;
    const actual = try hello.decode(vector, &scratch);
    try testing.expectEqualDeep(sample, actual);
    var restored: [239]u8 = undefined;
    try testing.expectEqualSlices(u8, encoded, try hello.encodeInto(&restored, actual));
    for (0..encoded.len) |end| try testing.expectError(error.Malformed, hello.decode(encoded[0..end], &scratch));
    var changed = vector.*;
    changed[0] = 2;
    try testing.expectError(error.VersionUnsupported, hello.decode(&changed, &scratch));
    try testing.expectError(error.Malformed, hello.decode(vector ++ "\x00", &scratch));
    try testing.expectError(error.BufferTooSmall, hello.encodeInto(restored[0..238], sample));
}

test "peer hello rejects malformed identities, versions, features, lengths and limits before allocation" {
    var scratch: hello.Scratch = undefined;
    // Locate the exact offer's feature count and mandatory name for independent corruptions.
    const offers = 156;
    const required = offers + 17;
    for ([_]usize{ 2, 6, 12, 28, 60, 100, 108, 144, offers, required, 210 }) |offset| {
        var malformed = vector.*;
        switch (offset) {
            2, offers, required => @memset(malformed[offset..][0..4], 0xff),
            6 => malformed[offset] = '/',
            12, 28 => @memset(malformed[offset..][0..16], 0),
            60, 100 => @memset(malformed[offset..][0..8], 0),
            108, 144 => @memset(malformed[offset..][0..2], 0),
            210 => malformed[offset] = 33,
            else => unreachable,
        }
        try testing.expectError(error.Malformed, hello.decode(&malformed, &scratch));
    }
    var bad = sample;
    bad.required = &.{"not-advertised"};
    var refusing = testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try testing.expectError(error.Malformed, hello.encode(refusing.allocator(), bad));
    bad = sample;
    bad.features = &.{ sample.features[0], sample.features[0] };
    try testing.expectError(error.Malformed, hello.encode(refusing.allocator(), bad));
    bad.features = &.{ .{ .name = "zulu", .protocols = sample.protocols }, sample.features[0] };
    try testing.expectError(error.Malformed, hello.encode(refusing.allocator(), bad));
    bad = sample;
    bad.required = &.{ "alpha", "alpha" };
    try testing.expectError(error.Malformed, hello.encode(refusing.allocator(), bad));
    bad.required = &.{ "zulu", "alpha" };
    try testing.expectError(error.Malformed, hello.encode(refusing.allocator(), bad));
    try testing.expect(!refusing.has_induced_failure);
}

test "peer hello max body uses fixed scratch and round trips all feature rows" {
    var scratch: hello.Scratch = undefined;
    var names: [hello.max_features][hello.max_feature_name]u8 = undefined;
    var features: [hello.max_features]peer.Feature = undefined;
    var required: [hello.max_features][]const u8 = undefined;
    for (&names, &features, &required, 0..) |*name, *feature, *mandatory, i| {
        @memset(name, 0x61);
        name[0] = @intCast(i);
        feature.* = .{ .name = name, .protocols = sample.protocols };
        mandatory.* = name;
    }
    var full = sample;
    full.local = try peer.Name.init("llllllllllllllllllllllllllllllll");
    full.expected_remote = try peer.Name.init("rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr");
    full.features = &features;
    full.required = &required;
    var out: [hello.max_body_bytes + 1]u8 = undefined;
    const bytes = try hello.encodeInto(&out, full);
    try testing.expectEqual(33_687, hello.max_body_bytes);
    try testing.expectEqual(hello.max_body_bytes, bytes.len);
    const parsed = try hello.decode(bytes, &scratch);
    try testing.expectEqualDeep(full, parsed);
    out[hello.max_body_bytes] = 0;
    try testing.expectError(error.Malformed, hello.decode(&out, &scratch));
}

fn fragment(out: []u8, offer: peer.Hello) !frame.Fragment {
    const body = try hello.encode(a, offer);
    defer a.free(body);
    const limits: frame.Limits = .{ .outer_payload = frame.max_udp_payload };
    const len: u32 = @intCast(body.len);
    const bytes = try frame.encode(out, .{
        .header = .{
            .version = hello.bootstrap_version,
            .kind = .hello,
            .request_id = 0,
            .stream_id = 0,
            .total = len,
            .offset = 0,
            .length = len,
        },
        .bytes = body,
    }, hello.bootstrap_version, limits);
    return frame.decode(bytes, hello.bootstrap_version, limits);
}

test "peer hello framed bytes negotiate only for authenticated endpoint and life bindings" {
    const policy = try fixture.canonicalPolicy();
    const channel = fixture.carrier(policy, 1);
    const other_channel = fixture.carrier(policy, 2);
    const pair = try fixture.hellos(channel, policy);
    var authority: fixture.AuthorityFixture = .{ .local = policy };
    var session: peer.Session = .{};
    const handle = try session.bind(channel, authority.witness());
    var left: [512]u8 = undefined;
    var right: [512]u8 = undefined;
    const framed_local = try fragment(&left, pair[0]);
    const framed_remote = try fragment(&right, pair[1]);
    try testing.expectEqual(frame.Kind.hello, framed_remote.header.kind);
    const agreed = try hello.negotiate(&session, handle, framed_local.bytes, framed_remote.bytes);
    try testing.expectEqual(3, agreed.protocol);
    try testing.expectEqual(frame.max_udp_payload, agreed.frameLimits().outer_payload);
    try testing.expectError(error.PolicyPending, session.synchronize(handle));
    try testing.expectError(error.PolicyRequired, session.authorizeKind(handle, @intFromEnum(frame.Kind.records)));

    const live = try session.bind(other_channel, authority.witness());
    try testing.expectError(error.StaleSession, hello.negotiate(&session, handle, framed_local.bytes, framed_remote.bytes));
    const next = try fixture.hellos(other_channel, policy);
    var new_left: [512]u8 = undefined;
    const fresh_local = try fragment(&new_left, next[0]);
    try testing.expectError(error.WrongLife, hello.negotiate(&session, live, fresh_local.bytes, framed_remote.bytes));
    try testing.expectEqual(peer.Phase.draining, session.phase);

    for ([_]enum { name, store, policy_stamp, malformed }{ .name, .store, .policy_stamp, .malformed }) |bad| {
        var fresh_session: peer.Session = .{};
        const token = try fresh_session.bind(channel, authority.witness());
        var mutated = pair[1];
        const expected = switch (bad) {
            .name => tagged: {
                mutated.expected_remote = try peer.Name.init("different-peer");
                break :tagged error.WrongIdentity;
            },
            .store => tagged: {
                mutated.store[0] ^= 0x80;
                break :tagged error.WrongStore;
            },
            .policy_stamp => tagged: {
                mutated.policy.table.digest[0] ^= 0x80;
                break :tagged error.TableForked;
            },
            .malformed => error.Malformed,
        };
        var forged: [512]u8 = undefined;
        const bad_body = (try fragment(&forged, mutated)).bytes;
        try testing.expectError(expected, hello.negotiate(&fresh_session, token, framed_local.bytes, if (bad == .malformed) bad_body[0 .. bad_body.len - 1] else bad_body));
        try testing.expectEqual(peer.Phase.draining, fresh_session.phase);
    }
}
