//! Opt-in paired peer process. A supervisor supplies the ordered byte stream.
const std = @import("std");
const t = std.testing;
const io = t.io;
const allocator = t.allocator;
const frames = @import("service/peer_frames.zig");
const peer = @import("service/peer_session.zig");
const hello = @import("service/peer_hello.zig");
const pipe = @import("service/peer_pipe.zig");
const tcp = @import("transport/pipe_tcp.zig");
const flights = @import("transport/pipe_flights.zig");
const declarations = @import("service/pipe_declaration.zig");
const approval_fixture = @import("pipe_declaration_test.zig");
const Meter = @import("service/pipe_meter.zig").Meter;
const Direction = @import("transport/pipe_frame.zig").Direction;
const tx = @import("storage/transaction_commit.zig");
const Replica = @import("storage/replica_store.zig").Store(@import("storage/grove_format.zig"));
const fixtures = @import("peer_session_test.zig");
const protected = @import("pipe_counters_test.zig");
const identity = @import("pipe_handshake_test.zig").identity;
const Digest = std.crypto.hash.Blake3;
const receipt_fixture = @import("pipe_receipt_fixture.zig");

const payload_len = 65_536;
const chunk_len = 8192;
const store_name = "pipe-test-store";
const membership_name = "membership";
const RawHello = [flights.hello_len]u8;

const transfer_bytes = flights.hello_len + flights.welcome_len + 6 * (4096 + 4) + 8 * (16384 + 4);
const test_limits: declarations.Limits = .{
    .shape = [_]u8{ 0x1e, 0x20 } ++ [_]u8{0x49} ** 32,
    .class = .scoped,
    .directions = .both,
    .wire_budget = 2 * transfer_bytes + receipt_fixture.total_wire,
};

fn classify(_: *anyopaque, channel: peer.AuthenticatedChannel, direction: Direction, fragment: frames.Fragment) !declarations.Flow {
    switch (fragment.header.kind) {
        .hello, .policy, .fetch, .records, .ack => {},
        else => return error.UnexpectedFragment,
    }
    return .{ .scope = channel.scope, .direction = direction, .class = .scoped, .shape = test_limits.shape };
}

const Stream = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    decoder: tcp.Decoder = .{},

    fn next(self: *Stream, expect: tcp.Expect) ![]const u8 {
        return (try self.decoder.read(expect, self.reader)) orelse error.UnexpectedStreamEnd;
    }

    fn put(self: *Stream, expect: tcp.Expect, packet: []const u8) !void {
        try tcp.write(expect, self.writer, packet);
    }

    fn send(self: *Stream, link: *pipe.Link, frame_header: frames.Header, limits: frames.Limits, body: []const u8) !void {
        var payload: [frames.max_outer_payload]u8 = undefined;
        var ciphertext: [tcp.max_packet_len]u8 = undefined;
        const encoded = try frames.encode(&payload, .{ .header = frame_header, .bytes = body }, frame_header.version, limits);
        try self.put(.data, try link.seal(encoded, &ciphertext));
    }

    fn receive(self: *Stream, link: *pipe.Link, version: u16, limits: frames.Limits, out: []u8) !frames.Fragment {
        const payload = try link.open(try self.next(.data), out);
        return frames.decode(payload, version, limits);
    }
};

fn connect(stream: *Stream, host: *const pipe.Host, role: frames.Role, connection: usize, first: *RawHello) !pipe.Link {
    if (role == .initiator) {
        if (connection == 2) try stream.put(.hello, first);
        var dial = try host.begin(io);
        defer dial.deinit();
        if (connection == 1) first.* = dial.pending.bytes;
        try stream.put(.hello, &dial.pending.bytes);
        return dial.finish(try stream.next(.welcome_or_cookie));
    }
    if (connection == 2) {
        const replay = try stream.next(.hello);
        try t.expectEqualSlices(u8, first, replay);
        try t.expectError(error.CounterReplayed, host.accept(io, replay, 0));
    }
    const request = try stream.next(.hello);
    if (connection == 1) first.* = request[0..flights.hello_len].*;
    var accepted = try host.accept(io, request, 0);
    errdefer accepted.link.deinit();
    try stream.put(.welcome_or_cookie, &accepted.bytes);
    return accepted.link;
}

fn header(version: u16, kind: frames.Kind, id: u64, total: usize, offset: usize, len: usize) frames.Header {
    return .{
        .version = version,
        .kind = kind,
        .request_id = id,
        .stream_id = 0,
        .total = @intCast(total),
        .offset = @intCast(offset),
        .length = @intCast(len),
    };
}

fn negotiate(stream: *Stream, link: *pipe.Link, session: *peer.Session, handle: peer.Handle, role: frames.Role, authority: *fixtures.AuthorityFixture) !peer.Agreement {
    const boot_limits: frames.Limits = .{ .outer_payload = link.channel.outer_payload };
    var greeting = (try fixtures.hellos(link.channel, authority.local))[0];
    greeting.limits = .{ .outer_payload = frames.max_outer_payload, .records_body = payload_len };
    greeting.credit = .{ .wire = 1 << 20, .decoded = 1 << 20, .visits = receipt_fixture.visits };
    const encoded = try hello.encode(allocator, greeting);
    defer allocator.free(encoded);
    const greeting_header = header(1, .hello, 0, encoded.len, 0, encoded.len);
    try t.expectError(error.PolicyRequired, session.authorizeKind(handle, @intFromEnum(frames.Kind.records)));
    if (role == .initiator) try stream.send(link, greeting_header, boot_limits, encoded);
    var plain: [frames.max_outer_payload]u8 = undefined;
    const remote = try stream.receive(link, 1, boot_limits, &plain);
    try t.expectEqualDeep(header(1, .hello, 0, remote.bytes.len, 0, remote.bytes.len), remote.header);
    if (role == .responder) try stream.send(link, greeting_header, boot_limits, encoded);
    const agreement = try hello.negotiate(session, handle, encoded, remote.bytes);
    var confirmation = try @import("service/pipe_confirmation.zig").Confirmation.init(session, handle);
    var control: [52]u8 = undefined;
    const body = try confirmation.encode(&control);
    const control_header = header(agreement.protocol, .policy, 0, body.len, 0, body.len);
    if (role == .initiator) try stream.send(link, control_header, agreement.frameLimits(), body);
    const message = try stream.receive(link, agreement.protocol, agreement.frameLimits(), &plain);
    try t.expectEqualDeep(control_header, message.header);
    try confirmation.accept(message.bytes);
    if (role == .responder) try stream.send(link, control_header, agreement.frameLimits(), body);
    // Neither the peer's Hello nor its exact policy stamp can replace the
    // independent host witness. Hold confirmation until that check succeeds.
    try t.expectError(error.PolicyPending, confirmation.synchronize());
    try t.expectError(error.PolicyRequired, session.authorizeKind(handle, @intFromEnum(frames.Kind.records)));
    authority.confirmed_binding = link.channel;
    try confirmation.synchronize();
    try session.ready(handle);
    return agreement;
}

fn fillPayload(out: []u8, offset: usize, connection: usize) void {
    for (out, offset..) |*byte, at| byte.* = @truncate((at * 29) ^ (at >> 8) ^ (connection * 97));
}

fn transfer(stream: *Stream, link: *pipe.Link, session: *peer.Session, handle: peer.Handle, agreement: peer.Agreement, connection: usize, requester: bool) !void {
    const version = agreement.protocol;
    const limits = agreement.frameLimits();
    const id: u64 = connection;
    const request_body = std.mem.toBytes(std.mem.nativeToLittle(u32, payload_len));
    const request_header = header(version, .fetch, id, request_body.len, 0, request_body.len);
    var scratch: [frames.max_outer_payload]u8 = undefined;
    const kind = @intFromEnum(frames.Kind.fetch);
    const request = if (requester) blk: {
        const active = try session.startRequest(handle, kind, id);
        try stream.send(link, request_header, limits, &request_body);
        break :blk active;
    } else blk: {
        const received = try stream.receive(link, version, limits, &scratch);
        try t.expectEqualDeep(request_header, received.header);
        try t.expectEqualSlices(u8, &request_body, received.bytes);
        break :blk try session.startRequest(handle, kind, id);
    };

    var digest = Digest.init(.{});
    var expected: [chunk_len]u8 = undefined;
    var offset: usize = 0;
    while (offset < payload_len) : (offset += chunk_len) {
        try session.checkRequest(request);
        fillPayload(&expected, offset, connection);
        const part_header = header(version, .records, id, payload_len, offset, expected.len);
        if (requester) {
            const received = try stream.receive(link, version, limits, &scratch);
            try t.expectEqualDeep(part_header, received.header);
            try t.expectEqualSlices(u8, &expected, received.bytes);
            digest.update(received.bytes);
        } else {
            try stream.send(link, part_header, limits, &expected);
            digest.update(&expected);
        }
    }
    try t.expectEqual(payload_len, offset);

    var check: [request_body.len + Digest.digest_length]u8 = undefined;
    check[0..request_body.len].* = request_body;
    digest.final(check[request_body.len..]);
    const check_header = header(version, .ack, id, check.len, 0, check.len);
    if (requester) {
        try stream.send(link, check_header, limits, &check);
    } else {
        const received = try stream.receive(link, version, limits, &scratch);
        try t.expectEqualDeep(check_header, received.header);
        try t.expectEqualSlices(u8, &check, received.bytes);
    }
    try session.finish(request);
}

test "RU-08 pipe process transfers both directions across a store reopen" {
    const text = t.environ.getPosix("RURAL_PIPE_TEST_ROLE") orelse return error.MissingTestRole;
    const role = std.meta.stringToEnum(frames.Role, text) orelse return error.InvalidTestRole;
    var temporary = t.tmpDir(.{});
    defer temporary.cleanup();
    var witness: protected.Witness = .{};
    var config = witness.config();
    config.max_replies = 8;
    try tx.create(allocator, io, temporary.dir, store_name, config, &.{});

    var atlas = try identity(11);
    defer atlas.deinit();
    var harbor = try identity(29);
    defer harbor.deinit();
    const enrollment = try fixtures.trust();
    const enrolled = blk: {
        try temporary.dir.createDir(io, membership_name, .fromMode(0o700));
        const directory = try temporary.dir.openDir(io, membership_name, .{ .follow_symlinks = false });
        defer directory.close(io);
        var seeded = try fixtures.seed(directory, if (role == .initiator) "atlas" else "harbor", enrollment);
        defer seeded.deinit();
        break :blk fixtures.carrier(fixtures.asPolicy(&seeded, enrollment), 1);
    };
    const remote_policy = try fixtures.canonicalPolicy();
    const approved = try approval_fixture.sign(.{
        .store = enrolled.store,
        .declaration = @splat(18),
        .suite = .chacha20_poly1305,
        .mode = .tcp,
        .witness_epoch = 345,
        .initiator = .{ .device = enrolled.local.device, .key = atlas.public() },
        .responder = .{ .device = enrolled.remote.device, .key = harbor.public() },
    }, 1, test_limits, 73);
    const local = if (role == .initiator) &atlas else &harbor;
    const remote = if (role == .initiator) &harbor else &atlas;

    var read_buffer: [8192]u8 = undefined;
    var write_buffer: [8192]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(io, &read_buffer);
    var output = std.Io.File.stdout().writerStreaming(io, &write_buffer);
    var stream: Stream = .{ .reader = &input.interface, .writer = &output.interface };
    var first: RawHello = undefined;
    var former: ?peer.AuthenticatedChannel = null;
    var receipt_transfer = try receipt_fixture.Transfer.init(temporary.dir, role);
    for (1..3) |connection| {
        const membership_dir = try temporary.dir.openDir(io, membership_name, .{ .follow_symlinks = false });
        defer membership_dir.close(io);
        var admission = try Replica.loadAdmission(allocator, io, membership_dir, enrollment, .{});
        defer admission.deinit();
        const policy = fixtures.asPolicy(&admission, enrollment);
        var trust: approval_fixture.Source = .{ .approval = approved, .membership = policy, .observed_scope = null, .allowed_role = role, .disk = &.{} };
        var store = try tx.open(allocator, io, temporary.dir, store_name, config);
        defer store.close();
        var administrator = protected.access;
        administrator.client = @splat(21);
        const registry: declarations.Registry = .{ .store = &store, .access = administrator, .local = local.dh.public_key, .remote = remote.dh.public_key };
        var cache: declarations.VerificationCache = .{};
        var gate = trust.gate();
        gate.registry = &registry;
        gate.cache = &cache;
        if (connection == 1) {
            try t.expectError(error.MissingEnrollment, gate.permit(&approved.route, role));
            try gate.install(&approved.route, role, &approved.bytes);
        }
        _ = try gate.permit(&approved.route, role);
        var accounting = protected.access;
        accounting.client = @splat(22);
        var meter: Meter = .{ .store = &store, .access = accounting, .local = local.dh.public_key, .declaration = approved.route.declaration, .limit = test_limits.wire_budget, .block = 1 };
        var grants = try approval_fixture.Transmission.init(&approved);
        defer grants.deinit();
        const transmit = grants.witness();
        const traffic: pipe.Traffic = .{ .gate = &gate, .meter = &meter, .context = &trust, .classify = classify, .transmit = &transmit };
        const host = pipe.Host.declared(approved.route, local, .{ .local = local.dh.public_key, .store = &store, .access = protected.access }, &traffic);
        var session: peer.Session = .{};
        var authority: fixtures.AuthorityFixture = .{ .local = policy, .remote = remote_policy };
        var link = try connect(&stream, &host, role, connection, &first);
        defer link.deinit();
        try t.expectEqual(connection, link.ticket.index);
        try t.expectEqual(connection, link.ticket.counter);
        if (former) |previous| {
            try t.expect(!std.meta.eql(previous.local.life, link.channel.local.life));
            try t.expect(!std.meta.eql(previous.remote.life, link.channel.remote.life));
            try t.expect(!std.meta.eql(previous.binding, link.channel.binding));
        }
        former = link.channel;
        const handle = try link.bind(&session, authority.witness());
        const agreement = try negotiate(&stream, &link, &session, handle, role, &authority);
        const requests_payload = (role == .initiator) == (connection == 1);
        try transfer(&stream, &link, &session, handle, agreement, connection, requests_payload);
        var inbox = try @import("service/peer_inbox.zig").Inbox.init(allocator, &session, handle, role);
        defer inbox.disconnect();
        try receipt_transfer.run(temporary.dir, .{ .reader = stream.reader, .writer = stream.writer, .decoder = &stream.decoder, .link = &link }, &inbox, role, connection, policy.table.?);
        // Only the two Hellos and two membership confirmations are exempt.
        try t.expect(grants.sent > 0 and grants.received > 0);
        try t.expectEqual(@as(usize, if (connection == 1) 13 else 17), grants.sent + grants.received);
        const receipt_bytes: usize = if (connection == 1) receipt_fixture.first_wire else receipt_fixture.total_wire;
        try t.expectEqual(connection * transfer_bytes + receipt_bytes, try meter.reserved());
        if (connection == 2) {
            try t.expectError(error.WireBudgetExceeded, meter.spend(1));
            try registry.revoke(approved.current);
            try t.expectError(error.RevokedPipe, session.checkCarrier(handle));
            try t.expect(link.expired);
        }
    }
    std.debug.print("\nRU-08 role={s} kind18_records=2 reopened=1 revoked=1 policy_checks=2 wire_bytes={d} PASS\n", .{ @tagName(role), test_limits.wire_budget });
    std.debug.print("\nRU-09 role={s} durable_receipts=4 import_decisions=2 replayed=1 receipt_wire_bytes={d} PASS\n", .{ @tagName(role), receipt_fixture.total_wire });
    std.debug.print("\nRU-08 role={s} connections=2 payload_bytes_per_connection={d} PASS\n", .{ @tagName(role), payload_len });
}
