const std = @import("std");
const e = std.testing;
const io = e.io;
const a = e.allocator;
const tx = @import("storage/transaction_commit.zig");
const fixtures = @import("peer_session_test.zig");
const protected = @import("pipe_counters_test.zig");
const hs = @import("transport/pipe_handshake.zig");
const identity = @import("pipe_handshake_test.zig").identity;
const peer = @import("service/peer_session.zig");
const pipe = @import("service/peer_pipe.zig");
const frames = @import("service/peer_frames.zig");
const hello = @import("service/peer_hello.zig");
const Pair = @import("pipe_loopback_fixture.zig").Pair;

const Approval = struct {
    route: pipe.Route,
    active: bool = true,
    fn approve(ctx: *anyopaque, route: *const pipe.Route, _: frames.Role) !bool {
        const self: *Approval = @ptrCast(@alignCast(ctx));
        return self.active and std.meta.eql(self.route, route.*);
    }
    fn host(self: *Approval, local: *const hs.Identity, store: *tx.Store) pipe.Host {
        return .{ .route = self.route, .local = local, .journal = .{ .local = local.dh.public_key, .store = store, .access = protected.access }, .context = self, .approve = approve };
    }
};
fn fragment(out: []u8, version: u16, kind: frames.Kind, body: []const u8) ![]const u8 {
    return frames.encode(out, .{ .header = .{ .version = version, .kind = kind, .request_id = if (kind == .hello) 0 else 1, .stream_id = 0, .total = @intCast(body.len), .offset = 0, .length = @intCast(body.len) }, .bytes = body }, version, .{ .outer_payload = frames.max_outer_payload });
}

fn roundTrip(pair: *Pair, i: *pipe.Link, r: *pipe.Link, from_i: bool, payload: []const u8, out: []u8) ![]const u8 {
    const sender = if (from_i) i else r;
    const receiver = if (from_i) r else i;
    var cipher: [16388]u8 = undefined;
    var arrived: [16388]u8 = undefined;
    const bytes = try sender.seal(payload, &cipher);
    const packet = try pair.transfer(from_i, bytes, &arrived);
    // An unauthenticated sequence header must never invalidate a live link.
    const n: usize = if (receiver.host.route.mode == .udp) 15 else 19;
    arrived[n] ^= 0x40;
    try e.expectError(error.RekeyRequired, receiver.open(packet, out));
    arrived[n] ^= 0x40;
    const got = try receiver.open(packet, out);
    try e.expectEqualSlices(u8, payload, got);
    try e.expectError(error.Replay, receiver.open(packet, out));
    return got;
}

fn negotiateTcp(pair: *Pair, i: *pipe.Link, r: *pipe.Link, greetings: [2]peer.Hello) !peer.Agreement {
    const ib = try hello.encode(a, greetings[0]);
    defer a.free(ib);
    const rb = try hello.encode(a, greetings[1]);
    defer a.free(rb);
    var scratch: [4096]u8 = undefined;
    var recv_i: [2048]u8 = undefined;
    var recv_r: [2048]u8 = undefined;
    const at_r = try roundTrip(pair, i, r, true, try fragment(&scratch, 1, .hello, ib), &recv_r);
    const at_i = try roundTrip(pair, i, r, false, try fragment(&scratch, 1, .hello, rb), &recv_i);
    const is = i.session.?;
    const rs = r.session.?;
    const ih = i.handle.?;
    const rh = r.handle.?;
    const agreement = try hello.negotiate(is, ih, ib, at_i[frames.header_size..]);
    _ = try hello.negotiate(rs, rh, rb, at_r[frames.header_size..]);
    try is.synchronize(ih);
    try rs.synchronize(rh);
    try is.ready(ih);
    try rs.ready(rh);
    return agreement;
}

fn run(suite: hs.Suite) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var left: protected.Witness = .{};
    var right: protected.Witness = .{};
    var atlas = try identity(11);
    defer atlas.deinit();
    var harbor = try identity(29);
    defer harbor.deinit();
    const policy = try fixtures.canonicalPolicy();
    const enrolled = fixtures.carrier(policy, 1);
    var approved: Approval = .{ .route = .{
        .store = enrolled.store,
        .declaration = @splat(18),
        .suite = suite,
        .mode = .tcp,
        .witness_epoch = 345,
        .initiator = .{ .device = enrolled.local.device, .key = atlas.public() },
        .responder = .{ .device = enrolled.remote.device, .key = harbor.public() },
    } };
    try tx.create(a, io, tmp.dir, "left", left.config(), &.{});
    try tx.create(a, io, tmp.dir, "right", right.config(), &.{});
    var initial: [1232]u8 = undefined;
    var former: peer.AuthenticatedChannel = undefined;
    {
        var l = try tx.open(a, io, tmp.dir, "left", left.config());
        defer l.close();
        var r = try tx.open(a, io, tmp.dir, "right", right.config());
        defer r.close();
        const sender = approved.host(&atlas, &l);
        const receiver = approved.host(&harbor, &r);
        var socket = try Pair.init(io);
        defer socket.deinit();
        var dial = try sender.begin(io);
        defer dial.deinit();
        initial = dial.pending.bytes;
        var bounced: [1232]u8 = undefined;
        const request = try socket.transfer(true, &initial, &bounced);
        var foreign = approved;
        foreign.route.store[0] ^= 1;
        const other = foreign.host(&harbor, &r);
        try e.expectError(error.AuthenticationFailed, other.accept(io, request, 0));
        var wrong = receiver;
        wrong.route.declaration[0] ^= 1;
        try e.expectError(error.PipeDenied, wrong.accept(io, request, 0));
        var accepted = try receiver.accept(io, request, 0);
        const ir = &accepted.link;
        former = ir.channel;
        try e.expectEqual(1, former.incarnation);
        try e.expectError(error.CounterReplayed, receiver.accept(io, request, 0));
        var reply: [1164]u8 = undefined;
        var il = try dial.finish(try socket.transfer(false, &accepted.bytes, &reply));
        try e.expectEqualDeep(enrolled.store, il.channel.store);
        try e.expectEqualDeep(enrolled.store, ir.channel.store);
        try e.expectEqualDeep(enrolled.local.device, il.channel.local.device);
        try e.expectEqualDeep(enrolled.remote.device, il.channel.remote.device);
        try e.expectEqualDeep(ir.channel.remote, il.channel.local);
        try e.expectEqualDeep(ir.channel.local, il.channel.remote);
        try e.expectEqualDeep(ir.channel.binding, il.channel.binding);
        var is: peer.Session = .{};
        var rs: peer.Session = .{};
        var ia: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = il.channel };
        var ra: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = ir.channel };
        defer ir.deinit();
        defer il.deinit();
        const ih = try il.bind(&is, ia.witness());
        const rh = try ir.bind(&rs, ra.witness());
        var scratch: [4096]u8 = undefined;
        var out: [16388]u8 = undefined;
        try e.expectError(error.PolicyRequired, il.seal(try fragment(&scratch, 1, .fetch, "blocked"), &out));
        const greetings = try fixtures.hellos(il.channel, policy);
        const agreement = try negotiateTcp(&socket, &il, ir, greetings);
        var recv_r: [2048]u8 = undefined;
        const local_request = try is.startRequest(ih, @intFromEnum(peer.Kind.fetch), 1);
        const remote_request = try rs.startRequest(rh, @intFromEnum(peer.Kind.fetch), 1);
        _ = try roundTrip(&socket, &il, ir, true, try fragment(&scratch, agreement.protocol, .fetch, "fixture body"), &recv_r);
        var next = try sender.begin(io);
        defer next.deinit();
        try e.expectError(error.SupersededPipe, is.checkRequest(local_request));
        try e.expectEqual(peer.Phase.draining, is.phase);
        try e.expect(std.mem.allEqual(u64, &is.live, 0));
        var newer = try receiver.accept(io, &next.pending.bytes, 0);
        defer newer.link.deinit();
        try e.expectError(error.SupersededPipe, rs.checkRequest(remote_request));
        try e.expectEqual(peer.Phase.draining, rs.phase);
        try e.expect(std.mem.allEqual(u64, &rs.live, 0));
        var connected = try next.finish(&newer.bytes);
        defer connected.deinit();
        try e.expect(!std.meta.eql(former.remote.life, connected.channel.local.life));
        try e.expect(!std.meta.eql(former.local.life, connected.channel.remote.life));
        try e.expect(!std.meta.eql(former.binding, connected.channel.binding));
        try e.expectEqual(2, connected.channel.incarnation);
        ia.confirmed_binding = connected.channel;
        const next_handle = try connected.bind(&is, ia.witness());
        try e.expectError(error.StaleSession, is.authorizeKind(ih, 1));
        try e.expectError(error.WrongLife, is.negotiate(next_handle, greetings[0], greetings[1]));
    }
    var l = try tx.open(a, io, tmp.dir, "left", left.config());
    defer l.close();
    var r = try tx.open(a, io, tmp.dir, "right", right.config());
    defer r.close();
    const sender = approved.host(&atlas, &l);
    const receiver = approved.host(&harbor, &r);
    try e.expectError(error.CounterReplayed, receiver.accept(io, &initial, 0));
    var socket = try Pair.init(io);
    defer socket.deinit();
    var dial = try sender.begin(io);
    defer dial.deinit();
    try e.expectEqual(3, dial.ticket.counter);
    var accepted = try receiver.accept(io, &dial.pending.bytes, 0);
    var connected = try dial.finish(&accepted.bytes);
    var is: peer.Session = .{};
    var rs: peer.Session = .{};
    var ia: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = connected.channel };
    var ra: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = accepted.link.channel };
    defer connected.deinit();
    defer accepted.link.deinit();
    try e.expectEqual(3, accepted.link.channel.incarnation);
    try e.expect(!std.meta.eql(former.remote.life, connected.channel.local.life));
    try e.expect(!std.meta.eql(former.local.life, connected.channel.remote.life));
    try e.expect(!std.meta.eql(former.binding, connected.channel.binding));
    const ih = try connected.bind(&is, ia.witness());
    const rh = try accepted.link.bind(&rs, ra.witness());
    const agreement = try negotiateTcp(&socket, &connected, &accepted.link, try fixtures.hellos(connected.channel, policy));
    const local_request = try is.startRequest(ih, @intFromEnum(peer.Kind.fetch), 1);
    const remote_request = try rs.startRequest(rh, @intFromEnum(peer.Kind.fetch), 1);
    var scratch: [512]u8 = undefined;
    var resumed: [1024]u8 = undefined;
    const payload = try fragment(&scratch, agreement.protocol, .fetch, "fixture body");
    _ = try roundTrip(&socket, &connected, &accepted.link, true, payload, &resumed);
    try is.checkRequest(local_request);
    try rs.checkRequest(remote_request);
    var ciphertext: [16388]u8 = undefined;
    var plain: [1024]u8 = @splat(0x7d);
    const message = try connected.seal(payload, &ciphertext);
    approved.active = false;
    try e.expectError(error.PipeDenied, accepted.link.open(message, &plain));
    try e.expect(std.mem.allEqual(u8, &plain, 0x7d));
    try e.expectEqual(peer.Phase.draining, rs.phase);
    try e.expect(std.mem.allEqual(u64, &rs.live, 0));
    approved.active = true;
    try e.expectError(error.Closed, accepted.link.open(message, &plain));
}
test "peer pipe link binds both endpoints across TCP, reconnect, revocation and counter journal restart" {
    for (std.enums.values(hs.Suite)) |suite| try run(suite);
}

const UdpPair = @import("pipe_datagram_fixture.zig").Pair;
const Address = pipe.Source;
const full_queue = (1 << 20) + 1;

fn transmit(pair: *UdpPair, from_i: bool, source: *pipe.Link, destination: *pipe.Link, ms: u64) !void {
    var wire: [1232]u8 = undefined;
    var packet: [1232]u8 = undefined;
    const frame = try source.poll(ms, &wire) orelse return error.MissingTransmission;
    const arrived = try pair.transfer(from_i, frame, &packet);
    try destination.ingest(arrived);
    try e.expectError(error.Replay, destination.ingest(arrived));
}

fn datagrams(suite: hs.Suite) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var left: protected.Witness = .{};
    var right: protected.Witness = .{};
    var atlas = try identity(11);
    defer atlas.deinit();
    var harbor = try identity(29);
    defer harbor.deinit();
    const policy = try fixtures.canonicalPolicy();
    const enrolled = fixtures.carrier(policy, 1);
    var approved: Approval = .{ .route = .{
        .store = enrolled.store,
        .declaration = @splat(18),
        .suite = suite,
        .mode = .udp,
        .witness_epoch = 345,
        .initiator = .{ .device = enrolled.local.device, .key = atlas.public() },
        .responder = .{ .device = enrolled.remote.device, .key = harbor.public() },
    } };
    try tx.create(a, io, tmp.dir, "left", left.config(), &.{});
    try tx.create(a, io, tmp.dir, "right", right.config(), &.{});
    var l = try tx.open(a, io, tmp.dir, "left", left.config());
    defer l.close();
    var r = try tx.open(a, io, tmp.dir, "right", right.config());
    defer r.close();
    const sender = approved.host(&atlas, &l);
    const receiver = approved.host(&harbor, &r);
    var socket = try UdpPair.init(io);
    defer socket.deinit();
    var ingress: pipe.IngressBudget = .{ .per_source = 6, .total = 6 };
    const src: Address = .{ .address = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1 }, .port = socket.initiator.address.getPort() };
    var dial = try sender.begin(io);
    defer dial.deinit();
    var bytes: [1232]u8 = undefined;
    const raw = try socket.transfer(true, &dial.pending.bytes, &bytes);
    // No challenge for an invalid prefix, and no response spends a
    // responder counter until the peer completes both checks.
    bytes[1200] ^= 1;
    try e.expectError(error.InvalidPipe, receiver.acceptFrom(io, &ingress, src, raw, full_queue));
    bytes[1200] ^= 1;
    const challenge = (try receiver.acceptFrom(io, &ingress, src, raw, full_queue)).challenge;
    try e.expectEqual(0, (try r.describe(protected.access, .{ .scope = protected.access.scope })).generation);
    var reply: [1232]u8 = undefined;
    const retry = try dial.retryCookie(try socket.transfer(false, &challenge, &reply));
    try e.expectError(error.InvalidCookie, dial.retryCookie(&challenge));
    const arrived = try socket.transfer(true, retry, &bytes);
    var other = src;
    other.port = if (src.port == 1) 2 else 1;
    try e.expectError(error.InvalidCookie, receiver.acceptFrom(io, &ingress, other, arrived, 0));
    bytes[1231] ^= 1;
    try e.expectError(error.InvalidCookie, receiver.acceptFrom(io, &ingress, src, arrived, full_queue));
    bytes[1231] ^= 1;
    var response = try receiver.acceptFrom(io, &ingress, src, arrived, if (suite == .aes_256_gcm) 0 else full_queue);
    const accepted = &response.accepted;
    try e.expectEqual(1, accepted.link.ticket.index);
    try e.expectError(error.CounterReplayed, receiver.acceptFrom(io, &ingress, src, arrived, 0));
    try e.expectError(error.IngressDenied, receiver.acceptFrom(io, &ingress, src, raw, full_queue));
    var i = try dial.finish(try socket.transfer(false, &accepted.bytes, &reply));
    const j = &accepted.link;
    var si: peer.Session = .{};
    var sj: peer.Session = .{};
    var ia: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = i.channel };
    var ja: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = j.channel };
    var iw: pipe.DatagramState = .{};
    var jw: pipe.DatagramState = .{};
    defer i.deinit();
    defer j.deinit();
    try i.attachDatagrams(&iw);
    try e.expectError(error.AlreadyBound, j.attachDatagrams(&iw));
    try j.attachDatagrams(&jw);
    const ih = try i.bind(&si, ia.witness());
    const jh = try j.bind(&sj, ja.witness());
    try e.expectEqual(1174, i.channel.outer_payload);
    var scratch: [2048]u8 = undefined;
    try e.expectError(error.WrongTransport, i.seal("raw", &scratch));
    try e.expectError(error.WrongTransport, j.open("raw", &scratch));
    try e.expectError(error.PolicyRequired, i.queue(try fragment(&scratch, 1, .fetch, "blocked")));
    const greetings = try fixtures.hellos(i.channel, policy);
    const ib = try hello.encode(a, greetings[0]);
    defer a.free(ib);
    const jb = try hello.encode(a, greetings[1]);
    defer a.free(jb);
    try i.queue(try fragment(&scratch, 1, .hello, ib));
    try j.queue(try fragment(&scratch, 1, .hello, jb));
    var at_j: [1232]u8 = undefined;
    var at_i: [1232]u8 = undefined;
    try transmit(&socket, true, &i, j, 0);
    const seen_i = (try j.take(&at_j)).?;
    try transmit(&socket, false, j, &i, 0);
    const seen_j = (try i.take(&at_i)).?;
    const protocol = (try hello.negotiate(&si, ih, ib, seen_j[frames.header_size..])).protocol;
    _ = try hello.negotiate(&sj, jh, jb, seen_i[frames.header_size..]);
    try si.synchronize(ih);
    try sj.synchronize(jh);
    try si.ready(ih);
    try sj.ready(jh);
    try e.expectEqual(0, iw.inFlight());
    // Drop the ACK for the responder Hello. Repeating the original Hello
    // after negotiation must not invoke application negotiation a second time.
    try e.expect((try i.poll(0, &bytes)) != null);
    try transmit(&socket, false, j, &i, 100);
    try e.expect((try i.take(&at_i)) == null);
    try transmit(&socket, true, &i, j, 100);
    try e.expectEqual(0, jw.inFlight());

    for ([_][]const u8{ "first", "second", "third" }) |word| try i.queue(try fragment(&scratch, protocol, .fetch, word));
    // First is lost. No later message may cross that gap, even if a later
    // transmission is acknowledged selectively.
    try e.expect((try i.poll(100, &bytes)) != null);
    try transmit(&socket, true, &i, j, 100);
    try transmit(&socket, true, &i, j, 100);
    try e.expect((try j.take(&at_j)) == null);
    try transmit(&socket, false, j, &i, 100);
    try e.expectEqual(3, iw.inFlight());
    try e.expect((try i.poll(199, &bytes)) == null);
    try transmit(&socket, true, &i, j, 200);
    try e.expectError(error.OutputTooSmall, j.take(at_j[0..1]));
    for ([_][]const u8{ "first", "second", "third" }) |word| {
        const part = (try j.take(&at_j)).?;
        try e.expectEqualSlices(u8, word, part[frames.header_size..]);
    }
    try transmit(&socket, false, j, &i, 200);
    try e.expectEqual(0, iw.inFlight());
    try e.expect(iw.nextWake() == null and jw.nextWake() == null);
    // A buffered application fragment loses authority before delivery.
    try i.queue(try fragment(&scratch, protocol, .fetch, "revoked"));
    try transmit(&socket, true, &i, j, 201);
    approved.active = false;
    @memset(&at_j, 0x6a);
    try e.expectError(error.PipeDenied, j.take(&at_j));
    try e.expect(std.mem.allEqual(u8, &at_j, 0x6a));
    try e.expect(jw.owner == null and jw.peek() == null);
    try e.expectError(error.PipeDenied, i.poll(310, &bytes));
    try e.expect(iw.owner == null and iw.inFlight() == 0);
}

test "peer pipe link orders UDP on loopback across loss, selective acknowledgments, a cookie retry and revocation" {
    for (std.enums.values(hs.Suite)) |suite| try datagrams(suite);
}
const decl = @import("service/pipe_declaration.zig");
const approval_fixture = @import("pipe_declaration_test.zig");
const Meter = @import("service/pipe_meter.zig").Meter;
const Direction = @import("transport/pipe_frame.zig").Direction;
const flights = @import("transport/pipe_flights.zig");
const handshake_bytes = flights.hello_len + flights.welcome_len;
const data_bucket = 256;
const approved_limits: decl.Limits = .{
    .shape = [_]u8{ 0x1e, 0x20 } ++ [_]u8{0x49} ** 32,
    .class = .scoped,
    .directions = .initiator_to_responder,
    .wire_budget = handshake_bytes + data_bucket,
};

const Classification = struct {
    class: decl.Class = .scoped,
    reverse: bool = false,
    fn resolve(ctx: *anyopaque, channel: peer.AuthenticatedChannel, direction: Direction, part: frames.Fragment) !decl.Flow {
        const self: *Classification = @ptrCast(@alignCast(ctx));
        if (part.header.kind != .hello and part.header.kind != .policy) return error.UnexpectedFragment;
        return .{ .scope = channel.scope, .shape = approved_limits.shape, .class = self.class, .direction = if (self.reverse) .responder_to_initiator else direction };
    }
};

const Retry = enum { exhaust, reclassify, revoke, grant, missing };
const Stamp = enum { unsent, resend, bootstrap };
const Boundary = union(enum) { ordinary: Retry, stamp: Stamp };

fn retryBoundary(boundary: Boundary) !void {
    var limits = approved_limits;
    if (boundary == .stamp) limits.wire_budget += data_bucket;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var left: protected.Witness = .{};
    var right: protected.Witness = .{};
    var atlas = try identity(11);
    defer atlas.deinit();
    var harbor = try identity(29);
    defer harbor.deinit();
    const policy = try fixtures.canonicalPolicy();
    const enrolled = fixtures.carrier(policy, 1);
    const approved = try approval_fixture.sign(.{
        .store = enrolled.store,
        .declaration = @splat(18),
        .suite = .aes_256_gcm,
        .mode = .udp,
        .witness_epoch = 345,
        .initiator = .{ .device = enrolled.local.device, .key = atlas.public() },
        .responder = .{ .device = enrolled.remote.device, .key = harbor.public() },
    }, 3, limits, 52);
    var trust: approval_fixture.Source = .{ .approval = approved, .membership = policy, .observed_scope = null };
    var gate = trust.gate();
    var cache: decl.VerificationCache = .{};
    gate.cache = &cache;
    var lconfig = left.config();
    lconfig.max_replies = 3;
    var rconfig = right.config();
    rconfig.max_replies = 3;
    try tx.create(a, io, tmp.dir, "left", lconfig, &.{});
    try tx.create(a, io, tmp.dir, "right", rconfig, &.{});
    var l = try tx.open(a, io, tmp.dir, "left", lconfig);
    defer l.close();
    var r = try tx.open(a, io, tmp.dir, "right", rconfig);
    defer r.close();
    var administrator = protected.access;
    administrator.client = @splat(21);
    var ir: decl.Registry = .{ .access = administrator, .store = &l, .local = atlas.dh.public_key, .remote = harbor.dh.public_key };
    const jr: decl.Registry = .{ .access = administrator, .store = &r, .local = harbor.dh.public_key, .remote = atlas.dh.public_key };
    gate.registry = &ir;
    var other_gate = trust.gate();
    other_gate.registry = &jr;
    var other_cache: decl.VerificationCache = .{};
    other_gate.cache = &other_cache;
    try gate.install(&approved.route, .initiator, &approved.bytes);
    try other_gate.install(&approved.route, .responder, &approved.bytes);
    var accounting = protected.access;
    accounting.client = @splat(22);
    var im: Meter = .{ .store = &l, .access = accounting, .local = atlas.dh.public_key, .declaration = approved.route.declaration, .limit = limits.wire_budget, .block = 1 };
    var jm: Meter = .{ .store = &r, .access = accounting, .local = harbor.dh.public_key, .declaration = approved.route.declaration, .limit = limits.wire_budget, .block = 1 };
    var classifier: Classification = .{};
    var grants = try approval_fixture.Transmission.init(&approved);
    defer grants.deinit();
    const grant_source = grants.witness();
    const it: pipe.Traffic = .{ .gate = &gate, .meter = &im, .context = &classifier, .classify = Classification.resolve, .transmit = &grant_source };
    const jt: pipe.Traffic = .{ .gate = &other_gate, .meter = &jm, .context = &classifier, .classify = Classification.resolve, .transmit = &grant_source };
    const sender = pipe.Host.declared(approved.route, &atlas, .{ .local = atlas.dh.public_key, .store = &l, .access = protected.access }, &it);
    const receiver = pipe.Host.declared(approved.route, &harbor, .{ .local = harbor.dh.public_key, .store = &r, .access = protected.access }, &jt);
    ir.store = &r;
    try e.expectError(error.WrongEnrollment, sender.begin(io));
    ir.store = &l;
    ir.access = accounting;
    try e.expectError(error.WrongEnrollment, sender.begin(io));
    ir.access = protected.access;
    try e.expectError(error.WrongEnrollment, sender.begin(io));
    ir.access = administrator;
    im.store = &r;
    try e.expectError(error.WrongMeter, sender.begin(io));
    im.store = &l;
    im.access = protected.access;
    try e.expectError(error.WrongMeter, sender.begin(io));
    im.access = accounting;
    im.limit += 1;
    try e.expectError(error.WrongMeter, sender.begin(io));
    im.limit -= 1;
    im.declaration[0] ^= 1;
    try e.expectError(error.WrongMeter, sender.begin(io));
    im.declaration[0] ^= 1;
    var dial = try sender.begin(io);
    defer dial.deinit();
    const src: Address = .{ .address = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1 }, .port = 2048 };
    var ingress: pipe.IngressBudget = .{ .per_source = 2, .total = 2 };
    try e.expectError(error.WrongTransport, receiver.accept(io, &dial.pending.bytes, 0));
    const first = dial.pending.bytes;
    var answer = (try receiver.acceptFrom(io, &ingress, src, &first, 0)).accepted;
    defer answer.link.deinit();
    var i = try dial.finish(&answer.bytes);
    defer i.deinit();
    try e.expectEqual(1, i.ticket.index);
    try e.expectEqual(handshake_bytes, try im.reserved());
    try e.expectEqual(handshake_bytes, try jm.reserved());
    // Insufficient for a fresh handshake, enough for the final bucket.
    // Rejection must preserve the established ticket and the allowance.
    try e.expectError(error.WireBudgetExceeded, sender.begin(io));
    try e.expectError(error.WireBudgetExceeded, receiver.acceptFrom(io, &ingress, src, &first, full_queue));
    const calls = trust.calls;
    try e.expectError(error.IngressDenied, receiver.acceptFrom(io, &ingress, src, &first, full_queue));
    try e.expectEqual(calls, trust.calls);
    try e.expectEqual(handshake_bytes, try jm.reserved());
    var si: peer.Session = .{};
    var ia: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = i.channel };
    var iw: pipe.DatagramState = .{};
    try i.attachDatagrams(&iw);
    const handle = try i.bind(&si, ia.witness());
    const failure = switch (boundary) {
        .ordinary => |ordinary| ordinary,
        .stamp => |stamp| return stampBoundary(stamp, &i, &si, handle, &iw, &im, &grants, policy),
    };
    var buf: [256]u8 = undefined;
    const greeting = try fragment(&buf, 1, .hello, "abc");
    classifier.reverse = true;
    try e.expectError(error.DirectionDenied, i.queue(greeting));
    classifier.reverse = false;
    try i.queue(greeting);
    var wire: [1232]u8 = undefined;
    try e.expectEqual(data_bucket, (try i.poll(0, &wire)).?.len);
    try e.expectEqual(limits.wire_budget, try im.reserved());
    try e.expect((try i.poll(99, &wire)) == null);
    // The transport can hold the ciphertext's authenticated contents,
    // but receipt cannot authorize delivery or release an ACK for free.
    const j = &answer.link;
    var sj: peer.Session = .{};
    var ja: fixtures.AuthorityFixture = .{ .local = policy, .remote = policy, .confirmed_binding = j.channel };
    var jw: pipe.DatagramState = .{};
    try j.attachDatagrams(&jw);
    _ = try j.bind(&sj, ja.witness());
    try j.ingest(wire[0..data_bucket]);
    try e.expectEqual(limits.wire_budget, try jm.reserved());
    var delivery: [256]u8 = @splat(0xdd);
    // Withhold the ACK and change live policy under a warm cache.
    @memset(&wire, 0xaa);
    switch (failure) {
        .grant, .missing => {
            grants.missing = failure == .missing;
            grants.revoke_receive = true;
            try e.expectError(if (grants.missing) error.MissingTransmitGrant else error.Revoked, j.take(&delivery));
            try e.expect(std.mem.allEqual(u8, &delivery, 0xdd));
            grants.first.witnesses[1].observed_ms = null;
            try e.expectError(if (grants.missing) error.MissingTransmitGrant else error.Unknown, i.poll(100, &wire));
            try e.expect(std.mem.allEqual(u8, &wire, 0xaa));
        },
        .exhaust => {
            try e.expectEqualSlices(u8, greeting, (try j.take(&delivery)).?);
            try e.expectError(error.WireBudgetExceeded, j.poll(0, &wire));
            try e.expect(std.mem.allEqual(u8, wire[0..64], 0));
            @memset(&wire, 0xaa);
            try e.expectError(error.WireBudgetExceeded, i.poll(100, &wire));
            try e.expect(std.mem.allEqual(u8, wire[0..data_bucket], 0));
        },
        .reclassify => {
            classifier.class = .private;
            try e.expectError(error.ClassDenied, j.take(&delivery));
            try e.expect(std.mem.allEqual(u8, &delivery, 0xdd));
            try e.expectError(error.ClassDenied, i.poll(100, &wire));
            try e.expect(std.mem.allEqual(u8, &wire, 0xaa));
        },
        .revoke => {
            try jr.revoke(approved.current);
            try ir.revoke(approved.current);
            try e.expectError(error.RevokedPipe, j.take(&delivery));
            try e.expect(std.mem.allEqual(u8, &delivery, 0xdd));
            try e.expectError(error.RevokedPipe, i.poll(100, &wire));
            try e.expect(std.mem.allEqual(u8, &wire, 0xaa));
        },
    }
    try e.expect(i.expired and iw.owner == null and iw.inFlight() == 0);
    try e.expect(j.expired and jw.owner == null and jw.peek() == null);
    try e.expectEqual(limits.wire_budget, try jm.reserved());
    try e.expectEqual(limits.wire_budget, try im.reserved());
}

test "peer pipe link rechecks signed traffic and spends a protected budget on each UDP retry" {
    for (std.enums.values(Retry)) |failure| try retryBoundary(.{ .ordinary = failure });
}

fn stampBoundary(mode: Stamp, link: *pipe.Link, session: *peer.Session, handle: peer.Handle, window: *pipe.DatagramState, meter: *Meter, grants: *approval_fixture.Transmission, policy: peer.DurablePolicy) !void {
    const offers = try fixtures.hellos(link.channel, policy);
    const agreement = try session.negotiate(handle, offers[0], offers[1]);
    const Confirmation = @import("service/pipe_confirmation.zig").Confirmation;
    var confirmation = try Confirmation.init(session, handle);
    var body_buffer: [256]u8 = undefined;
    const body = try confirmation.encode(&body_buffer);
    const len: u32 = @intCast(body.len);
    var fragment_buffer: [256]u8 = undefined;
    const stamp = try frames.encode(&fragment_buffer, .{
        .header = .{ .version = agreement.protocol, .kind = .policy, .request_id = 0, .stream_id = 0, .total = len, .offset = 0, .length = len },
        .bytes = body,
    }, agreement.protocol, agreement.frameLimits());
    var wire: [1232]u8 = @splat(0xaa);

    if (mode == .bootstrap) {
        grants.missing = true;
        try link.queue(stamp);
        try e.expectEqual(data_bucket, (try link.poll(0, &wire)).?.len);
    }
    try confirmation.accept(body);
    try confirmation.synchronize();
    try session.ready(handle);
    if (mode == .bootstrap) {
        try e.expect((try link.poll(99, &wire)) == null);
        try e.expectEqual(data_bucket, (try link.poll(100, &wire)).?.len);
        try e.expectEqual(handshake_bytes + 2 * data_bucket, try meter.reserved());
        try e.expectEqual(0, grants.sent);
        try e.expect(!link.expired and window.inFlight() == 1);
        return;
    }

    if (mode == .unsent) {
        grants.missing = true;
        try e.expectError(error.MissingTransmitGrant, link.queue(stamp));
        try e.expect(!link.expired and window.inFlight() == 0);
        try e.expectEqual(handshake_bytes, try meter.reserved());
        grants.missing = false;
    }
    try link.queue(stamp);
    try e.expectEqual(1, grants.sent);
    if (mode == .resend) {
        try e.expectEqual(data_bucket, (try link.poll(0, &wire)).?.len);
        try e.expect((try link.poll(99, &wire)) == null);
    }
    const reserved = try meter.reserved();
    try e.expectEqual(handshake_bytes + if (mode == .resend) @as(usize, data_bucket) else 0, reserved);
    grants.missing = true;
    @memset(&wire, 0xaa);
    const emission = link.poll(if (mode == .resend) 100 else 0, &wire);
    if (emission) |_| return error.TestUnexpectedDatagram else |err| try e.expectEqual(error.MissingTransmitGrant, err);
    try e.expect(std.mem.allEqual(u8, &wire, 0xaa));
    try e.expectEqual(reserved, try meter.reserved());
    try e.expect(link.expired and window.owner == null and window.inFlight() == 0);
}

test "peer pipe link denies first emission of a ready-phase policy stamp after grant loss" {
    try retryBoundary(.{ .stamp = .unsent });
}

test "peer pipe link denies retransmission of a ready-phase policy stamp after grant loss" {
    try retryBoundary(.{ .stamp = .resend });
}

test "peer pipe link retries a bootstrap policy stamp after synchronization" {
    try retryBoundary(.{ .stamp = .bootstrap });
}
