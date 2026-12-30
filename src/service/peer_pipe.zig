//! Opt-in bridge from the declared pipe to the RU-08 ordered session.
//! One serialized host owns the node counters, live declarations, sessions
//! and all their admissions. Keep a bound Link at a stable address. Do not
//! copy it or a Dial, or recover traffic keys from disk after a disconnect.
const std = @import("std");
const hs = @import("../transport/pipe_handshake.zig");
const wire = @import("../transport/pipe_flights.zig");
const transport = @import("../transport/pipe_frame.zig");
const cookies = @import("../transport/pipe_cookie.zig");
const reliable = @import("../transport/pipe_reliable.zig");
const declaration = @import("pipe_declaration.zig");
const bootstrap = @import("pipe_bootstrap.zig");
pub const grant = @import("pipe_grant.zig");
const accounting = @import("pipe_meter.zig");
pub const DatagramState = reliable.State;
pub const Source = cookies.Source;
pub const IngressBudget = @import("../transport/pipe_ingress.zig").Budget;
const peer = @import("peer_session.zig");
const checks = @import("../storage/replica_check.zig");
const frames = @import("peer_frames.zig");
const counters = @import("pipe_counters.zig");
const Hash = std.crypto.hash.Blake3;

pub const Endpoint = struct {
    device: checks.DeviceClaim,
    key: hs.Public,
};

pub const Route = struct {
    declaration: peer.Digest,
    store: peer.StoreId,
    scope: ?peer.Scope = null,
    initiator: Endpoint,
    responder: Endpoint,
    mode: transport.Mode,
    suite: wire.Suite,
    witness_epoch: u64,

    fn contract(self: *const Route) hs.Contract {
        var hash = Hash.init(.{});
        hash.update("Rural draft pipe route v1\x00");
        hash.update(&self.declaration);
        hash.update(&self.store);
        hash.update(&.{ @intFromBool(self.scope != null), if (self.mode == .udp) @as(u8, 1) else 2 });
        if (self.mode == .udp) hash.update("ordered-datagrams-v1\x00");
        if (self.scope) |scope| {
            hash.update(&scope.store_id);
            hash.update(&scope.tenant_id);
            hash.update(&scope.domain_id);
        }
        for ([_]checks.DeviceClaim{ self.initiator.device, self.responder.device }) |claim| {
            hash.update(&claim.node.raw);
            hash.update(&claim.key);
            hash.update(&claim.machine);
        }
        var context: peer.Digest = undefined;
        hash.final(&context);
        return .{ .initiator = self.initiator.key, .responder = self.responder.key, .suite = self.suite, .witness_epoch = self.witness_epoch, .context = context };
    }
};

/// Resolve local authorization state for this release. The receiving
/// host makes its own decision, even if the sender already approved.
pub const Release = struct {
    channel: peer.AuthenticatedChannel,
    subject: declaration.Address,
    flow: declaration.Flow,
    fragment: frames.Fragment,
    receiving: bool,
};

pub const Transmit = struct {
    allocator: std.mem.Allocator,
    context: *anyopaque,
    /// Proof contents must remain stable through authorize. Do not recover
    /// policy roots, sequence numbers or witness time from the peer.
    current: *const fn (*anyopaque, Release) anyerror!?grant.Proof,

    fn check(self: *const Transmit, release: Release) !void {
        const proof = (try self.current(self.context, release)) orelse return error.MissingTransmitGrant;
        try grant.authorize(self.allocator, release.subject, release.flow.shape ++ [_]u8{ 0, 0 }, &proof);
    }
};

/// The application supplies the trusted type of each fragment, including
/// continuations, both before transmission and before admitting received data.
/// Never derive this decision solely from an assertion by the remote peer.
pub const Traffic = struct {
    gate: *declaration.Gate,
    meter: *accounting.Meter,
    transmit: ?*const Transmit = null,
    context: *anyopaque,
    classify: *const fn (*anyopaque, peer.AuthenticatedChannel, transport.Direction, frames.Fragment) anyerror!declaration.Flow,

    fn permit(self: *const Traffic, host: *const Host, role: frames.Role) !declaration.Permit {
        if (self.gate.registry) |registry| {
            if (registry.store != host.journal.store or
                !std.meta.eql(registry.access.scope, host.journal.access.scope) or
                std.meta.eql(registry.access.client, host.journal.access.client) or
                std.meta.eql(registry.access.client, self.meter.access.client)) return error.WrongEnrollment;
        }
        const approval = try self.gate.permit(&host.route, role);
        // A new accounting domain would silently reset an old declaration's
        // budget. Keep both reserved prefixes under the same writer fence,
        // using separate client sequences for counters and reservations.
        if (self.meter.store != host.journal.store or
            !std.meta.eql(self.meter.access.scope, host.journal.access.scope) or
            std.meta.eql(self.meter.access.client, host.journal.access.client) or
            !std.meta.eql(self.meter.local, host.journal.local) or
            !std.meta.eql(self.meter.declaration, host.route.declaration) or
            self.meter.limit != approval.limits.wire_budget) return error.WrongMeter;
        return approval;
    }
};

pub const Host = struct {
    route: Route,
    local: *const hs.Identity,
    journal: counters.Journal,
    context: *anyopaque,
    /// Resolve the signed declaration and both current enrollment pins
    /// independently. Verify allowed scope, direction, class, shape, budget,
    /// keys, mode, suite and witness epoch. Policy updates serialize here.
    approve: *const fn (*anyopaque, *const Route, frames.Role) anyerror!bool,
    traffic: ?*const Traffic = null,

    pub fn declared(route: Route, local: *const hs.Identity, journal: counters.Journal, traffic: *const Traffic) Host {
        return .{ .route = route, .local = local, .journal = journal, .traffic = traffic, .context = traffic.gate, .approve = declaration.Gate.approve };
    }

    /// The serialized owner holds approval across check and use. Charge
    /// actual padded wire bytes, including prefixes, retries, and ACKs.
    fn spend(self: *const Host, bytes: u64) !void {
        if (self.traffic) |t| try t.meter.spend(bytes) else if (!@import("builtin").is_test) return error.DeclarationRequired;
    }

    // Avoid replacing a usable life when this declaration already lacks
    // enough credit to finish a two-flight handshake. No allowance is
    // created here. Each actual admission must still debit the meter.
    fn checkHandshake(self: *const Host) !void {
        if (self.traffic) |t| try t.meter.checkAvailable(wire.hello_len + wire.welcome_len);
    }

    fn remote(self: *const Host, role: frames.Role) [32]u8 {
        return if (role == .initiator) self.route.responder.key.x25519 else self.route.initiator.key.x25519;
    }
    fn check(self: *const Host, role: frames.Role) !void {
        const route = &self.route;
        const expected = if (role == .initiator) &route.initiator else &route.responder;
        if (!std.meta.eql(self.local.public(), expected.key) or !std.meta.eql(self.journal.local, expected.key.x25519)) return error.WrongIdentity;
        if (std.mem.allEqual(u8, &route.store, 0) or std.mem.allEqual(u8, &route.declaration, 0)) return error.InvalidPipe;
        if (route.scope) |scope| if (!std.meta.eql(scope.store_id, route.store)) return error.WrongStore;
        _ = try peer.Name.decode(&route.initiator.device.node.raw);
        _ = try peer.Name.decode(&route.responder.device.node.raw);
        const left = route.initiator.device;
        const right = route.responder.device;
        if (left.node.eql(right.node) or std.meta.eql(left.machine, right.machine) or std.meta.eql(left.key, right.key)) return error.WrongIdentity;
        if (self.traffic) |t| {
            _ = try t.permit(self, role);
        } else {
            if (!@import("builtin").is_test) return error.DeclarationRequired;
            if (!try self.approve(self.context, route, role)) return error.PipeDenied;
        }
    }
    fn current(self: *const Host, role: frames.Role, ticket: counters.Ticket) !void {
        try self.check(role);
        if (!try self.journal.current(self.remote(role), role == .responder, ticket)) return error.SupersededPipe;
    }

    pub fn begin(self: *const Host, io: std.Io) !Dial {
        try self.check(.initiator);
        try self.checkHandshake();
        const ticket = try self.journal.begin(self.remote(.initiator));
        var pending = try hs.begin(io, &self.route.contract(), self.local, ticket.index, ticket.counter);
        defer pending.deinit();
        try self.current(.initiator, ticket);
        try self.spend(wire.hello_len);
        return .{ .host = self.*, .ticket = ticket, .pending = pending };
    }

    /// Only for a supervisor's already bounded, ordered byte stream. A
    /// network listener must use acceptFrom with socket metadata.
    pub fn accept(self: *const Host, io: std.Io, bytes: []const u8, queued_bytes: u64) !Accepted {
        if (self.route.mode != .tcp) return error.WrongTransport;
        if (queued_bytes > 1 << 20) return error.Overloaded;
        try self.check(.responder);
        const pair = self.route.contract();
        var request = try hs.authenticate(&pair, self.local, bytes, queued_bytes);
        defer request.deinit();
        return self.install(io, &pair, &request);
    }

    /// The source must come from the connected socket or recvfrom metadata.
    /// Only the two successful variants produce a response on the wire.
    pub fn acceptFrom(self: *const Host, io: std.Io, ingress: *IngressBudget, src: Source, bytes: []const u8, queued_bytes: u64) !Response {
        try ingress.consume(src);
        try self.check(.responder);
        const pair = self.route.contract();
        var admission = try hs.admit(io, &pair, self.local, src, bytes, queued_bytes);
        switch (admission) {
            .challenge => |reply| {
                // A public MAC1 cannot spend an enrolled peer's durable
                // allowance. Each ingress slot permits at most one cookie.
                try self.checkHandshake();
                return .{ .challenge = reply };
            },
            .authenticated => |*request| {
                defer request.deinit();
                return .{ .accepted = try self.install(io, &pair, request) };
            },
        }
    }

    fn install(self: *const Host, io: std.Io, pair: *const hs.Contract, request: *hs.Authenticated) !Accepted {
        try self.checkHandshake();
        const ticket = try self.journal.accept(self.remote(.responder), request.counter);
        var answer = try request.welcome(io, pair, ticket.index);
        defer answer.keys.deinit();
        var link = try Link.init(self, .responder, ticket, &answer.keys);
        errdefer link.deinit();
        try self.spend(wire.hello_len + wire.welcome_len);
        return .{ .bytes = answer.bytes, .link = link };
    }
};

pub const Dial = struct {
    host: Host,
    ticket: counters.Ticket,
    pending: hs.Pending,

    pub fn deinit(self: *Dial) void {
        self.pending.deinit();
    }
    pub fn retryCookie(self: *Dial, bytes: []const u8) ![]const u8 {
        if (self.pending.index == 0) return error.Closed;
        try self.host.current(.initiator, self.ticket);
        const route = &self.host.route;
        const retried = try cookies.retry(route.responder.key.x25519, route.witness_epoch, &self.pending.bytes, bytes);
        try self.host.spend(wire.cookie_len + wire.hello_len);
        self.pending.bytes = retried;
        return &self.pending.bytes;
    }
    pub fn finish(self: *Dial, bytes: []const u8) !Link {
        defer self.deinit();
        try self.host.current(.initiator, self.ticket);
        var keys = try self.pending.receive(&self.host.route.contract(), self.host.local, bytes);
        defer keys.deinit();
        var link = try Link.init(&self.host, .initiator, self.ticket, &keys);
        errdefer link.deinit();
        try self.host.spend(wire.welcome_len);
        return link;
    }
};
pub const Accepted = struct { bytes: [wire.welcome_len]u8, link: Link };
pub const Response = union(enum) { challenge: [wire.cookie_len]u8, accepted: Accepted };

fn life(binding: peer.Digest, role: frames.Role) peer.Life {
    var hash = Hash.init(.{});
    hash.update("Rural draft pipe life v1\x00");
    hash.update(&binding);
    hash.update(if (role == .initiator) "initiator" else "responder");
    var id: peer.Life = undefined;
    hash.final(&id);
    return id;
}

pub const Link = struct {
    host: Host,
    role: frames.Role,
    ticket: counters.Ticket,
    channel: peer.AuthenticatedChannel,
    sender: transport.Sender,
    receiver: transport.Receiver,
    next_received: u64 = 0,
    session: ?*peer.Session = null,
    handle: ?peer.Handle = null,
    expired: bool = false,
    datagrams: ?*DatagramState = null,

    fn init(host: *const Host, role: frames.Role, ticket: counters.Ticket, keys: *const hs.Result) !Link {
        try host.current(role, ticket);
        const outgoing = role == .initiator;
        const mode = host.route.mode;
        const suite: transport.Suite = switch (host.route.suite) {
            .chacha20_poly1305 => .chacha,
            .aes_256_gcm => .aes,
        };
        const i: peer.Endpoint = .{ .device = host.route.initiator.device, .life = life(keys.binding, .initiator) };
        const r: peer.Endpoint = .{ .device = host.route.responder.device, .life = life(keys.binding, .responder) };
        if (ticket.index != if (outgoing) keys.initiator_index else keys.responder_index) return error.InvalidPipe;
        return .{
            .host = host.*,
            .role = role,
            .ticket = ticket,
            .channel = .{
                .incarnation = ticket.index,
                .binding = keys.binding,
                .store = host.route.store,
                .scope = host.route.scope,
                .local = if (outgoing) i else r,
                .remote = if (outgoing) r else i,
                .outer_payload = if (mode == .udp) reliable.max_fragment else frames.max_outer_payload,
            },
            .sender = try transport.Sender.init(mode, suite, if (outgoing) .initiator_to_responder else .responder_to_initiator, if (outgoing) keys.responder_index else keys.initiator_index, if (outgoing) keys.i2r else keys.r2i),
            .receiver = try transport.Receiver.init(mode, suite, if (outgoing) .responder_to_initiator else .initiator_to_responder, ticket.index, if (outgoing) keys.r2i else keys.i2r),
        };
    }

    fn expire(self: *Link) void {
        self.expired = true;
        if (self.datagrams) |state| state.detach(self);
        self.datagrams = null;
        self.sender.deinit();
        self.receiver.deinit();
    }
    pub fn deinit(self: *Link) void {
        self.expire();
        if (self.session) |session| session.close(self.handle.?) catch {};
        self.session = null;
        self.handle = null;
    }
    fn live(ctx: *anyopaque, channel: peer.AuthenticatedChannel) !void {
        const self: *Link = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(self.channel, channel)) return error.WrongLife;
        if (self.expired) return error.Closed;
        errdefer self.expire();
        try self.host.current(self.role, self.ticket);
    }
    pub fn bind(self: *Link, session: *peer.Session, authority: peer.Authority) !peer.Handle {
        if (self.session != null or authority.live != null) return error.AlreadyBound;
        var guarded = authority;
        guarded.live = .{ .context = self, .check = live };
        const handle = try session.bind(self.channel, guarded);
        self.session = session;
        self.handle = handle;
        return handle;
    }

    /// Keep the window alive until deinit. One window cannot represent
    /// multiple links and attachment cannot reset an established life.
    pub fn attachDatagrams(self: *Link, state: *DatagramState) !void {
        if (self.expired) return error.Closed;
        if (self.host.route.mode != .udp) return error.WrongTransport;
        if (self.datagrams != null) return error.AlreadyBound;
        try state.attach(self);
        self.datagrams = state;
    }

    fn window(self: *Link) !*DatagramState {
        if (self.expired) return error.Closed;
        const state = self.datagrams orelse return error.Unbound;
        if (state.owner != @as(*anyopaque, @ptrCast(self))) return error.WrongLife;
        if (self.session == null) return error.Unbound;
        return state;
    }

    fn guardCarrier(self: *Link) !void {
        const s = self.session orelse return error.Unbound;
        errdefer self.expire();
        try s.checkCarrier(self.handle.?);
    }

    pub fn queue(self: *Link, payload: []const u8) !void {
        const state = try self.window();
        const admission = try self.authorize(payload, true);
        state.queueAdmitted(payload, admission) catch |err| {
            if (err == error.RekeyRequired) self.expire();
            return err;
        };
    }

    /// Send returned bytes once. On socket loss, poll again at nextWake.
    pub fn poll(self: *Link, now_ms: u64, out: []u8) !?[]const u8 {
        const state = try self.window();
        const due = state.nextWake() orelse return null;
        if (due > now_ms) return null;
        try self.guardCarrier();
        if (state.pending(now_ms)) |pending| {
            errdefer self.expire();
            const data = pending.bytes;
            const fragment = try frames.decode(data, std.mem.readInt(u16, data[0..2], .little), .{ .outer_payload = self.channel.outer_payload });
            _ = try self.classify(fragment, true, pending.admission);
        }
        const packet = state.emit(&self.sender, now_ms, out) catch |err| {
            if (err == error.RekeyRequired) self.expire();
            return err;
        };
        const bytes = packet orelse return null;
        try self.debitOutput(out[0..bytes.len]);
        return bytes;
    }

    /// Incoming packets do not authorize any application work. Invalid
    /// outer data produces no response and cannot invalidate a live link.
    pub fn ingest(self: *Link, bytes: []const u8) !void {
        const state = try self.window();
        var scratch: [frames.max_udp_payload]u8 = undefined;
        defer std.crypto.secureZero(u8, &scratch);
        const inner = try self.receiver.open(bytes, &scratch);
        errdefer self.expire();
        try self.guardCarrier();
        try self.host.spend(bytes.len);
        try state.accept(inner);
    }

    /// Deliver only a contiguous, currently authorized inner fragment.
    /// A small caller buffer leaves the fragment queued for the next turn.
    pub fn take(self: *Link, out: []u8) !?[]const u8 {
        const state = try self.window();
        const payload = state.peek() orelse return null;
        if (out.len < payload.len) return error.OutputTooSmall;
        errdefer self.expire();
        _ = try self.authorize(payload, false);
        @memcpy(out[0..payload.len], payload);
        state.consume();
        return out[0..payload.len];
    }

    fn classify(self: *Link, fragment: frames.Fragment, sending: bool, queued: ?reliable.Admission) !reliable.Admission {
        const traffic = self.host.traffic orelse return .ordinary;
        const permit = try traffic.permit(&self.host, self.role);
        const direction: transport.Direction = if ((self.role == .initiator) == sending) .initiator_to_responder else .responder_to_initiator;
        const flow = try traffic.classify(traffic.context, self.channel, direction, fragment);
        if (flow.direction != direction) return error.DirectionDenied;
        // A one-way application stream still needs two complete greetings
        // and matching policy anchors. The reverse side cannot send arbitrary
        // control payloads, updates or application fragments this way.
        const setup = if (queued) |original| switch (original) {
            .ordinary => false,
            .bootstrap => if (bootstrap.allowedRetry(self.session.?, direction, self.role, fragment)) true else return error.BootstrapChanged,
        } else bootstrap.allowed(self.session.?, direction, self.role, fragment);
        if (setup) {
            try permit.checkType(flow);
            return .bootstrap;
        }
        try permit.authorize(flow);
        const authority = traffic.transmit orelse return error.MissingTransmitGrant;
        try authority.check(.{
            .channel = self.channel,
            .subject = if (direction == .initiator_to_responder) permit.identities.initiator else permit.identities.responder,
            .flow = flow,
            .fragment = fragment,
            .receiving = !sending,
        });
        return .ordinary;
    }

    fn debitOutput(self: *Link, bytes: []u8) !void {
        errdefer {
            std.crypto.secureZero(u8, bytes);
            self.expire();
        }
        try self.host.spend(bytes.len);
    }

    fn authorize(self: *Link, payload: []const u8, sending: bool) !reliable.Admission {
        if (self.expired) return error.Closed;
        const s = self.session orelse return error.Unbound;
        const limits: frames.Limits = if (s.agreement) |v| v.frameLimits() else .{ .outer_payload = self.channel.outer_payload };
        const version = if (s.agreement) |v| v.protocol else @as(u16, 1);
        const fragment = try frames.decode(payload, version, limits);
        try s.authorizeKind(self.handle.?, @intFromEnum(fragment.header.kind));
        return self.classify(fragment, sending, null);
    }
    pub fn seal(self: *Link, payload: []const u8, output: []u8) ![]const u8 {
        if (self.host.route.mode != .tcp) return error.WrongTransport;
        _ = try self.authorize(payload, true);
        const packet = self.sender.seal(payload, output) catch |err| {
            if (err == error.RekeyRequired) self.expire();
            return err;
        };
        try self.debitOutput(output[0..packet.len]);
        return packet;
    }
    /// Consumes one complete ordered outer frame. Publish plaintext only
    /// after checking the current declaration, journal ticket and policy.
    /// No unreliable datagram is reordered into an application prefix.
    pub fn open(self: *Link, bytes: []const u8, out: []u8) ![]const u8 {
        if (self.host.route.mode != .tcp) return error.WrongTransport;
        if (self.expired) return error.Closed;
        if (self.session == null) return error.Unbound;
        var scratch: [frames.max_outer_payload]u8 = undefined;
        defer std.crypto.secureZero(u8, &scratch);
        // A pre-authentication limit error belongs to this input only.
        // Let the sender initiate rekey. An unchecked header cannot close us.
        const payload = try self.receiver.open(bytes, &scratch);
        errdefer self.expire();
        const sequence = std.mem.readInt(u64, bytes[12..20], .little);
        if (sequence != self.next_received) return error.SequenceGap;
        _ = try self.authorize(payload, false);
        try self.host.spend(bytes.len);
        if (out.len < payload.len) return error.OutputTooSmall;
        self.next_received += 1;
        @memcpy(out[0..payload.len], payload);
        return out[0..payload.len];
    }
};
