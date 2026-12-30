//! Binds authenticated carrier payloads to one ready RU-08 session. The host
//! serializes this owner with policy installation and consumes leases before
//! closing it. Staging and reassembly carry no durable publication authority.
const std = @import("std");
const frames = @import("peer_frames.zig");
const peer = @import("peer_session.zig");

pub const Origin = enum { local, remote };
pub const Message = struct {
    frame: frames.Message,
    request: ?peer.Request,
    origin: ?Origin,
};

pub const Ingest = union(enum) {
    /// True when a complete message can be considered for handoff.
    fragment: bool,
    credit: bool,
    cancel: frames.Cancel,
};

const Request = struct {
    binding: peer.Request,
    origin: Origin,
    ready_to_finish: bool = false,
};

const Stream = struct {
    received: frames.CreditLedger,
    sent: frames.CreditLedger,
};

pub const Usage = struct {
    receive: frames.CreditLedger,
    send: frames.CreditLedger,
};

pub const Inbox = struct {
    session: *peer.Session,
    handle: peer.Handle,
    receiver: frames.Receiver,
    requests: [frames.max_requests]?Request = @splat(null),
    streams: [frames.max_requests]?Stream = @splat(null),
    initial_credit: frames.Cost,
    handed: ?Message = null,
    closed: bool = false,
    observed_wire: u64 = 0,

    /// role comes from the authenticated carrier. Session and this Inbox
    /// stay at stable addresses while they have handles and borrowed bytes.
    pub fn init(a: std.mem.Allocator, session: *peer.Session, handle: peer.Handle, role: frames.Role) !Inbox {
        try session.authorizeKind(handle, @intFromEnum(frames.Kind.credit));
        if (session.phase != .ready) return error.PolicyRequired;
        const agreement = session.agreement.?;
        const life = session.channel.?.remote.life;
        return .{
            .session = session,
            .handle = handle,
            .receiver = try frames.Receiver.init(a, life, agreement.protocol, role, agreement.frameLimits()),
            .initial_credit = .{ .wire = agreement.credit.wire, .decoded = agreement.credit.decoded, .visits = agreement.credit.visits },
        };
    }

    /// Abort unfinished staging, release all credits local to this binding
    /// and return ownership to the host. A replacement Session is untouched.
    pub fn disconnect(self: *Inbox) void {
        if (self.closed) return;
        self.closed = true;
        self.receiver.deinit();
        self.handed = null;
        self.requests = @splat(null);
        self.session.close(self.handle) catch {};
    }

    fn gate(self: *Inbox, kind: frames.Kind) !void {
        if (self.closed) return error.InboxClosed;
        // Rejections and Close are allowed by Session even when policy is
        // stale. The application inbox must revalidate before exposing them.
        const check = switch (kind) {
            .failure, .close => frames.Kind.credit,
            else => kind,
        };
        errdefer self.disconnect();
        try self.session.authorizeKind(self.handle, @intFromEnum(check));
        if (self.session.phase != .ready) return error.PolicyRequired;
    }

    fn findStream(self: *Inbox, id: u64) !*Stream {
        for (&self.streams) |*slot| {
            if (slot.*) |*stream| if (stream.received.stream_id == id) return stream;
        }
        return error.UnknownStream;
    }

    /// Partition the symmetric initial negotiated ceiling among known stream
    /// IDs. Later Credit messages extend the corresponding direction only.
    pub fn registerStream(self: *Inbox, id: u64, initial: frames.Cost) !void {
        try self.gate(.credit);
        var free: ?*?Stream = null;
        for (&self.streams) |*slot| {
            if (slot.*) |stream| {
                if (stream.received.stream_id == id) return error.StreamAlreadyRegistered;
            } else if (free == null) {
                free = slot;
            }
        }
        const target = free orelse return error.StreamCapacity;
        if (initial.wire > self.initial_credit.wire or initial.decoded > self.initial_credit.decoded or
            initial.visits > self.initial_credit.visits) return error.InitialCreditExceeded;
        self.initial_credit.wire -= initial.wire;
        self.initial_credit.decoded -= initial.decoded;
        self.initial_credit.visits -= initial.visits;
        const ledger: frames.CreditLedger = .{ .life = self.receiver.life, .stream_id = id, .ceiling = initial };
        target.* = .{ .received = ledger, .sent = ledger };
    }

    /// The local host issues this ceiling. Incoming Credit never invokes it.
    pub fn grantReceive(self: *Inbox, credit: frames.Credit) !bool {
        try self.gate(.credit);
        const stream = try self.findStream(credit.stream_id);
        return stream.received.update(self.receiver.life, credit);
    }

    /// Charge outgoing bulk work to the peer's grant, before performing it.
    pub fn chargeSend(self: *Inbox, stream_id: u64, cost: frames.Cost) !void {
        try self.gate(.credit);
        const stream = try self.findStream(stream_id);
        try stream.sent.charge(cost);
    }

    pub fn usage(self: *Inbox, stream_id: u64) !Usage {
        const stream = try self.findStream(stream_id);
        return .{ .receive = stream.received, .send = stream.sent };
    }

    fn localId(self: *const Inbox, id: u64) bool {
        return (id & 1 == 1) == (self.receiver.role == .initiator);
    }

    fn findRequest(self: *Inbox, id: u64) ?*?Request {
        for (&self.requests) |*slot| {
            if (slot.*) |request| if (request.binding.id == id) return slot;
        }
        return null;
    }

    fn track(self: *Inbox, kind: frames.Kind, id: u64, origin: Origin) !*?Request {
        for (&self.requests) |*slot| {
            if (slot.* == null) {
                const binding = try self.session.startRequest(self.handle, @intFromEnum(kind), id);
                slot.* = .{ .binding = binding, .origin = origin };
                return slot;
            }
        }
        return error.RequestCapacity;
    }

    fn forget(self: *Inbox, slot: *?Request) void {
        self.session.cancel(slot.*.?.binding) catch {};
        slot.* = null;
    }

    /// Have is a hint. Fetch, Want and Fence open a reply lane for Records,
    /// Part and Ack respectively. A matching Error may end any reply lane.
    /// Staging ownership transfers only after successful registration.
    pub fn startLocal(
        self: *Inbox,
        kind: frames.Kind,
        id: u64,
        stream_id: u64,
        budget: frames.Cost,
        staging: ?frames.Staging,
    ) !peer.Request {
        try self.gate(kind);
        if (id == 0 or !self.localId(id)) return error.InvalidRequestId;
        const reply: frames.Kind = switch (kind) {
            .fetch => .records,
            .want => .part,
            .fence => .ack,
            else => return error.NoReplyLane,
        };
        if (reply.class() == .data) _ = try self.findStream(stream_id);
        const slot = try self.track(kind, id, .local);
        errdefer self.forget(slot);
        _ = try self.receiver.expectReply(id, stream_id, reply, budget, staging);
        return slot.*.?.binding;
    }

    /// An explicitly negotiated, read-only completion Want expects only
    /// a control Ack. A data Want still accepts only its Part or an Error.
    pub fn startConfirmation(self: *Inbox, id: u64, stream_id: u64, budget: frames.Cost) !peer.Request {
        try self.gate(.want);
        const agreement = self.session.agreement orelse return error.PolicyRequired;
        if (!agreement.confirm_objects or agreement.objects & peer.rlo1 == 0) return error.FeatureUnsupported;
        if (id == 0 or !self.localId(id)) return error.InvalidRequestId;
        _ = try self.findStream(stream_id);
        const slot = try self.track(.want, id, .local);
        errdefer self.forget(slot);
        _ = try self.receiver.expectReply(id, stream_id, .ack, budget, null);
        return slot.*.?.binding;
    }

    fn acceptOriginal(self: *Inbox, header: frames.Header) !void {
        if (header.request_id == 0 or self.localId(header.request_id)) return;
        // Only these numbered control kinds introduce remote requests.
        // Bulk replies pass to Receiver so wire is charged before it rejects
        // a body whose request direction does not match.
        if (header.kind.class() == .data) return;
        switch (header.kind) {
            .have, .fetch, .want, .fence => {},
            else => return error.UnexpectedReply,
        }
        if (self.findRequest(header.request_id) != null) return;
        if (header.offset != 0) return error.FragmentOrder;
        _ = try self.track(header.kind, header.request_id, .remote);
    }

    /// Take one authenticated outer payload and the measured carrier bytes.
    /// A protocol error or a live-policy failure tears down this Inbox.
    pub fn receive(self: *Inbox, life: frames.Life, bytes: []const u8, wire_bytes: u64) !Ingest {
        if (self.closed) return error.InboxClosed;
        if (!std.mem.eql(u8, &self.receiver.life, &life)) return error.StaleLife;
        errdefer self.disconnect();
        if (wire_bytes < bytes.len) return error.InvalidWireCount;
        self.observed_wire = std.math.add(u64, self.observed_wire, wire_bytes) catch return error.CreditOverflow;
        const fragment = try frames.decode(bytes, self.receiver.version, self.receiver.limits);
        const header = fragment.header;
        try self.gate(header.kind);
        try self.acceptOriginal(header);
        if (header.request_id != 0) {
            if (self.findRequest(header.request_id)) |slot| try self.session.checkRequest(slot.*.?.binding);
        }
        const ledger = if (header.kind.class() == .data)
            &(try self.findStream(header.stream_id)).received
        else
            null;
        const receipt = try self.receiver.accept(life, bytes, wire_bytes, ledger);
        if (receipt.complete and (header.kind == .credit or header.kind == .cancel))
            return self.applyControl(header.kind, receipt.ticket);
        return .{ .fragment = receipt.complete };
    }

    fn applyControl(self: *Inbox, kind: frames.Kind, ticket: frames.Ticket) !Ingest {
        try self.gate(kind);
        const control = self.receiver.take() orelse return error.MissingControl;
        if (!std.meta.eql(control.ticket, ticket) or control.kind != kind) return error.MissingControl;
        const body = control.body orelse return error.MissingControl;
        const result: Ingest = switch (kind) {
            .credit => block: {
                const credit = try frames.Credit.decode(body);
                const stream = try self.findStream(credit.stream_id);
                break :block .{ .credit = try stream.sent.update(self.receiver.life, credit) };
            },
            .cancel => block: {
                const command = try frames.Cancel.decode(body);
                try self.cancelRequest(command);
                break :block .{ .cancel = command };
            },
            else => unreachable,
        };
        try self.receiver.release(ticket, true);
        return result;
    }

    fn cancelRequest(self: *Inbox, command: frames.Cancel) !void {
        const slot = self.findRequest(command.request_id) orelse return error.RequestInactive;
        self.receiver.cancel(self.receiver.life, command) catch |err| switch (err) {
            // The input lease may have been released while the host prepares
            // a response. The session request can still be canceled.
            error.StaleRequest => {},
            else => return err,
        };
        self.forget(slot);
    }

    /// Locally cancel an outstanding request. The boundary is for the host's
    /// durable reconciliation and never changes credit or a frontier here.
    pub fn cancel(self: *Inbox, command: frames.Cancel) !void {
        try self.gate(.cancel);
        try self.cancelRequest(command);
    }

    /// Return one authorized input lease. Its bytes and any associated staged
    /// data are valid only until release, cancellation or disconnect.
    pub fn take(self: *Inbox) !?Message {
        if (self.closed) return error.InboxClosed;
        if (self.handed != null) return error.LeaseOutstanding;
        errdefer self.disconnect();
        const frame = self.receiver.take() orelse {
            try self.gate(.credit);
            return null;
        };
        try self.gate(frame.kind);
        const request: ?Request = if (frame.request_id != 0)
            (self.findRequest(frame.request_id) orelse return error.RequestInactive).*.?
        else
            null;
        if (request) |entry| try self.session.checkRequest(entry.binding);
        const message: Message = .{
            .frame = frame,
            .request = if (request) |entry| entry.binding else null,
            .origin = if (request) |entry| entry.origin else null,
        };
        self.handed = message;
        return message;
    }

    fn handoff(self: *Inbox, ticket: frames.Ticket) !Message {
        if (self.closed) return error.InboxClosed;
        const message = self.handed orelse return error.StaleTicket;
        if (!std.meta.eql(ticket, message.frame.ticket)) return error.StaleTicket;
        return message;
    }

    /// Charge decoding expansion and visits before application work. Staging
    /// callbacks receive only opaque fragments; decoding belongs after handoff.
    pub fn chargeWork(self: *Inbox, ticket: frames.Ticket, decoded: u64, visits: u64) !void {
        const message = try self.handoff(ticket);
        if (try self.receiver.canceled(ticket)) return error.RequestInactive;
        if (message.frame.kind.class() != .data) return error.WrongClass;
        try self.gate(message.frame.kind);
        if (message.request) |request| {
            self.session.checkRequest(request) catch |err| {
                self.disconnect();
                return err;
            };
        }
        const stream = try self.findStream(message.frame.stream_id);
        try self.receiver.chargeWork(ticket, &stream.received, decoded, visits);
    }

    /// Release a verified or rejected application handoff. A remote request
    /// remains live until the host finishes responding. This method never
    /// publishes work or generates an acknowledgement.
    pub fn release(self: *Inbox, ticket: frames.Ticket, accepted: bool) !void {
        const message = try self.handoff(ticket);
        if (try self.receiver.canceled(ticket)) {
            try self.receiver.release(ticket, false);
            self.handed = null;
            if (accepted) return error.RequestInactive;
            return;
        }
        if (accepted) {
            try self.gate(message.frame.kind);
            if (message.request) |request| {
                self.session.checkRequest(request) catch |err| {
                    self.disconnect();
                    return err;
                };
            }
        }
        try self.receiver.release(ticket, accepted);
        self.handed = null;
        if (message.request) |request| {
            const slot = self.findRequest(request.id) orelse return error.RequestInactive;
            if (accepted and slot.*.?.origin == .remote) {
                slot.*.?.ready_to_finish = true;
            } else {
                self.forget(slot);
            }
        }
    }

    pub fn finishRemote(self: *Inbox, request: peer.Request) !void {
        try self.gate(.credit);
        const slot = self.findRequest(request.id) orelse return error.RequestInactive;
        const bound = slot.*.?;
        if (!std.meta.eql(bound.binding, request) or bound.origin != .remote or !bound.ready_to_finish)
            return error.RequestInactive;
        self.session.finish(request) catch |err| {
            self.disconnect();
            return err;
        };
        slot.* = null;
    }
};
