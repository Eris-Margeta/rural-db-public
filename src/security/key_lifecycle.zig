//! Pure volatile metadata decisions. Trusted owner serializes access; no key bytes,
//! crypto, authentication, application effects or durable recovery live here.
//! Never copy an active owner/reset counters or resume these keys after a crash.
const std = @import("std");
const envelope = @import("envelope.zig");
pub const Mode = enum { active, closing, closed, revoked, fenced_unknown };
pub const Completion = enum { authenticated_accepted, definite_no_effect, unknown_effect };
pub const Ticket = struct { revision: u64, nonce: u64, sequence: u64 };
pub const State = struct {
    identity: envelope.Identity,
    direction: envelope.Direction,
    revision: u64 = 1,
    mode: Mode = .active,
    send_next: u64 = 0,
    receive_next: u64 = 0,
    send_exhausted: bool = false,
    receive_exhausted: bool = false,
    ticket_next: u64 = 1,
    pending: ?Ticket = null,

    pub fn init(identity: envelope.Identity, direction: envelope.Direction) !State {
        var bytes: [envelope.header_bytes]u8 = undefined;
        _ = try envelope.encodeInto(&bytes, .{ .identity = identity, .direction = direction, .sequence = 0 }, "");
        return .{ .identity = identity, .direction = direction };
    }

    fn active(self: *const State) !void {
        if (self.mode != .active) return error.OwnerInactive;
    }
    pub fn reserveSend(self: *State) !u64 {
        try self.active();
        if (self.send_exhausted or self.send_next == std.math.maxInt(u64)) {
            self.send_exhausted = true;
            return error.SequenceExhausted;
        }
        const sequence = self.send_next;
        self.send_next += 1;
        return sequence;
    }
    pub fn reserveReceive(self: *State, header: envelope.Header) !Ticket {
        try self.active();
        try envelope.bind(header, self.identity, self.direction);
        if (self.receive_exhausted or self.receive_next == std.math.maxInt(u64)) {
            self.receive_exhausted = true;
            return error.SequenceExhausted;
        }
        if (header.sequence < self.receive_next) return error.Replay;
        if (header.sequence > self.receive_next) return error.OutOfOrder;
        if (self.pending != null) return error.ReceiveBusy;
        if (self.ticket_next == std.math.maxInt(u64)) return error.TicketExhausted;
        const ticket: Ticket = .{ .revision = self.revision, .nonce = self.ticket_next, .sequence = header.sequence };
        self.ticket_next += 1;
        self.pending = ticket;
        return ticket;
    }
    pub fn finishReceive(self: *State, ticket: Ticket, result: Completion) !void {
        const pending = self.pending orelse return error.StaleTicket;
        if (pending.revision != ticket.revision or pending.nonce != ticket.nonce or pending.sequence != ticket.sequence) return error.StaleTicket;
        self.pending = null;
        switch (result) {
            .unknown_effect => self.mode = .fenced_unknown,
            .definite_no_effect => {},
            .authenticated_accepted => {
                // The caller must authenticate and recheck current authority before effects.
                // Revocation during a pending operation cannot grant a new acceptance.
                if (self.mode != .active and self.mode != .closing) {
                    self.mode = .fenced_unknown;
                    return error.OwnerInactive;
                }
                self.receive_next += 1;
            },
        }
    }
    pub fn revoke(self: *State) void {
        if (self.mode == .active or self.mode == .closing) self.mode = .revoked;
    }
    pub fn beginClose(self: *State) void {
        if (self.mode == .active) self.mode = .closing;
    }
    /// Caller closes/wipes its separately owned cryptographic session after this drains.
    pub fn finishClose(self: *State) !void {
        self.beginClose();
        if (self.pending != null) return error.ReceiveBusy;
        // Draining also permits key disposal for revoked and fenced owners.
        if (self.mode == .closing) self.mode = .closed;
    }
    /// fresh is a trusted mint, not a wire request. Caller must supply newly generated
    /// material never used by any prior owner; this bounded metadata cannot prove that.
    pub fn rotate(self: *State, expected_revision: u64, fresh: envelope.Identity) !void {
        try self.active();
        if (expected_revision != self.revision) return error.WrongRevision;
        if (self.pending != null) return error.ReceiveBusy;
        if (self.revision == std.math.maxInt(u64)) return error.RevisionExhausted;
        if (envelope.sameIdentity(self.identity, fresh) or std.mem.eql(u8, &self.identity.key_id, &fresh.key_id)) return error.ReusedKey;
        // Reuse canonical identity validation without allocation or accepting payload.
        var bytes: [envelope.header_bytes]u8 = undefined;
        _ = try envelope.encodeInto(&bytes, .{ .identity = fresh, .direction = self.direction, .sequence = 0 }, "");
        self.identity = fresh;
        self.revision += 1;
        self.send_next = 0;
        self.receive_next = 0;
        self.send_exhausted = false;
        self.receive_exhausted = false;
        // ticket_next never resets: canceled/reused sequences cannot resurrect tickets.
    }
};
