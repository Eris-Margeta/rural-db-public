//! Stamp-only policy exchange on one negotiated, authenticated pipe.
//! The serialized owner passes an already verified inner Policy body from
//! this exact link. The claim is a prerequisite to independent confirmation.
const std = @import("std");
const peer = @import("peer_session.zig");
const codec = @import("peer_policy.zig");

pub const Confirmation = struct {
    session: *peer.Session,
    handle: peer.Handle,
    channel: peer.AuthenticatedChannel,
    protocol: u16,
    stamp: peer.PolicyStamp,
    accepted: bool = false,

    pub fn init(session: *peer.Session, handle: peer.Handle) !Confirmation {
        if (session.phase != .negotiated) return error.WrongPhase;
        try session.checkCarrier(handle);
        const agreement = session.agreement orelse return error.WrongPhase;
        const self: Confirmation = .{
            .session = session,
            .handle = handle,
            .channel = session.channel orelse return error.WrongLife,
            .protocol = agreement.protocol,
            .stamp = session.policy orelse return error.PolicyRequired,
        };
        if (try self.stampOnly().encodedLen() > agreement.frameLimits().control_body) return error.PolicyTooLarge;
        return self;
    }

    fn check(self: *const Confirmation) !void {
        const session = self.session;
        if (session.phase != .negotiated) return error.WrongPhase;
        const channel = session.channel orelse return error.WrongLife;
        if (!std.meta.eql(channel, self.channel)) return error.WrongLife;
        const agreement = session.agreement orelse return error.WrongPhase;
        if (agreement.protocol != self.protocol) return error.WrongVersion;
        const stamp = session.policy orelse return error.PolicyRequired;
        if (!std.meta.eql(stamp, self.stamp)) return error.PolicyChanged;
        try session.checkCarrier(self.handle);
    }

    fn stampOnly(self: *const Confirmation) codec.Policy {
        const table = self.stamp.table;
        return .{ .from = table.version, .through = table.version, .records = &.{}, .digest = table.digest };
    }

    /// Encode the negotiated table anchor for the current authenticated link.
    pub fn encode(self: *const Confirmation, out: []u8) ![]const u8 {
        try self.check();
        return self.stampOnly().encode(out);
    }

    /// Consume a single matching stamp claim from the bound peer.
    pub fn accept(self: *Confirmation, body: []const u8) !void {
        if (self.accepted) return error.ConfirmationReplayed;
        try self.check();
        if (body.len > self.session.agreement.?.frameLimits().control_body) return error.PolicyTooLarge;
        var scratch: codec.Scratch = undefined;
        const offered = try codec.Policy.decode(body, &scratch);
        const expected = self.stamp.table;
        if (offered.records.len != 0 or offered.from != expected.version or offered.through != expected.version or
            !std.meta.eql(offered.digest, expected.digest)) return error.PolicyTargetMismatch;
        self.accepted = true;
    }

    /// The peer claim is only a prerequisite. Session.synchronize asks the
    /// trusted host for an independent observation of the exact bound peer.
    pub fn synchronize(self: *const Confirmation) !void {
        if (!self.accepted) return error.ConfirmationRequired;
        try self.check();
        try self.session.synchronize(self.handle);
    }
};
