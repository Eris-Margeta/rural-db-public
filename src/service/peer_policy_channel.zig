//! A single membership update over a policy-only RU-08 life. This lane
//! cannot carry application data. Both Hellos name an independently known
//! target policy. The directory being repaired can still hold an older table.
//! The host owns the store's exclusive writer and serializes policy changes.
const std = @import("std");
const session = @import("peer_session.zig");
const frames = @import("peer_frames.zig");
const codec = @import("peer_policy.zig");
const replica = @import("../storage/replica_store.zig");
const check = @import("../storage/replica_check.zig");
const Io = std.Io;

pub const Action = enum { publish, install };
pub const Permission = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, session.AuthenticatedChannel, check.AdmissionTrust, Action) bool,
};

const Lane = struct {
    peer: *session.Session,
    handle: session.Handle,
    direction: enum { sending, receiving },
    permission: Permission,

    fn current(self: Lane) !check.AdmissionTrust {
        const trust = try self.peer.updateTarget(self.handle);
        if (!self.permission.allow(self.permission.context, self.peer.channel.?, trust, if (self.direction == .sending) .publish else .install)) return error.AccessDenied;
        return trust;
    }

    fn stop(self: Lane) void {
        self.peer.close(self.handle) catch {};
    }
};

/// The body borrows trusted immutable host storage until the last frame.
/// Send failure discards this lane. Never infer installation from sending.
pub const Sender = struct {
    lane: Lane,
    body: []const u8,
    offset: u32 = 0,

    pub fn init(peer: *session.Session, handle: session.Handle, permission: Permission, proposal: codec.Policy, out: []u8) !Sender {
        const lane: Lane = .{ .peer = peer, .handle = handle, .direction = .sending, .permission = permission };
        const target = try lane.current();
        errdefer lane.stop();
        if (proposal.through != target.current.version or !std.meta.eql(proposal.digest, target.current.digest))
            return error.PolicyTargetMismatch;
        if (try proposal.encodedLen() > peer.agreement.?.frameLimits().control_body) return error.PolicyTooLarge;
        return .{ .lane = lane, .body = try proposal.encode(out) };
    }

    pub fn close(self: *Sender) void {
        self.lane.stop();
    }

    pub fn next(self: *Sender, out: []u8) !?[]const u8 {
        if (self.offset == self.body.len) return null;
        errdefer self.close();
        _ = try self.lane.current();
        const agreement = self.lane.peer.agreement.?;
        const limits = agreement.frameLimits();
        const cap = @min(out.len, limits.outer_payload);
        if (cap <= frames.header_size) return error.NoSpaceLeft;
        const n: u32 = @intCast(@min(self.body.len - self.offset, cap - frames.header_size));
        const frame = try frames.encode(out, .{
            .header = .{ .version = agreement.protocol, .kind = .policy, .request_id = 0, .stream_id = 0, .total = @intCast(self.body.len), .offset = self.offset, .length = n },
            .bytes = self.body[self.offset..][0..n],
        }, agreement.protocol, limits);
        self.offset += n;
        if (self.offset == self.body.len) self.close();
        return frame;
    }
};

pub const Receiver = struct {
    lane: Lane,
    frames_in: frames.Receiver,
    closed: bool = false,

    pub fn init(a: std.mem.Allocator, peer: *session.Session, handle: session.Handle, permission: Permission, role: frames.Role) !Receiver {
        const lane: Lane = .{ .peer = peer, .handle = handle, .direction = .receiving, .permission = permission };
        _ = try lane.current();
        errdefer lane.stop();
        const agreement = peer.agreement.?;
        return .{
            .lane = lane,
            .frames_in = try frames.Receiver.init(a, peer.channel.?.remote.life, agreement.protocol, role, agreement.frameLimits()),
        };
    }

    pub fn close(self: *Receiver) void {
        if (self.closed) return;
        self.closed = true;
        self.frames_in.deinit();
        self.lane.stop();
    }

    /// Returns an owned, freshly reopened admission only after local
    /// installation. Never pass this as confirmation of peer durability.
    pub fn receive(self: *Receiver, io: Io, dir: Io.Dir, life: frames.Life, frame: []const u8, wire_cost: u64, options: replica.Options) !?replica.Admission {
        if (self.closed) return error.SessionClosed;
        errdefer self.close();
        _ = try self.lane.current();
        const r = &self.frames_in;
        const packet = try frames.decode(frame, r.version, r.limits);
        if (packet.header.kind != .policy or packet.header.request_id != 0 or packet.header.stream_id != 0) return error.PolicyRequired;
        const receipt = try r.accept(life, frame, wire_cost, null);
        if (!receipt.complete) return null;
        defer self.close();
        const message = r.take() orelse return error.MissingControl;
        if (!std.meta.eql(message.ticket, receipt.ticket)) return error.StaleTicket;
        var scratch: codec.Scratch = undefined;
        const policy = try codec.Policy.decode(message.body orelse return error.MissingControl, &scratch);
        const trust = try self.lane.current();
        var result = try codec.install(r.allocator, io, dir, policy, trust, options);
        errdefer result.deinit();
        _ = try self.lane.current();
        return result;
    }
};
