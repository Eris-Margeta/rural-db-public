//! Exercise the session/inbox seam with verified RU-07 membership fixtures.
//! Authenticated carrier identity and durable observations come from a test
//! host. The same calls are used for frame parsing, staging and handoff.
const std = @import("std");
const hosts = @import("peer_session_test.zig");
const peer = @import("service/peer_session.zig");
const frames = @import("service/peer_frames.zig");
const Inbox = @import("service/peer_inbox.zig").Inbox;
const testing = std.testing;
const a = testing.allocator;

const Rig = struct {
    session: peer.Session = .{},
    authority: hosts.AuthorityFixture,
    carrier: peer.AuthenticatedChannel,
    handle: peer.Handle = undefined,
    agreement: peer.Agreement = undefined,

    fn negotiate(self: *Rig) !void {
        const policy = try hosts.canonicalPolicy();
        const channel = hosts.carrier(policy, 1);
        self.* = .{
            .authority = .{ .local = policy, .remote = policy, .confirmed_binding = channel },
            .carrier = channel,
        };
        self.handle = try self.session.bind(channel, self.authority.witness());
        const hello = try hosts.hellos(channel, policy);
        self.agreement = try self.session.negotiate(self.handle, hello[0], hello[1]);
    }

    fn inbox(self: *Rig) !Inbox {
        try self.negotiate();
        try self.session.synchronize(self.handle);
        try self.session.ready(self.handle);
        return Inbox.init(a, &self.session, self.handle, .initiator);
    }

    fn frame(self: *const Rig, out: []u8, kind: frames.Kind, id: u64, stream: u64, total: u32, at: u32, body: []const u8) ![]u8 {
        return frames.encode(out, .{
            .header = .{ .version = self.agreement.protocol, .kind = kind, .request_id = id, .stream_id = stream, .total = total, .offset = at, .length = @intCast(body.len) },
            .bytes = body,
        }, self.agreement.protocol, self.agreement.limits);
    }

    fn receive(self: *const Rig, owner: *Inbox, body: []const u8) !@import("service/peer_inbox.zig").Ingest {
        return owner.receive(self.carrier.remote.life, body, body.len + 10);
    }
};

const budget: frames.Cost = .{ .wire = 256, .decoded = 64, .visits = 3 };

const Stage = struct {
    buf: [16]u8 = undefined,
    len: usize = 0,
    aborts: usize = 0,

    fn append(context: *anyopaque, body: []const u8) !void {
        const self: *Stage = @ptrCast(@alignCast(context));
        if (body.len > self.buf.len - self.len) return error.TestStageTooSmall;
        @memcpy(self.buf[self.len..][0..body.len], body);
        self.len += body.len;
    }

    fn abort(context: *anyopaque) void {
        const self: *Stage = @ptrCast(@alignCast(context));
        self.len = 0;
        self.aborts += 1;
    }

    fn callbacks(self: *Stage) frames.Staging {
        return .{ .context = self, .append = append, .abort = abort };
    }
};

test "peer inbox requires policy synchronization and binds remote life, version and limits" {
    var rig: Rig = undefined;
    try rig.negotiate();
    try testing.expectError(error.PolicyRequired, Inbox.init(a, &rig.session, rig.handle, .initiator));
    try rig.session.synchronize(rig.handle);
    try testing.expectError(error.PolicyRequired, Inbox.init(a, &rig.session, rig.handle, .initiator));
    try rig.session.ready(rig.handle);
    var inbox = try Inbox.init(a, &rig.session, rig.handle, .initiator);
    defer inbox.disconnect();
    try testing.expectEqual(rig.agreement.limits, inbox.receiver.limits);

    var bytes: [128]u8 = undefined;
    const valid = try rig.frame(&bytes, .have, 2, 1, 1, 0, "x");
    try testing.expectError(error.StaleLife, inbox.receive(rig.carrier.local.life, valid, valid.len));
    try testing.expectEqual(0, inbox.observed_wire);
    valid[0] = 2;
    try testing.expectError(error.VersionUnsupported, rig.receive(&inbox, valid));
    try testing.expectEqual(valid.len + 10, inbox.observed_wire);
    try testing.expectEqual(peer.Phase.closed, rig.session.phase);
}

test "peer inbox keeps interleaved local replies and remote requests in the shared ceiling" {
    var rig: Rig = undefined;
    var inbox = try rig.inbox();
    defer inbox.disconnect();
    try inbox.registerStream(42, .{ .wire = 64, .decoded = 64 });
    try testing.expect(try inbox.grantReceive(.{ .stream_id = 42, .ceiling = .{ .wire = 300, .decoded = 96, .visits = 3 } }));
    const fetch = try inbox.startLocal(.fetch, 1, 42, budget, null);
    var buffer: [128]u8 = undefined;

    try testing.expect(!(try rig.receive(&inbox, try rig.frame(&buffer, .records, 1, 42, 4, 0, "ab"))).fragment);
    try testing.expect((try rig.receive(&inbox, try rig.frame(&buffer, .want, 2, 42, 1, 0, "r"))).fragment);
    const remote = (try inbox.take()).?;
    try testing.expectEqual(@as(?@import("service/peer_inbox.zig").Origin, .remote), remote.origin);
    try testing.expectEqualStrings("r", remote.frame.body.?);
    try inbox.release(remote.frame.ticket, true);
    // Releasing bytes does not make the remote request disappear before its
    // reply. The ordinary Session slot is still charged along with Fetch.
    try testing.expectError(error.RequestCapacity, inbox.startLocal(.fence, 3, 42, budget, null));
    try inbox.finishRemote(remote.request.?);
    const fence = try inbox.startLocal(.fence, 3, 42, budget, null);

    try testing.expect((try rig.receive(&inbox, try rig.frame(&buffer, .records, 1, 42, 4, 2, "cd"))).fragment);
    try testing.expect((try rig.receive(&inbox, try rig.frame(&buffer, .ack, 3, 42, 2, 0, "ok"))).fragment);
    const control = (try inbox.take()).?;
    try testing.expectEqual(@as(?peer.Request, fence), control.request);
    try testing.expectEqual(frames.Kind.ack, control.frame.kind);
    try inbox.release(control.frame.ticket, true);
    const data = (try inbox.take()).?;
    try testing.expectEqual(@as(?peer.Request, fetch), data.request);
    try testing.expectEqualStrings("abcd", data.frame.body.?);
    try inbox.chargeWork(data.frame.ticket, 7, 3);
    try testing.expectError(error.CallerCreditExceeded, inbox.chargeWork(data.frame.ticket, 0, 1));
    try inbox.release(data.frame.ticket, true);
    try testing.expectError(error.RequestInactive, rig.session.checkRequest(fetch));
    try testing.expectEqual(frames.Cost{ .wire = 88, .decoded = 11, .visits = 3 }, (try inbox.usage(42)).receive.used);
}

test "peer inbox applies authenticated credit only to the sender ledger" {
    var rig: Rig = undefined;
    var inbox = try rig.inbox();
    defer inbox.disconnect();
    try inbox.registerStream(42, .{ .wire = 64, .decoded = 60 });
    try testing.expectError(error.InitialCreditExceeded, inbox.registerStream(43, .{ .wire = 65 }));
    try testing.expect(try inbox.grantReceive(.{ .stream_id = 42, .ceiling = .{ .wire = 75, .decoded = 80, .visits = 2 } }));

    var buffer: [128]u8 = undefined;
    const grant: frames.Credit = .{ .stream_id = 42, .ceiling = .{ .wire = 200, .decoded = 120, .visits = 4 } };
    const f = try rig.frame(&buffer, .credit, 0, 0, frames.Credit.wire_size, 0, &grant.encode());
    try testing.expect((try rig.receive(&inbox, f)).credit);
    try testing.expect(!(try rig.receive(&inbox, f)).credit);
    try testing.expect((try inbox.take()) == null);
    try inbox.chargeSend(42, .{ .wire = 150, .decoded = 100, .visits = 4 });
    try testing.expectError(error.CreditExceeded, inbox.chargeSend(42, .{ .visits = 1 }));
    const usage = try inbox.usage(42);
    try testing.expectEqual(grant.ceiling, usage.send.ceiling);
    try testing.expectEqual(frames.Cost{ .wire = 150, .decoded = 100, .visits = 4 }, usage.send.used);
    try testing.expectEqual(frames.Cost{ .wire = 75, .decoded = 80, .visits = 2 }, usage.receive.ceiling);
    try testing.expectEqual(frames.Cost{}, usage.receive.used);
    try testing.expectEqual(2 * (f.len + 10), inbox.observed_wire);
}

test "peer inbox refuses a response kind that does not match the live caller request" {
    var rig: Rig = undefined;
    var inbox = try rig.inbox();
    defer inbox.disconnect();
    try inbox.registerStream(42, .{ .wire = 100, .decoded = 100 });
    var stage: Stage = .{};
    _ = try inbox.startLocal(.want, 1, 42, budget, stage.callbacks());
    var bytes: [128]u8 = undefined;
    const wrong = try rig.frame(&bytes, .records, 1, 42, 4, 0, "abcd");
    try testing.expectError(error.FragmentMismatch, rig.receive(&inbox, wrong));
    try testing.expectEqual(0, stage.len);
    try testing.expectEqual(1, stage.aborts);
    try testing.expectEqual(wrong.len + 10, (try inbox.usage(42)).receive.used.wire);
    try testing.expectError(error.InboxClosed, inbox.take());
}

test "peer inbox revalidates between fragments and again before handoff" {
    for ([_]bool{ false, true }) |complete| {
        var rig: Rig = undefined;
        var inbox = try rig.inbox();
        defer inbox.disconnect();
        try inbox.registerStream(42, .{ .wire = 100, .decoded = 100 });
        var stage: Stage = .{};
        _ = try inbox.startLocal(.want, 1, 42, budget, stage.callbacks());
        var bytes: [128]u8 = undefined;
        const first = try rig.frame(&bytes, .part, 1, 42, 4, 0, if (complete) "abcd" else "ab");
        try testing.expectEqual(complete, (try rig.receive(&inbox, first)).fragment);
        try testing.expectEqual(if (complete) @as(usize, 4) else 2, stage.len);

        rig.authority.local.formats.writer += 1;
        if (complete) {
            try testing.expectError(error.FloorMismatch, inbox.take());
        } else {
            const last = try rig.frame(&bytes, .part, 1, 42, 4, 2, "cd");
            try testing.expectError(error.FloorMismatch, rig.receive(&inbox, last));
        }
        try testing.expectEqual(1, stage.aborts);
        try testing.expectEqual(0, stage.len);
        try testing.expectError(error.InboxClosed, inbox.take());
        try testing.expectEqual(peer.Phase.closed, rig.session.phase);
    }
}

test "peer inbox cancels before handoff, retires staged leases and abandons partial work on disconnect" {
    var rig: Rig = undefined;
    var inbox = try rig.inbox();
    defer inbox.disconnect();
    try inbox.registerStream(42, .{ .wire = 128, .decoded = 128 });
    try testing.expect(try inbox.grantReceive(.{ .stream_id = 42, .ceiling = .{ .wire = 400, .decoded = 160, .visits = 8 } }));

    var stage_a: Stage = .{};
    const first = try inbox.startLocal(.want, 1, 42, budget, stage_a.callbacks());
    var bytes: [128]u8 = undefined;
    try testing.expect((try rig.receive(&inbox, try rig.frame(&bytes, .part, 1, 42, 4, 0, "abcd"))).fragment);
    const cancel_a: frames.Cancel = .{ .request_id = 1, .last_boundary = 9 };
    const cancel_frame = try rig.frame(&bytes, .cancel, 0, 0, frames.Cancel.wire_size, 0, &try cancel_a.encode());
    try testing.expectEqual(cancel_a, (try rig.receive(&inbox, cancel_frame)).cancel);
    try testing.expectEqual(1, stage_a.aborts);
    try testing.expectEqual(0, stage_a.len);
    try testing.expect((try inbox.take()) == null);
    try testing.expectError(error.RequestInactive, rig.session.checkRequest(first));

    var stage_b: Stage = .{};
    _ = try inbox.startLocal(.want, 3, 42, budget, stage_b.callbacks());
    try testing.expect((try rig.receive(&inbox, try rig.frame(&bytes, .part, 3, 42, 4, 0, "abcd"))).fragment);
    const handed = (try inbox.take()).?;
    try testing.expectEqual(null, handed.frame.body);
    const cancel_b: frames.Cancel = .{ .request_id = 3, .last_boundary = 0 };
    try inbox.cancel(cancel_b);
    try testing.expectError(error.RequestInactive, inbox.chargeWork(handed.frame.ticket, 1, 1));
    try testing.expectError(error.RequestInactive, inbox.release(handed.frame.ticket, true));
    try testing.expectEqual(1, stage_b.aborts);
    try testing.expectEqual(0, stage_b.len);

    var stage_c: Stage = .{};
    const third = try inbox.startLocal(.want, 5, 42, budget, stage_c.callbacks());
    try testing.expect(!(try rig.receive(&inbox, try rig.frame(&bytes, .part, 5, 42, 4, 0, "ab"))).fragment);
    inbox.disconnect();
    try testing.expectEqual(1, stage_c.aborts);
    try testing.expectEqual(0, stage_c.len);
    try testing.expectError(error.RequestInactive, rig.session.checkRequest(third));
    try testing.expectError(error.InboxClosed, inbox.take());
}

test "peer inbox discards superseded staging without closing a replacement session" {
    var rig: Rig = undefined;
    var old = try rig.inbox();
    defer old.disconnect();
    try old.registerStream(42, .{ .wire = 128, .decoded = 128 });
    var stage: Stage = .{};
    _ = try old.startLocal(.want, 1, 42, budget, stage.callbacks());
    var bytes: [128]u8 = undefined;
    const prefix = try rig.frame(&bytes, .part, 1, 42, 4, 0, "ab");
    try testing.expect(!(try rig.receive(&old, prefix)).fragment);
    const previous = rig.carrier;

    const replacement = hosts.carrier(rig.authority.local, 2);
    rig.authority.confirmed_binding = replacement;
    const handle = try rig.session.bind(replacement, rig.authority.witness());
    try testing.expectError(error.StaleSession, rig.receive(&old, prefix));
    try testing.expectEqual(1, stage.aborts);
    try testing.expectEqual(0, stage.len);
    try testing.expectEqual(peer.Phase.authenticated, rig.session.phase);

    const hello = try hosts.hellos(replacement, rig.authority.local);
    rig.agreement = try rig.session.negotiate(handle, hello[0], hello[1]);
    try rig.session.synchronize(handle);
    try rig.session.ready(handle);
    var fresh = try Inbox.init(a, &rig.session, handle, .initiator);
    defer fresh.disconnect();
    rig.carrier = replacement;
    const fresh_frame = try rig.frame(&bytes, .have, 2, 99, 1, 0, "x");
    try testing.expectError(error.StaleLife, fresh.receive(previous.remote.life, fresh_frame, fresh_frame.len));
    try testing.expect((try rig.receive(&fresh, fresh_frame)).fragment);
    const message = (try fresh.take()).?;
    try testing.expectEqualStrings("x", message.frame.body.?);
    try fresh.release(message.frame.ticket, true);
    try fresh.finishRemote(message.request.?);
}

test "peer inbox accepts a matching terminal Error using control even with zero bulk credit" {
    var rig: Rig = undefined;
    var inbox = try rig.inbox();
    defer inbox.disconnect();
    try inbox.registerStream(42, .{});
    var stage: Stage = .{};
    const request = try inbox.startLocal(.want, 1, 42, budget, stage.callbacks());
    var bytes: [128]u8 = undefined;
    const failure = try rig.frame(&bytes, .failure, 1, 42, 4, 0, "stop");
    try testing.expect((try rig.receive(&inbox, failure)).fragment);
    const message = (try inbox.take()).?;
    try testing.expectEqual(@as(?peer.Request, request), message.request);
    try testing.expectEqual(frames.Kind.failure, message.frame.kind);
    try testing.expectEqualStrings("stop", message.frame.body.?);
    try testing.expectEqual(1, stage.aborts);
    try testing.expectEqual(frames.Cost{}, (try inbox.usage(42)).receive.used);
    try inbox.release(message.frame.ticket, true);
    try testing.expectError(error.RequestInactive, rig.session.checkRequest(request));
}
