const std = @import("std");
const hosts = @import("peer_session_test.zig");
const peer = @import("service/peer_session.zig");
const hello = @import("service/peer_hello.zig");
const frame = @import("service/peer_frames.zig");
const channel = @import("service/peer_policy_channel.zig");
const policy = @import("service/peer_policy.zig");
const fx = @import("storage/replica_codec_test.zig");
const check = @import("storage/replica_check.zig");
const format = @import("storage/grove_format.zig");
const replica = @import("storage/replica_store.zig");
const Store = replica.Store(format);
const e = std.testing;
const a = e.allocator;
const io = e.io;
const features = [_]peer.Feature{
    .{ .name = "atomic", .protocols = .{ .min = 1, .max = 4 } },
    .{ .name = "custody", .protocols = .{ .min = 2, .max = 5 } },
    .{ .name = peer.policy_only, .protocols = .{ .min = 1, .max = 4 } },
};

const Side = struct {
    evidence: hosts.AuthorityFixture,
    session: peer.Session = .{},
    active: peer.Handle = undefined,
    enabled: bool = true,

    fn allowed(ctx: *anyopaque, c: peer.AuthenticatedChannel, trust: check.AdmissionTrust, direction: channel.Action) bool {
        const self: *Side = @ptrCast(@alignCast(ctx));
        const owner = if (direction == .publish) c.local else c.remote;
        return owner.device.node.eql(fx.name("atlas")) and self.enabled and std.meta.eql(trust, self.evidence.local.trust);
    }

    fn permission(self: *Side) channel.Permission {
        return .{ .context = self, .allow = allowed };
    }

    fn open(self: *Side, life: u8, sending: bool, mode: enum { update, mixed, ordinary }) !void {
        const target = try hosts.canonicalPolicy();
        var c = hosts.carrier(target, life);
        if (!sending) std.mem.swap(peer.Endpoint, &c.local, &c.remote);
        self.evidence = .{ .local = target, .remote = target, .confirmed_binding = c };
        self.active = try self.session.bind(c, self.evidence.witness());
        var pair = try hosts.hellos(c, target);
        if (mode != .ordinary) {
            for (&pair) |*h| {
                h.features = &features;
                h.required = &.{peer.policy_only};
                h.credit = .{};
            }
            if (mode == .mixed) pair[1].required = &.{"atomic"};
        }
        const local = try hello.encode(a, pair[0]);
        defer a.free(local);
        const remote = try hello.encode(a, pair[1]);
        defer a.free(remote);
        _ = try hello.negotiate(&self.session, self.active, local, remote);
    }
};

fn seed(dir: std.Io.Dir, target: peer.DurablePolicy) !void {
    const marker = try format.encodeFormat(a, .{ .store_id = fx.store_id, .node = "harbor" });
    defer a.free(marker);
    try dir.writeFile(io, .{ .sub_path = "FORMAT", .data = marker });
    _ = try Store.putPin(a, io, dir, fx.store_id, target.pin.?, .{});
}

fn proposal(target: peer.DurablePolicy) policy.Policy {
    return .{ .from = 0, .through = target.trust.current.version, .records = &.{&fx.example_table}, .digest = target.trust.current.digest };
}

test "peer policy control channel updates a pinned directory with zero bulk credit and demands a new life" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const target = try hosts.canonicalPolicy();
    try seed(tmp.dir, target);
    var left: Side = .{ .evidence = undefined };
    var right: Side = .{ .evidence = undefined };
    try left.open(1, true, .update);
    try right.open(1, false, .update);
    try e.expectError(error.WrongPhase, right.session.synchronize(right.active));
    try e.expectError(error.WrongPhase, right.session.ready(right.active));
    try e.expectError(error.PolicyRequired, right.session.startRequest(right.active, @intFromEnum(frame.Kind.want), 1));
    var body: [2048]u8 = undefined;
    var packet: [127]u8 = undefined;
    var sender = try channel.Sender.init(&left.session, left.active, left.permission(), proposal(target), &body);
    defer sender.close();
    var receiver = try channel.Receiver.init(a, &right.session, right.active, right.permission(), .responder);
    defer receiver.close();
    var installed: ?replica.Admission = null;
    defer if (installed) |*result| result.deinit();
    var fragments: usize = 0;
    while (try sender.next(&packet)) |bytes| {
        try e.expect(installed == null);
        installed = try receiver.receive(io, tmp.dir, left.session.channel.?.local.life, bytes, bytes.len + 34, .{});
        fragments += 1;
    }
    try e.expect(fragments > 1);
    try e.expectEqual(target.trust.current, installed.?.stamp);
    try e.expectEqual(peer.Phase.closed, right.session.phase);
    try e.expectEqual(peer.Phase.closed, left.session.phase);
    try e.expectError(error.ReplayedLife, right.open(1, false, .ordinary));
    try right.open(2, false, .ordinary);
    try e.expectError(error.WrongPhase, channel.Receiver.init(a, &right.session, right.active, right.permission(), .responder));
    right.evidence.remote = null;
    try e.expectError(error.PolicyPending, right.session.synchronize(right.active));
    right.evidence.remote = target;
    try right.session.synchronize(right.active);
    try right.session.ready(right.active);
}

test "peer policy control channel rejects asymmetric mode, wrong traffic, lost authority and partial input" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const target = try hosts.canonicalPolicy();
    try seed(tmp.dir, target);
    var left: Side = .{ .evidence = undefined };
    var right: Side = .{ .evidence = undefined };
    try e.expectError(error.PolicyModeMismatch, left.open(1, true, .mixed));
    try e.expectEqual(peer.Phase.draining, left.session.phase);
    const Fault = enum { partial, other_kind, revoked, stale_life, changed_floor };
    for (std.enums.values(Fault), 2..) |fault, life| {
        try left.open(@intCast(life), true, .update);
        try right.open(@intCast(life), false, .update);
        var body: [2048]u8 = undefined;
        var packet: [120]u8 = undefined;
        var sender = try channel.Sender.init(&left.session, left.active, left.permission(), proposal(target), &body);
        defer sender.close();
        var receiver = try channel.Receiver.init(a, &right.session, right.active, right.permission(), .responder);
        defer receiver.close();
        const first = (try sender.next(&packet)).?;
        var id = left.session.channel.?.local.life;
        try e.expect((try receiver.receive(io, tmp.dir, id, first, first.len + 34, .{})) == null);
        if (fault == .partial) {
            receiver.close();
        } else {
            const next = (try sender.next(&packet)).?;
            const failure: anyerror = switch (fault) {
                .partial => unreachable,
                .other_kind => blk: {
                    std.mem.writeInt(u16, packet[2..4], @intFromEnum(frame.Kind.hello), .little);
                    break :blk error.PolicyRequired;
                },
                .revoked => blk: {
                    right.enabled = false;
                    break :blk error.AccessDenied;
                },
                .stale_life => blk: {
                    id[0] ^= 1;
                    break :blk error.StaleLife;
                },
                .changed_floor => blk: {
                    right.evidence.local.formats.writer += 1;
                    break :blk error.FloorMismatch;
                },
            };
            try e.expectError(failure, receiver.receive(io, tmp.dir, id, next, next.len + 34, .{}));
            right.enabled = true;
        }
        try e.expectEqual(peer.Phase.closed, right.session.phase);
        var state = try Store.load(a, io, tmp.dir, fx.store_id, .{});
        defer state.deinit();
        try e.expect(state.table == null);
    }
}
