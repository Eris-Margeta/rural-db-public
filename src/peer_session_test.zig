//! Peer session negotiation with an explicit trusted carrier test double.
//! No carrier is opened. Positive storage observations use actual RU-07 files.
const std = @import("std");
const peer = @import("service/peer_session.zig");
const codec = @import("storage/replica_codec.zig");
const check = @import("storage/replica_check.zig");
const format = @import("storage/grove_format.zig");
const replica = @import("storage/replica_store.zig");
const fixture = @import("storage/replica_codec_test.zig");
const testing = std.testing;
const io = testing.io;
const a = testing.allocator;
const Replica = replica.Store(format);

const local_features = [_]peer.Feature{
    .{ .name = "atomic", .protocols = .{ .min = 1, .max = 4 } },
    .{ .name = "custody", .protocols = .{ .min = 2, .max = 5 } },
};
const remote_features = [_]peer.Feature{
    .{ .name = "atomic", .protocols = .{ .min = 2, .max = 3 } },
    .{ .name = "custody", .protocols = .{ .min = 2, .max = 5 } },
};

pub fn trust() !check.AdmissionTrust {
    const pin: check.Pin = .{ .admin_key = (try fixture.Id.init("administrator")).key, .floor = 7 };
    const verified = try check.checkTable(fixture.store_id, &fixture.example_table, pin, null);
    return .{ .store_id = fixture.store_id, .pin = pin, .current = check.TableStamp.fromTable(verified.accepted) };
}

pub fn asPolicy(disk: *const replica.Admission, enrollment: check.AdmissionTrust) peer.DurablePolicy {
    return .{
        .pin = disk.state.pin,
        .table = disk.inForce(),
        .handovers = disk.state.handovers,
        .trust = enrollment,
        .formats = .{ .reader = 2, .writer = 3 },
        .required = &.{"atomic"},
    };
}

pub fn canonicalPolicy() !peer.DurablePolicy {
    const enrollment = try trust();
    return .{
        .pin = enrollment.pin,
        .table = (try check.checkTable(fixture.store_id, &fixture.example_table, enrollment.pin, null)).accepted,
        .trust = enrollment,
        .formats = .{ .reader = 2, .writer = 3 },
        .required = &.{"atomic"},
    };
}

pub const AuthorityFixture = struct {
    local: peer.DurablePolicy,
    remote: ?peer.DurablePolicy = null,
    confirmed_binding: ?peer.AuthenticatedChannel = null,

    fn read(context: *anyopaque, _: peer.StoreId) anyerror!peer.DurablePolicy {
        const self: *AuthorityFixture = @ptrCast(@alignCast(context));
        return self.local;
    }

    fn confirm(context: *anyopaque, target: peer.SyncTarget) anyerror!bool {
        const self: *AuthorityFixture = @ptrCast(@alignCast(context));
        const remote = self.remote orelse return false;
        const binding = self.confirmed_binding orelse return false;
        if (!std.meta.eql(binding, target.channel)) return false;
        return std.meta.eql(try remote.stamp(target.channel.store), target.policy);
    }

    pub fn witness(self: *AuthorityFixture) peer.Authority {
        return .{ .context = self, .currentPolicy = read, .confirmPeerDurablePolicy = confirm };
    }
};

fn endpoint(node: []const u8, life: u8, table: check.InForce) peer.Endpoint {
    const name = fixture.name(node);
    const row = table.find(name).?;
    return .{ .device = .{ .node = name, .key = row.key, .machine = row.machine }, .life = @splat(life) };
}

pub fn carrier(policy: peer.DurablePolicy, generation: u8) peer.AuthenticatedChannel {
    return .{
        .incarnation = generation,
        .binding = @splat(generation),
        .store = fixture.store_id,
        .local = endpoint("atlas", 2 * generation, policy.table.?),
        .remote = endpoint("harbor", 2 * generation + 1, policy.table.?),
        .outer_payload = 1198,
    };
}

pub fn hellos(c: peer.AuthenticatedChannel, policy: peer.DurablePolicy) ![2]peer.Hello {
    const stamp = try policy.stamp(c.store);
    return .{
        .{
            .local = c.local.device.node,
            .expected_remote = c.remote.device.node,
            .store = c.store,
            .life = c.local.life,
            .expected_remote_life = c.remote.life,
            .policy = stamp,
            .protocols = .{ .min = 1, .max = 5 },
            .readable = .{ .min = 2, .max = 6 },
            .writable = .{ .min = 1, .max = 5 },
            .features = &local_features,
            .objects = peer.blob | peer.rlo1,
            .limits = .{ .outer_payload = 16_350, .requests = 4 },
            .credit = .{ .wire = 256, .decoded = 128, .visits = 0 },
        },
        .{
            .local = c.remote.device.node,
            .expected_remote = c.local.device.node,
            .store = c.store,
            .life = c.remote.life,
            .expected_remote_life = c.local.life,
            .policy = stamp,
            .protocols = .{ .min = 2, .max = 6 },
            .readable = .{ .min = 3, .max = 4 },
            .writable = .{ .min = 2, .max = 8 },
            .features = &remote_features,
            .required = &.{"custody"},
            .objects = peer.blob | (1 << 10),
            .limits = .{ .outer_payload = 1400, .control_body = 2048, .part_body = 4096, .records_body = 3072, .requests = 2, .in_flight_decoded = 8192 },
            .credit = .{ .wire = 128, .decoded = 256, .visits = 9 },
        },
    };
}

pub fn seed(dir: std.Io.Dir, node: []const u8, enrollment: check.AdmissionTrust) !replica.Admission {
    const marker = try format.encodeFormat(a, .{ .store_id = enrollment.store_id, .node = node });
    defer a.free(marker);
    try dir.writeFile(io, .{ .sub_path = "FORMAT", .data = marker });
    _ = try Replica.putPin(a, io, dir, enrollment.store_id, enrollment.pin, .{});
    _ = try Replica.putTable(a, io, dir, enrollment.store_id, &fixture.example_table, .{});
    return Replica.loadAdmission(a, io, dir, enrollment, .{});
}

test "peer session data needs durable verified policy on both authenticated endpoints" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const enrollment = try trust();
    try tmp.dir.createDir(io, "local", .fromMode(0o700));
    try tmp.dir.createDir(io, "remote", .fromMode(0o700));
    const local_dir = try tmp.dir.openDir(io, "local", .{});
    defer local_dir.close(io);
    const remote_dir = try tmp.dir.openDir(io, "remote", .{});
    defer remote_dir.close(io);
    var local = try seed(local_dir, "atlas", enrollment);
    defer local.deinit();
    var host: AuthorityFixture = .{ .local = asPolicy(&local, enrollment) };
    const channel = carrier(host.local, 1);
    const hello = try hellos(channel, host.local);
    var session: peer.Session = .{};
    const handle = try session.bind(channel, host.witness());
    try session.authorizeKind(handle, 1);
    try testing.expectError(error.PolicyRequired, session.authorizeKind(handle, 4));
    const agreed = try session.negotiate(handle, hello[0], hello[1]);
    try testing.expectEqual(3, agreed.protocol);
    try testing.expectEqual(4, agreed.send_format);
    try testing.expectEqual(6, agreed.receive_format);
    try testing.expectEqual(peer.blob, agreed.objects);
    try testing.expectEqual(peer.Limits{
        .outer_payload = 1198,
        .control_body = 2048,
        .part_body = 4096,
        .records_body = 3072,
        .requests = 2,
        .in_flight_decoded = 8192,
    }, agreed.limits);
    try testing.expectEqual(peer.Credits{ .wire = 128, .decoded = 128, .visits = 0 }, agreed.credit);
    try session.authorizeKind(handle, 2);
    try session.authorizeKind(handle, 11);
    try testing.expectError(error.PolicyRequired, session.authorizeKind(handle, 7));
    try testing.expectError(error.PolicyPending, session.synchronize(handle));
    try testing.expectError(error.WrongPhase, session.ready(handle));

    var remote = try seed(remote_dir, "harbor", enrollment);
    defer remote.deinit();
    host.remote = asPolicy(&remote, enrollment);
    host.confirmed_binding = carrier(host.local, 2);
    try testing.expectError(error.PolicyPending, session.synchronize(handle));
    host.confirmed_binding = channel;
    try session.synchronize(handle);
    try testing.expectError(error.PolicyRequired, session.authorizeKind(handle, 4));
    try session.ready(handle);
    try session.authorizeKind(handle, 4);
    const first = try session.startRequest(handle, 4, 1);
    const second = try session.startRequest(handle, 6, 2);
    try testing.expectError(error.RequestCapacity, session.startRequest(handle, 4, 3));
    try session.cancel(first);
    try testing.expectError(error.RequestInactive, session.checkRequest(first));
    try testing.expectError(error.ReplayedRequest, session.startRequest(handle, 4, 1));
    const third = try session.startRequest(handle, 4, 3);
    try session.checkRequest(second);
    try session.finish(third);

    host.local.formats.writer += 1;
    try testing.expectError(error.FloorMismatch, session.authorizeKind(handle, 4));
    try testing.expectEqual(peer.Phase.draining, session.phase);
    try testing.expectError(error.RequestInactive, session.checkRequest(second));
    try testing.expectError(error.SessionDraining, session.authorizeKind(handle, 7));
    try session.authorizeKind(handle, 10);
    try session.authorizeKind(handle, 11);
    try session.authorizeKind(handle, 13);
}

test "peer session refuses wrong device, stale enrollment, floor downgrade and unknown mandatory capability" {
    const valid = try canonicalPolicy();
    const Case = enum { wrong_store, wrong_name, wrong_life, wrong_key, wrong_device, retired, no_pin, changed_local_pin, fork, stale_table, floor, protocol, schema, format_floor, no_objects, bad_limits };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("peer session refusal case {s}\n", .{@tagName(case)});
        var host: AuthorityFixture = .{ .local = valid };
        var channel = carrier(valid, 1);
        var pair = try hellos(channel, valid);
        const want: anyerror = switch (case) {
            .wrong_store => err: {
                pair[1].store[0] ^= 1;
                break :err error.WrongStore;
            },
            .wrong_name => err: {
                pair[1].expected_remote = fixture.name("elsewhere");
                break :err error.WrongIdentity;
            },
            .wrong_life => err: {
                pair[1].expected_remote_life[0] ^= 1;
                break :err error.WrongLife;
            },
            .wrong_key => err: {
                channel.remote.device.key[1] ^= 1;
                break :err error.KeyNotEnrolled;
            },
            .wrong_device => err: {
                channel.remote.device.machine[0] ^= 1;
                break :err error.DeviceMismatch;
            },
            .retired => err: {
                channel.remote = endpoint("old-mac", 3, valid.table.?);
                pair = try hellos(channel, valid);
                break :err error.NodeRetired;
            },
            .no_pin => err: {
                host.local.pin = null;
                break :err error.NoPin;
            },
            .changed_local_pin => err: {
                host.local.pin.?.floor -= 1;
                break :err error.PinDiffers;
            },
            .fork => err: {
                pair[1].policy.table.digest[0] ^= 1;
                break :err error.TableForked;
            },
            .stale_table => err: {
                host.local.trust.current.version += 1;
                break :err error.TableReplayed;
            },
            .floor => err: {
                pair[1].policy.formats.writer -= 1;
                break :err error.FloorMismatch;
            },
            .protocol => err: {
                pair[1].protocols = .{ .min = 9, .max = 10 };
                break :err error.NoProtocol;
            },
            .schema => err: {
                pair[1].required = &.{"unknown-required-schema"};
                break :err error.FeatureUnsupported;
            },
            .format_floor => err: {
                pair[1].writable = .{ .min = 1, .max = 2 };
                break :err error.FormatBelowFloor;
            },
            .no_objects => err: {
                pair[1].objects = 1 << 10;
                break :err error.NoObjectTypes;
            },
            .bad_limits => err: {
                pair[1].limits.control_body = pair[1].limits.in_flight_decoded + 1;
                break :err error.InvalidLimits;
            },
        };
        var session: peer.Session = .{};
        const handle = try session.bind(channel, host.witness());
        try testing.expectError(want, session.negotiate(handle, pair[0], pair[1]));
        try testing.expectError(error.SessionDraining, session.authorizeKind(handle, 7));
        try session.authorizeKind(handle, 11);
    }
}

test "peer session reconnect invalidates old request handles and rejects replayed lives" {
    const valid = try canonicalPolicy();
    var host: AuthorityFixture = .{ .local = valid, .remote = valid };
    var session: peer.Session = .{};
    const first = carrier(valid, 1);
    host.confirmed_binding = first;
    const old = try session.bind(first, host.witness());
    const pair = try hellos(first, valid);
    _ = try session.negotiate(old, pair[0], pair[1]);
    try session.synchronize(old);
    try session.ready(old);
    const pending = try session.startRequest(old, 4, 1);
    try session.close(old);
    try testing.expectError(error.SessionClosed, session.authorizeKind(old, 4));
    try testing.expectError(error.SessionClosed, session.authorizeKind(old, 0xffff));
    try testing.expectEqual(peer.Phase.closed, session.phase);
    try testing.expectError(error.ReplayedLife, session.bind(first, host.witness()));

    const second = carrier(valid, 2);
    var replayed = second;
    replayed.remote.life = first.remote.life;
    try testing.expectError(error.ReplayedLife, session.bind(replayed, host.witness()));
    const live = try session.bind(second, host.witness());
    try testing.expectError(error.StaleSession, session.authorizeKind(old, 1));
    try testing.expectError(error.StaleSession, session.cancel(pending));
    const fresh = try hellos(second, valid);
    try testing.expectError(error.WrongLife, session.negotiate(live, fresh[0], pair[1]));

    const third = carrier(valid, 3);
    host.confirmed_binding = third;
    const current = try session.bind(third, host.witness());
    const new_pair = try hellos(third, valid);
    _ = try session.negotiate(current, new_pair[0], new_pair[1]);
    try session.synchronize(current);
    try session.ready(current);
    const new_request = try session.startRequest(current, 4, 1);
    try testing.expectError(error.StaleSession, session.finish(pending));
    try session.finish(new_request);
}
