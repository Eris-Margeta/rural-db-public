//! Native tests of local acceptance and its durable voter boundaries.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const arena = @import("storage/arena.zig");
const local = @import("storage/register_replica.zig");
const majority = @import("storage/register_majority.zig");
const projection = @import("storage/register_projection.zig");
const slots = @import("storage/transaction_slots.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const leaf = "voter";
const cluster: t.Id = @splat(18);
const voters = [_]majority.Voter{ voter(1), voter(2), voter(3) };
const configuration: majority.Configuration = .{ .revision = 1, .current = &voters };
const leader_a = voters[1].id;
const leader_b = voters[2].id;
const config: tx.Config = .{
    .scope = .{ .store_id = @splat(30), .tenant_id = @splat(10), .domain_id = @splat(11) },
    .epoch = 7,
    .authority = @splat(34),
    .max_replies = 16,
};
const identity: tx.writer.Identity = .{
    .scope = .{ .store_id = @splat(40), .tenant_id = @splat(10), .domain_id = @splat(11) },
    .epoch = 8,
    .authority = @splat(44),
    .max_replies = 16,
    .genesis = blk: {
        @setEvalBranchQuota(4000);
        break :blk arena.blake3Multihash("initial application cut");
    },
};

fn voter(n: u8) majority.Voter {
    return .{ .id = @splat(n), .device = @splat(n + 50), .parent = @splat(n + 100), .tier_zero = true, .enrolled = true };
}

const Host = struct {
    cluster_id: t.Id = cluster,
    voter_id: t.Id = voters[0].id,
    allow_mutation: bool = true,
    withdraw_on_stage: bool = false,
    withdrew: bool = false,
    interrupted: bool = false,

    fn from(ctx: *anyopaque) *Host {
        return @ptrCast(@alignCast(ctx));
    }

    fn allow(ctx: *anyopaque, attempt: local.Check) bool {
        const self = from(ctx);
        return std.meta.eql(self.cluster_id, attempt.cluster) and std.meta.eql(self.voter_id, attempt.voter) and
            (self.allow_mutation or attempt.kind == .inspect);
    }

    fn allowTransaction(_: *anyopaque, _: t.Id, _: t.Request) bool {
        return true;
    }

    fn allowInspect(_: *anyopaque, _: t.Id) bool {
        return true;
    }

    fn stage(ctx: *anyopaque, _: t.Id, _: usize) bool {
        const self = from(ctx);
        if (self.withdraw_on_stage) {
            self.allow_mutation = false;
            self.withdrew = true;
        }
        return true;
    }

    fn interrupt(ctx: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        from(ctx).interrupted = true;
        return error.InjectedLostVoterReply;
    }

    fn replica(self: *Host, store: *tx.Store) local.Replica {
        return .{
            .store = store,
            .access = .{
                .scope = config.scope,
                .epoch = config.epoch,
                .authority = config.authority,
                .client = self.voter_id,
                .read = true,
                .write = true,
                .maintain = true,
                .policy = .{ .context = self, .allow = allowTransaction, .allow_inspect = allowInspect, .allow_stage = stage },
            },
            .cluster = self.cluster_id,
            .identity = identity,
            .configuration = configuration,
            .policy = .{ .context = self, .allow = allow },
        };
    }
};

fn firstBarrier() !projection.Entry {
    return .{
        .cluster = cluster,
        .configuration = try configuration.digest(),
        .leader = leader_a,
        .term = 1,
        .index = 1,
        .kind = .barrier,
        .slot = .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null },
    };
}

fn extend(before: projection.Entry) !projection.Entry {
    var entry = before;
    entry.index += 1;
    entry.previous = try before.address();
    return entry;
}

fn decision(before: projection.Entry, label: []const u8) !projection.Entry {
    var entry = try extend(before);
    entry.kind = .decision;
    entry.slot.generation += 1;
    entry.slot.previous = before.slot.descriptor;
    entry.slot.descriptor = arena.blake3Multihash(label);
    return entry;
}

fn expectRejected(result: anytype) !void {
    if (result) |_| return error.UnexpectedVoterAcceptance else |_| return;
}

fn expectUnchanged(replica: *local.Replica, before: local.Head, result: anyerror!local.Head) !void {
    try expectRejected(result);
    try e.expectEqualDeep(before, try replica.current());
}

test "transaction majority durable voter recovers an exact vote and append after lost replies" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    const barrier = try firstBarrier();
    var term: local.Head = undefined;
    var elected: local.Head = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var host: Host = .{};
        var replica = host.replica(&store);
        term = try replica.observe(try replica.current(), 1);
        store.hook = .{ .context = &host, .visit = Host.interrupt };
        try e.expectError(error.OutcomeUnknown, replica.vote(term, leader_a, null));
        try e.expect(host.interrupted);
    }
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var host: Host = .{};
        var replica = host.replica(&store);
        elected = try replica.current();
        try e.expectEqual(@as(?t.Id, leader_a), elected.leader);
        try e.expectEqual(@as(?projection.Entry, null), elected.last);
        try e.expectEqualDeep(elected, try replica.vote(term, leader_a, null));
        try expectUnchanged(&replica, elected, replica.vote(elected, leader_b, null));
        try expectUnchanged(&replica, elected, replica.vote(term, leader_b, null));
        store.hook = .{ .context = &host, .visit = Host.interrupt };
        try e.expectError(error.OutcomeUnknown, replica.append(elected, barrier));
        try e.expect(host.interrupted);
    }
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var host: Host = .{};
    var replica = host.replica(&store);
    const accepted = try replica.current();
    try e.expectEqual(elected.revision + 1, accepted.revision);
    try e.expectEqualDeep(@as(?projection.Entry, barrier), accepted.last);
    try e.expectEqualDeep(@as(?projection.Entry, barrier), try replica.at(1));
    try e.expectEqual(@as(?projection.Entry, null), try replica.at(2));
    const published = store.directory.slot;
    try e.expectEqualDeep(accepted, try replica.append(elected, barrier));
    try e.expectEqualDeep(published, store.directory.slot);
}

test "transaction majority durable voter retains earlier entries and rejects competing branches and leaders" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    const barrier = try firstBarrier();
    const accepted = try decision(barrier, "accepted first-term decision");
    const conflict = try decision(barrier, "different bytes at the same position");
    var first_term: local.Head = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var host: Host = .{};
        var replica = host.replica(&store);
        const term = try replica.observe(try replica.current(), 1);
        const elected = try replica.vote(term, leader_a, null);
        const started = try replica.append(elected, barrier);
        first_term = try replica.append(started, accepted);
        try expectUnchanged(&replica, first_term, replica.append(started, conflict));
    }
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var host: Host = .{};
    var replica = host.replica(&store);
    try e.expectEqualDeep(first_term, try replica.current());
    const second_term = try replica.observe(first_term, 2);
    try e.expectEqual(@as(u64, 2), second_term.term);
    try e.expectEqual(@as(?t.Id, null), second_term.leader);
    try e.expectEqualDeep(@as(?projection.Entry, accepted), second_term.last);
    try e.expectEqualDeep(second_term, try replica.observe(first_term, 2));
    try expectUnchanged(&replica, second_term, replica.observe(second_term, 1));
    try expectUnchanged(&replica, second_term, replica.vote(second_term, leader_b, barrier));
    try expectUnchanged(&replica, second_term, replica.vote(second_term, leader_b, conflict));
    const stale = try decision(accepted, "old leader's delayed proposal");
    try expectUnchanged(&replica, second_term, replica.append(first_term, stale));
    try expectUnchanged(&replica, second_term, replica.append(second_term, stale));

    const elected = try replica.vote(second_term, leader_b, accepted);
    var missing_barrier = stale;
    missing_barrier.term = 2;
    missing_barrier.leader = leader_b;
    try expectUnchanged(&replica, elected, replica.append(elected, missing_barrier));
    var new_barrier = try extend(accepted);
    new_barrier.kind = .barrier;
    new_barrier.term = 2;
    new_barrier.leader = leader_b;
    var wrong_previous = new_barrier;
    wrong_previous.previous = try conflict.address();
    try expectUnchanged(&replica, elected, replica.append(elected, wrong_previous));
    var wrong_leader = new_barrier;
    wrong_leader.leader = leader_a;
    try expectUnchanged(&replica, elected, replica.append(elected, wrong_leader));
    var wrong_scope = new_barrier;
    wrong_scope.slot.scope.domain_id = @splat(99);
    try expectUnchanged(&replica, elected, replica.append(elected, wrong_scope));

    const started = try replica.append(elected, new_barrier);
    const latest = try decision(new_barrier, "second-term decision");
    const tip = try replica.append(started, latest);
    try e.expectEqualDeep(@as(?projection.Entry, latest), tip.last);
    try e.expectEqualDeep(@as(?projection.Entry, barrier), try replica.at(1));
    try e.expectEqualDeep(@as(?projection.Entry, accepted), try replica.at(2));
    try e.expectEqualDeep(@as(?projection.Entry, new_barrier), try replica.at(3));
    try e.expectEqualDeep(@as(?projection.Entry, latest), try replica.at(4));
    try e.expectEqualDeep(second_term, try replica.observe(first_term, 2));
    try e.expectEqualDeep(tip, try replica.current());
}

test "transaction majority durable voter binds the journal and rejects private generic transactions" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var host: Host = .{};
    var replica = host.replica(&store);
    const initial = try replica.current();
    const published = store.directory.slot;
    const key = "\x00rural/register-replica/1/head";
    const stream = "\x00rural/register-replica/1/log";
    const address = try store.stage(replica.access, "attempted local voter forgery");
    var request: t.Commit = .{
        .scope = config.scope,
        .epoch = config.epoch,
        .client = host.voter_id,
        .serial = 1,
        .reply = address,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = address }},
    };
    const forged_key = store.commit(replica.access, request);
    defer if (forged_key) |result| result.deinit(a) else |_| {};
    try e.expectError(error.AccessDenied, forged_key);
    request.expected = &.{};
    request.writes = &.{};
    request.facts = &.{.{ .stream = stream, .sequence = 1, .kind = 1, .schema = 1, .payload = address }};
    const forged_fact = store.commit(replica.access, request);
    defer if (forged_fact) |result| result.deinit(a) else |_| {};
    try e.expectError(error.AccessDenied, forged_fact);
    try e.expectEqualDeep(published, store.directory.slot);
    try e.expectEqualDeep(initial, try replica.current());

    const saved = try replica.observe(initial, 1);
    var wrong_scope = host.replica(&store);
    wrong_scope.access.scope.domain_id = @splat(99);
    try expectRejected(wrong_scope.current());
    var wrong_cluster_host: Host = .{ .cluster_id = @splat(99) };
    var wrong_cluster = wrong_cluster_host.replica(&store);
    try expectRejected(wrong_cluster.current());
    var wrong_voter_host: Host = .{ .voter_id = leader_a };
    var wrong_voter = wrong_voter_host.replica(&store);
    try expectRejected(wrong_voter.current());
    var unknown_host: Host = .{ .voter_id = @splat(99) };
    var unknown_voter = unknown_host.replica(&store);
    try expectRejected(unknown_voter.current());
    try e.expectEqualDeep(saved, try replica.current());
}

test "transaction majority durable voter rechecks a withdrawn callback at publication and replay" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var host: Host = .{};
    var replica = host.replica(&store);
    const term = try replica.observe(try replica.current(), 1);
    const published = store.directory.slot;
    host.withdraw_on_stage = true;
    try expectUnchanged(&replica, term, replica.vote(term, leader_a, null));
    try e.expect(host.withdrew);
    try e.expectEqualDeep(published, store.directory.slot);

    host.withdraw_on_stage = false;
    host.allow_mutation = true;
    const elected = try replica.vote(term, leader_a, null);
    try e.expectEqual(@as(?t.Id, leader_a), elected.leader);
    host.allow_mutation = false;
    try expectUnchanged(&replica, elected, replica.vote(term, leader_a, null));
}

fn expectReplyWindow(replica: *local.Replica, revision: u64, previous_floor: u64) !u64 {
    const window = try replica.store.clientWindow(replica.access);
    try e.expectEqual(revision, window.last);
    if (revision - 1 - previous_floor == replica.store.config.max_replies) {
        try e.expect(window.floor > previous_floor);
        try e.expect(window.floor < revision);
        try e.expect(window.floor - previous_floor <= 64);
    } else {
        try e.expectEqual(previous_floor, window.floor);
    }
    return window.floor;
}

fn observationLookup(replica: *local.Replica, initial: local.Head, term: local.Head) !t.Resolve {
    const key = "\x00rural/register-replica/1/head";
    const request: t.Commit = .{
        .scope = replica.access.scope,
        .client = replica.access.client,
        .epoch = replica.access.epoch,
        .serial = term.revision,
        .expected = &.{.{ .key = key, .generation = initial.revision, .address = initial.digest }},
        .writes = &.{.{ .key = key, .address = term.digest.? }},
        .facts = &.{.{ .stream = key, .sequence = term.revision, .kind = @intFromEnum(local.Kind.observe), .schema = 1, .payload = term.digest.? }},
        .reply = term.digest.?,
    };
    const raw = try tx.wire.encode(a, .{ .commit = request });
    defer a.free(raw);
    return .{ .scope = request.scope, .client = request.client, .serial = request.serial, .digest = tx.wire.digest(raw) };
}

test "transaction majority durable voter recycles full reply windows and replays retired events after restart" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var small_config = config;
    small_config.max_replies = 2;
    try tx.create(a, io, tmp.dir, leaf, small_config, &.{});
    const first = try firstBarrier();
    var next = try extend(first);
    next.term += 1;
    next.leader = leader_b;
    var initial: local.Head = undefined;
    var term: local.Head = undefined;
    var elected: local.Head = undefined;
    var accepted: local.Head = undefined;
    var tip: local.Head = undefined;
    var lookup: t.Resolve = undefined;
    var floor: u64 = 0;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, small_config);
        defer store.close();
        var host: Host = .{};
        var replica = host.replica(&store);
        replica.recycle_replies = true;
        initial = try replica.current();
        term = try replica.observe(initial, first.term);
        floor = try expectReplyWindow(&replica, term.revision, floor);
        lookup = try observationLookup(&replica, initial, term);
        const live = (try store.resolve(replica.access, lookup)) orelse return error.MissingVoterReceipt;
        defer live.deinit(a);

        elected = try replica.vote(term, first.leader, null);
        floor = try expectReplyWindow(&replica, elected.revision, floor);
        accepted = try replica.append(elected, first);
        floor = try expectReplyWindow(&replica, accepted.revision, floor);
        const observed = try replica.observe(accepted, next.term);
        floor = try expectReplyWindow(&replica, observed.revision, floor);
        const reelected = try replica.vote(observed, next.leader, first);
        floor = try expectReplyWindow(&replica, reelected.revision, floor);
        tip = try replica.append(reelected, next);
        floor = try expectReplyWindow(&replica, tip.revision, floor);
        try e.expect(floor >= accepted.revision);
    }

    var store = try tx.open(a, io, tmp.dir, leaf, small_config);
    defer store.close();
    var host: Host = .{};
    var replica = host.replica(&store);
    replica.recycle_replies = true;
    const published = store.directory.slot;
    try e.expectEqualDeep(tip, try replica.current());
    try e.expectEqualDeep(@as(?projection.Entry, first), try replica.at(first.index));
    try e.expectEqualDeep(@as(?projection.Entry, next), try replica.at(next.index));
    const retired = store.resolve(replica.access, lookup);
    defer if (retired) |reply| {
        if (reply) |result| result.deinit(a);
    } else |_| {};
    try e.expectError(error.Retired, retired);
    try e.expectEqualDeep(term, try replica.observe(initial, first.term));
    try e.expectEqualDeep(elected, try replica.vote(term, first.leader, null));
    try e.expectEqualDeep(accepted, try replica.append(elected, first));
    try expectUnchanged(&replica, tip, replica.observe(initial, next.term));
    try expectUnchanged(&replica, tip, replica.vote(term, next.leader, null));
    try e.expectEqualDeep(published, store.directory.slot);
    const window = try store.clientWindow(replica.access);
    try e.expectEqual(floor, window.floor);
    try e.expectEqual(tip.revision, window.last);
}

fn denyRetirement(_: *anyopaque, _: t.Id, request: t.Request) bool {
    return request != .retire;
}

test "transaction majority durable voter requires opt-in and transaction policy approval for reply retirement" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var small_config = config;
    small_config.max_replies = 1;
    try tx.create(a, io, tmp.dir, leaf, small_config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, small_config);
    defer store.close();
    var host: Host = .{};
    var replica = host.replica(&store);
    const term = try replica.observe(try replica.current(), 1);
    const published = store.directory.slot;
    try e.expectError(error.ReplayFull, replica.vote(term, leader_a, null));
    try e.expectEqualDeep(term, try replica.current());
    try e.expectEqualDeep(published, store.directory.slot);

    replica.recycle_replies = true;
    replica.access.policy.?.allow = denyRetirement;
    try e.expectError(error.AccessDenied, replica.vote(term, leader_a, null));
    try e.expectEqualDeep(term, try replica.current());
    try e.expectEqualDeep(published, store.directory.slot);
    const window = try store.clientWindow(replica.access);
    try e.expectEqual(@as(u64, 0), window.floor);
    try e.expectEqual(term.revision, window.last);

    replica.access.policy.?.allow = Host.allowTransaction;
    const elected = try replica.vote(term, leader_a, null);
    try e.expectEqual(@as(?t.Id, leader_a), elected.leader);
    try e.expectEqual(term.revision, try expectReplyWindow(&replica, elected.revision, 0));
}

const BaseWithdrawal = struct {
    armed: bool = false,
    withdrawn: bool = false,

    fn allow(ctx: *anyopaque, _: t.Id, request: t.Request) bool {
        const self: *const BaseWithdrawal = @ptrCast(@alignCast(ctx));
        return request != .commit or !self.withdrawn;
    }

    fn stage(ctx: *anyopaque, _: t.Id, _: usize) bool {
        const self: *BaseWithdrawal = @ptrCast(@alignCast(ctx));
        if (self.armed) self.withdrawn = true;
        return true;
    }
};

test "transaction majority durable voter rechecks transaction authorization withdrawn by staging" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var host: Host = .{};
    var base: BaseWithdrawal = .{};
    var replica = host.replica(&store);
    replica.access.policy = .{
        .context = &base,
        .allow = BaseWithdrawal.allow,
        .allow_inspect = Host.allowInspect,
        .allow_stage = BaseWithdrawal.stage,
    };
    const term = try replica.observe(try replica.current(), 1);
    const published = store.directory.slot;
    base.armed = true;
    try e.expectError(error.AccessDenied, replica.vote(term, leader_a, null));
    try e.expect(base.withdrawn);
    try e.expect(host.allow_mutation);
    try e.expectEqualDeep(term, try replica.current());
    try e.expectEqualDeep(published, store.directory.slot);
    base = .{};
    const elected = try replica.vote(term, leader_a, null);
    try e.expectEqual(@as(?t.Id, leader_a), elected.leader);
}
