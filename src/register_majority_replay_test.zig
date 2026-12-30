//! Native replays of the safety points in spec/tla/majority/RuralMajority.tla.
//! The fixture names authenticated provider attestations explicitly. The
//! durable vote journal, quorum accounting and projection writes are real.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const arena = @import("storage/arena.zig");
const majority = @import("storage/register_majority.zig");
const vote = @import("storage/register_vote.zig");
const projection = @import("storage/register_projection.zig");
const slots = @import("storage/transaction_slots.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const cluster: t.Id = @splat(18);
const candidate_a: t.Id = @splat(2);
const candidate_b: t.Id = @splat(3);
const voters = [_]majority.Voter{ voter(1), voter(2), voter(3), voter(4) };
const old: majority.Configuration = .{ .revision = 1, .current = voters[0..3] };
const joint: majority.Configuration = .{ .revision = 2, .current = old.current, .joint = voters[1..4] };
const control_config = config(30);
const control_client: t.Id = @splat(36);
const data_config = config(40);
const genesis = blk: {
    @setEvalBranchQuota(4000);
    break :blk arena.blake3Multihash("initial certified application cut");
};
const identity: tx.writer.Identity = .{
    .scope = data_config.scope,
    .epoch = data_config.epoch,
    .authority = data_config.authority,
    .max_replies = data_config.max_replies,
    .genesis = genesis,
};
const base: slots.Slot = .{
    .scope = identity.scope,
    .epoch = identity.epoch,
    .generation = 0,
    .descriptor = genesis,
    .previous = null,
};

fn voter(n: u8) majority.Voter {
    return .{ .id = @splat(n), .device = @splat(n + 50), .parent = @splat(n + 100), .tier_zero = true, .enrolled = true };
}

fn config(n: u8) tx.Config {
    return .{
        .scope = .{ .store_id = @splat(n), .tenant_id = @splat(10), .domain_id = @splat(11) },
        .epoch = 7,
        .authority = @splat(n + 4),
        .max_replies = 16,
    };
}

fn access(cfg: tx.Config, client: t.Id) tx.Access {
    return .{
        .scope = cfg.scope,
        .epoch = cfg.epoch,
        .authority = cfg.authority,
        .client = client,
        .read = true,
        .write = true,
        .maintain = true,
    };
}

const empty_log: vote.Position = .{ .index = 0, .term = 0 };
const Election = struct {
    access: tx.Access,
    digest: t.Digest,
    lost_reply: bool = false,

    fn check(ctx: *anyopaque, attempt: vote.Check) bool {
        const self: *const Election = @ptrCast(@alignCast(ctx));
        if (!self.access.scope.eql(attempt.scope) or self.access.epoch != attempt.epoch or
            !std.meta.eql(self.access.client, attempt.voter) or !std.meta.eql(cluster, attempt.cluster) or
            !std.meta.eql(self.digest, attempt.configuration)) return false;
        if (attempt.proposal) |proposal| {
            if (!std.meta.eql(empty_log, proposal.local)) return false;
            if (proposal.claim) |claim| {
                return old.contains(claim.candidate) and std.meta.eql(empty_log, claim.position);
            }
        }
        return true;
    }

    fn interrupt(ctx: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Election = @ptrCast(@alignCast(ctx));
        self.lost_reply = true;
        return error.InjectedLostIntersectingVoteReply;
    }

    fn journal(self: *Election, store: *tx.Store) vote.Journal {
        return .{
            .store = store,
            .access = self.access,
            .cluster = cluster,
            .voter = self.access.client,
            .configuration = self.digest,
            .policy = .{ .context = self, .allow = check },
        };
    }
};

test "transaction majority native MissingPersistentVote" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const first_claim: vote.Claim = .{ .candidate = candidate_a, .position = empty_log };
    const second_claim: vote.Claim = .{ .candidate = candidate_b, .position = empty_log };
    const digest = try old.digest();
    const cases = .{
        .{ "voter-1", config(21), voters[0].id, first_claim },
        .{ "voter-2", config(22), voters[1].id, first_claim },
        .{ "voter-3", config(23), voters[2].id, second_claim },
    };
    var before_intersecting: vote.Head = undefined;
    inline for (cases, 0..) |case, i| {
        const leaf, const cfg, const id, const claim = case;
        try tx.create(a, io, tmp.dir, leaf, cfg, &.{});
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        var election: Election = .{ .access = access(cfg, id), .digest = digest };
        const journal = election.journal(&store);
        const first_term = (try journal.observe(1, try journal.current(), 1, empty_log)).head;
        if (i == 0) {
            before_intersecting = first_term;
            store.hook = .{ .context = &election, .visit = Election.interrupt };
            try e.expectError(error.OutcomeUnknown, journal.vote(2, first_term, 1, empty_log, claim));
            try e.expect(election.lost_reply);
        } else {
            const receipt = try journal.vote(2, first_term, 1, empty_log, claim);
            try e.expectEqual(@as(?t.Id, claim.candidate), receipt.head.state.voted_for);
        }
    }

    // Reopen the intersecting voter after the persisted vote lost its reply.
    const leaf, const cfg, const id, _ = cases[0];
    var store = try tx.open(a, io, tmp.dir, leaf, cfg);
    defer store.close();
    var election: Election = .{ .access = access(cfg, id), .digest = digest };
    const recovered = election.journal(&store);
    const durable = try recovered.current();
    try e.expectEqual(@as(?t.Id, candidate_a), durable.state.voted_for);
    const retried = try recovered.vote(2, before_intersecting, 1, empty_log, first_claim);
    try e.expect(retried.replayed);
    try e.expectEqualDeep(durable, retried.head);
    try old.majority(&.{ id, voters[1].id });

    // The competing claim could win with voters 1 and 3 only if voter 1
    // forgot its term-1 vote. Restart preserves the actual deciding record.
    try e.expectError(error.AlreadyVoted, recovered.vote(3, durable, 1, empty_log, second_claim));
    try old.majority(&.{ id, voters[2].id });
    try e.expectError(error.NoMajority, old.majority(&.{voters[2].id}));
    try e.expectEqualDeep(durable, try recovered.current());
}

/// Fixture for the independently authenticated projection seam. Approval is
/// scoped to an exact claim and an explicit set of attested voter identities.
const Provider = struct {
    approved: ?majority.Claim = null,
    attested: [voters.len]t.Id = undefined,
    count: usize = 0,
    live: ?t.Hash = null,

    fn proofs(self: *Provider, entry: projection.Entry, ids: []const majority.Voter, buffer: []majority.Vote) ![]const majority.Vote {
        const claim = try entry.claim();
        self.approved = claim;
        self.count = ids.len;
        for (ids, 0..) |v, i| {
            self.attested[i] = v.id;
            buffer[i] = .{ .voter = v.id, .claim = claim };
        }
        return buffer[0..ids.len];
    }

    fn certified(ctx: *anyopaque, claim: majority.Claim, offered: []const majority.Vote) bool {
        const self: *const Provider = @ptrCast(@alignCast(ctx));
        const exact = self.approved orelse return false;
        if (!std.meta.eql(exact, claim) or offered.len != self.count) return false;
        for (offered, self.attested[0..self.count]) |proof, id| {
            if (!std.meta.eql(proof.voter, id) or !std.meta.eql(proof.claim, exact)) return false;
        }
        return true;
    }

    fn current(ctx: *anyopaque, entry: t.Hash) bool {
        const self: *const Provider = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.live, @as(?t.Hash, entry));
    }

    fn journal(self: *Provider, store: *tx.Store) !projection.Journal {
        return .{
            .store = store,
            .access = access(control_config, control_client),
            .cluster = cluster,
            .identity = identity,
            .initial = try old.digest(),
            .policy = .{ .context = self, .certified = certified, .current = current },
        };
    }

    fn install(self: *Provider, journal_: *projection.Journal, before: ?projection.Entry, entry: projection.Entry, cfg: majority.Configuration, after: ?majority.Configuration, ids: []const majority.Voter) !tx.Result {
        var buffer: [voters.len]majority.Vote = undefined;
        return journal_.install(before, entry, cfg, after, try self.proofs(entry, ids, &buffer));
    }
};

fn initial(provider: *Provider, journal: *projection.Journal) !projection.Entry {
    const barrier: projection.Entry = .{
        .cluster = cluster,
        .configuration = try old.digest(),
        .leader = candidate_a,
        .term = 1,
        .index = 1,
        .slot = base,
        .kind = .barrier,
    };
    const saved = try provider.install(journal, null, barrier, old, null, voters[0..2]);
    defer saved.deinit(a);
    try e.expect(!saved.replayed);
    return barrier;
}

fn extend(before: projection.Entry, kind: projection.Kind) !projection.Entry {
    var entry = before;
    entry.index += 1;
    entry.previous = try before.address();
    entry.kind = kind;
    entry.next = null;
    return entry;
}

fn dataWrite(before: projection.Entry) !projection.Entry {
    var entry = try extend(before, .decision);
    entry.slot.generation += 1;
    entry.slot.previous = before.slot.descriptor;
    entry.slot.descriptor = arena.blake3Multihash("first ordered application write");
    return entry;
}

fn newLeader(provider: *Provider, journal: *projection.Journal, before: projection.Entry) !projection.Entry {
    var barrier = try extend(before, .barrier);
    barrier.leader = candidate_b;
    barrier.term += 1;
    const saved = try provider.install(journal, before, barrier, old, null, voters[1..3]);
    defer saved.deinit(a);
    try e.expect(!saved.replayed);
    return barrier;
}

test "transaction majority native LocalOnlyAck" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "projection", control_config, &.{});
    var store = try tx.open(a, io, tmp.dir, "projection", control_config);
    defer store.close();
    var provider: Provider = .{};
    var journal = try provider.journal(&store);
    const barrier = try initial(&provider, &journal);
    const write = try dataWrite(barrier);
    try e.expectError(error.NoMajority, provider.install(&journal, barrier, write, old, null, voters[0..1]));
    try e.expectEqualDeep(barrier, (try journal.current()).?);
    try e.expectEqual(@as(u64, 1), store.directory.slot.generation);

    const receipt = try provider.install(&journal, barrier, write, old, null, voters[0..2]);
    defer receipt.deinit(a);
    try e.expect(!receipt.replayed);
    const retry = try provider.install(&journal, barrier, write, old, null, voters[0..2]);
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try e.expectEqual(receipt.generation, retry.generation);
    try e.expectEqualSlices(u8, receipt.bytes, retry.bytes);
    try e.expectEqualDeep(write, (try journal.current()).?);
}

test "transaction majority native UnilateralConfiguration" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "projection", control_config, &.{});
    var store = try tx.open(a, io, tmp.dir, "projection", control_config);
    defer store.close();
    var provider: Provider = .{};
    var journal = try provider.journal(&store);
    const barrier = try initial(&provider, &journal);
    const write = try dataWrite(barrier);
    const saved = try provider.install(&journal, barrier, write, old, null, voters[0..2]);
    defer saved.deinit(a);
    const moved = try newLeader(&provider, &journal, write);
    var enter = try extend(moved, .joint);
    enter.next = try joint.digest();

    // The production protocol separates the term barrier and joint entry.
    // Voters 1 and 2 have an old majority, but only voter 2 is in both sets.
    try old.majority(&.{ voters[0].id, voters[1].id });
    try e.expectError(error.NoMajority, provider.install(&journal, moved, enter, old, joint, voters[0..2]));
    try e.expectEqualDeep(moved, (try journal.current()).?);
    const changed = try provider.install(&journal, moved, enter, old, joint, voters[1..3]);
    defer changed.deinit(a);
    try e.expectEqualDeep(enter, (try journal.current()).?);
}

test "transaction majority native ExpiredTimeTakeover" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "projection", control_config, &.{});
    var store = try tx.open(a, io, tmp.dir, "projection", control_config);
    defer store.close();
    var provider: Provider = .{};
    var journal = try provider.journal(&store);
    const barrier = try initial(&provider, &journal);
    const stale = try dataWrite(barrier);
    const saved = try provider.install(&journal, barrier, stale, old, null, voters[0..2]);
    defer saved.deinit(a);

    // Independent authority has moved to claimant B at the same data
    // generation. The old locally projected entry is still durable.
    var moved = try extend(stale, .barrier);
    moved.leader = candidate_b;
    moved.term += 1;
    provider.live = try moved.address();
    const follower = journal.follower();
    try e.expectError(error.UnconfirmedPrefix, follower.current(follower.context, identity));
    try e.expectError(error.UnconfirmedPrefix, follower.acquire(follower.context, identity, stale.slot, @splat(60)));

    // Expiration alone adds no voter attestation to a competing barrier.
    var takeover = moved;
    takeover.leader = candidate_a;
    try e.expectError(error.NoMajority, provider.install(&journal, stale, takeover, old, null, &.{}));
    try e.expectEqualDeep(stale, (try journal.current()).?);

    const installed = try provider.install(&journal, stale, moved, old, null, voters[1..3]);
    defer installed.deinit(a);
    const active = try follower.current(follower.context, identity);
    try e.expectEqualDeep(stale.slot, active);
    try follower.acquire(follower.context, identity, active, @splat(61));
    defer follower.release(follower.context, identity, @splat(61));
    try e.expectError(error.ReadOnlyReplica, follower.decide(follower.context, identity, active, @splat(61), (try dataWrite(moved)).slot));
    try e.expectError(error.NoBarrier, provider.install(&journal, moved, try dataWriteWithOldLeader(moved), old, null, voters[0..2]));
    try e.expectEqualDeep(moved, (try journal.current()).?);
}

fn dataWriteWithOldLeader(before: projection.Entry) !projection.Entry {
    var entry = try dataWrite(before);
    entry.leader = candidate_a;
    entry.slot.descriptor = arena.blake3Multihash("old leader's unqualified successor");
    return entry;
}

fn expectProjected(journal: *projection.Journal, entry: projection.Entry) !void {
    try e.expectEqualDeep(entry, (try journal.current()).?);
    try e.expectEqual(entry.index, journal.store.directory.slot.generation);
}

fn installFresh(provider: *Provider, journal: *projection.Journal, before: projection.Entry, entry: projection.Entry, cfg: majority.Configuration, after: ?majority.Configuration, ids: []const majority.Voter) !void {
    const saved = try provider.install(journal, before, entry, cfg, after, ids);
    defer saved.deinit(a);
    try e.expect(!saved.replayed);
    try e.expectEqual(entry.index, saved.generation);
    try expectProjected(journal, entry);
}

test "transaction majority native two joint moves reject delayed votes and stale snapshots" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "projection", control_config, &.{});
    try tx.create(a, io, tmp.dir, "stale", control_config, &.{});
    var store = try tx.open(a, io, tmp.dir, "projection", control_config);
    defer store.close();
    var provider: Provider = .{};
    var journal = try provider.journal(&store);
    const first = try initial(&provider, &journal);
    const write = try dataWrite(first);
    const saved = try provider.install(&journal, first, write, old, null, voters[0..3]);
    defer saved.deinit(a);

    // Independent durable projection of the initial certified prefix. After
    // both moves it is a locally valid but stale snapshot of the same log.
    {
        var snapshot = try tx.open(a, io, tmp.dir, "stale", control_config);
        defer snapshot.close();
        var stale_journal = try provider.journal(&snapshot);
        const initial_cut = try initial(&provider, &stale_journal);
        try installFresh(&provider, &stale_journal, initial_cut, write, old, null, voters[0..3]);
    }

    const middle: majority.Configuration = .{ .revision = 3, .current = voters[1..4] };
    const joint_back: majority.Configuration = .{ .revision = 4, .current = middle.current, .joint = old.current };
    const final: majority.Configuration = .{ .revision = 5, .current = old.current };
    const rosters = [_]majority.Configuration{ old, joint, middle, joint_back, final };
    const leaders = [_]t.Id{ candidate_b, candidate_a };

    var tip = write;
    // Keep an authentic earlier vote with the same voter ID as a future
    // proof. The first is from the initial decision, the second is joint.
    const voter_id = voters[1].id;
    var delayed: majority.Vote = .{ .voter = voter_id, .claim = try write.claim() };
    for (leaders, 0..) |leader, i| {
        const current = rosters[2 * i];
        const together = rosters[2 * i + 1];
        const next = rosters[2 * i + 2];
        const old_only = if (i == 0) voters[0..2] else voters[2..4];
        const new_only = if (i == 0) voters[2..4] else voters[0..2];
        const previous_leader = tip.leader;

        provider.live = try tip.address();
        const follower = journal.follower();
        const life: t.Id = @splat(@as(u8, @intCast(65 + i)));
        try follower.acquire(follower.context, identity, tip.slot, life);
        errdefer follower.release(follower.context, identity, life);
        try e.expect(try follower.check(follower.context, identity, tip.slot, life));

        var barrier = try extend(tip, .barrier);
        barrier.configuration = try current.digest();
        barrier.term += 1;
        barrier.leader = leader;
        var competing = barrier;
        competing.leader = previous_leader;
        try e.expectError(error.NoMajority, provider.install(&journal, tip, competing, current, null, old_only[0..1]));
        try expectProjected(&journal, tip);

        provider.live = try barrier.address();
        // Authority moved ahead of this local projection. Even at the same
        // data slot the previous life cannot keep reading.
        try e.expectError(error.UnconfirmedPrefix, follower.check(follower.context, identity, tip.slot, life));
        try installFresh(&provider, &journal, tip, barrier, current, null, current.current);
        try e.expectEqualDeep(tip.slot, try follower.current(follower.context, identity));
        try e.expect(!try follower.check(follower.context, identity, tip.slot, life));
        follower.release(follower.context, identity, life);

        competing = try extend(barrier, .barrier);
        competing.leader = previous_leader;
        try e.expectError(error.StaleTerm, provider.install(&journal, barrier, competing, current, null, current.current));

        var enter = try extend(barrier, .joint);
        enter.next = try together.digest();
        var buffer: [voters.len]majority.Vote = undefined;
        const offered = try provider.proofs(enter, voters[0..3], &buffer);
        buffer[1] = delayed;
        try e.expectEqual(voter_id, buffer[1].voter);
        try e.expectError(error.MismatchedVote, journal.install(barrier, enter, current, together, offered));
        try e.expectError(error.NoMajority, provider.install(&journal, barrier, enter, current, together, old_only));
        try e.expectError(error.NoMajority, provider.install(&journal, barrier, enter, current, together, new_only));
        try expectProjected(&journal, barrier);
        try installFresh(&provider, &journal, barrier, enter, current, together, voters[0..3]);
        delayed = .{ .voter = voter_id, .claim = try enter.claim() };

        var leave = try extend(enter, .finish);
        leave.configuration = try together.digest();
        leave.next = try next.digest();
        try e.expectError(error.NoMajority, provider.install(&journal, enter, leave, together, next, old_only));
        try e.expectError(error.NoMajority, provider.install(&journal, enter, leave, together, next, new_only));
        try expectProjected(&journal, enter);
        try installFresh(&provider, &journal, enter, leave, together, next, voters[0..3]);
        tip = leave;
    }
    try e.expectEqual(@as(u64, 3), tip.term);
    try e.expectEqual(candidate_a, tip.leader);
    try e.expectEqualDeep(write.slot, tip.slot);

    var subsequent = try dataWrite(tip);
    subsequent.configuration = try final.digest();
    subsequent.slot.descriptor = arena.blake3Multihash("write after both joint transitions");
    try installFresh(&provider, &journal, tip, subsequent, final, null, final.current);

    const exact = try provider.install(&journal, first, write, old, null, voters[0..3]);
    defer exact.deinit(a);
    try e.expect(exact.replayed);
    try e.expectEqual(saved.generation, exact.generation);
    try e.expectEqualSlices(u8, saved.bytes, exact.bytes);
    try expectProjected(&journal, subsequent);

    provider.live = try subsequent.address();
    var snapshot = try tx.open(a, io, tmp.dir, "stale", control_config);
    defer snapshot.close();
    var stale_journal = try provider.journal(&snapshot);
    try expectProjected(&stale_journal, write);
    const stale_follower = stale_journal.follower();
    try e.expectError(error.UnconfirmedPrefix, stale_follower.current(stale_follower.context, identity));
    try e.expectError(error.UnconfirmedPrefix, stale_follower.acquire(stale_follower.context, identity, write.slot, @splat(75)));
    const live_follower = journal.follower();
    try e.expectEqualDeep(subsequent.slot, try live_follower.current(live_follower.context, identity));
}

// Voter mask, admission at joint, finish and the next stable barrier.
const joint_vectors =
    // BEGIN VECTORS
    \\0 0 0 0
    \\1 0 0 0
    \\2 0 0 0
    \\3 0 0 0
    \\4 0 0 0
    \\5 0 0 0
    \\6 1 1 1
    \\7 1 1 0
    \\8 0 0 0
    \\9 0 0 0
    \\10 0 0 1
    \\11 1 1 0
    \\12 0 0 1
    \\13 1 1 0
    \\14 1 1 1
    \\15 1 1 0
    // END VECTORS
;

// Authenticate the three named positions in the fixture. The real projection
// and private control store decide which of the offered voter sets qualify.
const JointAuthority = struct {
    claims: [3]majority.Claim,

    fn certified(ctx: *anyopaque, claim: majority.Claim, offered: []const majority.Vote) bool {
        const self: *const JointAuthority = @ptrCast(@alignCast(ctx));
        for (offered) |proof| if (!std.meta.eql(proof.claim, claim)) return false;
        for (self.claims) |expected| if (std.meta.eql(expected, claim)) return true;
        return false;
    }

    fn current(ctx: *anyopaque, address: t.Hash) bool {
        const self: *const JointAuthority = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.claims[2].entry, address);
    }
};

test "transaction majority joint prefix matches Bend2 for all voter subsets on each certificate" {
    const next: majority.Configuration = .{ .revision = 3, .current = joint.joint.? };
    const barrier: projection.Entry = .{
        .cluster = cluster,
        .configuration = try old.digest(),
        .leader = candidate_a,
        .term = 1,
        .index = 1,
        .slot = base,
        .kind = .barrier,
    };
    var enter = try extend(barrier, .joint);
    enter.next = try joint.digest();
    var leave = try extend(enter, .finish);
    leave.configuration = try joint.digest();
    leave.next = try next.digest();
    var tip = try extend(leave, .barrier);
    tip.configuration = try next.digest();
    tip.term = 2;
    tip.leader = candidate_b;
    var authority = JointAuthority{ .claims = .{ try enter.claim(), try leave.claim(), try tip.claim() } };
    var batch = [_]projection.CertifiedEntry{
        .{ .entry = barrier, .configuration = old },
        .{ .entry = enter, .configuration = old, .after = joint },
        .{ .entry = leave, .configuration = joint, .after = next },
        .{ .entry = tip, .configuration = next },
    };
    var rows = std.mem.tokenizeScalar(u8, joint_vectors, '\n');
    for (0..16) |mask| {
        var fields = std.mem.tokenizeScalar(u8, rows.next() orelse return error.MissingRow, ' ');
        try e.expectEqual(mask, try std.fmt.parseInt(usize, fields.next().?, 10));
        for (0..3) |challenged| {
            const accepted = try std.fmt.parseInt(u1, fields.next().?, 10) == 1;
            var evidence: [3][voters.len]majority.Vote = undefined;
            for (authority.claims, 0..) |claim, i| {
                // Voters two and three qualify in both configurations.
                const selected: usize = if (i == challenged) mask else 6;
                var count: usize = 0;
                for (voters, 0..) |v, bit| {
                    if ((selected >> @intCast(bit)) & 1 == 0) continue;
                    evidence[i][count] = .{ .voter = v.id, .claim = claim };
                    count += 1;
                }
                batch[i + 1].proofs = evidence[i][0..count];
            }

            var tmp = e.tmpDir(.{});
            defer tmp.cleanup();
            try tx.create(a, io, tmp.dir, "control", control_config, &.{});
            var store = try tx.open(a, io, tmp.dir, "control", control_config);
            defer store.close();
            var journal: projection.Journal = .{
                .store = &store,
                .access = access(control_config, control_client),
                .identity = identity,
                .cluster = cluster,
                .initial = try old.digest(),
                .policy = .{ .context = &authority, .certified = JointAuthority.certified, .current = JointAuthority.current },
            };
            const original = store.directory.slot;
            if (accepted) {
                try e.expectEqual(batch.len, try journal.applyReconfigured(null, &batch));
                const committed = store.directory.slot;
                try e.expectEqualDeep(tip, (try journal.current()).?);
                try e.expectEqual(0, try journal.applyReconfigured(null, &batch));
                try e.expectEqualDeep(committed, store.directory.slot);
            } else {
                const expected = if (challenged == 2 and mask & 1 != 0) error.UnknownVoter else error.NoMajority;
                try e.expectError(expected, journal.applyReconfigured(null, &batch));
                try e.expectEqualDeep(original, store.directory.slot);
                try e.expect(try journal.current() == null);
            }
        }
        try e.expect(fields.next() == null);
    }
    try e.expect(rows.next() == null);
}

// Capacity, length, retired floor, durable generation after all decisions.
const projection_vectors =
    // BEGIN PROJECTION VECTORS
    \\1 3 2 5
    \\3 3 0 3
    \\3 4 3 5
    \\3 7 6 9
    \\65 67 64 68
    // END PROJECTION VECTORS
;

fn projectionHistory(items: []projection.CertifiedEntry) !void {
    var last: projection.Entry = .{
        .cluster = cluster,
        .configuration = try old.digest(),
        .leader = candidate_a,
        .term = 1,
        .index = 1,
        .slot = base,
        .kind = .barrier,
    };
    for (items, 0..) |*item, i| {
        if (i != 0) {
            last = try extend(last, .barrier);
            last.term += 1;
        }
        item.* = .{ .entry = last, .configuration = old };
    }
}

fn includesPage(ctx: *anyopaque, end: majority.Claim, later: majority.Claim) bool {
    const provider: *const Provider = @ptrCast(@alignCast(ctx));
    return std.meta.eql(provider.approved, @as(?majority.Claim, end)) and
        end.index == 64 and later.index == 67 and Provider.current(ctx, later.entry);
}

test "transaction majority private receipt floors match Bend2 on both sides of page and retention limits" {
    var rows = std.mem.tokenizeScalar(u8, projection_vectors, '\n');
    var count: usize = 0;
    while (rows.next()) |row| {
        var fields = std.mem.tokenizeScalar(u8, row, ' ');
        const capacity = try std.fmt.parseInt(u64, fields.next().?, 10);
        const length = try std.fmt.parseInt(usize, fields.next().?, 10);
        const floor = try std.fmt.parseInt(u64, fields.next().?, 10);
        const generation = try std.fmt.parseInt(u64, fields.next().?, 10);
        try e.expect(fields.next() == null);
        count += 1;

        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        var cfg = control_config;
        cfg.max_replies = capacity;
        try tx.create(a, io, tmp.dir, "control", cfg, &.{});
        var history: [67]projection.CertifiedEntry = undefined;
        const items = history[0..length];
        try projectionHistory(items);
        const live = items[length - 1].entry;
        var provider = Provider{ .live = try live.address() };
        var votes: [2]majority.Vote = undefined;
        var before: ?projection.Entry = null;
        const start: usize = if (length > projection.Journal.max_prefix) projection.Journal.max_prefix else 0;
        if (start != 0) {
            var store = try tx.open(a, io, tmp.dir, "control", cfg);
            defer store.close();
            var journal = try provider.journal(&store);
            journal.policy.includes = includesPage;
            journal.recycle_replies = true;
            const end = &items[start - 1];
            end.proofs = try provider.proofs(end.entry, voters[0..2], &votes);
            try e.expectEqual(start, try journal.applyPage(null, items[0..start], live));
            try e.expectEqual(0, try journal.applyPage(null, items[0..start], live));
            const follower = journal.follower();
            try e.expectError(error.UnconfirmedPrefix, follower.current(follower.context, identity));
            before = end.entry;
        }

        items[length - 1].proofs = try provider.proofs(live, voters[0..2], &votes);
        {
            var store = try tx.open(a, io, tmp.dir, "control", cfg);
            defer store.close();
            var journal = try provider.journal(&store);
            journal.recycle_replies = true;
            try e.expectError(error.ProjectionOnly, journal.install(null, items[0].entry, old, null, &votes));
            try e.expectEqual(length - start, try journal.applyReconfigured(before, items[start..]));
        }
        var reopened = try tx.open(a, io, tmp.dir, "control", cfg);
        defer reopened.close();
        var journal = try provider.journal(&reopened);
        journal.recycle_replies = true;
        const selected = reopened.directory.slot;
        try e.expectEqual(generation, selected.generation);
        const window = try reopened.clientWindow(journal.access);
        try e.expectEqual(length, window.last);
        try e.expectEqual(floor, window.floor);
        try e.expectEqualDeep(live, (try journal.current()).?);
        try e.expectEqual(0, try journal.applyReconfigured(before, items[start..]));
        try e.expectEqualDeep(selected, reopened.directory.slot);
        const follower = journal.follower();
        try e.expectEqualDeep(live.slot, try follower.current(follower.context, identity));
    }
    try e.expectEqual(5, count);
}

test "transaction majority private receipt retirement requires opt in and surviving authority after capacity admission" {
    const Guard = struct {
        provider: *Provider,
        retirements: usize = 0,

        fn admit(ctx: *anyopaque, proposal: @import("storage/transaction_space.zig").Proposal) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (proposal.kind == .retire) {
                self.retirements += 1;
                if (self.retirements == 1) self.provider.live = null;
            }
            return true;
        }
    };
    var items: [3]projection.CertifiedEntry = undefined;
    try projectionHistory(&items);
    const tip = items[2].entry;
    var provider = Provider{ .live = try tip.address() };
    var guard = Guard{ .provider = &provider };
    var cfg = control_config;
    cfg.max_replies = 2;
    cfg.space = .{ .context = &guard, .admit = Guard.admit };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "control", cfg, &.{});
    var store = try tx.open(a, io, tmp.dir, "control", cfg);
    defer store.close();
    var journal = try provider.journal(&store);
    var votes: [2]majority.Vote = undefined;
    items[2].proofs = try provider.proofs(tip, voters[0..2], &votes);
    try e.expectError(error.ReplayFull, journal.applyReconfigured(null, &items));
    try e.expectEqual(0, guard.retirements);
    const slot = store.directory.slot;
    try e.expectEqual(2, slot.generation);
    journal.recycle_replies = true;
    try e.expectError(error.AccessDenied, journal.applyReconfigured(null, &items));
    try e.expectEqual(1, guard.retirements);
    try e.expectEqualDeep(slot, store.directory.slot);
    try e.expectEqual(0, (try store.clientWindow(journal.access)).floor);
    try e.expectEqualDeep(items[1].entry, (try journal.current()).?);
    provider.live = try tip.address();
    try e.expectEqual(1, try journal.applyReconfigured(null, &items));
    try e.expectEqual(2, guard.retirements);
    try e.expectEqual(2, (try store.clientWindow(journal.access)).floor);
    try e.expectEqualDeep(tip, (try journal.current()).?);
    try e.expectEqual(0, try journal.applyReconfigured(null, &items));
    try e.expectEqual(2, guard.retirements);
}

test "transaction majority private receipt retirement leaves other clients' replies available" {
    var items: [3]projection.CertifiedEntry = undefined;
    try projectionHistory(&items);
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = control_config;
    cfg.max_replies = 2;
    try tx.create(a, io, tmp.dir, "control", cfg, &.{});
    var store = try tx.open(a, io, tmp.dir, "control", cfg);
    defer store.close();
    const other = access(cfg, @splat(79));
    const reply = "unrelated application result";
    const hash = arena.blake3Multihash(reply);
    const request = t.Commit{
        .scope = cfg.scope,
        .epoch = cfg.epoch,
        .client = other.client,
        .serial = 1,
        .writes = &.{.{ .key = "application", .address = hash }},
        .expected = &.{.{ .key = "application", .generation = 0 }},
        .reply = hash,
    };
    const accepted = try store.commitWithReply(other, request, reply);
    defer accepted.deinit(a);
    var provider = Provider{ .live = try items[2].entry.address() };
    var votes: [2]majority.Vote = undefined;
    items[2].proofs = try provider.proofs(items[2].entry, voters[0..2], &votes);
    var journal = try provider.journal(&store);
    journal.recycle_replies = true;
    try e.expectError(error.ReplayFull, journal.applyReconfigured(null, &items));
    try e.expectEqualDeep(items[0].entry, (try journal.current()).?);
    try e.expectEqual(0, (try store.clientWindow(journal.access)).floor);
    try e.expectEqual(0, (try store.clientWindow(other)).floor);
    const retry = try store.commitWithReply(other, request, reply);
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try e.expectEqualSlices(u8, accepted.bytes, retry.bytes);
}

test "transaction majority private receipt retirement rejects an unrelated full window with the same last serial" {
    var items: [2]projection.CertifiedEntry = undefined;
    try projectionHistory(&items);
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = control_config;
    cfg.max_replies = 1;
    try tx.create(a, io, tmp.dir, "control", cfg, &.{});
    var store = try tx.open(a, io, tmp.dir, "control", cfg);
    defer store.close();
    var provider = Provider{ .live = try items[1].entry.address() };
    var journal = try provider.journal(&store);
    var votes: [2]majority.Vote = undefined;
    items[1].proofs = try provider.proofs(items[1].entry, voters[0..2], &votes);
    try e.expectError(error.ReplayFull, journal.applyReconfigured(null, &items));
    _ = try store.retire(journal.access, .{ .scope = cfg.scope, .client = control_client, .expected_floor = 0, .through = 1 });

    const other = access(cfg, @splat(79));
    const reply = "result of a different serial one";
    const hash = arena.blake3Multihash(reply);
    const request = t.Commit{
        .scope = cfg.scope,
        .epoch = cfg.epoch,
        .client = other.client,
        .serial = 1,
        .writes = &.{.{ .key = "application", .address = hash }},
        .expected = &.{.{ .key = "application", .generation = 0 }},
        .reply = hash,
    };
    const accepted = try store.commitWithReply(other, request, reply);
    defer accepted.deinit(a);
    const before = store.directory.slot;
    journal.access = other;
    journal.recycle_replies = true;
    try e.expectError(error.OperationConflict, journal.applyReconfigured(null, &items));
    try e.expectEqualDeep(before, store.directory.slot);
    try e.expectEqual(0, (try store.clientWindow(other)).floor);
    const retry = try store.commitWithReply(other, request, reply);
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try e.expectEqualSlices(u8, accepted.bytes, retry.bytes);
}
