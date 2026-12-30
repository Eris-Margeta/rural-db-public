//! Only the first coordinator creates an original transaction. It keeps
//! an entry and a receipt digest after the temporary source disappears.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const witness_journal = @import("storage/writer_witness.zig");
const restore = @import("storage/restore_object.zig");
const log = @import("service/register_consensus.zig");
const m = log.majority;
const t = tx.types;

const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

pub const voters = [_]m.Voter{ voter(1), voter(2), voter(3) };
pub const roster: m.Configuration = .{ .revision = 1, .current = &voters };
pub const cluster: t.Id = @splat(22);

const origin_leaf = "source";
const follower_leaf = "follower";
const control_leaf = "projection";
const witness_leaf = "fixture-authority";
const reply_bytes = "earlier-term decision" ** 512;
const decision_key = "accepted/first";

const data_config = config(30);
const control_config = config(40);
const witness_config = config(50);
const data_access = access(data_config, 34);
const control_access = access(control_config, 44);
const witness_access = access(witness_config, 54);

fn voter(id: u8) m.Voter {
    return .{ .id = @splat(id), .device = @splat(id + 100), .parent = @splat(id + 110), .tier_zero = true, .enrolled = true };
}

fn config(id: u8) tx.Config {
    return .{
        .scope = .{ .store_id = @splat(id), .tenant_id = @splat(id + 1), .domain_id = @splat(id + 2) },
        .epoch = 1,
        .authority = @splat(id + 3),
        .max_replies = 32,
    };
}

fn access(cfg: tx.Config, client: u8) tx.Access {
    return .{
        .scope = cfg.scope,
        .epoch = cfg.epoch,
        .client = @splat(client),
        .authority = cfg.authority,
        .read = true,
        .write = true,
        .maintain = true,
    };
}

fn permitFixtureOwner(_: *anyopaque, attempt: witness_journal.Attempt) bool {
    return attempt.operation != .acquire or attempt.previous_life == null;
}

fn newWitness(store: *tx.Store, identity: tx.writer.Identity) !witness_journal.Witness {
    return witness_journal.Witness.init(store, witness_access, identity, .{
        .context = store,
        .allow = permitFixtureOwner,
    });
}

fn withWriter(authority: tx.writer.Authority) tx.Config {
    var result = data_config;
    result.writer = authority;
    return result;
}

const reply_address = blk: {
    @setEvalBranchQuota(2_000_000);
    break :blk @import("storage/arena.zig").blake3Multihash(reply_bytes);
};
const transaction: t.Commit = .{
    .scope = data_config.scope,
    .epoch = data_config.epoch,
    .client = data_access.client,
    .serial = 1,
    .reply = reply_address,
    .expected = &.{.{ .key = decision_key, .generation = 0 }},
    .writes = &.{.{ .key = decision_key, .address = reply_address }},
};

fn resolveRequest() !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = transaction });
    defer a.free(raw);
    return .{ .scope = transaction.scope, .client = transaction.client, .serial = transaction.serial, .digest = tx.wire.digest(raw) };
}

const CatchUp = struct {
    identity: tx.writer.Identity,
    reads: usize = 0,

    fn allow(context: *anyopaque, identity: tx.writer.Identity, _: t.Hash) bool {
        const self: *CatchUp = @ptrCast(@alignCast(context));
        self.reads += 1;
        return std.meta.eql(self.identity, identity);
    }
};

pub const Reference = [log.Entry.encoded_size + @sizeOf(t.Hash)]u8;
const reference_leaf = "expectation";
const arena = @import("storage/arena.zig");
const slots = @import("storage/transaction_slots.zig");
pub const transfer_budget: restore.Budget = .{ .objects = 128, .bytes = 4 << 20 };

/// Exists only during the first round in a fresh temporary directory.
/// The owner retains only the proposed metadata and a receipt digest.
pub const Origin = struct {
    journal: tx.Store = undefined,
    witness: witness_journal.Witness = undefined,
    copy: tx.Donor = undefined,
    budget: restore.Budget = transfer_budget,
    identity: tx.writer.Identity = undefined,
    target: slots.Slot = undefined,

    fn allow(ctx: *anyopaque, identity: tx.writer.Identity, target: slots.Slot, _: t.Hash) bool {
        const self: *const Origin = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.identity, identity) and std.meta.eql(self.target, target);
    }

    pub fn create(self: *Origin, dir: std.Io.Dir) !Reference {
        try tx.createProtected(a, io, dir, origin_leaf, data_config, &.{});
        try tx.create(a, io, dir, witness_leaf, witness_config, &.{});
        const local = try tx.inspectProtected(a, io, dir, origin_leaf, data_config);
        self.identity = local.identity;
        self.journal = try tx.open(a, io, dir, witness_leaf, witness_config);
        errdefer self.journal.close();
        self.witness = try newWitness(&self.journal, self.identity);
        try self.witness.enroll();
        const cfg = withWriter(self.witness.authority());
        const digest = blk: {
            var origin = try tx.open(a, io, dir, origin_leaf, cfg);
            defer origin.close();
            try testing.expectEqual(transaction.reply, try origin.stage(data_access, reply_bytes));
            const receipt = try origin.commit(data_access, transaction);
            defer receipt.deinit(a);
            try testing.expect(!receipt.replayed);
            try testing.expectEqual(1, receipt.generation);
            self.target = origin.directory.slot;
            break :blk arena.blake3Multihash(receipt.bytes);
        };
        var decision = try genesis(self.identity);
        decision.previous = try decision.address();
        decision.index = 2;
        decision.slot = self.target;
        decision.kind = .decision;
        const reference = try decision.encode() ++ digest;
        self.copy = try tx.Donor.open(a, io, dir, origin_leaf, cfg, .{
            .context = self,
            .identity = self.identity,
            .target = self.target,
            .allow = allow,
            .budget = &self.budget,
        });
        return reference;
    }

    pub fn close(self: *Origin) void {
        self.copy.close();
        self.journal.close();
    }
};

fn genesis(identity: tx.writer.Identity) !log.Entry {
    return .{
        .cluster = cluster,
        .configuration = try roster.digest(),
        .term = 1,
        .leader = voters[0].id,
        .index = 1,
        .slot = .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null },
        .kind = .barrier,
    };
}

pub const Fixture = struct {
    identity: tx.writer.Identity,
    barrier: log.Entry,
    decision: log.Entry,
    tip: log.Entry,
    fresh: log.Entry,
    digest: t.Hash,

    pub fn open(dir: std.Io.Dir, initial: ?Reference) !Fixture {
        if (initial) |bytes| {
            try tx.createProtected(a, io, dir, follower_leaf, data_config, &.{});
            try tx.create(a, io, dir, control_leaf, control_config, &.{});
            try dir.writeFile(io, .{ .sub_path = reference_leaf, .data = &bytes, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
        }
        var storage: [@sizeOf(Reference) + 1]u8 = undefined;
        const raw = try dir.readFile(io, reference_leaf, &storage);
        if (raw.len != @sizeOf(Reference)) return error.BadReference;
        const decision = try log.Entry.decode(raw[0..log.Entry.encoded_size]);
        const follower = try tx.inspectProtected(a, io, dir, follower_leaf, data_config);
        const barrier = try genesis(follower.identity);
        if (decision.kind != .decision or decision.index != 2 or decision.term != 1 or !std.meta.eql(decision.leader, barrier.leader) or
            !std.meta.eql(decision.cluster, cluster) or !std.meta.eql(decision.configuration, barrier.configuration) or
            !std.meta.eql(decision.previous, @as(?t.Hash, try barrier.address())) or !decision.slot.scope.eql(follower.identity.scope) or
            decision.slot.epoch != follower.identity.epoch or decision.slot.generation != 1 or
            !std.meta.eql(decision.slot.previous, @as(?t.Hash, follower.identity.genesis))) return error.BadReference;
        if (initial != null or follower.slot.generation == 0) try testing.expectEqualDeep(barrier.slot, follower.slot) else try testing.expectEqualDeep(decision.slot, follower.slot);
        var tip = decision;
        tip.index = 3;
        tip.previous = try decision.address();
        tip.term = 2;
        tip.leader = voters[1].id;
        tip.kind = .barrier;
        var fresh = tip;
        fresh.index = 4;
        fresh.previous = try tip.address();
        fresh.term = 3;
        fresh.leader = voters[0].id;
        return .{ .identity = follower.identity, .barrier = barrier, .decision = decision, .tip = tip, .fresh = fresh, .digest = storage[log.Entry.encoded_size..][0..34].* };
    }

    pub fn receive(self: *const Fixture, dir: std.Io.Dir, voter_store: log.replica.Replica, prior: log.replica.Head, channel: restore.Stream) !log.replica.Head {
        var policy = CatchUp{ .identity = self.identity };
        var budget = transfer_budget;
        const head = try voter_store.receive(prior, self.decision, .{
            .parent = dir,
            .leaf = follower_leaf,
            .config = data_config,
            .inputs = .{
                .context = &policy,
                .allow = CatchUp.allow,
                .budget = &budget,
                .remote = .{ .identity = self.identity, .target = self.decision.slot, .source = channel },
            },
        });
        // A retry can have every byte locally or a durable acceptance.
        // Fresh transfers check their object counts at the stream.
        try self.checkInactive(dir);
        return head;
    }

    pub fn checkInactive(self: *const Fixture, dir: std.Io.Dir) !void {
        const after = try tx.inspectProtected(a, io, dir, follower_leaf, data_config);
        try testing.expectEqualDeep(self.identity, after.identity);
        try testing.expectEqualDeep(self.barrier.slot, after.slot);
    }

    pub fn repair(self: *const Fixture, dir: std.Io.Dir, owner: anytype, peers: []const t.Id, target: log.replica.Replica, channel: restore.Stream) !void {
        const before = try target.current();
        try testing.expectEqual(3, before.revision);
        try testing.expectEqualDeep(@as(?log.Entry, self.barrier), before.last);
        try testing.expectEqualDeep(@as(?t.Id, self.barrier.leader), before.leader);
        try testing.expectEqual(@as(?log.Entry, null), try target.historyAt(self.decision.index));
        try self.checkInactive(dir);

        var policy = CatchUp{ .identity = self.identity };
        var budget = transfer_budget;
        const inputs = [_]tx.CatchUp{.{
            .context = &policy,
            .allow = CatchUp.allow,
            .budget = &budget,
            .remote = .{ .identity = self.identity, .target = self.decision.slot, .source = channel },
        }};
        var request = log.Repair{
            .target = target,
            .peers = peers,
            .tip = self.tip,
            .limit = 1,
            .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
            .inputs = &inputs,
        };
        try testing.expectError(error.CatchUpRequired, log.repair(owner, request));
        try self.checkLearned(target, 4, self.decision);
        try testing.expectEqual(@as(?log.Entry, null), try target.historyAt(self.tip.index));
        try self.checkInactive(dir);

        const reads = policy.reads;
        try testing.expect(reads > 0);
        request.inputs = &.{};
        try testing.expectEqual(1, try log.repair(owner, request));
        try self.checkLearned(target, 5, self.tip);
        try testing.expectEqualDeep(@as(?log.Entry, self.decision), try target.historyAt(self.decision.index));
        try testing.expectEqualDeep(@as(?log.Entry, self.barrier), try target.at(self.barrier.index));
        try testing.expectEqual(@as(?log.Entry, null), try target.at(self.decision.index));

        const completed = try target.current();
        const control = target.store.directory.slot;
        request.inputs = &inputs;
        try testing.expectEqual(0, try log.repair(owner, request));
        try testing.expectEqual(reads, policy.reads);
        try testing.expectEqualDeep(completed, try target.current());
        try testing.expectEqualDeep(control, target.store.directory.slot);
        try testing.expectError(error.WriterRequired, tx.open(a, io, dir, follower_leaf, data_config));
        try self.checkInactive(dir);
    }

    pub fn checkLearned(self: *const Fixture, target: log.replica.Replica, revision: u64, entry: log.Entry) !void {
        const head = try target.current();
        try testing.expect(head.learned);
        try testing.expectEqual(revision, head.revision);
        try testing.expectEqual(revision, target.store.directory.slot.generation);
        try testing.expectEqual(self.tip.term, head.term);
        try testing.expectEqual(@as(?t.Id, null), head.leader);
        try testing.expectEqualDeep(@as(?log.Entry, entry), head.last);
        try testing.expectEqualDeep(@as(?log.Entry, entry), try target.historyAt(entry.index));
        try testing.expectEqual(@as(?log.Entry, null), try target.at(entry.index));
    }

    pub fn staged(dir: std.Io.Dir, plan: tx.Donor.Plan) !tx.Donor {
        return tx.Donor.openStaged(a, io, dir, follower_leaf, data_config, plan);
    }

    const floor_leaf = "floor";
    const floor_config = config(76);
    const floor_access = access(floor_config, 80);

    fn projection(self: *const Fixture, control: *tx.Store, policy: log.Policy) log.Journal {
        return .{
            .store = control,
            .access = control_access,
            .cluster = cluster,
            .identity = self.identity,
            .initial = self.barrier.configuration,
            .policy = policy,
            .recycle_replies = true,
        };
    }

    /// The original coordinator is the only one allowed to enroll. Both
    /// subsequent processes have to reopen this separate durable store.
    pub fn enroll(self: *const Fixture, dir: std.Io.Dir, policy: log.Policy) !void {
        try tx.create(a, io, dir, floor_leaf, floor_config, &.{});
        var store = try tx.open(a, io, dir, floor_leaf, floor_config);
        defer store.close();
        var keeper = log.Keeper{ .store = &store, .access = floor_access };
        var control = try tx.open(a, io, dir, control_leaf, control_config);
        defer control.close();
        var journal = self.projection(&control, policy);
        try keeper.enroll(&journal);
    }

    pub fn verify(self: *const Fixture, dir: std.Io.Dir, owner: anytype, peers: []const t.Id, channel: ?restore.Stream, lost: *bool) !void {
        const Follower = log.Follower(@TypeOf(owner.*));
        var store = try tx.open(a, io, dir, floor_leaf, floor_config);
        defer store.close();
        var keeper = log.Keeper{ .store = &store, .access = floor_access };
        const request = log.Recovery{
            .keeper = &keeper,
            .control = .{ .parent = dir, .leaf = control_leaf, .config = control_config },
            .access = control_access,
            .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
            .peers = peers,
            .tip = self.tip,
            .page_size = 2,
        };
        if (channel) |stream| {
            try testing.expectEqual(0, (try keeper.read()).generation);
            // Bound the attempt to the first, historical page. An uncertain
            // application decision can be recovered but cannot yet be served.
            try testing.expectError(error.CatchUpRequired, Follower.open(a, io, owner, request));
            try testing.expectEqualDeep(@as(?t.Hash, try self.decision.address()), (try keeper.read()).address);
            {
                var session = try owner.pinSession(peers, self.tip);
                defer session.release();
                var control = try tx.open(a, io, dir, control_leaf, control_config);
                defer control.close();
                var journal = self.projection(&control, session.policy());
                try testing.expectEqualDeep(@as(?log.Entry, self.decision), try journal.current());
                try testing.expectError(error.UnconfirmedPrefix, tx.open(a, io, dir, follower_leaf, withWriter(journal.follower())));
            }
            try self.checkInactive(dir);
            var source = CatchUp{ .identity = self.identity };
            var budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
            var transfer = request;
            transfer.inputs = .{
                .context = &source,
                .allow = CatchUp.allow,
                .remote = .{ .identity = self.identity, .target = self.decision.slot, .source = stream },
                .budget = &budget,
            };
            const restored = try Follower.open(a, io, owner, transfer);
            defer restored.close();
            try testing.expect(source.reads > 0);
            try testing.expectEqual(1, restored.installed);
        }
        const floor = try keeper.read();
        try testing.expectEqualDeep(@as(?t.Hash, try self.tip.address()), floor.address);
        try testing.expectEqual(self.tip.index, floor.generation);
        const follower = try Follower.open(a, io, owner, request);
        defer follower.close();
        try testing.expectEqual(0, follower.installed);
        try testing.expectEqualDeep(floor, try follower.journal.floor());
        try testing.expectEqualDeep(@as(?log.Entry, self.tip), try follower.journal.current());

        // Reconfirm the replay and predecessor behavior through the low-level
        // journal as well. A completed follower cannot move back to a page.
        try follower.session.setBoundary(self.decision);
        var earlier_ballot: [m.max_voters]m.Vote = undefined;
        var live_ballot: [m.max_voters]m.Vote = undefined;
        const page = [_]log.CertifiedEntry{
            .{ .entry = self.barrier, .configuration = roster },
            .{ .entry = self.decision, .configuration = roster, .proofs = try follower.session.evidence(self.decision, &earlier_ballot) },
        };
        const live = try follower.session.evidence(self.tip, &live_ballot);
        const journal = &follower.journal;
        try testing.expectError(error.WrongPredecessor, journal.applyPage(null, &page, self.tip));
        try testing.expectEqual(0, try journal.applyPrefix(self.decision, &.{self.tip}, roster, live));
        try testing.expectEqual(0, try journal.applyPrefix(null, &.{ self.barrier, self.decision, self.tip }, roster, live));
        try testing.expectEqual(self.tip.index, follower.control.directory.slot.generation);

        try self.checkReply(&follower.data);

        const query = try resolveRequest();
        const policy = journal.policy;
        try testing.expect(policy.current(policy.context, try self.tip.address()));
        lost.* = true;
        try testing.expectError(error.WriterFenced, follower.data.resolve(data_access, query));
        try testing.expect(!policy.current(policy.context, try self.tip.address()));
        lost.* = false;
        try testing.expect(!policy.current(policy.context, try self.tip.address()));
        try testing.expectError(error.OutcomeUnknown, follower.data.resolve(data_access, query));
    }

    pub fn verifyReelected(self: *const Fixture, dir: std.Io.Dir, owner: anytype, peers: []const t.Id) !void {
        const Follower = log.Follower(@TypeOf(owner.*));
        var store = try tx.open(a, io, dir, floor_leaf, floor_config);
        defer store.close();
        var keeper = log.Keeper{ .store = &store, .access = floor_access };
        try testing.expectEqual(0, (try keeper.read()).generation);
        const request = log.Recovery{
            .keeper = &keeper,
            .control = .{ .parent = dir, .leaf = control_leaf, .config = control_config },
            .access = control_access,
            .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
            .peers = peers,
            .tip = self.fresh,
        };
        const follower = try Follower.open(a, io, owner, request);
        defer follower.close();
        try testing.expectEqual(self.fresh.index, follower.installed);
        try testing.expectEqualDeep(@as(?log.Entry, self.fresh), try follower.journal.current());
        try testing.expectEqualDeep(@as(?t.Hash, try self.fresh.address()), (try keeper.read()).address);
        try self.checkReply(&follower.data);
    }

    fn checkReply(self: *const Fixture, data: *tx.Store) !void {
        try testing.expectEqualDeep(self.decision.slot, data.directory.slot);
        const replay = (try data.resolve(data_access, try resolveRequest())) orelse return error.MissingHistoricalReceipt;
        defer replay.deinit(a);
        try testing.expect(replay.replayed);
        try testing.expectEqual(self.decision.slot.generation, replay.generation);
        try testing.expectEqualDeep(self.digest, arena.blake3Multihash(replay.bytes));
        try testing.expectError(error.ReadOnlyReplica, data.stage(data_access, "follower cannot publish"));
    }
};

test "transaction majority voter fixture keeps only metadata before import" {
    var first_dir = testing.tmpDir(.{});
    defer first_dir.cleanup();
    var second_dir = testing.tmpDir(.{});
    defer second_dir.cleanup();
    var origin = Origin{};
    const reference = try origin.create(first_dir.dir);
    defer origin.close();
    const first = try Fixture.open(second_dir.dir, reference);
    try testing.expectEqualDeep(first, try Fixture.open(second_dir.dir, null));
    try first.checkInactive(second_dir.dir);
    try testing.expectError(error.FileNotFound, second_dir.dir.statFile(io, origin_leaf, .{}));
}

test "transaction majority voter requires verified data before accepting and replays without a second pull" {
    const Fault = struct {
        channel: restore.Stream,
        damaged: bool = true,
        allow_vote: bool = true,
        probes: usize = 0,

        fn permit(_: *anyopaque, _: tx.writer.Identity, _: t.Hash) bool {
            return true;
        }
        fn admission(ctx: *anyopaque, attempt: log.replica.Check) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return attempt.kind != .append or self.allow_vote;
        }
        fn size(ctx: *anyopaque, address: t.Hash) !u64 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.probes += 1;
            return self.channel.size(self.channel.context, address);
        }
        fn read(ctx: *anyopaque, address: t.Hash, total: u64, offset: u64, bytes: []u8) !usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const n = try self.channel.read(self.channel.context, address, total, offset, bytes);
            if (self.damaged and n > 0 and offset + n == total) bytes[n - 1] ^= 1;
            return n;
        }
    };
    var producer = testing.tmpDir(.{});
    defer producer.cleanup();
    var receiver = testing.tmpDir(.{});
    defer receiver.cleanup();
    var original = Origin{};
    const reference = try original.create(producer.dir);
    defer original.close();
    const fixture = try Fixture.open(receiver.dir, reference);
    var control = try tx.open(a, io, receiver.dir, control_leaf, control_config);
    defer control.close();
    var fault = Fault{ .channel = original.copy.stream() };
    var caller = control_access;
    caller.client = voters[1].id;
    const voter_store = log.replica.Replica{
        .store = &control,
        .access = caller,
        .identity = fixture.identity,
        .cluster = cluster,
        .configuration = roster,
        .policy = .{ .context = &fault, .allow = Fault.admission },
    };
    const seen = try voter_store.observe(try voter_store.current(), 1);
    const voted = try voter_store.vote(seen, fixture.barrier.leader, null);
    const before = try voter_store.append(voted, fixture.barrier);
    const selected = control.directory.slot;
    var budget = transfer_budget;
    var data = log.replica.Replica.Application{ .parent = receiver.dir, .leaf = follower_leaf, .config = data_config, .inputs = .{ .context = &fault, .allow = Fault.permit, .budget = &budget, .remote = .{ .identity = fixture.identity, .target = fixture.decision.slot, .source = .{ .context = &fault, .size = Fault.size, .read = Fault.read } } } };
    data.inputs.remote.?.target = fixture.barrier.slot;
    try testing.expectError(error.WrongBinding, voter_store.receive(before, fixture.decision, data));
    try testing.expectEqual(0, fault.probes);
    data.inputs.remote.?.target = fixture.decision.slot;
    try testing.expectError(error.UnverifiedDonor, voter_store.receive(before, fixture.decision, data));
    try testing.expectEqualDeep(before, try voter_store.current());
    try testing.expectEqualDeep(selected, control.directory.slot);
    try fixture.checkInactive(receiver.dir);

    // All bytes are present after this attempt but the final voter
    // policy refuses the independent control publication.
    fault.damaged = false;
    fault.allow_vote = false;
    try testing.expectError(error.AccessDenied, voter_store.receive(before, fixture.decision, data));
    try testing.expectEqualDeep(before, try voter_store.current());
    try testing.expectEqualDeep(selected, control.directory.slot);
    try testing.expectEqual(@as(?log.Entry, null), try voter_store.at(fixture.decision.index));
    const probes = fault.probes;
    try testing.expect(probes > 1);
    budget = .{ .objects = 0, .bytes = 0 };
    fault.allow_vote = true;
    const accepted = try voter_store.receive(before, fixture.decision, data);
    try testing.expectEqual(before.revision + 1, accepted.revision);
    try testing.expectEqualDeep(@as(?log.Entry, fixture.decision), try voter_store.at(fixture.decision.index));
    try testing.expectEqualDeep(accepted, try voter_store.receive(before, fixture.decision, data));
    try testing.expectEqualDeep(accepted, try voter_store.current());
    try testing.expectEqual(probes, fault.probes);
    try fixture.checkInactive(receiver.dir);
}
