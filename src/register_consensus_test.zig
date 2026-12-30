//! RU-17 projected followers. Tests with the local log use distinct
//! durable voter stores. Other tests inject an external certifier.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const writer = @import("storage/writer_fence.zig");
const witness_journal = @import("storage/writer_witness.zig");
const slots = @import("storage/transaction_slots.zig");
const arena = @import("storage/arena.zig");
const restore = @import("storage/restore_object.zig");
const outcome = @import("storage/transaction_outcome.zig");
const log = @import("service/register_consensus.zig");
const m = log.majority;

const e = std.testing;
const a = e.allocator;
const io = e.io;
const data_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const control_scope: t.Scope = .{ .store_id = @splat(4), .tenant_id = @splat(5), .domain_id = @splat(6) };
const witness_scope: t.Scope = .{ .store_id = @splat(7), .tenant_id = @splat(8), .domain_id = @splat(9) };
const data_config: tx.Config = .{ .scope = data_scope, .epoch = 7, .authority = @splat(10), .max_replies = 32 };
const control_config: tx.Config = .{ .scope = control_scope, .epoch = 8, .authority = @splat(11), .max_replies = 32 };
const witness_config: tx.Config = .{ .scope = witness_scope, .epoch = 9, .authority = @splat(12), .max_replies = 32 };
const data_access: tx.Access = .{ .scope = data_scope, .epoch = data_config.epoch, .client = @splat(13), .authority = data_config.authority, .read = true, .write = true, .maintain = true };
const control_access: tx.Access = .{ .scope = control_scope, .epoch = control_config.epoch, .client = @splat(14), .authority = control_config.authority, .read = true, .write = true, .maintain = true };
const witness_access: tx.Access = .{ .scope = witness_scope, .epoch = witness_config.epoch, .client = @splat(15), .authority = witness_config.authority, .read = true, .write = true, .maintain = true };
const cluster: t.Id = @splat(16);
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(17), .unit_id = @splat(18) }, .id = @splat(19), .maximum = 100 };
const reservation: t.Id = @splat(20);
const origin_leaf = "source";
const follower_leaf = "follower";
const control_leaf = "projection";
const witness_leaf = "fixture-authority";
const first_key = "accepted/first";
const second_key = "accepted/second";

fn voter(n: u8) m.Voter {
    return .{ .id = @splat(n), .device = @splat(n + 50), .parent = @splat(n + 100), .tier_zero = true, .enrolled = true };
}
const voters = [_]m.Voter{ voter(1), voter(2), voter(3) };
const configuration: m.Configuration = .{ .revision = 1, .current = &voters };

fn permitFixtureOwner(_: *anyopaque, attempt: witness_journal.Attempt) bool {
    return attempt.operation != .acquire or attempt.previous_life == null;
}

const Provider = struct {
    approved: ?m.Claim = null,
    current_entry: ?t.Hash = null,
    authenticate: bool = true,

    fn claim(self: *Provider, entry: log.Entry) ![2]m.Vote {
        const exact = try entry.claim();
        self.approved = exact;
        return .{ .{ .voter = voters[0].id, .claim = exact }, .{ .voter = voters[1].id, .claim = exact } };
    }

    fn certified(context: *anyopaque, proposed: m.Claim, proofs: []const m.Vote) bool {
        const self: *const Provider = @ptrCast(@alignCast(context));
        const approved = self.approved orelse return false;
        if (!self.authenticate or !std.meta.eql(approved, proposed) or proofs.len != 2) return false;
        return std.meta.eql(proofs[0].voter, voters[0].id) and std.meta.eql(proofs[1].voter, voters[1].id) and
            std.meta.eql(proofs[0].claim, approved) and std.meta.eql(proofs[1].claim, approved);
    }

    fn current(context: *anyopaque, entry: t.Hash) bool {
        const self: *const Provider = @ptrCast(@alignCast(context));
        return std.meta.eql(self.current_entry, @as(?t.Hash, entry));
    }

    fn journal(self: *Provider, store: *tx.Store, identity: writer.Identity, config: t.Digest) log.Journal {
        return .{
            .store = store,
            .access = control_access,
            .cluster = cluster,
            .identity = identity,
            .initial = config,
            .policy = .{ .context = self, .certified = certified, .current = current },
        };
    }
};

const Boundary = struct {
    fired: bool = false,

    fn interrupt(context: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Boundary = @ptrCast(@alignCast(context));
        self.fired = true;
        return error.InjectedProjectionReplyLoss;
    }
};

const CatchUp = struct {
    identity: writer.Identity,
    reads: usize = 0,
    allowed: bool = true,

    fn allow(context: *anyopaque, identity: writer.Identity, _: t.Hash) bool {
        const self: *CatchUp = @ptrCast(@alignCast(context));
        self.reads += 1;
        return self.allowed and std.meta.eql(self.identity, identity);
    }

    fn input(self: *CatchUp, donors: []const std.Io.Dir, budget: *restore.Budget) tx.CatchUp {
        return .{ .context = self, .allow = allow, .donors = donors, .budget = budget };
    }
};

fn request(serial: u64, reply: t.Hash) t.Commit {
    return .{ .scope = data_scope, .epoch = data_config.epoch, .client = data_access.client, .serial = serial, .reply = reply };
}

fn query(q: t.Commit) !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    return .{ .scope = q.scope, .client = q.client, .serial = q.serial, .digest = tx.wire.digest(raw) };
}

fn expectReceipt(store: *tx.Store, q: t.Commit, approved: tx.Result) !void {
    const saved = (try store.resolve(data_access, try query(q))) orelse return error.MissingHistoricalReceipt;
    defer saved.deinit(a);
    try e.expect(saved.replayed);
    try e.expectEqual(approved.generation, saved.generation);
    try e.expectEqualSlices(u8, approved.bytes, saved.bytes);
}

const ProposalWitness = struct {
    store: tx.Store,
    witness: witness_journal.Witness,
    context: u8,

    fn init(self: *@This(), dir: std.Io.Dir, identity: writer.Identity) !void {
        self.context = 0;
        try tx.create(a, io, dir, witness_leaf, witness_config, &.{});
        self.store = try tx.open(a, io, dir, witness_leaf, witness_config);
        errdefer self.store.close();
        self.witness = try witness_journal.Witness.init(&self.store, witness_access, identity, .{
            .context = &self.context,
            .allow = permitFixtureOwner,
        });
        try self.witness.enroll();
    }

    fn config(self: *@This()) tx.Config {
        var cfg = data_config;
        cfg.writer = self.witness.authority();
        return cfg;
    }

    fn current(self: *@This()) !slots.Slot {
        const authority = self.witness.authority();
        return authority.current(authority.context, self.witness.identity);
    }
};

const ProposalPolicy = struct {
    attempts: usize = 0,
    debit: usize = 0,
    limit: usize,
    withdraw: enum { never, guard, permission } = .never,

    fn permit(ctx: *anyopaque, _: t.Id, q: t.Request) bool {
        const self: *const @This() = @ptrCast(@alignCast(ctx));
        return q != .commit or self.withdraw != .permission or self.debit == 0;
    }

    fn meter(ctx: *anyopaque, _: t.Id, bytes: usize) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.attempts += 1;
        if (bytes > self.limit - self.debit) return false;
        self.debit += bytes;
        return true;
    }

    fn valid(ctx: *const anyopaque) bool {
        const self: *const @This() = @ptrCast(@alignCast(ctx));
        return self.withdraw != .guard or self.debit == 0;
    }

    fn access(self: *@This()) tx.Access {
        var caller = data_access;
        caller.policy = .{ .context = self, .allow = permit, .allow_stage = meter };
        return caller;
    }

    fn guard(self: *const @This()) tx.Store.PublicationCheck {
        return .{ .context = self, .valid = valid };
    }
};

const ProposalState = struct {
    slot: slots.Slot,
    records: [2][slots.slot_len]u8,
    head: @FieldType(tx.Store, "head"),
    debts: tx.space.Debt,
    home_epoch: u64,
    home_sealed: bool,

    fn capture(store: *const tx.Store) !@This() {
        var records: [2][slots.slot_len]u8 = undefined;
        for (slots.names, &records) |name, *bytes| {
            try e.expectEqual(slots.slot_len, (try store.directory.dir.readFile(io, name, bytes)).len);
        }
        return .{
            .slot = store.directory.slot,
            .records = records,
            .head = store.head,
            .debts = .{ .grants = store.finish_debt, .intents = store.intent_debt, .unbound_parts = store.part_debt, .reader_pins = store.pin_debt },
            .home_epoch = store.home_epoch,
            .home_sealed = store.home_sealed,
        };
    }
};

const proposal_pin: t.Id = @splat(21);

fn proposalWrite(payload: []const u8) t.Commit {
    var q = request(1, arena.blake3Multihash(payload));
    q.expected = &.{.{ .key = first_key, .generation = 0 }};
    q.allocations = &.{.{
        .scope = data_scope,
        .resource = seed.resource,
        .reservation_id = reservation,
        .parent_reservation_id = seed.id,
        .previous_generation = 1,
        .operation = .reserve,
        .quantity = 31,
    }};
    return q;
}

const ProposalDonor = struct {
    const credit: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };

    identity: writer.Identity,
    target: slots.Slot,
    budget: restore.Budget = credit,

    fn allow(ctx: *anyopaque, who: writer.Identity, target: slots.Slot, _: t.Hash) bool {
        const self: *const @This() = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.identity, who) and std.meta.eql(self.target, target);
    }

    fn open(self: *@This(), dir: std.Io.Dir, leaf: []const u8) !tx.Donor {
        return tx.Donor.openStaged(a, io, dir, leaf, data_config, .{
            .identity = self.identity,
            .target = self.target,
            .context = self,
            .allow = allow,
            .budget = &self.budget,
        });
    }

    fn input(donor: *tx.Donor, permission: *CatchUp, budget: *restore.Budget) tx.CatchUp {
        var catch_up = permission.input(&.{}, budget);
        catch_up.remote = .{ .identity = donor.plan.identity, .target = donor.plan.target, .source = donor.stream() };
        return catch_up;
    }
};

// BEGIN PREPARED VECTORS
const prepared_vectors =
    \\fresh prepared 1 1 2 1 4 absent
    \\repeat prepared 1 1 2 1 4 absent
    \\guard AccessDenied 1 1 0 1 4 absent
    \\caller AccessDenied 1 1 0 1 4 absent
    \\quota AccessDenied 1 1 0 1 0 absent
    \\base CompareFailed 1 1 0 0 0 absent
    \\payload AddressMismatch 1 1 0 0 0 absent
    \\reduction CompareFailed 1 1 0 1 4 absent
    \\epoch StaleEpoch 1 1 0 0 0 absent
    \\gap SerialGap 1 1 0 0 0 absent
    \\replay replay 1 1 0 0 0 saved
    \\conflict OperationConflict 1 1 0 0 0 OperationConflict
;
// END PREPARED VECTORS

test "transaction majority proposal matches Bend2 preparation vectors at a selected cut" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{seed});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    var fixture: ProposalWitness = undefined;
    try fixture.init(tmp.dir, genesis.identity);
    defer fixture.store.close();
    var origin = try tx.open(a, io, tmp.dir, origin_leaf, fixture.config());
    defer origin.close();

    const saved_payload = "prior";
    const stored = request(1, arena.blake3Multihash(saved_payload));
    const committed = try origin.commitWithReply(data_access, stored, saved_payload);
    defer committed.deinit(a);
    const before = try ProposalState.capture(&origin);
    const witness = try ProposalState.capture(&fixture.store);
    const selected = try fixture.current();
    try e.expectEqualDeep(before.slot, selected);

    const payload = "next";
    var predicted_rows = std.mem.splitScalar(u8, prepared_vectors, '\n');
    var repeat_policy = ProposalPolicy{ .limit = 2 * payload.len };
    var staged: ?slots.Slot = null;
    const Scenario = enum { fresh, repeat, guard, caller, quota, base, payload, reduction, epoch, gap, replay, conflict };
    for (std.enums.values(Scenario)) |scenario| {
        var q = proposalWrite(payload);
        q.serial = 2;
        var expected = selected;
        var bytes: []const u8 = payload;
        var policy = ProposalPolicy{ .limit = payload.len };
        const metering = if (scenario == .fresh or scenario == .repeat) &repeat_policy else &policy;
        switch (scenario) {
            .fresh, .repeat => {},
            .guard => policy.withdraw = .guard,
            .caller => policy.withdraw = .permission,
            .quota => policy.limit = 0,
            .base => expected.descriptor = arena.blake3Multihash("wrong predecessor"),
            .payload => bytes = "wrong payload",
            .reduction => q.expected = &.{.{ .key = first_key, .generation = 1 }},
            .epoch => q.epoch += 1,
            .gap => q.serial += 1,
            .replay => {
                q = stored;
                bytes = saved_payload;
                policy.debit = policy.limit;
                policy.withdraw = .guard;
            },
            .conflict => {
                q = stored;
                q.reply = arena.blake3Multihash(bytes);
            },
        }
        const identity = try query(q);
        const previous_attempts = metering.attempts;
        const previous_debit = metering.debit;
        var next: u64 = 0;
        const result = origin.prepareProposal(metering.access(), expected, q, bytes, metering.guard());
        const status = if (result) |prepared| observed: {
            try e.expectEqualDeep(selected, prepared.base);
            try e.expectEqualDeep(identity, prepared.resolve);
            const candidate = prepared.successor orelse break :observed "replay";
            next = candidate.generation;
            try e.expectEqual(selected.descriptor, candidate.previous.?);
            if (scenario == .fresh) staged = candidate;
            if (scenario == .repeat) try e.expectEqualDeep(staged, prepared.successor);
            break :observed "prepared";
        } else |err| @errorName(err);
        const answer = origin.resolve(data_access, identity);
        const receipt = if (answer) |saved| observed: {
            const found = saved orelse break :observed "absent";
            defer found.deinit(a);
            try e.expect(found.replayed);
            try e.expectEqual(committed.generation, found.generation);
            try e.expectEqualSlices(u8, committed.bytes, found.bytes);
            break :observed "saved";
        } else |err| @errorName(err);

        const after = try ProposalState.capture(&origin);
        const certified = try fixture.current();
        var row: [144]u8 = undefined;
        const actual = try std.fmt.bufPrint(&row, "{s} {s} {d} {d} {d} {d} {d} {s}", .{
            @tagName(scenario),
            status,
            after.slot.generation,
            certified.generation,
            next,
            metering.attempts - previous_attempts,
            metering.debit - previous_debit,
            receipt,
        });
        try e.expectEqualStrings(predicted_rows.next() orelse return error.MissingPrediction, actual);
        try e.expectEqualDeep(before, after);
        try e.expectEqualDeep(selected, certified);
        try e.expectEqualDeep(witness, try ProposalState.capture(&fixture.store));
    }
    try e.expectEqual(null, predicted_rows.next());
}

test "transaction majority proposal stages a recoverable successor and publishes only on ordinary commit" {
    const payload = "proposed application reply";
    var q = proposalWrite(payload);
    q.writes = &.{.{ .key = first_key, .address = q.reply }};
    q.pins = &.{.{ .id = proposal_pin, .kind = .blob, .root = q.reply, .owner = data_access.client, .op = .acquire }};
    const resolve = try query(q);
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{seed});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    var fixture: ProposalWitness = undefined;
    try fixture.init(tmp.dir, genesis.identity);
    defer fixture.store.close();
    var policy = ProposalPolicy{ .limit = payload.len };
    const successor = staged: {
        var origin = try tx.open(a, io, tmp.dir, origin_leaf, fixture.config());
        defer origin.close();
        const before = try ProposalState.capture(&origin);
        const witness = try ProposalState.capture(&fixture.store);
        const balance = try origin.balance(data_access, seed.resource, seed.id);
        const proposal = try origin.prepareProposal(policy.access(), genesis.slot, q, payload, policy.guard());
        const predicted = proposal.successor orelse return error.MissingProposal;
        try e.expectEqualDeep(genesis.slot, proposal.base);
        try e.expectEqualDeep(resolve, proposal.resolve);
        try e.expectEqual(genesis.slot.generation + 1, predicted.generation);
        try e.expectEqual(genesis.slot.descriptor, predicted.previous.?);
        try e.expectEqual(payload.len, policy.debit);
        try e.expectEqual(1, policy.attempts);
        try e.expectEqualDeep(before, try ProposalState.capture(&origin));
        try e.expectEqualDeep(witness, try ProposalState.capture(&fixture.store));
        try e.expectEqualDeep(genesis.slot, try fixture.current());
        try e.expectEqual(null, try origin.resolve(data_access, resolve));
        try e.expectEqualDeep(balance, try origin.balance(data_access, seed.resource, seed.id));
        try e.expectEqual(null, try origin.balance(data_access, seed.resource, reservation));
        try e.expectEqual(null, try origin.pin(data_access, proposal_pin));
        try e.expectError(error.AccessDenied, origin.prepareProposal(policy.access(), genesis.slot, q, payload, policy.guard()));
        try e.expectEqual(2, policy.attempts);
        break :staged predicted;
    };
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config));
    {
        var grant = ProposalDonor{ .identity = genesis.identity, .target = successor };
        var donor = try grant.open(tmp.dir, origin_leaf);
        defer donor.close();
        const stream = donor.stream();
        const size = try stream.size(stream.context, q.reply);
        try e.expectEqual(payload.len, size);
        var reply: [payload.len]u8 = undefined;
        try e.expectEqual(reply.len, try stream.read(stream.context, q.reply, size, 0, &reply));
        try e.expectEqualSlices(u8, payload, &reply);
    }
    var origin = try tx.open(a, io, tmp.dir, origin_leaf, fixture.config());
    defer origin.close();
    try e.expectEqualDeep(genesis.slot, origin.directory.slot);
    try e.expectEqual(null, try origin.resolve(data_access, resolve));
    const receipt = try origin.commit(data_access, q);
    defer receipt.deinit(a);
    try e.expect(!receipt.replayed);
    try e.expectEqual(successor.generation, receipt.generation);
    try e.expectEqualDeep(successor, origin.directory.slot);
    try e.expectEqualDeep(successor, try fixture.current());
    try e.expectEqualDeep(q.pins[0], (try origin.pin(data_access, proposal_pin)).?);
    try e.expectEqual(genesis.finish_debt + 2, origin.finish_debt);
    try e.expectEqual(31, (try origin.balance(data_access, seed.resource, seed.id)).?.direct);
    try expectReceipt(&origin, q, receipt);
    const before_replay = try ProposalState.capture(&origin);
    const witness = try ProposalState.capture(&fixture.store);
    policy.withdraw = .guard;
    const replay = try origin.prepareProposal(policy.access(), successor, q, payload, policy.guard());
    try e.expectEqual(null, replay.successor);
    try e.expectEqualDeep(successor, replay.base);
    try e.expectEqualDeep(resolve, replay.resolve);
    try e.expectEqual(payload.len, policy.debit);
    var conflicting = q;
    conflicting.expected = &.{.{ .key = second_key, .generation = 0 }};
    conflicting.writes = &.{.{ .key = second_key, .address = q.reply }};
    try e.expectError(error.OperationConflict, origin.prepareProposal(policy.access(), successor, conflicting, payload, policy.guard()));
    try e.expectEqual(2, policy.attempts);
    try e.expectEqualDeep(before_replay, try ProposalState.capture(&origin));
    try e.expectEqualDeep(witness, try ProposalState.capture(&fixture.store));
}

test "transaction majority proposal refuses wrong inputs and authority withdrawn during staging" {
    const payload = "candidate refused after staging";
    const q = proposalWrite(payload);
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{seed});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    var fixture: ProposalWitness = undefined;
    try fixture.init(tmp.dir, genesis.identity);
    defer fixture.store.close();
    var origin = try tx.open(a, io, tmp.dir, origin_leaf, fixture.config());
    defer origin.close();
    const before = try ProposalState.capture(&origin);
    const witness = try ProposalState.capture(&fixture.store);
    const balance = try origin.balance(data_access, seed.resource, seed.id);
    var policy = ProposalPolicy{ .limit = payload.len };
    var wrong = genesis.slot;
    wrong.descriptor = arena.blake3Multihash("another base at the same generation");
    try e.expectError(error.CompareFailed, origin.prepareProposal(policy.access(), wrong, q, payload, policy.guard()));
    try e.expectError(error.AddressMismatch, origin.prepareProposal(policy.access(), genesis.slot, q, "different reply", policy.guard()));
    try e.expectEqual(0, policy.attempts);
    for ([_]@FieldType(ProposalPolicy, "withdraw"){ .guard, .permission }) |withdraw| {
        policy = .{ .limit = payload.len, .withdraw = withdraw };
        try e.expectError(error.AccessDenied, origin.prepareProposal(policy.access(), genesis.slot, q, payload, policy.guard()));
        try e.expectEqual(payload.len, policy.debit);
        try e.expectEqual(1, policy.attempts);
        try e.expectEqualDeep(before, try ProposalState.capture(&origin));
        try e.expectEqualDeep(witness, try ProposalState.capture(&fixture.store));
        try e.expectEqualDeep(genesis.slot, try fixture.current());
        try e.expectEqual(null, try origin.resolve(data_access, try query(q)));
        try e.expectEqualDeep(balance, try origin.balance(data_access, seed.resource, seed.id));
        try e.expectEqual(null, try origin.balance(data_access, seed.resource, reservation));
    }
}

test "transaction majority proposal requires a protected writable authority" {
    const payload = "candidate refused without a writer";
    const q = request(1, arena.blake3Multihash(payload));
    var policy = ProposalPolicy{ .limit = payload.len };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, origin_leaf, data_config, &.{});
    var bare = try tx.open(a, io, tmp.dir, origin_leaf, data_config);
    defer bare.close();
    const bare_state = try ProposalState.capture(&bare);
    try e.expectError(error.WriterRequired, bare.prepareProposal(policy.access(), bare_state.slot, q, payload, policy.guard()));
    try e.expectEqualDeep(bare_state, try ProposalState.capture(&bare));
    try e.expectEqual(null, try bare.resolve(data_access, try query(q)));

    try tx.createProtected(a, io, tmp.dir, follower_leaf, data_config, &.{});
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, follower_leaf, data_config);
    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    const barrier = try prefixBarrier(genesis.slot, 1, voters[0].id, null);
    var provider = Provider{ .current_entry = try barrier.address() };
    const proofs = try provider.claim(barrier);
    var journal = provider.journal(&control, genesis.identity, barrier.configuration);
    const receipt = try journal.install(null, barrier, configuration, null, &proofs);
    defer receipt.deinit(a);
    var cfg = data_config;
    cfg.writer = journal.follower();
    var follower = try tx.open(a, io, tmp.dir, follower_leaf, cfg);
    defer follower.close();
    const control_state = try ProposalState.capture(&control);
    const follower_state = try ProposalState.capture(&follower);
    try e.expectError(error.ReadOnlyReplica, follower.prepareProposal(policy.access(), genesis.slot, q, payload, policy.guard()));
    try e.expectEqualDeep(control_state, try ProposalState.capture(&control));
    try e.expectEqualDeep(follower_state, try ProposalState.capture(&follower));
    try e.expectEqual(null, try follower.resolve(data_access, try query(q)));
    try e.expectEqual(0, policy.attempts);
}

// BEGIN VECTORS
const predictions =
    \\barrier 1 1 0
    \\noquorum 1 1 0
    \\first 2 1 1
    \\reopen 3 1 2
    \\move 4 2 2
    \\return 5 3 2
    \\third 6 3 3
;
// END VECTORS

fn predict(rows: *std.mem.SplitIterator(u8, .scalar), label: []const u8, j: *log.Journal) !void {
    const saved = try j.current() orelse return error.MissingEntry;
    var buf: [128]u8 = undefined;
    const observed = try std.fmt.bufPrint(&buf, "{s} {d} {d} {d}", .{ label, saved.index, saved.term, saved.slot.generation });
    try e.expectEqualStrings(rows.next() orelse return error.MissingPrediction, observed);
}

test "transaction majority follower recovers exact receipts and fences same-slot leadership changes (Bend2)" {
    var rows = std.mem.splitScalar(u8, predictions, '\n');
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{seed});
    try tx.createProtected(a, io, tmp.dir, follower_leaf, data_config, &.{seed});
    try tx.create(a, io, tmp.dir, witness_leaf, witness_config, &.{});
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    var witness_store = try tx.open(a, io, tmp.dir, witness_leaf, witness_config);
    defer witness_store.close();
    var fixture_context: u8 = 0;
    var witness = try witness_journal.Witness.init(&witness_store, witness_access, genesis.identity, .{
        .context = &fixture_context,
        .allow = permitFixtureOwner,
    });
    try witness.enroll();
    var origin_config = data_config;
    origin_config.writer = witness.authority();
    var origin = try tx.open(a, io, tmp.dir, origin_leaf, origin_config);
    defer origin.close();

    var first = request(1, try origin.stage(data_access, "first durable application result"));
    first.expected = &.{.{ .key = first_key, .generation = 0 }};
    first.writes = &.{.{ .key = first_key, .address = first.reply }};
    first.allocations = &.{.{
        .scope = data_scope,
        .resource = seed.resource,
        .reservation_id = reservation,
        .parent_reservation_id = seed.id,
        .previous_generation = 1,
        .operation = .reserve,
        .quantity = 31,
    }};
    const first_receipt = try origin.commit(data_access, first);
    defer first_receipt.deinit(a);
    const first_data = origin.directory.slot;

    var second = request(2, try origin.stage(data_access, "second durable application result"));
    second.expected = &.{.{ .key = second_key, .generation = 0 }};
    second.writes = &.{.{ .key = second_key, .address = second.reply }};
    const second_receipt = try origin.commit(data_access, second);
    defer second_receipt.deinit(a);
    const second_data = origin.directory.slot;

    const configuration_address = try configuration.digest();
    const barrier: log.Entry = .{
        .cluster = cluster,
        .configuration = configuration_address,
        .term = 1,
        .leader = voters[0].id,
        .index = 1,
        .slot = genesis.slot,
        .kind = .barrier,
    };
    const accepted_first: log.Entry = .{
        .cluster = cluster,
        .configuration = configuration_address,
        .term = 1,
        .leader = voters[0].id,
        .index = 2,
        .previous = try barrier.address(),
        .slot = first_data,
        .kind = .decision,
    };
    const accepted_second: log.Entry = .{
        .cluster = cluster,
        .configuration = configuration_address,
        .term = 1,
        .leader = voters[0].id,
        .index = 3,
        .previous = try accepted_first.address(),
        .slot = second_data,
        .kind = .decision,
    };

    var provider: Provider = .{};
    {
        var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer control.close();
        var journal = provider.journal(&control, genesis.identity, configuration_address);
        const first_votes = try provider.claim(barrier);
        try e.expectError(error.NoMajority, journal.install(null, barrier, configuration, null, first_votes[0..1]));
        provider.authenticate = false;
        try e.expectError(error.AccessDenied, journal.install(null, barrier, configuration, null, &first_votes));
        try e.expectEqual(0, control.directory.slot.generation);
        provider.authenticate = true;
        const started = try journal.install(null, barrier, configuration, null, &first_votes);
        defer started.deinit(a);
        try e.expect(!started.replayed);
        try e.expectEqual(1, started.generation);
        try predict(&rows, "barrier", &journal);
        const partial = try provider.claim(accepted_first);
        try e.expectError(error.NoMajority, journal.install(barrier, accepted_first, configuration, null, partial[0..1]));
        try predict(&rows, "noquorum", &journal);

        // These are correctly attested entries in isolation, but each
        // violates adjacency, predecessor identity or current-term rules.
        var skipped = accepted_first;
        skipped.index += 1;
        try e.expectError(error.WrongPredecessor, journal.install(barrier, skipped, configuration, null, &(try provider.claim(skipped))));
        var forked = accepted_first;
        forked.previous = second_data.descriptor;
        try e.expectError(error.WrongPredecessor, journal.install(barrier, forked, configuration, null, &(try provider.claim(forked))));
        var unexplained_term = accepted_first;
        unexplained_term.term += 1;
        try e.expectError(error.NoBarrier, journal.install(barrier, unexplained_term, configuration, null, &(try provider.claim(unexplained_term))));
        var unexplained_leader = accepted_first;
        unexplained_leader.leader = voters[1].id;
        try e.expectError(error.NoBarrier, journal.install(barrier, unexplained_leader, configuration, null, &(try provider.claim(unexplained_leader))));
        try e.expectEqual(1, control.directory.slot.generation);

        const accepted = try journal.install(barrier, accepted_first, configuration, null, &(try provider.claim(accepted_first)));
        defer accepted.deinit(a);
        try e.expectEqual(2, accepted.generation);
        try predict(&rows, "first", &journal);
        var fault: Boundary = .{};
        control.hook = .{ .context = &fault, .visit = Boundary.interrupt };
        try e.expectError(error.OutcomeUnknown, journal.install(accepted_first, accepted_second, configuration, null, &(try provider.claim(accepted_second))));
        try e.expect(fault.fired);
    }

    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    var journal = provider.journal(&control, genesis.identity, configuration_address);
    try e.expectEqualDeep(accepted_second, (try journal.current()).?);
    try predict(&rows, "reopen", &journal);
    const installed = try journal.install(accepted_first, accepted_second, configuration, null, &(try provider.claim(accepted_second)));
    defer installed.deinit(a);
    try e.expect(installed.replayed);
    try e.expectEqual(3, installed.generation);
    const repeated = try journal.install(accepted_first, accepted_second, configuration, null, &(try provider.claim(accepted_second)));
    defer repeated.deinit(a);
    try e.expect(repeated.replayed);
    try e.expectEqualSlices(u8, installed.bytes, repeated.bytes);
    try e.expectEqual(3, control.directory.slot.generation);

    var follower_config = data_config;
    follower_config.writer = journal.follower();
    var policy: CatchUp = .{ .identity = genesis.identity };
    var budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
    const input = policy.input(&.{origin.directory.data.dir}, &budget);

    // A perfectly valid but older certified entry does not authenticate the
    // selected projection. No candidate data may be fetched under that pin.
    provider.current_entry = try accepted_first.address();
    try e.expectError(error.UnconfirmedPrefix, tx.openRecovering(a, io, tmp.dir, follower_leaf, follower_config, input));
    try e.expectEqual(0, policy.reads);

    provider.current_entry = try accepted_second.address();
    var follower = try tx.openRecovering(a, io, tmp.dir, follower_leaf, follower_config, input);
    var follower_open = true;
    defer if (follower_open) follower.close();
    try e.expect(policy.reads > 0);
    try e.expectEqualDeep(second_data, follower.directory.slot);
    try expectReceipt(&follower, first, first_receipt);
    try expectReceipt(&follower, second, second_receipt);
    const balance = (try follower.balance(data_access, seed.resource, seed.id)).?;
    try e.expectEqual(69, balance.free);
    try e.expectEqual(31, balance.direct);
    const view = try follower.readAt(data_access, .{ .scope = data_scope, .generation = 1, .keys = &.{first_key}, .credit = 512 });
    defer view.deinit(a);
    try e.expectEqual(first.reply, view.entries[0].value.address.?);
    const replay = try follower.commit(data_access, first);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqualSlices(u8, first_receipt.bytes, replay.bytes);
    try e.expectError(error.ReadOnlyReplica, follower.stage(data_access, "never stage on a read-only replica"));
    try e.expectError(error.ReadOnlyReplica, follower.commit(data_access, request(3, second.reply)));
    try e.expectError(error.ReadOnlyReplica, follower.retire(data_access, .{ .scope = data_scope, .client = data_access.client, .through = 1, .expected_floor = 0 }));
    try e.expectError(error.ReadOnlyReplica, follower.checkpoint(data_access, .{ .scope = data_scope, .generation = second_data.generation }));
    try expectReceipt(&follower, second, second_receipt);

    const leader_change: log.Entry = .{
        .cluster = cluster,
        .configuration = configuration_address,
        .term = 2,
        .leader = voters[1].id,
        .index = 4,
        .previous = try accepted_second.address(),
        .slot = second_data,
        .kind = .barrier,
    };
    const changed = try journal.install(accepted_second, leader_change, configuration, null, &(try provider.claim(leader_change)));
    defer changed.deinit(a);
    try e.expectEqual(4, changed.generation);
    try e.expect(!changed.replayed);
    try predict(&rows, "move", &journal);
    provider.current_entry = try leader_change.address();
    try e.expectEqualDeep(second_data, (try journal.current()).?.slot);

    try e.expectError(error.WriterFenced, follower.resolve(data_access, try query(second)));
    try e.expectError(error.OutcomeUnknown, follower.describe(data_access, .{ .scope = data_scope }));
    follower.close();
    follower_open = false;

    follower_config.writer = journal.follower();
    var reopened = try tx.open(a, io, tmp.dir, follower_leaf, follower_config);
    var reopened_active = true;
    defer if (reopened_active) reopened.close();
    try e.expectEqualDeep(second_data, reopened.directory.slot);
    try expectReceipt(&reopened, first, first_receipt);
    try expectReceipt(&reopened, second, second_receipt);
    try e.expectError(error.ReadOnlyReplica, reopened.commit(data_access, request(3, second.reply)));
    var second_barrier = leader_change;
    second_barrier.term = 3;
    second_barrier.leader = voters[0].id;
    second_barrier.index = 5;
    second_barrier.previous = try leader_change.address();
    const returned = try journal.install(leader_change, second_barrier, configuration, null, &try provider.claim(second_barrier));
    defer returned.deinit(a);
    try predict(&rows, "return", &journal);
    provider.current_entry = try second_barrier.address();
    try e.expectError(error.WriterFenced, reopened.resolve(data_access, try query(second)));
    reopened.close();
    reopened_active = false;
    const third = request(3, try origin.stage(data_access, "third certified result"));
    const third_receipt = try origin.commit(data_access, third);
    defer third_receipt.deinit(a);
    var third_entry = second_barrier;
    third_entry.slot = origin.directory.slot;
    third_entry.kind = .decision;
    third_entry.previous = try second_barrier.address();
    third_entry.index = 6;
    const last = try journal.install(second_barrier, third_entry, configuration, null, &try provider.claim(third_entry));
    defer last.deinit(a);
    try predict(&rows, "third", &journal);
    try e.expectEqual(null, rows.next());
    provider.current_entry = try third_entry.address();
    var final = try tx.openRecovering(a, io, tmp.dir, follower_leaf, follower_config, input);
    defer final.close();
    try expectReceipt(&final, first, first_receipt);
    try expectReceipt(&final, second, second_receipt);
    try expectReceipt(&final, third, third_receipt);
    try e.expectEqual(69, (try final.balance(data_access, seed.resource, seed.id)).?.free);
}

fn prefixBarrier(slot: slots.Slot, term: u64, leader: t.Id, previous: ?log.Entry) !log.Entry {
    return .{
        .cluster = cluster,
        .configuration = try configuration.digest(),
        .term = term,
        .leader = leader,
        .index = if (previous) |old| old.index + 1 else 1,
        .previous = if (previous) |old| try old.address() else null,
        .slot = slot,
        .kind = .barrier,
    };
}

test "transaction majority applies an earlier-term decision under the certified current-term tip" {
    try recoverEarlierDecision(.external);
}

test "transaction majority local log reopens a surviving quorum and restores an exact earlier application receipt" {
    try recoverEarlierDecision(.local);
}

test "transaction majority managed follower requires a durable floor and a live quorum through transfer and every read" {
    try recoverEarlierDecision(.managed);
}

test "transaction majority repair stages a missed decision and restores its exact receipt after voters change" {
    try recoverEarlierDecision(.repair);
}

fn recoverEarlierDecision(mode: enum { external, local, managed, repair }) !void {
    const use_voters = mode == .local;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
    try tx.createProtected(a, io, tmp.dir, follower_leaf, data_config, &.{});
    try tx.create(a, io, tmp.dir, witness_leaf, witness_config, &.{});
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);

    var witness_store = try tx.open(a, io, tmp.dir, witness_leaf, witness_config);
    defer witness_store.close();
    var fixture_context: u8 = 0;
    var witness = try witness_journal.Witness.init(&witness_store, witness_access, genesis.identity, .{
        .context = &fixture_context,
        .allow = permitFixtureOwner,
    });
    try witness.enroll();
    var origin_config = data_config;
    origin_config.writer = witness.authority();
    var origin = try tx.open(a, io, tmp.dir, origin_leaf, origin_config);
    defer origin.close();

    var write = request(1, try origin.stage(data_access, "earlier-term decision"));
    write.expected = &.{.{ .key = first_key, .generation = 0 }};
    write.writes = &.{.{ .key = first_key, .address = write.reply }};
    const receipt = try origin.commit(data_access, write);
    defer receipt.deinit(a);

    const barrier = try prefixBarrier(genesis.slot, 1, voters[0].id, null);
    var decision = barrier;
    decision.index += 1;
    decision.previous = try barrier.address();
    decision.slot = origin.directory.slot;
    decision.kind = .decision;
    const tip = try prefixBarrier(decision.slot, 2, voters[1].id, decision);
    if (mode == .managed) return managedRecovery(tmp.dir, genesis.identity, barrier, decision, tip, &origin, write, receipt);
    if (mode == .repair) return repairEarlierDecision(tmp.dir, genesis.identity, barrier, decision, tip, &origin, write, receipt);
    const prefix = [_]log.Entry{ barrier, decision, tip };

    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    var provider: Provider = .{ .current_entry = try tip.address() };
    var journal = provider.journal(&control, genesis.identity, barrier.configuration);
    var nodes = VoterStores{};
    var owner: log.LocalLog = undefined;
    const ids = VoterStores.ids;
    const survivors = ids[1..3];
    var ballot: [2]m.Vote = undefined;
    var old_votes: [2]m.Vote = undefined;
    if (use_voters) {
        {
            var first = try nodes.open(tmp.dir, genesis.identity, true);
            defer nodes.close();
            try first.campaign(&ids, barrier.term, barrier.leader);
            try first.replicate(&ids, barrier);
            try first.replicate(&ids, decision);
        }
        // The previous leader's store is absent for the entire second life.
        nodes.offset = 1;
        owner = try nodes.open(tmp.dir, genesis.identity, false);
    }
    defer if (use_voters) nodes.close();
    if (use_voters) {
        try e.expectEqual(3, owner.configuration().current.len);
        try e.expectError(error.NoMajority, owner.campaign(survivors[0..1], tip.term, tip.leader));
        try owner.campaign(survivors, tip.term, tip.leader);
        try e.expectError(error.UnconfirmedPrefix, owner.pin(survivors, tip, decision));
        try owner.replicate(survivors, tip);
        var fork = decision;
        fork.leader = ids[2];
        try e.expectError(error.UnconfirmedPrefix, owner.pin(survivors, tip, fork));
        try owner.pin(survivors, tip, decision);
        journal.policy = owner.policy();
        const page = [_]log.CertifiedEntry{
            .{ .entry = barrier, .configuration = configuration },
            .{ .entry = decision, .configuration = configuration, .proofs = try owner.evidence(decision, &old_votes) },
        };
        try e.expectEqual(2, try journal.applyPage(null, &page, tip));
        const authority = journal.follower();
        try e.expectError(error.UnconfirmedPrefix, authority.current(authority.context, genesis.identity));
        const live = try owner.evidence(tip, &ballot);
        try e.expectEqual(1, try journal.applyPrefix(decision, &.{tip}, configuration, live));
        try e.expectEqual(0, try journal.applyPrefix(null, &prefix, configuration, live));
    } else {
        const tip_votes = try provider.claim(tip);
        try e.expectEqual(@as(usize, prefix.len), try journal.applyPrefix(null, &prefix, configuration, &tip_votes));
        try e.expectEqualDeep(tip, (try journal.current()).?);
        try e.expectEqual(@as(usize, 0), try journal.applyPrefix(null, &prefix, configuration, &tip_votes));
    }
    defer if (use_voters) owner.release();
    try e.expectEqual(tip.index, control.directory.slot.generation);

    var config = data_config;
    config.writer = journal.follower();
    var donor_policy: CatchUp = .{ .identity = genesis.identity };
    var budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
    const input = donor_policy.input(&.{origin.directory.data.dir}, &budget);
    const refresh = try prefixBarrier(tip.slot, 3, voters[2].id, tip);
    {
        var follower = try tx.openRecovering(a, io, tmp.dir, follower_leaf, config, input);
        defer follower.close();
        try e.expect(donor_policy.reads > 0);
        try e.expectEqualDeep(decision.slot, follower.directory.slot);
        try expectReceipt(&follower, write, receipt);

        if (use_voters) {
            owner.release();
            try owner.campaign(survivors, refresh.term, refresh.leader);
            try owner.replicate(survivors, refresh);
            try owner.pin(survivors, refresh, null);
            try e.expectEqual(1, try journal.applyPrefix(tip, &.{refresh}, configuration, try owner.evidence(refresh, &ballot)));
        } else {
            const refresh_votes = try provider.claim(refresh);
            provider.current_entry = try refresh.address();
            try e.expectEqual(@as(usize, 1), try journal.applyPrefix(tip, &.{refresh}, configuration, &refresh_votes));
        }
        try e.expectEqualDeep(refresh, (try journal.current()).?);
        try e.expectEqualDeep(refresh.slot, follower.directory.slot);
        try e.expectError(error.WriterFenced, follower.resolve(data_access, try query(write)));
        try e.expectError(error.OutcomeUnknown, follower.resolve(data_access, try query(write)));
    }

    var reopened = try tx.open(a, io, tmp.dir, follower_leaf, config);
    defer reopened.close();
    try e.expectEqualDeep(decision.slot, reopened.directory.slot);
    try expectReceipt(&reopened, write, receipt);
    try e.expectError(error.ReadOnlyReplica, reopened.stage(data_access, "follower cannot publish"));
}

test "transaction majority resumes the same whole prefix after a lost projection reply" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    const first = try prefixBarrier(genesis.slot, 1, voters[0].id, null);
    const middle = try prefixBarrier(first.slot, 2, voters[1].id, first);
    const tip = try prefixBarrier(middle.slot, 3, voters[2].id, middle);
    const prefix = [_]log.Entry{ first, middle, tip };
    var provider: Provider = .{ .current_entry = try tip.address() };
    const proofs = try provider.claim(tip);

    {
        var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer control.close();
        var journal = provider.journal(&control, genesis.identity, first.configuration);
        var fault: Boundary = .{};
        control.hook = .{ .context = &fault, .visit = Boundary.interrupt };
        try e.expectError(error.OutcomeUnknown, journal.applyPrefix(null, &prefix, configuration, &proofs));
        try e.expect(fault.fired);
    }

    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    var journal = provider.journal(&control, genesis.identity, first.configuration);
    try e.expectEqualDeep(first, (try journal.current()).?);
    try e.expectEqual(first.index, control.directory.slot.generation);
    try e.expectEqual(@as(usize, prefix.len - 1), try journal.applyPrefix(null, &prefix, configuration, &proofs));
    try e.expectEqualDeep(tip, (try journal.current()).?);
    try e.expectEqual(@as(usize, 0), try journal.applyPrefix(null, &prefix, configuration, &proofs));
    try e.expectEqual(tip.index, control.directory.slot.generation);
}

const WithdrawingFence = struct {
    provider: *Provider,
    fired: bool = false,

    fn afterPublish(context: *anyopaque, step: slots.Step) !void {
        const self: *WithdrawingFence = @ptrCast(@alignCast(context));
        if (step != .directory_sync or self.fired) return;
        self.fired = true;
        self.provider.current_entry = null;
    }
};

test "transaction majority stops a prefix after the first commit when the tip fence is withdrawn" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, follower_leaf, data_config, &.{});
    try tx.create(a, io, tmp.dir, control_leaf, control_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, follower_leaf, data_config);
    const first = try prefixBarrier(genesis.slot, 1, voters[0].id, null);
    const middle = try prefixBarrier(first.slot, 2, voters[1].id, first);
    const tip = try prefixBarrier(middle.slot, 3, voters[2].id, middle);
    const prefix = [_]log.Entry{ first, middle, tip };
    const tip_address = try tip.address();
    var provider: Provider = .{ .current_entry = tip_address };
    const proofs = try provider.claim(tip);

    var control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer control.close();
    var journal = provider.journal(&control, genesis.identity, first.configuration);
    var withdrawal: WithdrawingFence = .{ .provider = &provider };
    control.hook = .{ .context = &withdrawal, .visit = WithdrawingFence.afterPublish };
    try e.expectError(error.UnconfirmedPrefix, journal.applyPrefix(null, &prefix, configuration, &proofs));
    try e.expect(withdrawal.fired);
    try e.expectEqualDeep(first, (try journal.current()).?);
    try e.expectEqual(first.index, control.directory.slot.generation);

    var config = data_config;
    config.writer = journal.follower();
    try e.expectError(error.UnconfirmedPrefix, tx.open(a, io, tmp.dir, follower_leaf, config));
    provider.current_entry = tip_address;
    try e.expectError(error.UnconfirmedPrefix, tx.open(a, io, tmp.dir, follower_leaf, config));
    try e.expectEqual(@as(usize, prefix.len - 1), try journal.applyPrefix(null, &prefix, configuration, &proofs));
    try e.expectEqualDeep(tip, (try journal.current()).?);
    try e.expectEqual(@as(usize, 0), try journal.applyPrefix(null, &prefix, configuration, &proofs));
    try e.expectEqual(tip.index, control.directory.slot.generation);

    var follower = try tx.open(a, io, tmp.dir, follower_leaf, config);
    defer follower.close();
    try e.expectEqualDeep(tip.slot, follower.directory.slot);
}

// The enrollment and custody permissions are supplied by the test. The
// term, vote and accepted record come from a different store per voter.
const VoterStores = struct {
    const names = [_][]const u8{ "east", "west", "north" };
    const ids = [_]t.Id{ voters[0].id, voters[1].id, voters[2].id };
    stores: [3]tx.Store = undefined,
    deny_append: ?t.Id = null,
    revoked: ?t.Id = null,
    base_revoked: ?t.Id = null,
    revoke_at_stage: ?t.Id = null,
    revoke_inspect_only: bool = false,
    repair_stages: u32 = 0,
    revoke_proposal_at_stage: ?*ProposalPolicy = null,
    proposal_stage_charges: usize = 0,
    proposal_stage_bytes: usize = 0,
    window: ?u64 = null,
    offset: usize = 0,
    voter_io: std.Io = io,

    fn inspect(ctx: *anyopaque, id: t.Id) bool {
        const self: *const VoterStores = @ptrCast(@alignCast(ctx));
        return !std.meta.eql(self.base_revoked, @as(?t.Id, id));
    }
    fn authorize(ctx: *anyopaque, id: t.Id, _: t.Request) bool {
        return inspect(ctx, id);
    }
    fn stage(ctx: *anyopaque, id: t.Id, bytes: usize) bool {
        const self: *VoterStores = @ptrCast(@alignCast(ctx));
        if (self.revoke_at_stage) |peer| {
            self.repair_stages += 1;
            self.revoked = peer;
        }
        if (self.revoke_proposal_at_stage) |policy| {
            if (std.meta.eql(id, ids[0])) {
                self.proposal_stage_charges += 1;
                self.proposal_stage_bytes += bytes;
                policy.withdraw = .permission;
            }
        }
        return inspect(ctx, id);
    }

    fn allow(ctx: *anyopaque, attempt: log.replica.Check) bool {
        const self: *const VoterStores = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(attempt.cluster, cluster) or !configuration.contains(attempt.voter)) return false;
        if (std.meta.eql(self.revoked, @as(?t.Id, attempt.voter)) and
            (!self.revoke_inspect_only or attempt.kind == .inspect)) return false;
        return attempt.kind != .append or !std.meta.eql(self.deny_append, @as(?t.Id, attempt.voter));
    }

    fn open(self: *VoterStores, dir: std.Io.Dir, identity: writer.Identity, create: bool) !log.LocalLog {
        var opened: usize = 0;
        errdefer for (self.stores[self.offset..][0..opened]) |*store| store.close();
        var sources: [3]log.replica.Replica = undefined;
        for (sources[self.offset..], names[self.offset..], self.offset..) |*source, name, i| {
            var cfg = control_config;
            cfg.scope.store_id = @splat(@intCast(60 + i));
            if (self.window) |limit| cfg.max_replies = limit;
            var caller = control_access;
            caller.scope = cfg.scope;
            caller.client = ids[i];
            caller.policy = .{ .context = self, .allow = authorize, .allow_inspect = inspect, .allow_stage = stage };
            if (create) try tx.create(a, io, dir, name, cfg, &.{});
            self.stores[i] = try tx.open(a, self.voter_io, dir, name, cfg);
            opened += 1;
            source.* = .{
                .store = &self.stores[i],
                .access = caller,
                .cluster = cluster,
                .identity = identity,
                .configuration = configuration,
                .policy = .{ .context = self, .allow = allow },
                .recycle_replies = self.window != null,
            };
        }
        try e.expectError(error.NoMajority, log.LocalLog.init(sources[2..]));
        var aliased = sources;
        aliased[2].store = aliased[1].store;
        try e.expectError(error.AliasedVoter, log.LocalLog.init(aliased[self.offset..]));
        return log.LocalLog.init(sources[self.offset..]);
    }

    fn close(self: *VoterStores) void {
        for (self.stores[self.offset..]) |*store| store.close();
    }
};

test "transaction majority local log retries a partial append and keeps authority revoked until a durable recheck" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    const ids = VoterStores.ids;
    const barrier = try prefixBarrier(genesis.slot, 1, ids[0], null);
    var nodes = VoterStores{};
    {
        var owner = try nodes.open(tmp.dir, genesis.identity, true);
        defer nodes.close();
        try e.expectError(error.NoMajority, owner.campaign(ids[0..1], 1, ids[0]));
        try e.expectError(error.DuplicateVote, owner.campaign(&.{ ids[0], ids[0] }, 1, ids[0]));
        try e.expectError(error.MissingLeader, owner.campaign(ids[1..3], 1, ids[0]));
        try owner.campaign(&ids, 1, ids[0]);
        try e.expectError(error.AlreadyVoted, owner.campaign(ids[1..3], 1, ids[1]));
        nodes.deny_append = ids[1];
        try e.expectError(error.AccessDenied, owner.replicate(&ids, barrier));
        try e.expectEqual(3, nodes.stores[0].directory.slot.generation);
        try e.expectEqual(2, nodes.stores[1].directory.slot.generation);
        try e.expectError(error.NoMajority, owner.pin(ids[0..1], barrier, null));
        try e.expectError(error.UnconfirmedPrefix, owner.pin(ids[0..2], barrier, null));
        try e.expectError(error.StaleLog, owner.campaign(ids[0..2], 2, ids[1]));
    }
    nodes.deny_append = null;
    var owner = try nodes.open(tmp.dir, genesis.identity, false);
    defer nodes.close();
    const policy = owner.policy();
    const hash = try barrier.address();
    try e.expect(!policy.current(policy.context, hash));
    try owner.replicate(&ids, barrier);
    try owner.replicate(&ids, barrier);
    for (&nodes.stores) |*store| try e.expectEqual(3, store.directory.slot.generation);
    try owner.pin(ids[0..2], barrier, null);
    try e.expectError(error.Pinned, owner.campaign(ids[1..3], 2, ids[1]));
    var votes: [2]m.Vote = undefined;
    const proofs = try owner.evidence(barrier, &votes);
    try e.expect(policy.current(policy.context, hash));
    try e.expect(policy.certified(policy.context, try barrier.claim(), proofs));
    votes[1].voter = ids[2];
    try e.expect(!policy.certified(policy.context, try barrier.claim(), proofs));
    nodes.base_revoked = ids[1];
    try e.expect(!policy.current(policy.context, hash));
    nodes.base_revoked = null;
    try e.expect(!policy.current(policy.context, hash));
    owner.release();
    try owner.pin(ids[0..2], barrier, null);
    nodes.revoked = ids[1];
    try e.expect(!policy.current(policy.context, hash));
    nodes.revoked = null;
    try e.expect(!policy.current(policy.context, hash));
    owner.release();
    try owner.pin(ids[0..2], barrier, null);
    try e.expect(policy.current(policy.context, hash));
    owner.release();
    try e.expect(!policy.current(policy.context, hash));
    try owner.campaign(ids[1..3], 2, ids[1]);
    try e.expectError(error.StaleTerm, owner.replicate(ids[0..2], barrier));
    try e.expectError(error.StaleTerm, owner.pin(ids[0..2], barrier, null));
    const replacement = try prefixBarrier(genesis.slot, 2, ids[1], barrier);
    try owner.replicate(ids[1..3], replacement);
    try owner.pin(ids[1..3], replacement, null);
    try e.expect(!policy.current(policy.context, hash));
    try e.expect(policy.current(policy.context, try replacement.address()));
    owner.release();
}

const application_leaves = [_][]const u8{ "east-application", "west-application" };

fn proposalRecovery(dir: std.Io.Dir, owner: *log.LocalLog, identity: writer.Identity, barrier: log.Entry, keeper: *log.Keeper) !log.Recovery {
    var control = try tx.open(a, io, dir, control_leaf, control_config);
    defer control.close();
    var journal = log.Journal{
        .store = &control,
        .access = control_access,
        .cluster = cluster,
        .identity = identity,
        .initial = barrier.configuration,
        .policy = owner.policy(),
    };
    try keeper.enroll(&journal);
    return .{
        .keeper = keeper,
        .control = .{ .parent = dir, .leaf = control_leaf, .config = control_config },
        .access = control_access,
        .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
        .peers = VoterStores.ids[0..application_leaves.len],
        .tip = barrier,
    };
}

fn proposalRecipients(dir: std.Io.Dir, donor: *tx.Donor, permissions: *[application_leaves.len]CatchUp, budgets: *[application_leaves.len]restore.Budget) [application_leaves.len]log.LocalLog.Recipient {
    var recipients: [application_leaves.len]log.LocalLog.Recipient = undefined;
    for (&recipients, application_leaves, VoterStores.ids[0..application_leaves.len], permissions, budgets) |*plan, leaf, id, *permission, *budget| {
        plan.* = .{ .voter = id, .data = .{
            .parent = dir,
            .leaf = leaf,
            .config = data_config,
            .inputs = ProposalDonor.input(donor, permission, budget),
        } };
    }
    return recipients;
}

test "transaction majority proposal recovers its receipt after prepared recipients reach quorum" {
    const leaves = application_leaves;
    const ids = VoterStores.ids;
    const payload = "quorum application reply prepared without publication";
    const q = proposalWrite(payload);
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const dir = tmp.dir;
    for ([_][]const u8{ origin_leaf, leaves[0], leaves[1], follower_leaf }) |leaf| {
        try tx.createProtected(a, io, dir, leaf, data_config, &.{seed});
    }
    try tx.create(a, io, dir, control_leaf, control_config, &.{});
    try tx.create(a, io, dir, "proposal-floor", witness_config, &.{});
    const genesis = try tx.inspectProtected(a, io, dir, origin_leaf, data_config);

    var nodes = VoterStores{};
    var owner = try nodes.open(dir, genesis.identity, true);
    defer nodes.close();
    const barrier = try prefixBarrier(genesis.slot, 1, ids[0], null);
    try owner.campaign(&ids, barrier.term, barrier.leader);
    try owner.replicate(&ids, barrier);
    var before: [ids.len]ProposalState = undefined;
    for (&nodes.stores, &before) |*store, *state| state.* = try ProposalState.capture(store);

    var fixture: ProposalWitness = undefined;
    try fixture.init(dir, genesis.identity);
    defer fixture.store.close();
    const proposal = staged: {
        var staging = try tx.open(a, io, dir, origin_leaf, fixture.config());
        defer staging.close();
        const witness = try ProposalState.capture(&fixture.store);
        var policy = ProposalPolicy{ .limit = payload.len };
        const proposed = try staging.prepareProposal(policy.access(), genesis.slot, q, payload, policy.guard());
        try e.expectEqual(null, try staging.resolve(data_access, proposed.resolve));
        try e.expectEqualDeep(witness, try ProposalState.capture(&fixture.store));
        break :staged proposed;
    };
    const witness = try ProposalState.capture(&fixture.store);
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, dir, origin_leaf, data_config));
    try e.expectEqualDeep(try query(q), proposal.resolve);
    var decision = try prefixBarrier(proposal.successor orelse return error.MissingProposal, barrier.term, barrier.leader, barrier);
    decision.kind = .decision;
    var grant = ProposalDonor{ .identity = genesis.identity, .target = decision.slot };
    var donor = try grant.open(dir, origin_leaf);
    defer donor.close();
    var permissions = [_]CatchUp{.{ .identity = genesis.identity }} ** leaves.len;
    var budgets = [_]restore.Budget{ProposalDonor.credit} ** leaves.len;
    const recipients = proposalRecipients(dir, &donor, &permissions, &budgets);

    var invalid = recipients;
    invalid[1].voter = @splat(127);
    try e.expectError(error.UnknownVoter, owner.replicatePrepared(&invalid, decision));
    invalid = recipients;
    invalid[1].data.config.writer = fixture.witness.authority();
    try e.expectError(error.ConfigurationMismatch, owner.replicatePrepared(&invalid, decision));
    {
        const alias_parent = try dir.openDir(io, ".", .{});
        defer alias_parent.close(io);
        invalid = recipients;
        invalid[1].data.parent = alias_parent;
        invalid[1].data.leaf = leaves[0];
        try e.expectError(error.AliasedVoter, owner.replicatePrepared(&invalid, decision));
    }
    try e.expectEqual(ProposalDonor.credit.objects, grant.budget.objects);
    for (&nodes.stores, before) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));

    var floor_store = try tx.open(a, io, dir, "proposal-floor", witness_config);
    defer floor_store.close();
    var keeper = log.Keeper{ .store = &floor_store, .access = witness_access };
    var recovery = try proposalRecovery(dir, &owner, genesis.identity, barrier, &keeper);
    {
        const follower = try Managed.open(a, io, &owner, recovery);
        defer follower.close();
        try e.expectEqual(null, try follower.data.resolve(data_access, proposal.resolve));
    }
    const prior_floor = try keeper.read();
    recovery.tip = decision;
    // B is listed first. A's acceptance must be durable before B runs out
    // of transfer credit.
    const reversed = [_]log.LocalLog.Recipient{ recipients[1], recipients[0] };
    budgets[1].objects = 1;
    try e.expectError(error.OverBudget, owner.replicatePrepared(&reversed, decision));
    const accepted = try ProposalState.capture(&nodes.stores[0]);
    try e.expectEqual(before[0].slot.generation + 1, accepted.slot.generation);
    try e.expectEqualDeep(before[1], try ProposalState.capture(&nodes.stores[1]));
    try e.expectEqual(0, budgets[1].objects);
    try e.expectError(error.UnconfirmedPrefix, Managed.open(a, io, &owner, recovery));
    try e.expectEqualDeep(prior_floor, try keeper.read());
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, dir, follower_leaf, data_config));

    budgets = @splat(ProposalDonor.credit);
    permissions[0].allowed = false;
    try e.expectError(error.AccessDenied, owner.replicatePrepared(&recipients, decision));
    try e.expectEqualDeep(accepted, try ProposalState.capture(&nodes.stores[0]));
    try e.expectEqualDeep(before[1], try ProposalState.capture(&nodes.stores[1]));
    try e.expectEqualDeep(ProposalDonor.credit, budgets[1]);
    permissions[0].allowed = true;
    const first_reads = permissions[0].reads;
    try owner.replicatePrepared(&recipients, decision);
    try e.expect(permissions[0].reads > first_reads);
    try e.expectEqualDeep(ProposalDonor.credit, budgets[0]);
    try e.expectEqualDeep(accepted, try ProposalState.capture(&nodes.stores[0]));
    const second = try ProposalState.capture(&nodes.stores[1]);
    try e.expectEqual(before[1].slot.generation + 1, second.slot.generation);
    try e.expectEqualDeep(before[2], try ProposalState.capture(&nodes.stores[2]));
    const consumed = budgets;
    try owner.replicatePrepared(&recipients, decision);
    try e.expectEqualDeep(consumed, budgets);
    try e.expectEqualDeep(accepted, try ProposalState.capture(&nodes.stores[0]));
    try e.expectEqualDeep(second, try ProposalState.capture(&nodes.stores[1]));
    for (leaves) |leaf| try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, dir, leaf, data_config));
    try e.expectEqualDeep(witness, try ProposalState.capture(&fixture.store));
    try e.expectEqualDeep(genesis.slot, try fixture.current());

    // Only the accepted application copy on A supplies the follower's data.
    var accepted_grant = ProposalDonor{ .identity = genesis.identity, .target = decision.slot };
    var accepted_donor = try accepted_grant.open(dir, leaves[0]);
    defer accepted_donor.close();
    var reader = CatchUp{ .identity = genesis.identity };
    var reader_budget = ProposalDonor.credit;
    recovery.inputs = ProposalDonor.input(&accepted_donor, &reader, &reader_budget);
    const receipt = applied: {
        const follower = try Managed.open(a, io, &owner, recovery);
        defer follower.close();
        try e.expectEqual(1, follower.installed);
        try e.expectEqualDeep(decision.slot, follower.data.directory.slot);
        try e.expectEqualDeep(try follower.journal.floor(), try keeper.read());
        try e.expect(accepted_grant.budget.objects < ProposalDonor.credit.objects);
        break :applied (try follower.data.resolve(data_access, proposal.resolve)) orelse return error.MissingHistoricalReceipt;
    };
    defer receipt.deinit(a);
    try e.expect(receipt.replayed);
    try e.expectEqual(decision.slot.generation, receipt.generation);
    try outcome.verify(receipt.bytes, q, proposal.resolve.digest, decision.slot.generation);
    recovery.inputs = null;
    const reopened = try Managed.open(a, io, &owner, recovery);
    defer reopened.close();
    try e.expectEqual(0, reopened.installed);
    try expectReceipt(&reopened.data, q, receipt);
}

test "transaction majority proposal retries confirmation and resolves a selected replay" {
    const ids = VoterStores.ids;
    const payload = "receipt after confirmation became unavailable";
    const q = proposalWrite(payload);
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const dir = tmp.dir;
    for ([_][]const u8{ origin_leaf, follower_leaf } ++ application_leaves) |leaf| {
        try tx.createProtected(a, io, dir, leaf, data_config, &.{seed});
    }
    try tx.create(a, io, dir, control_leaf, control_config, &.{});
    try tx.create(a, io, dir, "proposal-floor", witness_config, &.{});
    const genesis = try tx.inspectProtected(a, io, dir, origin_leaf, data_config);

    var nodes = VoterStores{};
    var owner = try nodes.open(dir, genesis.identity, true);
    defer nodes.close();
    const barrier = try prefixBarrier(genesis.slot, 1, ids[0], null);
    try owner.campaign(&ids, barrier.term, barrier.leader);
    try owner.replicate(&ids, barrier);
    var before: [ids.len]ProposalState = undefined;
    for (&nodes.stores, &before) |*store, *state| state.* = try ProposalState.capture(store);

    var floor_store = try tx.open(a, io, dir, "proposal-floor", witness_config);
    defer floor_store.close();
    var keeper = log.Keeper{ .store = &floor_store, .access = witness_access };
    var recovery = try proposalRecovery(dir, &owner, genesis.identity, barrier, &keeper);
    var staging = recovery;
    staging.data.leaf = origin_leaf;
    var policy = ProposalPolicy{ .limit = payload.len, .withdraw = .guard };
    try e.expectError(error.AccessDenied, log.prepareDecision(a, io, &owner, staging, policy.access(), q, payload, policy.guard()));
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, dir, origin_leaf, data_config));
    for (&nodes.stores, before) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));

    policy = .{ .limit = payload.len };
    const prepared = try log.prepareDecision(a, io, &owner, staging, policy.access(), q, payload, policy.guard());
    const decision = prepared.decision orelse return error.MissingProposal;
    try e.expectEqualDeep(barrier, prepared.base);
    try e.expectEqualDeep(try query(q), prepared.resolve);
    try e.expectEqual(barrier.index + 1, decision.index);
    try e.expectEqualDeep(@as(?t.Hash, try barrier.address()), decision.previous);
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, dir, origin_leaf, data_config));

    var grant = ProposalDonor{ .identity = genesis.identity, .target = decision.slot };
    var donor = try grant.open(dir, origin_leaf);
    defer donor.close();
    var permissions = [_]CatchUp{.{ .identity = genesis.identity }} ** application_leaves.len;
    var budgets = [_]restore.Budget{ProposalDonor.credit} ** application_leaves.len;
    const recipients = proposalRecipients(dir, &donor, &permissions, &budgets);
    try e.expectError(error.WrongPredecessor, prepared.finish(a, io, &owner, &recipients, recovery, policy.access(), q, policy.guard()));
    for (&nodes.stores, before) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));

    recovery.tip = decision;
    var wrong_recovery = recovery;
    var wrong_authority = data_access;
    wrong_authority.authority[0] ^= 1;
    wrong_recovery.data.config.authority = wrong_authority.authority;
    try e.expectError(error.AccessDenied, prepared.finish(a, io, &owner, &recipients, wrong_recovery, wrong_authority, q, policy.guard()));
    policy.withdraw = .permission;
    try e.expectError(error.AccessDenied, prepared.finish(a, io, &owner, &recipients, recovery, policy.access(), q, policy.guard()));
    policy.withdraw = .never;
    var changed = q;
    var different_amount = q.allocations[0];
    different_amount.quantity -= 1;
    changed.allocations = &.{different_amount};
    try e.expectError(error.OperationConflict, prepared.finish(a, io, &owner, &recipients, recovery, policy.access(), changed, policy.guard()));
    try e.expectEqualDeep(@as([application_leaves.len]restore.Budget, @splat(ProposalDonor.credit)), budgets);
    for (&nodes.stores, before) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));

    const WithdrawApplication = struct {
        policy: *ProposalPolicy,
        permit: *CatchUp,

        fn allow(ctx: *anyopaque, who: writer.Identity, hash: t.Hash) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.policy.withdraw = .permission;
            return CatchUp.allow(self.permit, who, hash);
        }
    };
    var revoked = WithdrawApplication{ .policy = &policy, .permit = &permissions[0] };
    var interrupted = recipients;
    interrupted[0].data.inputs.context = &revoked;
    interrupted[0].data.inputs.allow = WithdrawApplication.allow;
    try e.expectError(error.OutcomeUnknown, prepared.finish(a, io, &owner, &interrupted, recovery, policy.access(), q, policy.guard()));
    try e.expect(policy.withdraw == .permission and permissions[0].reads > 0);
    try e.expectEqual(0, permissions[1].reads);
    for (&nodes.stores, before) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));
    policy.withdraw = .never;
    budgets = @splat(ProposalDonor.credit);

    // The leader's control store meters the vote after its application
    // transfer completes. The withdrawal must still prevent acceptance.
    nodes.revoke_proposal_at_stage = &policy;
    try e.expectError(error.OutcomeUnknown, prepared.finish(a, io, &owner, &recipients, recovery, policy.access(), q, policy.guard()));
    try e.expectEqual(1, nodes.proposal_stage_charges);
    try e.expect(nodes.proposal_stage_bytes > 0);
    try e.expect(policy.withdraw == .permission);
    try e.expectEqual(0, permissions[1].reads);
    for (&nodes.stores, before) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));
    nodes.revoke_proposal_at_stage = null;
    policy.withdraw = .never;
    budgets = @splat(ProposalDonor.credit);

    // Both recipients accept. The independent reader has no transfer grant.
    try e.expectError(error.OutcomeUnknown, prepared.finish(a, io, &owner, &recipients, recovery, policy.access(), q, policy.guard()));
    var accepted: [ids.len]ProposalState = undefined;
    for (&nodes.stores, before, &accepted, 0..) |*store, prior, *saved, i| {
        saved.* = try ProposalState.capture(store);
        const added: u64 = @intFromBool(i < recipients.len);
        try e.expectEqual(prior.slot.generation + added, saved.slot.generation);
    }
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, dir, follower_leaf, data_config));

    var reader = CatchUp{ .identity = genesis.identity };
    var reader_budget = ProposalDonor.credit;
    recovery.inputs = ProposalDonor.input(&donor, &reader, &reader_budget);
    budgets = @splat(ProposalDonor.credit);
    const receipt = try prepared.finish(a, io, &owner, &recipients, recovery, policy.access(), q, policy.guard());
    defer receipt.deinit(a);
    try e.expect(receipt.replayed);
    try e.expectEqual(decision.slot.generation, receipt.generation);
    try outcome.verify(receipt.bytes, q, prepared.resolve.digest, decision.slot.generation);
    for (&nodes.stores, accepted) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));
    try e.expectEqualDeep(decision.slot, (try tx.inspectProtected(a, io, dir, follower_leaf, data_config)).slot);

    recovery.inputs = null;
    try e.expectError(error.StaleFloor, log.prepareDecision(a, io, &owner, staging, policy.access(), q, payload, policy.guard()));
    policy.withdraw = .guard;
    const replay = try log.prepareDecision(a, io, &owner, recovery, policy.access(), q, payload, policy.guard());
    try e.expectEqualDeep(decision, replay.base);
    try e.expectEqual(null, replay.decision);
    try e.expectEqualDeep(prepared.resolve, replay.resolve);
    try e.expectEqual(1, policy.attempts);
    const resolved = try replay.finish(a, io, &owner, &.{}, recovery, policy.access(), q, policy.guard());
    defer resolved.deinit(a);
    try e.expect(resolved.replayed);
    try e.expectEqual(receipt.generation, resolved.generation);
    try e.expectEqualSlices(u8, receipt.bytes, resolved.bytes);
    for (&nodes.stores, accepted) |*store, state| try e.expectEqualDeep(state, try ProposalState.capture(store));
}

// Reachable mask, elected, old read, premature new read, live new read.
const voter_vectors =
    // BEGIN VOTER VECTORS
    \\0 0 1 0 0
    \\1 0 1 0 0
    \\2 0 1 0 0
    \\3 1 0 0 1
    \\4 0 1 0 0
    \\5 0 1 0 0
    \\6 1 0 0 1
    \\7 1 0 0 1
    // END VOTER VECTORS
;

fn tryPinnedRead(owner: *log.LocalLog, peers: []const t.Id, entry: log.Entry) !bool {
    owner.pin(peers, entry, null) catch |err| switch (err) {
        error.NoMajority, error.MissingLeader, error.StaleTerm, error.UnconfirmedPrefix => return false,
        else => return err,
    };
    defer owner.release();
    const policy = owner.policy();
    return policy.current(policy.context, try entry.address());
}

test "transaction majority local log matches every Bend2 campaign and read subset" {
    var rows = std.mem.tokenizeScalar(u8, voter_vectors, '\n');
    const ids = VoterStores.ids;
    for (0..8) |mask| {
        var fields = std.mem.tokenizeScalar(u8, rows.next().?, ' ');
        try e.expectEqual(mask, try std.fmt.parseInt(usize, fields.next().?, 10));
        var expected: [4]bool = undefined;
        for (&expected) |*bit| bit.* = try std.fmt.parseInt(u1, fields.next().?, 10) == 1;
        try e.expect(fields.next() == null);
        var selected: [3]t.Id = undefined;
        var count: usize = 0;
        for (ids, 0..) |id, i| {
            if ((mask >> @intCast(i)) & 1 == 0) continue;
            selected[count] = id;
            count += 1;
        }
        const peers = selected[0..count];
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
        const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
        var nodes = VoterStores{};
        var owner = try nodes.open(tmp.dir, genesis.identity, true);
        defer nodes.close();
        const original = try prefixBarrier(genesis.slot, 1, ids[0], null);
        const replacement = try prefixBarrier(genesis.slot, 2, ids[1], original);
        try owner.campaign(&ids, 1, ids[0]);
        try owner.replicate(&ids, original);
        const elected = if (owner.campaign(peers, 2, ids[1])) |_| true else |err| switch (err) {
            error.NoMajority, error.MissingLeader => false,
            else => return err,
        };
        try e.expectEqual(expected[0], elected);
        try e.expectEqual(expected[1], try tryPinnedRead(&owner, &ids, original));
        try e.expectEqual(expected[2], try tryPinnedRead(&owner, peers, replacement));
        if (elected) try owner.replicate(peers, replacement);
        try e.expectEqual(expected[3], try tryPinnedRead(&owner, peers, replacement));
    }
    try e.expect(rows.next() == null);
}

const Managed = log.Follower(log.LocalLog);

// Original exported session contract. Every historical endpoint needs
// actual votes. Providers without setAncestor stay on that stricter path.
const BallotProvider = struct {
    owner: *log.LocalLog,

    pub fn configuration(self: *@This()) m.Configuration {
        return self.owner.configuration();
    }

    pub fn boundTo(self: *@This(), id: t.Id, identity: writer.Identity) bool {
        return self.owner.boundTo(id, identity);
    }

    pub fn pinSession(self: *@This(), peers: []const t.Id, tip: log.Entry) !Session {
        return .{ .inner = try self.owner.pinSession(peers, tip) };
    }

    pub const Session = struct {
        inner: log.LocalLog.Session,
        pub fn policy(self: *Session) log.Policy {
            return self.inner.policy();
        }
        pub fn readPinned(self: *Session, index: u64) !log.Entry {
            return self.inner.readPinned(index);
        }
        pub fn setBoundary(self: *Session, earlier: log.Entry) !void {
            return self.inner.setBoundary(earlier);
        }
        pub fn evidence(self: *Session, entry: log.Entry, buffer: []m.Vote) ![]const m.Vote {
            return self.inner.evidence(entry, buffer);
        }
        pub fn release(self: *Session) void {
            self.inner.release();
        }
    };
};

const RevokeTransfer = struct {
    voters: *VoterStores,
    reads: usize = 0,

    fn allow(ctx: *anyopaque, _: writer.Identity, _: t.Hash) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.reads += 1;
        if (self.reads == 2) self.voters.revoked = VoterStores.ids[1];
        // The donor remains authorized. Voter loss must stop recovery.
        return true;
    }
};

const InterruptedSource = struct {
    dir: std.Io.Dir,
    voters: *VoterStores,
    delivered: usize = 0,
    interrupt: bool = true,
    const loose = @import("storage/transaction_loose.zig");

    fn size(ctx: *anyopaque, hash: t.Hash) !u64 {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const file = try loose.open(io, self.dir, hash, 4 << 20, .{});
        defer file.close(io);
        return (try file.stat(io)).size;
    }

    fn read(ctx: *anyopaque, hash: t.Hash, total: u64, offset: u64, out: []u8) !usize {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const file = try loose.open(io, self.dir, hash, total, .{});
        defer file.close(io);
        const count = try file.readPositionalAll(io, if (self.interrupt) out[0..1] else out, offset);
        self.delivered += count;
        if (self.interrupt) self.voters.revoked = VoterStores.ids[1];
        return count;
    }
};

fn future(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
    return .{ .nanoseconds = 8_000_000_000 * std.time.ns_per_s };
}

fn managedRecovery(dir: std.Io.Dir, identity: writer.Identity, barrier: log.Entry, decision: log.Entry, tip: log.Entry, origin: *tx.Store, write: t.Commit, receipt: tx.Result) !void {
    const keeper_leaf = "independent-floor";
    const ids = VoterStores.ids;
    var jumped = io;
    var vtable = io.vtable.*;
    jumped.vtable = &vtable;
    var nodes = VoterStores{ .voter_io = jumped };
    var owner = try nodes.open(dir, identity, true);
    defer nodes.close();
    var cfg = control_config;
    cfg.scope.store_id = @splat(88);
    cfg.max_replies = 1;
    var caller = control_access;
    caller.scope = cfg.scope;
    caller.client = @splat(89);
    try tx.create(a, io, dir, keeper_leaf, cfg, &.{});
    try tx.create(a, io, dir, "stale", control_config, &.{});
    try tx.create(a, io, dir, "other-genesis", control_config, &.{seed});
    {
        var store = try tx.open(a, io, dir, keeper_leaf, cfg);
        defer store.close();
        var keeper = log.Keeper{ .store = &store, .access = caller };
        try e.expectError(error.NotEnrolled, keeper.read());
        var control = try tx.open(a, io, dir, control_leaf, control_config);
        defer control.close();
        var journal = log.Journal{
            .store = &control,
            .access = control_access,
            .cluster = cluster,
            .identity = identity,
            .initial = barrier.configuration,
            .policy = owner.policy(),
            .recycle_replies = true,
        };
        var aliased = log.Keeper{ .store = &control, .access = control_access };
        try e.expectError(error.WrongIdentity, aliased.enroll(&journal));
        try keeper.enroll(&journal);
        try e.expectError(error.AlreadyEnrolled, keeper.enroll(&journal));
        try e.expectEqualDeep(try journal.floor(), try keeper.read());
    }
    var store = try tx.open(a, io, dir, keeper_leaf, cfg);
    defer store.close();
    var keeper = log.Keeper{ .store = &store, .access = caller };
    var req = log.Recovery{
        .keeper = &keeper,
        .control = .{ .parent = dir, .leaf = control_leaf, .config = control_config },
        .access = control_access,
        .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
        .peers = ids[0..2],
        .tip = decision,
        .page_size = 2,
    };
    try owner.campaign(&ids, barrier.term, barrier.leader);
    try owner.replicate(&ids, barrier);
    nodes.deny_append = ids[1];
    try e.expectError(error.AccessDenied, owner.replicate(&ids, decision));
    try e.expectError(error.UnconfirmedPrefix, Managed.open(a, io, &owner, req));
    vtable.now = future;
    for (&nodes.stores) |*store_view| try e.expectEqual(std.Io.Timestamp.now(jumped, .real), std.Io.Timestamp.now(store_view.io, .real));
    try e.expect(std.Io.Timestamp.now(jumped, .real).nanoseconds > std.Io.Timestamp.now(io, .real).nanoseconds);
    try e.expectError(error.UnconfirmedPrefix, Managed.open(a, jumped, &owner, req));
    vtable.now = io.vtable.now;
    try e.expectEqual(0, (try keeper.read()).generation);
    {
        var unchanged = try tx.open(a, io, dir, control_leaf, control_config);
        defer unchanged.close();
        try e.expectEqual(0, unchanged.directory.slot.generation);
    }
    nodes.deny_append = null;
    try owner.replicate(&ids, decision);
    req.peers = ids[1..3];
    try owner.campaign(req.peers, tip.term, tip.leader);
    try owner.replicate(req.peers, tip);
    req.tip = tip;

    var invalid = req;
    invalid.control.leaf = "other-genesis";
    try e.expectError(error.WrongIdentity, Managed.open(a, io, &owner, invalid));
    invalid = req;
    invalid.page_size = 0;
    try e.expectError(error.LimitExceeded, Managed.open(a, io, &owner, invalid));
    invalid.access.client[0] ^= 1;
    invalid.page_size = 2;
    try e.expectError(error.WrongIdentity, Managed.open(a, io, &owner, invalid));

    // The historical page is usable only as a resume point.
    try e.expectError(error.CatchUpRequired, Managed.open(a, io, &owner, req));
    const historical = try keeper.read();
    try e.expectEqual(decision.index, historical.index);
    try e.expectEqualDeep(@as(?t.Hash, try decision.address()), historical.address);
    try e.expectEqualDeep(barrier.slot, (try tx.inspectProtected(a, io, dir, follower_leaf, data_config)).slot);
    invalid = req;
    invalid.control.leaf = "stale";
    try e.expectError(error.StaleGeneration, Managed.open(a, io, &owner, invalid));

    var revoke = RevokeTransfer{ .voters = &nodes };
    var budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
    const donors = [_]std.Io.Dir{origin.directory.data.dir};
    req.inputs = .{ .donors = &donors, .budget = &budget, .context = &revoke, .allow = RevokeTransfer.allow };
    try e.expectError(error.AccessDenied, Managed.open(a, io, &owner, req));
    try e.expectEqual(2, revoke.reads);
    try e.expectEqualDeep(barrier.slot, (try tx.inspectProtected(a, io, dir, follower_leaf, data_config)).slot);
    try e.expectEqual(tip.index, (try keeper.read()).index);
    const sealed = store.directory.slot.generation;
    try e.expectEqual(2, (try store.clientWindow(caller)).floor);

    nodes.revoked = null;
    var donor = CatchUp{ .identity = identity };
    // Lose the session after the first real byte leaves the donor. An
    // incomplete object cannot publish a readable slot or authorize retry.
    var interrupted = InterruptedSource{ .dir = donors[0], .voters = &nodes };
    req.inputs = donor.input(&.{}, &budget);
    req.inputs.?.remote = .{ .identity = identity, .target = tip.slot, .source = .{
        .context = &interrupted,
        .size = InterruptedSource.size,
        .read = InterruptedSource.read,
    } };
    try e.expectError(error.AccessDenied, Managed.open(a, io, &owner, req));
    try e.expectEqual(1, interrupted.delivered);
    try e.expectEqualDeep(barrier.slot, (try tx.inspectProtected(a, io, dir, follower_leaf, data_config)).slot);
    nodes.revoked = null;

    // A donor can outlive an independent withdrawal of local inspection
    // rights. Recheck the keeper before exposing even a fully copied cut.
    const DenyKeeper = struct {
        fn allow(ctx: *anyopaque, _: writer.Identity, _: t.Hash) bool {
            const grant: *WithdrawLocal = @ptrCast(@alignCast(ctx));
            grant.debit = 1;
            return true;
        }
    };
    var grant = WithdrawLocal{ .inspect_only = true };
    keeper.access.policy = grant.policy();
    var withdrawn = req;
    withdrawn.data.leaf = "withdrawn";
    try tx.createProtected(a, io, dir, withdrawn.data.leaf, data_config, &.{});
    withdrawn.inputs = .{ .donors = &donors, .budget = &budget, .context = &grant, .allow = DenyKeeper.allow };
    try e.expectError(error.AccessDenied, Managed.open(a, io, &owner, withdrawn));
    try e.expectEqual(1, grant.debit);
    try e.expectEqualDeep(tip.slot, (try tx.inspectProtected(a, io, dir, withdrawn.data.leaf, data_config)).slot);
    keeper.access.policy = null;

    donor.reads = 0;
    req.inputs = donor.input(&donors, &budget);
    const refresh = try prefixBarrier(tip.slot, 3, ids[2], tip);
    {
        const follower = try Managed.open(a, io, &owner, req);
        defer follower.close();
        try e.expectEqual(0, follower.installed);
        try e.expectEqual(sealed, store.directory.slot.generation);
        try e.expect(donor.reads > 0);
        try expectReceipt(&follower.data, write, receipt);
        try e.expectError(error.ReadOnlyReplica, follower.data.stage(data_access, "no publication"));
        try e.expectError(error.StaleFloor, keeper.advance(&follower.journal, historical, tip));
        owner.release();
        try owner.campaign(req.peers, refresh.term, refresh.leader);
        try owner.replicate(req.peers, refresh);
        try owner.pin(req.peers, refresh, null);
        try e.expectError(error.WriterFenced, follower.data.resolve(data_access, try query(write)));
        try e.expectError(error.OutcomeUnknown, follower.data.resolve(data_access, try query(write)));
    }
    // Closing the old follower cannot release the new pin.
    const active = owner.policy();
    try e.expect(active.current(active.context, try refresh.address()));
    owner.release();
    req.tip = refresh;
    req.inputs = null;
    const reopened = try Managed.open(a, io, &owner, req);
    defer reopened.close();
    try e.expectEqual(1, reopened.installed);
    try e.expectEqualDeep(try reopened.journal.floor(), try keeper.read());
    try e.expectEqualDeep(decision.slot, reopened.data.directory.slot);
    try expectReceipt(&reopened.data, write, receipt);
    try e.expectEqual(1, reopened.data.directory.slot.generation);
}

// An injected error leaves the current filesystem visible after reopen.
// Compare both retries with the rows generated by the Bend 2 model.
// BEGIN KEEPER CUT VECTORS
const keeper_cuts =
    \\write 0 1 1 2 1 0
    \\file_sync 0 1 1 2 1 0
    \\rename 1 2 1 2 1 0
    \\directory_sync 1 2 1 2 1 0
;
// END KEEPER CUT VECTORS

test "transaction majority managed follower retries a lost keeper publication without duplicating projection entries (Bend2)" {
    var predictions_by_step = std.mem.splitScalar(u8, keeper_cuts, '\n');
    const Cut = struct {
        target: slots.Step,
        fired: bool = false,
        fn visit(ctx: *anyopaque, step: slots.Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.target == step) {
                self.fired = true;
                return error.InterruptedKeeper;
            }
        }
    };
    for (std.enums.values(slots.Step)) |step| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const dir = tmp.dir;
        try tx.createProtected(a, io, dir, follower_leaf, data_config, &.{});
        try tx.create(a, io, dir, control_leaf, control_config, &.{});
        try tx.create(a, io, dir, "floor", witness_config, &.{});
        const data = try tx.inspectProtected(a, io, dir, follower_leaf, data_config);
        var nodes = VoterStores{};
        var owner = try nodes.open(dir, data.identity, true);
        defer nodes.close();
        const peers = VoterStores.ids[0..2];
        const tip = try prefixBarrier(data.slot, 1, peers[0], null);
        try owner.campaign(peers, tip.term, tip.leader);
        try owner.replicate(peers, tip);
        var keeper: log.Keeper = undefined;
        const req = log.Recovery{
            .keeper = &keeper,
            .control = .{ .parent = dir, .leaf = control_leaf, .config = control_config },
            .access = control_access,
            .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
            .peers = peers,
            .tip = tip,
        };
        {
            var store = try tx.open(a, io, dir, "floor", witness_config);
            defer store.close();
            keeper = .{ .store = &store, .access = witness_access };
            {
                var control = try tx.open(a, io, dir, control_leaf, control_config);
                defer control.close();
                var journal = log.Journal{
                    .store = &control,
                    .access = control_access,
                    .cluster = cluster,
                    .identity = data.identity,
                    .initial = tip.configuration,
                    .policy = owner.policy(),
                    .recycle_replies = true,
                };
                try keeper.enroll(&journal);
            }
            var cut = Cut{ .target = step };
            store.hook = .{ .context = &cut, .visit = Cut.visit };
            try e.expectError(error.OutcomeUnknown, Managed.open(a, io, &owner, req));
            try e.expect(cut.fired);
            try e.expectError(error.OutcomeUnknown, keeper.read());
            try e.expectEqualDeep(data.slot, (try tx.inspectProtected(a, io, dir, follower_leaf, data_config)).slot);
        }
        // The local projection already reached the tip. It must still be
        // certified against the voters and externally persisted on retry.
        var store = try tx.open(a, io, dir, "floor", witness_config);
        defer store.close();
        keeper = .{ .store = &store, .access = witness_access };
        const before = try keeper.read();
        const generation = store.directory.slot.generation;
        const predicted = predictions_by_step.next() orelse return error.MissingPrediction;
        try e.expectEqual(@as(u64, switch (step) {
            .write, .file_sync => 0,
            .rename, .directory_sync => 1,
        }), before.index);
        nodes.revoked = peers[1];
        try e.expectError(error.AccessDenied, Managed.open(a, io, &owner, req));
        try e.expectEqualDeep(before, try keeper.read());
        nodes.revoked = null;
        for (0..2) |_| {
            const follower = try Managed.open(a, io, &owner, req);
            defer follower.close();
            try e.expectEqual(0, follower.installed);
            try e.expectEqual(1, follower.control.directory.slot.generation);
            try e.expectEqual(2, store.directory.slot.generation);
            try e.expectEqualDeep(try follower.journal.floor(), try keeper.read());
            try e.expectEqualDeep(data.slot, follower.data.directory.slot);
            var buffer: [180]u8 = undefined;
            const actual = try std.fmt.bufPrint(&buffer, "{s} {d} {d} {d} {d} {d} {d}", .{
                @tagName(step),                  before.index,                               generation,                              (try keeper.read()).index,
                store.directory.slot.generation, follower.control.directory.slot.generation, follower.data.directory.slot.generation,
            });
            try e.expectEqualStrings(predicted, actual);
        }
    }
    try e.expect(predictions_by_step.next() == null);
}

const WithdrawLocal = struct {
    debit: usize = 0,
    inspect_only: bool,

    fn inspect(ctx: *anyopaque, _: t.Id) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        return !self.inspect_only or self.debit == 0;
    }
    fn allow(ctx: *anyopaque, _: t.Id, q: t.Request) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        return q != .commit or self.inspect_only or self.debit == 0;
    }
    fn stage(ctx: *anyopaque, _: t.Id, _: usize) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.debit += 1;
        return true;
    }
    fn policy(self: *@This()) tx.Policy {
        return .{ .context = self, .allow = allow, .allow_inspect = inspect, .allow_stage = stage };
    }
};

test "transaction majority local withdrawal at projection staging precedes publication" {
    try withdrawalDuringStage(.projection);
}

test "transaction majority local withdrawal at keeper staging precedes publication" {
    try withdrawalDuringStage(.keeper);
}

test "transaction majority local withdrawal at enrollment staging precedes publication" {
    try withdrawalDuringStage(.enrollment);
}

fn withdrawalDuringStage(target: enum { projection, keeper, enrollment }) !void {
    for ([_]bool{ true, false }) |inspect_only| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const dir = tmp.dir;
        try tx.createProtected(a, io, dir, follower_leaf, data_config, &.{});
        try tx.create(a, io, dir, control_leaf, control_config, &.{});
        try tx.create(a, io, dir, "floor", witness_config, &.{});
        const data = try tx.inspectProtected(a, io, dir, follower_leaf, data_config);
        var control = try tx.open(a, io, dir, control_leaf, control_config);
        defer control.close();
        var store = try tx.open(a, io, dir, "floor", witness_config);
        defer store.close();
        const tip = try prefixBarrier(data.slot, 1, voters[0].id, null);
        var provider = Provider{ .current_entry = try tip.address() };
        const proofs = try provider.claim(tip);
        var journal = provider.journal(&control, data.identity, tip.configuration);
        var keeper = log.Keeper{ .store = &store, .access = witness_access };
        var local = WithdrawLocal{ .inspect_only = inspect_only };
        if (target == .enrollment) {
            keeper.access.policy = local.policy();
            try e.expectError(error.AccessDenied, keeper.enroll(&journal));
            try e.expectEqual(0, store.directory.slot.generation);
        } else {
            try keeper.enroll(&journal);
            const minimum = try keeper.read();
            if (target == .projection) {
                journal.access.policy = local.policy();
                try e.expectError(error.AccessDenied, journal.applyPrefix(null, &.{tip}, configuration, &proofs));
                try e.expectEqual(0, control.directory.slot.generation);
            } else {
                try e.expectEqual(1, try journal.applyPrefix(null, &.{tip}, configuration, &proofs));
                keeper.access.policy = local.policy();
                try e.expectError(error.AccessDenied, keeper.advance(&journal, minimum, tip));
                try e.expectEqual(1, store.directory.slot.generation);
            }
        }
        try e.expectEqual(1, local.debit);
        try e.expect(provider.authenticate);
    }
}

test "transaction majority repair preserves the vote but never treats learned history as acceptance" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    const ids = VoterStores.ids;
    const peers = ids[1..3];
    const barrier = try prefixBarrier(genesis.slot, 1, ids[1], null);
    var nodes = VoterStores{};
    {
        var all = try nodes.open(tmp.dir, genesis.identity, true);
        defer nodes.close();
        try all.campaign(&ids, 1, ids[1]);
        try all.replicate(peers, barrier);
        try e.expectError(error.StaleLog, all.campaign(&ids, 2, ids[0]));
        try e.expectError(error.UnconfirmedPrefix, all.pin(ids[0..2], barrier, null));
        var members = all.members[0..3].*;
        for (&members) |*member| member.configuration = configuration;
        var survivors = try log.LocalLog.init(members[1..]);
        const target = members[0];
        const request_repair = log.Repair{ .peers = peers, .tip = barrier, .target = target };
        try e.expectError(error.AliasedVoter, log.repair(&all, request_repair));
        try e.expectEqual(1, try log.repair(&survivors, request_repair));
        try e.expectEqual(0, try log.repair(&survivors, request_repair));
        const h = try target.current();
        try e.expect(h.learned);
        try e.expectEqualDeep(@as(?t.Id, ids[1]), h.leader);
        try e.expectEqual(1, h.term);
        try e.expectEqual(3, h.revision);
        try e.expectEqualDeep(@as(?log.Entry, null), try target.at(1));
        try e.expectEqualDeep(@as(?log.Entry, barrier), try target.historyAt(1));
    }
    var owner = try nodes.open(tmp.dir, genesis.identity, false);
    defer nodes.close();
    try e.expectError(error.UnconfirmedPrefix, owner.pin(ids[0..2], barrier, null));
    try e.expectError(error.ReelectionRequired, owner.replicate(ids[0..2], barrier));
    try e.expectError(error.ReelectionRequired, owner.campaign(ids[0..2], 1, ids[1]));
    try owner.campaign(ids[0..2], 2, ids[0]);
    const fresh = try prefixBarrier(genesis.slot, 2, ids[0], barrier);
    try e.expectError(error.UnconfirmedPrefix, owner.pin(ids[0..2], fresh, null));
    try owner.replicate(ids[0..2], fresh);
    try e.expectError(error.UnconfirmedPrefix, owner.pin(ids[0..2], fresh, barrier));
    var session = try owner.pinSession(ids[0..2], fresh);
    defer session.release();
    try e.expectEqualDeep(barrier, try session.readPinned(1));
    try session.setAncestor(barrier);
    var votes: [2]m.Vote = undefined;
    try e.expectError(error.UnconfirmedPrefix, session.evidence(barrier, &votes));
    const policy = session.policy();
    var synthetic = Provider{};
    const forged = try synthetic.claim(barrier);
    try e.expect(!policy.certified(policy.context, try barrier.claim(), &forged));
    try e.expect(policy.includes.?(policy.context, try barrier.claim(), try fresh.claim()));
    _ = try session.evidence(fresh, &votes);
}

fn repairEarlierDecision(dir: std.Io.Dir, identity: writer.Identity, barrier: log.Entry, decision: log.Entry, tip: log.Entry, origin: *tx.Store, write: t.Commit, receipt: tx.Result) !void {
    const ids = VoterStores.ids;
    const peers = ids[1..3];
    var nodes = VoterStores{ .window = 4 };
    var before: log.replica.Head = undefined;
    {
        var all = try nodes.open(dir, identity, true);
        defer nodes.close();
        try all.campaign(&ids, 1, ids[0]);
        try all.replicate(&ids, barrier);
        // B and C recorded the write before A failed.
        nodes.deny_append = ids[0];
        try e.expectError(error.AccessDenied, all.replicate(&.{ ids[1], ids[2], ids[0] }, decision));
        nodes.deny_append = null;
        try all.campaign(peers, tip.term, tip.leader);
        try all.replicate(peers, tip);
        try e.expectError(error.StaleLog, all.campaign(&ids, 3, ids[0]));
        var members = all.members[0..3].*;
        for (&members) |*member| member.configuration = configuration;
        const target = members[0];
        before = try target.current();
        var survivors = try log.LocalLog.init(members[1..]);
        var plan = log.Repair{
            .peers = peers,
            .tip = tip,
            .target = target,
            .limit = 1,
            .data = .{ .parent = dir, .leaf = follower_leaf, .config = data_config },
        };
        try e.expectError(error.InvalidDonors, log.repair(&survivors, plan));
        var interrupted = InterruptedSource{ .dir = origin.directory.data.dir, .voters = &nodes };
        var donor = CatchUp{ .identity = identity };
        var budget = restore.Budget{ .objects = 400, .bytes = 4 << 20 };
        var input = donor.input(&.{}, &budget);
        input.remote = .{ .identity = identity, .target = barrier.slot, .source = .{
            .context = &interrupted,
            .size = InterruptedSource.size,
            .read = InterruptedSource.read,
        } };
        plan.inputs = (&input)[0..1];
        try e.expectError(error.InvalidDonors, log.repair(&survivors, plan));
        try e.expectEqual(0, donor.reads);
        input.remote.?.target = decision.slot;
        try e.expectError(error.AccessDenied, log.repair(&survivors, plan));
        try e.expectEqual(1, interrupted.delivered);
        try e.expectEqualDeep(before, try target.current());
        nodes.revoked = null;
        interrupted.interrupt = false;
        nodes.revoke_at_stage = ids[1];
        try e.expectError(error.AccessDenied, log.repair(&survivors, plan));
        try e.expectEqual(1, nodes.repair_stages);
        try e.expectEqualDeep(before, try target.current());
        try e.expectEqualDeep(@as(?log.Entry, null), try target.historyAt(2));
        nodes.revoke_at_stage = null;
        nodes.revoked = null;
        try e.expectError(error.CatchUpRequired, log.repair(&survivors, plan));
        const learned = try target.current();
        try e.expect(learned.learned and learned.leader == null);
        try e.expectEqual(tip.term, learned.term);
        try e.expectEqualDeep(@as(?log.Entry, decision), learned.last);
        try e.expectEqualDeep(@as(?log.Entry, null), try target.at(2));
        try e.expectEqualDeep(@as(?log.Entry, barrier), try target.at(1));
        try e.expectError(error.ReelectionRequired, target.vote(learned, tip.leader, decision));
        try e.expectError(error.ReelectionRequired, target.append(learned, tip));
        try e.expectEqualDeep(barrier.slot, (try tx.inspectProtected(a, io, dir, follower_leaf, data_config)).slot);
    }
    const fresh = try prefixBarrier(tip.slot, 3, ids[0], tip);
    {
        const reopened = try nodes.open(dir, identity, false);
        defer nodes.close();
        var members = reopened.members[0..3].*;
        for (&members) |*member| member.configuration = configuration;
        const target = members[0];
        var survivors = try log.LocalLog.init(members[1..]);
        const plan = log.Repair{ .peers = peers, .tip = tip, .target = target };
        try e.expectEqual(1, try log.repair(&survivors, plan));
        const repaired = try target.current();
        try e.expect(repaired.learned and repaired.leader == null);
        try e.expectEqual(5, repaired.revision);
        try e.expectEqual(4, (try target.store.clientWindow(target.access)).floor);
        try e.expectEqual(0, try log.repair(&survivors, plan));
        // Even after receipt recycling only the identical historical learn
        // can replay. An append request at its serial is a different event.
        {
            var session = try survivors.pinSession(peers, tip);
            defer session.release();
            try session.setAncestor(decision);
            var votes: [2]m.Vote = undefined;
            const certificate = log.replica.Certificate{ .tip = tip, .policy = session.policy(), .proofs = try session.evidence(tip, &votes) };
            const old = try target.learn(before, decision, certificate, null);
            try e.expect(old.learned and old.revision == 4);
            try e.expectError(error.OperationConflict, target.append(before, decision));
            try e.expectEqualDeep(repaired, try target.current());
        }
        // C now disappears. Only A and B make the new election and barrier.
        var next = try log.LocalLog.init(members[0..2]);
        try e.expectError(error.UnconfirmedPrefix, next.pin(ids[0..2], tip, null));
        try next.campaign(ids[0..2], fresh.term, fresh.leader);
        try e.expectError(error.UnconfirmedPrefix, next.pin(ids[0..2], fresh, null));
        try next.replicate(ids[0..2], fresh);
        try e.expectEqualDeep(@as(?log.Entry, null), try target.at(2));
        try e.expectEqualDeep(@as(?log.Entry, null), try target.at(3));
        try e.expectEqualDeep(@as(?log.Entry, fresh), try target.at(4));
    }
    const reopened = try nodes.open(dir, identity, false);
    defer nodes.close();
    var members = reopened.members[0..2].*;
    for (&members) |*member| member.configuration = configuration;
    var active = try log.LocalLog.init(&members);
    try e.expectError(error.UnconfirmedPrefix, active.pin(ids[0..2], fresh, decision));
    try recoverFromRepaired(dir, identity, &active, fresh, decision, write, receipt);
}

fn recoverFromRepaired(dir: std.Io.Dir, identity: writer.Identity, active: *log.LocalLog, fresh: log.Entry, decision: log.Entry, write: t.Commit, receipt: tx.Result) !void {
    const Grant = struct {
        expected: writer.Identity,
        slot: slots.Slot,
        fn allow(ctx: *anyopaque, who: writer.Identity, cut: slots.Slot, _: t.Hash) bool {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            return std.meta.eql(self.expected, who) and std.meta.eql(self.slot, cut);
        }
    };
    var grant = Grant{ .expected = identity, .slot = decision.slot };
    var sending = restore.Budget{ .objects = 400, .bytes = 4 << 20 };
    var receiving = sending;
    // The only donor is A's inactive replica. The original source and C
    // are absent from this reader's roster and transfer inputs.
    var donor = try tx.Donor.openStaged(a, io, dir, follower_leaf, data_config, .{
        .identity = identity,
        .target = decision.slot,
        .context = &grant,
        .allow = Grant.allow,
        .budget = &sending,
    });
    defer donor.close();
    try tx.createProtected(a, io, dir, "new-reader", data_config, &.{});
    var cfg = control_config;
    cfg.scope.store_id = @splat(88);
    var caller = control_access;
    caller.scope = cfg.scope;
    caller.client = @splat(89);
    try tx.create(a, io, dir, "reader-floor", cfg, &.{});
    var store = try tx.open(a, io, dir, "reader-floor", cfg);
    defer store.close();
    var keeper = log.Keeper{ .store = &store, .access = caller };
    {
        var control = try tx.open(a, io, dir, control_leaf, control_config);
        defer control.close();
        var journal = log.Journal{
            .store = &control,
            .access = control_access,
            .cluster = cluster,
            .identity = identity,
            .initial = fresh.configuration,
            .policy = active.policy(),
        };
        try keeper.enroll(&journal);
    }
    var permission = CatchUp{ .identity = identity };
    var input = permission.input(&.{}, &receiving);
    input.remote = .{ .identity = identity, .target = decision.slot, .source = donor.stream() };
    var plan = log.Recovery{
        .keeper = &keeper,
        .control = .{ .parent = dir, .leaf = control_leaf, .config = control_config },
        .access = control_access,
        .data = .{ .parent = dir, .leaf = "new-reader", .config = data_config },
        .peers = VoterStores.ids[0..2],
        .tip = fresh,
        .inputs = input,
        .page_size = 1,
        .max_pages = 2,
    };
    var legacy = BallotProvider{ .owner = active };
    plan.max_pages = 1;
    try e.expectError(error.CatchUpRequired, log.Follower(BallotProvider).open(a, io, &legacy, plan));
    try e.expectError(error.UnconfirmedPrefix, log.Follower(BallotProvider).open(a, io, &legacy, plan));
    try e.expectEqual(1, (try keeper.read()).index);
    try e.expectError(error.CatchUpRequired, Managed.open(a, io, active, plan));
    plan.max_pages = 2;
    try e.expectEqualDeep(@as(?t.Hash, try decision.address()), (try keeper.read()).address);
    try e.expectEqual(0, permission.reads);
    {
        const follower = try Managed.open(a, io, active, plan);
        defer follower.close();
        try e.expectEqual(2, follower.installed);
        try e.expect(permission.reads > 0 and sending.objects < 400);
        try expectReceipt(&follower.data, write, receipt);
    }
    plan.inputs = null;
    // A follower can already have selected this exact decision. Learning
    // may reverify its data, while an ordinary new proposal cannot reuse it.
    const sent = sending.objects;
    try e.expectError(error.StaleGeneration, tx.prepareReplica(a, io, dir, "new-reader", data_config, input));
    var changed = input;
    changed.remote.?.target.descriptor[9] ^= 1;
    try e.expectError(error.DivergentHistory, tx.prepareLearnedReplica(a, io, dir, "new-reader", data_config, changed));
    var starved = input;
    starved.max_replay_visits = 0;
    try e.expectError(error.OverBudget, tx.prepareLearnedReplica(a, io, dir, "new-reader", data_config, starved));
    try tx.prepareLearnedReplica(a, io, dir, "new-reader", data_config, input);
    try e.expectEqual(sent, sending.objects);
    try e.expectEqualDeep(decision.slot, (try tx.inspectProtected(a, io, dir, "new-reader", data_config)).slot);
    const restored = try Managed.open(a, io, active, plan);
    defer restored.close();
    try e.expectEqual(0, restored.installed);
    try expectReceipt(&restored.data, write, receipt);
}

test "transaction majority repair refuses a withdrawn target inspection before publication" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    const ids = VoterStores.ids;
    const peers = ids[1..3];
    const barrier = try prefixBarrier(genesis.slot, 1, ids[1], null);
    var nodes = VoterStores{};
    const all = try nodes.open(tmp.dir, genesis.identity, true);
    defer nodes.close();
    var members = all.members[0..3].*;
    for (&members) |*member| member.configuration = configuration;
    var sponsors = try log.LocalLog.init(members[1..]);
    try sponsors.campaign(peers, barrier.term, barrier.leader);
    try sponsors.replicate(peers, barrier);
    const target = members[0];
    const plan = log.Repair{ .peers = peers, .tip = barrier, .target = target };
    nodes.revoke_inspect_only = true;
    nodes.revoke_at_stage = ids[0];
    try e.expectError(error.AccessDenied, log.repair(&sponsors, plan));
    try e.expectEqual(1, nodes.repair_stages);
    nodes.revoked = null;
    nodes.revoke_at_stage = null;
    try e.expectEqualDeep(log.replica.Head{}, try target.current());
    try e.expectEqual(0, target.store.directory.slot.generation);
    try e.expectEqual(1, try log.repair(&sponsors, plan));
    try e.expectEqual(0, try log.repair(&sponsors, plan));
    const head = try target.current();
    try e.expect(head.learned and head.leader == null and head.revision == 1);
}

test "transaction majority repair rejects a fork, short quorum, recycled pin and stale sponsor" {
    const ids = VoterStores.ids;
    const peers = ids[1..3];
    for ([_]bool{ true, false }) |fork| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
        const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
        const first = try prefixBarrier(genesis.slot, 1, ids[1], null);
        const tip = try prefixBarrier(genesis.slot, 2, ids[1], first);
        var nodes = VoterStores{};
        const all = try nodes.open(tmp.dir, genesis.identity, true);
        defer nodes.close();
        var members = all.members[0..3].*;
        for (&members) |*member| member.configuration = configuration;
        const target = members[0];
        var sponsors = try log.LocalLog.init(members[1..]);
        try sponsors.campaign(peers, first.term, first.leader);
        try sponsors.replicate(peers, first);
        const voted = try target.vote(try target.observe(.{}, 1), ids[2], null);
        const plan = log.Repair{ .peers = peers, .tip = first, .target = target };
        if (fork) {
            const conflict = try prefixBarrier(genesis.slot, 1, ids[2], null);
            const other = try target.append(voted, conflict);
            try e.expectError(error.WrongPredecessor, log.repair(&sponsors, plan));
            try e.expectEqualDeep(other, try target.current());
            try e.expectEqualDeep(@as(?log.Entry, conflict), try target.at(1));
            continue;
        }
        var votes: [2]m.Vote = undefined;
        var old = try sponsors.pinSession(peers, first);
        var proof = log.replica.Certificate{ .policy = old.policy(), .tip = first, .proofs = try old.evidence(first, &votes) };
        old.release();
        {
            var current = try sponsors.pinSession(peers, first);
            defer current.release();
            try e.expectError(error.UnconfirmedPrefix, target.learn(voted, first, proof, null));
            proof.policy = current.policy();
            proof.proofs = votes[0..1];
            try e.expectError(error.NoMajority, target.learn(voted, first, proof, null));
            proof.proofs = &votes;
            votes[1].voter = ids[0];
            try e.expectError(error.AliasedVoter, target.learn(voted, first, proof, null));
            try e.expectEqualDeep(voted, try target.current());
        }
        try e.expectEqual(1, try log.repair(&sponsors, plan));
        const learned = try target.current();
        try e.expectEqualDeep(voted.leader, learned.leader);
        try e.expectEqualDeep(@as(?log.Entry, null), try target.at(1));
        try sponsors.campaign(peers, tip.term, tip.leader);
        try sponsors.replicate(peers, tip);
        const future_head = try target.observe(learned, 3);
        var late = plan;
        late.tip = tip;
        try e.expectError(error.StaleTerm, log.repair(&sponsors, late));
        try e.expectEqualDeep(future_head, try target.current());
    }
}

// Inject a change while the second reply is in transit. Both sources read
// the real journals. The first voter cannot be checked just once, before
// the second request leaves.
const DelayedVoter = struct {
    const Self = @This();
    const Owner = @import("service/register_local_log.zig").Coordinator(Self);
    const Phase = enum { acquire, read, replicate };
    const Event = enum { finish, cancel, expire, release_old, reply_error };
    const Outcome = enum { ok, withdrawn, lost };

    const Attempt = struct {
        nodes: *VoterStores,
        previous: *Owner.Session,
        phase: Phase,
        event: Event,
        heads: usize = 0,
        fired: bool = false,
    };

    store: *tx.Store,
    access: tx.Access,
    cluster: t.Id,
    identity: writer.Identity,
    configuration: m.Configuration,
    policy: log.replica.Policy,
    attempt: ?*Attempt = null,

    fn from(member: log.replica.Replica) Self {
        return .{ .store = member.store, .access = member.access, .cluster = member.cluster, .identity = member.identity, .configuration = configuration, .policy = member.policy };
    }

    fn local(self: Self) log.replica.Replica {
        return .{ .store = self.store, .access = self.access, .cluster = self.cluster, .identity = self.identity, .configuration = self.configuration, .policy = self.policy };
    }

    pub fn current(self: Self) !log.replica.Head {
        const h = try self.local().current();
        // An exact replication retry reads heads twice. Inject only at
        // the final quorum verification, after A's first permission check.
        if (self.attempt) |attempt| {
            attempt.heads += 1;
            try self.onReply(if (attempt.heads == 1) .acquire else .replicate);
        }
        return h;
    }

    pub fn append(_: Self, _: log.replica.Head, _: log.Entry) !log.replica.Head {
        return error.DuplicateAppend;
    }

    pub fn at(self: Self, index: u64) !?log.Entry {
        const entry = try self.local().at(index);
        try self.onReply(.read);
        return entry;
    }

    pub fn permits(self: Self, entry: log.Entry) bool {
        return self.local().permits(entry);
    }

    fn onReply(self: Self, phase: Phase) !void {
        const attempt = self.attempt orelse return;
        if (phase != attempt.phase or attempt.fired) return;
        attempt.fired = true;
        const owner = attempt.previous.owner;
        if (!owner.mutex.tryLock()) return error.CoordinatorLocked;
        owner.mutex.unlock(io);
        switch (attempt.event) {
            .finish => {},
            .cancel => owner.release(),
            .expire => attempt.nodes.revoked = VoterStores.ids[0],
            .release_old => attempt.previous.release(),
            .reply_error => return error.ReplyLost,
        }
    }

    fn answer(err: anyerror) !Outcome {
        return switch (err) {
            error.UnconfirmedPrefix => .withdrawn,
            error.ReplyLost => .lost,
            else => err,
        };
    }

    fn exercise(owner: *Owner, peers: []const t.Id, tip: log.Entry, phase: Phase, session: *?Owner.Session) !Outcome {
        if (phase == .replicate) {
            owner.replicate(peers, tip) catch |err| return answer(err);
            return .ok;
        }
        session.* = owner.pinSession(peers, tip) catch |err| return answer(err);
        if (phase == .read) {
            const result = session.*.?.readPinned(tip.index) catch |err| return answer(err);
            try e.expectEqualDeep(tip, result);
        }
        return .ok;
    }
};

test "transaction majority coordinator checks Bend2 permissions and cancellation during the last response" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, origin_leaf, data_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, origin_leaf, data_config);
    const ids = VoterStores.ids;
    const peers = ids[0..2];
    const tip = try prefixBarrier(genesis.slot, 1, ids[0], null);
    const hash = try tip.address();
    var nodes = VoterStores{};
    var initial = try nodes.open(tmp.dir, genesis.identity, true);
    defer nodes.close();
    try initial.campaign(peers, 1, ids[0]);
    try initial.replicate(peers, tip);

    var rows = std.mem.tokenizeScalar(u8, flight_vectors, '\n');
    for (std.enums.values(DelayedVoter.Event)) |event| {
        for (std.enums.values(DelayedVoter.Phase)) |phase| {
            const sources = [_]DelayedVoter{ DelayedVoter.from(initial.members[0]), DelayedVoter.from(initial.members[1]) };
            var owner = try DelayedVoter.Owner.init(&sources);
            var prior = try owner.pinSession(peers, tip);
            const old = prior.policy();
            prior.release();
            var attempt = DelayedVoter.Attempt{ .nodes = &nodes, .previous = &prior, .phase = phase, .event = event };
            owner.members[1].attempt = &attempt;
            var issued: ?DelayedVoter.Owner.Session = null;
            const result = try DelayedVoter.exercise(&owner, peers, tip, phase, &issued);
            try e.expect(attempt.fired);
            nodes.revoked = null;
            const current = if (issued) |*session| blk: {
                try e.expectEqual(prior.generation + 1, session.generation);
                const policy = session.policy();
                break :blk policy.current(policy.context, hash);
            } else false;
            const policy = owner.policy();
            try e.expectEqual(current, policy.current(policy.context, hash));
            const old_active = old.current(old.context, hash);
            owner.release();
            var fresh = try owner.pinSession(peers, tip);
            defer fresh.release();
            prior.release();
            if (issued) |*session| {
                try e.expectEqual(session.generation + 1, fresh.generation);
                session.release();
            } else try e.expectEqual(prior.generation + 1, fresh.generation);
            const restored = fresh.policy();

            var buffer: [80]u8 = undefined;
            const observed = try std.fmt.bufPrint(&buffer, "{s} {s} {s} {d} {d} {d} {d}", .{
                @tagName(phase),       @tagName(event),          @tagName(result),
                @intFromBool(current), @intFromBool(old_active), @intFromBool(restored.current(restored.context, hash)),
                fresh.generation,
            });
            try e.expectEqualStrings(rows.next() orelse return error.MissingPrediction, observed);
        }
    }
    try e.expect(rows.next() == null);
}

// BEGIN VOTER FLIGHT VECTORS
const flight_vectors =
    \\acquire finish ok 1 0 1 3
    \\read finish ok 1 0 1 3
    \\replicate finish ok 0 0 1 2
    \\acquire cancel withdrawn 0 0 1 2
    \\read cancel withdrawn 0 0 1 3
    \\replicate cancel ok 0 0 1 2
    \\acquire expire withdrawn 0 0 1 2
    \\read expire withdrawn 0 0 1 3
    \\replicate expire withdrawn 0 0 1 2
    \\acquire release_old ok 1 0 1 3
    \\read release_old ok 1 0 1 3
    \\replicate release_old ok 0 0 1 2
    \\acquire reply_error lost 0 0 1 2
    \\read reply_error lost 0 0 1 3
    \\replicate reply_error lost 0 0 1 2
;
// END VOTER FLIGHT VECTORS
