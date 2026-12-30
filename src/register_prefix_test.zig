//! RU-17 prefix projection using a real control journal and synthetic
//! external authority. The data slots come from real local transactions.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const slots = @import("storage/transaction_slots.zig");
const log = @import("service/register_consensus.zig");
const t = tx.types;
const m = log.majority;
const e = std.testing;
const a = e.allocator;
const io = e.io;

const cluster: t.Id = @splat(1);
const control_leaf = "control";
const data_config: tx.Config = .{
    .scope = .{ .store_id = @splat(2), .tenant_id = @splat(3), .domain_id = @splat(4) },
    .authority = @splat(5),
    .epoch = 6,
    .max_replies = 8,
};
const control_config: tx.Config = .{
    .scope = .{ .store_id = @splat(6), .tenant_id = @splat(7), .domain_id = @splat(8) },
    .authority = @splat(9),
    .epoch = 10,
    .max_replies = 96,
};

fn access(config: tx.Config, client: u8) tx.Access {
    return .{ .scope = config.scope, .epoch = config.epoch, .client = @splat(client), .authority = config.authority, .read = true, .write = true, .maintain = true };
}

fn voter(id: u8) m.Voter {
    return .{ .id = @splat(id), .device = @splat(id + 10), .parent = @splat(id + 20), .tier_zero = true, .enrolled = true };
}

const local = [_]m.Voter{ voter(1), voter(2), voter(3) };
const foreign = [_]m.Voter{ voter(4), voter(5), voter(6) };
const configuration: m.Configuration = .{ .revision = 1, .current = &local };

const Provider = struct {
    approved: ?m.Claim = null,
    tip: ?t.Hash = null,
    reject_on_serial: ?u64 = null,
    reject_at_stage: bool = false,
    confirmed: usize = 0,
    revoked_at_admission: bool = false,
    revoked_at_staging: bool = false,

    fn approve(self: *Provider, tip: log.Entry, config: m.Configuration) ![2]m.Vote {
        const claim = try tip.claim();
        self.approved = claim;
        self.tip = claim.entry;
        return .{ .{ .voter = config.current[0].id, .claim = claim }, .{ .voter = config.current[1].id, .claim = claim } };
    }

    fn from(ctx: *anyopaque) *Provider {
        return @ptrCast(@alignCast(ctx));
    }

    fn certified(ctx: *anyopaque, claim: m.Claim, proofs: []const m.Vote) bool {
        const self = from(ctx);
        if (!std.meta.eql(self.approved, @as(?m.Claim, claim))) return false;
        for (proofs) |vote| if (!std.meta.eql(vote.claim, claim)) return false;
        return true;
    }

    fn current(ctx: *anyopaque, claimed: t.Hash) bool {
        const self = from(ctx);
        if (!std.meta.eql(self.tip, @as(?t.Hash, claimed))) return false;
        self.confirmed += 1;
        return true;
    }

    fn allow(ctx: *anyopaque, _: t.Id, request: t.Request) bool {
        const self = from(ctx);
        if (request == .commit and self.reject_on_serial == request.commit.serial and self.confirmed != 0) {
            self.tip = null;
            self.revoked_at_admission = true;
        }
        return true;
    }

    fn inspect(_: *anyopaque, _: t.Id) bool {
        return true;
    }

    fn stage(ctx: *anyopaque, _: t.Id, _: usize) bool {
        const self = from(ctx);
        if (self.reject_at_stage and self.confirmed != 0) {
            self.approved = null;
            self.revoked_at_staging = true;
        }
        return true;
    }
};

const Fixture = struct {
    control: tx.Store,
    identity: tx.writer.Identity,
    entries: [4]log.Entry,

    fn init(dir: std.Io.Dir) !Fixture {
        try tx.create(a, io, dir, "data", data_config, &.{});
        try tx.create(a, io, dir, control_leaf, control_config, &.{});
        var data = try tx.open(a, io, dir, "data", data_config);
        defer data.close();
        const genesis = data.directory.slot;
        const first = try commitData(&data, 1, "first transaction");
        const second = try commitData(&data, 2, "second transaction");
        const digest = try configuration.digest();
        const barrier: log.Entry = .{ .cluster = cluster, .configuration = digest, .term = 1, .leader = local[0].id, .index = 1, .slot = genesis, .kind = .barrier };
        const one = try successor(barrier, 1, local[0].id, first, .decision);
        const leadership = try successor(one, 2, local[1].id, first, .barrier);
        const two = try successor(leadership, 2, local[1].id, second, .decision);
        return .{
            .control = try tx.open(a, io, dir, control_leaf, control_config),
            .identity = .{ .scope = data_config.scope, .epoch = data_config.epoch, .genesis = genesis.descriptor, .authority = data_config.authority, .max_replies = data_config.max_replies },
            .entries = .{ barrier, one, leadership, two },
        };
    }

    fn journal(self: *Fixture, provider: *Provider) !log.Journal {
        var caller = access(control_config, 11);
        caller.policy = .{ .context = provider, .allow = Provider.allow, .allow_inspect = Provider.inspect, .allow_stage = Provider.stage };
        return .{
            .store = &self.control,
            .access = caller,
            .cluster = cluster,
            .identity = self.identity,
            .initial = try configuration.digest(),
            .policy = .{ .context = provider, .certified = Provider.certified, .current = Provider.current },
        };
    }
};

fn commitData(data: *tx.Store, serial: u64, body: []const u8) !slots.Slot {
    const caller = access(data_config, 12);
    const address = try data.stage(caller, body);
    const result = try data.commit(caller, .{ .scope = caller.scope, .epoch = caller.epoch, .client = caller.client, .serial = serial, .reply = address });
    defer result.deinit(a);
    return data.directory.slot;
}

fn successor(prior: log.Entry, term: u64, leader: t.Id, slot: slots.Slot, kind: log.Kind) !log.Entry {
    return .{ .cluster = cluster, .configuration = prior.configuration, .term = term, .leader = leader, .index = prior.index + 1, .previous = try prior.address(), .slot = slot, .kind = kind };
}

fn reject(journal: *log.Journal, before: ?log.Entry, entries: []const log.Entry, config: m.Configuration, votes: []const m.Vote, expected: anyerror) !void {
    const slot = journal.store.directory.slot;
    const head = try journal.current();
    try e.expectError(expected, journal.applyPrefix(before, entries, config, votes));
    try e.expectEqualDeep(slot, journal.store.directory.slot);
    try e.expectEqualDeep(head, try journal.current());
}

test "transaction majority prefix refuses no majority and stale or missing external certification" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: Provider = .{};
    var journal = try fixture.journal(&provider);
    const votes = try provider.approve(fixture.entries[3], configuration);
    try reject(&journal, null, &fixture.entries, configuration, votes[0..1], error.NoMajority);
    try e.expectEqual(0, provider.confirmed);
    provider.tip = try fixture.entries[2].address();
    try reject(&journal, null, &fixture.entries, configuration, &votes, error.UnconfirmedPrefix);
    provider.tip = try fixture.entries[3].address();
    provider.approved = null;
    try reject(&journal, null, &fixture.entries, configuration, &votes, error.UnconfirmedPrefix);
    try e.expectEqual(@as(?log.Entry, null), try journal.current());
}

test "transaction majority prefix rejects malformed certified ranges before installing an earlier entry" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: Provider = .{};
    var journal = try fixture.journal(&provider);

    var bad = fixture.entries;
    bad[2].previous = arena.blake3Multihash("unrelated predecessor");
    bad[3].previous = try bad[2].address();
    var votes = try provider.approve(bad[3], configuration);
    try reject(&journal, null, &bad, configuration, &votes, error.WrongPredecessor);

    bad = fixture.entries;
    bad[2].index += 1;
    bad[3].index += 1;
    bad[3].previous = try bad[2].address();
    votes = try provider.approve(bad[3], configuration);
    try reject(&journal, null, &bad, configuration, &votes, error.WrongPredecessor);

    bad = fixture.entries;
    bad[3].slot.generation += 1;
    votes = try provider.approve(bad[3], configuration);
    try m.certify(configuration, try bad[3].claim(), &votes);
    try reject(&journal, null, &bad, configuration, &votes, error.WrongDataCut);
}

test "transaction majority prefix refuses a certified fork against the installed head" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: Provider = .{};
    var journal = try fixture.journal(&provider);
    var votes = try provider.approve(fixture.entries[1], configuration);
    try e.expectEqual(2, try journal.applyPrefix(null, fixture.entries[0..2], configuration, &votes));

    var fork = fixture.entries;
    fork[1].slot.descriptor = arena.blake3Multihash("another data cut at the installed generation");
    fork[2].slot = fork[1].slot;
    fork[2].previous = try fork[1].address();
    fork[3].slot.previous = fork[2].slot.descriptor;
    fork[3].previous = try fork[2].address();
    votes = try provider.approve(fork[3], configuration);
    try reject(&journal, null, &fork, configuration, &votes, error.WrongPredecessor);
    try reject(&journal, fork[1], fork[2..], configuration, &votes, error.WrongPredecessor);
    try e.expectEqualDeep(@as(?log.Entry, fixture.entries[1]), try journal.current());
}

test "transaction majority prefix rejects empty and oversized entry ranges" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: Provider = .{};
    var journal = try fixture.journal(&provider);
    try reject(&journal, null, &.{}, configuration, &.{}, error.LimitExceeded);

    var entries: [65]log.Entry = undefined;
    entries[0] = fixture.entries[0];
    for (1..entries.len) |at| {
        const prior = entries[at - 1];
        entries[at] = try successor(prior, prior.term + 1, prior.leader, prior.slot, .barrier);
    }
    const votes = try provider.approve(entries[entries.len - 1], configuration);
    try reject(&journal, null, &entries, configuration, &votes, error.LimitExceeded);
    try e.expectEqual(0, provider.confirmed);
}

test "transaction majority prefix refuses foreign rosters and joint membership transitions" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: Provider = .{};
    var journal = try fixture.journal(&provider);
    const foreign_config: m.Configuration = .{ .revision = 1, .current = &foreign };
    var batch = fixture.entries;
    for (&batch, 0..) |*entry, at| {
        entry.configuration = try foreign_config.digest();
        entry.leader = if (entry.term == 1) foreign[0].id else foreign[1].id;
        if (at != 0) entry.previous = try batch[at - 1].address();
    }
    var votes = try provider.approve(batch[3], foreign_config);
    try m.certify(foreign_config, try batch[3].claim(), &votes);
    try reject(&journal, null, &batch, foreign_config, &votes, error.WrongGenesis);

    const joint: m.Configuration = .{ .revision = 2, .current = &local, .joint = &foreign };
    try reject(&journal, null, &fixture.entries, joint, &votes, error.InvalidConfiguration);
    for ([_]log.Kind{ .joint, .finish }) |kind| {
        batch = fixture.entries;
        batch[2] = try successor(batch[1], 1, batch[1].leader, batch[1].slot, kind);
        batch[2].next = try joint.digest();
        batch[3].previous = try batch[2].address();
        votes = try provider.approve(batch[3], configuration);
        try reject(&journal, null, &batch, configuration, &votes, error.InvalidConfiguration);
    }
}

test "transaction majority prefix rechecks current approval at admission and resumes an exact prefix" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var provider: Provider = .{};
    const saved: slots.Slot, const identity: tx.writer.Identity, const entries: [4]log.Entry = cut: {
        var fixture = try Fixture.init(tmp.dir);
        defer fixture.control.close();
        var journal = try fixture.journal(&provider);
        var votes = try provider.approve(fixture.entries[1], configuration);
        try e.expectEqual(2, try journal.applyPrefix(null, fixture.entries[0..2], configuration, &votes));
        votes = try provider.approve(fixture.entries[3], configuration);
        provider.reject_on_serial = fixture.entries[2].index;
        provider.confirmed = 0;
        try reject(&journal, null, &fixture.entries, configuration, &votes, error.AccessDenied);
        try e.expect(provider.revoked_at_admission);
        try e.expectEqual(@as(?t.Hash, null), provider.tip);
        break :cut .{ fixture.control.directory.slot, fixture.identity, fixture.entries };
    };

    var reopened: Fixture = .{ .control = try tx.open(a, io, tmp.dir, control_leaf, control_config), .identity = identity, .entries = entries };
    defer reopened.control.close();
    try e.expectEqualDeep(saved, reopened.control.directory.slot);
    var journal = try reopened.journal(&provider);
    try e.expectEqualDeep(@as(?log.Entry, entries[1]), try journal.current());
    provider.reject_on_serial = null;
    const votes = try provider.approve(entries[3], configuration);
    try e.expectEqual(2, try journal.applyPrefix(null, &entries, configuration, &votes));
    const installed = reopened.control.directory.slot;
    try e.expectEqualDeep(@as(?log.Entry, entries[3]), try journal.current());
    try e.expectEqual(0, try journal.applyPrefix(null, &entries, configuration, &votes));
    try e.expectEqualDeep(installed, reopened.control.directory.slot);
}

test "transaction majority prefix publishes nothing when certification is lost during staging" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: Provider = .{ .reject_at_stage = true };
    var journal = try fixture.journal(&provider);
    const votes = try provider.approve(fixture.entries[3], configuration);
    try reject(&journal, null, &fixture.entries, configuration, &votes, error.AccessDenied);
    try e.expect(provider.revoked_at_staging);
    try e.expectEqual(@as(?m.Claim, null), provider.approved);
    try e.expectEqual(@as(?log.Entry, null), try journal.current());
}

const last_roster = [_]m.Voter{ voter(7), voter(8), voter(9) };
const first_joint: m.Configuration = .{ .revision = 2, .current = &local, .joint = &foreign };
const middle_roster: m.Configuration = .{ .revision = 3, .current = &foreign };
const second_joint: m.Configuration = .{ .revision = 4, .current = &foreign, .joint = &last_roster };
const last_configuration: m.Configuration = .{ .revision = 5, .current = &last_roster };

const first_enter = 1;
const first_leave = 4;
const second_enter = 6;
const second_leave = 7;
const final_entry = 9;
const move_entry_count = final_entry + 1;
const Ballots = [4]m.Vote;

fn reconfiguredItem(prior: log.Entry, term: u64, leader: t.Id, slot: slots.Slot, kind: log.Kind, config: m.Configuration, after: ?m.Configuration) !log.CertifiedEntry {
    var entry = try successor(prior, term, leader, slot, kind);
    entry.configuration = try config.digest();
    if (after) |next| entry.next = try next.digest();
    return .{ .entry = entry, .configuration = config, .after = after };
}

fn reconfiguredProofs(entry: log.Entry, voters: []const m.Voter, buffer: *Ballots) ![]const m.Vote {
    const claim = try entry.claim();
    for (voters, buffer[0..voters.len]) |member, *vote| vote.* = .{ .voter = member.id, .claim = claim };
    return buffer[0..voters.len];
}

fn reconfiguredRange(fixture: *const Fixture, ballots: *[5]Ballots) ![move_entry_count]log.CertifiedEntry {
    const genesis = fixture.entries[0];
    const first_cut = fixture.entries[1].slot;
    const second_cut = fixture.entries[3].slot;
    var items: [move_entry_count]log.CertifiedEntry = undefined;
    items[0] = .{ .entry = genesis, .configuration = configuration };
    items[first_enter] = try reconfiguredItem(genesis, 1, local[0].id, genesis.slot, .joint, configuration, first_joint);
    items[2] = try reconfiguredItem(items[first_enter].entry, 2, local[1].id, genesis.slot, .barrier, first_joint, null);
    items[3] = try reconfiguredItem(items[2].entry, 2, local[1].id, first_cut, .decision, first_joint, null);
    items[first_leave] = try reconfiguredItem(items[3].entry, 2, local[1].id, first_cut, .finish, first_joint, middle_roster);
    items[5] = try reconfiguredItem(items[first_leave].entry, 3, foreign[0].id, first_cut, .barrier, middle_roster, null);
    items[second_enter] = try reconfiguredItem(items[5].entry, 3, foreign[0].id, first_cut, .joint, middle_roster, second_joint);
    items[second_leave] = try reconfiguredItem(items[second_enter].entry, 3, foreign[0].id, first_cut, .finish, second_joint, last_configuration);
    items[8] = try reconfiguredItem(items[second_leave].entry, 4, last_roster[0].id, first_cut, .barrier, last_configuration, null);
    items[final_entry] = try reconfiguredItem(items[8].entry, 4, last_roster[0].id, second_cut, .decision, last_configuration, null);

    const first_voters = local[0..2].* ++ foreign[0..2].*;
    const second_voters = foreign[0..2].* ++ last_roster[0..2].*;
    items[first_enter].proofs = try reconfiguredProofs(items[first_enter].entry, &first_voters, &ballots[0]);
    items[first_leave].proofs = try reconfiguredProofs(items[first_leave].entry, &first_voters, &ballots[1]);
    items[second_enter].proofs = try reconfiguredProofs(items[second_enter].entry, &second_voters, &ballots[2]);
    items[second_leave].proofs = try reconfiguredProofs(items[second_leave].entry, &second_voters, &ballots[3]);
    items[final_entry].proofs = try reconfiguredProofs(items[final_entry].entry, last_roster[0..2], &ballots[4]);
    return items;
}

const ReconfigurationProvider = struct {
    approvals: [move_entry_count]Approval = undefined,
    approval_count: usize = 0,
    approved_tip: ?t.Hash = null,
    requested_tip: t.Hash = undefined,
    seen: std.StaticBitSet(move_entry_count) = .initEmpty(),
    unexpected_claim: bool = false,
    unexpected_tip: bool = false,
    current_checks: usize = 0,
    admitted_serial: u64 = 0,
    observed_store: ?*const tx.Store = null,
    stop_at_admission: ?u64 = null,
    stop_at_stage: ?u64 = null,
    revoke_at_stage: ?u64 = null,
    revoked_claim: ?u64 = null,
    revoked: bool = false,
    mutate_on_current: ?Mutation = null,

    const Mutation = struct { item: *log.CertifiedEntry, vote: *m.Vote, member: *m.Voter };
    const Approval = struct { claim: m.Claim, proofs: Ballots = undefined, count: usize };

    fn approve(self: *ReconfigurationProvider, items: []const log.CertifiedEntry) !void {
        self.* = .{};
        self.requested_tip = try items[items.len - 1].entry.address();
        self.approved_tip = self.requested_tip;
        for (items) |item| {
            if (item.proofs.len == 0) continue;
            const approval = &self.approvals[self.approval_count];
            approval.* = .{ .claim = try item.entry.claim(), .count = item.proofs.len };
            @memcpy(approval.proofs[0..approval.count], item.proofs);
            self.approval_count += 1;
        }
    }

    fn from(ctx: *anyopaque) *ReconfigurationProvider {
        return @ptrCast(@alignCast(ctx));
    }

    fn certified(ctx: *anyopaque, claim: m.Claim, proofs: []const m.Vote) bool {
        const self = from(ctx);
        for (self.approvals[0..self.approval_count], 0..) |*approval, i| {
            if (!std.meta.eql(claim, approval.claim)) continue;
            self.seen.set(i);
            if (self.revoked_claim == claim.index or proofs.len != approval.count) return false;
            for (approval.proofs[0..approval.count], proofs) |expected, actual| {
                if (!std.meta.eql(expected, actual)) return false;
            }
            return true;
        }
        self.unexpected_claim = true;
        return false;
    }

    fn current(ctx: *anyopaque, claimed: t.Hash) bool {
        const self = from(ctx);
        self.current_checks += 1;
        if (self.mutate_on_current) |mutation| {
            mutation.item.entry.term += 1;
            mutation.vote.claim.term += 1;
            mutation.member.enrolled = false;
            self.mutate_on_current = null;
        }
        if (!std.meta.eql(claimed, self.requested_tip)) self.unexpected_tip = true;
        return std.meta.eql(self.approved_tip, @as(?t.Hash, claimed));
    }

    fn allow(ctx: *anyopaque, _: t.Id, request: t.Request) bool {
        const self = from(ctx);
        if (request != .commit) return true;
        self.admitted_serial = request.commit.serial;
        if (self.stop_at_admission == self.admitted_serial and self.current_checks != 0) {
            self.approved_tip = null;
            self.revoked = true;
        }
        return true;
    }

    fn stage(ctx: *anyopaque, _: t.Id, _: usize) bool {
        const self = from(ctx);
        if (self.stop_at_stage == self.admitted_serial and self.current_checks != 0) {
            self.revoked_claim = self.revoke_at_stage;
            self.revoked = true;
        }
        return true;
    }

    fn journal(self: *ReconfigurationProvider, fixture: *Fixture) !log.Journal {
        var caller = access(control_config, 11);
        caller.policy = .{ .context = self, .allow = allow, .allow_inspect = Provider.inspect, .allow_stage = stage };
        return .{
            .store = &fixture.control,
            .access = caller,
            .cluster = cluster,
            .identity = fixture.identity,
            .initial = try configuration.digest(),
            .policy = .{ .context = self, .certified = certified, .current = current },
        };
    }

    fn expectExactRequests(self: *const ReconfigurationProvider) !void {
        try e.expectEqual(self.approval_count, self.seen.count());
        try e.expect(self.current_checks > 0);
        try e.expect(!self.unexpected_claim);
        try e.expect(!self.unexpected_tip);
    }
};

fn rejectReconfigured(journal: *log.Journal, before: ?log.Entry, items: []const log.CertifiedEntry, expected: anyerror) !void {
    const slot = journal.store.directory.slot;
    const head = try journal.current();
    try e.expectError(expected, journal.applyReconfigured(before, items));
    try e.expectEqualDeep(slot, journal.store.directory.slot);
    try e.expectEqualDeep(head, try journal.current());
}

test "transaction majority reconfigured reopens and retries the same range across two membership changes" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    fixture.control.close();

    var provider: ReconfigurationProvider = .{};
    var durable: ?slots.Slot = null;
    var installed: usize = 0;
    for ([_]usize{ 1, 2, 5, 6, 8, 9 }) |cut| {
        fixture.control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
        defer fixture.control.close();
        var journal = try provider.journal(&fixture);
        if (durable) |saved| try e.expectEqualDeep(saved, fixture.control.directory.slot);
        const head = if (installed == 0) null else @as(?log.Entry, items[installed - 1].entry);
        try e.expectEqualDeep(head, try journal.current());

        try provider.approve(&items);
        provider.stop_at_admission = items[cut].entry.index;
        try e.expectError(error.AccessDenied, journal.applyReconfigured(null, &items));
        try provider.expectExactRequests();
        try e.expect(provider.revoked);
        try e.expectEqualDeep(@as(?log.Entry, items[cut - 1].entry), try journal.current());
        try e.expectEqual(cut, fixture.control.directory.slot.generation);
        durable = fixture.control.directory.slot;
        installed = cut;
    }

    fixture.control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer fixture.control.close();
    try e.expectEqualDeep(durable.?, fixture.control.directory.slot);
    try provider.approve(&items);
    var journal = try provider.journal(&fixture);
    try e.expectEqual(items.len - installed, try journal.applyReconfigured(null, &items));
    try provider.expectExactRequests();
    const completed = fixture.control.directory.slot;
    try e.expectEqual(items.len, completed.generation);
    try e.expectEqualDeep(@as(?log.Entry, items[final_entry].entry), try journal.current());
    const follower = journal.follower();
    try e.expectEqualDeep(items[final_entry].entry.slot, try follower.current(follower.context, fixture.identity));
    try e.expectEqual(0, try journal.applyReconfigured(null, &items));
    try e.expectEqualDeep(completed, fixture.control.directory.slot);

    provider.approved_tip = try items[8].entry.address();
    try rejectReconfigured(&journal, null, &items, error.UnconfirmedPrefix);
    try e.expectError(error.UnconfirmedPrefix, follower.current(follower.context, fixture.identity));
}

test "transaction majority reconfigured rejects either missing transition majority and a wrong final proof before writing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    var wrong: Ballots = undefined;

    for ([_]usize{ first_enter, first_leave, second_enter, second_leave }) |at| {
        const item = items[at];
        const joint = if (item.entry.kind == .joint) item.after.? else item.configuration;
        for ([_][]const m.Voter{ joint.current, joint.joint.? }) |only| {
            var rejected = items;
            rejected[at].proofs = try reconfiguredProofs(item.entry, only, &wrong);
            try provider.approve(&rejected);
            try rejectReconfigured(&journal, null, &rejected, error.NoMajority);
        }
    }

    var rejected = items;
    rejected[final_entry].proofs = items[final_entry].proofs[0..1];
    try provider.approve(&rejected);
    try rejectReconfigured(&journal, null, &rejected, error.NoMajority);
    rejected[final_entry].proofs = try reconfiguredProofs(items[8].entry, last_roster[0..2], &wrong);
    try provider.approve(&rejected);
    try rejectReconfigured(&journal, null, &rejected, error.MismatchedVote);

    rejected = items;
    rejected[2].proofs = try reconfiguredProofs(items[2].entry, local[0..2], &wrong);
    try provider.approve(&items);
    try rejectReconfigured(&journal, null, &rejected, error.UnexpectedProof);

    for ([_]usize{ first_enter, first_leave, second_enter, second_leave, final_entry }) |at| {
        try provider.approve(&items);
        provider.revoked_claim = items[at].entry.index;
        try rejectReconfigured(&journal, null, &items, error.UnconfirmedPrefix);
    }
}

test "transaction majority reconfigured refuses stale configuration and leadership before publication" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    try provider.approve(&items);

    var rejected = items;
    rejected[3].configuration = configuration;
    try rejectReconfigured(&journal, null, &rejected, error.InvalidConfiguration);

    rejected = items;
    rejected[second_enter].after = .{ .revision = 4, .current = &foreign, .joint = &local };
    try rejectReconfigured(&journal, null, &rejected, error.InvalidConfiguration);

    try provider.approve(items[0 .. first_leave + 1]);
    try rejectReconfigured(&journal, null, items[0 .. first_leave + 1], error.NoBarrier);
    try provider.approve(&items);

    // A finish transfers membership, but leaves its term and leader in the
    // entry. No decision or same-term barrier can bypass a new leader barrier.
    rejected = items;
    rejected[5].entry.leader = items[first_leave].entry.leader;
    try rejectReconfigured(&journal, null, &rejected, error.UnknownLeader);
    rejected[5].entry.leader = foreign[0].id;
    rejected[5].entry.term = items[first_leave].entry.term;
    try rejectReconfigured(&journal, null, &rejected, error.StaleTerm);
    rejected[5].entry.kind = .decision;
    rejected[5].entry.slot = items[final_entry].entry.slot;
    try rejectReconfigured(&journal, null, &rejected, error.NoBarrier);
}

test "transaction majority reconfigured refuses a certified competing branch and a superseded range" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    var early: Ballots = undefined;

    var first = items[0];
    first.proofs = try reconfiguredProofs(first.entry, local[0..2], &early);
    try provider.approve(&.{first});
    try e.expectEqual(1, try journal.applyReconfigured(null, &.{first}));

    var fork = items[0..2].*;
    fork[0].entry.leader = local[2].id;
    fork[1].entry = (try reconfiguredItem(fork[0].entry, 1, local[2].id, fork[0].entry.slot, .joint, configuration, first_joint)).entry;
    const joint_voters = local[0..2].* ++ foreign[0..2].*;
    var branch_votes: Ballots = undefined;
    fork[1].proofs = try reconfiguredProofs(fork[1].entry, &joint_voters, &branch_votes);
    try provider.approve(&fork);
    try rejectReconfigured(&journal, null, &fork, error.WrongPredecessor);
    try rejectReconfigured(&journal, fork[0].entry, fork[1..], error.WrongPredecessor);

    try provider.approve(items[1..]);
    try e.expectEqual(items.len - 1, try journal.applyReconfigured(first.entry, items[1..]));
    try provider.approve(&.{first});
    try rejectReconfigured(&journal, null, &.{first}, error.WrongPredecessor);
}

test "transaction majority reconfigured stops publication when staging revokes a historical certificate" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);

    try provider.approve(&items);
    provider.stop_at_stage = items[second_enter].entry.index;
    provider.revoke_at_stage = items[first_enter].entry.index;
    try e.expectError(error.AccessDenied, journal.applyReconfigured(null, &items));
    try provider.expectExactRequests();
    try e.expect(provider.revoked);
    try e.expectEqualDeep(@as(?log.Entry, items[second_enter - 1].entry), try journal.current());
    try e.expectEqual(second_enter, fixture.control.directory.slot.generation);

    try provider.approve(&items);
    try e.expectEqual(items.len - second_enter, try journal.applyReconfigured(null, &items));
    try e.expectEqualDeep(@as(?log.Entry, items[final_entry].entry), try journal.current());
}

test "transaction majority reconfigured freezes entries, ballots and rosters before provider callbacks" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    var ballots: [5]Ballots = undefined;
    var items = try reconfiguredRange(&fixture, &ballots);
    var roster = local;
    items[first_enter].configuration.current = &roster;
    items[first_enter].after.?.current = &roster;
    const final = items[final_entry].entry;

    try provider.approve(&items);
    provider.mutate_on_current = .{
        .item = &items[second_leave],
        .vote = &ballots[0][0],
        .member = &roster[0],
    };
    try e.expectEqual(items.len, try journal.applyReconfigured(null, &items));
    try e.expect(provider.mutate_on_current == null);
    try e.expect(!roster[0].enrolled);
    try provider.expectExactRequests();
    try e.expectEqualDeep(@as(?log.Entry, final), try journal.current());
}

test "transaction majority reconfigured confirms a joint tip and a finish tip with a retained leader" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);

    const replacement = [_]m.Voter{ local[0], foreign[0], foreign[1] };
    const joint: m.Configuration = .{ .revision = 2, .current = &local, .joint = &replacement };
    const stable: m.Configuration = .{ .revision = 3, .current = &replacement };
    const joint_voters = [_]m.Voter{ local[0], local[1], replacement[1] };
    const genesis = fixture.entries[0];
    var enter = try reconfiguredItem(genesis, genesis.term, genesis.leader, genesis.slot, .joint, configuration, joint);
    var enter_ballots: Ballots = undefined;
    enter.proofs = try reconfiguredProofs(enter.entry, &joint_voters, &enter_ballots);
    const opening = [_]log.CertifiedEntry{ .{ .entry = genesis, .configuration = configuration }, enter };
    try provider.approve(&opening);
    try e.expectEqual(opening.len, try journal.applyReconfigured(null, &opening));
    try provider.expectExactRequests();

    var finish = try reconfiguredItem(enter.entry, genesis.term, genesis.leader, genesis.slot, .finish, joint, stable);
    var finish_ballots: Ballots = undefined;
    finish.proofs = try reconfiguredProofs(finish.entry, &joint_voters, &finish_ballots);
    try provider.approve(&.{finish});
    try e.expectEqual(1, try journal.applyReconfigured(enter.entry, &.{finish}));
    try provider.expectExactRequests();
    try e.expectEqualDeep(@as(?log.Entry, finish.entry), try journal.current());
}

test "transaction majority reconfigured accepts exactly 64 entries and rejects empty and larger ranges" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    try rejectReconfigured(&journal, null, &.{}, error.LimitExceeded);

    var items: [65]log.CertifiedEntry = undefined;
    items[0] = .{ .entry = fixture.entries[0], .configuration = configuration };
    for (1..items.len) |at| {
        const prior = items[at - 1].entry;
        items[at] = try reconfiguredItem(prior, prior.term + 1, prior.leader, prior.slot, .barrier, configuration, null);
    }
    var votes: Ballots = undefined;
    items[64].proofs = try reconfiguredProofs(items[64].entry, local[0..2], &votes);
    try provider.approve(&items);
    try rejectReconfigured(&journal, null, &items, error.LimitExceeded);
    try e.expectEqual(0, provider.current_checks);

    items[63].proofs = try reconfiguredProofs(items[63].entry, local[0..2], &votes);
    try provider.approve(items[0..64]);
    try e.expectEqual(64, try journal.applyReconfigured(null, items[0..64]));
    try provider.expectExactRequests();
    try e.expectEqualDeep(@as(?log.Entry, items[63].entry), try journal.current());
}

test "transaction majority reconfigured confirms historical votes after the last inspection" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var provider: ReconfigurationProvider = .{};
    var journal = try provider.journal(&fixture);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    try provider.approve(&items);
    provider.observed_store = &fixture.control;
    journal.access.policy.?.allow_inspect = struct {
        fn inspect(ctx: *anyopaque, _: t.Id) bool {
            const p = ReconfigurationProvider.from(ctx);
            // The pre-publication veto can inspect the last serial while
            // it is still pending. Withdraw only after its slot is selected.
            if (p.observed_store) |store| if (store.directory.slot.generation == final_entry + 1) {
                p.revoked_claim = p.approvals[0].claim.index;
            };
            return true;
        }
    }.inspect;
    try e.expectError(error.UnconfirmedPrefix, journal.applyReconfigured(null, &items));
    try e.expectEqual(items[first_enter].entry.index, provider.revoked_claim.?);
    try e.expectEqualDeep(items[final_entry].entry, (try journal.current()).?);
    try e.expectEqual(provider.approved_tip, provider.requested_tip);
    const durable = fixture.control.directory.slot;
    try provider.approve(&items);
    try e.expectEqual(0, try journal.applyReconfigured(null, &items));
    try e.expectEqualDeep(durable, fixture.control.directory.slot);
}

const PageProvider = struct {
    approvals: ReconfigurationProvider = .{},
    earlier: m.Claim = undefined,
    live: m.Claim = undefined,
    inclusion_checks: usize = 0,
    unexpected_inclusion: bool = false,
    inclusion_valid: bool = true,
    revoke_at_stage: ?u64 = null,

    fn approve(self: *PageProvider, items: []const log.CertifiedEntry, live: log.Entry) !void {
        self.* = .{};
        try self.approvals.approve(items);
        self.earlier = try items[items.len - 1].entry.claim();
        self.live = try live.claim();
        self.approvals.requested_tip = self.live.entry;
        self.approvals.approved_tip = self.live.entry;
    }

    fn from(ctx: *anyopaque) *PageProvider {
        return @ptrCast(@alignCast(ctx));
    }

    fn certified(ctx: *anyopaque, claim: m.Claim, proofs: []const m.Vote) bool {
        return ReconfigurationProvider.certified(&from(ctx).approvals, claim, proofs);
    }

    fn current(ctx: *anyopaque, claimed: t.Hash) bool {
        return ReconfigurationProvider.current(&from(ctx).approvals, claimed);
    }

    fn includes(ctx: *anyopaque, earlier: m.Claim, live: m.Claim) bool {
        const self = from(ctx);
        self.inclusion_checks += 1;
        if (!std.meta.eql(self.earlier, earlier) or !std.meta.eql(self.live, live)) {
            self.unexpected_inclusion = true;
            return false;
        }
        return self.inclusion_valid;
    }

    fn allow(ctx: *anyopaque, id: t.Id, request: t.Request) bool {
        return ReconfigurationProvider.allow(&from(ctx).approvals, id, request);
    }

    fn stage(ctx: *anyopaque, _: t.Id, _: usize) bool {
        const self = from(ctx);
        if (self.revoke_at_stage == self.approvals.admitted_serial and self.inclusion_checks != 0)
            self.inclusion_valid = false;
        return true;
    }

    fn journal(self: *PageProvider, fixture: *Fixture) !log.Journal {
        var result = try self.approvals.journal(fixture);
        result.access.policy = .{ .context = self, .allow = allow, .allow_inspect = Provider.inspect, .allow_stage = stage };
        result.policy = .{ .context = self, .certified = certified, .current = current, .includes = includes };
        return result;
    }

    fn expectExactRequests(self: *const PageProvider) !void {
        try self.approvals.expectExactRequests();
        try e.expect(self.inclusion_checks > 0);
        try e.expect(!self.unexpected_inclusion);
    }
};

fn rejectPage(journal: *log.Journal, before: ?log.Entry, items: []const log.CertifiedEntry, live: log.Entry, expected: anyerror) !void {
    const slot = journal.store.directory.slot;
    const head = try journal.current();
    try e.expectError(expected, journal.applyPage(before, items, live));
    try e.expectEqualDeep(slot, journal.store.directory.slot);
    try e.expectEqualDeep(head, try journal.current());
}

test "transaction majority page reopens at a historical finish after retiring its leader" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    const page = items[0 .. first_leave + 1];
    const end = items[first_leave].entry;
    const live = items[final_entry].entry;
    var provider: PageProvider = .{};
    const durable = installed: {
        defer fixture.control.close();
        var journal = try provider.journal(&fixture);
        try provider.approve(page, live);
        try e.expectEqual(page.len, try journal.applyPage(null, page, live));
        try provider.expectExactRequests();
        try e.expectEqualDeep(@as(?log.Entry, end), try journal.current());
        const slot = fixture.control.directory.slot;
        try e.expectEqual(0, try journal.applyPage(null, page, live));
        try provider.expectExactRequests();
        try e.expectEqualDeep(slot, fixture.control.directory.slot);

        const follower = journal.follower();
        try e.expectError(error.UnconfirmedPrefix, follower.current(follower.context, fixture.identity));
        break :installed slot;
    };

    fixture.control = try tx.open(a, io, tmp.dir, control_leaf, control_config);
    defer fixture.control.close();
    try e.expectEqualDeep(durable, fixture.control.directory.slot);
    var journal = try provider.journal(&fixture);
    try e.expectEqualDeep(@as(?log.Entry, end), try journal.current());
    const remaining = items[first_leave + 1 ..];
    try provider.approvals.approve(remaining);
    provider.approvals.stop_at_admission = live.index;
    journal = try provider.approvals.journal(&fixture);
    try e.expectError(error.AccessDenied, journal.applyReconfigured(end, remaining));
    try e.expectEqualDeep(@as(?log.Entry, items[final_entry - 1].entry), try journal.current());

    try provider.approvals.approve(remaining);
    const follower = journal.follower();
    try e.expectError(error.UnconfirmedPrefix, follower.current(follower.context, fixture.identity));
    try provider.approvals.approve(remaining);
    try e.expectEqual(1, try journal.applyReconfigured(end, remaining));
    try provider.approvals.expectExactRequests();
    try e.expectEqualDeep(live.slot, try follower.current(follower.context, fixture.identity));
}

test "transaction majority page rejects missing or stale inclusion and invalid live positions before writing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    const page = items[0 .. first_leave + 1];
    const end = items[first_leave].entry;
    const live = items[final_entry].entry;
    var provider: PageProvider = .{};
    var journal = try provider.journal(&fixture);

    try provider.approve(page, live);
    journal.policy.includes = null;
    try rejectPage(&journal, null, page, live, error.UnconfirmedPrefix);
    journal.policy.includes = PageProvider.includes;

    provider.inclusion_valid = false;
    try rejectPage(&journal, null, page, live, error.UnconfirmedPrefix);
    try e.expect(provider.inclusion_checks > 0);
    try e.expect(!provider.unexpected_inclusion);

    try provider.approve(page, end);
    try rejectPage(&journal, null, page, end, error.InvalidFence);
    try e.expectEqual(0, provider.inclusion_checks);

    var adjacent = items[first_leave + 1].entry;
    adjacent.previous = try items[first_enter].entry.address();
    try provider.approve(page, adjacent);
    try rejectPage(&journal, null, page, adjacent, error.InvalidFence);
    try e.expectEqual(0, provider.inclusion_checks);
}

test "transaction majority page stops staging when the provider revokes ancestry" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    const page = items[0 .. first_leave + 1];
    const live = items[final_entry].entry;
    var provider: PageProvider = .{};
    var journal = try provider.journal(&fixture);

    try provider.approve(page, live);
    provider.revoke_at_stage = items[first_enter].entry.index;
    try e.expectError(error.AccessDenied, journal.applyPage(null, page, live));
    try provider.expectExactRequests();
    try e.expect(!provider.inclusion_valid);
    try e.expectEqualDeep(@as(?log.Entry, items[0].entry), try journal.current());
    try e.expectEqual(1, fixture.control.directory.slot.generation);

    try provider.approve(page, live);
    try e.expectEqual(page.len - 1, try journal.applyPage(null, page, live));
    try provider.expectExactRequests();
    try e.expectEqualDeep(@as(?log.Entry, items[first_leave].entry), try journal.current());
}

test "transaction majority page requires a separate certificate at a historical decision endpoint" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.control.close();
    var ballots: [5]Ballots = undefined;
    const items = try reconfiguredRange(&fixture, &ballots);
    var page = items[0..first_leave].*;
    const end = &page[page.len - 1];
    const live = items[final_entry].entry;
    var provider: PageProvider = .{};
    var journal = try provider.journal(&fixture);

    try provider.approve(&page, live);
    try rejectPage(&journal, null, &page, live, error.NoMajority);
    const joint_voters = local[0..2].* ++ foreign[0..2].*;
    var decision_votes: Ballots = undefined;
    end.proofs = try reconfiguredProofs(end.entry, &joint_voters, &decision_votes);
    try provider.approve(&page, live);
    provider.approvals.revoked_claim = end.entry.index;
    try rejectPage(&journal, null, &page, live, error.UnconfirmedPrefix);

    try provider.approve(&page, live);
    try e.expectEqual(page.len, try journal.applyPage(null, &page, live));
    try provider.expectExactRequests();
    try e.expectEqualDeep(@as(?log.Entry, end.entry), try journal.current());
}
