const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const space = @import("storage/transaction_space.zig");
const projection = @import("storage/register_projection.zig");
const majority = @import("storage/register_majority.zig");
const arena = @import("storage/arena.zig");
const t = tx.types;
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) };
const access: tx.Access = .{ .scope = scope, .epoch = 8, .authority = @splat(24), .client = @splat(25), .read = true, .write = true, .maintain = true };
const cluster: t.Id = @splat(26);
const voters = [_]majority.Voter{ voter(1), voter(2), voter(3) };
const configuration: majority.Configuration = .{ .revision = 1, .current = &voters };

fn voter(id: u8) majority.Voter {
    return .{ .id = @splat(id), .device = @splat(id + 10), .parent = @splat(id + 20), .tier_zero = true, .enrolled = true };
}

const Fixture = struct {
    const Mode = enum { no_base, deny, revoke, revoke_after_debit, allow };

    expected: majority.Claim,
    entry_bytes: usize,
    mode: Mode,
    live: bool = true,
    stage_checks: usize = 0,
    admissions: usize = 0,

    fn certified(context: *anyopaque, claim: majority.Claim, proofs: []const majority.Vote) bool {
        const self: *const Fixture = @ptrCast(@alignCast(context));
        return std.meta.eql(self.expected, claim) and proofs.len == 2 and
            std.meta.eql(proofs[0], (majority.Vote{ .voter = voters[0].id, .claim = claim })) and
            std.meta.eql(proofs[1], (majority.Vote{ .voter = voters[1].id, .claim = claim }));
    }

    fn current(context: *anyopaque, entry: t.Hash) bool {
        const self: *const Fixture = @ptrCast(@alignCast(context));
        return self.live and std.meta.eql(self.expected.entry, entry);
    }

    fn allow(_: *anyopaque, id: t.Id, _: t.Request) bool {
        return std.meta.eql(id, access.client);
    }

    fn inspect(_: *anyopaque, id: t.Id) bool {
        return std.meta.eql(id, access.client);
    }

    fn checkStage(context: *anyopaque, id: t.Id, n: usize) bool {
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.stage_checks += 1;
        if (self.mode == .revoke) self.live = false;
        return self.mode != .deny and std.meta.eql(id, access.client) and n == self.entry_bytes;
    }

    fn allowStage(_: *anyopaque, _: t.Id, _: usize) bool {
        return false;
    }

    fn admit(context: *anyopaque, proposal: space.Proposal) bool {
        const self: *Fixture = @ptrCast(@alignCast(context));
        if (proposal.kind == .reopen) return true;
        self.admissions += 1;
        if (self.mode == .revoke_after_debit) self.live = false;
        const staging = proposal.staging orelse return false;
        return proposal.kind == .commit and std.meta.eql(staging.client, access.client) and staging.bytes == self.entry_bytes;
    }
};

fn guarded(mode: Fixture.Mode) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const identity: tx.writer.Identity = .{
        .scope = .{ .store_id = @splat(31), .tenant_id = @splat(32), .domain_id = @splat(33) },
        .epoch = 4,
        .genesis = arena.blake3Multihash("guarded projection data genesis"),
        .authority = @splat(34),
        .max_replies = 16,
    };
    const initial = try configuration.digest();
    const first: projection.Entry = .{
        .cluster = cluster,
        .configuration = initial,
        .term = 1,
        .leader = voters[0].id,
        .index = 1,
        .slot = .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null },
        .kind = .barrier,
    };
    var tip = first;
    tip.index = 2;
    tip.previous = try first.address();
    tip.term = 2;
    tip.leader = voters[1].id;
    var fixture: Fixture = .{ .expected = try tip.claim(), .entry_bytes = (try first.encode()).len, .mode = mode };
    const config: tx.Config = .{
        .scope = scope,
        .epoch = access.epoch,
        .authority = access.authority,
        .max_replies = 16,
        .space = .{ .context = &fixture, .admit = Fixture.admit },
    };
    try tx.create(a, io, tmp.dir, "guarded-projection", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "guarded-projection", config);
    defer store.close();
    var journal: projection.Journal = .{
        .store = &store,
        .access = access,
        .cluster = cluster,
        .identity = identity,
        .initial = initial,
        .policy = .{ .context = &fixture, .certified = Fixture.certified, .current = Fixture.current },
    };
    const prefix = [_]projection.Entry{ first, tip };
    const proofs = [_]majority.Vote{
        .{ .voter = voters[0].id, .claim = fixture.expected },
        .{ .voter = voters[1].id, .claim = fixture.expected },
    };
    if (mode != .no_base) {
        journal.access.policy = .{
            .context = &fixture,
            .allow = Fixture.allow,
            .allow_inspect = Fixture.inspect,
            .allow_stage = Fixture.allowStage,
            .check_stage = Fixture.checkStage,
        };
        try e.expectError(error.AccessDenied, journal.applyPrefix(null, &prefix, configuration, &proofs));
        try e.expectEqual(1, fixture.stage_checks);
        try e.expectEqual(@as(usize, @intFromBool(mode == .revoke_after_debit)), fixture.admissions);
        try e.expectEqual(0, store.directory.slot.generation);
        try e.expectEqual(null, try journal.current());
        fixture.mode = .allow;
        fixture.live = true;
    }
    try e.expectEqual(prefix.len, try journal.applyPrefix(null, &prefix, configuration, &proofs));
    try e.expectEqualDeep(tip, (try journal.current()).?);
    try e.expectEqual(prefix.len, store.directory.slot.generation);
    try e.expectEqual(prefix.len + @as(usize, @intFromBool(mode == .revoke_after_debit)), fixture.admissions);
    try e.expectEqual(@as(usize, if (mode == .no_base) 0 else 1 + prefix.len), fixture.stage_checks);
}

test "transaction majority guarded projection appends a certified prefix without a base policy" {
    try guarded(.no_base);
}

test "transaction majority guarded projection refuses a denied base staging check" {
    try guarded(.deny);
}

test "transaction majority guarded projection rechecks authority after guarded staging policy" {
    try guarded(.revoke);
}

test "transaction majority guarded projection checks the live fence after space admission without a second debit" {
    try guarded(.revoke_after_debit);
}
