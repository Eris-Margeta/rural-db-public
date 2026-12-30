//! RU-17 validation of a qualified replicated log's authenticated projection.
//! The caller independently authenticates the provider, enrollment, and each
//! voter's evidence of durable acceptance, and binds the expected claim to
//! the register and live log cut. These checks do not elect leaders, verify
//! log matching, establish a prefix, or activate replicated-register writes.
const std = @import("std");
const t = @import("transaction_types.zig");
const records = @import("transaction_records.zig");

pub const min_roster = 3;
pub const max_roster = 31;
pub const max_voters = 2 * max_roster;
const zero_id: t.Id = @splat(0);

pub const Voter = struct {
    id: t.Id,
    device: t.Id,
    parent: t.Id,
    tier_zero: bool,
    enrolled: bool,
};

pub const Configuration = struct {
    revision: u64,
    current: []const Voter,
    joint: ?[]const Voter = null,

    /// BLAKE3 of "rural-register-configuration-v1\x00", revision u64 LE,
    /// then current and joint rosters in that order. Each roster starts with
    /// its u8 count (zero for absent joint), followed by id, device and parent
    /// for each voter. Both eligibility flags must be true.
    pub fn digest(self: Configuration) !t.Digest {
        try self.validate();
        var hasher = std.crypto.hash.Blake3.init(.{});
        hasher.update("rural-register-configuration-v1\x00");
        var revision: [8]u8 = undefined;
        std.mem.writeInt(u64, &revision, self.revision, .little);
        hasher.update(&revision);
        hashRoster(&hasher, self.current);
        hashRoster(&hasher, self.joint orelse &.{});
        var result: t.Digest = undefined;
        hasher.final(&result);
        return result;
    }

    /// Membership is over the union of a valid configuration's rosters.
    pub fn contains(self: Configuration, id: t.Id) bool {
        self.validate() catch return false;
        return containsId(self.current, id) or containsId(self.joint orelse &.{}, id);
    }

    /// Checks the shape of one membership transition. The caller still needs
    /// the authenticated commitment evidence for the configuration entry.
    pub fn successor(self: Configuration, after: Configuration) !void {
        try self.validate();
        try after.validate();
        if (self.revision == std.math.maxInt(u64) or after.revision != self.revision + 1)
            return error.InvalidSuccessor;
        if (self.joint) |next| {
            if (after.joint != null or !sameRoster(next, after.current)) return error.InvalidSuccessor;
        } else {
            if (after.joint == null or !sameRoster(self.current, after.current)) return error.InvalidSuccessor;
        }
    }

    /// Each distinct eligible voter counts once in each roster it belongs to.
    /// The caller can supply evidence in any order.
    pub fn majority(self: Configuration, ids: []const t.Id) !void {
        if (ids.len > max_voters) return error.LimitExceeded;
        try self.validate();
        try self.countVotes(ids);
    }

    fn countVotes(self: Configuration, ids: []const t.Id) !void {
        const joint = self.joint orelse &.{};
        var current_votes: usize = 0;
        var joint_votes: usize = 0;
        for (ids, 0..) |id, i| {
            const current_member = containsId(self.current, id);
            const joint_member = containsId(joint, id);
            if (!current_member and !joint_member) return error.UnknownVoter;
            for (ids[0..i]) |earlier| {
                if (std.meta.eql(id, earlier)) return error.DuplicateVote;
            }
            current_votes += @intFromBool(current_member);
            joint_votes += @intFromBool(joint_member);
        }
        if (current_votes <= self.current.len / 2) return error.NoMajority;
        if (self.joint != null and joint_votes <= joint.len / 2) return error.NoMajority;
    }

    fn validate(self: Configuration) !void {
        if (self.revision == 0) return error.InvalidConfiguration;
        try validateRoster(self.current);
        if (self.joint) |next| {
            try validateRoster(next);
            for (self.current) |old| for (next) |new| {
                if (!std.meta.eql(old, new) and aliases(old, new)) return error.AliasedVoter;
            };
        }
    }
};

pub const Claim = struct {
    configuration: t.Digest,
    term: u64,
    leader: t.Id,
    index: u64,
    entry_term: u64,
    entry: t.Hash,
};

pub const Vote = struct { voter: t.Id, claim: Claim };

/// Certifies an exact current-term entry. An earlier term's entries can be
/// applied only through the provider's independently verified prefix.
pub fn certify(config: Configuration, expected: Claim, proofs: []const Vote) !void {
    if (proofs.len > max_voters) return error.LimitExceeded;
    const digest = try config.digest();
    if (!std.meta.eql(expected.configuration, digest)) return error.InvalidConfiguration;
    if (expected.term == 0 or expected.entry_term != expected.term or expected.index == 0)
        return error.InvalidClaim;
    _ = records.valid(expected.entry) catch return error.InvalidClaim;
    if (!containsId(config.current, expected.leader) and !containsId(config.joint orelse &.{}, expected.leader))
        return error.UnknownLeader;

    var voters: [max_voters]t.Id = undefined;
    for (proofs, voters[0..proofs.len]) |proof, *voter| {
        if (!std.meta.eql(proof.claim, expected)) return error.MismatchedVote;
        voter.* = proof.voter;
    }
    try config.countVotes(voters[0..proofs.len]);
}

fn hashRoster(hasher: *std.crypto.hash.Blake3, voters: []const Voter) void {
    hasher.update(&.{@intCast(voters.len)});
    for (voters) |voter| {
        hasher.update(&voter.id);
        hasher.update(&voter.device);
        hasher.update(&voter.parent);
    }
}

fn containsId(roster: []const Voter, id: t.Id) bool {
    for (roster) |voter| {
        if (std.meta.eql(voter.id, id)) return true;
    }
    return false;
}

fn sameRoster(left: []const Voter, right: []const Voter) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| {
        if (!std.meta.eql(a, b)) return false;
    }
    return true;
}

fn validateRoster(roster: []const Voter) !void {
    if (roster.len > max_roster) return error.LimitExceeded;
    if (roster.len < min_roster) return error.InvalidConfiguration;
    for (roster, 0..) |voter, i| {
        if (!voter.tier_zero or !voter.enrolled or std.meta.eql(voter.id, zero_id) or
            std.meta.eql(voter.device, zero_id) or std.meta.eql(voter.parent, zero_id))
            return error.IneligibleVoter;
        if (i != 0 and std.mem.order(u8, &roster[i - 1].id, &voter.id) != .lt)
            return error.NonCanonicalRoster;
        for (roster[0..i]) |earlier| {
            if (aliases(earlier, voter)) return error.AliasedVoter;
        }
    }
}

fn aliases(a: Voter, b: Voter) bool {
    return std.meta.eql(a.id, b.id) or std.meta.eql(a.device, b.device) or std.meta.eql(a.parent, b.parent);
}

fn testVoter(n: u8) Voter {
    return .{
        .id = @splat(n),
        .device = @splat(n + 50),
        .parent = @splat(n + 100),
        .tier_zero = true,
        .enrolled = true,
    };
}

const fixture = [_]Voter{ testVoter(1), testVoter(2), testVoter(3), testVoter(4), testVoter(5) };

test "transaction majority joint transitions require exact old and new rosters" {
    const old: Configuration = .{ .revision = 1, .current = fixture[0..3] };
    const joint: Configuration = .{ .revision = 2, .current = old.current, .joint = fixture[2..5] };
    const new: Configuration = .{ .revision = 3, .current = joint.joint.? };
    try old.successor(joint);
    try joint.successor(new);
    try std.testing.expectError(error.InvalidSuccessor, old.successor(.{ .revision = 2, .current = new.current }));
    try std.testing.expectError(error.InvalidSuccessor, old.successor(.{ .revision = 2, .current = new.current, .joint = old.current }));
    try std.testing.expectError(error.InvalidSuccessor, joint.successor(.{ .revision = 3, .current = old.current }));
    try std.testing.expectError(error.InvalidSuccessor, joint.successor(.{ .revision = 4, .current = new.current }));
    try std.testing.expectError(error.InvalidSuccessor, (Configuration{
        .revision = std.math.maxInt(u64),
        .current = old.current,
    }).successor(joint));

    const id = &fixture;
    try std.testing.expectError(error.NoMajority, joint.majority(&.{ id[0].id, id[1].id, id[2].id }));
    try std.testing.expectError(error.NoMajority, joint.majority(&.{ id[2].id, id[3].id, id[4].id }));
    try joint.majority(&.{ id[3].id, id[2].id, id[0].id });
    try std.testing.expect(joint.contains(id[4].id));
    try std.testing.expect(!old.contains(id[4].id));
    try std.testing.expect(!std.meta.eql(try joint.digest(), try old.digest()));
}

test "transaction majority refuses coincident parents devices and ambiguous overlap" {
    const current = fixture[0..3];
    var next = fixture[2..5].*;
    const cfg: Configuration = .{ .revision = 1, .current = current, .joint = &next };
    _ = try cfg.digest();

    next[0].device = @splat(200);
    try std.testing.expectError(error.AliasedVoter, cfg.digest());
    next[0] = fixture[2];
    next[1].device = fixture[0].device;
    try std.testing.expectError(error.AliasedVoter, cfg.digest());
    next[1] = fixture[3];
    next[2].parent = fixture[1].parent;
    try std.testing.expectError(error.AliasedVoter, cfg.digest());
    next[2].parent = next[1].parent;
    try std.testing.expectError(error.AliasedVoter, cfg.digest());
    next[2] = fixture[4];
    next[2].tier_zero = false;
    try std.testing.expectError(error.IneligibleVoter, cfg.digest());
    try std.testing.expect(!cfg.contains(fixture[0].id));

    next = .{ fixture[3], fixture[2], fixture[4] };
    try std.testing.expectError(error.NonCanonicalRoster, cfg.digest());
    try std.testing.expectError(error.InvalidConfiguration, (Configuration{
        .revision = 1,
        .current = current[0..2],
    }).digest());
}

test "transaction majority certifies only exact current term qualified evidence" {
    const cfg: Configuration = .{ .revision = 11, .current = fixture[0..3], .joint = fixture[2..5] };
    const expected: Claim = .{
        .configuration = try cfg.digest(),
        .term = 7,
        .leader = fixture[4].id,
        .index = 10,
        .entry_term = 7,
        .entry = .{ 0x1e, 0x20 } ++ (@as([32]u8, @splat(1))),
    };
    var proofs = [_]Vote{
        .{ .voter = fixture[0].id, .claim = expected },
        .{ .voter = fixture[2].id, .claim = expected },
        .{ .voter = fixture[3].id, .claim = expected },
    };
    try certify(cfg, expected, &proofs);
    try std.testing.expectError(error.NoMajority, certify(cfg, expected, proofs[0..2]));
    proofs[2].voter = proofs[0].voter;
    try std.testing.expectError(error.DuplicateVote, certify(cfg, expected, &proofs));
    proofs[2].voter = testVoter(6).id;
    try std.testing.expectError(error.UnknownVoter, certify(cfg, expected, &proofs));
    proofs[2].voter = fixture[3].id;
    proofs[2].claim.entry[33] ^= 1;
    try std.testing.expectError(error.MismatchedVote, certify(cfg, expected, &proofs));
    proofs[2].claim = expected;
    proofs[2].claim.term -= 1;
    try std.testing.expectError(error.MismatchedVote, certify(cfg, expected, &proofs));

    var wrong = expected;
    wrong.entry_term -= 1;
    try std.testing.expectError(error.InvalidClaim, certify(cfg, wrong, &proofs));
    wrong = expected;
    wrong.leader = testVoter(6).id;
    try std.testing.expectError(error.UnknownLeader, certify(cfg, wrong, &proofs));
    wrong = expected;
    wrong.configuration[0] ^= 1;
    try std.testing.expectError(error.InvalidConfiguration, certify(cfg, wrong, &proofs));
}
