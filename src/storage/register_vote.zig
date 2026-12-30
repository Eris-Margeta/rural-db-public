//! RU-17 local durable vote prerequisite. Use one independently protected
//! transaction domain per voter and one static configuration in that domain.
//! The caller supplies verified local and candidate log proofs and rechecks
//! current enrolled eligibility. A receipt proves one historical vote; it
//! supplies neither an election nor authority to publish application data.
//! The host must exclude cloned or rolled-back voter state before use.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const arena = @import("arena.zig");
const Reader = @import("store_payload.zig").Reader;

const prefix = "\x00rural/register-vote/1/";
const key = prefix ++ "head";
const magic = "RUV1";
const position_bytes = 16 + 34;
const record_bytes = magic.len + 48 + 8 + 16 + 16 + 32 + 3 * 8 + 34 + 16 + 2 * position_bytes;
var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |write| if (std.mem.startsWith(u8, write.key, prefix)) return false;
    for (q.facts) |fact| if (std.mem.startsWith(u8, fact.stream, prefix)) return false;
    return true;
}

pub const Position = struct {
    index: u64,
    term: u64,
    entry: ?t.Hash = null,

    fn validate(self: Position) !void {
        if (self.entry) |hash| {
            if (self.index == 0 or self.term == 0 or !addressShape(hash)) return error.Malformed;
        } else if (self.index != 0 or self.term != 0) return error.Malformed;
    }

    /// Compare term first, then index. Equal coordinates must denote the
    /// same log entry. The host checks log inclusion and exact ancestry.
    fn atLeast(self: Position, other: Position) bool {
        if (self.term != other.term) return self.term > other.term;
        if (self.index != other.index) return self.index > other.index;
        return std.meta.eql(self.entry, other.entry);
    }

    fn encode(self: Position) [position_bytes]u8 {
        return le(self.index) ++ le(self.term) ++ (self.entry orelse @as(t.Hash, @splat(0)));
    }

    fn read(r: *Reader) !Position {
        return .{ .index = try r.int(u64), .term = try r.int(u64), .entry = try readOptionalHash(r) };
    }
};

const empty_position: Position = .{ .index = 0, .term = 0 };

pub const State = struct {
    revision: u64 = 0,
    term: u64 = 0,
    voted_for: ?t.Id = null,
    position: Position = empty_position,
};

pub const Head = struct {
    state: State = .{},
    digest: ?t.Hash = null,
};

pub const Claim = struct { candidate: t.Id, position: Position };

pub const Proposal = struct {
    serial: u64,
    prior: Head,
    term: u64,
    local: Position,
    claim: ?Claim,
};

pub const Check = struct {
    scope: t.Scope,
    epoch: u64,
    cluster: t.Id,
    voter: t.Id,
    configuration: t.Digest,
    proposal: ?Proposal = null,
};

pub const Policy = struct {
    context: *anyopaque,
    /// For every call, check current scope, epoch and enrolled voter. For a
    /// proposal also check local log proof and, on vote, candidate eligibility
    /// and candidate log proof. Local and non-reentrant. Admission of a newer
    /// term is separately authorized and does not cast a vote.
    allow: *const fn (*anyopaque, Check) bool,
};

pub const Receipt = struct {
    head: Head,
    replayed: bool,
};

const Record = struct {
    binding: Check,
    state: State,
    previous: ?t.Hash,
    serial: u64,
    candidate_position: Position,

    fn validate(self: Record) !void {
        if (self.state.revision == 0 or self.state.term == 0 or self.serial == 0 or
            (self.state.revision == 1) != (self.previous == null)) return error.Malformed;
        if (self.previous) |prev| if (!addressShape(prev)) return error.Malformed;
        try self.state.position.validate();
        try self.candidate_position.validate();
        if (self.state.position.term > self.state.term or self.candidate_position.term > self.state.term)
            return error.Malformed;
        if (self.state.voted_for) |candidate| {
            if (zero(&candidate) or !self.candidate_position.atLeast(self.state.position)) return error.Malformed;
        } else if (!std.meta.eql(self.candidate_position, empty_position)) return error.Malformed;
    }

    fn encode(self: Record) ![record_bytes]u8 {
        try self.validate();
        const b = self.binding;
        return magic.* ++ b.scope.store_id ++ b.scope.tenant_id ++ b.scope.domain_id ++
            le(b.epoch) ++ b.cluster ++ b.voter ++ b.configuration ++ le(self.state.revision) ++ le(self.state.term) ++
            le(self.serial) ++ (self.previous orelse @as(t.Hash, @splat(0))) ++
            (self.state.voted_for orelse @as(t.Id, @splat(0))) ++ self.state.position.encode() ++
            self.candidate_position.encode();
    }

    fn decode(bytes: []const u8) !Record {
        if (bytes.len != record_bytes or !std.mem.eql(u8, bytes[0..magic.len], magic)) return error.Malformed;
        var r = Reader.init(bytes[magic.len..]);
        const b: Check = .{
            .scope = .{ .store_id = (try r.id()).*, .tenant_id = (try r.id()).*, .domain_id = (try r.id()).* },
            .epoch = try r.int(u64),
            .cluster = (try r.id()).*,
            .voter = (try r.id()).*,
            .configuration = (try r.take(32))[0..32].*,
        };
        const revision = try r.int(u64);
        const term = try r.int(u64);
        const serial = try r.int(u64);
        const previous = try readOptionalHash(&r);
        const candidate = (try r.id()).*;
        const record: Record = .{
            .binding = b,
            .state = .{
                .revision = revision,
                .term = term,
                .voted_for = if (zero(&candidate)) null else candidate,
                .position = try .read(&r),
            },
            .previous = previous,
            .serial = serial,
            .candidate_position = try .read(&r),
        };
        try r.finish();
        try record.validate();
        return record;
    }
};

pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,
    cluster: t.Id,
    voter: t.Id,
    configuration: t.Digest,
    policy: Policy,

    fn binding(self: Journal) Check {
        return .{
            .scope = self.access.scope,
            .epoch = self.access.epoch,
            .cluster = self.cluster,
            .voter = self.voter,
            .configuration = self.configuration,
        };
    }

    fn validate(self: Journal) !void {
        if (!self.access.read or !self.access.write or !self.access.maintain or
            !std.meta.eql(self.voter, self.access.client)) return error.AccessDenied;
        if (zero(&self.cluster) or zero(&self.voter) or zero(&self.configuration)) return error.Malformed;
        if (!self.policy.allow(self.policy.context, self.binding())) return error.AccessDenied;
    }

    /// Snapshot of the protected current state. A racing update can yield a
    /// comparison failure. A later mutation always compares the exact cut.
    pub fn current(self: Journal) !Head {
        try self.validate();
        var gate: Gate = .{ .journal = self };
        const caller = gate.access();
        const frontier = try self.store.frontier(caller, key);
        if (frontier.sequence == 0) return .{};
        return self.at(caller, frontier.sequence, true);
    }

    pub fn observe(self: Journal, serial: u64, prior: Head, term: u64, local: Position) !Receipt {
        return self.submit(.{ .serial = serial, .prior = prior, .term = term, .local = local, .claim = null });
    }

    pub fn vote(self: Journal, serial: u64, prior: Head, term: u64, local: Position, claim: Claim) !Receipt {
        return self.submit(.{ .serial = serial, .prior = prior, .term = term, .local = local, .claim = claim });
    }

    fn at(self: Journal, caller: tx.Access, revision: u64, latest: bool) !Head {
        if (revision == 0) return .{};
        const fact = try self.store.fact(caller, key, revision) orelse return error.CompareFailed;
        const raw = if (latest)
            try self.store.boundPayload(caller, key, revision, fact.payload, record_bytes)
        else
            try self.store.factPayload(caller, key, revision, record_bytes);
        defer self.store.a.free(raw);
        const record = Record.decode(raw) catch return error.Corrupt;
        if (!std.meta.eql(record.binding, self.binding())) return error.WrongBinding;
        if (record.state.revision != revision or fact.schema != 1 or
            fact.kind != factKind(record.state.voted_for != null) or
            !std.meta.eql(arena.blake3Multihash(raw), fact.payload)) return error.Corrupt;
        if (revision > 1) {
            const previous = try self.store.fact(caller, key, revision - 1) orelse return error.Corrupt;
            if (!std.meta.eql(record.previous, @as(?t.Hash, previous.payload)) or
                !std.meta.eql(fact.previous, @as(?t.Hash, previous.hash))) return error.Corrupt;
        }
        return .{ .state = record.state, .digest = fact.payload };
    }

    fn submit(self: Journal, proposal: Proposal) !Receipt {
        try self.validate();
        var gate: Gate = .{ .journal = self, .proposal = proposal };
        const caller = gate.access();
        const prior = try self.at(caller, proposal.prior.state.revision, false);
        if (!std.meta.eql(prior, proposal.prior)) return error.CompareFailed;
        const successor = try build(self.binding(), proposal);
        const bytes = try successor.encode();
        const address = arena.blake3Multihash(&bytes);
        const result = try self.store.commitWithReply(caller, .{
            .scope = self.access.scope,
            .client = self.access.client,
            .epoch = self.access.epoch,
            .serial = proposal.serial,
            .expected = &.{.{ .key = key, .generation = prior.state.revision, .address = prior.digest }},
            .writes = &.{.{ .key = key, .address = address }},
            .facts = &.{.{
                .stream = key,
                .sequence = successor.state.revision,
                .kind = factKind(proposal.claim != null),
                .schema = 1,
                .payload = address,
            }},
            .reply = address,
        }, &bytes);
        defer result.deinit(self.store.a);
        return .{ .head = .{ .state = successor.state, .digest = address }, .replayed = result.replayed };
    }
};

fn build(binding: Check, p: Proposal) !Record {
    if (p.serial == 0 or p.term == 0) return error.Malformed;
    const before = p.prior.state;
    const revision = std.math.add(u64, before.revision, 1) catch return error.Exhausted;
    try p.local.validate();
    if (p.local.term > p.term or !p.local.atLeast(before.position)) return error.StaleLog;
    var state: State = .{ .revision = revision, .term = p.term, .position = p.local };
    var candidate_position = empty_position;
    if (p.claim) |claim| {
        if (p.term < before.term) return error.StaleTerm;
        if (p.term > before.term) return error.TermNotObserved;
        if (before.voted_for != null) return error.AlreadyVoted;
        try claim.position.validate();
        if (zero(&claim.candidate)) return error.Malformed;
        if (claim.position.term > p.term or !claim.position.atLeast(p.local)) return error.StaleLog;
        state.voted_for = claim.candidate;
        candidate_position = claim.position;
    } else if (p.term <= before.term) return error.StaleTerm;
    return .{
        .binding = binding,
        .state = state,
        .previous = p.prior.digest,
        .serial = p.serial,
        .candidate_position = candidate_position,
    };
}

const Gate = struct {
    journal: Journal,
    proposal: ?Proposal = null,

    fn access(self: *Gate) tx.Access {
        var a = self.journal.access;
        a.registrar = &token;
        a.policy = .{ .context = self, .allow = allow, .allow_inspect = inspect, .allow_stage = stage };
        return a;
    }

    fn live(self: *const Gate, proposal: ?Proposal) bool {
        var check = self.journal.binding();
        check.proposal = proposal;
        const p = self.journal.policy;
        return p.allow(p.context, check);
    }

    fn allow(context: *anyopaque, client: t.Id, q: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (self.journal.access.policy) |p| if (!p.allow(p.context, client, q)) return false;
        return self.live(if (q == .commit) self.proposal else null);
    }

    fn inspect(context: *anyopaque, client: t.Id) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (!self.live(null)) return false;
        const p = self.journal.access.policy orelse return true;
        const check = p.allow_inspect orelse return false;
        return check(p.context, client);
    }

    fn stage(context: *anyopaque, client: t.Id, size: usize) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (!self.live(self.proposal)) return false;
        const p = self.journal.access.policy orelse return true;
        const meter = p.allow_stage orelse return false;
        return meter(p.context, client, size);
    }
};

fn factKind(voted: bool) u16 {
    return if (voted) 2 else 1;
}

fn readOptionalHash(r: *Reader) !?t.Hash {
    const raw = (try r.take(34))[0..34].*;
    if (zero(&raw)) return null;
    if (!addressShape(raw)) return error.Malformed;
    return raw;
}

fn addressShape(raw: t.Hash) bool {
    return raw[0] == 0x1e and raw[1] == 0x20;
}

fn zero(raw: []const u8) bool {
    return std.mem.allEqual(u8, raw, 0);
}

fn le(value: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    return bytes;
}

const e = std.testing;
const test_config: tx.Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 7,
    .authority = @splat(4),
    .max_replies = 16,
};
const test_voter: t.Id = @splat(5);
const test_cluster: t.Id = @splat(6);
const test_configuration: t.Digest = @splat(7);
const atlas: t.Id = @splat(8);
const harbor: t.Id = @splat(9);

const TestPolicy = struct {
    allow_claim: bool = true,

    fn check(context: *anyopaque, p: Check) bool {
        const self: *const TestPolicy = @ptrCast(@alignCast(context));
        if (p.proposal) |proposal| {
            if (proposal.claim != null and !self.allow_claim) return false;
        }
        // Separate test assertions check the immutable binding even when an
        // otherwise permissive host approves this configuration.
        return true;
    }
};

fn journalFor(store: *tx.Store, policy: *TestPolicy) Journal {
    return .{
        .store = store,
        .access = .{
            .scope = test_config.scope,
            .epoch = test_config.epoch,
            .client = test_voter,
            .authority = test_config.authority,
            .read = true,
            .write = true,
            .maintain = true,
        },
        .cluster = test_cluster,
        .voter = test_voter,
        .configuration = test_configuration,
        .policy = .{ .context = policy, .allow = TestPolicy.check },
    };
}

fn position(index: u64, term: u64, label: []const u8) Position {
    return .{ .index = index, .term = term, .entry = arena.blake3Multihash(label) };
}

test "transaction majority vote recovers first claimant after a lost reply and restart" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(e.allocator, e.io, tmp.dir, "vote", test_config, &.{});

    const local = position(5, 2, "committed local cut");
    const claim: Claim = .{ .candidate = atlas, .position = position(7, 2, "atlas eligible tip") };
    var policy: TestPolicy = .{};
    var term_head: Head = undefined;
    {
        var store = try tx.open(e.allocator, e.io, tmp.dir, "vote", test_config);
        defer store.close();
        const journal = journalFor(&store, &policy);
        const initial = try journal.current();
        term_head = (try journal.observe(1, initial, 3, local)).head;
        try e.expectEqual(@as(?t.Id, null), term_head.state.voted_for);
        const fault = struct {
            fn lose(_: *anyopaque, step: @import("transaction_slots.zig").Step) !void {
                if (step == .directory_sync) return error.LostReply;
            }
        };
        store.hook = .{ .context = &policy, .visit = fault.lose };
        try e.expectError(error.OutcomeUnknown, journal.vote(2, term_head, 3, local, claim));
        try e.expectError(error.OutcomeUnknown, journal.current());
    }
    {
        var store = try tx.open(e.allocator, e.io, tmp.dir, "vote", test_config);
        defer store.close();
        const journal = journalFor(&store, &policy);
        const current = try journal.current();
        try e.expectEqual(@as(?t.Id, atlas), current.state.voted_for);
        try e.expectEqual(@as(u64, 2), current.state.revision);
        const retry = try journal.vote(2, term_head, 3, local, claim);
        try e.expect(retry.replayed);
        try e.expectEqualDeep(current, retry.head);
        try e.expectError(error.AlreadyVoted, journal.vote(3, current, 3, local, .{ .candidate = harbor, .position = claim.position }));
        try e.expectError(error.StaleTerm, journal.observe(3, current, 3, local));

        var wrong = journal;
        wrong.configuration[0] ^= 0x80;
        try e.expectError(error.WrongBinding, wrong.current());
        try e.expectError(error.WrongBinding, wrong.observe(3, current, 4, local));
        wrong = journal;
        wrong.cluster[0] ^= 0x80;
        try e.expectError(error.WrongBinding, wrong.current());
        wrong = journal;
        wrong.voter[0] ^= 0x80;
        try e.expectError(error.AccessDenied, wrong.current());
        wrong.access.client = wrong.voter;
        try e.expectError(error.WrongBinding, wrong.current());

        const next_term = (try journal.observe(3, current, 4, local)).head;
        const second = try journal.vote(4, next_term, 4, local, .{ .candidate = harbor, .position = claim.position });
        try e.expect(!second.replayed);
        try e.expectEqual(@as(?t.Id, harbor), second.head.state.voted_for);
        try e.expectEqual(@as(u64, 4), second.head.state.term);
        const old = try journal.vote(2, term_head, 3, local, claim);
        try e.expect(old.replayed);
        try e.expectEqualDeep(retry.head, old.head);
        try e.expectEqualDeep(second.head, try journal.current());
    }
}

test "transaction majority vote compares exact prior and requires a fresh qualified log" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(e.allocator, e.io, tmp.dir, "vote", test_config, &.{});
    var store = try tx.open(e.allocator, e.io, tmp.dir, "vote", test_config);
    defer store.close();
    var policy: TestPolicy = .{};
    const journal = journalFor(&store, &policy);
    const local = position(8, 2, "verified local tip");
    const initial = try journal.current();
    try e.expectError(error.TermNotObserved, journal.vote(1, initial, 3, local, .{ .candidate = atlas, .position = local }));
    const current = (try journal.observe(1, initial, 3, local)).head;
    var wrong = current;
    wrong.digest.?[2] ^= 1;
    try e.expectError(error.CompareFailed, journal.observe(2, wrong, 4, local));
    wrong = current;
    wrong.state.position.index -= 1;
    try e.expectError(error.CompareFailed, journal.observe(2, wrong, 4, local));

    const stale = [_]Position{
        position(100, 1, "long but old term"),
        position(7, 2, "same term before local index"),
        position(8, 2, "different entry at identical coordinates"),
    };
    for (stale) |p| {
        try e.expectError(error.StaleLog, journal.vote(2, current, 3, local, .{ .candidate = atlas, .position = p }));
    }
    try e.expectError(error.StaleLog, journal.observe(2, current, 4, position(7, 2, "cannot move recorded local frontier back")));

    const ready: Claim = .{ .candidate = atlas, .position = position(7, 3, "new term log proof") };
    policy.allow_claim = false;
    try e.expectError(error.AccessDenied, journal.vote(2, current, 3, local, ready));
    try e.expectEqualDeep(current, try journal.current());
    policy.allow_claim = true;
    const decided = try journal.vote(2, current, 3, local, ready);
    try e.expectEqual(@as(?t.Id, atlas), decided.head.state.voted_for);
    var competitor = ready;
    competitor.candidate = harbor;
    try e.expectError(error.CompareFailed, journal.vote(3, current, 3, local, competitor));
    try e.expectEqualDeep(decided.head, try journal.current());
}

test "transaction majority vote rejects generic mutations of the protected head and facts" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(e.allocator, e.io, tmp.dir, "vote", test_config, &.{});
    var store = try tx.open(e.allocator, e.io, tmp.dir, "vote", test_config);
    defer store.close();
    var policy: TestPolicy = .{};
    const journal = journalFor(&store, &policy);
    const address = arena.blake3Multihash("forged vote");
    var q: t.Commit = .{
        .scope = journal.access.scope,
        .epoch = journal.access.epoch,
        .client = journal.access.client,
        .serial = 1,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = address }},
        .reply = address,
    };
    try e.expect(!authorized(q, null));
    try e.expectError(error.AccessDenied, store.commit(journal.access, q));
    q.writes = &.{};
    q.expected = &.{};
    q.facts = &.{.{ .stream = key, .sequence = 1, .kind = 2, .schema = 1, .payload = address }};
    try e.expect(!authorized(q, null));
    try e.expectError(error.AccessDenied, store.commit(journal.access, q));
    try e.expectEqualDeep(Head{}, try journal.current());
}
