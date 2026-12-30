//! RU-17 fixed-roster voter. One private local transaction records each
//! term, choice or accepted entry together with the complete predecessor.
//! A successful append is only one durable acceptance. It is not a commit
//! certificate or a license to serve data. Never clone or reset this store.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const r = @import("transaction_records.zig");
const arena = @import("arena.zig");
const m = @import("register_majority.zig");
const projection = @import("register_projection.zig");
const Entry = projection.Entry;
const Reader = @import("store_payload.zig").Reader;

const prefix = "\x00rural/register-replica/1/";
const key = prefix ++ "head";
const accepted = prefix ++ "log";
const magic = "RURVOT01";
const size = magic.len + 32 + 1 + 8 + 34 + 8 + 16 + Entry.encoded_size;
var permit: u8 = 0;

pub fn authorized(q: t.Commit, token: ?*const anyopaque) bool {
    if (token == @as(?*const anyopaque, &permit)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

pub const Kind = enum(u8) {
    inspect = 0,
    observe = 1,
    vote = 2,
    append = 3,
    learn = 4,

    fn indexed(self: Kind) bool {
        return self == .append or self == .learn;
    }
};
pub const Head = struct {
    revision: u64 = 0,
    term: u64 = 0,
    leader: ?t.Id = null,
    last: ?Entry = null,
    digest: ?t.Hash = null,
    /// The latest revision installed history without accepting it. Only a
    /// higher-term observation can end this restriction. See at for ballots.
    learned: bool = false,
};

pub const Check = struct {
    kind: Kind,
    cluster: t.Id,
    voter: t.Id,
    configuration: t.Digest,
    binding: t.Digest,
    term: u64 = 0,
    leader: ?t.Id = null,
    entry: ?t.Hash = null,

    // A grant for this exact mutation can outlast the more general
    // permission to inspect the voter. Both must still be valid at CAS.
    fn authorizedNow(self: Check, policy: Policy) bool {
        const inspection = Check{
            .kind = .inspect,
            .voter = self.voter,
            .cluster = self.cluster,
            .configuration = self.configuration,
            .binding = self.binding,
        };
        return policy.allow(policy.context, inspection) and policy.allow(policy.context, self);
    }
};

pub const Policy = struct {
    context: *anyopaque,
    /// Authenticate this voter and its current floors. For mutations also
    /// authorize the exact term, candidate and entry, including data custody.
    /// Pure and non-reentrant. Host enrollment remains pinned through sync.
    allow: *const fn (*anyopaque, Check) bool,
};

fn le(n: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    r.number(&bytes, n);
    return bytes;
}

const Record = struct {
    kind: Kind,
    previous: ?t.Hash,
    head: Head,

    fn encode(self: Record, binding: t.Digest) ![size]u8 {
        const h = self.head;
        const entry = if (h.last) |last| try last.encode() else @as([Entry.encoded_size]u8, @splat(0));
        return magic.* ++ binding ++ [_]u8{@intFromEnum(self.kind)} ++ le(h.revision) ++
            (self.previous orelse @as(t.Hash, @splat(0))) ++ le(h.term) ++
            (h.leader orelse @as(t.Id, @splat(0))) ++ entry;
    }

    fn decode(raw: []const u8, binding: t.Digest) !Record {
        if (raw.len != size or !std.mem.eql(u8, raw[0..magic.len], magic)) return error.Corrupt;
        var reader = Reader.init(raw[magic.len..]);
        if (!std.mem.eql(u8, try reader.take(32), &binding)) return error.WrongBinding;
        const kind = std.enums.fromInt(Kind, try reader.int(u8)) orelse return error.Corrupt;
        const revision = try reader.int(u64);
        const previous = try r.optional(try reader.take(34));
        const term = try reader.int(u64);
        const leader = (try reader.id()).*;
        const entry = try reader.take(Entry.encoded_size);
        try reader.finish();
        const head = Head{
            .revision = revision,
            .term = term,
            .leader = if (std.mem.allEqual(u8, &leader, 0)) null else leader,
            .last = if (std.mem.allEqual(u8, entry, 0)) null else try Entry.decode(entry),
            .digest = arena.blake3Multihash(raw),
            .learned = kind == .learn,
        };
        if (kind == .inspect or revision == 0 or term == 0 or (revision == 1) != (previous == null) or
            (kind != .learn and (kind == .observe) != (head.leader == null))) return error.Corrupt;
        if (head.last) |last| {
            if (last.index > revision or last.term > term or (kind != .learn and (kind == .append) != (last.term == term))) return error.Corrupt;
            if (kind == .append and !std.meta.eql(last.leader, head.leader.?)) return error.Corrupt;
        } else if (kind.indexed()) return error.Corrupt;
        return .{ .kind = kind, .previous = previous, .head = head };
    }
};

/// A trusted provider pins the complete history and a current majority
/// independent of this voter. Only the live endpoint carries ballots.
pub const Certificate = struct {
    policy: projection.Policy,
    tip: Entry,
    proofs: []const m.Vote,
};

const Inclusion = struct {
    policy: projection.Policy,
    tip: m.Claim,
    entry: m.Claim,
    proofs: []const m.Vote,

    fn valid(self: *const Inclusion) bool {
        const p = self.policy;
        if (!p.certified(p.context, self.tip, self.proofs)) return false;
        if (self.entry.index < self.tip.index) {
            const includes = p.includes orelse return false;
            if (!includes(p.context, self.entry, self.tip)) return false;
        } else if (!std.meta.eql(self.tip, self.entry)) return false;
        return p.current(p.context, self.tip.entry);
    }
};

const LearningTransfer = struct {
    target: Replica,
    check: Check,
    fence: *const Inclusion,
    source: tx.CatchUp,

    fn approved(self: *const LearningTransfer) bool {
        if (self.target.access.policy) |p| {
            const inspect = p.allow_inspect orelse return false;
            if (!inspect(p.context, self.target.access.client)) return false;
        }
        return self.check.authorizedNow(self.target.policy) and self.fence.valid();
    }

    fn allow(ctx: *anyopaque, identity: tx.writer.Identity, hash: t.Hash) bool {
        const self: *const LearningTransfer = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.target.identity, identity) and self.approved() and
            self.source.allow(self.source.context, identity, hash) and self.approved();
    }
};

const Gate = struct {
    policy: Policy,
    base: ?tx.Policy,
    check: Check,
    fence: ?*const Inclusion = null,
    pending: ?t.Request = null,

    fn valid(ctx: *const anyopaque) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (!self.check.authorizedNow(self.policy)) return false;
        return if (self.fence) |fence| fence.valid() else true;
    }

    // Both permission checks must be pure. The capacity provider or the
    // staging meter owns any debit and is never called a second time here.
    fn publication(ctx: *const anyopaque) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        const request = self.pending orelse return false;
        if (self.base) |base| {
            const inspect = base.allow_inspect orelse return false;
            if (!inspect(base.context, self.check.voter) or !base.allow(base.context, self.check.voter, request)) return false;
        }
        return valid(ctx);
    }

    fn allow(ctx: *anyopaque, id: t.Id, q: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (self.base) |base| if (!base.allow(base.context, id, q)) return false;
        return valid(ctx);
    }

    fn staging(ctx: *anyopaque, id: t.Id, n: usize, guarded: bool) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (!valid(ctx)) return false;
        const base = self.base orelse return true;
        const authorize = (if (guarded) base.check_stage else base.allow_stage) orelse return false;
        return authorize(base.context, id, n) and valid(ctx);
    }

    fn stage(ctx: *anyopaque, id: t.Id, n: usize) bool {
        return staging(ctx, id, n, false);
    }

    fn checkStage(ctx: *anyopaque, id: t.Id, n: usize) bool {
        return staging(ctx, id, n, true);
    }
};

pub const Replica = struct {
    store: *tx.Store,
    access: tx.Access,
    cluster: t.Id,
    identity: tx.writer.Identity,
    configuration: m.Configuration,
    policy: Policy,
    /// Dedicated replica client only. Its immutable revision facts are
    /// sufficient to confirm an old operation after retiring its generic
    /// transaction receipt. Other clients and their floors are untouched.
    recycle_replies: bool = false,

    fn chain(self: Replica, config: t.Digest) projection.Chain {
        return .{ .identity = self.identity, .cluster = self.cluster, .initial = config };
    }

    fn inspection(self: Replica) !Check {
        if (!self.access.read or !self.access.write or !self.access.maintain or self.store.config.writer != null or
            std.meta.eql(self.access.scope.store_id, self.identity.scope.store_id) or self.identity.epoch == 0 or
            std.mem.allEqual(u8, &self.cluster, 0)) return error.AccessDenied;
        _ = try r.valid(self.identity.genesis);
        const config = try self.configuration.digest();
        if (self.configuration.joint != null or !self.configuration.contains(self.access.client)) return error.InvalidConfiguration;
        const control = self.access.scope;
        const data = self.identity.scope;
        const hash = arena.blake3Multihash(&("rural-register-voter-binding-v1\x00".* ++
            control.store_id ++ control.tenant_id ++ control.domain_id ++ le(self.access.epoch) ++
            self.access.authority ++ self.access.client ++ self.cluster ++ config ++
            data.store_id ++ data.tenant_id ++ data.domain_id ++ le(self.identity.epoch) ++
            self.identity.genesis ++ self.identity.authority ++ le(self.identity.max_replies)));
        const check = Check{
            .kind = .inspect,
            .cluster = self.cluster,
            .voter = self.access.client,
            .configuration = config,
            .binding = hash[2..].*,
        };
        try self.allowed(check);
        return check;
    }

    fn allowed(self: Replica, check: Check) !void {
        if (!self.policy.allow(self.policy.context, check)) return error.AccessDenied;
    }

    /// Recheck enrollment and custody for an immutable, pinned log cut.
    /// The owner must exclude every mutation for the life of that pin.
    /// Never acquire a store lock from a projection policy callback.
    pub fn permits(self: Replica, entry: Entry) bool {
        var check = self.inspection() catch return false;
        if (self.access.policy) |base| {
            const inspect = base.allow_inspect orelse return false;
            if (!inspect(base.context, self.access.client)) return false;
        }
        check.term = entry.term;
        check.leader = entry.leader;
        check.entry = entry.address() catch return false;
        self.allowed(check) catch return false;
        return true;
    }

    // Verify the exact predecessor of a copied position without scanning
    // the whole journal. A copied record may preserve a vote or clear it
    // on a term change. It can never make a new choice.
    fn checkLearned(self: Replica, check: Check, event: Record) !void {
        const head = event.head;
        const prior = if (head.revision == 1) Head{} else blk: {
            const raw = try self.store.factPayload(self.access, key, head.revision - 1, size);
            defer self.store.a.free(raw);
            const predecessor = try Record.decode(raw, check.binding);
            if (predecessor.head.revision != head.revision - 1 or
                !std.meta.eql(predecessor.head.digest, event.previous)) return error.Corrupt;
            break :blk predecessor.head;
        };
        if (head.term < prior.term or !std.meta.eql(head.leader, if (head.term == prior.term) prior.leader else @as(?t.Id, null)))
            return error.Corrupt;
        try self.chain(check.configuration).successor(prior.last, head.last.?, self.configuration, null);
    }

    /// The head stream indexes all revisions. The second stream is contiguous
    /// across elections and includes both accepted and learned entries.
    fn load(self: Replica, check: Check, sequence: u64, by_index: bool, latest: bool) !Head {
        if (sequence == 0) return .{};
        const stream: []const u8 = if (by_index) accepted else key;
        const fact = try self.store.fact(self.access, stream, sequence) orelse return error.Corrupt;
        const raw = if (latest)
            try self.store.boundPayload(self.access, key, sequence, fact.payload, size)
        else
            try self.store.factPayload(self.access, stream, sequence, size);
        defer self.store.a.free(raw);
        const event = try Record.decode(raw, check.binding);
        const h = event.head;
        if (!std.meta.eql(h.digest.?, fact.payload) or fact.kind != @intFromEnum(event.kind) or fact.schema != 1)
            return error.Corrupt;
        if (by_index) {
            if (!event.kind.indexed() or h.last.?.index != sequence) return error.Corrupt;
            const source = try self.store.fact(self.access, key, h.revision) orelse return error.Corrupt;
            if (source.kind != fact.kind or source.schema != 1 or !std.meta.eql(source.payload, fact.payload)) return error.Corrupt;
        } else if (h.revision != sequence) return error.Corrupt;
        if (h.revision > 1) {
            const previous = try self.store.fact(self.access, key, h.revision - 1) orelse return error.Corrupt;
            if (!std.meta.eql(previous.payload, event.previous.?)) return error.Corrupt;
        }
        if (h.leader) |id| if (!self.configuration.contains(id)) return error.Corrupt;
        if (h.learned) try self.checkLearned(check, event);
        if (h.last) |last| {
            try self.chain(check.configuration).binding(last);
            if (!std.meta.eql(last.configuration, check.configuration) or last.next != null or
                !self.configuration.contains(last.leader)) return error.Corrupt;
            if (!by_index) {
                const recorded = try self.store.fact(self.access, accepted, last.index) orelse return error.Corrupt;
                if (recorded.schema != 1) return error.Corrupt;
                if (event.kind.indexed()) {
                    if (recorded.kind != fact.kind or !std.meta.eql(recorded.payload, fact.payload)) return error.Corrupt;
                } else {
                    const bytes = try self.store.factPayload(self.access, accepted, last.index, size);
                    defer self.store.a.free(bytes);
                    const stored = try Record.decode(bytes, check.binding);
                    if (!stored.kind.indexed() or @intFromEnum(stored.kind) != recorded.kind or
                        stored.head.revision >= h.revision or !std.meta.eql(stored.head.last, h.last)) return error.Corrupt;
                    if (stored.head.learned) try self.checkLearned(check, stored);
                }
            }
        }
        return h;
    }

    pub fn current(self: Replica) !Head {
        const check = try self.inspection();
        const frontier = try self.store.frontier(self.access, key);
        const h = try self.load(check, frontier.sequence, false, true);
        try self.allowed(check);
        return h;
    }

    /// Only actual local acceptances are evidence of an earlier ballot.
    pub fn at(self: Replica, index: u64) !?Entry {
        return self.position(index, false);
    }

    pub fn historyAt(self: Replica, index: u64) !?Entry {
        return self.position(index, true);
    }

    fn position(self: Replica, index: u64, include_learned: bool) !?Entry {
        if (index == 0) return error.InvalidIndex;
        const check = try self.inspection();
        const frontier = try self.store.frontier(self.access, accepted);
        const item = if (index > frontier.sequence) Head{} else try self.load(check, index, true, false);
        try self.allowed(check);
        return if (!include_learned and item.learned) null else item.last;
    }

    pub fn observe(self: Replica, prior: Head, term: u64) !Head {
        if (term <= prior.term) return error.StaleTerm;
        return self.save(prior, .observe, term, null, prior.last);
    }

    pub fn vote(self: Replica, prior: Head, leader: t.Id, candidate_last: ?Entry) !Head {
        if (prior.learned) return error.ReelectionRequired;
        if (prior.term == 0) return error.TermNotObserved;
        if (prior.leader != null) return error.AlreadyVoted;
        if (!self.configuration.contains(leader)) return error.UnknownLeader;
        if (!std.meta.eql(candidate_last, prior.last)) return error.StaleLog;
        return self.save(prior, .vote, prior.term, leader, prior.last);
    }

    fn validateAppend(self: Replica, prior: Head, entry: Entry) !void {
        if (prior.learned) return error.ReelectionRequired;
        if (entry.term != prior.term) return error.StaleTerm;
        if (!std.meta.eql(prior.leader, @as(?t.Id, entry.leader))) return error.NotElected;
        if (entry.kind != .barrier and entry.kind != .decision) return error.InvalidConfiguration;
        try self.chain(try self.configuration.digest()).successor(prior.last, entry, self.configuration, null);
    }

    /// Existing custody or an unchanged barrier. The host must enforce
    /// custody in Policy.allow. Use receive for new remote data.
    pub fn append(self: Replica, prior: Head, entry: Entry) !Head {
        try self.validateAppend(prior, entry);
        return self.save(prior, .append, prior.term, prior.leader, entry);
    }

    pub const Application = struct {
        parent: std.Io.Dir,
        leaf: []const u8,
        config: tx.Config,
        inputs: tx.CatchUp,
    };

    /// A remote decision first needs a complete, verified local copy.
    /// Hold exclusive host ownership and the enrollment and retention
    /// grants throughout. A failure may leave reusable objects but never
    /// creates a selected application slot. Only the local journal can
    /// accept the decision and it still compares the exact durable head.
    pub fn receive(self: Replica, prior: Head, entry: Entry, data: Application) !Head {
        if (entry.kind != .decision) return error.InvalidConfiguration;
        try self.validateAppend(prior, entry);
        const remote = data.inputs.remote orelse return error.InvalidDonors;
        if (!std.meta.eql(remote.identity, self.identity) or !std.meta.eql(remote.target, entry.slot))
            return error.WrongBinding;
        const initial = try self.current();
        if (!std.meta.eql(initial, prior)) {
            // Only a lost reply to this exact operation may be retried
            // against a newer head. A historical reply is not freshness.
            if (initial.revision <= prior.revision or !std.meta.eql(try self.at(entry.index), @as(?Entry, entry)))
                return error.CompareFailed;
            return self.append(prior, entry);
        }
        if (!self.permits(entry)) return error.AccessDenied;
        try tx.prepareReplica(self.store.a, self.store.io, data.parent, data.leaf, data.config, data.inputs);
        if (!std.meta.eql(try self.current(), prior)) return error.CompareFailed;
        return self.append(prior, entry);
    }

    /// Extend a missing prefix without ever manufacturing the target's
    /// acceptance or choosing a leader. The sponsor's term fences old
    /// campaigns even when this particular position is from an older term.
    pub fn learn(self: Replica, prior: Head, entry: Entry, certificate: Certificate, application: ?Application) !Head {
        const tip = certificate.tip;
        if (tip.term < prior.term) return error.StaleTerm;
        if (certificate.proofs.len > m.max_roster) return error.LimitExceeded;
        var storage: [m.max_roster]m.Vote = undefined;
        const proofs = storage[0..certificate.proofs.len];
        @memcpy(proofs, certificate.proofs);
        var check = try self.inspection();
        const history = self.chain(check.configuration);
        if (entry.kind != .barrier and entry.kind != .decision) return error.InvalidConfiguration;
        try history.successor(prior.last, entry, self.configuration, null);
        if (tip.kind != .barrier and tip.kind != .decision) return error.InvalidConfiguration;
        const live = if (std.meta.eql(tip, entry))
            try entry.claim()
        else
            try history.checkLater(.{ .entry = entry, .configuration = self.configuration }, tip);
        const fence = Inclusion{ .policy = certificate.policy, .tip = live, .entry = try entry.claim(), .proofs = proofs };
        try m.certify(self.configuration, fence.tip, proofs);
        var leader_present = false;
        for (proofs) |proof| {
            if (std.meta.eql(proof.voter, self.access.client)) return error.AliasedVoter;
            if (std.meta.eql(proof.voter, tip.leader)) leader_present = true;
        }
        if (!leader_present) return error.MissingLeader;
        check.kind = .learn;
        check.term = tip.term;
        check.leader = if (prior.term == tip.term) prior.leader else null;
        check.entry = fence.entry.entry;
        try self.allowed(check);
        if (!fence.valid()) return error.UnconfirmedPrefix;
        const head = try self.current();
        if (!std.meta.eql(head, prior)) {
            // An exact completed operation can be confirmed after a lost
            // reply. The ordinary CAS path verifies the immutable event.
            if (head.revision <= prior.revision or !std.meta.eql(try self.historyAt(entry.index), @as(?Entry, entry)))
                return error.CompareFailed;
        } else if (entry.kind == .decision) {
            const data = application orelse return error.InvalidDonors;
            const remote = data.inputs.remote orelse return error.InvalidDonors;
            if (!std.meta.eql(remote.identity, self.identity) or !std.meta.eql(remote.target, entry.slot))
                return error.WrongBinding;
            var transfer = LearningTransfer{ .target = self, .check = check, .fence = &fence, .source = data.inputs };
            if (!transfer.approved()) return error.AccessDenied;
            var inputs = data.inputs;
            inputs.allow = LearningTransfer.allow;
            inputs.context = &transfer;
            try tx.prepareLearnedReplica(self.store.a, self.store.io, data.parent, data.leaf, data.config, inputs);
            if (!std.meta.eql(try self.current(), prior)) return error.CompareFailed;
        } else if (application != null) return error.InvalidDonors;
        return self.publish(prior, .learn, tip.term, check.leader, entry, &fence);
    }

    fn save(self: Replica, prior: Head, kind: Kind, term: u64, leader: ?t.Id, last: ?Entry) !Head {
        return self.publish(prior, kind, term, leader, last, null);
    }

    fn publish(self: Replica, prior: Head, kind: Kind, term: u64, leader: ?t.Id, last: ?Entry, fence: ?*const Inclusion) !Head {
        if ((kind == .learn) != (fence != null)) return error.UnconfirmedPrefix;
        var check = try self.inspection();
        if (prior.revision > (try self.store.frontier(self.access, key)).sequence) return error.CompareFailed;
        const existing = try self.load(check, prior.revision, false, false);
        if (!std.meta.eql(prior, existing)) return error.CompareFailed;
        const revision = try std.math.add(u64, prior.revision, 1);
        check.kind = kind;
        check.term = term;
        check.leader = leader;
        check.entry = if (last) |entry| try entry.address() else null;
        try self.allowed(check);
        const event = Record{
            .kind = kind,
            .previous = prior.digest,
            .head = .{ .revision = revision, .term = term, .leader = leader, .last = last, .learned = kind == .learn },
        };
        var gate = Gate{ .policy = self.policy, .base = self.access.policy, .check = check, .fence = fence };
        var caller = self.access;
        caller.registrar = &permit;
        caller.policy = .{ .context = &gate, .allow = Gate.allow, .allow_stage = Gate.stage, .check_stage = Gate.checkStage };
        var target = try Prepared.init(event, check.binding);
        const q = target.request(caller);
        gate.pending = .{ .commit = q };
        if (self.recycle_replies) {
            const window = try self.store.clientWindow(self.access);
            if (revision <= window.floor) {
                // A retired transaction cannot be resolved again through the
                // generic store. Confirm only the exact immutable voter event.
                if (!Gate.allow(&gate, caller.client, .{ .commit = q })) return error.AccessDenied;
                const durable = try self.load(check, revision, false, false);
                if (!std.meta.eql(durable.digest, @as(?t.Hash, q.reply))) return error.OperationConflict;
                if (!Gate.publication(&gate)) return error.AccessDenied;
                return durable;
            }
            if (prior.revision == window.last and window.last - window.floor == self.store.config.max_replies)
                try self.recycle(caller, &gate, window);
        }
        const receipt = try self.store.commitWithReplyChecked(caller, q, &target.bytes, .{ .context = &gate, .valid = Gate.publication });
        defer receipt.deinit(self.store.a);
        // A replay confirms this exact historical state, never freshness.
        if (!Gate.publication(&gate)) return error.OutcomeUnknown;
        var result = event.head;
        result.digest = q.reply;
        return result;
    }

    fn recycle(self: Replica, caller: tx.Access, gate: *Gate, window: r.Client) !void {
        const through = @min(window.last, window.floor +| 64);
        var index = window.floor;
        while (index < through) {
            index += 1;
            const raw = try self.store.factPayload(self.access, key, index, size);
            defer self.store.a.free(raw);
            const event = try Record.decode(raw, gate.check.binding);
            if (event.head.revision != index) return error.Corrupt;
            var target = try Prepared.init(event, gate.check.binding);
            const q = target.request(caller);
            const encoded = try tx.wire.encode(self.store.a, .{ .commit = q });
            defer self.store.a.free(encoded);
            const digest = tx.wire.digest(encoded);
            const result = try self.store.resolve(caller, .{
                .scope = caller.scope,
                .client = caller.client,
                .serial = index,
                .digest = digest,
            }) orelse return error.Corrupt;
            defer result.deinit(self.store.a);
            try @import("transaction_outcome.zig").verify(result.bytes, q, digest, result.generation);
        }
        const retirement = t.Retire{
            .scope = caller.scope,
            .client = caller.client,
            .expected_floor = window.floor,
            .through = through,
        };
        const original = gate.pending;
        defer gate.pending = original;
        gate.pending = .{ .retire = retirement };
        _ = try self.store.retireChecked(caller, retirement, .{ .context = gate, .valid = Gate.publication });
    }
};

/// Own the canonical request storage for both first publication and the
/// independent replay check performed before releasing a receipt.
const Prepared = struct {
    bytes: [size]u8,
    expected: [1]t.Expected,
    writes: [1]t.Write,
    facts: [2]t.Fact = undefined,
    count: usize,

    fn init(event: Record, binding: t.Digest) !Prepared {
        const bytes = try event.encode(binding);
        const address = arena.blake3Multihash(&bytes);
        const revision = event.head.revision;
        var result = Prepared{
            .bytes = bytes,
            .expected = .{.{ .key = key, .generation = revision - 1, .address = event.previous }},
            .writes = .{.{ .key = key, .address = address }},
            .count = if (event.kind.indexed()) 2 else 1,
        };
        result.facts[0] = .{ .stream = key, .sequence = revision, .kind = @intFromEnum(event.kind), .schema = 1, .payload = address };
        if (event.kind.indexed()) result.facts[1] = .{ .stream = accepted, .sequence = event.head.last.?.index, .kind = @intFromEnum(event.kind), .schema = 1, .payload = address };
        return result;
    }

    fn request(self: *const Prepared, caller: tx.Access) t.Commit {
        return .{
            .scope = caller.scope,
            .epoch = caller.epoch,
            .client = caller.client,
            .serial = self.facts[0].sequence,
            .expected = &self.expected,
            .writes = &self.writes,
            .facts = self.facts[0..self.count],
            .reply = self.facts[0].payload,
        };
    }
};
