//! RU-17 read-only projection of an independently qualified committed log.
//! The journal can never generate a ballot, elect a leader or commit data
//! locally. It has no production log implementation or timeout takeover path.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const r = @import("transaction_records.zig");
const arena = @import("arena.zig");
const slots = @import("transaction_slots.zig");
const m = @import("register_majority.zig");
const writer_recovery = @import("writer_recovery.zig");
const Reader = @import("store_payload.zig").Reader;
const Identity = tx.writer.Identity;

const prefix = "\x00rural/register-log/1/";
const key = prefix ++ "head";
const magic = "RURLOG01";
const size = magic.len + 16 + 32 + 32 + 8 + 16 + 8 + 34 + 48 + 8 + 8 + 34 + 34 + 1;
var token: u8 = 0;

pub fn authorized(q: t.Commit, permit: ?*const anyopaque) bool {
    if (permit == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

fn le(n: u64) [8]u8 {
    var out: [8]u8 = undefined;
    r.number(&out, n);
    return out;
}

pub const Kind = enum(u8) { barrier = 1, decision = 2, joint = 3, finish = 4 };

pub const Entry = struct {
    pub const encoded_size = size;
    cluster: t.Id,
    configuration: t.Digest,
    next: ?t.Digest = null,
    term: u64,
    leader: t.Id,
    index: u64,
    previous: ?t.Hash = null,
    slot: slots.Slot,
    kind: Kind,

    pub fn encode(self: Entry) ![size]u8 {
        if (self.term == 0 or self.index == 0 or (self.index == 1) != (self.previous == null) or self.slot.epoch == 0 or
            (self.slot.generation == 0) != (self.slot.previous == null) or std.mem.allEqual(u8, &self.cluster, 0) or
            std.mem.allEqual(u8, &self.leader, 0) or std.mem.allEqual(u8, &self.configuration, 0) or
            (self.next != null) != (self.kind == .joint or self.kind == .finish)) return error.Malformed;
        if (self.next) |digest| if (std.mem.allEqual(u8, &digest, 0) or std.meta.eql(digest, self.configuration)) return error.Malformed;
        if (self.previous) |h| _ = try r.valid(h);
        _ = try r.valid(self.slot.descriptor);
        if (self.slot.previous) |h| {
            _ = try r.valid(h);
            if (std.meta.eql(h, self.slot.descriptor)) return error.Malformed;
        }
        const scope = self.slot.scope;
        const zero: t.Hash = @splat(0);
        const none: t.Digest = @splat(0);
        return magic.* ++ self.cluster ++ self.configuration ++ (self.next orelse none) ++ le(self.term) ++
            self.leader ++ le(self.index) ++ (self.previous orelse zero) ++ scope.store_id ++ scope.tenant_id ++ scope.domain_id ++
            le(self.slot.epoch) ++ le(self.slot.generation) ++ self.slot.descriptor ++ (self.slot.previous orelse zero) ++ [_]u8{@intFromEnum(self.kind)};
    }

    pub fn decode(bytes: []const u8) !Entry {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..magic.len], magic)) return error.Corrupt;
        var reader = Reader.init(bytes[magic.len..]);
        const cluster = (try reader.id()).*;
        const config = (try reader.take(32))[0..32].*;
        const next = (try reader.take(32))[0..32].*;
        const result = Entry{
            .cluster = cluster,
            .configuration = config,
            .next = if (std.mem.allEqual(u8, &next, 0)) null else next,
            .term = try reader.int(u64),
            .leader = (try reader.id()).*,
            .index = try reader.int(u64),
            .previous = try r.optional(try reader.take(34)),
            .slot = .{ .scope = .{ .store_id = (try reader.id()).*, .tenant_id = (try reader.id()).*, .domain_id = (try reader.id()).* }, .epoch = try reader.int(u64), .generation = try reader.int(u64), .descriptor = (try reader.hash()).*, .previous = try r.optional(try reader.take(34)) },
            .kind = std.enums.fromInt(Kind, try reader.int(u8)) orelse return error.Corrupt,
        };
        try reader.finish();
        _ = result.encode() catch return error.Corrupt;
        return result;
    }

    pub fn address(self: Entry) !t.Hash {
        return arena.blake3Multihash(&try self.encode());
    }

    pub fn claim(self: Entry) !m.Claim {
        const hash = try self.address();
        return .{ .configuration = if (self.kind == .joint) self.next.? else self.configuration, .term = self.term, .leader = self.leader, .index = self.index, .entry_term = self.term, .entry = hash };
    }
};

/// The same predecessor, term and data constraints apply to a voter
/// accepting an entry and a follower projecting one after commitment.
pub const Chain = struct {
    identity: Identity,
    cluster: t.Id,
    initial: t.Digest,

    pub fn binding(self: Chain, e: Entry) !void {
        if (!std.meta.eql(e.cluster, self.cluster) or !self.identity.scope.eql(e.slot.scope) or
            self.identity.epoch != e.slot.epoch or
            (e.slot.generation == 0) != std.meta.eql(e.slot.descriptor, self.identity.genesis)) return error.WrongIdentity;
    }

    pub fn successor(self: Chain, before: ?Entry, e: Entry, config: m.Configuration, after: ?m.Configuration) !void {
        _ = try e.encode();
        try self.binding(e);
        if (!std.meta.eql(try config.digest(), e.configuration)) return error.InvalidConfiguration;
        if (!config.contains(e.leader)) return error.UnknownLeader;
        const old = before orelse {
            if (e.index != 1 or e.kind != .barrier or e.slot.generation != 0 or e.previous != null or
                config.joint != null or after != null or !std.meta.eql(self.initial, e.configuration)) return error.WrongGenesis;
            return;
        };
        try self.binding(old);
        if (e.index != try std.math.add(u64, old.index, 1) or !std.meta.eql(e.previous, @as(?t.Hash, try old.address()))) return error.WrongPredecessor;
        if (!std.meta.eql(old.next orelse old.configuration, e.configuration)) return error.InvalidConfiguration;
        if (e.kind == .barrier) {
            if (e.term <= old.term) return error.StaleTerm;
        } else if (e.term != old.term or !std.meta.eql(e.leader, old.leader)) return error.NoBarrier;
        if (e.kind == .decision) {
            if (e.slot.generation != try std.math.add(u64, old.slot.generation, 1) or
                !std.meta.eql(e.slot.previous, @as(?t.Hash, old.slot.descriptor))) return error.WrongDataCut;
        } else if (!std.meta.eql(e.slot, old.slot)) return error.WrongDataCut;
        if (e.kind == .joint or e.kind == .finish) {
            const next = after orelse return error.InvalidConfiguration;
            if ((e.kind == .joint) != (config.joint == null)) return error.InvalidConfiguration;
            try config.successor(next);
            if (!std.meta.eql(@as(?t.Digest, try next.digest()), e.next)) return error.InvalidConfiguration;
        } else if (after != null) return error.InvalidConfiguration;
    }

    /// Check the structural relationship before asking the independent
    /// provider to authenticate the intervening log and elections.
    pub fn checkLater(self: Chain, endpoint: CertifiedEntry, live: Entry) !m.Claim {
        const last = endpoint.entry;
        try self.binding(live);
        const claim = try live.claim();
        if (live.index <= last.index or live.term < last.term or live.slot.generation < last.slot.generation)
            return error.InvalidFence;
        const distance = live.index - last.index;
        const writes = live.slot.generation - last.slot.generation;
        if (writes > distance or (writes == 0 and !std.meta.eql(last.slot, live.slot)) or
            (writes == 1 and !std.meta.eql(live.slot.previous, @as(?t.Hash, last.slot.descriptor))))
            return error.InvalidFence;
        const after = endpoint.after orelse endpoint.configuration;
        if (live.term == last.term and (!std.meta.eql(last.leader, live.leader) or !after.contains(last.leader) or live.kind == .barrier))
            return error.InvalidFence;
        if (distance == 1) {
            if (!std.meta.eql(live.previous, @as(?t.Hash, try last.address())) or
                !std.meta.eql(live.configuration, last.next orelse last.configuration) or
                !after.contains(live.leader) or (live.kind == .barrier) != (live.term > last.term) or
                (live.kind == .decision) != (writes == 1)) return error.InvalidFence;
        }
        return claim;
    }
};

/// Mandatory independently authenticated provider projections. Check the
/// complete entry, election, prefix and each durable vote in certified.
/// current must confirm the exact external read fence, membership and all
/// policy floors. Hold immutable provider snapshots for each bounded call.
pub const Policy = struct {
    context: *anyopaque,
    certified: *const fn (*anyopaque, m.Claim, []const m.Vote) bool,
    current: *const fn (*anyopaque, t.Hash) bool,
    /// Authenticate a strict committed ancestor of the live cut, including
    /// intervening elections and membership. Required for historical pages.
    includes: ?*const fn (*anyopaque, m.Claim, m.Claim) bool = null,
};

/// One step in a continuous history. A transition and the final entry
/// each need their own exact certificate. An intervening ordinary entry
/// is covered by the next certified position, never a fabricated vote.
pub const CertifiedEntry = struct {
    entry: Entry,
    configuration: m.Configuration,
    after: ?m.Configuration = null,
    proofs: []const m.Vote = &.{},
};

const Evidence = struct {
    claim: m.Claim,
    proofs: []const m.Vote,
};

/// Repeat the pure inspection and exact request permissions after staging
/// or capacity admission. A meter may withdraw authority, but its debit
/// must never be repeated. Check the independent fence last.
pub const Admission = struct {
    base: ?tx.Policy,
    client: t.Id,
    request: t.Request,
    fence: ?tx.Store.PublicationCheck,

    pub fn check(self: *const Admission) tx.Store.PublicationCheck {
        return .{ .context = self, .valid = valid };
    }

    fn valid(ctx: *const anyopaque) bool {
        const self: *const Admission = @ptrCast(@alignCast(ctx));
        if (self.base) |policy| {
            const inspect = policy.allow_inspect orelse return false;
            if (!inspect(policy.context, self.client) or !policy.allow(policy.context, self.client, self.request))
                return false;
        }
        if (self.fence) |guard| return guard.valid(guard.context);
        return true;
    }
};

const Gate = struct {
    base: ?tx.Policy,
    policy: Policy,
    claim: m.Claim,
    proofs: []const m.Vote,
    historical: []const Evidence = &.{},
    require_current: bool = false,
    later: ?m.Claim = null,
    ancestor: ?m.Claim = null,

    fn approved(self: *const Gate) bool {
        for (self.historical) |cut| {
            if (!self.policy.certified(self.policy.context, cut.claim, cut.proofs)) return false;
        }
        if (!self.policy.certified(self.policy.context, self.claim, self.proofs)) return false;
        if (self.ancestor) |earlier| {
            const includes = self.policy.includes orelse return false;
            if (!includes(self.policy.context, earlier, self.claim)) return false;
        }
        if (self.later) |live| {
            const includes = self.policy.includes orelse return false;
            return includes(self.policy.context, self.claim, live) and self.policy.current(self.policy.context, live.entry);
        }
        return !self.require_current or self.policy.current(self.policy.context, self.claim.entry);
    }
    fn beforePublish(ctx: *const anyopaque) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        return self.approved();
    }
    fn allow(ctx: *anyopaque, id: t.Id, q: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (self.base) |p| if (!p.allow(p.context, id, q)) return false;
        return self.approved();
    }
    fn stage(ctx: *anyopaque, id: t.Id, n: usize) bool {
        return authorizeStage(ctx, id, n, false);
    }
    fn checkStage(ctx: *anyopaque, id: t.Id, n: usize) bool {
        return authorizeStage(ctx, id, n, true);
    }
    fn authorizeStage(ctx: *anyopaque, id: t.Id, n: usize, guarded: bool) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (!self.approved()) return false;
        const p = self.base orelse return true;
        // Guarded capacity checks are pure. The provider owns any debit.
        const authorize = (if (guarded) p.check_stage else p.allow_stage) orelse return false;
        // A local quota decision may observe a concurrent authority change.
        // Reconfirm the provider fence after that callback as well.
        return authorize(p.context, id, n) and self.approved();
    }
};

const Active = struct { life: t.Id, entry: t.Hash };

/// A durable cut retained independently of the projection's snapshots.
/// An empty enrollment has index zero and no entry address.
pub const Floor = struct {
    control: Identity,
    client: t.Id,
    cluster: t.Id,
    identity: Identity,
    initial: t.Digest,
    generation: u64,
    index: u64,
    address: ?t.Hash,

    pub fn validate(self: Floor) !void {
        if (self.control.epoch == 0 or self.control.max_replies == 0 or
            self.identity.epoch == 0 or self.identity.max_replies == 0 or
            std.meta.eql(self.control.scope.store_id, self.identity.scope.store_id) or
            std.mem.allEqual(u8, &self.client, 0) or std.mem.allEqual(u8, &self.cluster, 0) or
            std.mem.allEqual(u8, &self.initial, 0) or
            (self.index == 0) != (self.address == null) or self.index > self.generation) return error.Malformed;
        _ = r.valid(self.control.genesis) catch return error.Malformed;
        _ = r.valid(self.identity.genesis) catch return error.Malformed;
        if (self.address) |address| _ = r.valid(address) catch return error.Malformed;
    }
};

pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,
    cluster: t.Id,
    identity: Identity,
    initial: t.Digest,
    policy: Policy,
    /// Opt in only on a private range-only client whose durable log facts
    /// acknowledge its own control receipts. Never share this client with
    /// single-entry install or an application that needs individual replies.
    recycle_replies: bool = false,
    mutex: std.Io.Mutex = .init,
    active: ?Active = null,

    fn validate(self: *const Journal) !void {
        if (!self.access.read or !self.access.write or !self.access.maintain or self.store.config.writer != null or
            std.meta.eql(self.access.scope.store_id, self.identity.scope.store_id) or std.mem.allEqual(u8, &self.cluster, 0) or
            std.mem.allEqual(u8, &self.initial, 0)) return error.AccessDenied;
        _ = try r.valid(self.identity.genesis);
    }

    fn chain(self: *const Journal) Chain {
        return .{ .identity = self.identity, .cluster = self.cluster, .initial = self.initial };
    }

    fn binding(self: *const Journal, entry: Entry) !void {
        return self.chain().binding(entry);
    }

    fn factEntry(self: *Journal, index: u64) !Entry {
        const bytes = try self.store.factPayload(self.access, key, index, size);
        defer self.store.a.free(bytes);
        return Entry.decode(bytes);
    }

    fn checkOrigin(self: *Journal) !void {
        const first = try self.factEntry(1);
        try self.binding(first);
        if (first.index != 1 or first.kind != .barrier or first.slot.generation != 0 or
            !std.meta.eql(first.configuration, self.initial)) return error.WrongGenesis;
    }

    /// The durable projected position. This is never sufficient to serve a
    /// read without confirming the live certified position independently.
    pub fn current(self: *Journal) !?Entry {
        try self.validate();
        const n = (try self.store.frontier(self.access, key)).sequence;
        if (n == 0) return null;
        try self.checkOrigin();
        const fact = try self.store.fact(self.access, key, n) orelse return error.Corrupt;
        const raw = try self.store.boundPayload(self.access, key, n, fact.payload, size);
        defer self.store.a.free(raw);
        const result = try Entry.decode(raw);
        if (result.index != n) return error.Corrupt;
        try self.binding(result);
        return result;
    }

    /// Sample the private projection for independent retention. Journal
    /// publication and reply retirement share this serialization boundary.
    pub fn floor(self: *Journal) !Floor {
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        return self.floorLocked(null);
    }

    /// Check independently retained enrollment and a durable historical cut
    /// before admitting recovery. Live read authority is checked separately.
    pub fn requireFloor(self: *Journal, minimum: Floor) !void {
        try minimum.validate();
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        _ = try self.floorLocked(minimum);
    }

    fn floorLocked(self: *Journal, minimum: ?Floor) !Floor {
        try self.validate();
        const control = writer_recovery.identity(&self.store.directory, self.store.config);
        const client = self.access.client;
        if (minimum) |trusted| {
            if (!std.meta.eql(control, trusted.control) or !std.meta.eql(client, trusted.client) or
                !std.meta.eql(self.cluster, trusted.cluster) or !std.meta.eql(self.identity, trusted.identity) or
                !std.meta.eql(self.initial, trusted.initial)) return error.WrongIdentity;
        }
        const description = try self.store.describe(self.access, .{ .scope = self.access.scope });
        if (minimum) |trusted| if (description.generation < trusted.generation) return error.StaleGeneration;
        const head = self.current() catch |err| switch (err) {
            // The frontier already names the position and its exact key.
            error.NotFound, error.CreditTooSmall, error.CompareFailed => return error.Corrupt,
            else => return err,
        };
        const index = if (head) |entry| entry.index else 0;
        if (index > description.generation) return error.Corrupt;
        if ((try self.store.clientWindow(self.access)).last != index) return error.WrongPredecessor;
        if (minimum) |trusted| {
            if (index < trusted.index) return error.WrongPredecessor;
            if (trusted.address) |expected| {
                const entry = self.factEntry(trusted.index) catch |err| switch (err) {
                    error.NotFound, error.CreditTooSmall => return error.Corrupt,
                    else => return err,
                };
                if (entry.index != trusted.index) return error.Corrupt;
                try self.binding(entry);
                if (!std.meta.eql(try entry.address(), expected)) return error.WrongPredecessor;
            }
        }
        const durable = Floor{
            .control = control,
            .client = client,
            .cluster = self.cluster,
            .identity = self.identity,
            .initial = self.initial,
            .generation = description.generation,
            .index = index,
            .address = if (head) |entry| try entry.address() else null,
        };
        try durable.validate();
        return durable;
    }

    fn successor(self: *Journal, before: ?Entry, e: Entry, config: m.Configuration, after: ?m.Configuration) !void {
        try self.validate();
        return self.chain().successor(before, e, config, after);
    }

    /// One external commitment, one retained operation identity. Reassembly
    /// of an old prefix is allowed only with its original qualified evidence.
    pub fn install(self: *Journal, before: ?Entry, e: Entry, config: m.Configuration, after: ?m.Configuration, proofs: []const m.Vote) !tx.Result {
        if (self.recycle_replies) return error.ProjectionOnly;
        if (proofs.len > m.max_voters) return error.LimitExceeded;
        var copied: [m.max_voters]m.Vote = undefined;
        const votes = copied[0..proofs.len];
        @memcpy(votes, proofs);
        try self.successor(before, e, config, after);
        const expected = try e.claim();
        try m.certify(if (e.kind == .joint) after.? else config, expected, votes);
        var gate = Gate{ .base = self.access.policy, .policy = self.policy, .claim = expected, .proofs = votes };
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        if (before != null) try self.checkOrigin();
        return self.appendLocked(e, &gate);
    }

    /// The external certificate may name a later entry. The local receipt,
    /// CAS and historical fact must always name this exact entry instead.
    fn appendLocked(self: *Journal, e: Entry, gate: *Gate) !tx.Result {
        return self.controlReceipt(e, gate, false);
    }

    fn controlReceipt(self: *Journal, e: Entry, gate: *Gate, comptime inspect_only: bool) !tx.Result {
        const bytes = try e.encode();
        const address = arena.blake3Multihash(&bytes);
        var caller = self.access;
        caller.registrar = &token;
        caller.policy = .{ .context = gate, .allow = Gate.allow, .allow_stage = Gate.stage, .check_stage = Gate.checkStage };
        const q = t.Commit{
            .scope = caller.scope,
            .epoch = caller.epoch,
            .client = caller.client,
            .serial = e.index,
            .expected = &.{.{ .key = key, .generation = e.index - 1, .address = e.previous }},
            .writes = &.{.{ .key = key, .address = address }},
            .facts = &.{.{ .stream = key, .sequence = e.index, .kind = @intFromEnum(e.kind), .schema = 1, .payload = address }},
            .reply = address,
        };
        if (inspect_only) {
            const raw = try tx.wire.encode(self.store.a, .{ .commit = q });
            defer self.store.a.free(raw);
            const digest = tx.wire.digest(raw);
            const saved = try self.store.resolve(caller, .{
                .scope = caller.scope,
                .client = caller.client,
                .serial = e.index,
                .digest = digest,
            }) orelse return error.WrongPredecessor;
            errdefer saved.deinit(self.store.a);
            try @import("transaction_outcome.zig").verify(saved.bytes, q, digest, saved.generation);
            return saved;
        }
        const admission = Admission{ .base = self.access.policy, .client = caller.client, .request = .{ .commit = q }, .fence = .{ .context = gate, .valid = Gate.beforePublish } };
        return self.store.commitWithReplyChecked(caller, q, &bytes, admission.check());
    }

    pub const max_prefix = 64;

    /// Catch up a fixed roster to an independently certified, current tip.
    /// The qualified provider must authenticate that tip's election and full
    /// prefix under a stable snapshot. No votes are inferred for earlier terms.
    /// Validate the complete range before the first write. Each installation
    /// is durable independently. After a lost result, reopen the control store
    /// and resubmit the same range. Only the missing suffix is installed.
    pub fn applyPrefix(self: *Journal, before: ?Entry, entries: []const Entry, config: m.Configuration, proofs: []const m.Vote) !usize {
        return self.applyFixed(before, entries, config, null, proofs);
    }

    /// Install a fixed-roster page covered by a later live certificate.
    /// An independent authenticated inclusion check must bind the endpoint
    /// to that exact tip. No earlier ballots are inferred or consumed.
    pub fn applyIncluded(self: *Journal, before: ?Entry, entries: []const Entry, config: m.Configuration, live: Entry, proofs: []const m.Vote) !usize {
        return self.applyFixed(before, entries, config, live, proofs);
    }

    fn applyFixed(self: *Journal, before: ?Entry, entries: []const Entry, config: m.Configuration, live: ?Entry, proofs: []const m.Vote) !usize {
        if (entries.len == 0 or entries.len > max_prefix or proofs.len > m.max_voters) return error.LimitExceeded;
        if (config.joint != null) return error.InvalidConfiguration;
        // Never consult caller-owned entry or ballot storage after invoking a
        // provider. Its callbacks run under the journal's serialization lock.
        var range: [max_prefix]Entry = undefined;
        var votes: [m.max_voters]m.Vote = undefined;
        const batch = range[0..entries.len];
        const evidence = votes[0..proofs.len];
        @memcpy(batch, entries);
        @memcpy(evidence, proofs);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        var previous = before;
        for (batch) |entry| {
            if (entry.kind != .barrier and entry.kind != .decision) return error.InvalidConfiguration;
            try self.successor(previous, entry, config, null);
            previous = entry;
        }
        const tip = batch[batch.len - 1];
        const claim = if (live) |later| blk: {
            if (later.kind != .barrier and later.kind != .decision) return error.InvalidConfiguration;
            break :blk try self.chain().checkLater(.{ .entry = tip, .configuration = config }, later);
        } else try tip.claim();
        try m.certify(config, claim, evidence);
        var gate = Gate{ .base = self.access.policy, .policy = self.policy, .claim = claim, .proofs = evidence, .require_current = true };
        if (live != null) gate.ancestor = try tip.claim();
        return self.applyChecked(before, batch, &gate);
    }

    /// Catch up through one or more two-phase voter changes. The provider
    /// holds a stable history and authenticates each transition separately
    /// from the final live read fence. All structural and quorum checks run
    /// before the first policy callback or local publication.
    pub fn applyReconfigured(self: *Journal, before: ?Entry, items: []const CertifiedEntry) !usize {
        return self.applyRange(before, items, null);
    }

    /// Install a bounded historical page under a later, live fence. The
    /// endpoint needs its own certificate and an independent inclusion
    /// proof. No read is authorized by finishing this page. End catch-up
    /// with applyReconfigured or applyPrefix at the actual live position.
    pub fn applyPage(self: *Journal, before: ?Entry, items: []const CertifiedEntry, live: Entry) !usize {
        return self.applyRange(before, items, live);
    }

    fn applyRange(self: *Journal, before: ?Entry, items: []const CertifiedEntry, later: ?Entry) !usize {
        if (items.len == 0 or items.len > max_prefix) return error.LimitExceeded;
        var total: usize = 0;
        for (items) |item| {
            if (item.proofs.len > m.max_voters) return error.LimitExceeded;
            total += item.proofs.len;
        }
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        // Roster slices are consumed only while checking the chain. Retain
        // the resulting claims, ballots and entries, never caller slices,
        // across provider callbacks, fault hooks and transaction staging.
        const a = self.store.a;
        const ballots = try a.alloc(m.Vote, total);
        defer a.free(ballots);
        var positions: [max_prefix]Entry = undefined;
        var certified: [max_prefix]Evidence = undefined;
        var count: usize = 0;
        var cursor: usize = 0;
        var previous = before;
        for (items, 0..) |item, i| {
            const entry = item.entry;
            try self.successor(previous, entry, item.configuration, item.after);
            positions[i] = entry;
            previous = entry;
            const final = i + 1 == items.len;
            if (!final and entry.kind != .joint and entry.kind != .finish) {
                if (item.proofs.len != 0) return error.UnexpectedProof;
                continue;
            }
            const claim = try entry.claim();
            const votes = ballots[cursor..][0..item.proofs.len];
            @memcpy(votes, item.proofs);
            cursor += votes.len;
            // Both the entry into joint membership and its completion
            // require majorities from each roster in the joint set.
            const quorum = if (entry.kind == .joint) item.after.? else item.configuration;
            try m.certify(quorum, claim, votes);
            // A departing leader can certify its own retirement, but cannot
            // supply a live read fence for a roster that no longer elects it.
            if (final and later == null and entry.kind == .finish and !item.after.?.contains(entry.leader))
                return error.NoBarrier;
            certified[count] = .{ .claim = claim, .proofs = votes };
            count += 1;
        }
        std.debug.assert(count != 0 and cursor == ballots.len);
        const tip = certified[count - 1];
        var gate = Gate{
            .base = self.access.policy,
            .policy = self.policy,
            .claim = tip.claim,
            .proofs = tip.proofs,
            .historical = certified[0 .. count - 1],
            .require_current = true,
            .later = if (later) |live| try self.chain().checkLater(items[items.len - 1], live) else null,
        };
        return self.applyChecked(before, positions[0..items.len], &gate);
    }

    // Verify every serial against the immutable projection fact before
    // retiring its receipt. A changed client with the same last serial
    // must not be able to discard another workload's replies.
    fn recycle(self: *Journal, receipt_floor: u64, previous: u64, gate: *Gate) !u64 {
        const through = @min(previous, receipt_floor +| max_prefix);
        var index = receipt_floor;
        while (index < through) {
            index += 1;
            const entry = try self.factEntry(index);
            if (entry.index != index) return error.Corrupt;
            try self.binding(entry);
            const saved = try self.controlReceipt(entry, gate, true);
            saved.deinit(self.store.a);
        }
        var caller = self.access;
        caller.policy = .{ .context = gate, .allow = Gate.allow };
        const retire = t.Retire{
            .scope = caller.scope,
            .client = caller.client,
            .expected_floor = receipt_floor,
            .through = through,
        };
        const admission = Admission{ .base = self.access.policy, .client = caller.client, .request = .{ .retire = retire }, .fence = .{ .context = gate, .valid = Gate.beforePublish } };
        _ = try self.store.retireChecked(caller, retire, admission.check());
        return through;
    }

    /// Requires the journal mutex, a fully checked chain and immutable
    /// evidence for all changes. A stopped batch is an exact durable prefix.
    fn applyChecked(self: *Journal, before: ?Entry, batch: []const Entry, gate: *Gate) !usize {
        const tip = batch[batch.len - 1];
        if (!gate.approved()) return error.UnconfirmedPrefix;
        const current_head = try self.current();
        var skip: usize = 0;
        if (!std.meta.eql(current_head, before)) {
            const head = current_head orelse return error.WrongPredecessor;
            if (head.index < batch[0].index or head.index > tip.index) return error.WrongPredecessor;
            skip = @intCast(head.index - batch[0].index + 1);
            if (!std.meta.eql(head, batch[skip - 1])) return error.WrongPredecessor;
        }
        var receipt_floor: u64 = 0;
        if (self.recycle_replies and skip < batch.len) {
            const window = try self.store.clientWindow(self.access);
            if (window.last != batch[skip].index - 1) return error.WrongPredecessor;
            receipt_floor = window.floor;
        }
        for (batch[skip..]) |entry| {
            if (!gate.approved()) return error.UnconfirmedPrefix;
            const previous = entry.index - 1;
            if (self.recycle_replies and previous - receipt_floor == self.store.config.max_replies)
                receipt_floor = try self.recycle(receipt_floor, previous, gate);
            const result = try self.appendLocked(entry, gate);
            defer result.deinit(self.store.a);
            if (result.replayed) return error.WrongPredecessor;
        }
        // Inspecting the durable head can itself observe revocation. Check
        // all transition certificates and the exact live tip after that read.
        if (!std.meta.eql(try self.current(), @as(?Entry, tip)) or !gate.approved()) return error.UnconfirmedPrefix;
        return batch.len - skip;
    }

    /// Private proposal work can stage immutable bytes against this
    /// exact live entry. The journal always refuses local publication.
    /// The caller must confine this capability to proposal preparation.
    pub fn stagingAuthority(self: *Journal) tx.writer.Authority {
        return .{ .context = self, .current = selected, .acquire = acquire, .check = check, .decide = deny, .release = release };
    }

    pub fn follower(self: *Journal) tx.writer.Authority {
        return .{ .context = self, .current = selected, .acquire = acquire, .check = check, .decide = deny, .release = release, .read_only = true };
    }

    fn from(ctx: *anyopaque, identity: Identity) !*Journal {
        const self: *Journal = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(self.identity, identity)) return error.WrongIdentity;
        return self;
    }

    fn verified(self: *Journal) !Entry {
        const e = try self.current() orelse return error.NoCommittedPrefix;
        if (!self.policy.current(self.policy.context, try e.address())) return error.UnconfirmedPrefix;
        return e;
    }

    fn selected(ctx: *anyopaque, identity: Identity) !slots.Slot {
        const self = try from(ctx, identity);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        return (try self.verified()).slot;
    }

    fn acquire(ctx: *anyopaque, identity: Identity, slot: slots.Slot, life: t.Id) !void {
        const self = try from(ctx, identity);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const e = try self.verified();
        if (!std.meta.eql(e.slot, slot)) return error.WrongDataCut;
        if (self.active != null) return error.ReaderBusy;
        self.active = .{ .life = life, .entry = try e.address() };
    }

    fn check(ctx: *anyopaque, identity: Identity, slot: slots.Slot, life: t.Id) !bool {
        const self = try from(ctx, identity);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const held = self.active orelse return false;
        const e = try self.verified();
        return std.meta.eql(held.life, life) and std.meta.eql(e.slot, slot) and std.meta.eql(held.entry, try e.address());
    }

    fn deny(_: *anyopaque, _: Identity, _: slots.Slot, _: t.Id, _: slots.Slot) !void {
        return error.ReadOnlyReplica;
    }

    fn release(ctx: *anyopaque, identity: Identity, life: t.Id) void {
        const self = from(ctx, identity) catch return;
        self.mutex.lockUncancelable(self.store.io);
        defer self.mutex.unlock(self.store.io);
        if (self.active) |held| if (std.meta.eql(held.life, life)) {
            self.active = null;
        };
    }
};

const testing = std.testing;

fn voter(n: u8) m.Voter {
    return .{ .id = @splat(n), .device = @splat(10 + n), .parent = @splat(20 + n), .tier_zero = true, .enrolled = true };
}

const Synthetic = struct {
    enabled: bool = true,
    fn certified(ctx: *anyopaque, _: m.Claim, _: []const m.Vote) bool {
        const self: *const Synthetic = @ptrCast(@alignCast(ctx));
        return self.enabled;
    }
    fn stale(_: *anyopaque, _: t.Hash) bool {
        return false;
    }
    fn votes(e: Entry, ids: []const u8, buf: []m.Vote) ![]const m.Vote {
        for (ids, 0..) |id, i| buf[i] = .{ .voter = @splat(id), .claim = try e.claim() };
        return buf[0..ids.len];
    }
};

test "transaction majority projection requires both rosters throughout a move and a new leader barrier" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const scoped = t.Scope{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) };
    const access = tx.Access{ .scope = scoped, .epoch = 7, .authority = @splat(24), .client = @splat(25), .read = true, .write = true, .maintain = true };
    const config = tx.Config{ .scope = scoped, .epoch = 7, .authority = access.authority, .max_replies = 16 };
    try tx.create(a, io, tmp.dir, "projection", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "projection", config);
    defer store.close();
    const old = [_]m.Voter{ voter(1), voter(2), voter(3) };
    const replacement = [_]m.Voter{ voter(3), voter(4), voter(5) };
    const first = m.Configuration{ .revision = 1, .current = &old };
    const joint = m.Configuration{ .revision = 2, .current = &old, .joint = &replacement };
    const final = m.Configuration{ .revision = 3, .current = &replacement };
    const genesis = arena.blake3Multihash("certified initial test descriptor");
    const scope = t.Scope{ .store_id = @splat(31), .tenant_id = @splat(32), .domain_id = @splat(33) };
    const base = slots.Slot{ .scope = scope, .epoch = 2, .generation = 0, .descriptor = genesis, .previous = null };
    var host = Synthetic{};
    var projection = Journal{ .store = &store, .access = access, .cluster = @splat(34), .identity = .{ .scope = scope, .epoch = 2, .genesis = genesis, .authority = @splat(35), .max_replies = 64 }, .initial = try first.digest(), .policy = .{ .context = &host, .certified = Synthetic.certified, .current = Synthetic.stale } };
    var buf: [5]m.Vote = undefined;
    const initial = Entry{ .cluster = projection.cluster, .configuration = projection.initial, .term = 1, .leader = voter(1).id, .index = 1, .slot = base, .kind = .barrier };
    const committed = try projection.install(null, initial, first, null, try Synthetic.votes(initial, &.{ 1, 2 }, &buf));
    defer committed.deinit(a);
    const enter = Entry{ .cluster = projection.cluster, .configuration = projection.initial, .next = try joint.digest(), .term = 1, .leader = initial.leader, .index = 2, .previous = try initial.address(), .slot = base, .kind = .joint };
    try testing.expectError(error.NoMajority, projection.install(initial, enter, first, joint, try Synthetic.votes(enter, &.{ 1, 2, 3 }, &buf)));
    try testing.expectError(error.NoMajority, projection.install(initial, enter, first, joint, try Synthetic.votes(enter, &.{ 3, 4, 5 }, &buf)));
    const moved = try projection.install(initial, enter, first, joint, try Synthetic.votes(enter, &.{ 1, 3, 4 }, &buf));
    defer moved.deinit(a);
    const leave = Entry{ .cluster = projection.cluster, .configuration = try joint.digest(), .next = try final.digest(), .term = 1, .leader = initial.leader, .index = 3, .previous = try enter.address(), .slot = base, .kind = .finish };
    try testing.expectError(error.NoMajority, projection.install(enter, leave, joint, final, try Synthetic.votes(leave, &.{ 3, 4, 5 }, &buf)));
    const finished = try projection.install(enter, leave, joint, final, try Synthetic.votes(leave, &.{ 1, 3, 4 }, &buf));
    defer finished.deinit(a);
    var barrier = Entry{ .cluster = projection.cluster, .configuration = try final.digest(), .term = 1, .leader = voter(4).id, .index = 4, .previous = try leave.address(), .slot = base, .kind = .barrier };
    try testing.expectError(error.StaleTerm, projection.install(leave, barrier, final, null, try Synthetic.votes(barrier, &.{ 4, 5 }, &buf)));
    barrier.term = 2;
    var expired = barrier;
    expired.kind = .decision;
    try testing.expectError(error.NoBarrier, projection.install(leave, expired, final, null, try Synthetic.votes(expired, &.{ 4, 5 }, &buf)));
    host.enabled = false;
    try testing.expectError(error.AccessDenied, projection.install(leave, barrier, final, null, try Synthetic.votes(barrier, &.{ 4, 5 }, &buf)));
    host.enabled = true;
    const committed_term = try projection.install(leave, barrier, final, null, try Synthetic.votes(barrier, &.{ 4, 5 }, &buf));
    defer committed_term.deinit(a);
    try testing.expectEqualDeep(barrier, (try projection.current()).?);
    projection.initial = try final.digest();
    try testing.expectError(error.WrongGenesis, projection.current());
    projection.initial = try first.digest();
    const replica = projection.follower();
    try testing.expectError(error.UnconfirmedPrefix, replica.current(replica.context, projection.identity));
    try testing.expectEqual(4, store.directory.slot.generation);
}

const FloorFixture = struct {
    const control_scope: t.Scope = .{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) };
    const access: tx.Access = .{ .scope = control_scope, .epoch = 7, .authority = @splat(24), .client = @splat(25), .read = true, .write = true, .maintain = true };
    const config: tx.Config = .{ .scope = control_scope, .epoch = access.epoch, .authority = access.authority, .max_replies = 16 };
    const voters = [_]m.Voter{ voter(1), voter(2), voter(3) };
    const roster: m.Configuration = .{ .revision = 1, .current = &voters };

    fn journal(store: *tx.Store, host: *Synthetic) !Journal {
        return .{
            .store = store,
            .access = access,
            .cluster = @splat(34),
            .identity = .{
                .scope = .{ .store_id = @splat(31), .tenant_id = @splat(32), .domain_id = @splat(33) },
                .epoch = 2,
                .genesis = arena.blake3Multihash("projection floor fixture data genesis"),
                .authority = @splat(35),
                .max_replies = 64,
            },
            .initial = try roster.digest(),
            .policy = .{ .context = host, .certified = Synthetic.certified, .current = Synthetic.stale },
        };
    }

    fn append(projection: *Journal, before: ?Entry) !Entry {
        const ordinal = if (before) |entry| entry.index + 1 else 1;
        const identity = projection.identity;
        const entry = Entry{
            .cluster = projection.cluster,
            .configuration = projection.initial,
            .term = ordinal,
            .leader = voter(1).id,
            .index = ordinal,
            .previous = if (before) |old| try old.address() else null,
            .slot = .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null },
            .kind = .barrier,
        };
        var buf: [2]m.Vote = undefined;
        const committed = try projection.install(before, entry, roster, null, try Synthetic.votes(entry, &.{ 1, 2 }, &buf));
        defer committed.deinit(testing.allocator);
        return entry;
    }
};

test "transaction majority projection floor refuses a reopened same-index snapshot before reply retirement" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var host = Synthetic{};
    var trusted: Floor = undefined;
    var later: Floor = undefined;
    try tx.create(a, io, tmp.dir, "projection", FloorFixture.config, &.{});
    try tx.create(a, io, tmp.dir, "older", FloorFixture.config, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "older", FloorFixture.config);
        defer store.close();
        var projection = try FloorFixture.journal(&store, &host);
        _ = try FloorFixture.append(&projection, null);
    }
    {
        var store = try tx.open(a, io, tmp.dir, "projection", FloorFixture.config);
        defer store.close();
        var projection = try FloorFixture.journal(&store, &host);
        const enrollment = try projection.floor();
        try testing.expectEqual(@as(u64, 0), enrollment.index);
        try testing.expectEqual(@as(u64, 0), enrollment.generation);
        try testing.expectEqual(@as(?t.Hash, null), enrollment.address);
        try projection.requireFloor(enrollment);
        const entry = try FloorFixture.append(&projection, null);
        try projection.requireFloor(enrollment);
        const before = try projection.floor();
        _ = try store.retire(projection.access, .{ .scope = projection.access.scope, .client = projection.access.client, .expected_floor = 0, .through = entry.index });
        trusted = try projection.floor();
        try testing.expectEqual(before.index, trusted.index);
        try testing.expectEqualDeep(before.address, trusted.address);
        try testing.expectEqual(before.generation + 1, trusted.generation);
    }
    {
        var store = try tx.open(a, io, tmp.dir, "projection", FloorFixture.config);
        defer store.close();
        var projection = try FloorFixture.journal(&store, &host);
        try projection.requireFloor(trusted);
        try testing.expectEqualDeep(trusted, try projection.floor());
        _ = try FloorFixture.append(&projection, try projection.current());
        later = try projection.floor();
    }
    {
        var store = try tx.open(a, io, tmp.dir, "older", FloorFixture.config);
        defer store.close();
        var projection = try FloorFixture.journal(&store, &host);
        const older = try projection.floor();
        try testing.expectEqualDeep(trusted.control, older.control);
        try testing.expectEqual(trusted.index, older.index);
        try testing.expectEqualDeep(trusted.address, older.address);
        try testing.expectError(error.StaleGeneration, projection.requireFloor(trusted));
        const checkpoint = try store.checkpoint(projection.access, .{ .scope = projection.access.scope, .generation = older.generation });
        _ = try store.checkpoint(projection.access, .{ .scope = projection.access.scope, .generation = checkpoint.generation });
        try testing.expectEqual(later.generation, (try projection.floor()).generation);
        try testing.expectError(error.WrongPredecessor, projection.requireFloor(later));
    }
}

test "transaction majority projection floor binds enrollment and checks a historical entry" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var host = Synthetic{};
    try tx.create(a, io, tmp.dir, "projection", FloorFixture.config, &.{});
    const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(41), .unit_id = @splat(42) }, .id = @splat(43), .maximum = 100 };
    try tx.create(a, io, tmp.dir, "replacement", FloorFixture.config, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "projection", FloorFixture.config);
    defer store.close();
    var projection = try FloorFixture.journal(&store, &host);
    const first = try FloorFixture.append(&projection, null);
    const second = try FloorFixture.append(&projection, first);
    const trusted = try projection.floor();
    const tip = try FloorFixture.append(&projection, second);
    try projection.requireFloor(trusted);

    var altered = trusted;
    altered.client = @splat(45);
    try testing.expectError(error.WrongIdentity, projection.requireFloor(altered));
    altered.client = @splat(0);
    try testing.expectError(error.Malformed, projection.requireFloor(altered));
    altered = trusted;
    altered.cluster = @splat(46);
    try testing.expectError(error.WrongIdentity, projection.requireFloor(altered));
    altered = trusted;
    altered.identity.authority = @splat(47);
    try testing.expectError(error.WrongIdentity, projection.requireFloor(altered));
    altered = trusted;
    altered.initial = @splat(48);
    try testing.expectError(error.WrongIdentity, projection.requireFloor(altered));
    altered = trusted;
    altered.address = null;
    try testing.expectError(error.Malformed, projection.requireFloor(altered));
    altered.address = @splat(0);
    try testing.expectError(error.Malformed, projection.requireFloor(altered));
    altered.address = try tip.address();
    try testing.expectError(error.WrongPredecessor, projection.requireFloor(altered));

    var replacement_store = try tx.open(a, io, tmp.dir, "replacement", FloorFixture.config);
    defer replacement_store.close();
    var replacement = try FloorFixture.journal(&replacement_store, &host);
    const same_origin = try FloorFixture.append(&replacement, null);
    _ = try FloorFixture.append(&replacement, same_origin);
    const replaced = try replacement.floor();
    try testing.expectEqual(trusted.generation, replaced.generation);
    try testing.expectEqual(trusted.index, replaced.index);
    try testing.expectEqualDeep(trusted.address, replaced.address);
    try testing.expect(!std.meta.eql(trusted.control.genesis, replaced.control.genesis));
    try testing.expectError(error.WrongIdentity, replacement.requireFloor(trusted));

    const hex = arena.hexName(trusted.address.?);
    const path = hex[4..6].* ++ "/".* ++ hex;
    try store.directory.data.dir.deleteFile(io, &path);
    try testing.expectEqualDeep(tip, (try projection.current()).?);
    try testing.expectError(error.Corrupt, projection.requireFloor(trusted));
}
