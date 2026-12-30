//! Experimental adapters. The local fixed-roster log can elect a
//! leader and replicate a privately staged application decision. The
//! supervisor owns enrollment and retry. There is no network writer.
pub const LocalLog = @import("register_local_log.zig").LocalLog;
pub const replica = @import("../storage/register_replica.zig");
const projection = @import("../storage/register_projection.zig");
pub const Journal = projection.Journal;
pub const Entry = projection.Entry;
pub const CertifiedEntry = projection.CertifiedEntry;
pub const Kind = projection.Kind;
pub const Policy = projection.Policy;
pub const majority = @import("../storage/register_majority.zig");
pub const vote = @import("../storage/register_vote.zig");

const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const t = tx.types;
pub const Floor = projection.Floor;
pub const Keeper = @import("../storage/register_floor.zig").Keeper;

pub const Directory = struct {
    parent: std.Io.Dir,
    leaf: []const u8,
    config: tx.Config,

    fn bound(self: Directory, expected: tx.writer.Identity, minimum: u64) !tx.Config {
        var config = self.config;
        if (config.writer != null or !config.scope.eql(expected.scope) or config.epoch != expected.epoch or
            !std.meta.eql(config.authority, expected.authority) or config.max_replies != expected.max_replies)
            return error.WrongIdentity;
        if (config.expected_genesis) |hash| if (!std.meta.eql(hash, expected.genesis)) return error.WrongIdentity;
        config.expected_genesis = expected.genesis;
        config.minimum_generation = @max(config.minimum_generation, minimum);
        return config;
    }
};

pub const Recovery = struct {
    /// An already enrolled, independently protected store. The host owns
    /// the enrollment, directories, exclusive voter handles and access
    /// policy. These capabilities are never taken from an incoming frame.
    keeper: *Keeper,
    control: Directory,
    access: tx.Access,
    data: Directory,
    peers: []const t.Id,
    tip: Entry,
    inputs: ?tx.CatchUp = null,
    page_size: usize = Journal.max_prefix,
    max_pages: u16 = 1,
};

// The caller's transfer policy cannot accidentally omit the live fence.
// A callback can revoke the lease, so recheck it before accepting a byte.
const Transfer = struct {
    base: tx.CatchUp,
    policy: Policy,
    expected: tx.writer.Identity,
    live: t.Hash,

    fn allow(ctx: *anyopaque, identity: tx.writer.Identity, hash: t.Hash) bool {
        const self: *const Transfer = @ptrCast(@alignCast(ctx));
        return std.meta.eql(self.expected, identity) and self.policy.current(self.policy.context, self.live) and
            self.base.allow(self.base.context, identity, hash) and self.policy.current(self.policy.context, self.live);
    }
};

/// Recover from an exclusive fixed-roster coordinator. Resolve all peer
/// reads outside transaction callbacks. The allocated owner keeps the
/// session, control store, journal and read authority at stable addresses.
/// The provider and its enrollment must outlive the returned handle.
pub fn Follower(comptime Provider: type) type {
    return struct {
        const Self = @This();
        session: Provider.Session,
        control: tx.Store,
        journal: Journal,
        data: tx.Store,
        installed: usize = 0,

        /// A failed attempt can leave a verified durable prefix. Retry
        /// with a fresh pin. CatchUpRequired means this call exhausted its
        /// page allowance before the live tip. No data handle escaped.
        pub fn open(a: std.mem.Allocator, io: std.Io, provider: *Provider, request: Recovery) !*Self {
            return recover(a, io, provider, request, .reader);
        }

        const Mode = enum { reader, staging };

        fn recover(a: std.mem.Allocator, io: std.Io, provider: *Provider, request: Recovery, comptime mode: Mode) !*Self {
            if (request.page_size == 0 or request.page_size > Journal.max_prefix or request.max_pages == 0)
                return error.LimitExceeded;
            const minimum = try request.keeper.read();
            const config = provider.configuration();
            if (!provider.boundTo(minimum.cluster, minimum.identity) or config.joint != null or
                !std.meta.eql(try config.digest(), minimum.initial) or !std.meta.eql(request.access.client, minimum.client))
                return error.WrongIdentity;
            const control_config = try request.control.bound(minimum.control, minimum.generation);
            var data_config = try request.data.bound(minimum.identity, 0);
            if (request.tip.index < minimum.index) return error.StaleFloor;
            if (request.inputs) |inputs| if (inputs.remote) |remote| {
                if (!std.meta.eql(remote.identity, minimum.identity) or !std.meta.eql(remote.target, request.tip.slot))
                    return error.WrongAuthority;
            };

            const self = try a.create(Self);
            errdefer a.destroy(self);
            self.control = try tx.open(a, io, request.control.parent, request.control.leaf, control_config);
            errdefer self.control.close();
            self.session = try provider.pinSession(request.peers, request.tip);
            errdefer self.session.release();
            self.journal = .{
                .store = &self.control,
                .access = request.access,
                .cluster = minimum.cluster,
                .identity = minimum.identity,
                .initial = minimum.initial,
                .policy = self.session.policy(),
                .recycle_replies = true,
            };
            try self.journal.requireFloor(minimum);
            self.installed = 0;
            try self.project(request, config, minimum);

            data_config.writer = switch (mode) {
                .reader => self.journal.follower(),
                .staging => self.journal.stagingAuthority(),
            };
            const dir = request.data;
            const policy = self.journal.policy;
            const live = try request.tip.address();
            self.data = if (request.inputs) |base| recovered: {
                var transfer = Transfer{ .base = base, .policy = policy, .expected = minimum.identity, .live = live };
                var inputs = base;
                inputs.context = &transfer;
                inputs.allow = Transfer.allow;
                break :recovered try tx.openRecovering(a, io, dir.parent, dir.leaf, data_config, inputs);
            } else try tx.open(a, io, dir.parent, dir.leaf, data_config);
            errdefer self.data.close();
            // The grant for the independently retained record may have
            // changed while a donor was streaming. Confirm the exact cut
            // again before handing a read capability to the caller.
            if (!std.meta.eql(try request.keeper.read(), try self.journal.floor())) return error.StaleFloor;
            if (!policy.current(policy.context, live)) return error.UnconfirmedPrefix;
            return self;
        }

        fn project(self: *Self, request: Recovery, config: majority.Configuration, enrolled: Floor) !void {
            var minimum = enrolled;
            const tip = request.tip;
            var before = try self.journal.current();
            var index = if (before) |previous| previous.index else 0;
            if (index > tip.index) return error.StaleFloor;
            // Bind both the external minimum and any locally committed but
            // unacknowledged progress to this exact majority's history.
            if (minimum.address) |trusted| {
                const expected = try self.session.readPinned(minimum.index);
                if (!std.meta.eql(try expected.address(), trusted)) return error.WrongPredecessor;
            }
            if (before) |previous| {
                if (index != minimum.index and !std.meta.eql(try self.session.readPinned(index), previous))
                    return error.WrongPredecessor;
            }
            if (index == tip.index) {
                if (!std.meta.eql(before, @as(?Entry, tip))) return error.UnconfirmedPrefix;
                _ = try request.keeper.advance(&self.journal, minimum, tip);
                return;
            }

            var pages: u16 = 0;
            while (index < tip.index) {
                if (pages == request.max_pages) return error.CatchUpRequired;
                pages += 1;
                const count: usize = @intCast(@min(tip.index - index, request.page_size));
                var buffer: [Journal.max_prefix]Entry = undefined;
                const page = buffer[0..count];
                for (page, 1..) |*item, offset| {
                    item.* = try self.session.readPinned(index + offset);
                }
                const last = page[count - 1];
                const applied = try self.install(before, page, config, tip);
                if (applied != count) return error.WrongPredecessor;
                self.installed += applied;
                minimum = try request.keeper.advance(&self.journal, minimum, tip);
                before = last;
                index = last.index;
            }
        }

        fn install(self: *Self, before: ?Entry, page: []const Entry, config: majority.Configuration, tip: Entry) !usize {
            const last = page[page.len - 1];
            var proofs: [majority.max_roster]majority.Vote = undefined;
            if (last.index == tip.index)
                return self.journal.applyPrefix(before, page, config, try self.session.evidence(tip, &proofs));
            if (@hasDecl(Provider.Session, "setAncestor")) {
                try self.session.setAncestor(last);
                return self.journal.applyIncluded(before, page, config, tip, try self.session.evidence(tip, &proofs));
            }
            // Providers predating independent inclusion must still prove
            // the actual historical votes. A denied inclusion never falls
            // back to a different source of authority.
            try self.session.setBoundary(last);
            var certified: [Journal.max_prefix]CertifiedEntry = undefined;
            for (page, certified[0..page.len]) |entry, *item|
                item.* = .{ .entry = entry, .configuration = config };
            certified[page.len - 1].proofs = try self.session.evidence(last, &proofs);
            return self.journal.applyPage(before, certified[0..page.len], tip);
        }

        /// Finish all operations before closing. A delayed release cannot
        /// unpin another reader, even if its term and entry are identical.
        pub fn close(self: *Self) void {
            const a = self.control.a;
            self.data.close();
            self.session.release();
            self.control.close();
            a.destroy(self);
        }
    };
}

/// Private, host-owned retry record. Never decode these fields from a peer.
/// A selected replay has no decision to replicate. The host retains the
/// exact request, record, donor permissions and recipient bindings until
/// the outcome is known. A descriptor alone is not a receipt.
pub const PreparedDecision = struct {
    base: Entry,
    decision: ?Entry,
    resolve: t.Resolve,
    home_epoch: u64,

    const Authorization = struct {
        caller: tx.Access,
        request: t.Request,
        guard: tx.Store.PublicationCheck,

        fn valid(context: *const anyopaque) bool {
            const self: *const Authorization = @ptrCast(@alignCast(context));
            if (self.caller.policy) |p| if (!p.allow(p.context, self.caller.client, self.request)) return false;
            return self.guard.valid(self.guard.context);
        }
    };

    /// Each recipient must be enrolled for this exact entry, predecessor,
    /// client and request. Keep the grants live through acceptance. The
    /// caller exclusively owns the plan and all borrowed data for this
    /// call. On uncertainty, retry this entry or resolve under a fresh
    /// committed prefix. A failed transfer can already have cast votes.
    pub fn finish(self: PreparedDecision, a: std.mem.Allocator, io: std.Io, provider: *LocalLog, recipients: []const LocalLog.Recipient, recovery: Recovery, access: tx.Access, q: t.Commit, guard: tx.Store.PublicationCheck) !tx.Result {
        const tip = self.decision orelse self.base;
        if (!std.meta.eql(recovery.tip, tip)) return error.WrongPredecessor;
        const identity = provider.applicationIdentity();
        if (!provider.boundTo(tip.cluster, identity) or !identity.scope.eql(self.resolve.scope) or
            !access.read or !access.scope.eql(identity.scope) or !std.meta.eql(access.client, self.resolve.client) or
            access.epoch != identity.epoch or !std.meta.eql(access.authority, identity.authority)) return error.AccessDenied;
        _ = try recovery.data.bound(identity, 0);
        const raw = try tx.wire.encode(a, .{ .commit = q });
        defer a.free(raw);
        if (!std.meta.eql(tx.wire.digest(raw), self.resolve.digest) or !q.scope.eql(self.resolve.scope) or
            !std.meta.eql(q.client, self.resolve.client) or q.serial != self.resolve.serial) return error.OperationConflict;
        if (self.decision) |decision| {
            if (!access.write or (!access.maintain and tx.intent.requiresMaintenance(q))) return error.AccessDenied;
            if (access.home_epoch != self.home_epoch) return error.StaleEpoch;
            if (decision.kind != .decision or !std.meta.eql(decision.previous, @as(?t.Hash, try self.base.address()))) return error.WrongPredecessor;
            try requireRecipients(recipients, recovery.peers);
            // Do not retain client-owned key, fact or intent slices across
            // transfer callbacks. Check the same canonical bytes at each vote.
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const check = Authorization{ .caller = access, .request = try tx.wire.decode(arena.allocator(), raw), .guard = guard };
            if (!Authorization.valid(&check)) return error.AccessDenied;
            provider.replicateChecked(recipients, decision, .{ .context = &check, .valid = Authorization.valid }) catch return error.OutcomeUnknown;
        } else if (recipients.len != 0) return error.InvalidConfiguration;
        return self.confirm(a, io, provider, recovery, access) catch return error.OutcomeUnknown;
    }

    fn requireRecipients(recipients: []const LocalLog.Recipient, peers: []const t.Id) !void {
        if (recipients.len != peers.len or peers.len > majority.max_roster) return error.InvalidConfiguration;
        for (recipients) |recipient| {
            for (peers) |id| {
                if (std.meta.eql(recipient.voter, id)) break;
            } else return error.WrongBinding;
        }
    }

    fn confirm(self: PreparedDecision, a: std.mem.Allocator, io: std.Io, provider: *LocalLog, recovery: Recovery, access: tx.Access) !tx.Result {
        const reader = try Follower(LocalLog).open(a, io, provider, recovery);
        defer reader.close();
        const receipt = (try reader.data.resolve(access, self.resolve)) orelse return error.MissingReceipt;
        errdefer receipt.deinit(a);
        if (self.decision) |decision| if (receipt.generation != decision.slot.generation) return error.WrongDataCut;
        if (!std.meta.eql(try recovery.keeper.read(), try reader.journal.floor())) return error.StaleFloor;
        const policy = reader.journal.policy;
        if (!policy.current(policy.context, try recovery.tip.address())) return error.UnconfirmedPrefix;
        return receipt;
    }
};

/// Project the pinned base into a private, protected application directory.
/// Only this scope can use its staging handle. Its authority always refuses
/// decide. Close the store and release the pin before opening a staged donor.
pub fn prepareDecision(a: std.mem.Allocator, io: std.Io, provider: *LocalLog, recovery: Recovery, access: tx.Access, q: t.Commit, payload: []const u8, guard: tx.Store.PublicationCheck) !PreparedDecision {
    const base = recovery.tip;
    const owner = try Follower(LocalLog).recover(a, io, provider, recovery, .staging);
    defer owner.close();
    const proposal = try owner.data.prepareProposal(access, base.slot, q, payload, guard);
    var result = PreparedDecision{ .base = base, .decision = null, .resolve = proposal.resolve, .home_epoch = access.home_epoch };
    if (proposal.successor) |slot| {
        var next = base;
        next.kind = .decision;
        next.index = try std.math.add(u64, base.index, 1);
        next.previous = try base.address();
        next.slot = slot;
        next.next = null;
        const journal = &owner.journal;
        const chain = projection.Chain{ .identity = journal.identity, .cluster = journal.cluster, .initial = journal.initial };
        try chain.successor(base, next, provider.configuration(), null);
        result.decision = next;
    }
    const policy = owner.journal.policy;
    if (!policy.current(policy.context, try base.address())) return error.UnconfirmedPrefix;
    return result;
}

/// Repair a detached voter using an independently pinned, fixed majority.
/// The host exclusively owns the target and its inactive application store.
/// A grant for one data cut cannot be reused for a different decision.
pub const Repair = struct {
    target: replica.Replica,
    peers: []const t.Id,
    tip: Entry,
    limit: usize = Journal.max_prefix,
    data: ?Directory = null,
    inputs: []const tx.CatchUp = &.{},

    fn application(self: Repair, entry: Entry) !?replica.Replica.Application {
        if (entry.kind != .decision) return null;
        const dir = self.data orelse return error.InvalidDonors;
        const cfg = try dir.bound(self.target.identity, 0);
        var selected: ?tx.CatchUp = null;
        for (self.inputs) |input| {
            const donor = input.remote orelse return error.InvalidDonors;
            if (!std.meta.eql(donor.identity, self.target.identity)) return error.WrongBinding;
            if (std.meta.eql(donor.target, entry.slot)) {
                if (selected != null) return error.InvalidDonors;
                selected = input;
            }
        }
        return .{ .parent = dir.parent, .leaf = dir.leaf, .config = cfg, .inputs = selected orelse return error.InvalidDonors };
    }
};

/// Each durable step advances one position. On exhaustion or response loss
/// start again with a fresh pin. Never truncate even an uncommitted fork.
pub fn repair(provider: anytype, request: Repair) !usize {
    if (request.limit == 0 or request.limit > Journal.max_prefix or request.inputs.len > Journal.max_prefix)
        return error.LimitExceeded;
    const target = request.target;
    try provider.requireIndependent(target);
    var session = try provider.pinSession(request.peers, request.tip);
    defer session.release();
    const policy = session.policy();
    var votes: [majority.max_roster]majority.Vote = undefined;
    const certificate = replica.Certificate{
        .policy = policy,
        .tip = request.tip,
        .proofs = try session.evidence(request.tip, &votes),
    };
    var head = try target.current();
    if (head.term > request.tip.term) return error.StaleTerm;
    var index: u64 = 0;
    if (head.last) |previous| {
        index = previous.index;
        if (index > request.tip.index or !std.meta.eql(try session.readPinned(index), previous)) return error.WrongPredecessor;
    }
    var installed: usize = 0;
    while (index < request.tip.index) {
        if (installed == request.limit) return error.CatchUpRequired;
        const next = try session.readPinned(index + 1);
        if (next.index < request.tip.index) try session.setAncestor(next);
        head = try target.learn(head, next, certificate, try request.application(next));
        index = next.index;
        installed += 1;
    }
    if (!std.meta.eql(try target.current(), head) or !std.meta.eql(head.last, @as(?Entry, request.tip)))
        return error.CompareFailed;
    if (!target.permits(request.tip) or !policy.current(policy.context, try request.tip.address()))
        return error.UnconfirmedPrefix;
    return installed;
}
