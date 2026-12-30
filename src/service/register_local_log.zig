//! RU-17 single-process owner of separate durable voter stores. This
//! conservative log never truncates an accepted suffix. It can stop when
//! the only available quorum disagrees. There is no network election,
//! timeout promotion, application writer or automatic service activation.
const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const t = tx.types;
const m = @import("../storage/register_majority.zig");
const projection = @import("../storage/register_projection.zig");
const local = @import("../storage/register_replica.zig");
const dirs = @import("../storage/transaction_directory.zig");
const Entry = projection.Entry;

const Selection = struct {
    indices: [m.max_roster]usize = undefined,
    count: usize = 0,

    fn selected(self: *const Selection) []const usize {
        return self.indices[0..self.count];
    }
};

const Pin = struct {
    generation: u64,
    quorum: Selection,
    tip: Entry,
    boundary: ?Entry,
    boundary_accepted: bool = false,
    revoked: bool = false,
};

pub const LocalLog = Coordinator(local.Replica);

/// Share one election and fence implementation between local stores and
/// a supervised test transport. A Source must implement the full Replica
/// contract. Each stable store pointer and client ID must denote one
/// exclusive voter. The store supplies its own I/O context. A lost
/// request or reply ends that session. Permission checks must only read
/// local state, including when called under the coordinator mutex.
pub fn Coordinator(comptime Source: type) type {
    return struct {
        const Self = @This();
        const SourceFlight = enum { idle, updating, acquiring_pin, withdrawn_pin, reading_pin };

        roster: [m.max_roster]m.Voter = undefined,
        members: [m.max_roster]Source = undefined,
        count: usize,
        roster_count: usize,
        revision: u64,
        mutex: std.Io.Mutex = .init,
        pinned: ?Pin = null,
        pin_generation: u64 = 0,
        flight: SourceFlight = .idle,

        /// A pin capability has one generation even when a later pin has
        /// identical entries and voters. Keep its address stable for the
        /// lifetime of any policy obtained from it.
        pub const Session = struct {
            owner: *Self,
            generation: u64,

            pub fn readPinned(self: *Session, index: u64) !Entry {
                return self.owner.readPosition(self.generation, index, null, false);
            }

            /// Certify an exact historical endpoint under this same live pin.
            /// This replaces any previous endpoint after all voters confirm it.
            pub fn setBoundary(self: *Session, earlier: Entry) !void {
                _ = try self.owner.readPosition(self.generation, earlier.index, earlier, true);
            }

            /// Confirm inclusion only. The history may have been learned
            /// after the election, so this never authorizes earlier ballots.
            pub fn setAncestor(self: *Session, earlier: Entry) !void {
                _ = try self.owner.readPosition(self.generation, earlier.index, earlier, false);
            }

            pub fn evidence(self: *Session, entry: Entry, buffer: []m.Vote) ![]const m.Vote {
                return self.owner.collectEvidence(self.generation, entry, buffer);
            }

            pub fn release(self: *Session) void {
                self.owner.releasePin(self.generation);
            }

            pub fn policy(self: *Session) projection.Policy {
                return .{ .context = self, .certified = Session.certified, .current = Session.current, .includes = Session.includes };
            }

            fn certified(ctx: *anyopaque, claim: m.Claim, proofs: []const m.Vote) bool {
                const self: *Session = @ptrCast(@alignCast(ctx));
                return self.owner.confirms(self.generation, claim, proofs);
            }

            fn current(ctx: *anyopaque, entry: t.Hash) bool {
                const self: *Session = @ptrCast(@alignCast(ctx));
                return self.owner.isCurrent(self.generation, entry);
            }

            fn includes(ctx: *anyopaque, earlier: m.Claim, live: m.Claim) bool {
                const self: *Session = @ptrCast(@alignCast(ctx));
                return self.owner.hasAncestor(self.generation, earlier, live);
            }
        };

        /// Take exclusive use of all voter handles and access identities. Keep
        /// the owner at a stable address once in use. The enrollment authority
        /// is responsible for preventing aliases, clones and rollback.
        pub fn init(sources: []const Source) !Self {
            if (sources.len == 0 or sources.len > m.max_roster) return error.InvalidConfiguration;
            const first = sources[0];
            const config = first.configuration;
            if (config.joint != null or config.current.len < sources.len) return error.InvalidConfiguration;
            const digest = try config.digest();
            // A missing voter can stay unavailable across restart. Always
            // compute the threshold from the complete enrolled roster.
            if (sources.len <= config.current.len / 2) return error.NoMajority;
            var result = Self{ .count = sources.len, .roster_count = config.current.len, .revision = config.revision };
            @memcpy(result.roster[0..config.current.len], config.current);
            for (sources, 0..) |source, i| {
                if (!std.meta.eql(source.cluster, first.cluster) or !std.meta.eql(source.identity, first.identity) or
                    !std.meta.eql(try source.configuration.digest(), digest) or !config.contains(source.access.client))
                    return error.WrongBinding;
                for (sources[0..i]) |earlier| {
                    if (std.meta.eql(source.access.client, earlier.access.client) or source.store == earlier.store or
                        std.meta.eql(source.access.scope.store_id, earlier.access.scope.store_id)) return error.AliasedVoter;
                }
                result.members[i] = source;
                result.members[i].configuration.current = &.{};
            }
            // Read after resolving the copied roster. Opening never advances a
            // term or elects a replacement, even when only one voter is stale.
            for (0..sources.len) |i| _ = try result.member(i).current();
            return result;
        }

        pub fn configuration(self: *const Self) m.Configuration {
            return .{ .revision = self.revision, .current = self.roster[0..self.roster_count] };
        }

        pub fn applicationIdentity(self: *const Self) tx.writer.Identity {
            return self.members[0].identity;
        }

        pub fn boundTo(self: *const Self, cluster: t.Id, identity: tx.writer.Identity) bool {
            const first = self.members[0];
            return std.meta.eql(first.cluster, cluster) and std.meta.eql(first.identity, identity);
        }

        /// The repair target must be separate from every handle owned by
        /// this provider, even those outside the selected quorum.
        pub fn requireIndependent(self: *const Self, target: local.Replica) !void {
            if (!self.boundTo(target.cluster, target.identity) or
                !std.meta.eql(try self.configuration().digest(), try target.configuration.digest()))
                return error.WrongBinding;
            for (self.members[0..self.count]) |source| {
                if (std.meta.eql(source.access.client, target.access.client) or
                    std.meta.eql(source.access.scope.store_id, target.access.scope.store_id) or
                    @intFromPtr(source.store) == @intFromPtr(target.store)) return error.AliasedVoter;
            }
        }

        fn member(self: *const Self, index: usize) Source {
            var value = self.members[index];
            value.configuration = self.configuration();
            return value;
        }

        fn unlock(self: *Self) void {
            self.mutex.unlock(self.members[0].store.io);
        }

        fn lock(self: *Self) void {
            self.mutex.lockUncancelable(self.members[0].store.io);
        }

        // Reserve the voters before I/O, so a release or policy callback
        // can take the mutex without another operation touching a Source.
        fn beginFlight(self: *Self, flight: SourceFlight) !void {
            if (!self.mutex.tryLock()) return error.Busy;
            defer self.unlock();
            if (self.flight != .idle) return error.Busy;
            if (self.pinned != null) return error.Pinned;
            self.flight = flight;
        }

        fn finishFlight(self: *Self) void {
            self.lock();
            defer self.unlock();
            self.flight = .idle;
        }

        fn select(self: *const Self, peers: []const t.Id, leader: t.Id) !Selection {
            if (peers.len > self.count) return error.LimitExceeded;
            try self.configuration().majority(peers);
            var quorum = Selection{ .count = peers.len };
            var present = false;
            for (peers, 0..) |id, n| {
                if (std.meta.eql(id, leader)) present = true;
                for (self.members[0..self.count], 0..) |voter, i| {
                    if (std.meta.eql(voter.access.client, id)) {
                        quorum.indices[n] = i;
                        break;
                    }
                } else return error.UnknownVoter;
            }
            if (!present) return error.MissingLeader;
            return quorum;
        }

        fn checkedVote(h: local.Head, term: u64, leader: t.Id) !void {
            if (h.term != term) return error.StaleTerm;
            if (!std.meta.eql(h.leader, @as(?t.Id, leader))) return error.NotElected;
        }

        /// Campaign against a supplied reachable set. Never shrink the
        /// configured denominator. A repeated campaign may finish interrupted
        /// observations or votes. Only an exact shared log can elect here.
        pub fn campaign(self: *Self, peers: []const t.Id, term: u64, leader: t.Id) !void {
            try self.beginFlight(.updating);
            defer self.finishFlight();
            if (term == 0) return error.StaleTerm;
            const quorum = try self.select(peers, leader);
            var heads: [m.max_roster]local.Head = undefined;
            for (quorum.selected(), 0..) |index, i| {
                const h = try self.member(index).current();
                if (h.term > term) return error.StaleTerm;
                if (h.learned and h.term == term) return error.ReelectionRequired;
                if (h.term == term and h.leader != null and !std.meta.eql(h.leader.?, leader))
                    return error.AlreadyVoted;
                if (i != 0 and !std.meta.eql(heads[0].last, h.last)) return error.StaleLog;
                heads[i] = h;
            }
            for (quorum.selected(), heads[0..peers.len]) |index, *head| {
                const voter = self.member(index);
                if (head.term < term) head.* = try voter.observe(head.*, term);
                if (head.leader == null) head.* = try voter.vote(head.*, leader, heads[0].last);
            }
            for (quorum.selected()) |index| {
                const observed = try self.member(index).current();
                try checkedVote(observed, term, leader);
                if (!std.meta.eql(observed.last, heads[0].last)) return error.StaleLog;
            }
        }

        fn verifyTip(self: *Self, quorum: *const Selection, tip: Entry, boundary: ?Entry) !void {
            _ = try tip.encode();
            if (boundary) |earlier| {
                if (earlier.index >= tip.index) return error.InvalidFence;
            }
            for (quorum.selected()) |index| {
                const voter = self.member(index);
                const head = try voter.current();
                if (head.learned) return error.UnconfirmedPrefix;
                try checkedVote(head, tip.term, tip.leader);
                if (!std.meta.eql(head.last, @as(?Entry, tip)) or !voter.permits(tip))
                    return error.UnconfirmedPrefix;
                if (boundary) |earlier| {
                    if (!std.meta.eql(try voter.at(earlier.index), boundary) or !voter.permits(earlier))
                        return error.UnconfirmedPrefix;
                }
            }
        }

        fn permitsCut(self: *const Self, quorum: *const Selection, tip: Entry, boundary: ?Entry) bool {
            for (quorum.selected()) |index| {
                const voter = self.member(index);
                if (!voter.permits(tip) or (boundary != null and !voter.permits(boundary.?))) return false;
            }
            return true;
        }

        pub const Recipient = struct { voter: t.Id, data: local.Replica.Application };

        const PreparedApplication = struct {
            data: local.Replica.Application,
            leaf: [255]u8,
            donors: [127]std.Io.Dir,

            fn snapshot(self: *PreparedApplication, data: local.Replica.Application, identity: tx.writer.Identity, entry: Entry) !void {
                const remote = data.inputs.remote orelse return error.InvalidDonors;
                if (!std.meta.eql(remote.identity, identity) or !std.meta.eql(remote.target, entry.slot)) return error.WrongBinding;
                if (data.inputs.donors.len > self.donors.len) return error.InvalidDonors;
                if (data.leaf.len > self.leaf.len) return error.NameTooLong;
                const config = data.config;
                if (config.writer != null or config.collection_enabled or config.space != null) return error.ConfigurationMismatch;
                if (!config.scope.eql(identity.scope) or config.epoch != identity.epoch or
                    !std.meta.eql(config.authority, identity.authority) or config.max_replies != identity.max_replies)
                    return error.WrongBinding;
                if (config.expected_genesis) |hash| if (!std.meta.eql(hash, identity.genesis)) return error.WrongBinding;
                if (entry.slot.generation < config.minimum_generation) return error.StaleGeneration;

                self.data = data;
                self.data.config.expected_genesis = identity.genesis;
                const leaf = self.leaf[0..data.leaf.len];
                @memcpy(leaf, data.leaf);
                self.data.leaf = leaf;
                const donors = self.donors[0..data.inputs.donors.len];
                @memcpy(donors, data.inputs.donors);
                self.data.inputs.donors = donors;
            }
        };

        // Delegate a narrower permission for this call only. Replica's
        // regular gate consults it again after its own staging callbacks
        // and immediately before each durable vote. The host keeps the
        // final grant stable through sync. No transport runs under a lock.
        const VoteGuard = struct {
            original: local.Policy,
            input: tx.CatchUp,
            grant: tx.Store.PublicationCheck,

            fn permit(ctx: *anyopaque, check: local.Check) bool {
                const self: *const VoteGuard = @ptrCast(@alignCast(ctx));
                return self.grant.valid(self.grant.context) and self.original.allow(self.original.context, check) and
                    self.grant.valid(self.grant.context);
            }

            fn transfer(ctx: *anyopaque, identity: tx.writer.Identity, hash: t.Hash) bool {
                const self: *const VoteGuard = @ptrCast(@alignCast(ctx));
                return self.grant.valid(self.grant.context) and self.input.allow(self.input.context, identity, hash) and
                    self.grant.valid(self.grant.context);
            }

            fn bind(self: *VoteGuard, voter: *local.Replica, data: *local.Replica.Application, grant: tx.Store.PublicationCheck) void {
                self.* = .{ .original = voter.policy, .input = data.inputs, .grant = grant };
                voter.policy = .{ .context = self, .allow = permit };
                data.inputs.context = self;
                data.inputs.allow = transfer;
            }
        };

        /// Replicate a prepared application decision with durable custody at
        /// each selected local voter. The enrollment host pins directory
        /// names, device independence, permissions and callback contexts for
        /// the flight. Runtime failures can leave an accepted prefix of the
        /// recipients. Retry only with the same entry and fresh transfer credit.
        pub fn replicatePrepared(self: *Self, recipients: []const Recipient, entry: Entry) !void {
            return self.replicateChecked(recipients, entry, null);
        }

        pub fn replicateChecked(self: *Self, recipients: []const Recipient, entry: Entry, grant: ?tx.Store.PublicationCheck) !void {
            if (comptime Source != local.Replica) return error.InvalidConfiguration;
            try self.beginFlight(.updating);
            errdefer self.finishFlight();
            if (entry.kind != .decision) return error.InvalidConfiguration;
            if (recipients.len > self.count) return error.LimitExceeded;
            var peers: [m.max_roster]t.Id = undefined;
            var applications: [m.max_roster]PreparedApplication = undefined;
            const count = recipients.len;
            // The elected leader records the exact entry before any new
            // follower vote. Reorder indices, never self-referencing plans.
            var order: [m.max_roster]usize = undefined;
            for (recipients, 0..) |recipient, n| {
                order[n] = n;
                if (std.meta.eql(recipient.voter, entry.leader) and n != 0) std.mem.swap(usize, &order[0], &order[n]);
            }
            for (order[0..count], peers[0..count], applications[0..count]) |index, *peer, *plan| {
                const recipient = recipients[index];
                peer.* = recipient.voter;
                try plan.snapshot(recipient.data, self.applicationIdentity(), entry);
            }
            const quorum = try self.select(peers[0..count], entry.leader);
            try self.replicateSelected(&quorum, entry, applications[0..count], grant);
        }

        fn inspectApplications(self: *const Self, quorum: *const Selection, entry: Entry, heads: []const local.Head, applications: []const PreparedApplication) !void {
            var inodes: [m.max_roster]std.Io.File.INode = undefined;
            for (quorum.selected(), heads, applications, 0..) |index, head, plan, n| {
                const store = self.members[index].store;
                const data = plan.data;
                var config = data.config;
                config.minimum_generation = 0;
                var dir = try dirs.forPreparation(store.a, store.io, data.parent, data.leaf, config);
                defer dir.close(store.io);
                const inode = (try dir.dir.stat(store.io)).inode;
                // Io.Stat exposes the inode alone. Fail closed on a collision;
                // independent device placement remains an enrollment obligation.
                for (inodes[0..n]) |earlier| if (inode == earlier) return error.AliasedVoter;
                inodes[n] = inode;

                const target = entry.slot;
                if (target.generation < dir.slot.generation) return error.StaleGeneration;
                const distance = target.generation - dir.slot.generation;
                if (distance == 0) {
                    if (!std.meta.eql(head.last, @as(?Entry, entry))) return error.StaleGeneration;
                    if (!std.meta.eql(target, dir.slot)) return error.DivergentHistory;
                } else if (distance == 1 and !std.meta.eql(target.previous, @as(?t.Hash, dir.slot.descriptor))) return error.DivergentHistory;
            }
        }

        /// After any interruption, obtain fresh heads and retry only this
        /// exact entry. An error may leave a durable minority or a quorum whose
        /// last reply was lost. Never turn a local reply into majority success.
        pub fn replicate(self: *Self, peers: []const t.Id, entry: Entry) !void {
            try self.beginFlight(.updating);
            errdefer self.finishFlight();
            const quorum = try self.select(peers, entry.leader);
            try self.replicateSelected(&quorum, entry, null, null);
        }

        fn replicateSelected(self: *Self, quorum: *const Selection, entry: Entry, applications: ?[]const PreparedApplication, grant: ?tx.Store.PublicationCheck) !void {
            const first = self.members[0];
            const config = self.configuration();
            const chain = projection.Chain{ .cluster = first.cluster, .identity = first.identity, .initial = try config.digest() };
            var heads: [m.max_roster]local.Head = undefined;
            for (quorum.selected(), 0..) |index, i| {
                const h = try self.member(index).current();
                if (h.learned) return error.ReelectionRequired;
                try checkedVote(h, entry.term, entry.leader);
                if (!std.meta.eql(h.last, @as(?Entry, entry))) try chain.successor(h.last, entry, config, null);
                heads[i] = h;
            }
            const prior = heads[0..quorum.count];
            if (comptime Source == local.Replica) if (applications) |plans| {
                try self.inspectApplications(quorum, entry, prior, plans);
                // An accepted entry is evidence of a ballot, not of present
                // custody. Reverify those copies before accepting new voters.
                for (quorum.selected(), prior, plans) |index, h, plan| {
                    if (!std.meta.eql(h.last, @as(?Entry, entry))) continue;
                    var voter = self.member(index);
                    var data = plan.data;
                    var guard: VoteGuard = undefined;
                    if (grant) |check| guard.bind(&voter, &data, check);
                    if (!voter.permits(entry)) return error.AccessDenied;
                    try tx.prepareLearnedReplica(voter.store.a, voter.store.io, data.parent, data.leaf, data.config, data.inputs);
                }
            };
            for (quorum.selected(), prior, 0..) |index, h, n| {
                if (std.meta.eql(h.last, @as(?Entry, entry))) continue;
                var voter = self.member(index);
                if (comptime Source == local.Replica) if (applications) |plans| {
                    var data = plans[n].data;
                    var guard: VoteGuard = undefined;
                    if (grant) |check| guard.bind(&voter, &data, check);
                    _ = try voter.receive(h, entry, data);
                    continue;
                };
                _ = try voter.append(h, entry);
            }
            try self.verifyTip(quorum, entry, null);
            if (grant) |check| if (!check.valid(check.context)) return error.AccessDenied;
            self.lock();
            defer self.unlock();
            if (!self.permitsCut(quorum, entry, null)) return error.UnconfirmedPrefix;
            self.flight = .idle;
        }

        /// Pin only after reading an exact current majority. A historical
        /// endpoint also needs its own acceptance on every selected journal.
        /// Hold until the projection and dependent read have finished. The
        /// owner must immediately withdraw a lost member or policy floor.
        pub fn pin(self: *Self, peers: []const t.Id, tip: Entry, boundary: ?Entry) !void {
            _ = try self.acquirePin(peers, tip, boundary);
        }

        pub fn pinSession(self: *Self, peers: []const t.Id, tip: Entry) !Session {
            const generation = try self.acquirePin(peers, tip, null);
            return .{ .owner = self, .generation = generation };
        }

        fn acquirePin(self: *Self, peers: []const t.Id, tip: Entry, boundary: ?Entry) !u64 {
            try self.beginFlight(.acquiring_pin);
            errdefer self.finishFlight();
            const quorum = try self.select(peers, tip.leader);
            try self.verifyTip(&quorum, tip, boundary);

            self.lock();
            defer self.unlock();
            if (self.flight == .withdrawn_pin or !self.permitsCut(&quorum, tip, boundary)) return error.UnconfirmedPrefix;
            const generation = try std.math.add(u64, self.pin_generation, 1);
            self.pinned = .{ .generation = generation, .quorum = quorum, .tip = tip, .boundary = boundary, .boundary_accepted = boundary != null };
            self.pin_generation = generation;
            self.flight = .idle;
            return generation;
        }

        pub fn release(self: *Self) void {
            self.releasePin(null);
        }

        fn releasePin(self: *Self, generation: ?u64) void {
            self.lock();
            defer self.unlock();
            if (generation) |expected| {
                const p = self.pinned orelse return;
                if (p.generation != expected) return;
            } else if (self.flight == .acquiring_pin) {
                self.flight = .withdrawn_pin;
            }
            self.pinned = null;
        }

        // Only inspect immutable memory and live host permissions from
        // callbacks. Loss of authority latches until a new durable check.
        fn active(self: *Self, generation: ?u64) ?*Pin {
            if (self.flight != .idle) return null;
            const p = if (self.pinned) |*value| value else return null;
            if (generation) |expected| if (p.generation != expected) return null;
            if (p.revoked) return null;
            if (!self.permitsCut(&p.quorum, p.tip, p.boundary)) {
                p.revoked = true;
                return null;
            }
            return p;
        }

        fn beginRead(self: *Self, generation: u64, index: u64, boundary: ?Entry) !Pin {
            if (!self.mutex.tryLock()) return error.Busy;
            defer self.unlock();
            if (self.flight != .idle) return error.Busy;
            const p = self.active(generation) orelse return error.UnconfirmedPrefix;
            if (index == 0 or index > p.tip.index) return error.InvalidIndex;
            if (boundary != null and index == p.tip.index) return error.InvalidFence;
            self.flight = .reading_pin;
            return p.*;
        }

        // While a voter read is in flight, release can withdraw the pin.
        // Every other path that could touch a Source stays fenced, including
        // permission callbacks, because a transport may be updating its state.
        fn readPosition(self: *Self, generation: u64, index: u64, boundary: ?Entry, require_acceptance: bool) !Entry {
            const pin_snapshot = try self.beginRead(generation, index, boundary);
            const result = self.readQuorum(&pin_snapshot, index, boundary, require_acceptance);

            self.lock();
            defer self.unlock();
            self.flight = .idle;
            const pinned = if (self.pinned) |*p| p else return error.UnconfirmedPrefix;
            if (pinned.generation != generation or pinned.revoked) return error.UnconfirmedPrefix;
            const entry = result catch |err| {
                pinned.revoked = true;
                return err;
            };
            const p = self.active(generation) orelse return error.UnconfirmedPrefix;
            for (p.quorum.selected()) |voter| {
                if (!self.member(voter).permits(entry)) {
                    p.revoked = true;
                    return error.UnconfirmedPrefix;
                }
            }
            if (boundary != null) {
                p.boundary = entry;
                p.boundary_accepted = require_acceptance;
            }
            return entry;
        }

        fn readQuorum(self: *const Self, p: *const Pin, index: u64, boundary: ?Entry, require_acceptance: bool) !Entry {
            const first = self.members[0];
            const config = self.configuration();
            const chain = projection.Chain{ .cluster = first.cluster, .identity = first.identity, .initial = try config.digest() };
            var agreed: ?Entry = null;
            for (p.quorum.selected()) |member_index| {
                const voter = self.member(member_index);
                // Legacy sources expose only genuine acceptances. They
                // cannot supply a learned position through that interface.
                const position = if (@hasDecl(Source, "historyAt") and !require_acceptance and index != p.tip.index)
                    try voter.historyAt(index)
                else
                    try voter.at(index);
                const entry = position orelse return error.UnconfirmedPrefix;
                _ = try entry.encode();
                try chain.binding(entry);
                if (entry.index != index or !std.meta.eql(entry.configuration, chain.initial) or
                    entry.next != null or !config.contains(entry.leader) or entry.term > p.tip.term)
                    return error.UnconfirmedPrefix;
                if (index == p.tip.index and !std.meta.eql(entry, p.tip)) return error.UnconfirmedPrefix;
                if (p.boundary) |earlier| {
                    if (index == earlier.index and !std.meta.eql(entry, earlier)) return error.UnconfirmedPrefix;
                }
                if (boundary) |expected| {
                    if (!std.meta.eql(entry, expected)) return error.UnconfirmedPrefix;
                }
                if (agreed) |earlier| {
                    if (!std.meta.eql(entry, earlier)) return error.UnconfirmedPrefix;
                }
                agreed = entry;
            }
            return agreed orelse error.UnconfirmedPrefix;
        }

        fn matches(p: *const Pin, claim: m.Claim) bool {
            if (std.meta.eql(p.tip.claim() catch return false, claim)) return true;
            if (!p.boundary_accepted) return false;
            const boundary = p.boundary orelse return false;
            return std.meta.eql(boundary.claim() catch return false, claim);
        }

        pub fn evidence(self: *Self, entry: Entry, buffer: []m.Vote) ![]const m.Vote {
            return self.collectEvidence(null, entry, buffer);
        }

        fn collectEvidence(self: *Self, generation: ?u64, entry: Entry, buffer: []m.Vote) ![]const m.Vote {
            if (!self.mutex.tryLock()) return error.Busy;
            defer self.unlock();
            const p = self.active(generation) orelse return error.UnconfirmedPrefix;
            const claim = try entry.claim();
            if (!matches(p, claim)) return error.UnconfirmedPrefix;
            if (buffer.len < p.quorum.count) return error.BufferTooSmall;
            const votes = buffer[0..p.quorum.count];
            for (votes, p.quorum.selected()) |*proof, index| {
                proof.* = .{ .voter = self.members[index].access.client, .claim = claim };
            }
            try m.certify(self.configuration(), claim, votes);
            return votes;
        }

        pub fn policy(self: *Self) projection.Policy {
            return .{ .context = self, .certified = certified, .current = current, .includes = includes };
        }

        fn certified(ctx: *anyopaque, claim: m.Claim, proofs: []const m.Vote) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.confirms(null, claim, proofs);
        }

        fn confirms(self: *Self, generation: ?u64, claim: m.Claim, proofs: []const m.Vote) bool {
            if (!self.mutex.tryLock()) return false;
            defer self.unlock();
            const p = self.active(generation) orelse return false;
            if (!matches(p, claim) or proofs.len != p.quorum.count) return false;
            for (proofs, p.quorum.selected()) |proof, index| {
                if (!std.meta.eql(proof.voter, self.members[index].access.client) or !std.meta.eql(proof.claim, claim)) return false;
            }
            return true;
        }

        fn current(ctx: *anyopaque, entry: t.Hash) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.isCurrent(null, entry);
        }

        fn isCurrent(self: *Self, generation: ?u64, entry: t.Hash) bool {
            if (!self.mutex.tryLock()) return false;
            defer self.unlock();
            const p = self.active(generation) orelse return false;
            return std.meta.eql(p.tip.address() catch return false, entry);
        }

        fn includes(ctx: *anyopaque, earlier: m.Claim, live: m.Claim) bool {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return self.hasAncestor(null, earlier, live);
        }

        fn hasAncestor(self: *Self, generation: ?u64, earlier: m.Claim, live: m.Claim) bool {
            if (!self.mutex.tryLock()) return false;
            defer self.unlock();
            const p = self.active(generation) orelse return false;
            const boundary = p.boundary orelse return false;
            return std.meta.eql(boundary.claim() catch return false, earlier) and
                std.meta.eql(p.tip.claim() catch return false, live);
        }
    };
}

test "transaction majority session reads reject divergence and released pins" {
    const testing = std.testing;
    const Fake = struct {
        const Source = @This();
        const Operation = enum { current, observe, vote, append, at };
        const Gate = struct {
            voter: *Store,
            entered: std.Io.Event = .unset,
            resume_read: std.Io.Event = .unset,
        };
        const Store = struct {
            io: std.Io = testing.io,
            first: Entry,
            tip: Entry,
            head: local.Head = .{},
            policy: ?projection.Policy = null,
            release: ?*Coordinator(Source).Session = null,
            coordinator: ?*Coordinator(Source) = null,
            peers: []const t.Id = &.{},
            calls: std.EnumSet(Operation) = .initEmpty(),
            in_call: bool = false,
            release_owner_at: bool = false,
            revoke_at: ?*Store = null,
            allowed: bool = true,
            lose: ?Operation = null,
            gate: ?*Gate = null,
        };
        store: *Store,
        access: tx.Access,
        cluster: t.Id,
        identity: tx.writer.Identity,
        configuration: m.Configuration,

        fn voterReadBlocked(self: Source) bool {
            const gate = self.store.gate orelse return false;
            return gate.entered.isSet() and !gate.resume_read.isSet();
        }

        fn probe(self: Source, op: Operation) error{ ConcurrentSourceCall, CoordinatorLocked, Reentry, ReadAuthorizedDuringVoterCall }!void {
            if (self.voterReadBlocked()) return error.ConcurrentSourceCall;
            const store = self.store;
            const owner = store.coordinator orelse return;
            if (store.in_call) return error.ConcurrentSourceCall;
            store.in_call = true;
            defer store.in_call = false;
            if (!owner.mutex.tryLock()) return error.CoordinatorLocked;
            owner.unlock();
            store.calls.insert(op);
            const tip = store.tip;
            testing.expectError(error.Busy, owner.campaign(store.peers, tip.term, tip.leader)) catch return error.Reentry;
            testing.expectError(error.Busy, owner.replicate(store.peers, tip)) catch return error.Reentry;
            testing.expectError(error.Busy, owner.pin(store.peers, tip, null)) catch return error.Reentry;
            const policy = owner.policy();
            if (policy.current(policy.context, tip.address() catch unreachable)) return error.ReadAuthorizedDuringVoterCall;
        }

        pub fn current(self: Source) !local.Head {
            if (self.store.gate) |gate| {
                if (gate.voter == self.store and !gate.entered.isSet()) {
                    gate.entered.set(testing.io);
                    gate.resume_read.waitUncancelable(testing.io);
                }
            }
            try self.probe(.current);
            return self.store.head;
        }

        pub fn observe(self: Source, prior: local.Head, term: u64) !local.Head {
            try self.probe(.observe);
            self.store.head = prior;
            self.store.head.term = term;
            self.store.head.leader = null;
            if (self.store.lose == .observe) return error.LostReply;
            return self.store.head;
        }

        pub fn vote(self: Source, prior: local.Head, leader: t.Id, _: ?Entry) !local.Head {
            try self.probe(.vote);
            self.store.head = prior;
            self.store.head.leader = leader;
            return self.store.head;
        }

        pub fn append(self: Source, prior: local.Head, entry: Entry) !local.Head {
            try self.probe(.append);
            self.store.head = prior;
            self.store.head.last = entry;
            if (self.store.lose == .append) return error.LostReply;
            return self.store.head;
        }

        pub fn at(self: Source, index: u64) !?Entry {
            try self.probe(.at);
            if (self.store.release_owner_at) self.store.coordinator.?.release();
            if (self.store.revoke_at) |store| store.allowed = false;
            if (self.store.policy) |p| {
                if (p.current(p.context, try self.store.tip.address())) return error.ReadAuthorizedDuringVoterCall;
            }
            if (self.store.release) |session| {
                // Detect a held mutex before calling release so this test can
                // report the regression without deadlocking.
                if (!session.owner.mutex.tryLock()) return error.CoordinatorLocked;
                session.owner.unlock();
                session.release();
            }
            return if (index == 1) self.store.first else self.store.tip;
        }

        pub fn permits(self: Source, _: Entry) bool {
            if (self.voterReadBlocked() or self.store.in_call) @panic("permission checked during source I/O");
            return self.store.allowed;
        }
    };
    const Owner = Coordinator(Fake);
    const Acquisition = struct {
        result: anyerror!Owner.Session = undefined,

        fn run(self: *@This(), owner: *Owner, selected: []const t.Id, entry: Entry) void {
            self.result = owner.pinSession(selected, entry);
        }
    };
    const peers = [_]t.Id{ @splat(1), @splat(2) };
    const roster = [_]m.Voter{
        .{ .id = peers[0], .device = @splat(4), .parent = @splat(7), .tier_zero = true, .enrolled = true },
        .{ .id = peers[1], .device = @splat(5), .parent = @splat(8), .tier_zero = true, .enrolled = true },
        .{ .id = @splat(3), .device = @splat(6), .parent = @splat(9), .tier_zero = true, .enrolled = true },
    };
    const configuration = m.Configuration{ .revision = 1, .current = &roster };
    const scope = t.Scope{ .store_id = @splat(10), .tenant_id = @splat(11), .domain_id = @splat(12) };
    const genesis: t.Hash = [_]u8{ 0x1e, 0x20 } ++ [_]u8{1} ** 32;
    const identity = tx.writer.Identity{ .scope = scope, .epoch = 1, .genesis = genesis, .authority = @splat(13), .max_replies = 16 };
    const first = Entry{
        .cluster = @splat(14),
        .configuration = try configuration.digest(),
        .index = 1,
        .term = 1,
        .leader = peers[0],
        .kind = .barrier,
        .slot = .{ .scope = scope, .epoch = identity.epoch, .generation = 0, .descriptor = genesis, .previous = null },
    };
    var tip = first;
    tip.index = 2;
    tip.term = 2;
    tip.previous = try first.address();
    const tip_hash = try tip.address();
    var stores = [_]Fake.Store{ .{ .first = first, .tip = tip }, .{ .first = first, .tip = tip } };
    var sources: [2]Fake = undefined;
    for (&sources, &stores, peers, 15..) |*source, *store, peer, id| {
        var control_scope = scope;
        control_scope.store_id = @splat(@intCast(id));
        source.* = .{
            .store = store,
            .cluster = first.cluster,
            .identity = identity,
            .configuration = configuration,
            .access = .{ .scope = control_scope, .epoch = 1, .authority = @splat(17), .client = peer, .read = true, .write = true },
        };
    }

    var owner = try Owner.init(&sources);
    for (&stores) |*store| {
        store.coordinator = &owner;
        store.peers = &peers;
    }
    stores[0].lose = .observe;
    try testing.expectError(error.LostReply, owner.campaign(&peers, first.term, first.leader));
    stores[0].lose = null;
    try owner.campaign(&peers, first.term, first.leader);
    stores[1].lose = .append;
    try testing.expectError(error.LostReply, owner.replicate(&peers, first));
    stores[1].lose = null;
    try owner.replicate(&peers, first);
    try owner.campaign(&peers, tip.term, tip.leader);
    try owner.replicate(&peers, tip);

    stores[0].release_owner_at = true;
    try testing.expectError(error.UnconfirmedPrefix, owner.pin(&peers, tip, first));
    stores[0].release_owner_at = false;
    stores[1].revoke_at = &stores[0];
    try testing.expectError(error.UnconfirmedPrefix, owner.pin(&peers, tip, first));
    stores[1].revoke_at = null;
    stores[0].allowed = true;
    try owner.pin(&peers, tip, first);
    owner.release();
    for (&stores) |*store| try testing.expectEqual(std.EnumSet(Fake.Operation).initFull(), store.calls);

    var previous = try owner.pinSession(&peers, tip);
    const stale = previous.policy();
    stores[0].policy = stale;
    try testing.expectEqualDeep(first, try previous.readPinned(first.index));
    try testing.expect(stale.current(stale.context, tip_hash));
    stores[1].first.term = tip.term;
    try testing.expectError(error.UnconfirmedPrefix, previous.readPinned(first.index));
    stores[1].first = first;
    try testing.expect(!stale.current(stale.context, tip_hash));
    previous.release();

    stores[0].release = &previous;
    try owner.pin(&peers, tip, first);
    try testing.expect(owner.isCurrent(null, tip_hash));
    stores[0].release = null;
    owner.release();

    var next: Owner.Session = undefined;
    const owner_policy = owner.policy();
    for ([_]enum { owner, stale_session }{ .owner, .stale_session }) |release| {
        var gate = Fake.Gate{ .voter = &stores[1] };
        for (&stores) |*store| store.gate = &gate;
        defer {
            for (&stores) |*store| store.gate = null;
        }
        var acquisition: Acquisition = .{};
        {
            const thread = try std.Thread.spawn(.{}, Acquisition.run, .{ &acquisition, &owner, &peers, tip });
            defer {
                gate.resume_read.set(testing.io);
                thread.join();
            }
            try gate.entered.waitTimeout(testing.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
            // A held mutex must fail the test before either release can block.
            try testing.expect(owner.mutex.tryLock());
            owner.unlock();
            try testing.expectError(error.Busy, owner.campaign(&peers, tip.term, tip.leader));
            try testing.expectError(error.Busy, owner.replicate(&peers, tip));
            try testing.expect(!owner_policy.current(owner_policy.context, tip_hash));
            switch (release) {
                .owner => owner.release(),
                .stale_session => previous.release(),
            }
            try testing.expectError(error.Busy, owner.pinSession(&peers, tip));
        }
        switch (release) {
            .owner => try testing.expectError(error.UnconfirmedPrefix, acquisition.result),
            .stale_session => next = try acquisition.result,
        }
    }
    const live = next.policy();
    previous.release();
    try testing.expect(!stale.current(stale.context, tip_hash));
    try testing.expectError(error.UnconfirmedPrefix, previous.readPinned(first.index));
    try testing.expect(live.current(live.context, tip_hash));
    stores[0].policy = live;
    stores[0].release = &next;
    try testing.expectError(error.UnconfirmedPrefix, next.readPinned(tip.index));
    try testing.expect(!live.current(live.context, tip_hash));
}
