//! RU-13 full-copy planning and verification for a bounded inventory.
//! The caller supplies authoritative policy, topology and already verified
//! receipt projections. This module has no signature, clock or health input.
//! A prospective plan is distinct from the evaluation of verified custody.
const std = @import("std");
const t = @import("transaction_types.zig");
const records = @import("transaction_records.zig");

pub const Id = t.Id;
pub const Digest = t.Digest;
pub const max_inventory = 128;
pub const max_selected = 32;
pub const max_losses = 64;
pub const max_loss_targets = 16;

const zero: Id = @splat(0);

pub const Class = enum(u8) {
    public = 1,
    scoped = 2,
    private = 3,

    pub fn bit(self: Class) u8 {
        return @as(u8, 1) << @as(u3, @intCast(@intFromEnum(self) - 1));
    }
};

pub const Encoding = enum { plain, sealed };
pub const Tier = enum { zero, volunteer };
pub const Physical = struct {
    parent: Id,
    controller: Id,
    site: Id,

    fn known(self: Physical) bool {
        return !std.meta.eql(self.parent, zero) and !std.meta.eql(self.controller, zero) and !std.meta.eql(self.site, zero);
    }
};

pub const Ref = struct {
    scope: t.Scope,
    root: t.Hash,
    generation: u64,
    /// Full-copy bytes to reserve, including required envelope overhead.
    length: u64,
    class: Class,
    encoding: Encoding,
    /// Opaque catalog identity and exact wrapping generation. The holder
    /// must prove recovery under this version, including after rewrapping.
    key: ?Id = null,
    key_version: u64 = 0,
    representation: Id = zero,
};

/// An owner-validated projection of custody evidence for this exact holder
/// and reference. Enrollment, health and a successful transfer cannot supply it.
pub const Verified = struct {
    holder: Id,
    reference: Ref,
    inventory_version: u64,
    policy_id: Id,
    policy_version: u64,
    observed_at: u64,
    kind: enum { full_copy, key_recovery },
    law_receipt: bool = false,
};

pub const Holder = struct {
    id: Id,
    physical: Physical,
    enrolled: bool,
    classes: u8,
    tier: Tier,
    durable: bool,
    blind: bool = false,
    isolated: bool = false,
    use: union(enum) {
        data: struct {
            /// Bytes available to this copy, including already reserved space.
            capacity: u64,
            sealed_per_holder: bool = false,
            law_capable: bool = false,
        },
        key: struct { key_id: Id, version: u64, recovery_domain: Id },
    },
    verified: ?Verified = null,
};

pub const Inventory = struct { version: u64, holders: []const Holder };

pub const Domain = enum(u8) { node = 1, parent = 2, controller = 3, site = 4, key_recovery = 5 };
pub const Target = struct { domain: Domain, id: Id };
pub const Loss = struct { id: Id, targets: []const Target };

pub const Policy = struct {
    id: Id,
    version: u64,
    scope: t.Scope,
    owner: Id,
    class: Class,
    encoding: Encoding,
    min_copies: u8,
    min_trusted: u8,
    min_sites: u8,
    min_key_paths: u8,
    max_verification_age: u64,
    loss_set: Digest,
    allow_volunteers: bool = false,
    durable_suspect: bool = false,
};

pub const Request = struct {
    reference: Ref,
    owner: Id,
    inventory_version: u64,
    policy_id: Id,
    policy_version: u64,
    policy_floor: u64,
    /// Host witness time in the same units as Verified.observed_at.
    now: u64,
    losses: []const Loss,
    previous: []const Id = &.{},
};

pub const Counts = struct {
    copies: u8 = 0,
    trusted: u8 = 0,
    sites: u8 = 0,
    keys: u8 = 0,
    law_receipts: u8 = 0,
};

pub const Assessment = struct {
    counts: Counts,
    status: enum { sufficient, baseline_shortfall, loss_shortfall },
    /// Smallest failing loss ID, independent of input order.
    failed_loss: ?Id = null,
};

pub const Reason = enum {
    not_enrolled,
    unknown_topology,
    class_denied,
    not_durable,
    tier_denied,
    capacity,
    plaintext_on_blind,
    isolation_required,
    sealed_unavailable,
    key_denied,
    correlated,
    not_needed,
    selection_limit,
};

pub const Rejection = struct { id: Id, reason: Reason };

pub const Decision = struct {
    inventory_version: u64,
    policy: Policy,
    reference: Ref,
    previous_count: usize,
    previous: [max_selected]Id,
    count: usize = 0,
    selected: [max_selected]Id = @splat(zero),
    rejected_count: usize = 0,
    rejected: [max_inventory]Rejection = @splat(.{ .id = zero, .reason = .not_needed }),
    /// Assumes every selected holder completes its assigned role. Call
    /// evaluate with the exact selection before accepting a durability claim.
    prospective: Assessment = .{ .counts = .{}, .status = .baseline_shortfall },
};

fn idLess(_: void, a: Id, b: Id) bool {
    return std.mem.lessThan(u8, &a, &b);
}

fn lossLess(_: void, a: Loss, b: Loss) bool {
    return idLess({}, a.id, b.id);
}

fn targetLess(_: void, a: Target, b: Target) bool {
    if (a.domain != b.domain) return @intFromEnum(a.domain) < @intFromEnum(b.domain);
    return idLess({}, a.id, b.id);
}

/// Canonical digest of the explicit loss sets. Each listed loss is one
/// scenario that removes all its targets simultaneously.
pub fn lossDigest(losses: []const Loss) !Digest {
    if (losses.len > max_losses) return error.LimitExceeded;
    var ordered: [max_losses]Loss = undefined;
    @memcpy(ordered[0..losses.len], losses);
    std.mem.sort(Loss, ordered[0..losses.len], {}, lossLess);
    var hash = std.crypto.hash.Blake3.init(.{});
    hash.update("RURAL/RU13/LOSSES/1\x00");
    hash.update(&.{@intCast(losses.len)});
    var last: Id = zero;
    for (ordered[0..losses.len]) |loss| {
        if (std.meta.eql(loss.id, last) or std.meta.eql(loss.id, zero) or loss.targets.len == 0) return error.InvalidLoss;
        if (loss.targets.len > max_loss_targets) return error.LimitExceeded;
        last = loss.id;
        hash.update(&loss.id);
        hash.update(&.{@intCast(loss.targets.len)});
        var targets: [max_loss_targets]Target = undefined;
        @memcpy(targets[0..loss.targets.len], loss.targets);
        std.mem.sort(Target, targets[0..loss.targets.len], {}, targetLess);
        for (targets[0..loss.targets.len], 0..) |target, i| {
            if (std.meta.eql(target.id, zero) or (i != 0 and std.meta.eql(targets[i - 1], target))) return error.InvalidLoss;
            hash.update(&.{@intFromEnum(target.domain)});
            hash.update(&target.id);
        }
    }
    var digest: Digest = undefined;
    hash.final(&digest);
    return digest;
}

pub fn affected(holder: Holder, target: Target) bool {
    const id = switch (target.domain) {
        .node => holder.id,
        .parent => holder.physical.parent,
        .controller => holder.physical.controller,
        .site => holder.physical.site,
        .key_recovery => if (holder.use == .key) holder.use.key.recovery_domain else return false,
    };
    return std.meta.eql(id, target.id);
}

fn validate(inventory: Inventory, p: Policy, q: Request) !void {
    if (inventory.holders.len > max_inventory or q.previous.len > max_selected) return error.LimitExceeded;
    if (inventory.version == 0 or inventory.version != q.inventory_version) return error.StaleInventory;
    if (p.version == 0 or q.policy_floor == 0 or p.version < q.policy_floor or p.version != q.policy_version or
        std.meta.eql(p.id, zero) or !std.meta.eql(p.id, q.policy_id)) return error.StalePolicy;
    if (std.meta.eql(p.owner, zero) or !std.meta.eql(p.owner, q.owner) or !p.scope.eql(q.reference.scope) or
        p.class != q.reference.class or p.encoding != q.reference.encoding) return error.WrongReference;
    if (q.reference.generation == 0) return error.WrongReference;
    _ = records.valid(q.reference.root) catch return error.WrongReference;
    if (p.min_trusted == 0 or p.min_copies < p.min_trusted or p.min_sites == 0 or
        p.min_sites > p.min_copies or (p.durable_suspect and p.min_trusted < 2) or
        @as(usize, p.min_copies) + p.min_key_paths > max_selected) return error.InvalidPolicy;
    switch (p.encoding) {
        .plain => if (p.class != .public or q.reference.key != null or q.reference.key_version != 0 or
            !std.meta.eql(q.reference.representation, zero) or p.min_key_paths != 0) return error.InvalidPolicy,
        .sealed => {
            const key = q.reference.key orelse return error.WrongReference;
            if (std.meta.eql(key, zero) or q.reference.key_version == 0 or
                std.meta.eql(q.reference.representation, zero) or p.min_key_paths == 0) return error.InvalidPolicy;
        },
    }
    if (!std.meta.eql(p.loss_set, try lossDigest(q.losses))) return error.StalePolicy;
    for (q.losses) |loss| {
        for (loss.targets) |target| {
            for (inventory.holders) |holder| {
                if (affected(holder, target)) break;
            } else return error.UnknownLossTarget;
        }
    }
    for (inventory.holders, 0..) |holder, i| {
        if (std.meta.eql(holder.id, zero)) return error.InvalidInventory;
        for (inventory.holders[0..i]) |earlier| {
            if (std.meta.eql(holder.id, earlier.id)) return error.InvalidInventory;
            const a = holder.physical;
            const b = earlier.physical;
            if (!a.known() or !b.known()) continue;
            if (std.meta.eql(a.parent, b.parent) and !std.meta.eql(a.controller, b.controller)) return error.InvalidTopology;
            if (std.meta.eql(a.controller, b.controller) and !std.meta.eql(a.site, b.site)) return error.InvalidTopology;
        }
    }
    for (q.previous, 0..) |id, i| {
        if (std.meta.eql(id, zero) or findId(q.previous[0..i], id)) return error.InvalidPrevious;
    }
}

fn exclusion(h: Holder, p: Policy, ref: Ref) ?Reason {
    if (!h.enrolled) return .not_enrolled;
    if (!h.physical.known()) return .unknown_topology;
    if (h.classes & p.class.bit() == 0) return .class_denied;
    if (!h.durable) return .not_durable;
    switch (h.use) {
        .data => |data| {
            if (h.tier == .volunteer and !p.allow_volunteers) return .tier_denied;
            if (data.capacity < ref.length) return .capacity;
            if (ref.encoding == .plain and h.blind) return .plaintext_on_blind;
            if (h.tier == .zero and p.class == .private and !h.isolated) return .isolation_required;
            if (ref.encoding == .sealed and !data.sealed_per_holder) return .sealed_unavailable;
        },
        .key => |key| {
            if (h.tier != .zero or h.blind or std.meta.eql(key.recovery_domain, zero) or
                ref.key == null or key.version != ref.key_version or !std.meta.eql(ref.key.?, key.key_id)) return .key_denied;
            if (p.class == .private and !h.isolated) return .isolation_required;
        },
    }
    return null;
}

fn conflict(a: Holder, b: Holder) bool {
    if (std.meta.eql(a.physical.parent, b.physical.parent) or std.meta.eql(a.physical.controller, b.physical.controller))
        return true;
    if (a.use == .key or b.use == .key) {
        if (std.meta.eql(a.physical.site, b.physical.site)) return true;
        if (a.use == .key and b.use == .key)
            return std.meta.eql(a.use.key.recovery_domain, b.use.key.recovery_domain);
    }
    return false;
}

const Candidate = struct {
    holder: *const Holder,
    rank: Digest,
    loss_mask: u64,
    reason: ?Reason,

    fn init(h: *const Holder, p: Policy, q: Request) Candidate {
        var mask: u64 = 0;
        for (q.losses, 0..) |loss, i| {
            for (loss.targets) |target| if (affected(h.*, target)) {
                mask |= @as(u64, 1) << @as(u6, @intCast(i));
                break;
            };
        }
        var rank: Digest = undefined;
        std.crypto.hash.Blake3.hash("RURAL/RU13/FULL-COPY/1\x00" ++ q.reference.root ++
            [_]u8{@intFromEnum(q.reference.class)} ++ h.id, &rank, .{});
        return .{ .holder = h, .rank = rank, .loss_mask = mask, .reason = exclusion(h.*, p, q.reference) };
    }

    fn earlier(_: void, a: Candidate, b: Candidate) bool {
        return switch (std.mem.order(u8, &a.rank, &b.rank)) {
            .gt => true,
            .lt => false,
            .eq => idLess({}, a.holder.id, b.holder.id),
        };
    }

    fn byId(_: void, a: Rejection, b: Rejection) bool {
        return idLess({}, a.id, b.id);
    }
};

const Placement = struct {
    holders: [max_selected]*const Holder = undefined,
    count: usize = 0,
    baseline: Counts = .{},
    survival: [max_losses]struct { data: bool = false, key: bool = false } = @splat(.{}),

    fn conflicts(self: Placement, h: Holder) bool {
        for (self.holders[0..self.count]) |old| if (conflict(old.*, h)) return true;
        return false;
    }

    fn newSite(self: Placement, h: Holder) bool {
        for (self.holders[0..self.count]) |old| {
            if (old.use == .data and std.meta.eql(h.physical.site, old.physical.site)) return false;
        }
        return true;
    }

    fn take(self: *Placement, c: Candidate, q: Request, law: bool) void {
        const h = c.holder.*;
        if (h.use == .data) {
            self.baseline.copies += 1;
            self.baseline.trusted += @intFromBool(h.tier == .zero);
            self.baseline.sites += @intFromBool(self.newSite(h));
            self.baseline.law_receipts += @intFromBool(h.tier == .zero and law);
        } else self.baseline.keys += 1;
        for (self.survival[0..q.losses.len], 0..) |*survivors, i| {
            if (c.loss_mask & (@as(u64, 1) << @as(u6, @intCast(i))) != 0) continue;
            if (h.tier != .zero) continue;
            if (h.use == .data) survivors.data = true else survivors.key = true;
        }
        self.holders[self.count] = c.holder;
        self.count += 1;
    }

    fn assess(self: Placement, p: Policy, q: Request) Assessment {
        const b = self.baseline;
        var result: Assessment = .{ .counts = b, .status = .sufficient };
        if (b.copies < p.min_copies or b.trusted < p.min_trusted or b.sites < p.min_sites or
            b.keys < p.min_key_paths or (p.durable_suspect and b.law_receipts < 2)) result.status = .baseline_shortfall;
        for (self.survival[0..q.losses.len], q.losses) |survivors, loss| {
            if (survivors.data and (p.encoding == .plain or survivors.key)) continue;
            if (result.failed_loss == null or idLess({}, loss.id, result.failed_loss.?)) result.failed_loss = loss.id;
        }
        if (result.status == .sufficient and result.failed_loss != null) result.status = .loss_shortfall;
        return result;
    }

    fn gain(self: Placement, c: Candidate, p: Policy, q: Request) usize {
        const h = c.holder.*;
        if (self.conflicts(h)) return 0;
        const b = self.baseline;
        var score: usize = 0;
        if (h.use == .data) {
            score += @intFromBool(b.copies < p.min_copies);
            score += @intFromBool(b.trusted < p.min_trusted and h.tier == .zero);
            score += @intFromBool(b.sites < p.min_sites and self.newSite(h));
            score += @intFromBool(p.durable_suspect and b.law_receipts < 2 and h.tier == .zero and h.use.data.law_capable);
        } else score += @intFromBool(b.keys < p.min_key_paths);
        if (h.tier != .zero) return score;
        for (self.survival[0..q.losses.len], 0..) |survivors, i| {
            if (c.loss_mask & (@as(u64, 1) << @as(u6, @intCast(i))) != 0) continue;
            score += @intFromBool(if (h.use == .data) !survivors.data else !survivors.key);
        }
        return score;
    }
};

fn findId(ids: []const Id, id: Id) bool {
    for (ids) |other| if (std.meta.eql(id, other)) return true;
    return false;
}

/// Greedily cover unmet baseline and explicit-loss requirements. Rendezvous
/// rank breaks equal gain, and node ID breaks equal rank. Infeasible and
/// incompletely searched combinations both return a shortfall, never a weaker
/// policy. The candidate, scenario and selected-set bounds cap this search.
pub fn select(inventory: Inventory, p: Policy, q: Request) !Decision {
    try validate(inventory, p, q);
    var result: Decision = .{
        .inventory_version = inventory.version,
        .policy = p,
        .reference = q.reference,
        .previous_count = q.previous.len,
        .previous = @splat(zero),
    };
    @memcpy(result.previous[0..q.previous.len], q.previous);
    std.mem.sort(Id, result.previous[0..q.previous.len], {}, idLess);
    var scratch: [max_inventory]Candidate = undefined;
    const candidates = scratch[0..inventory.holders.len];
    for (inventory.holders, candidates) |*h, *c| c.* = Candidate.init(h, p, q);
    std.mem.sort(Candidate, candidates, {}, Candidate.earlier);
    var placement: Placement = .{};
    while (placement.count < max_selected) {
        var best: ?Candidate = null;
        var gain: usize = 0;
        for (candidates) |c| {
            if (c.reason != null) continue;
            const improvement = placement.gain(c, p, q);
            if (improvement <= gain) continue;
            gain = improvement;
            best = c;
        }
        const next = best orelse break;
        result.selected[placement.count] = next.holder.id;
        const law = next.holder.use == .data and next.holder.use.data.law_capable;
        placement.take(next, q, law);
    }
    result.count = placement.count;
    result.prospective = placement.assess(p, q);
    for (candidates) |c| {
        if (findId(result.selected[0..result.count], c.holder.id)) continue;
        const reason = c.reason orelse if (placement.conflicts(c.holder.*))
            Reason.correlated
        else if (result.count == max_selected and result.prospective.status != .sufficient)
            Reason.selection_limit
        else
            Reason.not_needed;
        result.rejected[result.rejected_count] = .{ .id = c.holder.id, .reason = reason };
        result.rejected_count += 1;
    }
    std.mem.sort(Rejection, result.rejected[0..result.rejected_count], {}, Candidate.byId);
    return result;
}

fn attested(h: Holder, p: Policy, q: Request) ?Verified {
    const evidence = h.verified orelse return null;
    if (!std.meta.eql(evidence.holder, h.id) or !std.meta.eql(evidence.reference, q.reference) or
        evidence.inventory_version != q.inventory_version or !std.meta.eql(evidence.policy_id, p.id) or
        evidence.policy_version != p.version or evidence.observed_at > q.now or
        q.now - evidence.observed_at > p.max_verification_age or
        (evidence.kind == .full_copy) != (h.use == .data)) return null;
    return evidence;
}

/// Evaluate a concrete placement under the unchanged policy and inventory.
/// Count only fresh, exact receipt projections. Missing or stale evidence can
/// yield a shortfall even for a fully feasible prospective plan.
pub fn evaluate(inventory: Inventory, p: Policy, q: Request, selected: []const Id) !Assessment {
    if (selected.len > max_selected) return error.LimitExceeded;
    try validate(inventory, p, q);
    var structural: Placement = .{};
    var verified: Placement = .{};
    for (selected) |id| {
        const holder = for (inventory.holders) |*h| {
            if (std.meta.eql(h.id, id)) break h;
        } else return error.IneligibleSelection;
        const candidate = Candidate.init(holder, p, q);
        if (candidate.reason != null or structural.conflicts(holder.*)) return error.IneligibleSelection;
        structural.take(candidate, q, false);
        if (attested(holder.*, p, q)) |evidence| {
            const law = evidence.law_receipt and holder.use == .data and holder.use.data.law_capable;
            verified.take(candidate, q, law);
        }
    }
    return verified.assess(p, q);
}

const e = std.testing;
const fixture_key: Id = @splat(81);
const fixture_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };

fn physical(parent: u8, controller: u8, site: u8) Physical {
    return .{ .parent = @splat(parent), .controller = @splat(controller), .site = @splat(site) };
}

fn fixtureData(node: u8, location: Physical, tier: Tier) Holder {
    return .{
        .id = @splat(node),
        .physical = location,
        .enrolled = true,
        .classes = Class.public.bit() | Class.scoped.bit() | Class.private.bit(),
        .tier = tier,
        .durable = true,
        .isolated = true,
        .use = .{ .data = .{ .capacity = 100, .sealed_per_holder = true, .law_capable = true } },
    };
}

fn fixtureKey(node: u8, location: Physical, recovery_domain: u8) Holder {
    var h = fixtureData(node, location, .zero);
    h.use = .{ .key = .{ .key_id = fixture_key, .version = 1, .recovery_domain = @splat(recovery_domain) } };
    return h;
}

fn fixturePolicy(losses: []const Loss, encoding: Encoding) !Policy {
    return .{
        .id = @splat(11),
        .version = 2,
        .scope = fixture_scope,
        .owner = @splat(12),
        .class = if (encoding == .plain) .public else .private,
        .encoding = encoding,
        .min_copies = 2,
        .min_trusted = 1,
        .min_sites = 1,
        .min_key_paths = if (encoding == .plain) 0 else 1,
        .max_verification_age = 10,
        .loss_set = try lossDigest(losses),
    };
}

fn fixtureRequest(p: Policy, losses: []const Loss) Request {
    return .{
        .reference = .{
            .scope = p.scope,
            .root = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(16)),
            .generation = 5,
            .length = 100,
            .class = p.class,
            .encoding = p.encoding,
            .key = if (p.encoding == .sealed) fixture_key else null,
            .key_version = if (p.encoding == .sealed) 1 else 0,
            .representation = if (p.encoding == .sealed) @splat(22) else zero,
        },
        .owner = p.owner,
        .inventory_version = 7,
        .policy_id = p.id,
        .policy_version = p.version,
        .policy_floor = p.version,
        .now = 70,
        .losses = losses,
    };
}

fn confirm(holders: []Holder, q: Request) void {
    for (holders) |*h| {
        h.verified = .{
            .holder = h.id,
            .reference = q.reference,
            .inventory_version = q.inventory_version,
            .policy_id = q.policy_id,
            .policy_version = q.policy_version,
            .observed_at = q.now,
            .kind = if (h.use == .data) .full_copy else .key_recovery,
            .law_receipt = h.use == .data,
        };
    }
}

fn rejected(decision: Decision, node: u8, reason: Reason) !void {
    const id: Id = @splat(node);
    for (decision.rejected[0..decision.rejected_count]) |item| {
        if (std.meta.eql(id, item.id)) {
            try e.expectEqual(reason, item.reason);
            return;
        }
    }
    return error.TestExpectedRejection;
}

test "custody placement VMs on one controller and unknown topology do not make independent copies" {
    const lost: Loss = .{ .id = @splat(1), .targets = &.{.{ .domain = .controller, .id = @splat(31) }} };
    const p = try fixturePolicy(&.{lost}, .plain);
    const q = fixtureRequest(p, &.{lost});
    var holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(21, 31, 41), .zero),
        fixtureData(3, physical(22, 31, 41), .zero),
        fixtureData(4, physical(0, 0, 41), .zero),
        fixtureData(5, physical(24, 34, 44), .zero),
        fixtureData(6, physical(25, 35, 45), .zero),
    };
    holders[4].use.data.capacity -= 1;
    holders[5].classes = Class.private.bit();
    const inventory: Inventory = .{ .version = q.inventory_version, .holders = &holders };
    const result = try select(inventory, p, q);
    try e.expectEqual(1, result.count);
    try e.expectEqual(.baseline_shortfall, result.prospective.status);
    try e.expectEqual(lost.id, result.prospective.failed_loss.?);
    try rejected(result, 4, .unknown_topology);
    try rejected(result, 5, .capacity);
    try rejected(result, 6, .class_denied);

    confirm(&holders, q);
    try e.expectError(error.IneligibleSelection, evaluate(inventory, p, q, &.{ holders[0].id, holders[2].id }));
    holders[2].physical.site = @splat(42);
    try e.expectError(error.InvalidTopology, select(inventory, p, q));
}

test "custody placement matching verification is required and one shared key path fails" {
    const loss_set = [_]Loss{
        .{ .id = @splat(1), .targets = &.{.{ .domain = .site, .id = @splat(41) }} },
        .{ .id = @splat(2), .targets = &.{.{ .domain = .key_recovery, .id = @splat(51) }} },
        .{ .id = @splat(3), .targets = &.{.{ .domain = .key_recovery, .id = @splat(52) }} },
    };
    const p = try fixturePolicy(&loss_set, .sealed);
    const q = fixtureRequest(p, &loss_set);
    var holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(22, 32, 42), .zero),
        fixtureKey(3, physical(23, 33, 43), 51),
        fixtureKey(4, physical(24, 34, 44), 51),
        fixtureKey(5, physical(25, 35, 45), 52),
    };
    const inventory: Inventory = .{ .version = q.inventory_version, .holders = &holders };
    holders[4].enrolled = false;
    const bad = try select(inventory, p, q);
    try e.expectEqual(.loss_shortfall, bad.prospective.status);
    try e.expectEqual(loss_set[1].id, bad.prospective.failed_loss.?);
    try e.expectEqual(1, bad.prospective.counts.keys);

    holders[4].enrolled = true;
    const plan = try select(inventory, p, q);
    try e.expectEqual(.sufficient, plan.prospective.status);
    try e.expectEqual(.baseline_shortfall, (try evaluate(inventory, p, q, plan.selected[0..plan.count])).status);
    confirm(&holders, q);
    const good = try evaluate(inventory, p, q, plan.selected[0..plan.count]);
    try e.expectEqual(.sufficient, good.status);
    try e.expectEqual(2, good.counts.keys);

    holders[4].verified.?.observed_at -= p.max_verification_age + 1;
    const stale = try evaluate(inventory, p, q, plan.selected[0..plan.count]);
    try e.expectEqual(.loss_shortfall, stale.status);
    try e.expectEqual(loss_set[1].id, stale.failed_loss.?);
    confirm(&holders, q);
    holders[4].verified.?.reference.generation += 1;
    try e.expectEqual(.loss_shortfall, (try evaluate(inventory, p, q, plan.selected[0..plan.count])).status);
    holders[4].blind = true;
    try rejected(try select(inventory, p, q), 5, .key_denied);
}

test "custody placement loss of whole sites also removes all virtual holders" {
    const one = [_]Target{.{ .domain = .site, .id = @splat(41) }};
    const both = [_]Target{
        .{ .domain = .site, .id = @splat(41) },
        .{ .domain = .site, .id = @splat(42) },
    };
    const losses = [_]Loss{ .{ .id = @splat(1), .targets = &one }, .{ .id = @splat(2), .targets = &both } };
    var p = try fixturePolicy(&losses, .plain);
    p.min_sites = 2;
    p.allow_volunteers = true;
    const q = fixtureRequest(p, &losses);
    var holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(22, 32, 41), .zero),
        fixtureData(3, physical(23, 33, 42), .zero),
        fixtureData(4, physical(24, 34, 43), .volunteer),
        fixtureData(5, physical(25, 35, 44), .zero),
    };
    confirm(&holders, q);
    var inventory: Inventory = .{ .version = q.inventory_version, .holders = holders[0..4] };
    const bad = try select(inventory, p, q);
    try e.expectEqual(.loss_shortfall, bad.prospective.status);
    try e.expectEqual(losses[1].id, bad.prospective.failed_loss.?);
    const volunteered = [_]Id{ holders[0].id, holders[2].id, holders[3].id };
    try e.expectEqual(.loss_shortfall, (try evaluate(inventory, p, q, &volunteered)).status);

    inventory.holders = &holders;
    const plan = try select(inventory, p, q);
    try e.expect(findId(plan.selected[0..plan.count], holders[4].id));
    try e.expectEqual(.sufficient, (try evaluate(inventory, p, q, plan.selected[0..plan.count])).status);
}

test "custody placement reordering inventory and loss sets preserves decisions" {
    const targets = [_]Target{
        .{ .domain = .site, .id = @splat(41) },
        .{ .domain = .controller, .id = @splat(32) },
    };
    const reversed = [_]Target{ targets[1], targets[0] };
    const loss: Loss = .{ .id = @splat(1), .targets = &targets };
    const other: Loss = .{ .id = @splat(2), .targets = &.{.{ .domain = .parent, .id = @splat(23) }} };
    const losses = [_]Loss{ loss, other };
    const other_order = [_]Loss{ other, .{ .id = loss.id, .targets = &reversed } };
    const p = try fixturePolicy(&losses, .plain);
    var q = fixtureRequest(p, &losses);
    const holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(22, 32, 42), .zero),
        fixtureData(3, physical(23, 33, 43), .zero),
        fixtureData(4, physical(24, 34, 44), .zero),
        fixtureData(5, physical(25, 35, 45), .zero),
    };
    const inventory: Inventory = .{ .version = 7, .holders = &holders };
    q.previous = &.{ holders[1].id, holders[0].id };
    const first = try select(inventory, p, q);
    try e.expectEqual(.sufficient, first.prospective.status);
    const shuffled = [_]Holder{ holders[2], holders[4], holders[1], holders[0], holders[3] };
    q.previous = &.{ holders[0].id, holders[1].id };
    q.losses = &other_order;
    try e.expectEqualDeep(first, try select(.{ .version = 7, .holders = &shuffled }, p, q));

    q.losses = &.{loss};
    try e.expectError(error.StalePolicy, select(inventory, p, q));
    q.losses = &losses;
    q.inventory_version += 1;
    try e.expectError(error.StaleInventory, select(inventory, p, q));
    q.inventory_version = 7;
    q.policy_floor += 1;
    try e.expectError(error.StalePolicy, select(inventory, p, q));
    q.policy_floor = p.version;
    q.reference.scope.tenant_id[0] ^= 0xff;
    try e.expectError(error.WrongReference, select(inventory, p, q));
}

test "custody placement blind holders cannot hold plaintext or share secrets" {
    var p = try fixturePolicy(&.{}, .plain);
    var q = fixtureRequest(p, &.{});
    var holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(22, 32, 42), .zero),
        fixtureKey(3, physical(23, 33, 41), 51),
    };
    holders[1].blind = true;
    const inventory: Inventory = .{ .version = q.inventory_version, .holders = &holders };
    const plain = try select(inventory, p, q);
    try rejected(plain, 2, .plaintext_on_blind);
    try rejected(plain, 3, .key_denied);
    try e.expectEqual(.baseline_shortfall, plain.prospective.status);

    p = try fixturePolicy(&.{}, .sealed);
    q = fixtureRequest(p, &.{});
    try e.expectError(error.IneligibleSelection, evaluate(inventory, p, q, &.{ holders[0].id, holders[2].id }));
    holders[2].physical.site = @splat(43);
    holders[1].isolated = false;
    const unisolated = try select(inventory, p, q);
    try rejected(unisolated, 2, .isolation_required);
    try e.expectEqual(.baseline_shortfall, unisolated.prospective.status);
    holders[1].isolated = true;
    try e.expectEqual(.sufficient, (try select(inventory, p, q)).prospective.status);
}

test "custody placement durable-suspect requires two verified trusted law receipts" {
    const losses = [_]Loss{.{ .id = @splat(1), .targets = &.{.{ .domain = .site, .id = @splat(41) }} }};
    var p = try fixturePolicy(&losses, .plain);
    p.min_trusted = 2;
    p.min_sites = 2;
    p.allow_volunteers = true;
    p.durable_suspect = true;
    const q = fixtureRequest(p, &losses);
    var holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(22, 32, 42), .zero),
        fixtureData(3, physical(23, 33, 43), .volunteer),
    };
    confirm(&holders, q);
    const inventory: Inventory = .{ .version = q.inventory_version, .holders = &holders };
    const plan = try select(inventory, p, q);
    try e.expectEqual(.sufficient, plan.prospective.status);
    try e.expectEqual(2, (try evaluate(inventory, p, q, plan.selected[0..plan.count])).counts.law_receipts);

    holders[1].verified.?.law_receipt = false;
    const claimed = [_]Id{ holders[0].id, holders[1].id, holders[2].id };
    const assessment = try evaluate(inventory, p, q, &claimed);
    try e.expectEqual(3, assessment.counts.copies);
    try e.expectEqual(1, assessment.counts.law_receipts);
    try e.expectEqual(.baseline_shortfall, assessment.status);
}

test "custody placement requires current representation and key version after rewrapping" {
    const p = try fixturePolicy(&.{}, .sealed);
    var q = fixtureRequest(p, &.{});
    var holders = [_]Holder{
        fixtureData(1, physical(21, 31, 41), .zero),
        fixtureData(2, physical(22, 32, 42), .zero),
        fixtureKey(3, physical(23, 33, 43), 51),
    };
    const inventory: Inventory = .{ .version = q.inventory_version, .holders = &holders };
    const selected = [_]Id{ holders[0].id, holders[1].id, holders[2].id };
    confirm(&holders, q);
    try e.expectEqual(.sufficient, (try evaluate(inventory, p, q, &selected)).status);
    q.reference.key_version += 1;
    try rejected(try select(inventory, p, q), 3, .key_denied);
    holders[2].use.key.version += 1;
    try e.expectEqual(.baseline_shortfall, (try evaluate(inventory, p, q, &selected)).status);
    confirm(&holders, q);
    q.reference.representation[0] ^= 1;
    try e.expectEqual(.baseline_shortfall, (try evaluate(inventory, p, q, &selected)).status);
    confirm(&holders, q);
    try e.expectEqual(.sufficient, (try evaluate(inventory, p, q, &selected)).status);
}
