//! RU-18 removal gate for the current format. The host supplies the complete
//! authoritative fleet and required object set from one verified inventory
//! cut. This check grants neither membership nor durable upgrade readiness.
const std = @import("std");
const placement = @import("../storage/custody_placement.zig");

pub const Id = placement.Id;
pub const max_members = placement.max_inventory;
pub const max_objects = 64;
const zero: Id = @splat(0);

pub const Versions = struct {
    min: u16,
    max: u16,

    fn valid(self: Versions) bool {
        return self.min != 0 and self.max >= self.min;
    }

    fn supports(self: Versions, format: u16) bool {
        return self.min <= format and format <= self.max;
    }
};

/// A unique enrolled device and its independently verified failure domains.
/// Keep offline and temporarily staged members in the inventory so their
/// identifiers and physical mappings cannot silently change across objects.
pub const Member = struct {
    id: Id,
    device: Id,
    physical: placement.Physical,
    tier: placement.Tier,
    enrolled: bool,
    available: bool,
    readable: Versions,
    writable: Versions,
};

pub const Object = struct {
    inventory: placement.Inventory,
    policy: placement.Policy,
    request: placement.Request,
    /// Includes already placed copies and any temporary copies the host
    /// independently checked. Selection itself earns no custody credit.
    selected: []const Id,
};

pub const Request = struct {
    inventory_version: u64,
    members: []const Member,
    current: []const Id,
    joint: ?[]const Id = null,
    remove: Id,
    /// Exact format still in use during this rolling restart, before raising
    /// the write floor. Binary or protocol versions may already differ.
    format: u16,
    objects: []const Object,
};

pub const Majority = struct { configured: usize, required: usize, surviving: usize };
pub const Assessment = struct {
    removed_parent: Id,
    current: Majority,
    joint: ?Majority,
    objects_checked: usize,
};

pub fn check(q: Request) !Assessment {
    if (q.format == 0) return error.InvalidFormats;
    if (q.inventory_version == 0 or q.members.len == 0) return error.InvalidInventory;
    if (q.objects.len == 0) return error.MissingCustody;
    if (q.members.len > max_members or q.objects.len > max_objects) return error.LimitExceeded;
    try validateMembers(q.members);
    const removed = findMember(q.members, q.remove) orelse return error.UnknownRemoval;
    if (!removed.enrolled) return error.UnknownRemoval;
    const parent = removed.physical.parent;
    const current = try countMajority(q, q.current, parent);
    const joint = if (q.joint) |voters| try countMajority(q, voters, parent) else null;
    if (current.surviving < current.required) return error.CurrentQuorumShortfall;
    if (joint) |counts| if (counts.surviving < counts.required) return error.JointQuorumShortfall;

    for (q.objects) |object| try checkCustody(q, object, parent);
    return .{ .removed_parent = parent, .current = current, .joint = joint, .objects_checked = q.objects.len };
}

fn validateMembers(members: []const Member) !void {
    for (members, 0..) |member, i| {
        const physical = member.physical;
        if (std.meta.eql(member.id, zero) or std.meta.eql(member.device, zero)) return error.InvalidInventory;
        if (std.meta.eql(physical.parent, zero) or std.meta.eql(physical.controller, zero) or
            std.meta.eql(physical.site, zero)) return error.InvalidTopology;
        if (!member.readable.valid() or !member.writable.valid()) return error.InvalidFormats;
        for (members[0..i]) |earlier| {
            if (std.meta.eql(member.id, earlier.id) or std.meta.eql(member.device, earlier.device)) return error.AliasedIdentity;
            if (std.meta.eql(physical.parent, earlier.physical.parent) and
                !std.meta.eql(physical.controller, earlier.physical.controller)) return error.InvalidTopology;
            if (std.meta.eql(physical.controller, earlier.physical.controller) and
                !std.meta.eql(physical.site, earlier.physical.site)) return error.InvalidTopology;
        }
    }
}

fn countMajority(q: Request, voters: []const Id, removed_parent: Id) !Majority {
    if (voters.len > max_members) return error.LimitExceeded;
    if (voters.len == 0) return error.InvalidConfiguration;
    var counts: Majority = .{ .configured = voters.len, .required = voters.len / 2 + 1, .surviving = 0 };
    var counted_parents: [max_members]Id = undefined;
    for (voters, 0..) |id, i| {
        if (hasId(voters[0..i], id)) return error.InvalidConfiguration;
        const member = findMember(q.members, id) orelse return error.InvalidVoter;
        if (!member.enrolled or member.tier != .zero) return error.InvalidVoter;
        if (std.meta.eql(member.physical.parent, removed_parent) or !member.available or
            !member.readable.supports(q.format) or !member.writable.supports(q.format)) continue;
        const parent = member.physical.parent;
        if (hasId(counted_parents[0..counts.surviving], parent)) continue;
        counted_parents[counts.surviving] = parent;
        counts.surviving += 1;
    }
    return counts;
}

fn checkCustody(q: Request, object: Object, removed_parent: Id) !void {
    if (object.inventory.holders.len > placement.max_inventory or object.selected.len > placement.max_selected)
        return error.LimitExceeded;
    if (object.inventory.version != q.inventory_version) return error.StaleInventory;
    for (object.inventory.holders) |holder| {
        const member = findMember(q.members, holder.id) orelse return error.InvalidCustodyInventory;
        if (!std.meta.eql(member.physical, holder.physical) or member.tier != holder.tier or
            member.enrolled != holder.enrolled) return error.InvalidCustodyInventory;
    }

    var filtered: [placement.max_selected]Id = undefined;
    var count: usize = 0;
    for (object.selected, 0..) |id, i| {
        if (hasId(object.selected[0..i], id)) return error.IneligibleSelection;
        for (object.inventory.holders) |holder| {
            if (std.meta.eql(holder.id, id)) break;
        } else return error.IneligibleSelection;
        const member = findMember(q.members, id) orelse return error.InvalidCustodyInventory;
        if (!member.available or !member.readable.supports(q.format) or
            std.meta.eql(member.physical.parent, removed_parent)) continue;
        filtered[count] = id;
        count += 1;
    }
    // Keep the full inventory when evaluating. A declared loss can still
    // refer to an unavailable or removed holder, while evaluation counts
    // only remaining holders and applies every loss to that post-cut set.
    const result = try placement.evaluate(object.inventory, object.policy, object.request, filtered[0..count]);
    return switch (result.status) {
        .sufficient => {},
        .baseline_shortfall => error.CustodyShortfall,
        .loss_shortfall => error.CustodyLossShortfall,
    };
}

fn findMember(members: []const Member, id: Id) ?*const Member {
    for (members) |*member| if (std.meta.eql(member.id, id)) return member;
    return null;
}

fn hasId(ids: []const Id, wanted: Id) bool {
    for (ids) |id| if (std.meta.eql(id, wanted)) return true;
    return false;
}

const testing = std.testing;
const scope: @import("../storage/transaction_types.zig").Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const version = 7;
const key_id = fixtureId(63);

fn fixtureId(n: u8) Id {
    return @splat(n);
}

fn fixtureMember(node: u8, parent: u8) Member {
    return .{
        .id = fixtureId(node),
        .device = fixtureId(node + 16),
        .physical = .{ .parent = fixtureId(parent), .controller = fixtureId(parent + 80), .site = fixtureId(parent + 120) },
        .tier = .zero,
        .enrolled = true,
        .available = true,
        .readable = .{ .min = 1, .max = 1 },
        .writable = .{ .min = 1, .max = 1 },
    };
}

fn fixtureHolder(member: Member, is_key: bool) placement.Holder {
    return .{
        .id = member.id,
        .physical = member.physical,
        .enrolled = member.enrolled,
        .tier = member.tier,
        .classes = placement.Class.public.bit() | placement.Class.private.bit(),
        .durable = true,
        .isolated = true,
        .use = if (is_key)
            .{ .key = .{ .key_id = key_id, .version = 1, .recovery_domain = member.device } }
        else
            .{ .data = .{ .capacity = 100, .sealed_per_holder = true } },
    };
}

fn fixtureObject(root: u8, encoding: placement.Encoding, inventory: []const placement.Holder, selected: []const Id, losses: []const placement.Loss) !Object {
    const sealed = encoding == .sealed;
    const class: placement.Class = if (sealed) .private else .public;
    return .{
        .inventory = .{ .version = version, .holders = inventory },
        .policy = .{
            .id = fixtureId(61),
            .version = 2,
            .scope = scope,
            .owner = fixtureId(62),
            .class = class,
            .encoding = encoding,
            .min_copies = 2,
            .min_trusted = 2,
            .min_sites = 2,
            .min_key_paths = if (sealed) 2 else 0,
            .max_verification_age = 10,
            .loss_set = try placement.lossDigest(losses),
        },
        .request = .{
            .reference = .{
                .scope = scope,
                .root = [2]u8{ 0x1e, 0x20 } ++ @as([32]u8, @splat(root)),
                .generation = 5,
                .length = 100,
                .class = class,
                .encoding = encoding,
                .key = if (sealed) key_id else null,
                .key_version = if (sealed) 1 else 0,
                .representation = if (sealed) fixtureId(64) else zero,
            },
            .owner = fixtureId(62),
            .inventory_version = version,
            .policy_id = fixtureId(61),
            .policy_version = 2,
            .policy_floor = 2,
            .now = 70,
            .losses = losses,
        },
        .selected = selected,
    };
}

fn confirm(holder: *placement.Holder, object: Object) void {
    holder.verified = .{
        .holder = holder.id,
        .reference = object.request.reference,
        .inventory_version = object.inventory.version,
        .policy_id = object.policy.id,
        .policy_version = object.policy.version,
        .observed_at = object.request.now,
        .kind = if (holder.use == .key) .key_recovery else .full_copy,
    };
}

test "transaction upgrade removal counts both majorities across distinct surviving physical parents and formats" {
    var members = [_]Member{
        fixtureMember(1, 1), fixtureMember(2, 1), fixtureMember(3, 3), fixtureMember(4, 4), fixtureMember(5, 5),
    };
    members[2].readable.max = 2; // upgraded reader still writing format 1
    members[3].readable.max = 2;
    members[3].writable.max = 2;
    var holders = [_]placement.Holder{ fixtureHolder(members[2], false), fixtureHolder(members[3], false) };
    const object = try fixtureObject(40, .plain, &holders, &.{ fixtureId(3), fixtureId(4) }, &.{});
    for (&holders) |*holder| confirm(holder, object);
    var request: Request = .{
        .inventory_version = version,
        .members = &members,
        .current = &.{ fixtureId(1), fixtureId(2), fixtureId(3), fixtureId(4), fixtureId(5) },
        .joint = &.{ fixtureId(1), fixtureId(3), fixtureId(4) },
        .remove = fixtureId(1),
        .format = 1,
        .objects = &.{object},
    };
    const result = try check(request);
    try testing.expectEqualDeep(fixtureId(1), result.removed_parent);
    try testing.expectEqualDeep(Majority{ .configured = 5, .required = 3, .surviving = 3 }, result.current);
    try testing.expectEqualDeep(Majority{ .configured = 3, .required = 2, .surviving = 2 }, result.joint.?);

    const good_joint = request.joint;
    request.joint = &.{ fixtureId(1), fixtureId(2), fixtureId(3) };
    try testing.expectError(error.JointQuorumShortfall, check(request));
    request.joint = good_joint;
    members[4].writable = .{ .min = 2, .max = 2 };
    try testing.expectError(error.CurrentQuorumShortfall, check(request));
    members[4].writable = .{ .min = 1, .max = 1 };
    members[4].available = false;
    try testing.expectError(error.CurrentQuorumShortfall, check(request));
    members[4].available = true;
    members[4].physical = members[3].physical;
    try testing.expectError(error.CurrentQuorumShortfall, check(request));

    request.current = &.{ fixtureId(1), fixtureId(4), fixtureId(5) };
    request.joint = null;
    try testing.expectError(error.CurrentQuorumShortfall, check(request));
    members[4].physical = fixtureMember(5, 5).physical;
    members[4].tier = .volunteer;
    try testing.expectError(error.InvalidVoter, check(request));
    members[4].tier = .zero;
    members[4].enrolled = false;
    try testing.expectError(error.InvalidVoter, check(request));
}

test "transaction upgrade removal requires verified temporary data and key custody for every object and declared loss" {
    var members = [_]Member{
        fixtureMember(1, 1), fixtureMember(2, 1), fixtureMember(3, 3), fixtureMember(4, 4),
        fixtureMember(5, 5), fixtureMember(6, 6), fixtureMember(7, 7),
    };
    var data = [_]placement.Holder{ fixtureHolder(members[1], false), fixtureHolder(members[2], false), fixtureHolder(members[4], false) };
    var sealed = [_]placement.Holder{
        fixtureHolder(members[1], true), fixtureHolder(members[2], false), fixtureHolder(members[3], false),
        fixtureHolder(members[5], true), fixtureHolder(members[6], true),
    };
    // Include the removed parent in the loss so the full inventory must
    // remain present even though no selected holder on it can count.
    const loss: placement.Loss = .{ .id = fixtureId(51), .targets = &.{
        .{ .domain = .parent, .id = fixtureId(1) }, .{ .domain = .node, .id = fixtureId(3) }, .{ .domain = .node, .id = fixtureId(6) },
    } };
    var objects = [_]Object{
        try fixtureObject(40, .plain, &data, &.{ fixtureId(2), fixtureId(3), fixtureId(5) }, &.{}),
        try fixtureObject(41, .sealed, &sealed, &.{ fixtureId(2), fixtureId(3), fixtureId(4), fixtureId(6), fixtureId(7) }, &.{loss}),
    };
    for (data[0..2]) |*holder| confirm(holder, objects[0]);
    for (sealed[0..4]) |*holder| confirm(holder, objects[1]);
    var request: Request = .{
        .inventory_version = version,
        .members = &members,
        .current = &.{ fixtureId(1), fixtureId(3), fixtureId(4) },
        .remove = fixtureId(1),
        .format = 1,
        .objects = &objects,
    };
    try testing.expectError(error.CustodyShortfall, check(request));
    confirm(&data[2], objects[0]);
    request.objects = objects[0..1];
    try testing.expectEqual(1, (try check(request)).objects_checked);
    request.objects = &objects;
    try testing.expectError(error.CustodyShortfall, check(request));

    confirm(&sealed[4], objects[1]);
    try testing.expectEqual(2, (try check(request)).objects_checked);
    sealed[4].verified.?.observed_at = 59;
    try testing.expectError(error.CustodyShortfall, check(request));
    confirm(&sealed[4], objects[1]);
    members[6].available = false;
    try testing.expectError(error.CustodyShortfall, check(request));
    members[6].available = true;
    const independent_path = sealed[4].use.key.recovery_domain;
    sealed[4].use.key.recovery_domain = sealed[3].use.key.recovery_domain;
    try testing.expectError(error.IneligibleSelection, check(request));
    sealed[4].use.key.recovery_domain = independent_path;
    const both_keys: placement.Loss = .{ .id = fixtureId(52), .targets = &.{
        .{ .domain = .node, .id = fixtureId(6) }, .{ .domain = .node, .id = fixtureId(7) },
    } };
    objects[1].request.losses = &.{both_keys};
    objects[1].policy.loss_set = try placement.lossDigest(&.{both_keys});
    try testing.expectError(error.CustodyLossShortfall, check(request));
}

test "transaction upgrade removal refuses empty evidence and aliased custody inventory" {
    var members = [_]Member{ fixtureMember(1, 1), fixtureMember(2, 2), fixtureMember(3, 3) };
    var holders = [_]placement.Holder{ fixtureHolder(members[1], false), fixtureHolder(members[2], false) };
    const object = try fixtureObject(40, .plain, &holders, &.{ fixtureId(2), fixtureId(3) }, &.{});
    for (&holders) |*holder| confirm(holder, object);
    var request: Request = .{
        .inventory_version = version,
        .members = &members,
        .current = &.{ fixtureId(1), fixtureId(2), fixtureId(3) },
        .remove = fixtureId(1),
        .format = 1,
        .objects = &.{},
    };
    try testing.expectError(error.MissingCustody, check(request));
    request.objects = &.{object};
    request.current = &.{};
    try testing.expectError(error.InvalidConfiguration, check(request));
    request.current = &.{ fixtureId(1), fixtureId(2), fixtureId(3) };
    members[2].device = members[1].device;
    try testing.expectError(error.AliasedIdentity, check(request));
    members[2].device = fixtureMember(3, 3).device;
    members[2].readable = .{ .min = 2, .max = 2 };
    request.current = &.{fixtureId(2)};
    try testing.expectError(error.CustodyShortfall, check(request));
    members[2].readable = .{ .min = 1, .max = 1 };
    holders[1].physical = fixtureMember(3, 9).physical;
    try testing.expectError(error.InvalidCustodyInventory, check(request));
}
