//! Trusted registrar for prospective RU-13 placement decisions. A record is
//! a reproducible plan, including shortfalls. It confers no custody credit.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const arena = @import("arena.zig");
const placement = @import("custody_placement.zig");
const record = @import("custody_record.zig");
const prefix = "\x00rural/placement/1/";
const Key = [prefix.len + 16 + 34 + 8]u8;
var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

pub const Inputs = struct {
    inventory: placement.Inventory,
    policy: placement.Policy,
    request: placement.Request,

    fn key(self: Inputs) Key {
        const ref = self.request.reference;
        return prefix.* ++ self.policy.id ++ ref.root ++ @import("transaction_records.zig").seqKey(ref.generation);
    }
};

pub const Prior = struct { sequence: u64, inputs: Inputs };
pub const Entry = struct { decision: placement.Decision, address: t.Hash };

/// Trusted host checks current enrollment, topology, owner, floors and
/// approval of the exact decision address. The callback runs under the
/// domain mutex. Never perform blocking I/O or reenter the store from it.
pub const Authority = struct {
    context: *anyopaque,
    current: *const fn (*anyopaque, t.Id, t.Scope, t.Hash) bool,
};

const Gate = struct {
    original: ?tx.Policy,
    authority: Authority,
    address: t.Hash,

    fn allow(ctx: *anyopaque, client: t.Id, request: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (self.original) |base| if (!base.allow(base.context, client, request)) return false;
        return self.authority.current(self.authority.context, client, request.scope(), self.address);
    }

    fn stage(ctx: *anyopaque, client: t.Id, count: usize) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        const base = self.original orelse return true;
        const meter = base.allow_stage orelse return false;
        return meter(base.context, client, count);
    }

    fn inspect(ctx: *anyopaque, client: t.Id) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        const base = self.original orelse return true;
        const permit = base.allow_inspect orelse return false;
        return permit(base.context, client);
    }
};

// Holder order and transient evidence are not inventory attributes. A
// version must identify a single physical topology and capability set.
fn sameTopology(left: placement.Inventory, right: placement.Inventory) bool {
    if (left.holders.len != right.holders.len) return false;
    for (left.holders) |prior| {
        for (right.holders) |now| {
            if (!std.meta.eql(prior.id, now.id)) continue;
            var old = prior;
            var current = now;
            old.verified = null;
            current.verified = null;
            if (!std.meta.eql(old, current)) return false;
            break;
        } else return false;
    }
    return true;
}

pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,
    authority: Authority,

    fn check(self: Journal, inputs: Inputs) !void {
        if (!self.access.maintain or !self.access.scope.eql(inputs.policy.scope) or
            !self.access.scope.eql(inputs.request.reference.scope)) return error.AccessDenied;
    }

    /// Recompute an historical plan from independent inputs. This says
    /// nothing about whether the plan is still current or was ever executed.
    pub fn historical(self: Journal, sequence: u64, inputs: Inputs) !Entry {
        try self.check(inputs);
        if (sequence == 0) return error.InvalidSequence;
        const name = inputs.key();
        const raw = try self.store.factPayload(self.access, &name, sequence, record.max_bytes);
        defer self.store.a.free(raw);
        return .{
            .decision = try record.verify(inputs.inventory, inputs.policy, inputs.request, raw),
            .address = arena.blake3Multihash(raw),
        };
    }

    /// Only a still-current plan may be used for a custody assessment.
    /// The caller serializes the authority and external evidence through
    /// that assessment. The exact head is read again at the end.
    pub fn current(self: Journal, sequence: u64, inputs: Inputs) !Entry {
        const entry = try self.historical(sequence, inputs);
        const key = inputs.key();
        var gate: Gate = .{ .original = self.access.policy, .authority = self.authority, .address = entry.address };
        var caller = self.access;
        caller.policy = .{ .context = &gate, .allow = Gate.allow, .allow_inspect = Gate.inspect };
        const value = try self.store.boundPayload(caller, &key, sequence, entry.address, record.max_bytes);
        defer self.store.a.free(value);
        return entry;
    }

    /// Compare the exact predecessor and publish the head, stream entry
    /// and replay receipt in the same decision. Admission is also required
    /// for retries. Preserve the original inputs and serial through loss.
    pub fn publish(self: Journal, inputs: Inputs, prior: ?Prior, serial: u64) !tx.Result {
        try self.check(inputs);
        const name = inputs.key();
        const q = inputs.request;
        var storage: [record.max_bytes]u8 = undefined;
        const raw = try record.encode(inputs.inventory, inputs.policy, q, &storage);
        const address = arena.blake3Multihash(raw);
        var expected: t.Expected = .{ .key = &name, .generation = 0 };
        if (prior) |previous| {
            const old = previous.inputs;
            if (!std.meta.eql(old.key(), name) or !std.meta.eql(old.policy.owner, inputs.policy.owner) or
                old.request.reference.length != q.reference.length or old.request.reference.class != q.reference.class)
                return error.WrongPredecessor;
            if (old.inventory.version > inputs.inventory.version or old.policy.version > inputs.policy.version or
                old.request.policy_floor > q.policy_floor or old.request.now > q.now) return error.StalePlan;
            const entry = try self.historical(previous.sequence, old);
            if (old.inventory.version == inputs.inventory.version and !sameTopology(old.inventory, inputs.inventory))
                return error.InventoryConflict;
            if (old.policy.version == inputs.policy.version and !std.meta.eql(old.policy, inputs.policy))
                return error.PolicyConflict;
            const plan = &entry.decision;
            if (q.previous.len != plan.count) return error.WrongPredecessor;
            for (plan.selected[0..plan.count]) |id| {
                for (q.previous) |prev| {
                    if (std.meta.eql(prev, id)) break;
                } else return error.WrongPredecessor;
            }
            expected.generation = previous.sequence;
            expected.address = entry.address;
        } else if (q.previous.len != 0) return error.WrongPredecessor;
        const sequence = try std.math.add(u64, expected.generation, 1);
        var gate: Gate = .{ .original = self.access.policy, .authority = self.authority, .address = address };
        var caller = self.access;
        caller.registrar = &token;
        caller.policy = .{ .context = &gate, .allow = Gate.allow, .allow_stage = Gate.stage };
        return self.store.commitWithReply(caller, .{
            .scope = caller.scope,
            .epoch = caller.epoch,
            .client = caller.client,
            .serial = serial,
            .expected = &.{expected},
            .writes = &.{.{ .key = &name, .address = address }},
            .facts = &.{.{ .stream = &name, .sequence = sequence, .kind = 1, .schema = 1, .payload = address }},
            .reply = address,
        }, raw);
    }
};

const e = std.testing;
const fixture_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = fixture_scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const fixture_access: tx.Access = .{ .scope = fixture_scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
fn fixtureHolder(id: u8) placement.Holder {
    return .{
        .id = @splat(id),
        .physical = .{ .parent = @splat(id), .controller = @splat(id), .site = @splat(id) },
        .enrolled = true,
        .classes = placement.Class.public.bit(),
        .tier = .zero,
        .durable = true,
        .use = .{ .data = .{ .capacity = 1000 } },
    };
}
fn fixture(holders: []const placement.Holder) !Inputs {
    const p: placement.Policy = .{
        .id = @splat(6),
        .version = 1,
        .owner = @splat(7),
        .scope = fixture_scope,
        .class = .public,
        .encoding = .plain,
        .min_copies = 2,
        .min_trusted = 2,
        .min_sites = 2,
        .min_key_paths = 0,
        .max_verification_age = 10,
        .loss_set = try placement.lossDigest(&.{}),
    };
    return .{
        .policy = p,
        .inventory = .{ .version = 1, .holders = holders },
        .request = .{ .reference = .{ .scope = fixture_scope, .class = .public, .encoding = .plain, .root = arena.blake3Multihash("root"), .length = 70, .generation = 3 }, .owner = p.owner, .inventory_version = 1, .policy_id = p.id, .policy_version = 1, .policy_floor = 1, .now = 10, .losses = &.{} },
    };
}
const Witness = struct {
    allowed: bool = true,
    fn current(ctx: *anyopaque, who: t.Id, scope: t.Scope, _: t.Hash) bool {
        const self: *Witness = @ptrCast(@alignCast(ctx));
        return self.allowed and scope.eql(fixture_scope) and std.meta.eql(who, fixture_access.client);
    }
    fn registrar(self: *Witness, store: *tx.Store) Journal {
        return .{ .store = store, .access = fixture_access, .authority = .{ .context = self, .current = current } };
    }
    fn cut(_: *anyopaque, step: @import("transaction_slots.zig").Step) !void {
        if (step == .directory_sync) return error.Injected;
    }
};
test "custody journal persists input topology, verifies the previous selection and resumes a lost answer" {
    const a = e.allocator;
    const io = e.io;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "plans", config, &.{});
    const holders = [_]placement.Holder{ fixtureHolder(8), fixtureHolder(9) };
    const first = try fixture(holders[0..1]);
    var second = try fixture(&holders);
    second.inventory.version = 2;
    second.request.inventory_version = 2;
    second.request.now = 12;
    second.request.previous = &.{holders[0].id};
    const prior: Prior = .{ .sequence = 1, .inputs = first };
    var host: Witness = .{};
    {
        var store = try tx.open(a, io, tmp.dir, "plans", config);
        defer store.close();
        const journal = host.registrar(&store);
        (try journal.publish(first, null, 1)).deinit(a);
        const plan = try journal.historical(1, first);
        try e.expectEqual(.baseline_shortfall, plan.decision.prospective.status);
        var wrong = second;
        wrong.request.previous = &.{holders[1].id};
        try e.expectError(error.WrongPredecessor, journal.publish(wrong, prior, 2));
        wrong = second;
        wrong.request.now = 9;
        try e.expectError(error.StalePlan, journal.publish(wrong, prior, 2));
        wrong = second;
        wrong.inventory.version = 1;
        wrong.request.inventory_version = 1;
        try e.expectError(error.InventoryConflict, journal.publish(wrong, prior, 2));
        wrong = second;
        wrong.policy.max_verification_age += 1;
        try e.expectError(error.PolicyConflict, journal.publish(wrong, prior, 2));
        try e.expectError(error.Corrupt, journal.historical(1, second));
        store.hook = .{ .context = &host, .visit = Witness.cut };
        try e.expectError(error.OutcomeUnknown, journal.publish(second, prior, 2));
    }
    {
        var store = try tx.open(a, io, tmp.dir, "plans", config);
        defer store.close();
        const journal = host.registrar(&store);
        host.allowed = false;
        try e.expectError(error.AccessDenied, journal.publish(second, prior, 2));
        host.allowed = true;
        const replay = try journal.publish(second, prior, 2);
        defer replay.deinit(a);
        try e.expect(replay.replayed);
        const recovered = try journal.historical(2, second);
        try e.expectError(error.CompareFailed, journal.current(1, first));
        try e.expectEqual(recovered.address, (try journal.current(2, second)).address);
        try e.expectEqual(.sufficient, recovered.decision.prospective.status);
        const evaluated = try placement.evaluate(second.inventory, second.policy, second.request, recovered.decision.selected[0..recovered.decision.count]);
        try e.expectEqual(.baseline_shortfall, evaluated.status);
        try e.expectError(error.CompareFailed, journal.publish(second, prior, 3));
        const name = second.key();
        try e.expectError(error.AccessDenied, store.commit(fixture_access, .{
            .scope = fixture_scope,
            .epoch = config.epoch,
            .client = fixture_access.client,
            .serial = 3,
            .expected = &.{.{ .key = &name, .generation = 2, .address = recovered.address }},
            .writes = &.{.{ .key = &name, .address = recovered.address }},
            .reply = recovered.address,
        }));
        try e.expectError(error.AccessDenied, store.commit(fixture_access, .{
            .scope = fixture_scope,
            .epoch = config.epoch,
            .client = fixture_access.client,
            .serial = 3,
            .facts = &.{.{ .stream = &name, .sequence = 3, .kind = 1, .schema = 1, .payload = recovered.address }},
            .reply = recovered.address,
        }));
        try e.expectEqual(2, (try store.frontier(fixture_access, &name)).sequence);
    }
}
