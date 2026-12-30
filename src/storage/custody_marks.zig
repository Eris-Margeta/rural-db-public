//! Current local, copied and recoverable observations over one recorded
//! placement decision. Input health and prefilled inventory flags confer no
//! credit. Recompute whenever evidence, enrollment, policy or topology changes.
const std = @import("std");
const journal = @import("custody_journal.zig");
const placement = @import("custody_placement.zig");
const receipts = @import("custody_receipts.zig");
const check = @import("replica_check.zig");
const Id = placement.Id;

pub const Context = struct {
    /// Trusted, independently verified current enrollment. The host supplies
    /// the class-bit assignment and physical mapping of the active inventory.
    admission: check.InForce,
    stamp: check.TableStamp,
    devices: []const receipts.Device,
    class_bit: u6,
    now: u64,
    local_holder: Id,
    evidence: receipts.Evidence,
};

pub const Marks = struct {
    plan: [34]u8,
    sequence: u64,
    observed_at: u64,
    local: bool,
    copied: bool,
    /// True only for the specific, nonempty loss set in this policy.
    recoverable: bool,
    assessment: placement.Assessment,
};

fn lookup(context: Context, id: Id) !receipts.Device {
    var found: ?receipts.Device = null;
    for (context.devices) |device| {
        if (!std.meta.eql(device.holder, id)) continue;
        if (found != null) return error.DuplicateMapping;
        found = device;
    }
    const selected = found orelse return error.UnmappedHolder;
    const row = context.admission.find(selected.node) orelse return error.NodeNotEnrolled;
    if (row.classes & (@as(u64, 1) << context.class_bit) == 0) return error.ClassDenied;
    if (row.role == .witness) return error.IneligibleHolder;
    return selected;
}

/// Keep current enrollment, input versions and local evidence stable under
/// a host guard. Only a selected, actively confirmed holder can count.
/// An absent statement leaves a shortfall. A forged or conflicting one
/// invalidates this entire observation rather than silently dropping it.
pub fn assess(
    registry: journal.Journal,
    sequence: u64,
    inputs: journal.Inputs,
    context: Context,
    statements: []const receipts.Signed,
) !Marks {
    const p = inputs.policy;
    var q = inputs.request;
    if (context.now < q.now) return error.StaleObservation;
    if (context.devices.len > placement.max_inventory or statements.len > placement.max_selected or
        inputs.inventory.holders.len > placement.max_inventory) return error.LimitExceeded;
    if (!std.meta.eql(context.stamp, check.TableStamp.fromTable(context.admission)) or
        !std.meta.eql(context.admission.table.storeId(), p.scope.store_id)) return error.StaleEnrollment;
    const plan = try registry.current(sequence, inputs);
    const selected = plan.decision.selected[0..plan.decision.count];
    var storage: [placement.max_inventory]placement.Holder = undefined;
    const holders = storage[0..inputs.inventory.holders.len];
    @memcpy(holders, inputs.inventory.holders);
    for (holders) |*holder| holder.verified = null;
    var local = false;
    for (statements, 0..) |signed, i| {
        const id = signed.statement.device.holder;
        for (selected) |candidate| {
            if (std.meta.eql(candidate, id)) break;
        } else return error.UnselectedHolder;
        const device = try lookup(context, id);
        // Reject multiple names mapped to a single enrolled physical device
        // even if the topology projections disagree about its parent.
        for (statements[0..i]) |earlier| {
            const previous = earlier.statement.device;
            if (std.meta.eql(previous.holder, id) or previous.node.eql(device.node) or
                std.meta.eql(previous.machine, device.machine) or std.meta.eql(previous.key, device.key))
                return error.DuplicateDevice;
        }
        const holder = for (holders) |*candidate| {
            if (std.meta.eql(candidate.id, id)) break candidate;
        } else return error.UnselectedHolder;
        const kind: receipts.Kind = if (holder.use == .key) .key_recovery else .full_copy;
        holder.verified = try receipts.verify(.{
            .reference = q.reference,
            .selected = device,
            .enrollment = context.admission,
            .current_table = context.stamp,
            .inventory_version = inputs.inventory.version,
            .policy_id = p.id,
            .policy_version = p.version,
            .now = context.now,
            .max_age = p.max_verification_age,
            .kind = kind,
        }, signed, context.evidence);
        if (kind == .full_copy and std.meta.eql(context.local_holder, id)) local = true;
    }
    q.now = context.now;
    const result = try placement.evaluate(.{ .version = inputs.inventory.version, .holders = holders }, p, q, selected);
    // Removing only an unrelated or ineligible machine proves nothing
    // about recovery from the loss of an actual trusted copy.
    const covers_copy = coversTrustedCopy(holders, q.losses);
    const last = try registry.current(sequence, inputs);
    if (!std.meta.eql(last.address, plan.address)) return error.StalePlan;
    return .{
        .plan = last.address,
        .sequence = sequence,
        .observed_at = context.now,
        .local = local,
        .copied = result.counts.copies >= 2,
        .recoverable = result.status == .sufficient and result.counts.trusted >= 2 and covers_copy,
        .assessment = result,
    };
}

fn coversTrustedCopy(holders: []const placement.Holder, losses: []const placement.Loss) bool {
    for (holders) |h| {
        if (h.verified == null or h.use != .data or h.tier != .zero) continue;
        for (losses) |loss| {
            for (loss.targets) |target| if (placement.affected(h, target)) return true;
        }
    }
    return false;
}

const tx = @import("transaction_commit.zig");
const fixture = @import("replica_codec_test.zig");
const e = std.testing;
const Proof = struct {
    current_ok: bool = true,
    lose_authority: bool = false,
    fn current(ptr: *anyopaque, _: Id, _: tx.types.Scope, _: tx.types.Hash) bool {
        const self: *Proof = @ptrCast(@alignCast(ptr));
        return self.current_ok;
    }
    fn confirm(ptr: *anyopaque, s: receipts.Statement) !receipts.Confirmation {
        const self: *Proof = @ptrCast(@alignCast(ptr));
        if (self.lose_authority) self.current_ok = false;
        return .{ .full_copy = .{ .bytes = s.reference.length, .closure_verified = true, .durable = true } };
    }
};
fn testHolder(id: u8) placement.Holder {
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

test "custody marks use the current durable plan and independently verified devices only" {
    const a = e.allocator;
    const io = e.io;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const scope: tx.types.Scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
    const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
    try tx.create(a, io, tmp.dir, "marks", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "marks", config);
    defer store.close();
    var proof: Proof = .{};
    const registry: journal.Journal = .{
        .store = &store,
        .access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true },
        .authority = .{ .context = &proof, .current = Proof.current },
    };
    var holders = [_]placement.Holder{ testHolder(11), testHolder(12) };
    const losses = [_]placement.Loss{
        .{ .id = @splat(1), .targets = &.{.{ .domain = .site, .id = holders[0].physical.site }} },
        .{ .id = @splat(2), .targets = &.{.{ .domain = .site, .id = holders[1].physical.site }} },
    };
    const p: placement.Policy = .{
        .id = @splat(6),
        .version = 1,
        .owner = @splat(7),
        .scope = scope,
        .class = .public,
        .encoding = .plain,
        .min_copies = 2,
        .min_trusted = 2,
        .min_sites = 2,
        .min_key_paths = 0,
        .max_verification_age = 10,
        .loss_set = try placement.lossDigest(&losses),
    };
    const ref: placement.Ref = .{ .scope = scope, .class = .public, .encoding = .plain, .root = @import("arena.zig").blake3Multihash("model"), .length = 70, .generation = 3 };
    const inputs: journal.Inputs = .{
        .inventory = .{ .version = 1, .holders = &holders },
        .policy = p,
        .request = .{ .reference = ref, .owner = p.owner, .inventory_version = 1, .policy_id = p.id, .policy_version = 1, .policy_floor = 1, .now = 10, .losses = &losses },
    };
    (try registry.publish(inputs, null, 1)).deinit(a);
    const admin = try fixture.Id.init("administrator");
    const table = (try check.checkTable(fixture.store_id, &fixture.example_table, .{ .admin_key = admin.key, .floor = 7 }, null)).accepted;
    const stamp = check.TableStamp.fromTable(table);
    var devices: [2]receipts.Device = undefined;
    var signed: [2]receipts.Signed = undefined;
    inline for (.{ "atlas", "harbor" }, 0..) |name, i| {
        const row = table.find(fixture.name(name)).?;
        devices[i] = .{ .holder = holders[i].id, .node = row.node, .key = row.key, .machine = row.machine };
        const st: receipts.Statement = .{
            .reference = ref,
            .device = devices[i],
            .table = stamp,
            .inventory_version = 1,
            .policy_id = p.id,
            .policy_version = 1,
            .observed_at = 15,
            .claim = .{ .full_copy = ref.length },
        };
        signed[i] = .{ .statement = st, .signature = try (try fixture.Id.init(name)).sign(&(try st.message())) };
        // Poison incoming health with plausible prefilled credit.
        holders[i].verified = .{
            .holder = holders[i].id,
            .reference = ref,
            .inventory_version = 1,
            .policy_id = p.id,
            .policy_version = 1,
            .observed_at = 15,
            .kind = .full_copy,
        };
    }
    var context: Context = .{
        .admission = table,
        .stamp = stamp,
        .devices = &devices,
        .class_bit = 0,
        .now = 20,
        .local_holder = holders[0].id,
        .evidence = .{ .context = &proof, .confirm = Proof.confirm },
    };
    const empty = try assess(registry, 1, inputs, context, &.{});
    try e.expect(!empty.local and !empty.copied and !empty.recoverable);
    const only = try assess(registry, 1, inputs, context, signed[0..1]);
    try e.expect(only.local and !only.copied and !only.recoverable);
    const both = try assess(registry, 1, inputs, context, &signed);
    try e.expect(both.local and both.copied and both.recoverable);
    try e.expect(!coversTrustedCopy(&holders, &.{.{ .id = @splat(1), .targets = &.{.{ .domain = .site, .id = @splat(18) }} }}));
    try e.expectError(error.DuplicateDevice, assess(registry, 1, inputs, context, &.{ signed[0], signed[0] }));
    context.class_bit = 1;
    try e.expectError(error.ClassDenied, assess(registry, 1, inputs, context, &signed));
    context.class_bit = 0;
    context.now = 26;
    try e.expectError(error.StaleObservation, assess(registry, 1, inputs, context, &signed));
    context.now = 20;
    proof.lose_authority = true;
    try e.expectError(error.AccessDenied, assess(registry, 1, inputs, context, &signed));
}
