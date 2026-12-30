//! RU-10 post-removal custody of one exact object under the current policy.
//! The caller holds its deletion guard over the object, topology, policy,
//! admission stamp and witnessed time through the check and removal.
const std = @import("std");
const t = @import("transaction_types.zig");
const placement = @import("custody_placement.zig");
const receipts = @import("custody_receipts.zig");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");

const zero: placement.Id = @splat(0);

const Departure = struct {
    parent: placement.Id,
    device: receipts.Device,

    fn aliases(self: Departure, device: receipts.Device) bool {
        return std.meta.eql(self.device.holder, device.holder) or self.device.node.eql(device.node) or
            std.meta.eql(self.device.key, device.key) or std.meta.eql(self.device.machine, device.machine);
    }
};

pub const Proof = struct {
    inventory: placement.Inventory,
    policy: placement.Policy,
    request: placement.Request,
    /// Independently authenticated enrollment, current stamp and holder
    /// bindings from one trusted inventory cut. Apply includes the departing
    /// holder. Settlement can use a current cut without it.
    admission: replica.InForce,
    stamp: replica.TableStamp,
    devices: []const receipts.Device,
    class_bit: u6,
    signed: []const receipts.Signed,
    /// Independent confirmation of durable exact copies/recovery, after
    /// checking signatures. No inventory health field confers credit.
    evidence: receipts.Evidence,

    pub fn check(self: Proof, leaving: placement.Id) !void {
        try self.validateContext();
        try self.checkSurvivors(try self.departure(leaving), false);
    }

    /// The caller has bound original to the exact pending ticket. Use its
    /// departing identity to exclude aliases even after membership or the
    /// physical inventory have changed. Every credited parent must have
    /// comparable mappings for its inventory entries. Only current receipts count.
    pub fn checkSettlement(self: Proof, leaving: placement.Id, original: *const Proof) !void {
        if (!std.meta.eql(self.request.reference, original.request.reference)) return error.WrongReference;
        try original.validateContext();
        const removed = try original.departure(leaving);
        try self.validateContext();
        try self.checkSurvivors(removed, true);
    }

    fn validateContext(self: Proof) !void {
        if (self.inventory.holders.len > placement.max_inventory or self.devices.len > placement.max_inventory or
            self.signed.len > placement.max_selected or self.request.losses.len > placement.max_losses or
            self.request.previous.len > placement.max_selected) return error.LimitExceeded;
        if (!std.meta.eql(self.admission.table.storeId(), self.request.reference.scope.store_id) or
            !std.meta.eql(self.stamp, replica.TableStamp.fromTable(self.admission))) return error.StaleEnrollment;
        try validateBindings(self.devices);
    }

    fn departure(self: Proof, leaving: placement.Id) !Departure {
        const holders = self.inventory.holders;
        const holder = &holders[find(holders, leaving) orelse return error.UnknownRemoval];
        if (holder.use != .data or std.meta.eql(holder.physical.parent, zero)) return error.UnknownRemoval;
        return .{ .parent = holder.physical.parent, .device = try self.binding(leaving) };
    }

    fn checkSurvivors(self: Proof, removed: Departure, settlement: bool) !void {
        var storage: [placement.max_inventory]placement.Holder = undefined;
        const holders = storage[0..self.inventory.holders.len];
        @memcpy(holders, self.inventory.holders);
        for (holders) |*holder| holder.verified = null;
        const inventory = placement.Inventory{ .version = self.inventory.version, .holders = holders };
        // Validate the full current shape before asking the provider to read evidence.
        _ = try placement.evaluate(inventory, self.policy, self.request, &.{});
        if (find(holders, removed.device.holder) != null) _ = try self.binding(removed.device.holder);
        var excluded_parents: [placement.max_inventory + 1]placement.Id = undefined;
        excluded_parents[0] = removed.parent;
        var excluded_count: usize = 1;
        for (self.devices) |device| {
            if (!removed.aliases(device)) continue;
            const holder = &holders[find(holders, device.holder) orelse continue];
            _ = try self.binding(device.holder);
            if (std.meta.eql(holder.physical.parent, zero)) return error.UnknownRemoval;
            excluded_parents[excluded_count] = holder.physical.parent;
            excluded_count += 1;
        }

        var selected: [placement.max_selected]placement.Id = undefined;
        var count: usize = 0;
        for (self.signed) |signed| {
            const id = signed.statement.device.holder;
            const holder = &holders[find(holders, id) orelse return error.UnrelatedReceipt];
            if (holder.verified != null) return error.DuplicateReceipt;
            const device = try self.binding(id);
            const row = self.admission.find(device.node) orelse return error.NodeNotEnrolled;
            if (row.role == .witness) return error.IneligibleHolder;
            if (row.classes & (@as(u64, 1) << self.class_bit) == 0) return error.ClassDenied;
            const kind: receipts.Kind = if (holder.use == .key) .key_recovery else .full_copy;
            holder.verified = try receipts.verify(.{
                .reference = self.request.reference,
                .selected = device,
                .enrollment = self.admission,
                .current_table = self.stamp,
                .inventory_version = inventory.version,
                .policy_id = self.policy.id,
                .policy_version = self.policy.version,
                .now = self.request.now,
                .max_age = self.policy.max_verification_age,
                .kind = kind,
            }, signed, self.evidence);
            if (removed.aliases(device) or hasParent(excluded_parents[0..excluded_count], holder.physical.parent))
                continue;
            if (settlement) {
                for (holders) |current| {
                    if (std.meta.eql(current.physical.parent, holder.physical.parent))
                        _ = try self.binding(current.id);
                }
            }
            selected[count] = id;
            count += 1;
        }
        const result = try placement.evaluate(inventory, self.policy, self.request, selected[0..count]);
        return switch (result.status) {
            .sufficient => {},
            .baseline_shortfall => error.CustodyShortfall,
            .loss_shortfall => error.CustodyLossShortfall,
        };
    }

    fn binding(self: Proof, id: placement.Id) !receipts.Device {
        for (self.devices) |device| {
            if (std.meta.eql(device.holder, id)) {
                const row = self.admission.find(device.node) orelse return error.NodeNotEnrolled;
                if (!std.meta.eql(row.key, device.key)) return error.KeyNotEnrolled;
                if (!std.meta.eql(row.machine, device.machine)) return error.DeviceMismatch;
                return device;
            }
        }
        return error.UnmappedHolder;
    }
};

fn find(holders: []const placement.Holder, id: placement.Id) ?usize {
    for (holders, 0..) |holder, i| if (std.meta.eql(holder.id, id)) return i;
    return null;
}

fn hasParent(parents: []const placement.Id, id: placement.Id) bool {
    for (parents) |parent| if (std.meta.eql(parent, id)) return true;
    return false;
}

fn validateBindings(devices: []const receipts.Device) !void {
    for (devices, 0..) |device, i| {
        if (std.meta.eql(device.holder, zero) or std.meta.eql(device.machine, zero)) return error.InvalidMapping;
        _ = try codec.Name.decode(&device.node.raw);
        for (devices[0..i]) |earlier| {
            if (std.meta.eql(earlier.holder, device.holder) or earlier.node.eql(device.node) or
                std.meta.eql(earlier.machine, device.machine) or std.meta.eql(earlier.key, device.key))
                return error.DuplicateMapping;
        }
    }
}

const e = std.testing;
const keys = @import("replica_codec_test.zig");
const fixture_names = .{ "atlas", "bay", "cove", "dune", "elm", "fir" };
const fixture_version = 1;
const observed = 80;
const owner: placement.Id = @splat(9);
const policy_id: placement.Id = @splat(10);
const fixture_key: placement.Id = @splat(42);
const fixture_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(1), .domain_id = @splat(1) };
const fixture_hash: t.Hash = [_]u8{ 0x1e, 0x20 } ++ @as(t.Digest, @splat(1));

/// Signed fixture for integrations. The returned proof borrows this fixture.
/// Its independent durability callback is a test double.
pub const Fixture = if (@import("builtin").is_test) struct {
    const Self = @This();
    leaving: placement.Id = @splat(1),
    reference: placement.Ref,
    holders: [fixture_names.len]placement.Holder = undefined,
    devices: [fixture_names.len]receipts.Device = undefined,
    statements: [fixture_names.len]receipts.Signed = undefined,
    table_bytes: [codec.table_header_len + fixture_names.len * codec.row_len + codec.signature_len]u8 = undefined,
    unavailable: ?placement.Id = null,
    confirmations: usize = 0,

    pub fn init(root: t.Hash, length: u64, scope: t.Scope) !Self {
        return initReference(.{
            .scope = scope,
            .root = root,
            .length = length,
            .generation = 1,
            .class = .public,
            .encoding = .plain,
        });
    }

    fn initReference(ref: placement.Ref) !Self {
        var self: Self = .{ .reference = ref };
        var rows: [fixture_names.len]codec.Row = undefined;
        inline for (fixture_names, 0..) |name, i| {
            const signer = try keys.Id.init(name);
            const n: u8 = i + 1;
            const physical: placement.Id = @splat(if (n == 2) 1 else n);
            rows[i] = .{
                .role = .member,
                .node = keys.name(name),
                .key = signer.key,
                .machine = @splat(n + 50),
                .site = keys.name(if (i == 1) fixture_names[0] else name),
                .classes = 1,
            };
            self.devices[i] = .{
                .holder = @splat(n),
                .node = rows[i].node,
                .key = rows[i].key,
                .machine = rows[i].machine,
            };
            self.holders[i] = .{
                .id = self.devices[i].holder,
                .physical = .{ .parent = physical, .controller = physical, .site = physical },
                .enrolled = true,
                .classes = ref.class.bit(),
                .tier = .zero,
                .durable = true,
                .isolated = true,
                .use = if (i < 4)
                    .{ .data = .{ .capacity = ref.length, .sealed_per_holder = ref.encoding == .sealed } }
                else
                    .{ .key = .{ .key_id = fixture_key, .version = 1, .recovery_domain = physical } },
            };
        }
        const admin = try keys.Id.init("collection-fixture-admin");
        const message = try codec.Table.encodeMessage(&self.table_bytes, .{
            .store_id = ref.scope.store_id,
            .version = fixture_version,
            .signed_by = admin.key,
            .admin_key = admin.key,
        }, &rows);
        self.table_bytes[message.len..][0..codec.signature_len].* = try admin.sign(message);
        const admission = try self.enrollment();
        const stamp = replica.TableStamp.fromTable(admission);
        inline for (fixture_names, 0..) |name, i| {
            if (i < 4 or ref.encoding == .sealed) {
                const statement: receipts.Statement = .{
                    .reference = ref,
                    .device = self.devices[i],
                    .table = stamp,
                    .inventory_version = fixture_version,
                    .policy_id = policy_id,
                    .policy_version = fixture_version,
                    .observed_at = observed,
                    .claim = if (i < 4) .{ .full_copy = ref.length } else .key_recovery,
                };
                self.statements[i] = try sign(statement, name);
            }
        }
        return self;
    }

    fn enrollment(self: *const Self) !replica.InForce {
        const admin = try keys.Id.init("collection-fixture-admin");
        return (try replica.checkTable(self.reference.scope.store_id, &self.table_bytes, .{
            .admin_key = admin.key,
            .floor = fixture_version,
        }, null)).accepted;
    }

    pub fn proof(self: *Self) !Proof {
        const admission = try self.enrollment();
        const classes = self.reference.class;
        const encoding = self.reference.encoding;
        const count: usize = if (encoding == .sealed) self.holders.len else 4;
        return .{
            .inventory = .{ .version = fixture_version, .holders = self.holders[0..count] },
            .policy = .{
                .scope = self.reference.scope,
                .id = policy_id,
                .version = fixture_version,
                .owner = owner,
                .class = classes,
                .encoding = encoding,
                .min_copies = 2,
                .min_trusted = 2,
                .min_sites = 2,
                .min_key_paths = if (encoding == .sealed) 1 else 0,
                .max_verification_age = 10,
                .loss_set = try placement.lossDigest(&.{}),
            },
            .request = .{
                .reference = self.reference,
                .owner = owner,
                .inventory_version = fixture_version,
                .policy_id = policy_id,
                .policy_version = fixture_version,
                .policy_floor = fixture_version,
                .now = observed + 5,
                .losses = &.{},
            },
            .admission = admission,
            .stamp = replica.TableStamp.fromTable(admission),
            .devices = self.devices[0..count],
            .class_bit = 0,
            .signed = self.statements[0..count],
            .evidence = .{ .context = self, .confirm = confirm },
        };
    }

    fn confirm(ctx: *anyopaque, st: receipts.Statement) !receipts.Confirmation {
        const self: *Self = @ptrCast(@alignCast(ctx));
        self.confirmations += 1;
        if (std.meta.eql(self.unavailable, @as(?placement.Id, st.device.holder))) return .unavailable;
        return switch (st.claim) {
            .full_copy => .{ .full_copy = .{ .bytes = self.reference.length, .closure_verified = true, .durable = true } },
            .key_recovery => .{ .key_recovery = .{ .recovery_verified = true, .durable = true } },
        };
    }
} else void;

fn sign(statement: receipts.Statement, comptime name: []const u8) !receipts.Signed {
    return .{ .statement = statement, .signature = try (try keys.Id.init(name)).sign(&(try statement.message())) };
}

test "RU-10 collection excludes departing and colocated holders and ignores prefilled health" {
    var fixture = try Fixture.init(fixture_hash, 19, fixture_scope);
    var proof = try fixture.proof();
    try proof.check(fixture.leaving);
    for (fixture.holders[0..4]) |*holder| {
        holder.verified = .{
            .holder = holder.id,
            .reference = proof.request.reference,
            .inventory_version = proof.inventory.version,
            .policy_id = proof.policy.id,
            .policy_version = proof.policy.version,
            .observed_at = proof.request.now,
            .kind = .full_copy,
        };
    }
    proof.signed = fixture.statements[0..3];
    try e.expectError(error.CustodyShortfall, proof.check(fixture.leaving));
    proof.signed = fixture.statements[2..4];
    try proof.check(fixture.leaving);
    proof.signed = &.{};
    try e.expectError(error.CustodyShortfall, proof.check(fixture.leaving));
    try e.expectError(error.UnknownRemoval, proof.check(@splat(20)));
}

test "RU-10 collection refuses missing key survival under a declared compound loss" {
    var fixture = try Fixture.initReference(.{
        .scope = fixture_scope,
        .root = fixture_hash,
        .length = 16,
        .generation = 1,
        .class = .private,
        .encoding = .sealed,
        .key = fixture_key,
        .key_version = 1,
        .representation = @splat(40),
    });
    var proof = try fixture.proof();
    const loss_targets = [_]placement.Target{
        .{ .domain = .parent, .id = fixture.holders[2].physical.parent },
        .{ .domain = .key_recovery, .id = fixture.holders[4].use.key.recovery_domain },
    };
    const losses = [_]placement.Loss{.{ .id = @splat(11), .targets = &loss_targets }};
    proof.request.losses = &losses;
    proof.policy.loss_set = try placement.lossDigest(&losses);
    try proof.check(fixture.leaving);
    proof.signed = fixture.statements[0..5];
    try e.expectError(error.CustodyLossShortfall, proof.check(fixture.leaving));
    proof.signed = fixture.statements[0..4];
    try e.expectError(error.CustodyShortfall, proof.check(fixture.leaving));

    proof.signed = &fixture.statements;
    fixture.unavailable = fixture.holders[5].id;
    try e.expectError(error.RecoveryUnconfirmed, proof.check(fixture.leaving));
}

test "RU-10 collection binds signed survivors to the exact reference device and freshness" {
    var fixture = try Fixture.init(fixture_hash, 0, fixture_scope);
    var proof = try fixture.proof();
    try proof.check(fixture.leaving);

    proof.signed = &.{ fixture.statements[2], fixture.statements[2] };
    try e.expectError(error.DuplicateReceipt, proof.check(fixture.leaving));
    proof.signed = fixture.statements[2..4];
    proof.request.now = observed + 11;
    try e.expectError(error.StaleObservation, proof.check(fixture.leaving));
    proof.request.now = observed - 1;
    try e.expectError(error.StaleObservation, proof.check(fixture.leaving));
    proof.request.now = observed;
    proof.stamp.digest[0] ^= 1;
    try e.expectError(error.StaleEnrollment, proof.check(fixture.leaving));
    proof.stamp.digest[0] ^= 1;

    var wrong = fixture.statements[2].statement;
    wrong.reference.root[3] ^= 1;
    proof.signed = &.{ try sign(wrong, fixture_names[2]), fixture.statements[3] };
    try e.expectError(error.WrongReference, proof.check(fixture.leaving));
    wrong = fixture.statements[2].statement;
    wrong.device.holder = @splat(20);
    proof.signed = &.{try sign(wrong, fixture_names[2])};
    try e.expectError(error.UnrelatedReceipt, proof.check(fixture.leaving));

    const before = fixture.confirmations;
    proof.signed = &.{try sign(fixture.statements[2].statement, fixture_names[3])};
    try e.expectError(error.BadSignature, proof.check(fixture.leaving));
    try e.expectEqual(before, fixture.confirmations);
    proof.signed = fixture.statements[2..4];
    fixture.unavailable = fixture.holders[2].id;
    try e.expectError(error.CopyUnconfirmed, proof.check(fixture.leaving));
}

test "RU-10 collection refuses a survivor alias of the departing device even under a different parent" {
    var fixture = try Fixture.init(fixture_hash, 19, fixture_scope);
    var proof = try fixture.proof();
    fixture.devices[2].machine = fixture.devices[0].machine;
    proof.signed = fixture.statements[2..4];
    try e.expectError(error.DuplicateMapping, proof.check(fixture.leaving));
}

test "RU-10 collection settlement accepts a cut without the departing node or parent" {
    var before = try Fixture.init(fixture_hash, 19, fixture_scope);
    const original = try before.proof();
    var after = try Fixture.init(fixture_hash, 19, fixture_scope);
    var current = try after.proof();
    const admin = try keys.Id.init("collection-fixture-admin");
    const rows = [_]codec.Row{
        original.admission.find(keys.name("cove")).?,
        original.admission.find(keys.name("dune")).?,
    };
    var table: [codec.table_header_len + rows.len * codec.row_len + codec.signature_len]u8 = undefined;
    const message = try codec.Table.encodeMessage(&table, .{
        .store_id = fixture_scope.store_id,
        .version = fixture_version + 1,
        .signed_by = admin.key,
        .admin_key = admin.key,
    }, &rows);
    table[message.len..][0..codec.signature_len].* = try admin.sign(message);
    current.admission = (try replica.checkTable(fixture_scope.store_id, &table, .{
        .admin_key = admin.key,
        .floor = fixture_version + 1,
    }, null)).accepted;
    current.stamp = replica.TableStamp.fromTable(current.admission);
    current.inventory.holders = after.holders[2..4];
    current.inventory.version += 1;
    current.request.inventory_version = current.inventory.version;
    current.devices = after.devices[2..4];
    inline for (2..4) |i| {
        var statement = after.statements[i].statement;
        statement.inventory_version = current.inventory.version;
        statement.table = current.stamp;
        after.statements[i] = try sign(statement, fixture_names[i]);
    }

    current.signed = after.statements[2..4];
    try e.expect(current.admission.find(keys.name("atlas")) == null);
    try e.expectError(error.UnknownRemoval, current.check(before.leaving));
    try current.checkSettlement(before.leaving, &original);
    try e.expectEqual(0, before.confirmations);
}

test "RU-10 collection settlement excludes remapped devices and both physical parents" {
    var before = try Fixture.init(fixture_hash, 19, fixture_scope);
    const original = try before.proof();
    var after = try Fixture.init(fixture_hash, 19, fixture_scope);
    var current = try after.proof();
    const alias: placement.Id = @splat(21);
    const alias_parent: placement.Id = @splat(22);
    after.holders[0].id = alias;
    after.holders[0].physical = .{ .parent = alias_parent, .controller = alias_parent, .site = alias_parent };
    after.devices[0].holder = alias;
    var statement = after.statements[0].statement;
    statement.device = after.devices[0];
    after.statements[0] = try sign(statement, fixture_names[0]);

    // Same device and new holder ID cannot count alongside a survivor.
    current.signed = &.{ after.statements[0], after.statements[3] };
    try e.expectError(error.CustodyShortfall, current.checkSettlement(before.leaving, &original));
    current.signed = after.statements[2..4];
    try current.checkSettlement(before.leaving, &original);

    // The device alias need not supply a receipt to exclude its present parent.
    after.holders[2].physical = after.holders[0].physical;
    try e.expectError(error.CustodyShortfall, current.checkSettlement(before.leaving, &original));
    current.signed = after.statements[1..3];
    try e.expectError(error.CustodyShortfall, current.checkSettlement(before.leaving, &original));

    // The omitted remapping cannot make a potentially colocated copy count.
    current.devices = after.devices[1..4];
    current.signed = after.statements[2..4];
    try e.expectError(error.UnmappedHolder, current.checkSettlement(before.leaving, &original));
}

test "RU-10 collection settlement requires comparable current mapping for a reused holder" {
    var before = try Fixture.init(fixture_hash, 19, fixture_scope);
    const original = try before.proof();
    var after = try Fixture.init(fixture_hash, 19, fixture_scope);
    var current = try after.proof();
    // The holder ID now names an entirely different enrolled device.
    after.devices[0] = after.devices[4];
    after.devices[0].holder = before.leaving;
    after.holders[0].physical = after.holders[2].physical;
    current.signed = after.statements[2..4];
    try e.expectError(error.CustodyShortfall, current.checkSettlement(before.leaving, &original));

    current.devices = after.devices[1..4];
    try e.expectError(error.UnmappedHolder, current.checkSettlement(before.leaving, &original));
}
