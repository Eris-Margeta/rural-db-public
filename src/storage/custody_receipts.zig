//! RU-13 signed holder claims and trusted completion checks. A valid message
//! authenticates a statement about one copy or recovery path. It supplies no
//! evidence of physical independence, closure verification or durability by itself.
const std = @import("std");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const placement = @import("custody_placement.zig");
const records = @import("transaction_records.zig");

const Id = placement.Id;
const zero: Id = @splat(0);
const domain = "rural/custody/1\x00";
pub const message_len = domain.len + 48 + 34 + 8 + 8 + 3 + 16 + 8 + 16 +
    16 + 33 + 33 + 16 + 8 + 32 + 8 + 16 + 8 + 8 + 1 + 8;

pub const Kind = enum(u8) { full_copy = 1, key_recovery = 2 };
pub const Claim = union(Kind) {
    /// Claimed stored bytes. Only the exact complete length can count.
    full_copy: u64,
    key_recovery: void,
};

pub const Device = struct {
    holder: Id,
    node: codec.Name,
    key: codec.Key,
    machine: codec.Machine,
};

pub const Statement = struct {
    reference: placement.Ref,
    device: Device,
    table: replica.TableStamp,
    inventory_version: u64,
    policy_id: Id,
    policy_version: u64,
    observed_at: u64,
    claim: Claim,

    /// Fixed length, domain separated from RU-07 row, table, head and held.
    /// Integers are unsigned little-endian. Counters and IDs appear in field
    /// order, using Name's existing canonical padded representation.
    pub fn message(self: Statement) ![message_len]u8 {
        try validateRef(self.reference);
        _ = try codec.Name.decode(&self.device.node.raw);
        try replica.checkKey(&self.device.key);
        if (std.meta.eql(self.device.holder, zero) or std.meta.eql(self.device.machine, zero) or
            std.meta.eql(self.policy_id, zero) or self.inventory_version == 0 or self.policy_version == 0 or
            self.table.version == 0 or self.table.version > codec.max_sequence)
            return error.Malformed;
        const ref = self.reference;
        const encoding: u8 = switch (ref.encoding) {
            .plain => 1,
            .sealed => 2,
        };
        return domain.* ++ ref.scope.store_id ++ ref.scope.tenant_id ++ ref.scope.domain_id ++
            ref.root ++ integer(ref.generation) ++ integer(ref.length) ++
            [_]u8{ @intFromEnum(ref.class), encoding, @intFromBool(ref.key != null) } ++
            (ref.key orelse zero) ++ integer(ref.key_version) ++ ref.representation ++
            self.device.holder ++ self.device.node.raw ++ self.device.key ++ self.device.machine ++
            integer(self.table.version) ++ self.table.digest ++ integer(self.inventory_version) ++
            self.policy_id ++ integer(self.policy_version) ++ integer(self.observed_at) ++
            [_]u8{@intFromEnum(self.claim)} ++ integer(switch (self.claim) {
            .full_copy => |bytes| bytes,
            .key_recovery => 0,
        });
    }
};

pub const Signed = struct { statement: Statement, signature: codec.Signature };

/// All fields come from the trusted owner. In particular, selected is the
/// holder-to-enrollment mapping of the active placement, and current_table
/// is the independently witnessed admission stamp, not the table on offer.
pub const Expected = struct {
    reference: placement.Ref,
    selected: Device,
    enrollment: replica.InForce,
    current_table: replica.TableStamp,
    inventory_version: u64,
    policy_id: Id,
    policy_version: u64,
    now: u64,
    max_age: u64,
    kind: Kind,
};

pub const Confirmation = union(enum) {
    unavailable,
    full_copy: struct { bytes: u64, closure_verified: bool, durable: bool },
    key_recovery: struct { recovery_verified: bool, durable: bool },
};

/// The host confirms the exact observed holder/reference and the claimed
/// observation time against its own evidence. Peer claims, transfer acks,
/// enrollment and connectivity cannot implement this callback by themselves.
pub const Evidence = struct {
    context: *anyopaque,
    confirm: *const fn (*anyopaque, Statement) anyerror!Confirmation,
    /// Optional independent validation of a law receipt for this same
    /// observed copy, including the holder, exact reference and policy.
    law: ?*const fn (*anyopaque, Statement) anyerror!bool = null,
};

fn integer(value: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    return bytes;
}

fn validateRef(ref: placement.Ref) !void {
    _ = records.valid(ref.root) catch return error.WrongReference;
    if (ref.generation == 0) return error.WrongReference;
    switch (ref.encoding) {
        .plain => if (ref.class != .public or ref.key != null or ref.key_version != 0 or
            !std.meta.eql(ref.representation, zero)) return error.WrongReference,
        .sealed => {
            const key = ref.key orelse return error.WrongReference;
            if (std.meta.eql(key, zero) or ref.key_version == 0 or std.meta.eql(ref.representation, zero))
                return error.WrongReference;
        },
    }
}

/// Produce one attested holder row for custody_placement.evaluate. That
/// evaluator applies the selected inventory's eligibility, topology, loss
/// scenarios and duplicate checks to any set of these rows.
pub fn verify(expected: Expected, signed: Signed, evidence: Evidence) !placement.Verified {
    const statement = signed.statement;
    if (!std.meta.eql(statement.reference, expected.reference)) return error.WrongReference;
    if (statement.inventory_version != expected.inventory_version) return error.StaleInventory;
    if (!std.meta.eql(statement.policy_id, expected.policy_id) or statement.policy_version != expected.policy_version)
        return error.StalePolicy;
    if (statement.observed_at > expected.now or expected.now - statement.observed_at > expected.max_age)
        return error.StaleObservation;
    if (@as(Kind, statement.claim) != expected.kind) return error.WrongProofKind;
    if (!std.meta.eql(statement.device, expected.selected)) return error.WrongHolder;
    if (!std.meta.eql(expected.enrollment.table.storeId(), statement.reference.scope.store_id) or
        !std.meta.eql(replica.TableStamp.fromTable(expected.enrollment), expected.current_table) or
        !std.meta.eql(statement.table, expected.current_table))
        return error.StaleEnrollment;
    const row = expected.enrollment.find(expected.selected.node) orelse return error.NodeNotEnrolled;
    if (row.closing != null) return error.NodeRetired;
    if (!std.meta.eql(row.key, expected.selected.key)) return error.KeyNotEnrolled;
    if (!std.meta.eql(row.machine, expected.selected.machine)) return error.DeviceMismatch;
    const message = try statement.message();
    try replica.checkSignature(row.key, &message, signed.signature);

    switch (statement.claim) {
        .full_copy => |bytes| if (bytes != statement.reference.length) return error.IncompleteCopy,
        .key_recovery => if (statement.reference.key == null) return error.WrongProofKind,
    }
    const confirmation = try evidence.confirm(evidence.context, statement);
    switch (expected.kind) {
        .full_copy => {
            if (confirmation != .full_copy or confirmation.full_copy.bytes != statement.reference.length or
                !confirmation.full_copy.closure_verified or !confirmation.full_copy.durable) return error.CopyUnconfirmed;
        },
        .key_recovery => {
            if (confirmation != .key_recovery or !confirmation.key_recovery.recovery_verified or
                !confirmation.key_recovery.durable) return error.RecoveryUnconfirmed;
        },
    }

    return .{
        .holder = statement.device.holder,
        .reference = statement.reference,
        .inventory_version = statement.inventory_version,
        .policy_id = statement.policy_id,
        .policy_version = statement.policy_version,
        .observed_at = statement.observed_at,
        .kind = switch (expected.kind) {
            .full_copy => .full_copy,
            .key_recovery => .key_recovery,
        },
        .law_receipt = if (expected.kind == .full_copy)
            if (evidence.law) |check| try check(evidence.context, statement) else false
        else
            false,
    };
}

const e = std.testing;
const fixture = @import("replica_codec_test.zig");

fn testTable() !replica.InForce {
    const admin = try fixture.Id.init("administrator");
    return (try replica.checkTable(fixture.store_id, &fixture.example_table, .{ .admin_key = admin.key, .floor = 7 }, null)).accepted;
}

fn testStatement(enrollment: replica.InForce) Statement {
    const row = enrollment.find(fixture.name("atlas")).?;
    return .{
        .reference = .{
            .scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) },
            .root = .{ 0x1e, 0x20 } ++ [_]u8{3} ** 32,
            .generation = 4,
            .length = 800,
            .class = .private,
            .encoding = .sealed,
            .key = @splat(5),
            .key_version = 6,
            .representation = @splat(7),
        },
        .device = .{ .holder = @splat(8), .node = row.node, .key = row.key, .machine = row.machine },
        .table = replica.TableStamp.fromTable(enrollment),
        .inventory_version = 11,
        .policy_id = @splat(12),
        .policy_version = 13,
        .observed_at = 100,
        .claim = .{ .full_copy = 800 },
    };
}

fn testExpected(statement: Statement, table: replica.InForce) Expected {
    return .{
        .reference = statement.reference,
        .selected = statement.device,
        .enrollment = table,
        .current_table = replica.TableStamp.fromTable(table),
        .inventory_version = statement.inventory_version,
        .policy_id = statement.policy_id,
        .policy_version = statement.policy_version,
        .now = 110,
        .max_age = 10,
        .kind = statement.claim,
    };
}

fn testSign(statement: Statement, comptime name: []const u8) !Signed {
    const signer = try fixture.Id.init(name);
    return .{ .statement = statement, .signature = try signer.sign(&(try statement.message())) };
}

const Witness = struct {
    answer: Confirmation = .{ .full_copy = .{ .bytes = 800, .closure_verified = true, .durable = true } },
    confirm_count: usize = 0,
    law_count: usize = 0,

    fn confirm(context: *anyopaque, statement: Statement) !Confirmation {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.confirm_count += 1;
        try e.expectEqual(@as(u64, 100), statement.observed_at);
        return self.answer;
    }

    fn law(context: *anyopaque, statement: Statement) !bool {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.law_count += 1;
        return statement.claim == .full_copy and statement.reference.generation == 4;
    }

    fn evidence(self: *Witness) Evidence {
        return .{ .context = self, .confirm = confirm };
    }
};

test "custody receipt needs exact complete durable evidence and independent law receipt" {
    const table = try testTable();
    const statement = testStatement(table);
    const expected = testExpected(statement, table);
    const signed = try testSign(statement, "atlas");
    var witness: Witness = .{};
    var evidence = witness.evidence();
    const verified = try verify(expected, signed, evidence);
    try e.expectEqual(statement.device.holder, verified.holder);
    try e.expectEqual(statement.reference, verified.reference);
    try e.expectEqual(statement.observed_at, verified.observed_at);
    try e.expect(verified.kind == .full_copy and !verified.law_receipt);
    try e.expectEqual(0, witness.law_count);

    witness.answer = .unavailable;
    try e.expectError(error.CopyUnconfirmed, verify(expected, signed, evidence));
    witness.answer = .{ .full_copy = .{ .bytes = 799, .closure_verified = true, .durable = true } };
    try e.expectError(error.CopyUnconfirmed, verify(expected, signed, evidence));
    witness.answer = .{ .full_copy = .{ .bytes = 800, .closure_verified = false, .durable = true } };
    try e.expectError(error.CopyUnconfirmed, verify(expected, signed, evidence));
    witness.answer = .{ .full_copy = .{ .bytes = 800, .closure_verified = true, .durable = false } };
    try e.expectError(error.CopyUnconfirmed, verify(expected, signed, evidence));
    var partial = statement;
    partial.claim = .{ .full_copy = 799 };
    const calls = witness.confirm_count;
    try e.expectError(error.IncompleteCopy, verify(expected, try testSign(partial, "atlas"), evidence));
    try e.expectEqual(calls, witness.confirm_count);

    witness.answer = .{ .full_copy = .{ .bytes = 800, .closure_verified = true, .durable = true } };
    evidence.law = Witness.law;
    try e.expect((try verify(expected, signed, evidence)).law_receipt);
    try e.expectEqual(1, witness.law_count);

    var key = statement;
    key.claim = .key_recovery;
    const recovery = try testSign(key, "atlas");
    try e.expectError(error.WrongProofKind, verify(expected, recovery, evidence));
    const key_expected = testExpected(key, table);
    try e.expectError(error.RecoveryUnconfirmed, verify(key_expected, recovery, evidence));
    witness.answer = .{ .key_recovery = .{ .recovery_verified = false, .durable = true } };
    try e.expectError(error.RecoveryUnconfirmed, verify(key_expected, recovery, evidence));
    witness.answer = .{ .key_recovery = .{ .recovery_verified = true, .durable = true } };
    const restored = try verify(key_expected, recovery, evidence);
    try e.expect(restored.kind == .key_recovery and !restored.law_receipt);
    try e.expectEqual(1, witness.law_count);
}

test "custody receipt refuses wrong binding, old wrapping version and unenrolled device" {
    const table = try testTable();
    const statement = testStatement(table);
    const expected = testExpected(statement, table);
    var witness: Witness = .{};
    const evidence = witness.evidence();

    var wrong = statement;
    wrong.reference.scope.tenant_id[0] ^= 0x80;
    try e.expectError(error.WrongReference, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.reference.key_version -= 1;
    try e.expectError(error.WrongReference, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.reference.representation[0] ^= 0x80;
    try e.expectError(error.WrongReference, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.device.holder[0] ^= 0x80;
    try e.expectError(error.WrongHolder, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.device.machine[0] ^= 0x80;
    try e.expectError(error.WrongHolder, verify(expected, try testSign(wrong, "atlas"), evidence));
    try e.expectError(error.DeviceMismatch, verify(testExpected(wrong, table), try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.device.node = try codec.Name.init("not-enrolled");
    try e.expectError(error.NodeNotEnrolled, verify(testExpected(wrong, table), try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    const retired = table.find(fixture.name("old-mac")).?;
    wrong.device = .{ .holder = statement.device.holder, .node = retired.node, .key = retired.key, .machine = retired.machine };
    try e.expectError(error.NodeRetired, verify(testExpected(wrong, table), try testSign(wrong, "old-mac"), evidence));
    wrong = statement;
    const other = table.find(fixture.name("harbor")).?;
    wrong.device.key = other.key;
    try e.expectError(error.KeyNotEnrolled, verify(testExpected(wrong, table), try testSign(wrong, "harbor"), evidence));
    try e.expectError(error.BadSignature, verify(expected, try testSign(statement, "harbor"), evidence));
    try e.expectEqual(0, witness.confirm_count);
}

test "custody receipt refuses stale and future observations and requires current policy and table" {
    const table = try testTable();
    const statement = testStatement(table);
    const expected = testExpected(statement, table);
    var witness: Witness = .{};
    const evidence = witness.evidence();
    const signed = try testSign(statement, "atlas");

    var wrong = statement;
    wrong.observed_at = 99;
    try e.expectError(error.StaleObservation, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong.observed_at = 111;
    try e.expectError(error.StaleObservation, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong.observed_at = 101;
    try e.expectError(error.BadSignature, verify(expected, .{ .statement = wrong, .signature = signed.signature }, evidence));
    wrong = statement;
    wrong.policy_version -= 1;
    try e.expectError(error.StalePolicy, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.inventory_version -= 1;
    try e.expectError(error.StaleInventory, verify(expected, try testSign(wrong, "atlas"), evidence));
    wrong = statement;
    wrong.table.digest[0] ^= 0x80;
    try e.expectError(error.StaleEnrollment, verify(expected, try testSign(wrong, "atlas"), evidence));
    var stale = expected;
    stale.current_table.version += 1;
    try e.expectError(error.StaleEnrollment, verify(stale, signed, evidence));
    try e.expectEqual(0, witness.confirm_count);
}

test "custody receipt duplicate holder earns no second placement credit" {
    const table = try testTable();
    const statement = testStatement(table);
    const expected = testExpected(statement, table);
    var witness: Witness = .{};
    const verified = try verify(expected, try testSign(statement, "atlas"), witness.evidence());
    const holder: placement.Holder = .{
        .id = verified.holder,
        .physical = .{ .parent = @splat(21), .controller = @splat(22), .site = @splat(23) },
        .enrolled = true,
        .classes = placement.Class.private.bit(),
        .tier = .zero,
        .durable = true,
        .isolated = true,
        .use = .{ .data = .{ .capacity = 800, .sealed_per_holder = true, .law_capable = true } },
        .verified = verified,
    };
    const inventory: placement.Inventory = .{ .version = statement.inventory_version, .holders = &.{holder} };
    const p: placement.Policy = .{
        .id = statement.policy_id,
        .version = statement.policy_version,
        .scope = statement.reference.scope,
        .owner = @splat(24),
        .class = .private,
        .encoding = .sealed,
        .min_copies = 1,
        .min_trusted = 1,
        .min_sites = 1,
        .min_key_paths = 1,
        .max_verification_age = expected.max_age,
        .loss_set = try placement.lossDigest(&.{}),
    };
    const q: placement.Request = .{
        .reference = statement.reference,
        .owner = p.owner,
        .inventory_version = inventory.version,
        .policy_id = p.id,
        .policy_version = p.version,
        .policy_floor = p.version,
        .now = expected.now,
        .losses = &.{},
    };
    const result = try placement.evaluate(inventory, p, q, &.{verified.holder});
    try e.expectEqual(1, result.counts.copies);
    try e.expectEqual(0, result.counts.law_receipts);
    try e.expectError(error.IneligibleSelection, placement.evaluate(inventory, p, q, &.{ verified.holder, verified.holder }));
}
