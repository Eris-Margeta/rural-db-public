//! RU-15 authority for one immutable closure cut. The current RU-07
//! administrator signs the exact transaction slot and the replacement
//! binding. The independent host still certifies the cut and current policy.
//! This proof grants no writer election, serving authority or custody credit.
const std = @import("std");
const builtin = @import("builtin");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const arena = @import("arena.zig");
const slots = @import("transaction_slots.zig");
const records = @import("transaction_records.zig");

const Digest = [32]u8;
const absent: arena.Hash = @splat(0);
const domain = "rural/restore-closure/1\x00";
const max_handovers = 256;
pub const message_len = domain.len + 48 + 2 * 8 + 34 + 1 + 34 + 34 + 32 + 8 +
    2 * 33 + 42 + 2 * (8 + 32) + 32 + 2 * 8;

pub const Statement = struct {
    slot: slots.Slot,
    genesis: arena.Hash,
    authority: Digest,
    max_replies: u64,
    lost: codec.Name,
    replacement: codec.Name,
    /// Last verified RU-07 writer position named by the retirement.
    /// This is distinct from the transaction slot and is never substituted for it.
    closing: codec.Position,
    retained: replica.TableStamp,
    current: replica.TableStamp,
    policy: Digest,
    policy_floor: u64,
    revocation_floor: u64,

    /// Fixed-length signing preimage. Use the existing RU-07 key and
    /// signature rules. Counters are little-endian and names use RU-07 padding.
    pub fn message(self: Statement) ![message_len]u8 {
        const slot = self.slot;
        _ = records.valid(slot.descriptor) catch return error.InvalidCut;
        _ = records.valid(self.genesis) catch return error.InvalidCut;
        if (slot.epoch == 0 or self.max_replies == 0) return error.InvalidCut;
        switch (slot.generation) {
            0 => if (slot.previous != null or !std.meta.eql(slot.descriptor, self.genesis)) return error.InvalidCut,
            else => {
                const prior = slot.previous orelse return error.InvalidCut;
                _ = records.valid(prior) catch return error.InvalidCut;
                if (std.meta.eql(prior, slot.descriptor) or std.meta.eql(slot.descriptor, self.genesis) or
                    (slot.generation == 1) != std.meta.eql(prior, self.genesis)) return error.InvalidCut;
            },
        }
        _ = try codec.Name.decode(&self.lost.raw);
        _ = try codec.Name.decode(&self.replacement.raw);
        if (self.lost.eql(self.replacement)) return error.DuplicateDevice;
        if (self.retained.version == 0 or self.retained.version >= self.current.version or
            self.current.version > codec.max_sequence) return error.StaleEnrollment;
        if (self.policy_floor == 0 or self.revocation_floor == 0) return error.StalePolicy;
        return domain.* ++ slot.scope.store_id ++ slot.scope.tenant_id ++ slot.scope.domain_id ++
            le(slot.epoch) ++ le(slot.generation) ++ slot.descriptor ++ [_]u8{@intFromBool(slot.previous != null)} ++
            (slot.previous orelse absent) ++ self.genesis ++ self.authority ++ le(self.max_replies) ++
            self.lost.raw ++ self.replacement.raw ++ try self.closing.encode() ++
            le(self.retained.version) ++ self.retained.digest ++ le(self.current.version) ++ self.current.digest ++
            self.policy ++ le(self.policy_floor) ++ le(self.revocation_floor);
    }
};

/// These values come from the independent live authority, never the source
/// being restored. The retained stamp identifies a trusted pre-loss table.
/// The target device claim comes from local authenticated custody.
pub const Trust = struct {
    admission: replica.AdmissionTrust,
    retained: replica.TableStamp,
    replacement: replica.DeviceClaim,
    policy: Digest,
    policy_floor: u64,
    revocation_floor: u64,
};

pub const Evidence = struct {
    context: *anyopaque,
    /// Confirm this exact scope, genesis, slot, authority and retention
    /// against independently certified history. Check that the signed
    /// retirement bounds the acknowledged prefix, the replacement is still
    /// authorized, and current policy and revocations are applied. A fetcher's
    /// description and the signed administrator statement alone are
    /// insufficient. The caller must guard these observations through use.
    current: *const fn (*anyopaque, Statement) anyerror!bool,
};

pub const Proof = struct {
    trust: Trust,
    retained: replica.InForce,
    enrollment: replica.InForce,
    handovers: []const replica.InForce = &.{},
    signature: codec.Signature,
    evidence: Evidence,

    pub fn verify(self: Proof, statement: Statement) !void {
        const message = try statement.message();
        const trust = self.trust;
        const store = statement.slot.scope.store_id;
        if (!std.meta.eql(store, trust.admission.store_id) or !std.meta.eql(store, self.retained.table.storeId()))
            return error.WrongStore;
        if (!std.meta.eql(statement.retained, trust.retained) or
            !std.meta.eql(replica.TableStamp.fromTable(self.retained), trust.retained) or
            !std.meta.eql(statement.current, trust.admission.current)) return error.StaleEnrollment;
        if (!std.meta.eql(statement.policy, trust.policy) or statement.policy_floor != trust.policy_floor or
            statement.revocation_floor != trust.revocation_floor) return error.StalePolicy;
        if (!statement.replacement.eql(trust.replacement.node)) return error.WrongReplacement;
        if (self.handovers.len > max_handovers) return error.LimitExceeded;

        _ = try replica.checkAdmission(trust.admission, trust.admission.pin, self.enrollment, self.handovers);
        try verifyTableSignature(self.retained);
        try verifyTableSignature(self.enrollment);
        for (self.handovers) |handover| try verifyTableSignature(handover);
        try replica.retainRows(self.retained, self.enrollment);

        const prior = self.retained.find(statement.lost) orelse return error.MissingPriorEnrollment;
        if (prior.closing != null) return error.MissingPriorEnrollment;
        var retired = self.enrollment.find(statement.lost) orelse return error.MissingRetirement;
        const closing = retired.closing orelse return error.MissingRetirement;
        retired.closing = null;
        if (!std.meta.eql(prior, retired) or !closing.at.eql(statement.closing)) return error.WrongRetirement;
        if (closing.at.seq != 0) {
            const head: codec.Head = .{ .store_id = store, .key = retired.key, .node = retired.node, .at = closing.at };
            replica.checkSignature(retired.key, &try head.message(), closing.signature) catch return error.BadClosingHead;
        } else if (!std.mem.allEqual(u8, &closing.signature, 0)) return error.BadClosingHead;

        const replacement = self.enrollment.find(statement.replacement) orelse return error.NodeNotEnrolled;
        if (replacement.closing != null) return error.NodeRetired;
        if (replacement.role != .member) return error.WrongReplacement;
        if (!std.meta.eql(replacement.key, trust.replacement.key) or
            !std.meta.eql(replacement.machine, trust.replacement.machine) or
            std.mem.allEqual(u8, &replacement.machine, 0)) return error.WrongReplacement;
        for (0..self.retained.table.len()) |i| {
            const previous = try self.retained.table.row(i);
            if (previous.node.eql(replacement.node) or aliases(previous, replacement)) return error.DuplicateDevice;
        }
        for (0..self.enrollment.table.len()) |i| {
            const row = try self.enrollment.table.row(i);
            if (!row.node.eql(replacement.node) and aliases(row, replacement)) return error.DuplicateDevice;
        }

        try replica.checkSignature(self.enrollment.table.adminKey(), &message, self.signature);
        if (!try self.evidence.current(self.evidence.context, statement)) return error.UnconfirmedCut;
    }
};

fn aliases(a: codec.Row, b: codec.Row) bool {
    return std.meta.eql(a.machine, b.machine) or std.meta.eql(a.key, b.key);
}

fn verifyTableSignature(in_force: replica.InForce) !void {
    const table = in_force.table;
    try replica.checkSignature(table.signedBy(), table.message(), table.signature());
}

fn le(value: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    return bytes;
}

const examples = @import("replica_codec_test.zig");
const e = std.testing;

fn tableSize(comptime rows: usize) usize {
    return codec.table_header_len + rows * codec.row_len + codec.signature_len;
}

pub const TestFixture = if (builtin.is_test) struct {
    statement: Statement,
    trust: Trust,
    signature: codec.Signature,
    retained_bytes: [tableSize(1)]u8,
    current_bytes: [tableSize(2)]u8,
    allowed: bool = true,

    pub fn init(slot: slots.Slot, genesis: arena.Hash, max_replies: u64, authority: Digest) !@This() {
        return build(slot, genesis, max_replies, authority, .regular);
    }

    pub fn proof(self: *@This()) !Proof {
        const pin = self.trust.admission.pin;
        const store = self.statement.slot.scope.store_id;
        const retained = (try replica.checkTable(store, &self.retained_bytes, pin, null)).accepted;
        const enrollment = (try replica.checkTable(store, &self.current_bytes, pin, retained)).accepted;
        return .{
            .trust = self.trust,
            .retained = retained,
            .enrollment = enrollment,
            .signature = self.signature,
            .evidence = .{ .context = self, .current = approve },
        };
    }

    fn approve(context: *anyopaque, statement: Statement) !bool {
        const self: *const @This() = @ptrCast(@alignCast(context));
        return self.allowed and std.meta.eql(self.statement, statement);
    }

    const Variant = enum { regular, same_machine, active_lost, changed_lost_machine, keeper };

    fn build(slot: slots.Slot, genesis: arena.Hash, max_replies: u64, authority: Digest, variant: Variant) !@This() {
        const store = slot.scope.store_id;
        const admin = try examples.Id.init("RU-15 administrator");
        const old_key = try examples.Id.init("RU-15 lost member");
        const new_key = try examples.Id.init("RU-15 replacement member");
        const old: codec.Row = .{
            .node = examples.name("lost"),
            .key = old_key.key,
            .machine = @splat(21),
            .role = .member,
            .site = examples.name("old-site"),
            .classes = 1,
        };
        var closed = old;
        const closing: codec.Position = .{ .seq = 17, .hash = arena.sha256Multihash("last acknowledged legacy prefix") };
        const closed_head: codec.Head = .{ .store_id = store, .key = old.key, .node = old.node, .at = closing };
        if (variant != .active_lost) closed.closing = .{ .at = closing, .signature = try old_key.sign(&try closed_head.message()) };
        if (variant == .changed_lost_machine) closed.machine = @splat(23);
        const replacement: codec.Row = .{
            .node = examples.name("replacement"),
            .key = new_key.key,
            .machine = if (variant == .same_machine) old.machine else @splat(22),
            .role = if (variant == .keeper) .keeper else .member,
            .site = examples.name("new-site"),
            .classes = 1,
        };
        const pin: replica.Pin = .{ .floor = 7, .admin_key = admin.key };
        var result: @This() = undefined;
        result.allowed = true;
        try signedTable(&result.retained_bytes, admin, store, 7, &.{old});
        try signedTable(&result.current_bytes, admin, store, 8, &.{ closed, replacement });
        const retained = (try replica.checkTable(store, &result.retained_bytes, pin, null)).accepted;
        const current = (try replica.checkTable(store, &result.current_bytes, pin, retained)).accepted;
        const retained_stamp = replica.TableStamp.fromTable(retained);
        const current_stamp = replica.TableStamp.fromTable(current);
        result.statement = .{
            .slot = slot,
            .genesis = genesis,
            .authority = authority,
            .max_replies = max_replies,
            .lost = old.node,
            .replacement = replacement.node,
            .closing = closing,
            .retained = retained_stamp,
            .current = current_stamp,
            .policy = @splat(11),
            .policy_floor = 12,
            .revocation_floor = 13,
        };
        result.trust = .{
            .admission = .{ .store_id = store, .pin = pin, .current = current_stamp },
            .retained = retained_stamp,
            .replacement = .{ .node = replacement.node, .key = replacement.key, .machine = replacement.machine },
            .policy = result.statement.policy,
            .policy_floor = result.statement.policy_floor,
            .revocation_floor = result.statement.revocation_floor,
        };
        result.signature = try admin.sign(&try result.statement.message());
        return result;
    }

    fn signedTable(out: []u8, administrator: examples.Id, store: codec.StoreId, version: u64, rows: []const codec.Row) !void {
        const raw = try codec.Table.encodeMessage(out, .{
            .store_id = store,
            .version = version,
            .signed_by = administrator.key,
            .admin_key = administrator.key,
        }, rows);
        out[raw.len..][0..codec.signature_len].* = try administrator.sign(raw);
    }
} else void;

fn sampleSlot() slots.Slot {
    return .{
        .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
        .epoch = 7,
        .generation = 2,
        .descriptor = arena.blake3Multihash("selected cut"),
        .previous = arena.blake3Multihash("previous cut"),
    };
}

test "custody restore authority signs the exact slot and still requires independent confirmation" {
    var fixture = try TestFixture.init(sampleSlot(), arena.blake3Multihash("genesis"), 128, @splat(5));
    var proof = try fixture.proof();
    try proof.verify(fixture.statement);

    const admin = try examples.Id.init("RU-15 administrator");
    var altered = fixture.statement;
    altered.slot.scope.tenant_id[0] ^= 0xff;
    try e.expectError(error.BadSignature, proof.verify(altered));
    proof.signature = try admin.sign(&try altered.message());
    try e.expectError(error.UnconfirmedCut, proof.verify(altered));

    proof = try fixture.proof();
    altered = fixture.statement;
    altered.slot.descriptor = arena.blake3Multihash("substituted selected cut");
    try e.expectError(error.BadSignature, proof.verify(altered));
    altered = fixture.statement;
    altered.genesis = arena.blake3Multihash("substituted genesis");
    try e.expectError(error.BadSignature, proof.verify(altered));
    altered = fixture.statement;
    altered.authority[0] ^= 0xff;
    try e.expectError(error.BadSignature, proof.verify(altered));
    altered = fixture.statement;
    altered.max_replies += 1;
    try e.expectError(error.BadSignature, proof.verify(altered));

    fixture.allowed = false;
    try e.expectError(error.UnconfirmedCut, proof.verify(fixture.statement));
}

test "custody restore authority rejects stale enrollment, revoked policy and the wrong signer" {
    var fixture = try TestFixture.init(sampleSlot(), arena.blake3Multihash("genesis"), 128, @splat(5));
    var proof = try fixture.proof();
    const statement = fixture.statement;

    proof.trust.admission.current.version += 1;
    try e.expectError(error.StaleEnrollment, proof.verify(statement));
    proof = try fixture.proof();
    proof.trust.retained.digest[0] ^= 0x80;
    try e.expectError(error.StaleEnrollment, proof.verify(statement));
    proof = try fixture.proof();
    proof.trust.policy_floor += 1;
    try e.expectError(error.StalePolicy, proof.verify(statement));
    proof = try fixture.proof();
    proof.trust.revocation_floor += 1;
    try e.expectError(error.StalePolicy, proof.verify(statement));

    proof = try fixture.proof();
    proof.trust.replacement.machine[0] ^= 1;
    try e.expectError(error.WrongReplacement, proof.verify(statement));
    proof = try fixture.proof();
    const nonadmin = try examples.Id.init("RU-15 replacement member");
    proof.signature = try nonadmin.sign(&try statement.message());
    try e.expectError(error.BadSignature, proof.verify(statement));

    proof = try fixture.proof();
    var forged = fixture.current_bytes;
    forged[forged.len - 1] ^= 1;
    proof.enrollment = .{ .table = try codec.Table.decode(&forged) };
    try e.expectError(error.BadSignature, proof.verify(statement));
}

test "custody restore authority requires a retained identity, exact retirement and a distinct member" {
    for ([_]TestFixture.Variant{ .same_machine, .active_lost, .changed_lost_machine, .keeper }) |variant| {
        var fixture = try TestFixture.build(sampleSlot(), arena.blake3Multihash("genesis"), 128, @splat(5), variant);
        const proof = try fixture.proof();
        const expected: anyerror = switch (variant) {
            .same_machine => error.DuplicateDevice,
            .active_lost => error.MissingRetirement,
            .changed_lost_machine => error.WrongRetirement,
            .keeper => error.WrongReplacement,
            .regular => unreachable,
        };
        try e.expectError(expected, proof.verify(fixture.statement));
    }

    var fixture = try TestFixture.init(sampleSlot(), arena.blake3Multihash("genesis"), 128, @splat(5));
    const proof = try fixture.proof();
    var altered = fixture.statement;
    altered.closing.seq -= 1;
    try e.expectError(error.WrongRetirement, proof.verify(altered));
    altered = fixture.statement;
    altered.slot.previous = null;
    try e.expectError(error.InvalidCut, proof.verify(altered));
}

test "custody restore authority accepts only the new administrator after verified handover" {
    var fixture = try TestFixture.init(sampleSlot(), arena.blake3Multihash("genesis"), 128, @splat(5));
    var proof = try fixture.proof();
    const old_admin = try examples.Id.init("RU-15 administrator");
    const new_admin = try examples.Id.init("RU-15 new administrator");
    const current = proof.enrollment.table;
    const rows = [_]codec.Row{ try current.row(0), try current.row(1) };
    var backing: [tableSize(2)]u8 = undefined;
    const handover = try codec.Table.encodeMessage(&backing, .{
        .store_id = current.storeId(),
        .version = current.version() + 1,
        .signed_by = old_admin.key,
        .admin_key = new_admin.key,
    }, &rows);
    backing[handover.len..][0..codec.signature_len].* = try old_admin.sign(handover);
    const rotated = (try replica.checkTable(current.storeId(), &backing, proof.trust.admission.pin, proof.enrollment)).accepted;
    fixture.statement.current = replica.TableStamp.fromTable(rotated);
    proof.trust.admission.current = fixture.statement.current;
    proof.enrollment = rotated;
    proof.signature = try new_admin.sign(&try fixture.statement.message());
    try e.expectError(error.PolicyUnsynchronized, proof.verify(fixture.statement));

    proof.handovers = &.{rotated};
    try proof.verify(fixture.statement);
    proof.signature = try old_admin.sign(&try fixture.statement.message());
    try e.expectError(error.BadSignature, proof.verify(fixture.statement));
}
