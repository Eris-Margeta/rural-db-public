//! RU-18 readiness evidence for an independently expected write-floor plan.
//! Authentication binds a live enrolled member to the complete plan and its
//! claimed capabilities. Activation still requires host qualification of the
//! boot, build and disposable downgrade artifact.
const std = @import("std");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const t = @import("transaction_types.zig");
const Reader = @import("store_payload.zig").Reader;

const domain = "rural/upgrade-readiness/1\x00";
pub const plan_len: usize = 3 * 16 + 32 + 8 + 32 + 8 + 2 * 2 + 34 + 32;
pub const message_len: usize = domain.len + plan_len + 33 + 2 * 16 + 32 + 4 * 2 + 34;
pub const size: usize = message_len + codec.signature_len;

pub const Plan = struct {
    scope: t.Scope,
    configuration: t.Digest,
    membership: replica.TableStamp,
    revision: u64,
    current: u16,
    target: u16,
    cut: t.Hash,
    requirements: t.Digest,

    pub fn validate(self: Plan) !void {
        if (self.revision == 0 or self.current == 0 or self.target <= self.current or
            self.membership.version == 0 or self.membership.version > codec.max_sequence) return error.Malformed;
        if (zero(&self.scope.store_id) or zero(&self.scope.tenant_id) or zero(&self.scope.domain_id) or
            zero(&self.configuration) or zero(&self.membership.digest) or zero(&self.requirements) or
            !validAddress(self.cut)) return error.Malformed;
    }

    /// Canonical field bytes nested immediately after the readiness domain.
    pub fn encode(self: Plan) ![plan_len]u8 {
        try self.validate();
        return self.scope.store_id ++ self.scope.tenant_id ++ self.scope.domain_id ++
            self.configuration ++ le(u64, self.membership.version) ++ self.membership.digest ++
            le(u64, self.revision) ++ le(u16, self.current) ++ le(u16, self.target) ++ self.cut ++ self.requirements;
    }

    pub fn decode(bytes: []const u8) !Plan {
        if (bytes.len != plan_len) return error.Malformed;
        var r = Reader.init(bytes);
        const plan: Plan = .{
            .scope = .{ .store_id = (try r.id()).*, .tenant_id = (try r.id()).*, .domain_id = (try r.id()).* },
            .configuration = (try r.take(32))[0..32].*,
            .membership = .{ .version = try r.int(u64), .digest = (try r.take(32))[0..32].* },
            .revision = try r.int(u64),
            .current = try r.int(u16),
            .target = try r.int(u16),
            .cut = (try r.hash()).*,
            .requirements = (try r.take(32))[0..32].*,
        };
        try r.finish();
        try plan.validate();
        return plan;
    }
};

pub const Statement = struct {
    plan: Plan,
    node: codec.Name,
    device: codec.Machine,
    boot: t.Id,
    build: t.Digest,
    read_min: u16,
    read_max: u16,
    write_min: u16,
    write_max: u16,
    /// Address of the host-qualified evidence from a disposable generation.
    downgrade: t.Hash,

    pub fn message(self: Statement) ![message_len]u8 {
        const plan = try self.plan.encode();
        _ = try codec.Name.decode(&self.node.raw);
        if (zero(&self.device) or zero(&self.boot) or zero(&self.build) or
            !validAddress(self.downgrade)) return error.Malformed;
        if (self.read_min == 0 or self.read_min > self.plan.current or self.read_max < self.plan.target or
            self.write_min == 0 or self.write_min > self.plan.current or
            self.write_max < self.plan.target) return error.IncompatibleFloor;
        return domain.* ++ plan ++ self.node.raw ++ self.device ++ self.boot ++ self.build ++
            le(u16, self.read_min) ++ le(u16, self.read_max) ++ le(u16, self.write_min) ++
            le(u16, self.write_max) ++ self.downgrade;
    }
};

pub const Signed = struct {
    statement: Statement,
    signature: codec.Signature,

    pub fn encode(self: Signed) ![size]u8 {
        try signatureShape(self.signature);
        return (try self.statement.message()) ++ self.signature;
    }

    /// Decode validates framing and fields. Verify authenticates the signer.
    pub fn decode(bytes: []const u8) !Signed {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..domain.len], domain)) return error.Malformed;
        const plan = try Plan.decode(bytes[domain.len..][0..plan_len]);
        var r = Reader.init(bytes[domain.len + plan_len .. message_len]);
        const evidence: Signed = .{
            .statement = .{
                .plan = plan,
                .node = try codec.Name.decode((try r.take(33))[0..33]),
                .device = (try r.id()).*,
                .boot = (try r.id()).*,
                .build = (try r.take(32))[0..32].*,
                .read_min = try r.int(u16),
                .read_max = try r.int(u16),
                .write_min = try r.int(u16),
                .write_max = try r.int(u16),
                .downgrade = (try r.hash()).*,
            },
            .signature = bytes[message_len..][0..codec.signature_len].*,
        };
        try r.finish();
        _ = try evidence.statement.message();
        try signatureShape(evidence.signature);
        return evidence;
    }

    /// Enrollment must be the current table pinned independently of this
    /// evidence. Verification does not stand in for host qualification.
    pub fn verify(self: Signed, expected: Plan, enrollment: replica.InForce) !void {
        if (!std.meta.eql(self.statement.plan, expected)) return error.WrongPlan;
        const message = try self.statement.message();
        if (!std.meta.eql(enrollment.table.storeId(), expected.scope.store_id)) return error.WrongStore;
        if (!std.meta.eql(replica.TableStamp.fromTable(enrollment), expected.membership)) return error.StaleMembership;
        const member = enrollment.find(self.statement.node) orelse return error.NodeNotEnrolled;
        if (member.closing != null) return error.NodeRetired;
        if (member.role != .member) return error.WrongRole;
        if (!std.meta.eql(member.machine, self.statement.device)) return error.WrongDevice;
        try replica.checkSignature(member.key, &message, self.signature);
    }
};

fn zero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn validAddress(hash: t.Hash) bool {
    return hash[0] == 0x1e and hash[1] == 0x20 and !zero(hash[2..]);
}

fn signatureShape(signature: codec.Signature) !void {
    if (zero(signature[0..32]) or zero(signature[32..64])) return error.Malformed;
}

fn le(comptime T: type, value: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .little);
    return bytes;
}

const e = std.testing;
const fixture = @import("replica_codec_test.zig");
const arena = @import("arena.zig");
const table_size = codec.table_header_len + 3 * codec.row_len + codec.signature_len;

fn enrollmentAt(out: *[table_size]u8, version: u64) !replica.InForce {
    const admin = try fixture.Id.init("administrator");
    const rows = try fixture.exampleRows();
    const message = try codec.Table.encodeMessage(out, .{
        .store_id = fixture.store_id,
        .version = version,
        .signed_by = admin.key,
        .admin_key = admin.key,
    }, &rows);
    out[message.len..][0..codec.signature_len].* = try admin.sign(message);
    return (try replica.checkTable(fixture.store_id, out, .{ .admin_key = admin.key, .floor = 7 }, null)).accepted;
}

fn example(enrollment: replica.InForce) Statement {
    return .{
        .plan = .{
            .scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) },
            .configuration = @splat(3),
            .membership = replica.TableStamp.fromTable(enrollment),
            .revision = 0x1122,
            .current = 0x0102,
            .target = 0x0103,
            .cut = arena.blake3Multihash("certified pre-upgrade cut"),
            .requirements = @splat(4),
        },
        .node = fixture.name("atlas"),
        .device = fixture.machine("1"),
        .boot = @splat(5),
        .build = @splat(6),
        .read_min = 0x0101,
        .read_max = 0x0103,
        .write_min = 0x0102,
        .write_max = 0x0104,
        .downgrade = arena.blake3Multihash("downgrade exercise report"),
    };
}

fn sign(statement: Statement, comptime who: []const u8) !Signed {
    return .{
        .statement = statement,
        .signature = try (try fixture.Id.init(who)).sign(&try statement.message()),
    };
}

test "transaction upgrade statement fixed canonical bytes and exact signed plan" {
    var table_bytes: [table_size]u8 = undefined;
    const enrollment = try enrollmentAt(&table_bytes, 7);
    const statement = example(enrollment);
    const plan = try statement.plan.encode();
    try e.expectEqual(198, plan_len);
    try e.expectEqual(363, message_len);
    try e.expectEqual(427, size);
    try e.expectEqualSlices(u8, "\x22\x11\x00\x00\x00\x00\x00\x00\x02\x01\x03\x01", plan[120..132]);
    try e.expectEqualDeep(statement.plan, try Plan.decode(&plan));

    const signed = try sign(statement, "atlas");
    const encoded = try signed.encode();
    try e.expectEqualSlices(u8, domain, encoded[0..domain.len]);
    try e.expectEqualSlices(u8, &plan, encoded[domain.len..][0..plan_len]);
    const decoded = try Signed.decode(&encoded);
    try e.expectEqualDeep(signed, decoded);
    try e.expectEqual(encoded, try decoded.encode());
    try decoded.verify(statement.plan, enrollment);

    var unrelated = statement.plan;
    unrelated.cut = arena.blake3Multihash("unrelated certified cut");
    try e.expectError(error.WrongPlan, decoded.verify(unrelated, enrollment));
    unrelated = statement.plan;
    unrelated.requirements[0] ^= 0x80;
    try e.expectError(error.WrongPlan, decoded.verify(unrelated, enrollment));
    unrelated = statement.plan;
    unrelated.scope.domain_id[0] ^= 0x80;
    try e.expectError(error.WrongPlan, decoded.verify(unrelated, enrollment));
    unrelated = statement.plan;
    unrelated.scope.store_id[0] ^= 0x80;
    var foreign = statement;
    foreign.plan = unrelated;
    try e.expectError(error.WrongStore, (try sign(foreign, "atlas")).verify(unrelated, enrollment));
}

test "transaction upgrade statement refuses bad framing and unsupported floors" {
    var table_bytes: [table_size]u8 = undefined;
    const enrollment = try enrollmentAt(&table_bytes, 7);
    const statement = example(enrollment);
    const encoded = try (try sign(statement, "atlas")).encode();
    try e.expectError(error.Malformed, Signed.decode(encoded[0 .. encoded.len - 1]));
    try e.expectError(error.Malformed, Signed.decode(&(encoded ++ [_]u8{0})));

    var raw = encoded;
    raw[0] ^= 1;
    try e.expectError(error.Malformed, Signed.decode(&raw));
    raw = encoded;
    raw[domain.len + plan_len + 32] = 1;
    try e.expectError(error.Malformed, Signed.decode(&raw));
    raw = encoded;
    @memset(raw[message_len..][0..32], 0);
    try e.expectError(error.Malformed, Signed.decode(&raw));

    var malformed = statement;
    malformed.plan.target = malformed.plan.current;
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.plan.revision = 0;
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.plan.membership.digest = @splat(0);
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.build = @splat(0);
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.boot = @splat(0);
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.downgrade[0] = 0x12;
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.write_max = malformed.plan.current;
    try e.expectError(error.IncompatibleFloor, malformed.message());
    malformed = statement;
    malformed.read_min = malformed.plan.target;
    try e.expectError(error.IncompatibleFloor, malformed.message());
}

test "transaction upgrade statement requires a live enrolled member signing for its own device" {
    var table_bytes: [table_size]u8 = undefined;
    const enrollment = try enrollmentAt(&table_bytes, 7);
    const statement = example(enrollment);
    const signed = try sign(statement, "atlas");
    try e.expectError(error.BadSignature, (try sign(statement, "harbor")).verify(statement.plan, enrollment));
    var forged = signed;
    forged.statement.boot[0] ^= 0x80;
    try e.expectError(error.BadSignature, forged.verify(statement.plan, enrollment));

    var revised_bytes: [table_size]u8 = undefined;
    const revised = try enrollmentAt(&revised_bytes, 8);
    try e.expectError(error.StaleMembership, signed.verify(statement.plan, revised));

    var other = statement;
    other.device = fixture.machine("2");
    try e.expectError(error.WrongDevice, (try sign(other, "atlas")).verify(statement.plan, enrollment));
    other.node = fixture.name("harbor");
    try e.expectError(error.WrongRole, (try sign(other, "harbor")).verify(statement.plan, enrollment));
    other.node = fixture.name("old-mac");
    other.device = fixture.machine("3");
    try e.expectError(error.NodeRetired, (try sign(other, "old-mac")).verify(statement.plan, enrollment));
    other.node = fixture.name("unenrolled");
    try e.expectError(error.NodeNotEnrolled, (try sign(other, "atlas")).verify(statement.plan, enrollment));
}
