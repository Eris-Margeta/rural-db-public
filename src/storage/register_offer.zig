//! RU-17 cooperative handover offer. Authenticate the exact expected seal
//! against an independently current RU-07 membership. The owner must first
//! check the durable fence, transferred obligations and live policy. Decoding
//! or authenticating an offer does not install authority.
const std = @import("std");
const arena = @import("arena.zig");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const slots = @import("transaction_slots.zig");
const t = @import("transaction_types.zig");
const records = @import("transaction_records.zig");
const Reader = @import("store_payload.zig").Reader;

const domain = "rural/register-offer/1\x00";
pub const message_len: usize = domain.len + 48 + 2 * 8 + 3 * 34 +
    16 + 32 + 2 * 33 + 8 + 34 + 2 * 8 + 34 + 8 + 32;
pub const size: usize = message_len + codec.signature_len;

pub const Statement = struct {
    slot: slots.Slot,
    genesis: t.Hash,
    key: t.Id,
    configuration: t.Digest,
    source: codec.Name,
    recipient: codec.Name,
    /// Old register epoch. This offer authorizes only the immediate successor.
    epoch: u64,
    seal: t.Hash,
    index: u64,
    generation: u64,
    value: t.Hash,
    membership: replica.TableStamp,

    /// Fixed-length preimage with little-endian counters and canonical RU-07
    /// names. An offer always binds a non-genesis slot with a predecessor.
    pub fn message(self: Statement) ![message_len]u8 {
        const previous = self.slot.previous orelse return error.Malformed;
        const scope = self.slot.scope;
        if (self.slot.epoch == 0 or self.epoch == 0 or self.epoch == std.math.maxInt(u64) or
            self.generation == 0 or self.index <= self.generation or self.slot.generation < self.index or
            self.membership.version == 0 or self.membership.version > codec.max_sequence) return error.Malformed;
        if (allZero(&scope.store_id) or allZero(&scope.tenant_id) or allZero(&scope.domain_id) or
            allZero(&self.key) or allZero(&self.configuration) or allZero(&self.membership.digest)) return error.Malformed;
        for ([_]t.Hash{ self.slot.descriptor, previous, self.genesis, self.seal, self.value }) |address|
            _ = records.valid(address) catch return error.Malformed;
        // A seal is a successor of an initialized register, so neither its
        // latest descriptor nor its immediate predecessor can be genesis.
        if (std.meta.eql(self.slot.descriptor, previous) or std.meta.eql(self.slot.descriptor, self.genesis) or
            std.meta.eql(previous, self.genesis)) return error.Malformed;
        _ = try codec.Name.decode(&self.source.raw);
        _ = try codec.Name.decode(&self.recipient.raw);
        if (self.source.eql(self.recipient)) return error.DuplicateDevice;
        return domain.* ++ scope.store_id ++ scope.tenant_id ++ scope.domain_id ++
            le(self.slot.epoch) ++ le(self.slot.generation) ++ self.slot.descriptor ++ previous ++ self.genesis ++
            self.key ++ self.configuration ++ self.source.raw ++ self.recipient.raw ++ le(self.epoch) ++ self.seal ++
            le(self.index) ++ le(self.generation) ++ self.value ++ le(self.membership.version) ++ self.membership.digest;
    }
};

pub const Signed = struct {
    statement: Statement,
    signature: codec.Signature,

    pub fn encode(self: Signed) ![size]u8 {
        try signatureShape(self.signature);
        return (try self.statement.message()) ++ self.signature;
    }

    /// Structural decoding only. Use verify before acting on a signed offer.
    pub fn decode(bytes: []const u8) !Signed {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..domain.len], domain)) return error.Malformed;
        var r = Reader.init(bytes[domain.len..message_len]);
        const offer: Signed = .{
            .statement = .{
                .slot = .{
                    .scope = .{ .store_id = (try r.id()).*, .tenant_id = (try r.id()).*, .domain_id = (try r.id()).* },
                    .epoch = try r.int(u64),
                    .generation = try r.int(u64),
                    .descriptor = (try r.hash()).*,
                    .previous = (try r.hash()).*,
                },
                .genesis = (try r.hash()).*,
                .key = (try r.id()).*,
                .configuration = (try r.take(32))[0..32].*,
                .source = try codec.Name.decode((try r.take(33))[0..33]),
                .recipient = try codec.Name.decode((try r.take(33))[0..33]),
                .epoch = try r.int(u64),
                .seal = (try r.hash()).*,
                .index = try r.int(u64),
                .generation = try r.int(u64),
                .value = (try r.hash()).*,
                .membership = .{ .version = try r.int(u64), .digest = (try r.take(32))[0..32].* },
            },
            .signature = bytes[message_len..][0..codec.signature_len].*,
        };
        try r.finish();
        _ = try offer.statement.message();
        try signatureShape(offer.signature);
        return offer;
    }

    /// expected and enrollment are independently checked host inputs.
    /// enrollment must be the current table pinned to expected.membership.
    pub fn verify(self: Signed, expected: Statement, enrollment: replica.InForce) !void {
        if (!std.meta.eql(self.statement, expected)) return error.WrongOffer;
        const message = try self.statement.message();
        if (!std.meta.eql(enrollment.table.storeId(), expected.slot.scope.store_id)) return error.WrongStore;
        if (!std.meta.eql(replica.TableStamp.fromTable(enrollment), expected.membership)) return error.StaleMembership;
        const source = enrollment.find(expected.source) orelse return error.NodeNotEnrolled;
        const recipient = enrollment.find(expected.recipient) orelse return error.NodeNotEnrolled;
        if (source.closing != null or recipient.closing != null) return error.NodeRetired;
        if (source.role != .member or recipient.role != .member) return error.WrongRole;
        if (allZero(&source.machine) or allZero(&recipient.machine)) return error.Malformed;
        if (std.meta.eql(source.machine, recipient.machine) or std.meta.eql(source.key, recipient.key))
            return error.DuplicateDevice;
        try replica.checkSignature(source.key, &message, self.signature);
    }
};

fn allZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn signatureShape(signature: codec.Signature) !void {
    if (allZero(signature[0..32]) or allZero(signature[32..64])) return error.Malformed;
}

fn le(value: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    return bytes;
}

const e = std.testing;
const fixture = @import("replica_codec_test.zig");
const table_size = codec.table_header_len + 3 * codec.row_len + codec.signature_len;

fn members(out: *[table_size]u8, version: u64, mode: enum { regular, alias, keeper, retired_source }) !replica.InForce {
    const admin = try fixture.Id.init("administrator");
    var rows = try fixture.exampleRows();
    if (mode != .keeper) rows[1].role = .member;
    if (mode == .alias) rows[1].machine = rows[0].machine;
    if (mode == .retired_source) rows[0].closing = try fixture.closingOf(try fixture.Id.init("atlas"), "atlas", fixture.at(42, fixture.row42));
    const message = try codec.Table.encodeMessage(out, .{
        .store_id = fixture.store_id,
        .version = version,
        .signed_by = admin.key,
        .admin_key = admin.key,
    }, &rows);
    out[message.len..][0..codec.signature_len].* = try admin.sign(message);
    return (try replica.checkTable(fixture.store_id, out, .{ .admin_key = admin.key, .floor = 7 }, null)).accepted;
}

fn example(table: replica.InForce) Statement {
    return .{
        .slot = .{
            .scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) },
            .epoch = 0x1122,
            .generation = 0x0102,
            .descriptor = arena.blake3Multihash("sealed transaction cut"),
            .previous = arena.blake3Multihash("previous transaction cut"),
        },
        .genesis = arena.blake3Multihash("genesis"),
        .key = @splat(3),
        .configuration = @splat(4),
        .source = fixture.name("atlas"),
        .recipient = fixture.name("harbor"),
        .epoch = 7,
        .seal = arena.blake3Multihash("register seal"),
        .index = 2,
        .generation = 1,
        .value = arena.blake3Multihash("register value"),
        .membership = replica.TableStamp.fromTable(table),
    };
}

fn sign(statement: Statement, comptime who: []const u8) !Signed {
    return .{ .statement = statement, .signature = try (try fixture.Id.init(who)).sign(&try statement.message()) };
}

test "transaction register offer canonical round trip authenticates the exact current seal" {
    var table_bytes: [table_size]u8 = undefined;
    const table = try members(&table_bytes, 7, .regular);
    const statement = example(table);
    const signed = try sign(statement, "atlas");
    const bytes = try signed.encode();
    try e.expectEqual(435, message_len);
    try e.expectEqual(499, size);
    try e.expectEqualSlices(u8, domain, bytes[0..domain.len]);
    try e.expectEqualSlices(u8, "\x22\x11\x00\x00\x00\x00\x00\x00\x02\x01\x00\x00\x00\x00\x00\x00", bytes[domain.len + 48 ..][0..16]);
    const decoded = try Signed.decode(&bytes);
    try e.expectEqualDeep(signed, decoded);
    try e.expectEqual(bytes, try decoded.encode());
    try decoded.verify(statement, table);

    var changed = statement;
    changed.slot.scope.tenant_id[0] ^= 0x80;
    try e.expectError(error.WrongOffer, decoded.verify(changed, table));
    changed = statement;
    changed.slot.descriptor = arena.blake3Multihash("different exact cut");
    try e.expectError(error.WrongOffer, decoded.verify(changed, table));
    changed = statement;
    changed.value = arena.blake3Multihash("different value");
    try e.expectError(error.WrongOffer, (try sign(changed, "atlas")).verify(statement, table));
    var forged = signed;
    forged.statement.epoch += 1;
    try e.expectError(error.BadSignature, forged.verify(forged.statement, table));
}

test "transaction register offer rejects invalid framing and impossible seal counters" {
    var table_bytes: [table_size]u8 = undefined;
    const table = try members(&table_bytes, 7, .regular);
    const statement = example(table);
    const signed = try sign(statement, "atlas");
    const bytes = try signed.encode();
    try e.expectError(error.Malformed, Signed.decode(bytes[0 .. bytes.len - 1]));
    try e.expectError(error.Malformed, Signed.decode(&(bytes ++ [_]u8{0})));

    var raw = bytes;
    raw[0] ^= 1;
    try e.expectError(error.Malformed, Signed.decode(&raw));
    raw = bytes;
    const source_at = domain.len + 48 + 2 * 8 + 3 * 34 + 16 + 32;
    raw[source_at + 32] = 1;
    try e.expectError(error.Malformed, Signed.decode(&raw));
    raw = bytes;
    @memset(raw[message_len..][0..32], 0);
    try e.expectError(error.Malformed, Signed.decode(&raw));

    var malformed = statement;
    malformed.slot.previous = null;
    try e.expectError(error.Malformed, malformed.message());
    malformed.slot.previous = statement.genesis;
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.slot.generation = malformed.index - 1;
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.generation = malformed.index;
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.epoch = std.math.maxInt(u64);
    try e.expectError(error.Malformed, malformed.message());
    malformed = statement;
    malformed.recipient = malformed.source;
    try e.expectError(error.DuplicateDevice, malformed.message());
}

test "transaction register offer refuses old enrollment, aliases, retired identities and wrong signatures" {
    var table_bytes: [table_size]u8 = undefined;
    const table = try members(&table_bytes, 7, .regular);
    const statement = example(table);
    const signed = try sign(statement, "atlas");
    try e.expectError(error.BadSignature, (try sign(statement, "harbor")).verify(statement, table));
    var high = signed;
    high.signature = fixture.otherS(signed.signature);
    try e.expectError(error.HighS, high.verify(statement, table));

    var revised_bytes: [table_size]u8 = undefined;
    const newer = try members(&revised_bytes, 8, .regular);
    try e.expectError(error.StaleMembership, signed.verify(statement, newer));

    const aliased = try members(&revised_bytes, 8, .alias);
    const alias_offer = example(aliased);
    try e.expectError(error.DuplicateDevice, (try sign(alias_offer, "atlas")).verify(alias_offer, aliased));

    const keeper = try members(&revised_bytes, 8, .keeper);
    const keeper_offer = example(keeper);
    try e.expectError(error.WrongRole, (try sign(keeper_offer, "atlas")).verify(keeper_offer, keeper));

    const retired = try members(&revised_bytes, 8, .retired_source);
    const retired_source = example(retired);
    try e.expectError(error.NodeRetired, (try sign(retired_source, "atlas")).verify(retired_source, retired));
    var retired_recipient = retired_source;
    retired_recipient.source = fixture.name("harbor");
    retired_recipient.recipient = fixture.name("old-mac");
    try e.expectError(error.NodeRetired, (try sign(retired_recipient, "harbor")).verify(retired_recipient, retired));

    var absent_recipient = statement;
    absent_recipient.recipient = fixture.name("unenrolled");
    try e.expectError(error.NodeNotEnrolled, (try sign(absent_recipient, "atlas")).verify(absent_recipient, table));
    var foreign = statement;
    foreign.slot.scope.store_id[0] ^= 0x80;
    try e.expectError(error.WrongStore, (try sign(foreign, "atlas")).verify(foreign, table));
}
