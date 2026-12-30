//! Canonical RU-17 cooperative single-key register record. Validation checks
//! one transition from an independently verified predecessor. The caller
//! authenticates the home, signed offer and complete pinned closure, then
//! compares the live predecessor before publishing.
const std = @import("std");
const t = @import("transaction_types.zig");
const codec = @import("replica_codec.zig");
const bytes_codec = @import("transaction_records.zig");
const arena = @import("arena.zig");

pub const Action = enum(u8) { create = 1, write = 2, seal = 3, accept = 4 };

// RRG1, scope, key, configuration, home, epoch, index, generation, value,
// client, serial, digest, predecessor, action, recipient, seal, offer. Integers
// are u64 LE. Names are the existing 33-byte RU-07 form. Optional names and
// BLAKE3 addresses use the all-zero slot for absence.
const magic = "RRG1";
const scope_at = magic.len;
const key_at = scope_at + 48;
const configuration_at = key_at + @sizeOf(t.Id);
const home_at = configuration_at + @sizeOf(t.Digest);
const epoch_at = home_at + 33;
const index_at = epoch_at + 8;
const generation_at = index_at + 8;
const value_at = generation_at + 8;
const client_at = value_at + @sizeOf(t.Hash);
const serial_at = client_at + @sizeOf(t.Id);
const digest_at = serial_at + 8;
const prior_at = digest_at + @sizeOf(t.Digest);
const action_at = prior_at + @sizeOf(t.Hash);
const recipient_at = action_at + 1;
const seal_at = recipient_at + 33;
const offer_at = seal_at + @sizeOf(t.Hash);
pub const size = offer_at + @sizeOf(t.Hash);
const absent_hash: t.Hash = @splat(0);
const absent_name: [33]u8 = @splat(0);

pub const Record = struct {
    scope: t.Scope,
    key: t.Id,
    configuration: t.Digest,
    home: codec.Name,
    /// Register leadership epoch, independent of the enclosing store epoch.
    epoch: u64,
    index: u64,
    generation: u64,
    value: t.Hash,
    client: t.Id,
    serial: u64,
    digest: t.Digest,
    prior: ?t.Hash = null,
    action: Action,
    recipient: ?codec.Name = null,
    seal: ?t.Hash = null,
    offer: ?t.Hash = null,

    pub fn encode(self: Record) error{InvalidRecord}![size]u8 {
        try self.checkShape();
        var bytes: [size]u8 = undefined;
        bytes[0..scope_at].* = magic.*;
        bytes[scope_at..key_at].* = self.scope.store_id ++ self.scope.tenant_id ++ self.scope.domain_id;
        bytes[key_at..configuration_at].* = self.key;
        bytes[configuration_at..home_at].* = self.configuration;
        bytes[home_at..epoch_at].* = self.home.raw;
        bytes_codec.number(bytes[epoch_at..index_at], self.epoch);
        bytes_codec.number(bytes[index_at..generation_at], self.index);
        bytes_codec.number(bytes[generation_at..value_at], self.generation);
        bytes[value_at..client_at].* = self.value;
        bytes[client_at..serial_at].* = self.client;
        bytes_codec.number(bytes[serial_at..digest_at], self.serial);
        bytes[digest_at..prior_at].* = self.digest;
        bytes[prior_at..action_at].* = self.prior orelse absent_hash;
        bytes[action_at] = @intFromEnum(self.action);
        bytes[recipient_at..seal_at].* = if (self.recipient) |name| name.raw else absent_name;
        bytes[seal_at..offer_at].* = self.seal orelse absent_hash;
        bytes[offer_at..].* = self.offer orelse absent_hash;
        return bytes;
    }

    pub fn decode(bytes: []const u8) error{Corrupt}!Record {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..scope_at], magic)) return error.Corrupt;
        const recipient = bytes[recipient_at..][0..33];
        const raw: Record = .{
            .scope = .{
                .store_id = bytes[scope_at..][0..16].*,
                .tenant_id = bytes[scope_at + 16 ..][0..16].*,
                .domain_id = bytes[scope_at + 32 ..][0..16].*,
            },
            .key = bytes[key_at..][0..16].*,
            .configuration = bytes[configuration_at..][0..32].*,
            .home = codec.Name.decode(bytes[home_at..][0..33]) catch return error.Corrupt,
            .epoch = bytes_codec.read(bytes[epoch_at..]),
            .index = bytes_codec.read(bytes[index_at..]),
            .generation = bytes_codec.read(bytes[generation_at..]),
            .value = bytes[value_at..][0..34].*,
            .client = bytes[client_at..][0..16].*,
            .serial = bytes_codec.read(bytes[serial_at..]),
            .digest = bytes[digest_at..][0..32].*,
            .prior = try bytes_codec.optional(bytes[prior_at..]),
            .action = std.enums.fromInt(Action, bytes[action_at]) orelse return error.Corrupt,
            .recipient = if (std.mem.eql(u8, recipient, &absent_name)) null else codec.Name.decode(recipient) catch return error.Corrupt,
            .seal = try bytes_codec.optional(bytes[seal_at..]),
            .offer = try bytes_codec.optional(bytes[offer_at..]),
        };
        raw.checkShape() catch return error.Corrupt;
        return raw;
    }

    pub fn address(self: Record) error{InvalidRecord}!t.Hash {
        return arena.blake3Multihash(&try self.encode());
    }

    /// The transaction engine owns client serial admission and request replay.
    /// A valid successor is not itself proof of a signature or of custody.
    pub fn validate(self: Record, previous: ?Record) error{ InvalidRecord, InvalidSuccessor }!void {
        try self.checkShape();
        const old = previous orelse {
            if (self.action != .create) return error.InvalidSuccessor;
            return;
        };
        if (self.action == .create) return error.InvalidSuccessor;
        const prior = try old.address();
        if (!self.scope.eql(old.scope) or !std.meta.eql(self.key, old.key) or
            !std.meta.eql(self.configuration, old.configuration) or !std.meta.eql(self.prior.?, prior) or
            !next(old.index, self.index)) return error.InvalidSuccessor;
        if (old.action == .seal) {
            if (self.action != .accept or !self.home.eql(old.recipient.?) or !next(old.epoch, self.epoch) or
                self.generation != old.generation or !std.meta.eql(self.value, old.value)) return error.InvalidSuccessor;
            return;
        }
        if (!self.home.eql(old.home) or self.epoch != old.epoch) return error.InvalidSuccessor;
        switch (self.action) {
            .create, .accept => return error.InvalidSuccessor,
            .write => if (!next(old.generation, self.generation) or std.meta.eql(self.value, old.value)) return error.InvalidSuccessor,
            .seal => if (self.generation != old.generation or !std.meta.eql(self.value, old.value)) return error.InvalidSuccessor,
        }
    }

    fn checkShape(self: Record) error{InvalidRecord}!void {
        if (self.epoch == 0 or self.index == 0 or self.generation == 0 or self.serial == 0 or
            self.epoch > self.index or self.generation > self.index) return error.InvalidRecord;
        _ = codec.Name.decode(&self.home.raw) catch return error.InvalidRecord;
        _ = bytes_codec.valid(self.value) catch return error.InvalidRecord;
        if (self.prior) |hash| _ = bytes_codec.valid(hash) catch return error.InvalidRecord;
        if (self.seal) |hash| _ = bytes_codec.valid(hash) catch return error.InvalidRecord;
        if (self.offer) |hash| _ = bytes_codec.valid(hash) catch return error.InvalidRecord;
        if (self.recipient) |name| _ = codec.Name.decode(&name.raw) catch return error.InvalidRecord;
        if ((self.action == .create) != (self.prior == null) or
            (self.action == .seal) != (self.recipient != null) or
            (self.action == .accept) != (self.seal != null) or
            (self.action == .accept) != (self.offer != null)) return error.InvalidRecord;
        if (self.action != .create and self.index < 2) return error.InvalidRecord;
        switch (self.action) {
            .create => if (self.epoch != 1 or self.generation != 1 or self.index != 1) return error.InvalidRecord,
            .write => if (self.generation < 2) return error.InvalidRecord,
            .seal => if (self.home.eql(self.recipient.?) or self.epoch == std.math.maxInt(u64) or self.index == std.math.maxInt(u64))
                return error.InvalidRecord,
            .accept => if (self.epoch < 2 or self.index < 3 or !std.meta.eql(self.seal.?, self.prior.?) or
                std.meta.eql(self.offer.?, self.seal.?)) return error.InvalidRecord,
        }
    }
};

fn next(before: u64, after: u64) bool {
    return (std.math.add(u64, before, 1) catch return false) == after;
}

const testing = std.testing;

fn nodeName(comptime node: []const u8) codec.Name {
    return codec.Name.init(node) catch unreachable;
}

fn initial() Record {
    return .{
        .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
        .key = @splat(4),
        .configuration = @splat(5),
        .home = nodeName("atlas"),
        .epoch = 1,
        .index = 1,
        .generation = 1,
        .value = arena.blake3Multihash("first value"),
        .client = @splat(6),
        .serial = 0x0102,
        .digest = @splat(7),
        .action = .create,
    };
}

fn writeAfter(old: Record, value: []const u8) !Record {
    var result = old;
    result.index += 1;
    result.generation += 1;
    result.value = arena.blake3Multihash(value);
    result.prior = try old.address();
    result.action = .write;
    result.recipient = null;
    result.seal = null;
    result.offer = null;
    result.digest = @splat(8);
    return result;
}

fn sealAfter(old: Record, recipient: codec.Name) !Record {
    var result = old;
    result.index += 1;
    result.prior = try old.address();
    result.action = .seal;
    result.recipient = recipient;
    result.seal = null;
    result.offer = null;
    result.digest = @splat(9);
    return result;
}

fn acceptAfter(old: Record) !Record {
    var result = old;
    result.index += 1;
    result.epoch += 1;
    result.home = old.recipient.?;
    result.prior = try old.address();
    result.action = .accept;
    result.recipient = null;
    result.seal = result.prior;
    result.offer = arena.blake3Multihash("independent signed offer bytes");
    result.client = @splat(10);
    result.serial = 1;
    result.digest = @splat(11);
    return result;
}

test "transaction register record exact canonical layout and all phases round trip" {
    const root = initial();
    const write = try writeAfter(root, "second value");
    const sealed = try sealAfter(write, nodeName("harbor"));
    const accepted = try acceptAfter(sealed);
    try root.validate(null);
    try write.validate(root);
    try sealed.validate(write);
    try accepted.validate(sealed);
    try (try writeAfter(accepted, "new home value")).validate(accepted);
    const second_seal = try sealAfter(accepted, nodeName("cedar"));
    const second_accept = try acceptAfter(second_seal);
    try second_seal.validate(accepted);
    try second_accept.validate(second_seal);

    const first = try root.encode();
    try testing.expectEqual(383, size);
    try testing.expectEqualSlices(u8, "RRG1", first[0..4]);
    try testing.expectEqualSlices(u8, "\x02\x01\x00\x00\x00\x00\x00\x00", first[207..215]);
    try testing.expectEqualSlices(u8, "\x05atlas", first[100..106]);
    try testing.expectEqualSlices(u8, &absent_hash, first[247..281]);
    try testing.expectEqual(1, first[281]);
    const transferred = try accepted.encode();
    try testing.expectEqualSlices(u8, "\x02\x00\x00\x00\x00\x00\x00\x00", transferred[133..141]);
    try testing.expectEqualSlices(u8, "\x04\x00\x00\x00\x00\x00\x00\x00", transferred[141..149]);
    try testing.expectEqualSlices(u8, "\x02\x00\x00\x00\x00\x00\x00\x00", transferred[149..157]);
    try testing.expectEqualSlices(u8, &try sealed.address(), transferred[315..349]);
    try testing.expectEqualSlices(u8, &accepted.offer.?, transferred[349..383]);
    for ([_]Record{ root, write, sealed, accepted }) |record| {
        const raw = try record.encode();
        try testing.expectEqualDeep(record, try Record.decode(&raw));
        try testing.expectEqualDeep(arena.blake3Multihash(&raw), try record.address());
    }
}

test "transaction register record rejects malformed names addresses fields and trailing bytes" {
    const root = initial();
    const sealed = try sealAfter(root, nodeName("harbor"));
    const good = try sealed.encode();
    for (0..size) |i| try testing.expectError(error.Corrupt, Record.decode(good[0..i]));
    try testing.expectError(error.Corrupt, Record.decode(&(good ++ [_]u8{0})));
    for ([_]usize{ 0, home_at + 8, recipient_at + 10, value_at, prior_at, offer_at, action_at }) |offset| {
        var damaged = good;
        damaged[offset] ^= 0x80;
        try testing.expectError(error.Corrupt, Record.decode(&damaged));
    }
    var bad = root;
    bad.serial = 0;
    try testing.expectError(error.InvalidRecord, bad.encode());
    bad = sealed;
    bad.recipient = root.home;
    try testing.expectError(error.InvalidRecord, bad.encode());
    bad = try acceptAfter(sealed);
    bad.seal = root.value;
    try testing.expectError(error.InvalidRecord, bad.encode());
    bad = try acceptAfter(sealed);
    bad.offer = bad.seal;
    try testing.expectError(error.InvalidRecord, bad.encode());
}

test "transaction register record binds predecessor and permits only nominated acceptance after sealing" {
    const root = initial();
    const write = try writeAfter(root, "second value");
    const sealed = try sealAfter(write, nodeName("harbor"));
    const accepted = try acceptAfter(sealed);
    try testing.expectError(error.InvalidSuccessor, root.validate(root));
    try testing.expectError(error.InvalidSuccessor, write.validate(null));
    try testing.expectError(error.InvalidSuccessor, sealed.validate(root));
    try testing.expectError(error.InvalidSuccessor, accepted.validate(write));
    try testing.expectError(error.InvalidSuccessor, (try writeAfter(sealed, "fenced caller")).validate(sealed));
    try testing.expectError(error.InvalidSuccessor, (try sealAfter(sealed, nodeName("cedar"))).validate(sealed));
    try testing.expectError(error.InvalidSuccessor, (try writeAfter(root, "first value")).validate(root));

    for (0..9) |case| {
        var candidate = accepted;
        switch (case) {
            0 => candidate.home = root.home,
            1 => candidate.home = nodeName("cedar"),
            2 => candidate.epoch += 1,
            3 => candidate.index += 1,
            4 => candidate.generation += 1,
            5 => candidate.value = root.value,
            6 => candidate.scope.tenant_id[0] ^= 1,
            7 => candidate.configuration[0] ^= 1,
            8 => candidate.key[0] ^= 1,
            else => unreachable,
        }
        try testing.expectError(error.InvalidSuccessor, candidate.validate(sealed));
    }
    var stale = try writeAfter(accepted, "stale old home");
    stale.home = root.home;
    stale.epoch = root.epoch;
    try testing.expectError(error.InvalidSuccessor, stale.validate(accepted));
    var equivocation = sealed;
    equivocation.digest[0] ^= 1;
    try testing.expectError(error.InvalidSuccessor, accepted.validate(equivocation));
}

test "transaction register record counters cannot wrap or seal an exhausted index" {
    const root = initial();
    var old = try writeAfter(root, "full counter");
    old.index = std.math.maxInt(u64);
    old.generation = old.index;
    var candidate = try writeAfter(root, "wrapped counter");
    candidate.prior = try old.address();
    try testing.expectError(error.InvalidSuccessor, candidate.validate(old));
    candidate = try sealAfter(root, nodeName("harbor"));
    candidate.index = std.math.maxInt(u64);
    try testing.expectError(error.InvalidRecord, candidate.encode());
}
