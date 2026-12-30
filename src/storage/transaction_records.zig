//! Private version-one descriptor and value codecs. The outer Arena address
//! binds all bytes. A descriptor is additionally checksummed for offline tools.
//! Order-preserving tree keys use big endian suffixes, never wire counters.
const std = @import("std");
const t = @import("transaction_types.zig");
const g = t.grants;
const arena = @import("arena.zig");
const A = std.mem.Allocator;
const Hash = t.Hash;
const Id = t.Id;
const Scope = t.Scope;
const zero_hash: Hash = @splat(0);
/// Binding the profile into genesis also separates the writer identities.
/// An older owner must reject this descriptor before it can interpret a cut.
pub const home_origin: t.Digest = "RURALTX1/cooperative-register/v2".*;
pub const space_origin: t.Digest = "RURALTX1/capacity-reservation/v1".*;

/// Bound into the hash of generation zero. A replaced FORMAT file cannot
/// disable expiry or change the authority profile. Keep every legacy byte
/// identical for domains with unlimited public history.
const window_tag = "RURALTX1/read-window/v1";
pub const Origin = struct {
    profile: enum(u8) { local, cooperative, guarded } = .local,
    public_window: u64 = 0,

    pub fn encode(self: Origin) t.Digest {
        if (self.public_window == 0) return switch (self.profile) {
            .local => @splat(0),
            .cooperative => home_origin,
            .guarded => space_origin,
        };
        var digest: t.Digest = undefined;
        digest[0..23].* = window_tag.*;
        digest[23] = @intFromEnum(self.profile);
        number(digest[24..], self.public_window);
        return digest;
    }

    pub fn decode(digest: t.Digest) !Origin {
        if (std.mem.allEqual(u8, &digest, 0)) return .{};
        if (std.meta.eql(digest, home_origin)) return .{ .profile = .cooperative };
        if (std.meta.eql(digest, space_origin)) return .{ .profile = .guarded };
        if (!std.mem.eql(u8, digest[0..23], window_tag)) return error.Corrupt;
        const n = read(digest[24..]);
        if (n == 0) return error.Corrupt;
        return .{ .public_window = n, .profile = switch (digest[23]) {
            0 => .local,
            1 => .cooperative,
            2 => .guarded,
            else => return error.Corrupt,
        } };
    }
};

pub fn number(out: []u8, n: u64) void {
    std.mem.writeInt(u64, out[0..8], n, .little);
}

pub fn read(raw: []const u8) u64 {
    return std.mem.readInt(u64, raw[0..8], .little);
}

pub fn seqKey(n: u64) [8]u8 {
    var out: [8]u8 = undefined;
    std.mem.writeInt(u64, &out, n, .big);
    return out;
}

pub fn opKey(client: Id, serial: u64) [24]u8 {
    return client ++ seqKey(serial);
}

pub fn valid(hash: Hash) !Hash {
    if (hash[0] != 0x1e or hash[1] != 0x20) return error.Corrupt;
    return hash;
}

pub fn optional(raw: []const u8) !?Hash {
    const h = raw[0..34].*;
    if (std.mem.eql(u8, &h, &zero_hash)) return null;
    return try valid(h);
}

pub fn source(store: *arena.Arena, limit: u64) arena.ReadSource {
    var opts = store.options;
    opts.max_blob_bytes = @min(limit, opts.max_blob_bytes);
    return .{ .dir = store.dir, .io = store.io, .options = opts, .packs = null };
}

/// This profile never packs or redacts internal metadata. Apply a smaller
/// per-record bound before allocating even if the caller permits large blobs.
pub fn object(store: *arena.Arena, a: A, hash: Hash, limit: u64) ![]u8 {
    const bytes = try source(store, limit).get(a, try valid(hash), null);
    errdefer a.free(bytes);
    // The full ReadSource read already authenticates the returned bytes.
    if (bytes.len > limit) return error.Corrupt;
    return bytes;
}

pub const Table = enum(u8) { keys, streams, facts, pins, allocations, replies, clients, history };
pub const table_count = std.meta.fields(Table).len;
pub const Roots = [table_count]?Hash;
pub const desc_size = 4 + 2 + 48 + 8 + 8 + 2 + 16 + 8 + 32 + 3 * 34 + 8 + table_count * 34 + 32;

pub const Descriptor = struct {
    scope: Scope,
    epoch: u64,
    generation: u64 = 0,
    op: ?t.Operation = null,
    client: Id = @splat(0),
    serial: u64 = 0,
    digest: t.Digest = @splat(0),
    previous: ?Hash = null,
    request: ?Hash = null,
    outcome: ?Hash = null,
    live_replies: u64 = 0,
    roots: Roots = @splat(null),

    pub fn encode(self: Descriptor) [desc_size]u8 {
        var b: [desc_size]u8 = @splat(0);
        b[0..4].* = "RTD1".*;
        std.mem.writeInt(u16, b[4..6], t.version, .little);
        b[6..54].* = self.scope.store_id ++ self.scope.tenant_id ++ self.scope.domain_id;
        number(b[54..], self.epoch);
        number(b[62..], self.generation);
        if (self.op) |op| std.mem.writeInt(u16, b[70..72], @intFromEnum(op), .little);
        b[72..88].* = self.client;
        number(b[88..], self.serial);
        b[96..128].* = self.digest;
        b[128..162].* = self.previous orelse zero_hash;
        b[162..196].* = self.request orelse zero_hash;
        b[196..230].* = self.outcome orelse zero_hash;
        number(b[230..], self.live_replies);
        for (self.roots, 0..) |root, index| b[238 + index * 34 ..][0..34].* = root orelse zero_hash;
        std.crypto.hash.sha2.Sha256.hash(b[0 .. b.len - 32], b[b.len - 32 ..], .{});
        return b;
    }

    pub fn decode(b: []const u8) !Descriptor {
        if (b.len != desc_size or !std.mem.eql(u8, b[0..4], "RTD1") or std.mem.readInt(u16, b[4..6], .little) != t.version) return error.Corrupt;
        var checksum: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(b[0 .. b.len - 32], &checksum, .{});
        if (!std.mem.eql(u8, &checksum, b[b.len - 32 ..])) return error.Corrupt;
        var d = Descriptor{
            .scope = .{ .store_id = b[6..22].*, .tenant_id = b[22..38].*, .domain_id = b[38..54].* },
            .epoch = read(b[54..]),
            .generation = read(b[62..]),
            .op = switch (std.mem.readInt(u16, b[70..72], .little)) {
                0 => null,
                0x0101 => .commit,
                0x0103 => .retire,
                0x0106 => .checkpoint,
                else => return error.Corrupt,
            },
            .client = b[72..88].*,
            .serial = read(b[88..]),
            .digest = b[96..128].*,
            .previous = try optional(b[128..]),
            .request = try optional(b[162..]),
            .outcome = try optional(b[196..]),
            .live_replies = read(b[230..]),
        };
        for (&d.roots, 0..) |*root, index| root.* = try optional(b[238 + index * 34 ..]);
        if (d.epoch == 0) return error.Corrupt;
        if (d.generation == 0) {
            var empty = Descriptor{ .scope = d.scope, .epoch = d.epoch };
            empty.digest = (try Origin.decode(d.digest)).encode();
            empty.roots[@intFromEnum(Table.allocations)] = d.roots[@intFromEnum(Table.allocations)];
            if (!std.meta.eql(empty, d)) return error.Corrupt;
        } else {
            if (d.op == null or d.previous == null or d.request == null or d.roots[@intFromEnum(Table.history)] == null) return error.Corrupt;
            if ((d.op == .commit) != (d.outcome != null)) return error.Corrupt;
            if (d.op == .checkpoint) {
                if (d.serial != 0 or !std.mem.allEqual(u8, &d.client, 0)) return error.Corrupt;
            } else if (d.serial == 0) return error.Corrupt;
        }
        return d;
    }
};

pub const Key = struct {
    generation: u64 = 0,
    address: ?Hash = null,
    pub fn encode(self: Key) [42]u8 {
        var result: [42]u8 = undefined;
        number(&result, self.generation);
        result[8..].* = self.address orelse zero_hash;
        return result;
    }
    pub fn decode(bytes: []const u8) !Key {
        if (bytes.len != 42 or read(bytes) == 0) return error.Corrupt;
        return .{ .generation = read(bytes), .address = try optional(bytes[8..]) };
    }
};

pub const Client = struct {
    last: u64 = 0,
    floor: u64 = 0,
    pub fn encode(self: Client) [16]u8 {
        var out: [16]u8 = undefined;
        number(&out, self.last);
        number(out[8..], self.floor);
        return out;
    }
    pub fn decode(b: []const u8) !Client {
        if (b.len != 16 or read(b) == 0 or read(b[8..]) > read(b)) return error.Corrupt;
        return .{ .last = read(b), .floor = read(b[8..]) };
    }
};

pub const Replay = struct {
    digest: t.Digest,
    generation: u64,
    request: Hash,
    outcome: Hash,
    pub fn encode(self: Replay) [108]u8 {
        var bytes: [108]u8 = undefined;
        bytes[0..32].* = self.digest;
        number(bytes[32..], self.generation);
        bytes[40..74].* = self.request;
        bytes[74..].* = self.outcome;
        return bytes;
    }
    pub fn decode(raw: []const u8) !Replay {
        if (raw.len != 108 or read(raw[32..]) == 0) return error.Corrupt;
        return .{ .digest = raw[0..32].*, .generation = read(raw[32..]), .request = try valid(raw[40..74].*), .outcome = try valid(raw[74..108].*) };
    }
};

pub fn pinBytes(p: t.Pin) [52]u8 {
    return [_]u8{ @intFromEnum(p.op), @intFromEnum(p.kind) } ++ p.root ++ p.owner;
}
pub fn parsePin(id: Id, bytes: []const u8) !t.Pin {
    if (bytes.len != 52) return error.Corrupt;
    return .{
        .id = id,
        .root = try valid(bytes[2..36].*),
        .owner = bytes[36..52].*,
        .op = switch (bytes[0]) {
            1 => .acquire,
            2 => .release,
            else => return error.Corrupt,
        },
        .kind = switch (bytes[1]) {
            1 => .blob,
            2 => .rlo1,
            else => return error.Corrupt,
        },
    };
}

pub fn grantKey(resource: g.ResourceKey, id: Id) [65]u8 {
    var out: [65]u8 = @splat(0);
    out[0..32].* = resource.account_id ++ resource.unit_id;
    if (resource.location) |l| {
        out[32] = if (l == .device) 1 else 2;
        out[33..49].* = switch (l) {
            inline else => |v| v,
        };
    }
    out[49..].* = id;
    return out;
}
pub fn grantBytes(row: g.Row) [67]u8 {
    var out: [67]u8 = @splat(0);
    if (row.parent_reservation_id) |id| {
        out[0] = 1;
        out[1..17].* = id;
    }
    out[17] = if (row.kind == .envelope) 1 else 2;
    out[18] = switch (row.status) {
        .open => 1,
        .settled => 2,
        .returned => 3,
        .closed => 4,
    };
    for ([_]u64{ row.generation, row.initial, row.free, row.direct, row.delegated, row.spent }, 0..) |v, i| number(out[19 + i * 8 ..], v);
    return out;
}
pub fn parseGrant(scope: Scope, k: []const u8, b: []const u8) !g.Row {
    if (k.len != 65 or b.len != 67) return error.Corrupt;
    const loc: ?g.Location = switch (k[32]) {
        0 => if (std.mem.allEqual(u8, k[33..49], 0)) null else return error.Corrupt,
        1 => .{ .device = k[33..49].* },
        2 => .{ .provider = k[33..49].* },
        else => return error.Corrupt,
    };
    return .{ .scope = scope, .resource = .{ .account_id = k[0..16].*, .unit_id = k[16..32].*, .location = loc }, .reservation_id = k[49..65].*, .parent_reservation_id = switch (b[0]) {
        0 => if (std.mem.allEqual(u8, b[1..17], 0)) null else return error.Corrupt,
        1 => b[1..17].*,
        else => return error.Corrupt,
    }, .kind = switch (b[17]) {
        1 => .envelope,
        2 => .direct,
        else => return error.Corrupt,
    }, .status = switch (b[18]) {
        1 => .open,
        2 => .settled,
        3 => .returned,
        4 => .closed,
        else => return error.Corrupt,
    }, .generation = read(b[19..]), .initial = read(b[27..]), .free = read(b[35..]), .direct = read(b[43..]), .delegated = read(b[51..]), .spent = read(b[59..]) };
}

pub const Frontier = struct {
    sequence: u64 = 0,
    hash: ?Hash = null,
    pub fn encode(self: Frontier) [42]u8 {
        var bytes: [42]u8 = undefined;
        number(&bytes, self.sequence);
        bytes[8..].* = self.hash.?;
        return bytes;
    }
    pub fn decode(b: []const u8) !Frontier {
        if (b.len != 42 or read(b) == 0) return error.Corrupt;
        return .{ .sequence = read(b), .hash = try valid(b[8..42].*) };
    }
};
pub fn factKey(buf: *[1 + t.max_stream + 8]u8, stream: []const u8, seq: u64) []const u8 {
    buf[0] = @intCast(stream.len);
    @memcpy(buf[1 .. 1 + stream.len], stream);
    buf[1 + stream.len ..][0..8].* = seqKey(seq);
    return buf[0 .. 9 + stream.len];
}
pub fn factBytes(fact: t.Fact, previous: ?Hash) [72]u8 {
    var bytes: [72]u8 = undefined;
    bytes[0..34].* = previous orelse zero_hash;
    std.mem.writeInt(u16, bytes[34..36], fact.kind, .little);
    std.mem.writeInt(u16, bytes[36..38], fact.schema, .little);
    bytes[38..].* = fact.payload;
    return bytes;
}
pub fn factHash(scope: Scope, epoch: u64, k: []const u8, b: []const u8) Hash {
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("Rural fact 1\x00");
    hasher.update(&scope.store_id);
    hasher.update(&scope.tenant_id);
    hasher.update(&scope.domain_id);
    var n: [8]u8 = undefined;
    number(&n, epoch);
    hasher.update(&n);
    hasher.update(k);
    hasher.update(b);
    var result: Hash = undefined;
    result[0..2].* = .{ 0x1e, 0x20 };
    hasher.final(result[2..]);
    return result;
}

test "transaction records descriptor rejects every changed byte and malformed length" {
    const e = std.testing;
    const genesis = Descriptor{ .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) }, .epoch = 7 };
    var bytes = genesis.encode();
    try e.expectEqualDeep(genesis, try Descriptor.decode(&bytes));
    for (&bytes) |*v| {
        v.* ^= 1;
        try e.expectError(error.Corrupt, Descriptor.decode(&bytes));
        v.* ^= 1;
    }
    try e.expectError(error.Corrupt, Descriptor.decode(bytes[0 .. bytes.len - 1]));
}

test "transaction genesis binds the public window to its exact authority profile" {
    const e = std.testing;
    for (std.enums.values(@FieldType(Origin, "profile"))) |profile| {
        for ([_]u64{ 0, 1, 200, std.math.maxInt(u64) }) |window| {
            const origin = Origin{ .profile = profile, .public_window = window };
            try e.expectEqualDeep(origin, try Origin.decode(origin.encode()));
        }
    }
    var digest = (Origin{ .public_window = 1 }).encode();
    digest[23] = 3;
    try e.expectError(error.Corrupt, Origin.decode(digest));
    digest[23] = 0;
    number(digest[24..], 0);
    try e.expectError(error.Corrupt, Origin.decode(digest));
}
