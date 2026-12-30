//! Fixed-size private checkpoint manifest. Its checksum detects damaged bytes.
//! Admission still requires a trusted descriptor address, the matching domain
//! and historical policy, and verification of the referenced state.

const std = @import("std");
const arena = @import("arena.zig");
const r = @import("transaction_records.zig");
const t = @import("transaction_types.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

const magic = "RCP1";
const version: u16 = 1;
const version_at = magic.len;
const genesis_at = version_at + @sizeOf(u16);
const authority_at = genesis_at + @sizeOf(t.Hash);
const max_replies_at = authority_at + @sizeOf(t.Digest);
const head_at = max_replies_at + @sizeOf(u64);
const intent_debt_at = head_at + r.desc_size;
const finish_debt_at = intent_debt_at + @sizeOf(u64);
const policy_at = finish_debt_at + @sizeOf(u64);
const checksum_at = policy_at + @sizeOf(t.Digest);

pub const size = checksum_at + Sha256.digest_length;

pub const Image = struct {
    genesis: t.Hash,
    authority: t.Digest,
    max_replies: u64,
    head: r.Descriptor,
    intent_debt: u64,
    finish_debt: u64,
    policy: t.Digest,

    pub fn encode(self: Image) ![size]u8 {
        try self.validate();
        const descriptor = self.head.encode();
        _ = try r.Descriptor.decode(&descriptor);
        var bytes: [size]u8 = undefined;
        bytes[0..version_at].* = magic.*;
        std.mem.writeInt(u16, bytes[version_at..genesis_at], version, .little);
        bytes[genesis_at..authority_at].* = self.genesis;
        bytes[authority_at..max_replies_at].* = self.authority;
        r.number(bytes[max_replies_at..head_at], self.max_replies);
        bytes[head_at..intent_debt_at].* = descriptor;
        r.number(bytes[intent_debt_at..finish_debt_at], self.intent_debt);
        r.number(bytes[finish_debt_at..policy_at], self.finish_debt);
        bytes[policy_at..checksum_at].* = self.policy;
        checksum(&bytes);
        return bytes;
    }

    pub fn decode(bytes: []const u8) !Image {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..version_at], magic) or
            std.mem.readInt(u16, bytes[version_at..genesis_at], .little) != version) return error.Corrupt;
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(bytes[0..checksum_at], &digest, .{});
        if (!std.mem.eql(u8, bytes[checksum_at..], &digest)) return error.Corrupt;
        const self = Image{
            .genesis = bytes[genesis_at..authority_at].*,
            .authority = bytes[authority_at..max_replies_at].*,
            .max_replies = r.read(bytes[max_replies_at..head_at]),
            .head = try r.Descriptor.decode(bytes[head_at..intent_debt_at]),
            .intent_debt = r.read(bytes[intent_debt_at..finish_debt_at]),
            .finish_debt = r.read(bytes[finish_debt_at..policy_at]),
            .policy = bytes[policy_at..checksum_at].*,
        };
        try self.validate();
        return self;
    }

    /// The published address binds the descriptor and all its root references.
    pub fn address(self: Image) t.Hash {
        return arena.blake3Multihash(&self.head.encode());
    }

    fn validate(self: Image) !void {
        _ = try r.valid(self.genesis);
        if (self.head.op != .checkpoint or self.max_replies == 0) return error.Corrupt;
        const debt = std.math.add(u64, self.intent_debt, self.finish_debt) catch return error.Corrupt;
        const reserved = std.math.add(u64, self.head.live_replies, debt) catch return error.Corrupt;
        if (reserved > self.max_replies) return error.Corrupt;
    }
};

fn checksum(bytes: *[size]u8) void {
    Sha256.hash(bytes[0..checksum_at], bytes[checksum_at..], .{});
}

fn example() Image {
    var image = Image{
        .genesis = arena.blake3Multihash("genesis"),
        .authority = @splat(1),
        .max_replies = 17,
        .head = .{
            .scope = .{ .store_id = @splat(2), .tenant_id = @splat(3), .domain_id = @splat(4) },
            .epoch = 5,
            .generation = 6,
            .op = .checkpoint,
            .digest = @splat(7),
            .previous = arena.blake3Multihash("previous"),
            .request = arena.blake3Multihash("request"),
            .live_replies = 7,
        },
        .intent_debt = 4,
        .finish_debt = 6,
        .policy = @splat(8),
    };
    for (&image.head.roots, 0..) |*root, i|
        root.* = arena.blake3Multihash(&.{@intCast(i)});
    return image;
}

test "transaction checkpoint image canonical round trip with all roots" {
    const e = std.testing;
    const image = example();
    const bytes = try image.encode();
    const decoded = try Image.decode(&bytes);
    try e.expectEqualDeep(image, decoded);
    try e.expectEqual(bytes, try decoded.encode());
    try e.expectEqual(arena.blake3Multihash(&image.head.encode()), decoded.address());

    var other = decoded;
    other.policy[0] ^= 0xff;
    try e.expectEqual(image.address(), other.address());
    try e.expect(!std.mem.eql(u8, &bytes, &(try other.encode())));
}

test "transaction checkpoint image refuses every single-byte mutation and wrong size" {
    const e = std.testing;
    const bytes = try example().encode();
    var changed = bytes;
    for (&changed) |*byte| {
        byte.* ^= 1;
        try e.expectError(error.Corrupt, Image.decode(&changed));
        byte.* ^= 1;
    }
    try e.expectError(error.Corrupt, Image.decode(bytes[0 .. size - 1]));
    try e.expectError(error.Corrupt, Image.decode(&(bytes ++ [_]u8{0})));
}

test "transaction checkpoint image refuses internally checksummed invalid fields" {
    const e = std.testing;
    var wrong_op = example();
    wrong_op.head.op = .retire;
    wrong_op.head.serial = 1;
    try e.expectError(error.Corrupt, wrong_op.encode());
    var bytes = try example().encode();
    bytes[head_at..intent_debt_at].* = wrong_op.head.encode();
    checksum(&bytes);
    try e.expectError(error.Corrupt, Image.decode(&bytes));

    var wrong_hash = example();
    wrong_hash.genesis[0] = 0xff;
    try e.expectError(error.Corrupt, wrong_hash.encode());
    bytes = try example().encode();
    bytes[genesis_at..authority_at].* = wrong_hash.genesis;
    checksum(&bytes);
    try e.expectError(error.Corrupt, Image.decode(&bytes));

    var wrong_root = example();
    wrong_root.head.roots[@intFromEnum(r.Table.keys)] = @splat(0xff);
    try e.expectError(error.Corrupt, wrong_root.encode());

    var over = example();
    over.max_replies -= 1;
    try e.expectError(error.Corrupt, over.encode());
    bytes = try example().encode();
    r.number(bytes[max_replies_at..head_at], over.max_replies);
    checksum(&bytes);
    try e.expectError(error.Corrupt, Image.decode(&bytes));

    over.max_replies = std.math.maxInt(u64);
    over.intent_debt = over.max_replies;
    try e.expectError(error.Corrupt, over.encode());
    over.finish_debt = 0;
    try e.expectError(error.Corrupt, over.encode());
}

test "transaction checkpoint image pin and retirement floor roots are address bound" {
    const e = std.testing;
    const original = example();
    const bytes = try original.encode();
    for ([_]r.Table{ .pins, .clients }) |table| {
        const index = @intFromEnum(table);
        var missing = original;
        missing.head.roots[index] = null;
        var replacement = bytes;
        replacement[head_at..intent_debt_at].* = missing.head.encode();
        try e.expectError(error.Corrupt, Image.decode(&replacement));
        checksum(&replacement);
        const decoded = try Image.decode(&replacement);
        try e.expectEqual(@as(?t.Hash, null), decoded.head.roots[index]);
        try e.expect(!std.mem.eql(u8, &original.address(), &decoded.address()));
    }
}
