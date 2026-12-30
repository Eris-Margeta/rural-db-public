const std = @import("std");
const grant = @import("storage/authority_grant.zig");
const format = @import("storage/grove_format.zig");
const e = std.testing;
const a = e.allocator;

fn addr(code: u8, value: u8) grant.Address {
    return [_]u8{ code, 0x20 } ++ [_]u8{value} ** 32 ++ [_]u8{ 0, 0 };
}

const shape = addr(0x12, 14);
const kind = addr(0x1e, 22);
const parent = addr(0x1e, 45);
const fixture: grant.Grant = .{
    .actions = 65,
    .audit = addr(0x1e, 31),
    .depth = 8,
    .from_ms = 9_876,
    .hlc = .{ .logical = 19, .ms = 10_000 },
    .issuer = addr(0x12, 35),
    .object = .{ .prefix = .{ .shape = shape, .key_prefix = "\x00r\xff" } },
    .parent = parent,
    .sig_ed25519 = @splat(0xa6),
    .sig_mldsa65 = @splat(0xd2),
    .subject = addr(0x12, 36),
    .until_ms = 14_000,
    .until_seq = 0,
};

// Calculated from a separate transcription of the chapter 02 grant@1 term.
const shape_hex = "122096eb8f10d36002b05c54339e05609aa3af545b0a0ac4967d4e402ed31cf4c4a20000";

fn slot(out: *[8]u8, offset: u32, length: u32) void {
    std.mem.writeInt(u32, out[0..4], offset, .little);
    std.mem.writeInt(u32, out[4..8], length, .little);
}

// Offsets are relative to the outermost record. Optional scalar data and
// nested records align to 8, while the two signature byte strings pack.
fn referencePayload(zero_signatures: bool) [3712]u8 {
    var payload: [3712]u8 = @splat(0);
    std.mem.writeInt(u64, payload[0..8], fixture.actions, .little);
    payload[8..44].* = fixture.audit;
    std.mem.writeInt(u64, payload[48..56], fixture.depth, .little);
    std.mem.writeInt(u64, payload[56..64], fixture.from_ms, .little);
    slot(payload[64..72], 200, 16);
    payload[72..108].* = fixture.issuer;
    slot(payload[112..120], 216, 63);
    slot(payload[120..128], 280, 36);
    slot(payload[128..136], 316, 64);
    slot(payload[136..144], 380, 3309);
    payload[144..180].* = fixture.subject;
    slot(payload[184..192], 3696, 8);
    slot(payload[192..200], 3704, 8);
    std.mem.writeInt(u64, payload[200..208], fixture.hlc.logical, .little);
    std.mem.writeInt(u64, payload[208..216], fixture.hlc.ms, .little);
    std.mem.writeInt(u16, payload[216..218], 1, .little);
    slot(payload[224..232], 232, 47);
    slot(payload[232..240], 276, 3);
    payload[240..276].* = fixture.object.prefix.shape;
    @memcpy(payload[276..279], fixture.object.prefix.key_prefix);
    payload[280..316].* = fixture.parent.?;
    if (!zero_signatures) {
        payload[316..380].* = fixture.sig_ed25519;
        payload[380..3689].* = fixture.sig_mldsa65;
    }
    std.mem.writeInt(u64, payload[3696..3704], fixture.until_ms.?, .little);
    std.mem.writeInt(u64, payload[3704..3712], fixture.until_seq.?, .little);
    return payload;
}

fn expectResealedError(expected: anyerror, payload: []const u8) !void {
    const bytes = try format.encodeEnvelope(a, format.Kind.grant, payload);
    defer a.free(bytes);
    try e.expectError(expected, grant.decode(bytes));
}

test "peer pipe grant codec matches the canonical nested and optional layout and shape address" {
    var shape_addr: grant.Address = undefined;
    _ = try std.fmt.hexToBytes(&shape_addr, shape_hex);
    try e.expectEqual(shape_addr, try grant.shapeAddress(a));

    const bytes = try fixture.encode(a);
    defer a.free(bytes);
    const payload = try format.decodeEnvelope(bytes, format.Kind.grant);
    try e.expectEqualSlices(u8, &referencePayload(false), payload);
    const decoded = try grant.decode(bytes);
    try e.expectEqualDeep(fixture, decoded);
    try e.expect(decoded.object.prefix.key_prefix.ptr == payload[276..].ptr);
    const again = try decoded.encode(a);
    defer a.free(again);
    try e.expectEqualSlices(u8, bytes, again);
}

test "peer pipe grant codec round trips each object and every combination of optional fields" {
    const objects = [_]grant.Object{
        .{ .kind = kind },
        .{ .prefix = .{ .shape = shape, .key_prefix = "" } },
        .{ .shape = shape },
    };
    for (objects, 0..) |object, tag| {
        for (0..8) |flags| {
            var input = fixture;
            input.object = object;
            input.parent = if (flags & 1 == 0) null else parent;
            input.until_ms = if (flags & 2 == 0) null else 0;
            input.until_seq = if (flags & 4 == 0) null else std.math.maxInt(u64);
            const bytes = try input.encode(a);
            defer a.free(bytes);
            const payload = try format.decodeEnvelope(bytes, format.Kind.grant);
            try e.expectEqual(@as(u16, @intCast(tag)), std.mem.readInt(u16, payload[216..218], .little));
            try e.expectEqualDeep(input, try grant.decode(bytes));
        }
    }
}

test "peer pipe grant codec signs the canonical payload with only signature contents zeroed" {
    var shape_addr: grant.Address = undefined;
    _ = try std.fmt.hexToBytes(&shape_addr, shape_hex);
    var hash = std.crypto.hash.Blake3.init(.{});
    hash.update("RURAL-SIG-1");
    hash.update(&shape_addr);
    hash.update(&referencePayload(true));
    var signed: [32]u8 = undefined;
    hash.final(&signed);
    try e.expectEqual(signed, try fixture.signingDigest(a));

    const bytes = try fixture.encode(a);
    defer a.free(bytes);
    var digest: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(bytes, &digest, .{});
    try e.expectEqual(@as(grant.Address, [_]u8{ 0x1e, 0x20 } ++ digest ++ [_]u8{ 0, 0 }), grant.address(bytes));

    var changed = fixture;
    changed.sig_ed25519[0] ^= 1;
    changed.sig_mldsa65[3308] ^= 1;
    try e.expectEqual(signed, try changed.signingDigest(a));
    const other = try changed.encode(a);
    defer a.free(other);
    try e.expect(!std.mem.eql(u8, &grant.address(bytes), &grant.address(other)));
    changed.object.prefix.key_prefix = "\x00s\xff";
    try e.expect(!std.mem.eql(u8, &signed, &try changed.signingDigest(a)));
    changed = fixture;
    changed.until_seq = null;
    try e.expect(!std.mem.eql(u8, &signed, &try changed.signingDigest(a)));
}

test "peer pipe grant codec rejects bad tags offsets padding and signature widths after resealing" {
    var payload = referencePayload(false);
    std.mem.writeInt(u16, payload[216..218], 3, .little);
    try expectResealedError(error.InvalidTag, &payload);
    payload = referencePayload(false);
    payload[218] = 1;
    try expectResealedError(error.NonZeroPadding, &payload);
    payload = referencePayload(false);
    slot(payload[232..240], 275, 3);
    try expectResealedError(error.NonCanonical, &payload);
    payload = referencePayload(false);
    slot(payload[120..128], 0, 36);
    try expectResealedError(error.NonCanonical, &payload);
    payload = referencePayload(false);
    slot(payload[128..136], 316, 63);
    slot(payload[136..144], 379, 3310);
    try expectResealedError(error.InvalidLength, &payload);
    payload = referencePayload(false);
    payload[144] = 0x1e;
    try expectResealedError(error.InvalidAddress, &payload);
    payload = referencePayload(false);
    payload[43] = 1;
    try expectResealedError(error.InvalidAddress, &payload);
}

test "peer pipe grant codec rejects invalid key addresses malformed envelopes and oversized prefixes" {
    var input = fixture;
    input.issuer[0] = 0x1e;
    try e.expectError(error.InvalidAddress, input.encode(a));
    try e.expectError(error.InvalidAddress, input.signingDigest(a));
    input = fixture;
    var no_digest = kind;
    no_digest[1..].* = @splat(0);
    input.object = .{ .kind = no_digest };
    try e.expectError(error.InvalidAddress, input.encode(a));
    input = fixture;
    const oversized: [format.max_payload]u8 = @splat('z');
    input.object.prefix.key_prefix = &oversized;
    try e.expectError(error.TooLarge, input.encode(a));

    const payload = referencePayload(false);
    const wrong_kind = try format.encodeEnvelope(a, format.Kind.witness, &payload);
    defer a.free(wrong_kind);
    try e.expectError(error.Corrupt, grant.decode(wrong_kind));
    const bytes = try fixture.encode(a);
    defer a.free(bytes);
    try e.expectError(error.Corrupt, grant.decode(bytes[0 .. bytes.len - 1]));
    bytes[bytes.len - 1] ^= 1;
    try e.expectError(error.Corrupt, grant.decode(bytes));
}
