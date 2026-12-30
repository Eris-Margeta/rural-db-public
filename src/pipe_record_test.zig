const std = @import("std");
const pipe = @import("storage/pipe_record.zig");
const format = @import("storage/grove_format.zig");
const e = std.testing;

const fixture: pipe.Record = .{
    .budget = 1_234_567,
    .class = 2,
    .direction = 3,
    .mlkem768_pub = @splat(0xa6),
    .peer_key = [_]u8{ 0x12, 0x20 } ++ [_]u8{0x39} ** 32 ++ [_]u8{ 0, 0 },
    .shape = [_]u8{ 0x1e, 0x20 } ++ [_]u8{0x17} ** 32 ++ [_]u8{ 0, 0 },
    .sigs = .{ .context = @splat(0x24), .ed25519 = @splat(0xb7), .mldsa65 = @splat(0xd0) },
    .x25519_pub = @splat(0x8c),
};

// Calculated from the independently transcribed chapter-02 shape payload.
const shape_hex = "12205f1f88d71895f9b698100072fda906cd5c4491ee60354952044872608f2396ea0000";

fn slot(out: *[8]u8, off: u32, len: u32) void {
    std.mem.writeInt(u32, out[0..4], off, .little);
    std.mem.writeInt(u32, out[4..8], len, .little);
}

fn referencePayload(zero_signatures: bool) [4765]u8 {
    var payload: [4765]u8 = @splat(0);
    std.mem.writeInt(u64, payload[0..8], fixture.budget, .little);
    std.mem.writeInt(u64, payload[8..16], fixture.class, .little);
    std.mem.writeInt(u64, payload[16..24], fixture.direction, .little);
    slot(payload[24..32], 120, 1184);
    payload[32..68].* = fixture.peer_key;
    payload[68..104].* = fixture.shape;
    slot(payload[104..112], 1304, 3429);
    slot(payload[112..120], 4733, 32);
    payload[120..1304].* = fixture.mlkem768_pub;
    slot(payload[1304..1312], 1328, 32);
    slot(payload[1312..1320], 1360, 64);
    slot(payload[1320..1328], 1424, 3309);
    payload[1328..1360].* = fixture.sigs.context;
    if (!zero_signatures) {
        payload[1360..1424].* = fixture.sigs.ed25519;
        payload[1424..4733].* = fixture.sigs.mldsa65;
    }
    payload[4733..4765].* = fixture.x25519_pub;
    return payload;
}

fn expectResealedError(expected: anyerror, payload: []const u8) !void {
    const bytes = try format.encodeEnvelope(e.allocator, format.Kind.pipe_decl, payload);
    defer e.allocator.free(bytes);
    try e.expectError(expected, pipe.decode(bytes));
}

test "peer pipe record matches an independent shape address and exact canonical offsets" {
    var address: [36]u8 = undefined;
    _ = try std.fmt.hexToBytes(&address, shape_hex);
    try e.expectEqual(address, try pipe.shapeAddress());
    try e.expectEqual(@as(usize, 4813), pipe.encoded_len);

    const bytes = try fixture.encode();
    const payload = try format.decodeEnvelope(&bytes, format.Kind.pipe_decl);
    try e.expectEqualSlices(u8, &referencePayload(false), payload);
    const decoded = try pipe.decode(&bytes);
    try e.expectEqualDeep(fixture, decoded);
    try e.expectEqual(bytes, try decoded.encode());

    var sha_shape = fixture;
    sha_shape.shape[0] = 0x12;
    sha_shape.class = 3;
    sha_shape.direction = 1;
    sha_shape.budget = std.math.maxInt(u64);
    try e.expectEqualDeep(sha_shape, try pipe.decode(&try sha_shape.encode()));
}

test "peer pipe record signing digest covers the shape and payload with only signature contents zeroed" {
    var address: [36]u8 = undefined;
    _ = try std.fmt.hexToBytes(&address, shape_hex);
    var hash = std.crypto.hash.Blake3.init(.{});
    hash.update("RURAL-SIG-1");
    hash.update(&address);
    hash.update(&referencePayload(true));
    var expected: [32]u8 = undefined;
    hash.final(&expected);
    try e.expectEqual(expected, try fixture.signingDigest());

    var changed = fixture;
    changed.sigs.ed25519[0] ^= 1;
    changed.sigs.mldsa65[3308] ^= 1;
    try e.expectEqual(expected, try changed.signingDigest());
    try e.expect(!std.mem.eql(u8, &try fixture.encode(), &try changed.encode()));
    changed.sigs.context[0] ^= 1;
    try e.expect(!std.mem.eql(u8, &expected, &try changed.signingDigest()));
    changed = fixture;
    changed.budget += 1;
    try e.expect(!std.mem.eql(u8, &expected, &try changed.signingDigest()));
    changed = fixture;
    changed.shape[2] ^= 1;
    try e.expect(!std.mem.eql(u8, &expected, &try changed.signingDigest()));
}

test "peer pipe record refuses structurally noncanonical payloads inside valid envelopes" {
    var payload = referencePayload(false);
    std.mem.writeInt(u32, payload[24..28], 119, .little); // KEM overlaps head.
    try expectResealedError(error.NonCanonical, &payload);

    payload = referencePayload(false);
    std.mem.writeInt(u32, payload[28..32], 1183, .little); // Converts one KEM byte to nonzero padding.
    try expectResealedError(error.NonZeroPadding, &payload);
    payload[1303] = 0;
    try expectResealedError(error.InvalidLength, &payload);

    payload = referencePayload(false);
    slot(payload[1312..1320], 1360, 63);
    slot(payload[1320..1328], 1423, 3310); // Structurally valid split, invalid fixed signature widths.
    try expectResealedError(error.InvalidLength, &payload);

    payload = referencePayload(false);
    payload[67] = 1; // Nonzero padding in the SHA address.
    try expectResealedError(error.InvalidAddress, &payload);
}

test "peer pipe record checks refinements on encode and after an envelope is resealed" {
    var payload = referencePayload(false);
    std.mem.writeInt(u64, payload[0..8], 0, .little);
    try expectResealedError(error.InvalidBudget, &payload);
    payload = referencePayload(false);
    std.mem.writeInt(u64, payload[8..16], 4, .little);
    try expectResealedError(error.InvalidClass, &payload);
    payload = referencePayload(false);
    std.mem.writeInt(u64, payload[16..24], 0, .little);
    try expectResealedError(error.InvalidDirection, &payload);
    payload = referencePayload(false);
    payload[32] = 0x1e;
    try expectResealedError(error.InvalidAddress, &payload);
    payload = referencePayload(false);
    payload[68] = 0x30;
    try expectResealedError(error.InvalidAddress, &payload);

    var changed = fixture;
    changed.budget = 0;
    try e.expectError(error.InvalidBudget, changed.encode());
    try e.expectError(error.InvalidBudget, changed.signingDigest());
    changed = fixture;
    changed.peer_key[1] = 31;
    changed.peer_key[33] = 0;
    try e.expectError(error.InvalidAddress, changed.encode());
}

test "peer pipe record requires exact kind length version and envelope checksum" {
    var bytes = try fixture.encode();
    try e.expectError(error.InvalidLength, pipe.decode(bytes[0 .. bytes.len - 1]));
    try e.expectError(error.InvalidLength, pipe.decode(&(bytes ++ [_]u8{0})));
    bytes[20] ^= 1;
    try e.expectError(error.Corrupt, pipe.decode(&bytes));
    bytes[20] ^= 1;
    bytes[8] ^= 1;
    try e.expectError(error.UnsupportedVersion, pipe.decode(&bytes));

    const other_kind = try format.encodeEnvelope(e.allocator, format.Kind.shape, &referencePayload(false));
    defer e.allocator.free(other_kind);
    try e.expectError(error.Corrupt, pipe.decode(other_kind));
}
