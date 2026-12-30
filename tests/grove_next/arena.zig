//! R-03a: frozen arena codecs and S-1 refusals; no power-loss claim.
const std = @import("std");
const subject = @import("subject");
const f = @import("grove_format");
const m = subject.metadata;
const t = std.testing;
const a = t.allocator;
const address: subject.Hash = .{ 0x1e, 0x20 } ++ .{0x11} ** 32;
const ciphertext: subject.Hash = .{ 0x1e, 0x20 } ++ .{0x22} ** 32;
const uuid = [_]u8{1} ** 16;
const stage = [_]u8{2} ** 16;
const sealed: m.Sealed = .{ .address = address, .key_id = "k1", .bucketed_size = 4096 };
const sealed_intent: m.Intent = .{ .store_id = uuid, .op = .sealed_put, .address = address, .stage_id = stage, .data_len = 6, .sealed = sealed };
const redact_intent: m.Intent = .{ .store_id = uuid, .op = .redact, .address = address, .ciphertext = ciphertext, .stage_id = stage, .data_len = m.redaction_bytes };

fn expectHex(expected: []const u8, bytes: []const u8) !void {
    const hex = try a.alloc(u8, bytes.len * 2);
    defer a.free(hex);
    for (bytes, 0..) |b, i| {
        hex[2 * i] = "0123456789abcdef"[b >> 4];
        hex[2 * i + 1] = "0123456789abcdef"[b & 15];
    }
    try t.expectEqualStrings(expected, hex);
}
fn checkEnvelope(bytes: []const u8, kind: f.Kind) !void {
    const payload = try f.decodeEnvelope(bytes, kind);
    const oracle = try f.encodeEnvelope(a, kind, payload);
    defer a.free(oracle);
    try t.expectEqualSlices(u8, oracle, bytes);
}
fn reject(bytes: []const u8, kind: f.Kind) !void {
    switch (kind) {
        .sealed => {
            if (m.decodeSealed(a, bytes, address)) |s| {
                s.deinit(a);
                return error.AcceptedDamage;
            } else |err| try validRefusal(err);
        },
        .redaction => {
            if (m.decodeRedaction(bytes, address)) |_| return error.AcceptedDamage else |err| try validRefusal(err);
        },
        .arena_intent => {
            if (m.decodeIntent(a, bytes, uuid, stage)) |v| {
                v.deinit(a);
                return error.AcceptedDamage;
            } else |err| try validRefusal(err);
        },
        else => unreachable,
    }
}
fn validRefusal(err: anyerror) !void {
    try t.expect(err == error.Corrupt or err == error.UnsupportedVersion or err == error.IdentityMismatch);
}
fn allDamage(bytes: []const u8, kind: f.Kind) !void {
    for (0..bytes.len) |n| try reject(bytes[0..n], kind);
    const changed = try a.dupe(u8, bytes);
    defer a.free(changed);
    for (0..bytes.len) |i| {
        for (0..8) |bit| {
            changed[i] ^= @as(u8, 1) << @intCast(bit);
            try reject(changed, kind);
            changed[i] ^= @as(u8, 1) << @intCast(bit);
        }
    }
    const extra = try std.mem.concat(a, u8, &.{ bytes, "x" });
    defer a.free(extra);
    try reject(extra, kind);
    const payload = try f.decodeEnvelope(bytes, kind);
    // Correctly checksummed but truncated/extended typed payloads also refuse.
    for (0..payload.len) |n| {
        const short = try f.encodeEnvelope(a, kind, payload[0..n]);
        defer a.free(short);
        try reject(short, kind);
    }
    const long = try std.mem.concat(a, u8, &.{ payload, "x" });
    defer a.free(long);
    const wrapped = try f.encodeEnvelope(a, kind, long);
    defer a.free(wrapped);
    try reject(wrapped, kind);
}

test "sealed full golden envelope and owned decode" {
    const bytes = try m.encodeSealed(a, sealed);
    defer a.free(bytes);
    try expectHex("5247525630303032020007002e0000001e201111111111111111111111111111111111111111111111111111111111111111001000000000000002006b31efab350dcf8fafa4b59fdd5f86d1398b2520a4fe7d9ee7c2f11e4c312187535c", bytes);
    try checkEnvelope(bytes, .sealed);
    const decoded = try m.decodeSealed(a, bytes, address);
    defer decoded.deinit(a);
    @memset(bytes, 0);
    try t.expectEqualStrings("k1", decoded.key_id);
    try t.expectEqual(@as(u64, 4096), decoded.bucketed_size);
}
test "redaction full golden envelope" {
    const bytes = try m.encodeRedaction(a, .{ .address = address, .ciphertext = ciphertext });
    defer a.free(bytes);
    try expectHex("524752563030303202000800440000001e2011111111111111111111111111111111111111111111111111111111111111111e2022222222222222222222222222222222222222222222222222222222222222226b199186bef7173d159239fdb7911ac9e5cd5cde51895dfc4062d642fdb856e4", bytes);
    try checkEnvelope(bytes, .redaction);
    const decoded = try m.decodeRedaction(bytes, address);
    try t.expectEqual(ciphertext, decoded.ciphertext);
}
test "sealed publication intent full golden envelope and owned decode" {
    const bytes = try m.encodeIntent(a, sealed_intent);
    defer a.free(bytes);
    try expectHex("5247525630303032020009009f00000001010101010101010101010101010101011e201111111111111111111111111111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000000000000000202020202020202020202020202020206000000000000002e0000001e201111111111111111111111111111111111111111111111111111111111111111001000000000000002006b311644d9cc1bc310ab3e41aa0682a26d7daa4bcc84b5ef698c465a9c8612ba2e4c", bytes);
    try checkEnvelope(bytes, .arena_intent);
    const decoded = try m.decodeIntent(a, bytes, uuid, stage);
    defer decoded.deinit(a);
    @memset(bytes, 0);
    try t.expectEqualStrings("k1", decoded.sealed.?.key_id);
    try t.expectEqual(@as(u64, 6), decoded.data_len);
    try t.expectEqual(m.Operation.sealed_put, decoded.op);
}
test "redaction publication intent full golden envelope" {
    const bytes = try m.encodeIntent(a, redact_intent);
    defer a.free(bytes);
    try expectHex("5247525630303032020009007100000001010101010101010101010101010101021e2011111111111111111111111111111111111111111111111111111111111111111e20222222222222222222222222222222222222222222222222222222222222222202020202020202020202020202020202740000000000000000000000cde09e7cc4f04ffab164690c12525fe5254bc999ee71d363bcd537dc57ab767b", bytes);
    try checkEnvelope(bytes, .arena_intent);
    const decoded = try m.decodeIntent(a, bytes, uuid, stage);
    defer decoded.deinit(a);
    try t.expectEqual(ciphertext, decoded.ciphertext);
    try t.expectEqual(null, decoded.sealed);
}
test "all arena envelope bits prefixes and typed payload prefixes refuse damage" {
    const bytes = [_][]u8{
        try m.encodeSealed(a, sealed),
        try m.encodeRedaction(a, .{ .address = address, .ciphertext = ciphertext }),
        try m.encodeIntent(a, sealed_intent),
        try m.encodeIntent(a, redact_intent),
    };
    defer for (bytes) |b| a.free(b);
    const kinds = [_]f.Kind{ .sealed, .redaction, .arena_intent, .arena_intent };
    for (bytes, kinds) |b, k| try allDamage(b, k);
}

fn rejectChangedPayload(bytes: []const u8, kind: f.Kind, offset: usize, value: u8) !void {
    const p = try a.dupe(u8, try f.decodeEnvelope(bytes, kind));
    defer a.free(p);
    p[offset] = value;
    const changed = try f.encodeEnvelope(a, kind, p);
    defer a.free(changed);
    try reject(changed, kind);
}
test "valid checksums cannot disguise identity type lengths UTF8 or op mismatches" {
    const s = try m.encodeSealed(a, sealed);
    defer a.free(s);
    try t.expectError(error.IdentityMismatch, m.decodeSealed(a, s, ciphertext));
    try rejectChangedPayload(s, .sealed, 0, 0x12); // wrong hash namespace
    try rejectChangedPayload(s, .sealed, 2, 0x33); // wrong path address
    try rejectChangedPayload(s, .sealed, 42, 0); // empty/mismatching key length
    try rejectChangedPayload(s, .sealed, 43, 0xff); // oversized key length
    try rejectChangedPayload(s, .sealed, 44, 0xff); // malformed UTF8
    const r = try m.encodeRedaction(a, .{ .address = address, .ciphertext = ciphertext });
    defer a.free(r);
    try t.expectError(error.IdentityMismatch, m.decodeRedaction(r, ciphertext));
    try rejectChangedPayload(r, .redaction, 34, 0x12);
    const v = try m.encodeIntent(a, sealed_intent);
    defer a.free(v);
    try t.expectError(error.IdentityMismatch, m.decodeIntent(a, v, .{3} ** 16, stage));
    try t.expectError(error.IdentityMismatch, m.decodeIntent(a, v, uuid, .{3} ** 16));
    for ([_]usize{ 0, 16, 51, 85, 109, 112, 113 }) |offset| try rejectChangedPayload(v, .arena_intent, offset, 0xff);
    try rejectChangedPayload(v, .arena_intent, 16, 2); // redact cannot contain sealed payload
    const ri = try m.encodeIntent(a, redact_intent);
    defer a.free(ri);
    try rejectChangedPayload(ri, .arena_intent, 16, 1); // sealed put requires metadata
    // Swapping an intact envelope type cannot produce a typed success.
    try reject(s, .redaction);
    try reject(r, .sealed);
    try reject(s, .arena_intent);
    const invalid: m.Intent = .{ .store_id = uuid, .op = .redact, .address = address, .ciphertext = address, .stage_id = stage, .data_len = 116 };
    try t.expectError(error.Corrupt, m.encodeIntent(a, invalid));
    try t.expectError(error.Corrupt, m.encodeRedaction(a, .{ .address = address, .ciphertext = address }));
}
test "arena codecs enforce field bounds and roundtrip maximum integers and UTF8 keys" {
    var key = [_]u8{'k'} ** 256;
    var s = sealed;
    s.key_id = &key;
    try t.expectError(error.Corrupt, m.encodeSealed(a, s));
    s.key_id = "";
    try t.expectError(error.Corrupt, m.encodeSealed(a, s));
    s.key_id = "\xff";
    try t.expectError(error.Corrupt, m.encodeSealed(a, s));
    s.key_id = key[0..255];
    s.bucketed_size = std.math.maxInt(u64);
    const b = try m.encodeSealed(a, s);
    defer a.free(b);
    try t.expectEqual(@as(usize, m.max_sealed_bytes), b.len);
    const decoded = try m.decodeSealed(a, b, address);
    defer decoded.deinit(a);
    try t.expectEqual(s.bucketed_size, decoded.bucketed_size);
    try t.expectEqualStrings(s.key_id, decoded.key_id);
    s.key_id = "clé-🔑";
    var v = sealed_intent;
    v.sealed = s;
    v.data_len = std.math.maxInt(u64);
    const bytes = try m.encodeIntent(a, v);
    defer a.free(bytes);
    const intent = try m.decodeIntent(a, bytes, uuid, stage);
    defer intent.deinit(a);
    try t.expectEqual(v.data_len, intent.data_len);
    try t.expectEqualStrings(s.key_id, intent.sealed.?.key_id);
    v.store_id = .{0} ** 16;
    try t.expectError(error.Corrupt, m.encodeIntent(a, v));
    v = sealed_intent;
    v.stage_id = .{0} ** 16;
    try t.expectError(error.Corrupt, m.encodeIntent(a, v));
    v = sealed_intent;
    v.sealed = null;
    try t.expectError(error.Corrupt, m.encodeIntent(a, v));
}
fn allocationRoundtrip(allocator: std.mem.Allocator) !void {
    const s = try m.encodeSealed(allocator, sealed);
    defer allocator.free(s);
    const decoded = try m.decodeSealed(allocator, s, address);
    defer decoded.deinit(allocator);
    const r = try m.encodeRedaction(allocator, .{ .address = address, .ciphertext = ciphertext });
    defer allocator.free(r);
    _ = try m.decodeRedaction(r, address);
    for ([_]m.Intent{ sealed_intent, redact_intent }) |v| {
        const b = try m.encodeIntent(allocator, v);
        defer allocator.free(b);
        const intent = try m.decodeIntent(allocator, b, uuid, stage);
        defer intent.deinit(allocator);
    }
}
test "arena codec allocation failure sweep" {
    try t.checkAllAllocationFailures(a, allocationRoundtrip, .{});
}

fn blobPath(hash: subject.Hash) [71]u8 {
    const hex = subject.hexName(hash);
    return hex[4..6].* ++ "/".* ++ hex;
}
fn sealedPath(hash: subject.Hash) [78]u8 {
    return blobPath(hash) ++ ".sealed".*;
}
fn overwrite(dir: std.Io.Dir, path: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(t.io, path, .{});
    defer file.close(t.io);
    try file.writePositionalAll(t.io, bytes, 0);
}
test "S-1 redacted put sealed put stream and conflicting redact refuse across reopen" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{});
    defer arena.close();
    const plain = try arena.put("plain");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 });
    const other = try arena.putSealed("other", .{ .key_id = "k2", .bucketed_size = 16 });
    try arena.redact(plain, cipher);
    try arena.redact(plain, cipher);
    try t.expectError(error.Immutable, arena.redact(plain, other));
    try t.expectError(error.Immutable, arena.redact(plain, plain));
    try t.expectError(error.Redacted, arena.put("plain"));
    try t.expectError(error.Redacted, arena.putStream(&.{ "pl", "ain" }));
    try t.expectError(error.Redacted, arena.putSealed("plain", .{ .key_id = "k", .bucketed_size = 8 }));
    // Redacting a previously sealed address must also defeat the dedup path.
    try arena.redact(cipher, other);
    try t.expectError(error.Redacted, arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 }));
    arena.close();
    arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{});
    try t.expectError(error.Redacted, arena.put("plain"));
    try t.expectError(error.Redacted, arena.get(a, plain, null));
    try t.expectError(error.Immutable, arena.redact(plain, other));
    try t.expect(try arena.has(plain));
}
test "invalid redact targets retain refusal taxonomy and plaintext" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const plain = try arena.put("plain");
    const unsealed = try arena.put("unsealed");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 });
    const other = try arena.putSealed("other", .{ .key_id = "k", .bucketed_size = 8 });
    try t.expectError(error.Immutable, arena.redact(plain, plain));
    try t.expectError(error.Immutable, arena.redact(plain, unsealed));
    try t.expectError(error.NotFound, arena.redact(plain, subject.blake3Multihash("missing")));
    try arena.redact(cipher, other);
    try t.expectError(error.Redacted, arena.redact(plain, cipher));
    try overwrite(arena.dir, &blobPath(other), "damaged");
    try t.expectError(error.Corrupt, arena.redact(plain, other));
    const got = try arena.get(a, plain, null);
    defer a.free(got);
    try t.expectEqualStrings("plain", got);
}
test "stored sealed metadata bits prefixes and path substitution fail closed" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 });
    const path = sealedPath(hash);
    const bytes = try m.encodeSealed(a, .{ .address = hash, .key_id = "k", .bucketed_size = 8 });
    defer a.free(bytes);
    for (0..bytes.len) |i| {
        bytes[i] ^= 1;
        try overwrite(arena.dir, &path, bytes);
        try t.expectError(error.Corrupt, arena.sealedMeta(a, hash));
        try t.expectError(error.Corrupt, arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 }));
        bytes[i] ^= 1;
    }
    for (0..bytes.len) |n| {
        try overwrite(arena.dir, &path, bytes[0..n]);
        try t.expectError(error.Corrupt, arena.sealedMeta(a, hash));
    }
    try overwrite(arena.dir, &path, bytes);
    const other = try arena.put("other");
    try overwrite(arena.dir, &sealedPath(other), bytes);
    try t.expectError(error.Corrupt, arena.sealedMeta(a, other));
    try t.expectError(error.Immutable, arena.putSealed("cipher", .{ .key_id = "other", .bucketed_size = 8 }));
    try t.expectError(error.InvalidSealedMeta, arena.putSealed("x", .{ .key_id = "\xff", .bucketed_size = 8 }));
}
test "stored redaction bits prefixes and path substitution are corrupt not Redacted" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const plain = try arena.put("plain");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 });
    try arena.redact(plain, cipher);
    const path = blobPath(plain);
    const bytes = try m.encodeRedaction(a, .{ .address = plain, .ciphertext = cipher });
    defer a.free(bytes);
    for (0..bytes.len) |i| {
        bytes[i] ^= 1;
        try overwrite(arena.dir, &path, bytes);
        try t.expectError(error.Corrupt, arena.get(a, plain, null));
        try t.expectError(error.Corrupt, arena.put("plain"));
        bytes[i] ^= 1;
    }
    for (0..bytes.len) |n| {
        try overwrite(arena.dir, &path, bytes[0..n]);
        try t.expectError(error.Corrupt, arena.get(a, plain, null));
    }
    const other = try arena.put("other");
    try overwrite(arena.dir, &blobPath(other), bytes);
    try t.expectError(error.Corrupt, arena.get(a, other, null));
    try overwrite(arena.dir, &path, bytes);
    arena.options.max_blob_bytes = 1;
    try t.expectError(error.Redacted, arena.get(a, plain, .{ .start = 0, .end = 0 }));
}
test "metadata-looking content and 116-byte content keep their original addresses" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const record = try m.encodeRedaction(a, .{ .address = address, .ciphertext = ciphertext });
    defer a.free(record);
    const long = try std.mem.concat(a, u8, &.{ record, "ordinary blob suffix" });
    defer a.free(long);
    for ([_][]const u8{ record, long, "RGRV0002", &(.{'x'} ** 116) }) |bytes| {
        const hash = try arena.put(bytes);
        try t.expectEqual(subject.blake3Multihash(bytes), hash);
        try t.expectEqual(hash, try arena.put(bytes));
        const got = try arena.get(a, hash, null);
        defer a.free(got);
        try t.expectEqualSlices(u8, bytes, got);
    }
    const ordinary = [_]u8{'q'} ** 116;
    const hash = try arena.put(&ordinary);
    var damaged = ordinary;
    damaged[3] ^= 1;
    try overwrite(arena.dir, &blobPath(hash), &damaged);
    try t.expectError(error.Corrupt, arena.get(a, hash, null));
    try t.expectEqual(hash, try arena.put(&ordinary));
}

test "chunked and whole-file puts dedupe in either order and ranges survive reopen" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = .{9} ** 16 });
    defer arena.close();
    const bytes = try a.alloc(u8, subject.chunked.group_size + 65);
    defer a.free(bytes);
    for (bytes, 0..) |*b, i| b.* = @truncate(i);
    const h = try arena.putChunked(bytes);
    try t.expectEqual(subject.blake3Multihash(bytes), h);
    try t.expectEqual(h, try arena.put(bytes));
    try t.expectError(error.FileNotFound, arena.dir.openFile(t.io, &blobPath(h), .{}));
    try t.expect(try arena.has(h));
    try t.expectEqual(h, try arena.putSealed(bytes, .{ .key_id = "chunk-key", .bucketed_size = bytes.len }));
    const sealed_chunk = (try arena.sealedMeta(a, h)).?;
    defer a.free(sealed_chunk.key_id);
    try t.expectEqualStrings("chunk-key", sealed_chunk.key_id);
    const whole = try arena.put("whole first");
    try t.expectEqual(whole, try arena.putChunked("whole first"));
    try t.expectError(error.FileNotFound, arena.dir.openDir(t.io, &subject.chunked.path(whole), .{}));
    arena.close();
    arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = .{9} ** 16 });
    const got = try arena.get(a, h, .{ .start = subject.chunked.group_size - 1, .end = subject.chunked.group_size + 1 });
    defer a.free(got);
    try t.expectEqualSlices(u8, bytes[subject.chunked.group_size - 1 .. subject.chunked.group_size + 1], got);
    arena.options.store_id = .{8} ** 16;
    try t.expectError(error.Corrupt, arena.get(a, h, null));
}

// Reuse the sparse tree commitments from the chunk store fixture in chunk.zig.
const external_levels = [_]struct { common: []const u8, tail: []const u8 }{
    .{ .common = "0707070707070707070707070707070707070707070707070707070707070707", .tail = "de3bc09a138f3d8df05cc90b70713c25855634975f6b845ce8efb9bf5fa37f47" },
    .{ .common = "df3d02fbb1f51967efeb49f3159bfb82bd7d56710ea0f9a33025c05637e68ae0", .tail = "c68b42babb238f5c94a870c1f40e70efe6c53d73807d1c49654418e9a83ddf61" },
    .{ .common = "7c107067ec5373dfbe0ac6e0483c9218b23856d32a4b8bda2b663ec2cc7aa6da", .tail = "7912630c167971df5c406cfab3b366d919de7823678cbccc4bc69ac741684c2f" },
    .{ .common = "7c9e494e5533f20a60c410277e68f5ce7d157da0b9bea2ec55a5808b290d21b8", .tail = "84c0d83c8801063fa0277fbc887bbbe2b73543458f82dd173ebf098309d786d6" },
    .{ .common = "d58710bcb93d5a26eec083d7bd9aaa0bf06f955d456b41f5c5065e74e9a97e06", .tail = "e78d2e7443b6f79794e443efeb73d0cb62980ea1407873e13ebcbf5c504ce5d7" },
    .{ .common = "3524aca4871c79cad71a8196178c28b609410438fc4c01c1f1e2efd856bf7048", .tail = "406f25e6af89fee99c8df44c803f99027d0b727c9de4c76b13294ca1976d5010" },
    .{ .common = "fb25a6ca82cf13313b6037db56b2c3dc3314838d5c7d209bb90324ee7eafc233", .tail = "7a11151693fc026fd8b01baf4cb2e33e5f220158fd9011ef98f14af6ef4c7df2" },
    .{ .common = "bcc6275e70e2758cd102fd1c1f9e4c7943166e4cdf1bc6b029411365e036b48e", .tail = "1833685c80579db2bf9ca986cb941147edce1be844b22167a3de4e48561871c1" },
    .{ .common = "36ce515c0e32593a2203be02070c7fd97037db2fdcf5fcf9e87af04b47e0673a", .tail = "42fab73525f0d202005845f373ff5a772ca33d91094f6748aeb36e0047dbef85" },
    .{ .common = "568de978d6255a0b85b9418aa1e51d842d83f6ff15df491d685508ab8f25a402", .tail = "28e8447cae7ef04fabea5e12647db889e6633f889ae7fe8240f39360037e4bfd" },
};
fn externalNodes(out: []u8, height: usize, tail: bool) void {
    if (height == 0) return;
    const level = external_levels[height - 1];
    _ = std.fmt.hexToBytes(out[0..32], level.common) catch unreachable;
    _ = std.fmt.hexToBytes(out[32..64], if (tail) level.tail else level.common) catch unreachable;
    const left_len = ((@as(usize, 1) << @intCast(height - 1)) - 1) * 64;
    externalNodes(out[64..][0..left_len], height - 1, false);
    externalNodes(out[64 + left_len ..], height - 1, tail);
}

// Record requests before forwarding them so a failed or retried allocation is visible.
const ProofAllocationTracker = struct {
    proof_len: usize,
    largest_request: usize = 0,

    fn allows(ctx: *anyopaque, len: usize) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.largest_request = @max(self.largest_request, len);
        return len < self.proof_len;
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        if (!allows(ctx, len)) return null;
        return a.rawAlloc(len, alignment, ra);
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        return allows(ctx, len) and a.rawResize(memory, alignment, len, ra);
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        if (!allows(ctx, len)) return null;
        return a.rawRemap(memory, alignment, len, ra);
    }
    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        a.rawFree(memory, alignment, ra);
    }
    fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
};

test "default arena cap rejects a one-byte external read before allocating the proof" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer arena.close();

    const tail_start: u64 = 1023 * subject.chunked.group_size;
    var tail: [65]u8 = undefined;
    for (&tail, 0..) |*byte, i| byte.* = @intCast((tail_start + i) % 251);
    const total = tail_start + tail.len;
    const proof_len = try subject.chunked.outboardLen(total);
    const proof_hash = blk: {
        const proof = try a.alloc(u8, proof_len);
        defer a.free(proof);
        std.mem.writeInt(u64, proof[0..8], total, .little);
        externalNodes(proof[8..], 10, true);
        break :blk try arena.put(proof);
    };
    var hash: subject.Hash = undefined;
    hash[0..2].* = .{ 0x1e, 0x20 };
    _ = try std.fmt.hexToBytes(hash[2..], "b9d4d1b8a8f3e47ff028dcdd2d2cbad9fd6a845749b6ff4f60702307bb348d03");
    const root = try subject.chunked.encodeRoot(a, uuid, hash, total, 1, &(proof_hash ++ .{ 0, 0 }));
    defer a.free(root);
    const dir = try arena.dir.createDirPathOpen(t.io, &subject.chunked.path(hash), .{});
    defer dir.close(t.io);
    try overwrite(dir, "root", root);
    try overwrite(dir, "00001023", &tail);

    const range: subject.Range = .{ .start = tail_start, .end = tail_start + 1 };
    var tracker = ProofAllocationTracker{ .proof_len = proof_len };
    try t.expectError(error.Corrupt, arena.get(tracker.allocator(), hash, range));
    try t.expect(tracker.largest_request < proof_len);

    // The same proof and selected group authenticate once the declared length is allowed.
    arena.options.max_blob_bytes = total;
    const got = try arena.get(a, hash, range);
    defer a.free(got);
    try t.expectEqual(@as(usize, 1), got.len);
    try t.expectEqual(tail[0], got[0]);
}

test "one-byte inline arena read succeeds at the object cap and fails one byte below it" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = "a\n\x1b\"z";
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid, .max_blob_bytes = bytes.len });
    defer arena.close();
    const hash = try arena.putChunked(bytes);
    try t.expectError(error.FileNotFound, arena.dir.openFile(t.io, &blobPath(hash), .{}));
    const range: subject.Range = .{ .start = 2, .end = 3 };
    const got = try arena.get(a, hash, range);
    defer a.free(got);
    try t.expectEqual(@as(usize, 1), got.len);
    try t.expectEqual(bytes[2], got[0]);

    arena.options.max_blob_bytes = bytes.len - 1;
    try t.expectError(error.Corrupt, arena.get(a, hash, range));
}

test "chunked groups redact independently root stays and all re-put routes refuse" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = .{9} ** 16 });
    defer arena.close();
    const G = subject.chunked.group_size;
    const bytes = try a.alloc(u8, G + 65);
    defer a.free(bytes);
    @memset(bytes, 'p');
    const h = try arena.putChunked(bytes);
    const d = try arena.dir.openDir(t.io, &subject.chunked.path(h), .{});
    defer d.close(t.io);
    const root = try d.readFileAlloc(t.io, "root", a, .limited(65585));
    defer a.free(root);
    const cipher = try arena.putSealed("cipher chunk", .{ .key_id = "k", .bucketed_size = 128 });
    const other = try arena.putSealed("other chunk", .{ .key_id = "k", .bucketed_size = 128 });
    try arena.redactChunkGroup(h, 0, cipher);
    try arena.redactChunkGroup(h, 0, cipher);
    try t.expectError(error.Immutable, arena.redactChunkGroup(h, 0, other));
    try t.expectError(error.Redacted, arena.get(a, h, .{ .start = 0, .end = 1 }));
    const tail = try arena.get(a, h, .{ .start = G, .end = G + 1 });
    defer a.free(tail);
    try t.expectEqualStrings("p", tail);
    const after = try d.readFileAlloc(t.io, "root", a, .limited(65585));
    defer a.free(after);
    try t.expectEqualSlices(u8, root, after);
    try t.expectError(error.Redacted, arena.put(bytes));
    try t.expectError(error.Redacted, arena.putChunked(bytes));
    try t.expectError(error.Redacted, arena.putStream(&.{bytes}));
    try t.expectError(error.Redacted, arena.putSealed(bytes, .{ .key_id = "k", .bucketed_size = 128 }));
    try arena.redact(h, cipher);
    try t.expectError(error.Redacted, arena.get(a, h, .{ .start = G, .end = G + 1 }));
}

test "locked arena open cleanup removes rootless chunk directories only" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = .{9} ** 16 });
    defer arena.close();
    const h = try arena.putChunked("published");
    const orphan = subject.chunked.path(subject.blake3Multihash("private"));
    try arena.dir.createDirPath(t.io, &orphan);
    try t.expectEqual(@as(usize, 1), try arena.removeOrphanTemps());
    try t.expectEqual(@as(usize, 0), try arena.removeOrphanTemps());
    try t.expect(try arena.has(h));
    arena.options.store_id = null;
    try t.expectError(error.InvalidStoreId, arena.putChunked("no identity"));
}

fn expectStored(dir: std.Io.Dir, path: []const u8, expected: []const u8) !void {
    const got = try dir.readFileAlloc(t.io, path, a, .limited(expected.len + 1));
    defer a.free(got);
    try t.expectEqualSlices(u8, expected, got);
}

test "import redaction restores absent plaintext with identical local stub and survives reopen" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var local = try subject.Arena.open(a, t.io, tmp.dir, "local", .{});
    defer local.close();
    var restored = try subject.Arena.open(a, t.io, tmp.dir, "restored", .{});
    defer restored.close();
    const plain = try local.put("removed plaintext");
    const cipher = try local.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    try t.expectEqual(cipher, try restored.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 }));
    try local.redact(plain, cipher);
    const record = try local.dir.readFileAlloc(t.io, &blobPath(plain), a, .limited(m.redaction_bytes + 1));
    defer a.free(record);
    try t.expect(!try restored.has(plain));
    try restored.importRedaction(plain, cipher);
    try expectStored(restored.dir, &blobPath(plain), record);
    try restored.importRedaction(plain, cipher);
    try expectStored(restored.dir, &blobPath(plain), record);
    restored.close();
    restored = try subject.Arena.open(a, t.io, tmp.dir, "restored", .{});
    try restored.importRedaction(plain, cipher);
    try t.expect(try restored.has(plain));
    try t.expectError(error.Redacted, restored.get(a, plain, null));
    try t.expectError(error.Redacted, restored.put("removed plaintext"));
    try t.expectError(error.Redacted, restored.putStream(&.{ "removed ", "plaintext" }));
    try t.expectError(error.Redacted, restored.putSealed("removed plaintext", .{ .key_id = "k", .bucketed_size = 32 }));
    try t.expectError(error.Redacted, restored.putChunked("removed plaintext"));
    try expectStored(restored.dir, &blobPath(plain), record);
}

test "import redaction validates distinct readable sealed ciphertext before creating a destination" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const absent = subject.blake3Multihash("absent");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    const other = try arena.putSealed("other", .{ .key_id = "k", .bucketed_size = 32 });
    const unsealed = try arena.put("unsealed");
    try t.expectError(error.InvalidRecord, arena.importRedaction(absent, absent));
    try t.expectError(error.InvalidRecord, arena.importRedaction(subject.sha256Multihash("absent"), cipher));
    try t.expectError(error.InvalidRecord, arena.importRedaction(absent, subject.sha256Multihash("cipher")));
    try t.expectError(error.NotFound, arena.importRedaction(absent, unsealed));
    try t.expectError(error.NotFound, arena.importRedaction(absent, subject.blake3Multihash("missing")));
    arena.options.redaction = false;
    try t.expectError(error.InvalidRecord, arena.importRedaction(absent, cipher));
    arena.options.redaction = true;
    try arena.redact(cipher, other);
    try t.expectError(error.NotFound, arena.importRedaction(absent, cipher));
    try overwrite(arena.dir, &blobPath(other), "corrupt ciphertext");
    try t.expectError(error.Corrupt, arena.importRedaction(absent, other));
    try t.expect(!try arena.has(absent));
    try t.expectEqual(other, try arena.put("other")); // heal only through ordinary put
    const raw = try m.encodeSealed(a, .{ .address = cipher, .key_id = "k", .bucketed_size = 32 });
    defer a.free(raw);
    try overwrite(arena.dir, &sealedPath(other), raw); // intact checksum, wrong address
    try t.expectError(error.Corrupt, arena.importRedaction(absent, other));
    try t.expect(!try arena.has(absent));
}

test "import redaction refuses live and present-but-different plaintext without changing bytes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const plain = try arena.put("live plaintext");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    try t.expectError(error.Immutable, arena.importRedaction(plain, cipher));
    try expectStored(arena.dir, &blobPath(plain), "live plaintext");
    try overwrite(arena.dir, &blobPath(plain), "different plaintext at the claimed address");
    try t.expectError(error.Corrupt, arena.importRedaction(plain, cipher));
    try expectStored(arena.dir, &blobPath(plain), "different plaintext at the claimed address");
    // Even authentic envelope-looking ordinary data remains live data.
    const record = try m.encodeRedaction(a, .{ .address = address, .ciphertext = cipher });
    defer a.free(record);
    const envelope_blob = try arena.put(record);
    try t.expectError(error.Immutable, arena.importRedaction(envelope_blob, cipher));
    try expectStored(arena.dir, &blobPath(envelope_blob), record);
}

test "import redaction refuses conflicting damaged and address-mismatched records without replacement" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const plain = subject.blake3Multihash("absent plaintext");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    const other = try arena.putSealed("other", .{ .key_id = "k", .bucketed_size = 32 });
    try arena.importRedaction(plain, cipher);
    const record = try m.encodeRedaction(a, .{ .address = plain, .ciphertext = cipher });
    defer a.free(record);
    try t.expectError(error.Immutable, arena.importRedaction(plain, other));
    try expectStored(arena.dir, &blobPath(plain), record);
    // An idempotent retry must revalidate its ciphertext too.
    try overwrite(arena.dir, &blobPath(cipher), "damaged target");
    try t.expectError(error.Corrupt, arena.importRedaction(plain, cipher));
    try expectStored(arena.dir, &blobPath(plain), record);
    try t.expectEqual(cipher, try arena.put("cipher"));
    for (0..record.len) |i| {
        record[i] ^= 1;
        try overwrite(arena.dir, &blobPath(plain), record);
        try t.expectError(error.Corrupt, arena.importRedaction(plain, cipher));
        try expectStored(arena.dir, &blobPath(plain), record);
        record[i] ^= 1;
    }
    for (0..record.len) |len| {
        try overwrite(arena.dir, &blobPath(plain), record[0..len]);
        try t.expectError(error.Corrupt, arena.importRedaction(plain, cipher));
        try expectStored(arena.dir, &blobPath(plain), record[0..len]);
    }
    const wrong_address = try m.encodeRedaction(a, .{ .address = address, .ciphertext = cipher });
    defer a.free(wrong_address);
    try overwrite(arena.dir, &blobPath(plain), wrong_address);
    try t.expectError(error.Corrupt, arena.importRedaction(plain, cipher));
    try expectStored(arena.dir, &blobPath(plain), wrong_address);
}

test "import redaction restores a chunked source without root or groups using identical kind-8 bytes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var local = try subject.Arena.open(a, t.io, tmp.dir, "local", .{ .sync = false, .store_id = uuid });
    defer local.close();
    var restored = try subject.Arena.open(a, t.io, tmp.dir, "restored", .{});
    defer restored.close();
    const bytes = try a.alloc(u8, subject.chunked.group_size + 1);
    defer a.free(bytes);
    @memset(bytes, 'p');
    const plain = try local.putChunked(bytes);
    const cipher = try local.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    try t.expectEqual(cipher, try restored.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 }));
    try local.redact(plain, cipher);
    const dir = try local.dir.openDir(t.io, &subject.chunked.path(plain), .{});
    defer dir.close(t.io);
    const record = try dir.readFileAlloc(t.io, "00000000", a, .limited(m.redaction_bytes + 1));
    defer a.free(record);
    try expectStored(dir, "00000001", record);
    try restored.importRedaction(plain, cipher);
    try restored.importRedaction(plain, cipher);
    try expectStored(restored.dir, &blobPath(plain), record);
    try t.expectError(error.FileNotFound, restored.dir.openDir(t.io, &subject.chunked.path(plain), .{}));
    restored.close();
    restored = try subject.Arena.open(a, t.io, tmp.dir, "restored", .{});
    try t.expectError(error.Redacted, restored.get(a, plain, .{ .start = subject.chunked.group_size, .end = subject.chunked.group_size + 1 }));
    try t.expectError(error.Redacted, restored.putChunked(bytes));
}

test "import redaction accepts only fully identical chunk stubs and readable chunked ciphertext" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer arena.close();
    const bytes = try a.alloc(u8, subject.chunked.group_size + 1);
    defer a.free(bytes);
    @memset(bytes, 'q');
    const plain = try arena.putChunked(bytes);
    const cipher = try arena.putChunked("chunked ciphertext");
    try t.expectEqual(cipher, try arena.putSealed("chunked ciphertext", .{ .key_id = "k", .bucketed_size = 32 }));
    const other = try arena.putSealed("other", .{ .key_id = "k", .bucketed_size = 32 });
    const dir = try arena.dir.openDir(t.io, &subject.chunked.path(plain), .{});
    defer dir.close(t.io);
    const root = try dir.readFileAlloc(t.io, "root", a, .limited(65585));
    defer a.free(root);
    try t.expectError(error.Immutable, arena.importRedaction(plain, cipher));
    try expectStored(dir, "00000001", "q");
    try arena.redactChunkGroup(plain, 0, cipher);
    try t.expectError(error.Immutable, arena.importRedaction(plain, cipher));
    try expectStored(dir, "00000001", "q");
    try arena.redact(plain, cipher);
    try arena.importRedaction(plain, cipher);
    try arena.importRedaction(plain, cipher);
    try t.expectError(error.Immutable, arena.importRedaction(plain, other));
    try expectStored(dir, "root", root);
    const stub = try m.encodeRedaction(a, .{ .address = plain, .ciphertext = cipher });
    defer a.free(stub);
    const conflict = try m.encodeRedaction(a, .{ .address = plain, .ciphertext = other });
    defer a.free(conflict);
    try overwrite(dir, "00000001", conflict);
    try t.expectError(error.Immutable, arena.importRedaction(plain, cipher));
    try expectStored(dir, "00000001", conflict);
    try overwrite(dir, "00000001", stub);
    stub[stub.len - 1] ^= 1;
    try overwrite(dir, "00000000", stub);
    try t.expectError(error.Corrupt, arena.importRedaction(plain, cipher));
    try expectStored(dir, "00000000", stub);
    try expectStored(dir, "root", root);
    // A fresh absent address can also link to readable chunked ciphertext.
    try arena.importRedaction(subject.blake3Multihash("absent"), cipher);
}

test "bounded inventory rejects malformed names symlinks and corrupt metadata" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer arena.close();
    try t.expectError(error.InvalidScan, arena.inventory(a, "", 0));
    try t.expectError(error.InvalidScan, arena.inventory(a, "", 1025));
    try t.expectError(error.InvalidScan, arena.inventory(a, "x" ** 513, 1));
    try t.expectError(error.NotFound, arena.redactionLink(subject.blake3Multihash("absent")));
    const hash = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    const initial = try arena.inventory(a, "", 1024);
    defer initial.deinit(a);
    try t.expectEqual(@as(usize, 1), initial.addresses.len);
    try t.expectEqual(hash, initial.addresses[0]);
    try t.expectEqual(null, try arena.redactionLink(hash));
    try overwrite(arena.dir, "unknown", "bad");
    try t.expectError(error.Corrupt, arena.inventory(a, "", 1));
    try arena.dir.deleteFile(t.io, "unknown");
    try arena.dir.symLink(t.io, "/tmp", "aa", .{ .is_directory = true });
    try t.expectError(error.Corrupt, arena.inventory(a, "", 1));
    try arena.dir.deleteFile(t.io, "aa");
    const hex = subject.hexName(hash);
    var seal: [78]u8 = undefined;
    _ = try std.fmt.bufPrint(&seal, "{s}/{s}.sealed", .{ hex[4..6], hex });
    try overwrite(arena.dir, &seal, "corrupt seal");
    try t.expectError(error.Corrupt, arena.inventory(a, "", 1));
    try expectStored(arena.dir, &seal, "corrupt seal");
    try arena.dir.deleteFile(t.io, &seal);
    var path: [71]u8 = undefined;
    _ = try std.fmt.bufPrint(&path, "{s}/{s}", .{ hex[4..6], hex });
    try arena.dir.deleteFile(t.io, &path);
    try arena.dir.symLink(t.io, "/etc/passwd", &path, .{});
    try t.expectError(error.Corrupt, arena.inventory(a, "", 1));
}

test "redaction link reads whole partial and conflicting chunk stubs read only" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer arena.close();
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    const other = try arena.putSealed("other", .{ .key_id = "k", .bucketed_size = 32 });
    const plain = try arena.put("plain");
    try arena.redact(plain, cipher);
    try t.expectEqual(cipher, (try arena.redactionLink(plain)).?);
    try t.expectError(error.Redacted, arena.get(a, plain, null));
    const bytes = try a.alloc(u8, subject.chunked.group_size + 1);
    defer a.free(bytes);
    @memset(bytes, 'q');
    const chunk = try arena.putChunked(bytes);
    try t.expectEqual(null, try arena.redactionLink(chunk));
    try arena.redactChunkGroup(chunk, 0, cipher);
    try t.expectEqual(cipher, (try arena.redactionLink(chunk)).?);
    try arena.redactChunkGroup(chunk, 1, cipher);
    try t.expectEqual(cipher, (try arena.redactionLink(chunk)).?);
    const dir = try arena.dir.openDir(t.io, &subject.chunked.path(chunk), .{});
    defer dir.close(t.io);
    const conflict = try m.encodeRedaction(a, .{ .address = chunk, .ciphertext = other });
    defer a.free(conflict);
    try overwrite(dir, "00000001", conflict);
    try t.expectError(error.UnrepresentableRedaction, arena.redactionLink(chunk));
    try expectStored(dir, "00000001", conflict);
    conflict[conflict.len - 1] ^= 1;
    try overwrite(dir, "00000001", conflict);
    try t.expectError(error.Corrupt, arena.redactionLink(chunk));
    try expectStored(dir, "00000001", conflict);
}

// ---- RK-03a grouped publication: io_uring batch with sequential fallback ----------------------

const us = subject.uring_sync;

fn groupBlob(buf: []u8, i: usize) []const u8 {
    return std.fmt.bufPrint(buf, "rk03a-group-blob-{d:0>4}", .{i}) catch unreachable;
}

fn shardCount(blobs: []const subject.Hash) usize {
    var seen: [256]bool = @splat(false);
    var n: usize = 0;
    for (blobs) |h| {
        const hex = subject.hexName(h);
        const shard = std.fmt.parseInt(u8, hex[4..6], 16) catch unreachable;
        if (!seen[shard]) n += 1;
        seen[shard] = true;
    }
    return n;
}

/// No `tmp-` file is left in the arena root.
fn expectNoTemps(arena: *subject.Arena) !void {
    const root = try arena.dir.openDir(t.io, ".", .{ .iterate = true });
    defer root.close(t.io);
    var it = root.iterate();
    while (try it.next(t.io)) |e| try t.expect(!subject.Arena.isOrphanTempName(e.name));
}

/// Puts `n` blobs in one group and commits; every blob is invisible before and authentic after.
/// Returns the hashes written to `out`.
fn groupRound(arena: *subject.Arena, n: usize, out: []subject.Hash) !void {
    var buf: [64]u8 = undefined;
    try arena.beginGroup();
    for (0..n) |i| {
        out[i] = try arena.put(groupBlob(&buf, i));
        try t.expect(!try arena.has(out[i])); // not published before commitGroup
    }
    try arena.commitGroup();
    for (0..n) |i| {
        const got = try arena.get(a, out[i], null);
        defer a.free(got);
        try t.expectEqualStrings(groupBlob(&buf, i), got);
    }
    try expectNoTemps(arena);
}

test "RK-03a group commit on io_uring syncs every file and dir on a seen completion" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .group_sync = .uring });
    defer arena.close();
    var hashes: [12]subject.Hash = undefined;
    try groupRound(&arena, hashes.len, &hashes);
    const st = arena.syncer.stats;
    // One CQE per temp file, per distinct shard and for the arena dir; no fallback.
    try t.expectEqual(@as(u64, hashes.len + shardCount(&hashes) + 1), st.uring_ops);
    try t.expectEqual(@as(u64, 2), st.uring_batches);
    try t.expectEqual(@as(u64, 0), st.sequential_ops);
    try t.expectEqual(@as(u64, 0), st.fallbacks);
}

test "RK-03a sequential mode never touches io_uring and publishes the same blobs" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .group_sync = .sequential });
    defer arena.close();
    var hashes: [12]subject.Hash = undefined;
    try groupRound(&arena, hashes.len, &hashes);
    const st = arena.syncer.stats;
    try t.expectEqual(@as(u64, 0), st.uring_batches);
    try t.expectEqual(@as(u64, hashes.len + shardCount(&hashes) + 1), st.sequential_ops);
    try t.expect(arena.syncer.ring == null);
}

test "RK-03a injected io_uring setup submit short-completion and negative-res failures end in the sequential path with every file synced" {
    const Case = struct { name: []const u8, inject: us.Inject };
    const cases = [_]Case{
        .{ .name = "setup ENOSYS", .inject = .{ .setup_fail = true } },
        .{ .name = "submit error", .inject = .{ .submit_fail = true } },
        .{ .name = "short completion", .inject = .{ .short_completion_after = 3 } },
        .{ .name = "mid-batch -EINVAL", .inject = .{ .negative_res = .{ .index = 4, .errno = .INVAL } } },
        .{ .name = "mid-batch -ECANCELED", .inject = .{ .negative_res = .{ .index = 0, .errno = .CANCELED } } },
        .{ .name = "mid-batch -EOPNOTSUPP", .inject = .{ .negative_res = .{ .index = 7, .errno = .OPNOTSUPP } } },
    };
    for (cases) |case| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .group_sync = .uring });
        defer arena.close();
        arena.syncer.inject = case.inject;
        var hashes: [10]subject.Hash = undefined;
        try groupRound(&arena, hashes.len, &hashes);
        const st = arena.syncer.stats;
        const total: u64 = hashes.len + shardCount(&hashes) + 1;
        // Never a success without a completion: CQE-confirmed + sequentially synced = every handle.
        try t.expectEqual(total, st.uring_ops + st.sequential_ops);
        try t.expect(st.sequential_ops > 0);
        if (case.inject.setup_fail) {
            try t.expectEqual(@as(u64, 0), st.uring_batches);
            try t.expectEqual(total, st.sequential_ops);
        } else {
            try t.expect(st.fallbacks > 0);
        }
        if (case.inject.short_completion_after) |k| try t.expect(st.uring_ops >= k);
        if (case.inject.negative_res != null) {
            // Only the handle with the negative res is redone per batch (two batches: files, dirs).
            try t.expect(st.sequential_ops <= 2);
        }
        std.debug.print("RK-03a fallback {s}: uring_ops={d} sequential_ops={d} fallbacks={d}\n", .{ case.name, st.uring_ops, st.sequential_ops, st.fallbacks });
    }
}

test "RK-03a a writeback error on a CQE is returned unchanged, never retried, and nothing is published" {
    const Case = struct { errno: std.os.linux.E, err: anyerror };
    for ([_]Case{
        .{ .errno = .IO, .err = error.InputOutput },
        .{ .errno = .NOSPC, .err = error.NoSpaceLeft },
        .{ .errno = .DQUOT, .err = error.DiskQuota },
    }) |case| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{ .group_sync = .uring });
        defer arena.close();
        arena.syncer.inject = .{ .negative_res = .{ .index = 2, .errno = case.errno } };
        var buf: [64]u8 = undefined;
        var hashes: [6]subject.Hash = undefined;
        try arena.beginGroup();
        for (&hashes, 0..) |*h, i| h.* = try arena.put(groupBlob(&buf, i));
        try t.expectError(case.err, arena.commitGroup());
        try t.expectEqual(@as(u64, 0), arena.syncer.stats.sequential_ops); // no retry-and-ignore
        for (hashes) |h| try t.expect(!try arena.has(h)); // the file-sync step failed: no rename
        try expectNoTemps(&arena);
        try t.expect(arena.group == null);
        // The arena stays usable: the next group publishes.
        arena.syncer.inject = .{};
        var again: [6]subject.Hash = undefined;
        try groupRound(&arena, again.len, &again);
    }
}

test "RK-03a group dedup abort refusals and early publication of large groups" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try subject.Arena.open(a, t.io, tmp.dir, "arena", .{});
    defer arena.close();
    const existing = try arena.put("already durable");
    // Same bytes twice in a group stage once; an existing blob only joins the dir syncs.
    try arena.beginGroup();
    try t.expectError(error.GroupActive, arena.beginGroup());
    try t.expectError(error.GroupActive, arena.putSealed("c", .{ .key_id = "k", .bucketed_size = 8 }));
    const twice = try arena.put("twice");
    try t.expectEqual(twice, try arena.put("twice"));
    try t.expectEqual(existing, try arena.put("already durable"));
    try t.expectEqual(@as(usize, 1), arena.group.?.pending.items.len);
    try t.expectEqual(@as(usize, 1), arena.group.?.shards.items.len); // the dedup hit's shard
    try arena.commitGroup();
    try t.expect(try arena.has(twice));
    try t.expectError(error.NoGroup, arena.commitGroup());
    // Abort deletes the temps; nothing is published.
    try arena.beginGroup();
    const dropped = try arena.put("dropped");
    arena.abortGroup();
    try t.expect(!try arena.has(dropped));
    try expectNoTemps(&arena);
    // A group above the pending bound publishes early and still commits every blob.
    const n = subject.group_max_pending + 44;
    const hashes = try a.alloc(subject.Hash, n);
    defer a.free(hashes);
    try groupRound(&arena, n, hashes);
}
