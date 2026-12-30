//! Only subject + std imports; fixture checks do not depend on other test roots.
const std = @import("std");
const r = @import("subject");
const f = r.protocol;
const t = std.testing;
const a = t.allocator;
const sha_pin: f.Address = .{ 0x12, 0x20 } ++ .{0x11} ** 32 ++ .{ 0, 0 };
const b3_pin: f.Address = .{ 0x1e, 0x20 } ++ .{0x22} ** 32 ++ .{ 0, 0 };
const format_hex = "5247525630303032020001005f0000000101010101010101010101010101010101056c6f63616c1220111111111111111111111111111111111111111111111111111111111111111100001e2022222222222222222222222222222222222222222222222222222222222222220000b8dc2cc3866083e282538ad74705a735b0b8c323a35a1688e8112a8c8de25186";

fn fixtureFormat() ![]u8 {
    const out = try a.alloc(u8, format_hex.len / 2);
    errdefer a.free(out);
    _ = try std.fmt.hexToBytes(out, format_hex);
    return out;
}
fn options(bytes: []const u8) r.Options {
    return .{ .receipt_law = sha_pin, .format_bytes = bytes };
}
fn fixtureDecoder() r.Decoder {
    return .{
        .store_id = .{1} ** 16,
        .release_version = "2.1.0",
        .source_commit = .{0x33} ** 32,
        .toolchain = "zig 0.16.0",
        .source_archive = .{ 0x1e, 0x20 } ++ .{0x44} ** 32 ++ .{ 0, 0 },
        .sbom = .{ 0x1e, 0x20 } ++ .{0x55} ** 32 ++ .{ 0, 0 },
        .release_sig_ed25519 = .{0x66} ** 64,
        .release_sig_mldsa65 = .{0x77} ** 3309,
    };
}
fn expectHex(hex: []const u8, bytes: []const u8) !void {
    const expected = try a.alloc(u8, hex.len / 2);
    defer a.free(expected);
    _ = try std.fmt.hexToBytes(expected, hex);
    try t.expectEqualSlices(u8, expected, bytes);
}
fn hash(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}
fn rechecksum(bytes: []u8) void {
    @memcpy(bytes[bytes.len - 32 ..], &hash(bytes[0 .. bytes.len - 32]));
}
fn contains(bytes: []const u8, text: []const u8) !void {
    try t.expect(std.mem.indexOf(u8, bytes, text) != null);
}

test "Rosetta deterministic UTF-8 eleven ordered sections bounded and enveloped" {
    const bytes = try fixtureFormat();
    defer a.free(bytes);
    const first = try r.generate(a, options(bytes));
    defer a.free(first);
    const second = try r.generate(a, options(bytes));
    defer a.free(second);
    try t.expectEqualSlices(u8, first, second);
    try t.expect(first.len <= 64 * 1024);
    try t.expect(std.unicode.utf8ValidateSlice(first));
    try t.expectEqual(@as(usize, 11), r.sections.len);
    var pos: usize = 0;
    for (r.sections) |section| {
        const found = std.mem.indexOfPos(u8, first, pos, section) orelse return error.MissingSection;
        try t.expectEqual(@as(usize, 1), std.mem.count(u8, first, section));
        pos = found + section.len;
    }
    const envelope = try f.encodeRosetta(a, first);
    defer a.free(envelope);
    const decoded = try f.decodeRosetta(a, envelope);
    defer a.free(decoded);
    try t.expectEqualStrings(first, decoded);
    std.debug.print("R-01d Rosetta page: {d} bytes, 11 sections, 20 kinds\n", .{first.len});
}

test "Rosetta generated kind inventory uses protocol constants" {
    const bytes = try fixtureFormat();
    defer a.free(bytes);
    const page = try r.generate(a, options(bytes));
    defer a.free(page);
    for (f.kind_grammars) |entry| {
        const row = try std.fmt.allocPrint(a, "\n{d} | {s} | {s}\n", .{ @intFromEnum(entry.kind), entry.name, entry.payload });
        defer a.free(row);
        try contains(page, row);
    }
    const limit = try std.fmt.allocPrint(a, "payload_len <= {d}", .{f.max_payload});
    defer a.free(limit);
    try contains(page, limit);
}

test "Rosetta explains every chapter-02 record rule and discovery pins" {
    const bytes = try fixtureFormat();
    defer a.free(bytes);
    const page = try r.generate(a, options(bytes));
    defer a.free(page);
    for ([_][]const u8{
        "bool |",          "u64,i64,f64 |",   "addr |",                           "bytes,text |",                                                                                            "opt<T> |",                    "list<T> |",              "map<K,V> |",       "nested record |",                "one-of |",     "any |",
        "OUTERMOST",       "zero padding",    "Tail items appear in field order", "No bytes follow the last item",                                                                           "overlapping or out-of-range", "Inline records <=65536", "NFC, without BOM", "7FF8000000000000",               "absent means", "in-memory and wire encodings are identical",
        "CAS key decoder", "CAS key rosetta", "source PLUS build recipe",         "GROVE 1.0.0 law text blob addr=122011111111111111111111111111111111111111111111111111111111111111110000", "RURALWAL",                    "RURAL-SHAPE-1",          "01 bool; 02 u64",  "010b02000361676502046e616d6506",
    }) |text| try contains(page, text);
}

test "Rosetta hand decode reconstructs every fixture FORMAT byte and field" {
    const fixture = try fixtureFormat();
    defer a.free(fixture);
    // Materialise and read a real FORMAT file before the hex-editor exercise.
    var dir = t.tmpDir(.{});
    defer dir.cleanup();
    const file = try dir.dir.createFile(t.io, "FORMAT", .{ .read = true });
    defer file.close(t.io);
    try file.writePositionalAll(t.io, fixture, 0);
    var disk: [format_hex.len / 2]u8 = undefined;
    try t.expectEqual(disk.len, try file.readPositionalAll(t.io, &disk, 0));
    try t.expectEqualSlices(u8, fixture, &disk);
    const page = try r.generate(a, options(&disk));
    defer a.free(page);
    const marker = "FORMAT_HEX=";
    const start = (std.mem.indexOf(u8, page, marker) orelse return error.MissingExample) + marker.len;
    const end = std.mem.indexOfScalarPos(u8, page, start, '\n') orelse return error.MissingExample;
    try t.expectEqualStrings(format_hex, page[start..end]);
    var bytes: [format_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, page[start..end]);
    try t.expectEqualSlices(u8, fixture, &bytes);
    // Decode by offsets stated on the page, independent of decodeFormat.
    try t.expectEqualStrings("RGRV0002", bytes[0..8]);
    try t.expectEqual(@as(u16, 2), std.mem.readInt(u16, bytes[8..10], .little));
    try t.expectEqual(@as(u16, 1), std.mem.readInt(u16, bytes[10..12], .little));
    try t.expectEqual(@as(u32, 95), std.mem.readInt(u32, bytes[12..16], .little));
    try t.expectEqualSlices(u8, &([_]u8{1} ** 16), bytes[16..32]);
    try t.expectEqual(@as(u8, 1), bytes[32]);
    try t.expectEqual(@as(u8, 5), bytes[33]);
    try t.expectEqualStrings("local", bytes[34..39]);
    try t.expectEqualSlices(u8, &sha_pin, bytes[39..75]);
    try t.expectEqualSlices(u8, &b3_pin, bytes[75..111]);
    try t.expectEqualSlices(u8, &hash(bytes[0..111]), bytes[111..143]);
    for ([_][]const u8{
        "payload_len=95; total length=143=48+95", "[16,32): UUID=01010101010101010101010101010101",
        "[32,33): chain=1",                       "[33,34): node_len=5",
        "[34,39): node ASCII 'local'",            "[39,75): rosetta addr=",
        "[75,111): decoder addr=",                "[111,143): stored SHA256=b8dc2cc3866083e282538ad74705a735b0b8c323a35a1688e8112a8c8de25186",
        "bytes [0,111)",
    }) |text| try contains(page, text);
    const decoded = try f.decodeFormat(a, &bytes);
    defer decoded.deinit(a);
    const encoded = try f.encodeFormat(a, decoded);
    defer a.free(encoded);
    try t.expectEqualSlices(u8, fixture, encoded);
}

test "Rosetta supports legacy FORMAT example and rejects corrupt inputs" {
    const bytes = try f.encodeFormat(a, .{ .store_id = .{1} ** 16, .node = "x" });
    defer a.free(bytes);
    const page = try r.generate(a, options(bytes));
    defer a.free(page);
    try contains(page, "No extension: payload ends immediately after node");
    try contains(page, "[34,35): node ASCII 'x'");
    try contains(page, "[35,67): stored SHA256=");
    bytes[0] ^= 1;
    try t.expectError(error.Corrupt, r.generate(a, options(bytes)));
    bytes[0] ^= 1;
    var bad = options(bytes);
    bad.receipt_law[35] = 1;
    try t.expectError(error.Corrupt, r.generate(a, bad));
}

test "Decoder independent frozen fixture exact layout signatures and owned strings" {
    const value = fixtureDecoder();
    const bytes = try r.encodeDecoder(a, value);
    defer a.free(bytes);
    try t.expectEqual(@as(usize, 3558), bytes.len);
    try expectHex("d66aa7025ba915979f33438b0f8f85f66f04f79e6c9bfb6c729d3182d964bf24", &hash(bytes));
    try expectHex("5484f8d8c533660b0bceb3b99917447d0dc9f2e6d044c51483a00612d3e0e10f", bytes[bytes.len - 32 ..]);
    try t.expectEqual(@as(u16, 14), std.mem.readInt(u16, bytes[10..12], .little));
    const decoded = try r.decodeDecoder(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqualDeep(value, decoded);
    const again = try r.encodeDecoder(a, decoded);
    defer a.free(again);
    try t.expectEqualSlices(u8, bytes, again);
    bytes[33] = 'X'; // source buffer doesn't own decoded strings
    bytes[71] = 'X';
    try t.expectEqualStrings("2.1.0", decoded.release_version);
    try t.expectEqualStrings("zig 0.16.0", decoded.toolchain);
    try t.expectEqualSlices(u8, &value.release_sig_ed25519, &decoded.release_sig_ed25519);
    try t.expectEqualSlices(u8, &value.release_sig_mldsa65, &decoded.release_sig_mldsa65);
    try t.expectError(error.Corrupt, f.decodeRosetta(a, again));
}

test "Decoder text bounds UTF-8 addresses identity truncations and extra bytes refuse" {
    var value = fixtureDecoder();
    value.release_version = "a" ** 255;
    value.toolchain = "\xc3\xa9" ** 127 ++ "!";
    value.release_sig_ed25519 = .{0} ** 64;
    value.release_sig_mldsa65 = .{0} ** 3309;
    const max = try r.encodeDecoder(a, value);
    defer a.free(max);
    const max_decoded = try r.decodeDecoder(a, max);
    defer max_decoded.deinit(a);
    try t.expectEqualDeep(value, max_decoded);
    value.release_version = "a" ** 256;
    try t.expectError(error.LengthOverflow, r.encodeDecoder(a, value));
    value.release_version = "\xff";
    try t.expectError(error.Corrupt, r.encodeDecoder(a, value));
    value = fixtureDecoder();
    value.toolchain = "\xc0\x80";
    try t.expectError(error.Corrupt, r.encodeDecoder(a, value));
    value = fixtureDecoder();
    value.sbom[35] = 1;
    try t.expectError(error.Corrupt, r.encodeDecoder(a, value));
    value = fixtureDecoder();
    value.store_id = .{0} ** 16;
    try t.expectError(error.Corrupt, r.encodeDecoder(a, value));
    const bytes = try r.encodeDecoder(a, fixtureDecoder());
    defer a.free(bytes);
    const payload = try f.decodeDecoderEnvelope(bytes);
    for (0..payload.len) |n| {
        const partial = try f.encodeDecoderEnvelope(a, payload[0..n]);
        defer a.free(partial);
        try t.expectError(error.Corrupt, r.decodeDecoder(a, partial));
    }
    var extra = try a.alloc(u8, payload.len + 1);
    defer a.free(extra);
    @memcpy(extra[0..payload.len], payload);
    extra[payload.len] = 0;
    const trailing = try f.encodeDecoderEnvelope(a, extra);
    defer a.free(trailing);
    try t.expectError(error.Corrupt, r.decodeDecoder(a, trailing));
    // Valid checksum cannot hide invalid UTF-8, digest lengths/padding or UUID.
    for ([_]usize{ 33, 71, 82, 116, 118, 152 }) |offset| {
        const previous = bytes[offset];
        bytes[offset] = if (offset == 33 or offset == 71) 0xff else if (offset == 82 or offset == 118) 35 else 1;
        rechecksum(bytes);
        try t.expectError(error.Corrupt, r.decodeDecoder(a, bytes));
        bytes[offset] = previous;
    }
    @memset(bytes[16..32], 0);
    rechecksum(bytes);
    try t.expectError(error.Corrupt, r.decodeDecoder(a, bytes));
}

test "Decoder 2000 deterministic mutation cases never panic and successes reencode exactly" {
    const original = try r.encodeDecoder(a, fixtureDecoder());
    defer a.free(original);
    var prng = std.Random.DefaultPrng.init(0x52303164);
    const random = prng.random();
    var accepted: usize = 0;
    var refused: usize = 0;
    for (0..2000) |i| {
        const changed = try a.dupe(u8, original);
        defer a.free(changed);
        const offset = random.uintLessThan(usize, changed.len);
        changed[offset] ^= @as(u8, 1) << random.int(u3);
        const candidate: []const u8 = switch (i % 4) {
            0 => changed, // stale checksum
            1 => blk: { // checksummed mutation, including opaque signatures
                rechecksum(changed);
                break :blk changed;
            },
            2 => changed[0..random.uintLessThan(usize, changed.len)],
            else => blk: { // malicious but checksummed u8 text-length field
                changed[32] = random.int(u8);
                rechecksum(changed);
                break :blk changed;
            },
        };
        if (r.decodeDecoder(a, candidate)) |decoded| {
            defer decoded.deinit(a);
            const encoded = try r.encodeDecoder(a, decoded);
            defer a.free(encoded);
            try t.expectEqualSlices(u8, candidate, encoded);
            accepted += 1;
        } else |err| switch (err) {
            error.Corrupt, error.UnsupportedVersion => refused += 1,
            else => return err,
        }
    }
    try t.expectEqual(@as(usize, 2000), accepted + refused);
    try t.expect(accepted > 0 and refused > 0);
    std.debug.print("R-01d decoder mutations: {d} accepted canonical, {d} refused; total 2000\n", .{ accepted, refused });
}

fn decoderAllocations(allocator: std.mem.Allocator) !void {
    const bytes = try r.encodeDecoder(allocator, fixtureDecoder());
    defer allocator.free(bytes);
    const decoded = try r.decodeDecoder(allocator, bytes);
    defer decoded.deinit(allocator);
}
test "Decoder allocation failures free partial strings and buffers" {
    try t.checkAllAllocationFailures(a, decoderAllocations, .{});
}
fn pageAllocations(allocator: std.mem.Allocator) !void {
    const bytes = try fixtureFormat();
    defer a.free(bytes);
    const page = try r.generate(allocator, options(bytes));
    defer allocator.free(page);
}
test "Rosetta allocation failures free partial page and decoded FORMAT node" {
    try t.checkAllAllocationFailures(a, pageAllocations, .{});
}

test "Decoder empty length-prefixed UTF-8 strings roundtrip without implicit version policy" {
    var value = fixtureDecoder();
    value.release_version = "";
    value.toolchain = "";
    const bytes = try r.encodeDecoder(a, value);
    defer a.free(bytes);
    const decoded = try r.decodeDecoder(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqualDeep(value, decoded);
}
