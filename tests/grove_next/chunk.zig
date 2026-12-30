const std = @import("std");
const c = @import("subject");
const t = std.testing;
const a = t.allocator;
const uuid = [_]u8{7} ** 16;
const G = c.group_size;

// Official unkeyed BLAKE3 vectors. Literal input period (0..250) repeated;
// lengths and first 32 expected output bytes embedded below. Source:
// https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
const period = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x3e\x3f\x40\x41\x42\x43\x44\x45\x46\x47\x48\x49\x4a\x4b\x4c\x4d\x4e\x4f\x50\x51\x52\x53\x54\x55\x56\x57\x58\x59\x5a\x5b\x5c\x5d\x5e\x5f\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f\x70\x71\x72\x73\x74\x75\x76\x77\x78\x79\x7a\x7b\x7c\x7d\x7e\x7f\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf\xb0\xb1\xb2\xb3\xb4\xb5\xb6\xb7\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7\xc8\xc9\xca\xcb\xcc\xcd\xce\xcf\xd0\xd1\xd2\xd3\xd4\xd5\xd6\xd7\xd8\xd9\xda\xdb\xdc\xdd\xde\xdf\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa";
const vectors = [_]struct { len: usize, hex: []const u8 }{
    .{ .len = 0, .hex = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" },
    .{ .len = 1, .hex = "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213" },
    .{ .len = 2, .hex = "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63" },
    .{ .len = 3, .hex = "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f" },
    .{ .len = 4, .hex = "f30f5ab28fe047904037f77b6da4fea1e27241c5d132638d8bedce9d40494f32" },
    .{ .len = 5, .hex = "b40b44dfd97e7a84a996a91af8b85188c66c126940ba7aad2e7ae6b385402aa2" },
    .{ .len = 6, .hex = "06c4e8ffb6872fad96f9aaca5eee1553eb62aed0ad7198cef42e87f6a616c844" },
    .{ .len = 7, .hex = "3f8770f387faad08faa9d8414e9f449ac68e6ff0417f673f602a646a891419fe" },
    .{ .len = 8, .hex = "2351207d04fc16ade43ccab08600939c7c1fa70a5c0aaca76063d04c3228eaeb" },
    .{ .len = 63, .hex = "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b" },
    .{ .len = 64, .hex = "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98" },
    .{ .len = 65, .hex = "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee" },
    .{ .len = 127, .hex = "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d" },
    .{ .len = 128, .hex = "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef" },
    .{ .len = 129, .hex = "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12" },
    .{ .len = 1023, .hex = "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11" },
    .{ .len = 1024, .hex = "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7" },
    .{ .len = 1025, .hex = "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444" },
    .{ .len = 2048, .hex = "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a" },
    .{ .len = 2049, .hex = "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030" },
    .{ .len = 3072, .hex = "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2" },
    .{ .len = 3073, .hex = "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3" },
    .{ .len = 4096, .hex = "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969" },
    .{ .len = 4097, .hex = "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995" },
    .{ .len = 5120, .hex = "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833" },
    .{ .len = 5121, .hex = "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff" },
    .{ .len = 6144, .hex = "3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205" },
    .{ .len = 6145, .hex = "f1323a8631446cc50536a9f705ee5cb619424d46887f3c376c695b70e0f0507f" },
    .{ .len = 7168, .hex = "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a" },
    .{ .len = 7169, .hex = "a003fc7a51754a9b3c7fae0367ab3d782dccf28855a03d435f8cfe74605e7817" },
    .{ .len = 8192, .hex = "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63" },
    .{ .len = 8193, .hex = "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b" },
    .{ .len = 16384, .hex = "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4" },
    .{ .len = 31744, .hex = "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47" },
    .{ .len = 102400, .hex = "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085" },
};
fn input(len: usize) ![]u8 {
    const bytes = try a.alloc(u8, len);
    for (bytes, 0..) |*b, i| b.* = period[i % period.len];
    return bytes;
}
fn store(dir: std.Io.Dir) c.Store {
    return .{ .allocator = a, .io = t.io, .dir = dir, .uuid = uuid, .sync = false };
}
fn overwrite(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const f = try dir.createFile(t.io, name, .{});
    defer f.close(t.io);
    try f.writePositionalAll(t.io, bytes, 0);
}
fn checksum(bytes: []u8) void {
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
}
fn checkRange(s: c.Store, h: c.Hash, bytes: []const u8, start: usize, end: usize) !void {
    try expectRangeBytes(s, h, .{ .start = start, .end = end }, bytes[start..@min(end, bytes.len)]);
}
fn expectRangeBytes(s: c.Store, h: c.Hash, range: c.Range, expected: []const u8) !void {
    const got = try s.get(a, h, range);
    defer a.free(got);
    try t.expectEqualSlices(u8, expected, got);
}
test "35 official BLAKE3 inputs have official Bao roots" {
    for (vectors) |v| {
        const bytes = try input(v.len);
        defer a.free(bytes);
        var expected: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected, v.hex);
        const b = try c.build(a, bytes);
        defer a.free(b.outboard);
        try t.expectEqualSlices(u8, &expected, b.hash[2..]);
        try t.expectEqual(c.address(bytes), b.hash);
        try t.expectEqual(@as(usize, 8), b.outboard.len);
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const s = store(tmp.dir);
        try t.expectEqual(b.hash, try s.put(bytes));
        const got = try s.get(a, b.hash, null);
        defer a.free(got);
        try t.expectEqualSlices(u8, bytes, got);
    }
}
test "group topology and counters match whole-file BLAKE3" {
    const bytes = try input(8 * G + 1);
    defer a.free(bytes);
    for ([_]usize{ G - 1, G, G + 1, 2 * G - 1, 2 * G, 2 * G + 1, 3 * G, 3 * G + 1, 4 * G, 5 * G + 1025, 6 * G, 7 * G + 65, 8 * G + 1 }) |len| {
        const b = try c.build(a, bytes[0..len]);
        defer a.free(b.outboard);
        try t.expectEqual(c.address(bytes[0..len]), b.hash);
        try t.expectEqual(try c.outboardLen(len), b.outboard.len);
    }
}
test "all BLAKE3 and group boundaries plus minus one and 2000 random ranges verify" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = store(tmp.dir);
    const bytes = try input(3 * G + 1031);
    defer a.free(bytes);
    const h = try s.put(bytes);
    // Every 1024-byte BLAKE3 boundary, including all 4 MiB group boundaries.
    // Smaller input keeps the exhaustive leaf-boundary cases inexpensive.
    const small = bytes[0..8193];
    const sh = try s.put(small);
    for (0..9) |i| {
        const boundary = @min(i * 1024, small.len);
        for ([_]usize{ boundary -| 1, boundary, @min(boundary + 1, small.len) }) |p|
            try checkRange(s, sh, small, p, @min(p + 2, small.len));
    }
    for (0..5) |i| {
        const boundary = @min(i * G, bytes.len);
        for ([_]usize{ boundary -| 1, boundary, @min(boundary + 1, bytes.len) }) |p| {
            try checkRange(s, h, bytes, p, @min(p + 1, bytes.len));
            try checkRange(s, h, bytes, p, p);
            try checkRange(s, h, bytes, p -| 1, @min(p + 1, bytes.len));
        }
    }
    var rng = std.Random.DefaultPrng.init(0x03b);
    for (0..2000) |i| {
        const x = rng.random().uintLessThan(usize, bytes.len + 1);
        // Include long, spanning ranges as well as tiny partial fetches.
        const y = if (i % 10 == 0) rng.random().uintLessThan(usize, bytes.len + 1) else @min(x + rng.random().uintLessThan(usize, 4097), bytes.len);
        try checkRange(s, h, bytes, @min(x, y), @max(x, y));
    }
    try checkRange(s, h, bytes, bytes.len - 3, bytes.len + 100);
    try t.expectError(error.InvalidRange, s.get(a, h, .{ .start = 4, .end = 3 }));
    try t.expectError(error.InvalidRange, s.get(a, h, .{ .start = bytes.len + 1, .end = bytes.len + 9 }));
}
test "corruption oracle rejects every group and every CV byte with a valid envelope checksum" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = store(tmp.dir);
    const bytes = try input(3 * G + 1031);
    defer a.free(bytes);
    const h = try s.put(bytes);
    const d = try tmp.dir.openDir(t.io, &c.path(h), .{});
    defer d.close(t.io);
    for (0..4) |i| {
        const name = try c.groupName(i);
        const f = try d.openFile(t.io, &name, .{ .mode = .read_write });
        defer f.close(t.io);
        const size = @min(G, bytes.len - i * G);
        for ([_]usize{ 0, size / 2, size - 1 }) |pos| {
            const bad = [_]u8{bytes[i * G + pos] ^ 1};
            try f.writePositionalAll(t.io, &bad, pos);
            // Flip outside the requested byte too: the entire group is verified.
            try t.expectError(error.Corrupt, s.get(a, h, .{ .start = i * G, .end = i * G + 1 }));
            try f.writePositionalAll(t.io, bytes[i * G + pos ..][0..1], pos);
        }
    }
    const raw = try d.readFileAlloc(t.io, "root", a, .limited(65585));
    defer a.free(raw);
    // 3 parent pairs = 6 CV nodes = 192 bytes. Read a slice through the
    // affected subtree, recomputing SHA256 to isolate Bao authentication.
    for (0..192) |i| {
        raw[91 + i] ^= 1;
        checksum(raw);
        try overwrite(d, "root", raw);
        const group: usize = if (i < 64) 0 else if (i < 128) 0 else 2;
        try t.expectError(error.Corrupt, s.get(a, h, .{ .start = group * G, .end = group * G + 1 }));
        raw[91 + i] ^= 1;
    }
    checksum(raw);
    try overwrite(d, "root", raw);
    try checkRange(s, h, bytes, 0, 1);
}
test "partial fetch ignores absent unrelated groups and detects missing selected groups" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = store(tmp.dir);
    const bytes = try input(2 * G + 65);
    defer a.free(bytes);
    const h = try s.put(bytes);
    const d = try tmp.dir.openDir(t.io, &c.path(h), .{});
    defer d.close(t.io);
    try d.deleteFile(t.io, "00000001");
    try checkRange(s, h, bytes, 0, 7);
    try checkRange(s, h, bytes, 2 * G, 2 * G + 7);
    try t.expectError(error.Corrupt, s.get(a, h, .{ .start = G, .end = G + 1 }));
}
test "empty EOF and forged lengths authenticate the final group" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = store(tmp.dir);
    const h = try s.put("");
    const d = try tmp.dir.openDir(t.io, &c.path(h), .{});
    defer d.close(t.io);
    try overwrite(d, "00000000", "x");
    try t.expectError(error.Corrupt, s.get(a, h, .{ .start = 0, .end = 0 }));
    const bytes = try input(G + 1031);
    defer a.free(bytes);
    const h2 = try s.put(bytes);
    const d2 = try tmp.dir.openDir(t.io, &c.path(h2), .{});
    defer d2.close(t.io);
    const raw = try d2.readFileAlloc(t.io, "root", a, .limited(65585));
    defer a.free(raw);
    std.mem.writeInt(u64, raw[33..41], bytes.len - 1, .little);
    std.mem.writeInt(u64, raw[83..91], bytes.len - 1, .little);
    checksum(raw);
    try overwrite(d2, "root", raw);
    try t.expectError(error.Corrupt, s.get(a, h2, .{ .start = bytes.len - 1, .end = bytes.len + 10 }));
}
test "root codec exact lengths identities kinds modes and inline external threshold" {
    const b = try c.build(a, "abc");
    defer a.free(b.outboard);
    const raw = try c.encodeRoot(a, uuid, b.hash, 3, 0, b.outboard);
    defer a.free(raw);
    try t.expectEqual(@as(usize, 123), raw.len);
    _ = try c.decodeRoot(raw, uuid, b.hash);
    for (0..raw.len) |i| {
        raw[i] ^= 1;
        try t.expectError(error.Corrupt, c.decodeRoot(raw, uuid, b.hash));
        raw[i] ^= 1;
    }
    for (0..raw.len) |i| try t.expectError(error.Corrupt, c.decodeRoot(raw[0..i], uuid, b.hash));
    for ([_]usize{ 8, 10, 16, 32, 41, 42, 76, 78, 79, 83 }) |i| {
        raw[i] ^= 1;
        checksum(raw);
        try t.expectError(error.Corrupt, c.decodeRoot(raw, uuid, b.hash));
        raw[i] ^= 1;
        checksum(raw);
    }
    try t.expectError(error.Corrupt, c.decodeRoot(raw, .{8} ** 16, b.hash));
    try t.expectError(error.Corrupt, c.decodeRoot(raw, uuid, c.address("other")));
    const last_inline: u64 = 1023 * G;
    try t.expectEqual(@as(u32, 65416), try c.outboardLen(last_inline));
    try t.expectEqual(@as(u32, 65480), try c.outboardLen(last_inline + 1));
    const external = try c.encodeRoot(a, uuid, b.hash, last_inline + 1, 1, &(c.address("outboard") ++ .{ 0, 0 }));
    defer a.free(external);
    try t.expectEqual(@as(u8, 1), (try c.decodeRoot(external, uuid, b.hash)).mode);
    try t.expectError(error.Corrupt, c.encodeRoot(a, uuid, b.hash, 3, 1, &(c.address("outboard") ++ .{ 0, 0 })));
    try t.expectError(error.BlobTooLarge, c.outboardLen(std.math.maxInt(u64)));
    try t.expectError(error.BlobTooLarge, c.groupName(100_000_000));
}
test "durable publication reopen and locked orphan cleanup preserve roots and decoys" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var s = store(tmp.dir);
    s.sync = true;
    const h = try s.put("durable");
    try t.expectEqual(h, try s.put("durable"));
    const orphan = c.path(c.address("private"));
    try tmp.dir.createDirPath(t.io, &orphan);
    const od = try tmp.dir.openDir(t.io, &orphan, .{});
    try overwrite(od, "00000000", "private");
    od.close(t.io);
    try tmp.dir.createDirPath(t.io, "decoy.chunked");
    try t.expectEqual(@as(usize, 1), try s.removeOrphans());
    try t.expectEqual(@as(usize, 0), try s.removeOrphans());
    try t.expect(try s.has(h));
    try checkRange(store(tmp.dir), h, "durable", 0, 7);
    try t.expect(!try s.has(c.address("private")));
    const dd = try tmp.dir.openDir(t.io, "decoy.chunked", .{});
    dd.close(t.io);
    // A corrupt published root must be retained for explicit repair.
    const d = try tmp.dir.openDir(t.io, &c.path(h), .{});
    defer d.close(t.io);
    try overwrite(d, "root", "torn");
    try t.expectEqual(@as(usize, 0), try s.removeOrphans());
    try t.expectError(error.Corrupt, s.get(a, h, null));
}
fn allocationRoundtrip(alloc: std.mem.Allocator) !void {
    const b = try c.build(alloc, "abc");
    defer alloc.free(b.outboard);
    const root = try c.encodeRoot(alloc, uuid, b.hash, 3, 0, b.outboard);
    defer alloc.free(root);
    _ = try c.decodeRoot(root, uuid, b.hash);
}
test "allocation failures release tree and envelope buffers" {
    try t.checkAllAllocationFailures(a, allocationRoundtrip, .{});
}

// Grouped Bao fixtures from the official Rust blake3 1.8.7 reference crate,
// using hazmat HasherExt and merge_subtrees_{non_root,root}. The generator
// and its full outputs are not in this repository.
// https://docs.rs/blake3/1.8.7/blake3/hazmat/index.html
test "10 Rust reference grouped outboards are byte identical" {
    const fixtures = [_]struct { len: usize, root: []const u8, out: []const u8 }{
        .{ .len = 0, .root = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", .out = "0000000000000000" },
        .{ .len = 1, .root = "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213", .out = "0100000000000000" },
        .{ .len = 1024, .root = "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7", .out = "0004000000000000" },
        .{ .len = 4194303, .root = "6ee7f30ae33570aae744290e3f678050511e72f37e594d7620a9191c7d353dd9", .out = "ffff3f0000000000" },
        .{ .len = 4194304, .root = "4e94e6f582581a0f3855f3ce504b153e951e65036fe9e2f010b7e25473c54f98", .out = "0000400000000000" },
        .{ .len = 4194305, .root = "0460893a0170917e0d568bb27c0287984d4f7e9d59eafb95e6fb3c01ec611eab", .out = "010040000000000066c3728f16ef43866ba8c7fc0bf1f81407bbe7bf0974e508022a8bb151f92822f49e55893dc3a6aa03fff53c643b1b5186a11ebc3f6f66a3a064249323f8c56a" },
        .{ .len = 8388608, .root = "1adedad9735f565ac6e22dab203db63b960c27098f2c0f0fda9adf9238d4c0c9", .out = "000080000000000066c3728f16ef43866ba8c7fc0bf1f81407bbe7bf0974e508022a8bb151f92822404e30f08e893495fad7ce1e918c5aef526f8a7ad2e996e417dc01dd73fd8517" },
        .{ .len = 8388609, .root = "249ef5d5043bde86396029c96497c8ac6c0e7f2f5ef97b7f9afabdf23167b7fb", .out = "01008000000000002a485eb7dc62f352b13babcad3e383f550ffdf48a66a78d2aaf271a9bb7a30f70243953655744783e7cf6d53324f4fcf6d1c38e06565b8f90d472d5ea4a9131166c3728f16ef43866ba8c7fc0bf1f81407bbe7bf0974e508022a8bb151f92822404e30f08e893495fad7ce1e918c5aef526f8a7ad2e996e417dc01dd73fd8517" },
        .{ .len = 12583943, .root = "c79d99b5459b26e075dbd179ae2f9e451bcc827eb9fff4330c45cf59cb4f7e10", .out = "0704c000000000002a485eb7dc62f352b13babcad3e383f550ffdf48a66a78d2aaf271a9bb7a30f76a718984915d1de1a855a2963c1f9020f5f0b86c84710977bb4ef3f1b02c601366c3728f16ef43866ba8c7fc0bf1f81407bbe7bf0974e508022a8bb151f92822404e30f08e893495fad7ce1e918c5aef526f8a7ad2e996e417dc01dd73fd8517862f412066bce71e1e3087d1d0ba4a0203862e57b631a8aa81ad3623a9a701c0353d6e13435699ce890277b51b3789a214a0bef9f038605064f50b96b3ac1ff2" },
        .{ .len = 16777281, .root = "b0bd1a8fe033a6a3b7f3046eb9dad03720115a29a678e46bd5454a5ab6304b3a", .out = "4100000100000000c165c25e2a1a7f39f5f23a96d1460cf848773125dcb2eec3534ae03094b93deaf965e8b1edf5fef2ad3b7cc1dd0c59f66022f3cd57910a068ecd6c5454f9d9ba2a485eb7dc62f352b13babcad3e383f550ffdf48a66a78d2aaf271a9bb7a30f73d1f40cbee1e70977b4279ea52872fa3a1ae97091c321e928e66fd008e58aba566c3728f16ef43866ba8c7fc0bf1f81407bbe7bf0974e508022a8bb151f92822404e30f08e893495fad7ce1e918c5aef526f8a7ad2e996e417dc01dd73fd8517862f412066bce71e1e3087d1d0ba4a0203862e57b631a8aa81ad3623a9a701c0135739cd33a5ea597d92d6a33b39eea5f0f4c10b549cf70402648366a0944e40" },
    };
    for (fixtures) |f| {
        const bytes = try input(f.len);
        defer a.free(bytes);
        const b = try c.build(a, bytes);
        defer a.free(b.outboard);
        const expected = try a.alloc(u8, f.out.len / 2);
        defer a.free(expected);
        _ = try std.fmt.hexToBytes(expected, f.out);
        try t.expectEqualSlices(u8, expected, b.outboard);
        var digest: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&digest, f.root);
        try t.expectEqualSlices(u8, &digest, b.hash[2..]);
    }
}

// Groups 0..1021 each commit to 32 bytes of 0x07. Groups 1022 and 1023
// contain byte (absolute offset % 251), with lengths G and 65 respectively.
// Their unkeyed BLAKE3 subtree CVs start at chunk counters 1022*G/1024
// and 1023*G/1024. The final leaf pair is (penultimate_cv, external_levels[0].tail).
// Each subsequent row merges the previous row's children with BLAKE3 PARENT.
// Common subtrees pair two common CVs. On the right edge the right child
// is always the tail CV. Only the final merge uses PARENT | ROOT.
const penultimate_cv = "2143c891d96573a79c56590d3250be4c2c71f267846c1cc29db78118b2ba1703";
const external_root = "4871ca0e1bb98f101d94ad3c85113f1cab7fd0947816598d23d003f6df2a559f";
const external_levels = [_]struct { common: []const u8, tail: []const u8 }{
    .{ .common = "0707070707070707070707070707070707070707070707070707070707070707", .tail = "de3bc09a138f3d8df05cc90b70713c25855634975f6b845ce8efb9bf5fa37f47" },
    .{ .common = "df3d02fbb1f51967efeb49f3159bfb82bd7d56710ea0f9a33025c05637e68ae0", .tail = "ee630694ce5d420972e2ec9d82d4521c59e7be7c00bd0c591bb66295b6b76370" },
    .{ .common = "7c107067ec5373dfbe0ac6e0483c9218b23856d32a4b8bda2b663ec2cc7aa6da", .tail = "916119a174dbca1dc5bef820a786a2140bc214bfd41c9bb135d985bbc2d4a1b1" },
    .{ .common = "7c9e494e5533f20a60c410277e68f5ce7d157da0b9bea2ec55a5808b290d21b8", .tail = "8c92fc4eae30ebf59229344ecaba3aa2ae61cd083eb9da90695fc9318b0e5e6e" },
    .{ .common = "d58710bcb93d5a26eec083d7bd9aaa0bf06f955d456b41f5c5065e74e9a97e06", .tail = "85961171a36af9546779f6ceab785709f92caef92915747b4e9f76cc6f1bfa4b" },
    .{ .common = "3524aca4871c79cad71a8196178c28b609410438fc4c01c1f1e2efd856bf7048", .tail = "7bd78000714b4918b0b360dc041a905b0e2f70b18f4f005f2216c560c55a71f7" },
    .{ .common = "fb25a6ca82cf13313b6037db56b2c3dc3314838d5c7d209bb90324ee7eafc233", .tail = "d4b730e828f591b9bc91fa6fe7c095a2db40853789cfe55bc330e2530ec12c4f" },
    .{ .common = "bcc6275e70e2758cd102fd1c1f9e4c7943166e4cdf1bc6b029411365e036b48e", .tail = "7a39212a006308e5fd127e53ca61df630a1e579c8e4fcf52e39c6d92d2251377" },
    .{ .common = "36ce515c0e32593a2203be02070c7fd97037db2fdcf5fcf9e87af04b47e0673a", .tail = "9f26d6cce1ccd45facd715e4140294833ed054deb3578bc7b980834cdc1e3b64" },
    .{ .common = "568de978d6255a0b85b9418aa1e51d842d83f6ff15df491d685508ab8f25a402", .tail = "bb73fc3935b38ecaf911fb427a37cdf2ade415fc2c3f5b47ae605cd4923744ab" },
};
fn externalNodes(out: []u8, height: usize, tail: bool) void {
    if (height == 0) return;
    const level = external_levels[height - 1];
    const left = if (tail and height == 1) penultimate_cv else level.common;
    _ = std.fmt.hexToBytes(out[0..32], left) catch unreachable;
    _ = std.fmt.hexToBytes(out[32..64], if (tail) level.tail else level.common) catch unreachable;
    const left_len = ((@as(usize, 1) << @intCast(height - 1)) - 1) * 64;
    externalNodes(out[64..][0..left_len], height - 1, false);
    externalNodes(out[64 + left_len ..], height - 1, tail);
}
test "external outboard verifies a sparse 4 GiB proof and rejects altered missing or truncated outboard" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = store(tmp.dir);
    const boundary: u64 = 1023 * G;
    const total = boundary + 65;
    const out = try a.alloc(u8, try c.outboardLen(total));
    defer a.free(out);
    std.mem.writeInt(u64, out[0..8], total, .little);
    externalNodes(out[8..], external_levels.len, true);
    var h: c.Hash = undefined;
    h[0..2].* = .{ 0x1e, 0x20 };
    _ = try std.fmt.hexToBytes(h[2..], external_root);

    const oh = c.address(out);
    const hex = std.fmt.bytesToHex(oh, .lower);
    const op = hex[4..6].* ++ "/".* ++ hex;
    try tmp.dir.createDirPath(t.io, op[0..2]);
    try overwrite(tmp.dir, &op, out);
    const raw = try c.encodeRoot(a, uuid, h, total, 1, &(oh ++ .{ 0, 0 }));
    defer a.free(raw);
    try tmp.dir.createDirPath(t.io, &c.path(h));
    const d = try tmp.dir.openDir(t.io, &c.path(h), .{});
    defer d.close(t.io);
    try overwrite(d, "root", raw);
    const leaves = try a.alloc(u8, G + 65);
    defer a.free(leaves);
    for (leaves, 0..) |*b, i| b.* = period[(boundary - G + i) % period.len];
    try overwrite(d, "00001022", leaves[0..G]);
    try overwrite(d, "00001023", leaves[G..]);

    const crossing: c.Range = .{ .start = boundary - 1, .end = boundary + 1 };
    const exact_end: c.Range = .{ .start = boundary - 1, .end = boundary };
    try expectRangeBytes(s, h, crossing, &.{ 0x1c, 0x1d });
    try expectRangeBytes(s, h, exact_end, &.{0x1c});
    try expectRangeBytes(s, h, .{ .start = boundary, .end = total }, leaves[G..]);

    try d.deleteFile(t.io, "00001023");
    try t.expectError(error.Corrupt, s.get(a, h, crossing));
    try expectRangeBytes(s, h, exact_end, &.{0x1c});
    try overwrite(d, "00001023", leaves[G..]);

    out[100] ^= 1;
    try overwrite(tmp.dir, &op, out);
    try t.expectError(error.Corrupt, s.get(a, h, .{ .start = total - 65, .end = total }));
    out[100] ^= 1;
    try overwrite(tmp.dir, &op, out[0 .. out.len - 1]);
    try t.expectError(error.Corrupt, s.get(a, h, .{ .start = total - 65, .end = total }));
    try tmp.dir.deleteFile(t.io, &op);
    try t.expectError(error.Corrupt, s.get(a, h, .{ .start = total - 65, .end = total }));
}
