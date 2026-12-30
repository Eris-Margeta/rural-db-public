//! Tests for src/kv/codec.zig. Each test is named after the KV-0 section 4.2 sentence it proves.
const std = @import("std");
const codec = @import("codec.zig");
const testing = std.testing;

fn encodeAlloc(key: []const u8) ![]u8 {
    const buf = try testing.allocator.alloc(u8, codec.pathLen(key.len));
    errdefer testing.allocator.free(buf);
    const p = try codec.encodePath(buf, key);
    try testing.expectEqual(buf.len, p.len);
    return buf;
}

test "kv codec: round trip key path, envelope and leaf" {
    const keys = [_][]const u8{ "a", "ab", "hello world", &.{0x00}, &.{0xff}, &.{ 0x00, 0xff, 0x00 }, "\x2f\x2e\x2e" };
    for (keys) |k| {
        const p = try encodeAlloc(k);
        defer testing.allocator.free(p);
        var out: [codec.max_key_bytes]u8 = undefined;
        try testing.expectEqualSlices(u8, k, try codec.decodePath(&out, p));
    }
    // Spec example: "ab/cd/ef".
    var pb: [8]u8 = undefined;
    try testing.expectEqualStrings("ab/cd/ef", try codec.encodePath(&pb, &.{ 0xab, 0xcd, 0xef }));

    var env: [9 + 5]u8 = undefined;
    const blob = try codec.encodeEnvelope(&env, 0x0102030405060708, "hello");
    try testing.expectEqual(@as(u8, 1), blob[0]);
    try testing.expectEqualSlices(u8, &.{ 8, 7, 6, 5, 4, 3, 2, 1 }, blob[1..9]);
    const d = try codec.decodeEnvelope(blob);
    try testing.expectEqual(@as(u64, 0x0102030405060708), d.key_version);
    try testing.expectEqualStrings("hello", d.payload);
    // Empty payload is allowed (value 0..max).
    const e0 = try codec.encodeEnvelope(&env, 7, "");
    try testing.expectEqual(@as(usize, 9), e0.len);
    try testing.expectEqual(@as(usize, 0), (try codec.decodeEnvelope(e0)).payload.len);

    var h: [34]u8 = undefined;
    h[0] = 0x1e;
    h[1] = 0x20;
    for (h[2..], 0..) |*b, i| b.* = @intCast(i);
    const leaf = try codec.buildLeaf(h, 12345);
    try testing.expectEqual(@as(u8, 0), leaf[0]);
    try testing.expectEqualSlices(u8, &h, leaf[1..35]);
    try testing.expectEqual(@as(u32, 0o100644), std.mem.readInt(u32, leaf[35..39], .little));
    try testing.expectEqual(@as(u8, 0), leaf[39]);
    try testing.expectEqual(@as(u64, 12345), std.mem.readInt(u64, leaf[40..48], .little));
    const dl = try codec.decodeLeaf(leaf);
    try testing.expectEqualSlices(u8, &h, &dl.hash);
    try testing.expectEqual(@as(u64, 12345), dl.value_len);
    // Delete leaf: kind 2, mode 0, zero hash.
    const del = codec.absentLeaf();
    try testing.expectEqual(@as(u8, 2), del[0]);
    try testing.expect(std.mem.allEqual(u8, del[1..], 0));
}

test "kv codec: a key of K bytes uses 3K-1 path bytes and the largest key is 1365 bytes" {
    try testing.expectEqual(@as(usize, 2), codec.pathLen(1));
    try testing.expectEqual(@as(usize, 5), codec.pathLen(2));
    try testing.expectEqual(@as(usize, 4094), codec.pathLen(1365));
    try testing.expectEqual(@as(usize, 1024), codec.max_key_bytes);
}

test "kv codec: the empty key is refused and a key over 1024 bytes is refused" {
    var buf: [4096]u8 = undefined;
    try testing.expectError(error.InvalidKey, codec.encodePath(&buf, ""));
    const big = [_]u8{0x41} ** 1025;
    try testing.expectError(error.InvalidKey, codec.encodePath(&buf, &big));
    // Maximum length 1024 works and stays a valid map path (<= 4096).
    const max = [_]u8{0xff} ** 1024;
    const p = try codec.encodePath(&buf, &max);
    try testing.expectEqual(@as(usize, 3 * 1024 - 1), p.len);
    var out: [1024]u8 = undefined;
    try testing.expectEqualSlices(u8, &max, try codec.decodePath(&out, p));
    // Output buffer too small is an error, nothing written past it.
    var small: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, codec.encodePath(&small, "ab"));
}

test "kv codec: every encoded path is a valid map path" {
    var buf: [4096]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0xC0DEC);
    const r = prng.random();
    var i: usize = 0;
    while (i < 200) : (i += 1) {
        var key: [64]u8 = undefined;
        const n = r.intRangeAtMost(usize, 1, 64);
        r.bytes(key[0..n]);
        const p = try codec.encodePath(&buf, key[0..n]);
        try testing.expect(p.len >= 1 and p.len <= 4096);
        try testing.expect(std.mem.indexOfScalar(u8, p, 0) == null);
        var it = std.mem.splitScalar(u8, p, '/');
        while (it.next()) |seg| {
            try testing.expectEqual(@as(usize, 2), seg.len);
            for (seg) |c| try testing.expect((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'));
        }
    }
}

test "kv codec: path decode errors return their error and never read past the buffer" {
    var out: [16]u8 = undefined;
    try testing.expectError(error.BadLength, codec.decodePath(&out, ""));
    try testing.expectError(error.BadLength, codec.decodePath(&out, "a"));
    try testing.expectError(error.BadLength, codec.decodePath(&out, "abc"));
    try testing.expectError(error.BadLength, codec.decodePath(&out, "ab/"));
    try testing.expectError(error.BadLength, codec.decodePath(&out, "ab/c"));
    try testing.expectError(error.BadLength, codec.decodePath(&out, "ab/cd/"));
    try testing.expectError(error.BadSeparator, codec.decodePath(&out, "ab-cd"));
    try testing.expectError(error.BadSeparator, codec.decodePath(&out, "abxcdx"[0..5]));
    try testing.expectError(error.BadHex, codec.decodePath(&out, "AB"));
    try testing.expectError(error.BadHex, codec.decodePath(&out, "ab/cg"));
    try testing.expectError(error.BadHex, codec.decodePath(&out, "zz"));
    // Longer than a key can be.
    var big: [3 * 1025 - 1]u8 = undefined;
    for (&big, 0..) |*c, i| c.* = if (i % 3 == 2) '/' else 'a';
    var out2: [2048]u8 = undefined;
    try testing.expectError(error.InvalidKey, codec.decodePath(&out2, &big));
    // Output buffer too small.
    var tiny: [1]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, codec.decodePath(&tiny, "ab/cd"));
    // Every prefix of a valid path either decodes or errors cleanly (no overread, no panic).
    const full = "00/ff/7a/0b";
    var n: usize = 0;
    while (n <= full.len) : (n += 1) {
        const prefix = try testing.allocator.dupe(u8, full[0..n]); // exact-size heap copy: an overread trips the allocator/ASan-style checks
        defer testing.allocator.free(prefix);
        if (codec.decodePath(&out, prefix)) |k| {
            try testing.expect(k.len >= 1);
        } else |_| {}
    }
}

test "kv codec: envelope decode errors return their error and never read past the buffer" {
    var i: usize = 0;
    while (i < 9) : (i += 1) {
        const b = try testing.allocator.alloc(u8, i);
        defer testing.allocator.free(b);
        @memset(b, 1);
        try testing.expectError(error.Truncated, codec.decodeEnvelope(b));
    }
    var bad: [9]u8 = .{0} ** 9;
    try testing.expectError(error.BadFormat, codec.decodeEnvelope(&bad));
    bad[0] = 2;
    try testing.expectError(error.BadFormat, codec.decodeEnvelope(&bad));
    bad[0] = 0xff;
    try testing.expectError(error.BadFormat, codec.decodeEnvelope(&bad));
    // Exactly 9 bytes with format 1 = empty payload.
    bad[0] = 1;
    try testing.expectEqual(@as(usize, 0), (try codec.decodeEnvelope(&bad)).payload.len);
    // Encode into a short buffer.
    var short: [10]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, codec.encodeEnvelope(&short, 1, "ab"));
}

test "kv codec: leaf decode errors return their error (kind 0 mode 0o100644 flag 0 only)" {
    var h: [34]u8 = undefined;
    h[0] = 0x1e;
    h[1] = 0x20;
    @memset(h[2..], 9);
    const good = try codec.buildLeaf(h, 1);
    _ = try codec.decodeLeaf(good);
    var l = good;
    l[0] = 1;
    try testing.expectError(error.BadLeaf, codec.decodeLeaf(l));
    l = good;
    l[0] = 2;
    try testing.expectError(error.BadLeaf, codec.decodeLeaf(l));
    l = good;
    l[35] ^= 1; // mode
    try testing.expectError(error.BadLeaf, codec.decodeLeaf(l));
    l = good;
    l[39] = 1; // flag
    try testing.expectError(error.BadLeaf, codec.decodeLeaf(l));
    l = good;
    l[1] = 0x00; // hash is not a multihash
    try testing.expectError(error.BadLeaf, codec.decodeLeaf(l));
    // buildLeaf refuses a non-multihash hash.
    var bh = h;
    bh[0] = 0x00;
    try testing.expectError(error.BadLeaf, codec.buildLeaf(bh, 1));
    // Value longer than the blob limit is refused.
    try testing.expectError(error.ValueTooLarge, codec.buildLeaf(h, codec.max_blob_bytes + 1));
    _ = try codec.buildLeaf(h, codec.max_blob_bytes);
    _ = try codec.buildLeaf(h, 0);
}

test "kv codec: keys that share a long prefix and edge bytes 0x00 and 0xff stay distinct" {
    var a: [600]u8 = .{0xff} ** 600;
    var b: [600]u8 = .{0xff} ** 600;
    a[599] = 0x00;
    b[599] = 0x01;
    var c: [599]u8 = .{0xff} ** 599; // proper prefix of both
    var pa: [2048]u8 = undefined;
    var pb: [2048]u8 = undefined;
    var pc: [2048]u8 = undefined;
    const sa = try codec.encodePath(&pa, &a);
    const sb = try codec.encodePath(&pb, &b);
    const sc = try codec.encodePath(&pc, &c);
    try testing.expect(!std.mem.eql(u8, sa, sb));
    try testing.expect(std.mem.startsWith(u8, sa, sc));
    try testing.expect(std.mem.order(u8, sc, sa) == .lt);
    try testing.expect(std.mem.order(u8, sa, sb) == .lt);
    var out: [1024]u8 = undefined;
    try testing.expectEqualSlices(u8, &a, try codec.decodePath(&out, sa));
    try testing.expectEqualSlices(u8, &b, try codec.decodePath(&out, sb));
    try testing.expectEqualSlices(u8, &c, try codec.decodePath(&out, sc));
}

test "kv codec: byte order of keys equals path order of the encoded paths over a generated table" {
    var prng = std.Random.DefaultPrng.init(0x4B56);
    const r = prng.random();
    const N = 400;
    var keys: [N][12]u8 = undefined;
    var lens: [N]usize = undefined;
    for (0..N) |i| {
        // Small alphabet incl. 0x00, 0x0f, 0x10, 0x2f ('/'), 0x30, 0xff so nibble/segment boundaries are hit.
        const alpha = [_]u8{ 0x00, 0x01, 0x0f, 0x10, 0x2f, 0x30, 0x7f, 0x80, 0xfe, 0xff };
        lens[i] = r.intRangeAtMost(usize, 1, 12);
        for (0..lens[i]) |j| keys[i][j] = alpha[r.uintLessThan(usize, alpha.len)];
    }
    var pa: [64]u8 = undefined;
    var pb: [64]u8 = undefined;
    for (0..N) |i| {
        for (0..N) |j| {
            const ka = keys[i][0..lens[i]];
            const kb = keys[j][0..lens[j]];
            const want = std.mem.order(u8, ka, kb);
            const got = std.mem.order(u8, try codec.encodePath(&pa, ka), try codec.encodePath(&pb, kb));
            try testing.expectEqual(want, got);
        }
    }
    // Exhaustive: all one-byte keys ascend.
    var prev: [2]u8 = undefined;
    for (0..256) |v| {
        const cur = try codec.encodePath(&pa, &.{@as(u8, @intCast(v))});
        if (v > 0) try testing.expect(std.mem.order(u8, &prev, cur) == .lt);
        @memcpy(prev[0..2], cur);
    }
}
