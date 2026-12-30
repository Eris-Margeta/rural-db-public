//! Immutable page codec/read qualification plus R-04b filesystem publication.
const std = @import("std");
const subject = @import("subject");
const f = @import("grove_format");
const ix = subject.Codec(f);
const t = std.testing;
const a = t.allocator;
const uuid = [_]u8{1} ** 16;
const identity = f.Format{ .store_id = uuid, .node = "local" };
const seed = 0x52303461;

fn rowFor(i: u64) ix.Location {
    var hash: f.Hash = .{ 0x12, 0x20 } ++ .{0x11} ** 32;
    std.mem.writeInt(u64, hash[2..10], i, .little);
    return .{ .seq = i * 2 + 1, .segment = @intCast(i / 8192 + 1), .offset = (i % 8192) * 96, .frame_len = 96, .receipt_hash = hash };
}
fn equalRow(expected: ix.Location, actual: ix.Location) !void {
    try t.expectEqualDeep(expected, actual);
}
fn digest(bytes: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &h, .{});
    return h;
}
fn rechecksum(bytes: []u8) void {
    @memcpy(bytes[bytes.len - 32 ..], &digest(bytes[0 .. bytes.len - 32]));
}
fn rejectRehashed(bytes: []u8) !void {
    rechecksum(bytes);
    try t.expectError(error.Corrupt, ix.decode(bytes, try f.indexPageDigest(bytes), identity));
}
fn expectHex(expected: []const u8, bytes: []const u8) !void {
    const chars = "0123456789abcdef";
    const actual = try a.alloc(u8, bytes.len * 2);
    defer a.free(actual);
    for (bytes, 0..) |b, i| {
        actual[2 * i] = chars[b >> 4];
        actual[2 * i + 1] = chars[b & 15];
    }
    try t.expectEqualStrings(expected, actual);
}
const Store = struct {
    pages: std.AutoHashMap(ix.Digest, []u8) = std.AutoHashMap(ix.Digest, []u8).init(a),
    reads: u64 = 0,
    fail: ?anyerror = null,
    fn deinit(s: *Store) void {
        var it = s.pages.valueIterator();
        while (it.next()) |bytes| a.free(bytes.*);
        s.pages.deinit();
    }
    fn add(s: *Store, bytes: []u8) !ix.Child {
        errdefer a.free(bytes);
        const hash = try f.indexPageDigest(bytes);
        const p = try ix.decode(bytes, hash, identity);
        const entry = try s.pages.getOrPut(hash);
        if (entry.found_existing) a.free(bytes) else entry.value_ptr.* = bytes;
        return .{ .first_seq = p.first(), .last_seq = p.last(), .digest = hash };
    }
    fn read(ctx: *anyopaque, hash: ix.Digest, out: []u8) !usize {
        const s: *Store = @ptrCast(@alignCast(ctx));
        s.reads += 1;
        if (s.fail) |err| return err;
        const bytes = s.pages.get(hash) orelse return error.NotFound;
        if (bytes.len > out.len) return bytes.len;
        @memcpy(out[0..bytes.len], bytes);
        return bytes.len;
    }
    fn reader(s: *Store) ix.Reader {
        return .{ .context = s, .read = read };
    }
    fn build(s: *Store, count: usize) !f.IndexRoot {
        if (count == 0) return .{};
        var refs: std.ArrayList(ix.Child) = .empty;
        defer refs.deinit(a);
        var rows: [f.index_fanout]ix.Location = undefined;
        var base: usize = 0;
        while (base < count) {
            const n = @min(rows.len, count - base);
            for (rows[0..n], base..) |*row, i| row.* = rowFor(i);
            try refs.append(a, try s.add(try ix.encodeLeaf(a, identity, rows[0..n])));
            base += n;
        }
        var height: u8 = 1;
        while (refs.items.len > 1) {
            height += 1;
            var next: std.ArrayList(ix.Child) = .empty;
            errdefer next.deinit(a);
            base = 0;
            while (base < refs.items.len) {
                const end = @min(refs.items.len, base + f.index_fanout);
                try next.append(a, try s.add(try ix.encodeInterior(a, identity, height, refs.items[base..end])));
                base = end;
            }
            refs.deinit(a);
            refs = next;
        }
        return .{ .digest = refs.items[0].digest, .boundary = try rowFor(count - 1).boundary(), .height = height };
    }
};

test "leaf and interior frozen golden bytes, domain digest and owned decode" {
    const row = ix.Location{ .seq = 1, .segment = 1, .offset = 0, .frame_len = 64, .receipt_hash = .{ 0x12, 0x20 } ++ .{0x11} ** 32 };
    const bytes = try ix.encodeLeaf(a, identity, &.{row});
    defer a.free(bytes);
    try expectHex("5247525630303032020006005c0000000101010101010101010101010101010101056c6f63616c010100010000000000000012201111111111111111111111111111111111111111111111111111111111111111010000004000000000000000000000000000000040000000adcf94b183c8cffd3cf6c3465318a3b013a4edc1f1de9530fb712dd9f02b5759", bytes);
    const hash = try f.indexPageDigest(bytes);
    try expectHex("ae75f97df499c03674e07c21459e1cf27ab2bff90297f3cd315e9cc54bcd80ad", &hash);
    const page = try ix.decode(bytes, hash, identity);
    try equalRow(row, page.leaves()[0]);
    try t.expectEqualStrings("local", page.node[0..page.node_len]);
    @memset(bytes, 0);
    try equalRow(row, page.leaves()[0]);
    const interior = try ix.encodeInterior(a, identity, 2, &.{.{ .first_seq = 1, .last_seq = 1, .digest = hash }});
    defer a.free(interior);
    try expectHex("5247525630303032020006004a0000000101010101010101010101010101010101056c6f63616c02010001000000000000000100000000000000ae75f97df499c03674e07c21459e1cf27ab2bff90297f3cd315e9cc54bcd80adf6839ef16327cfcad0f07e38d7e3867862463e0090a1fa2ffd732c5e95a68e4f", interior);
    const p = try ix.decode(interior, try f.indexPageDigest(interior), identity);
    try t.expectEqual(@as(u8, 2), p.level);
    try t.expectEqualDeep(ix.Child{ .first_seq = 1, .last_seq = 1, .digest = hash }, p.children()[0]);
}

test "every bit and every short prefix refuses with original address" {
    const leaf = try ix.encodeLeaf(a, identity, &.{ rowFor(0), rowFor(1) });
    defer a.free(leaf);
    const hash = try f.indexPageDigest(leaf);
    const interior = try ix.encodeInterior(a, identity, 2, &.{.{ .first_seq = 1, .last_seq = 3, .digest = hash }});
    defer a.free(interior);
    var mutations: usize = 0;
    var prefixes: usize = 0;
    for ([_][]u8{ leaf, interior }) |bytes| {
        const address = try f.indexPageDigest(bytes);
        for (0..bytes.len) |len| {
            try t.expectError(error.Corrupt, ix.decode(bytes[0..len], address, identity));
            prefixes += 1;
        }
        for (bytes) |*byte| {
            for (0..8) |bit| {
                byte.* ^= @as(u8, 1) << @intCast(bit);
                try t.expectError(error.Corrupt, ix.decode(bytes, address, identity));
                byte.* ^= @as(u8, 1) << @intCast(bit);
                mutations += 1;
            }
        }
    }
    std.debug.print("R-04a damage: {d} bit mutations, {d} short prefixes\n", .{ mutations, prefixes });
}

test "rechecksummed malformed leaf identity level count and row fields refuse" {
    const original = try ix.encodeLeaf(a, identity, &.{ rowFor(0), rowFor(1) });
    defer a.free(original);
    const changed = try a.dupe(u8, original);
    defer a.free(changed);
    // Envelope header=16, identity=23, page header=3, first row at 42.
    const edits = [_]struct { offset: usize, value: u8 }{
        .{ .offset = 16, .value = 2 }, // UUID
        .{ .offset = 32, .value = 2 }, // chain
        .{ .offset = 33, .value = 33 }, // node length
        .{ .offset = 34, .value = 'x' }, // node
        .{ .offset = 39, .value = 0 }, // zero level
        .{ .offset = 39, .value = 17 }, // excessive level
        .{ .offset = 39, .value = 2 }, // row type/size mismatch
        .{ .offset = 40, .value = 0 }, // empty page
        .{ .offset = 40, .value = 129 }, // excessive fanout
        .{ .offset = 42, .value = 0 }, // seq=0
        .{ .offset = 50, .value = 0x1e }, // wrong receipt hash namespace
        .{ .offset = 84, .value = 0 }, // segment=0
        .{ .offset = 88, .value = 97 }, // end != offset+frame length
        .{ .offset = 104, .value = 63 }, // short frame
        .{ .offset = 108, .value = 1 }, // duplicate/unsorted second seq
    };
    for (edits) |edit| {
        @memcpy(changed, original);
        changed[edit.offset] = edit.value;
        try rejectRehashed(changed);
    }
    @memcpy(changed, original);
    @memset(changed[96..104], 0xff); // offset overflow
    try rejectRehashed(changed);
    @memcpy(changed, original);
    std.mem.writeInt(u64, changed[42..50], f.max_json_integer + 1, .little);
    try rejectRehashed(changed);
    @memcpy(changed, original);
    @memcpy(changed[50..84], &f.genesis);
    try rejectRehashed(changed);
    @memcpy(changed, original);
    std.mem.writeInt(u32, changed[84..88], 1000000, .little);
    try rejectRehashed(changed);
    // Correctly checksummed trailing bytes still refuse exact page structure.
    const payload = try f.decodeEnvelope(original, .index_page);
    const extra = try a.alloc(u8, payload.len + 1);
    defer a.free(extra);
    @memcpy(extra[0..payload.len], payload);
    extra[payload.len] = 0;
    const trailing = try f.encodeEnvelope(a, .index_page, extra);
    defer a.free(trailing);
    try t.expectError(error.Corrupt, ix.decode(trailing, try f.indexPageDigest(trailing), identity));
}

test "interior ranges reject zero reversed overlapping unsorted and empty digest" {
    const original = try ix.encodeInterior(a, identity, 2, &.{
        .{ .first_seq = 1, .last_seq = 3, .digest = .{1} ** 32 },
        .{ .first_seq = 5, .last_seq = 7, .digest = .{2} ** 32 },
    });
    defer a.free(original);
    const changed = try a.dupe(u8, original);
    defer a.free(changed);
    const edits = [_]struct { offset: usize, value: u8 }{
        .{ .offset = 42, .value = 0 },
        .{ .offset = 42, .value = 4 },
        .{ .offset = 90, .value = 3 },
        .{ .offset = 90, .value = 1 },
    };
    for (edits) |edit| {
        @memcpy(changed, original);
        changed[edit.offset] = edit.value;
        try rejectRehashed(changed);
    }
    @memcpy(changed, original);
    @memset(changed[58..90], 0);
    try rejectRehashed(changed);
    @memcpy(changed, original);
    std.mem.writeInt(u64, changed[50..58], f.max_json_integer + 1, .little);
    try rejectRehashed(changed);
}

test "encoder rejects invalid identity fanout level duplicate locations and arithmetic" {
    try t.expectError(error.Corrupt, ix.encodeLeaf(a, identity, &.{}));
    const rows = [_]ix.Location{rowFor(0)} ** 129;
    try t.expectError(error.Corrupt, ix.encodeLeaf(a, identity, &rows));
    try t.expectError(error.Corrupt, ix.encodeLeaf(a, identity, &.{ rowFor(1), rowFor(1) }));
    try t.expectError(error.Corrupt, ix.encodeLeaf(a, identity, &.{ rowFor(1), rowFor(0) }));
    var row = rowFor(0);
    row.offset = std.math.maxInt(u64);
    try t.expectError(error.Corrupt, ix.encodeLeaf(a, identity, &.{row}));
    row = rowFor(0);
    row.frame_len = 63;
    try t.expectError(error.Corrupt, ix.encodeLeaf(a, identity, &.{row}));
    for ([_]f.Format{ .{ .store_id = .{0} ** 16, .node = "local" }, .{ .store_id = uuid, .node = "" }, .{ .store_id = uuid, .node = "../bad" }, .{ .store_id = uuid, .node = "x" ** 33 } }) |bad| {
        try t.expectError(error.Corrupt, ix.encodeLeaf(a, bad, &.{rowFor(0)}));
    }
    const child = ix.Child{ .first_seq = 1, .last_seq = 2, .digest = .{1} ** 32 };
    for ([_]u8{ 0, 1, 17 }) |level| try t.expectError(error.Corrupt, ix.encodeInterior(a, identity, level, &.{child}));
    try t.expectError(error.Corrupt, ix.encodeInterior(a, identity, 2, &.{ child, child }));
    try t.expectError(error.Corrupt, ix.encodeInterior(a, identity, 2, &.{.{ .first_seq = 2, .last_seq = 1, .digest = .{1} ** 32 }}));
    try t.expectError(error.Corrupt, ix.encodeInterior(a, identity, 2, &.{.{ .first_seq = 1, .last_seq = 1, .digest = .{0} ** 32 }}));
}

test "empty index and invalid metadata do not read pages" {
    var store = Store{};
    defer store.deinit();
    var index = try ix.Index.init(a, store.reader(), identity, .{}, 0);
    defer index.deinit();
    try t.expectError(error.NotFound, index.lookup(0));
    try t.expectError(error.NotFound, index.lookup(1));
    var out: [1]ix.Location = undefined;
    try t.expectEqual(@as(usize, 0), try index.range(0, 99, &out));
    try t.expectEqual(@as(u64, 0), store.reads);
    try t.expectError(error.InvalidCacheBudget, ix.Index.init(a, store.reader(), identity, .{}, f.index_cache_bytes + 1));
    try t.expectError(error.Corrupt, ix.Index.init(a, store.reader(), identity, .{ .height = 1 }, 0));
    try t.expectError(error.Corrupt, ix.Index.init(a, store.reader(), identity, .{ .digest = .{1} ** 32 }, 0));
}

test "page boundaries gaps and range truncation match an independent flat oracle" {
    var store = Store{};
    defer store.deinit();
    const root = try store.build(17001); // crosses leaf and interior fanout
    var index = try ix.Index.init(a, store.reader(), identity, root, f.index_page_bytes * 2);
    defer index.deinit();
    const oracle = try a.alloc(ix.Location, 17001);
    defer a.free(oracle);
    for (oracle, 0..) |*row, i| row.* = rowFor(i);
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    for (0..1024) |_| {
        const n = random.uintLessThan(usize, oracle.len);
        try equalRow(oracle[n], try index.lookup(oracle[n].seq));
        try t.expectError(error.NotFound, index.lookup(oracle[n].seq + 1));
        var out: [257]ix.Location = undefined;
        const start = random.uintLessThan(u64, root.boundary.seq + 100);
        const end = start + random.uintLessThan(u64, 600);
        const got = try index.range(start, end, &out);
        var expected: usize = 0;
        for (oracle) |row| {
            if (row.seq < start or row.seq > end) continue;
            if (expected == out.len) break;
            try equalRow(row, out[expected]);
            expected += 1;
        }
        try t.expectEqual(expected, got);
        try t.expect(index.cacheBytes() <= f.index_page_bytes * 2);
    }
    for ([_]usize{ 0, 127, 128, 16383, 16384, 17000 }) |n| try equalRow(oracle[n], try index.lookup(oracle[n].seq));
    var empty: [0]ix.Location = .{};
    try t.expectEqual(@as(usize, 0), try index.range(1, root.boundary.seq, &empty));
    var out: [1]ix.Location = undefined;
    try t.expectEqual(@as(usize, 0), try index.range(9, 1, &out));
    std.debug.print("R-04a seeded oracle: seed=0x{x}, 17001 rows, 1030 hits, 1024 gaps, 1024 ranges\n", .{seed});
}

test "million entries cold lookup reads at most height plus one, cache remains bounded" {
    var store = Store{};
    defer store.deinit();
    const root = try store.build(1_000_000);
    try t.expectEqual(@as(u8, 3), root.height);
    try t.expectEqual(@as(usize, 7876), store.pages.count());
    var cold = try ix.Index.init(a, store.reader(), identity, root, 0);
    defer cold.deinit();
    var cached = try ix.Index.init(a, store.reader(), identity, root, f.index_cache_bytes);
    defer cached.deinit();
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var max_reads: u64 = 0;
    for (0..2048) |i| {
        const n = if (i < 6) ([_]usize{ 0, 127, 128, 16383, 16384, 999999 })[i] else random.uintLessThan(usize, 1_000_000);
        const before = cold.counters.index_page_reads;
        try equalRow(rowFor(n), try cold.lookup(n * 2 + 1));
        const reads = cold.counters.index_page_reads - before;
        max_reads = @max(max_reads, reads);
        try t.expect(reads <= @as(u64, root.height) + 1);
        try equalRow(rowFor(n), try cached.lookup(n * 2 + 1));
        try t.expect(cached.cacheBytes() <= f.index_cache_bytes);
        try t.expect(cached.counters.peak_cache_bytes <= f.index_cache_bytes);
    }
    const before = cached.counters.index_page_reads;
    _ = try cached.lookup(1);
    const warmed = cached.counters.index_page_reads;
    _ = try cached.lookup(1);
    try t.expectEqual(warmed, cached.counters.index_page_reads);
    try t.expect(warmed - before <= root.height);
    try t.expectEqual(@as(u64, 6144), cold.counters.index_page_reads);
    try t.expectEqual(@as(usize, 0), cold.cacheBytes());
    std.debug.print("R-04a million: seed=0x{x}, entries=1000000, pages={d}, height={d}, cold_lookups=2048, cold_reads={d}, max_reads={d}, cache_bytes={d}, peak_cache_bytes={d}\n", .{ seed, store.pages.count(), root.height, cold.counters.index_page_reads, max_reads, cached.cacheBytes(), cached.counters.peak_cache_bytes });
}

test "large offsets maximum sequence and maximum height roundtrip" {
    var store = Store{};
    defer store.deinit();
    var row = rowFor(0);
    row.seq = f.max_json_integer;
    row.offset = std.math.maxInt(u64) - 96;
    var child = try store.add(try ix.encodeLeaf(a, identity, &.{row}));
    var level: u8 = 2;
    while (level <= 16) : (level += 1) child = try store.add(try ix.encodeInterior(a, identity, level, &.{child}));
    const root = f.IndexRoot{ .digest = child.digest, .boundary = try row.boundary(), .height = 16 };
    var index = try ix.Index.init(a, store.reader(), identity, root, 0);
    defer index.deinit();
    try equalRow(row, try index.lookup(row.seq));
    try t.expectEqual(@as(u64, 16), index.counters.index_page_reads);
    var out: [1]ix.Location = undefined;
    try t.expectEqual(@as(usize, 1), try index.range(row.seq, row.seq, &out));
    try equalRow(row, out[0]);
}

test "missing corrupt oversized and misbound pages fail closed without fallback" {
    var store = Store{};
    defer store.deinit();
    var root = try store.build(129);
    const original = root;
    var wrong_store = identity;
    wrong_store.store_id = .{2} ** 16;
    for ([_]f.Format{ wrong_store, .{ .store_id = uuid, .node = "peer" } }) |id| {
        var index = try ix.Index.init(a, store.reader(), id, root, 0);
        defer index.deinit();
        try t.expectError(error.Corrupt, index.lookup(1));
    }
    const p = try ix.decode(store.pages.get(root.digest).?, root.digest, identity);
    const child = p.children()[0];
    const missing = store.pages.fetchRemove(child.digest).?;
    defer a.free(missing.value);
    var index = try ix.Index.init(a, store.reader(), identity, root, 0);
    defer index.deinit();
    try t.expectError(error.Corrupt, index.lookup(1));
    var out: [1]ix.Location = undefined;
    try t.expectError(error.Corrupt, index.range(1, 1, &out));
    // Retained root still reads the other path, no full scan/fallback.
    try equalRow(rowFor(128), try index.lookup(257));
    root.digest[0] ^= 1;
    var missing_root = try ix.Index.init(a, store.reader(), identity, root, 0);
    defer missing_root.deinit();
    try t.expectError(error.Corrupt, missing_root.lookup(1));
    const root_bytes = store.pages.get(original.digest).?;
    root_bytes[0] ^= 1;
    try t.expectError(error.Corrupt, index.lookup(257));
    root_bytes[0] ^= 1;
    store.fail = error.InputOutput;
    try t.expectError(error.InputOutput, index.lookup(257));
    store.fail = null;
    const oversized = try a.alloc(u8, f.index_page_bytes + 1);
    const old = store.pages.getPtr(original.digest).?;
    const saved = old.*;
    old.* = oversized;
    defer {
        old.* = saved;
        a.free(oversized);
    }
    try t.expectError(error.Corrupt, index.lookup(257));
}

test "parent child level range and checkpoint boundary mismatches refuse" {
    var store = Store{};
    defer store.deinit();
    const leaf = try store.add(try ix.encodeLeaf(a, identity, &.{ rowFor(0), rowFor(1) }));
    const boundary = try rowFor(1).boundary();
    const refs = [_]ix.Child{
        .{ .first_seq = 2, .last_seq = 3, .digest = leaf.digest },
        .{ .first_seq = 1, .last_seq = 4, .digest = leaf.digest },
        leaf,
    };
    for (refs, 0..) |ref, i| {
        const parent = try store.add(try ix.encodeInterior(a, identity, if (i == 2) 3 else 2, &.{ref}));
        var end = boundary;
        end.seq = ref.last_seq;
        const root = f.IndexRoot{ .digest = parent.digest, .boundary = end, .height = if (i == 2) 3 else 2 };
        var index = try ix.Index.init(a, store.reader(), identity, root, 0);
        defer index.deinit();
        try t.expectError(error.Corrupt, index.lookup(3));
    }
    const root = f.IndexRoot{ .digest = leaf.digest, .boundary = boundary, .height = 1 };
    var bad_roots = [_]f.IndexRoot{ root, root, root, root, root };
    bad_roots[0].height = 2;
    bad_roots[1].boundary.seq = 4;
    bad_roots[2].boundary.hash[3] ^= 1;
    bad_roots[3].boundary.end += 1;
    bad_roots[4].boundary.segment += 1;
    for (bad_roots) |bad| {
        var index = try ix.Index.init(a, store.reader(), identity, bad, 0);
        defer index.deinit();
        try t.expectError(error.Corrupt, index.lookup(3));
    }
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    const bytes = try ix.encodeLeaf(allocator, identity, &.{rowFor(0)});
    defer allocator.free(bytes);
    const interior = try ix.encodeInterior(allocator, identity, 2, &.{.{ .first_seq = 1, .last_seq = 1, .digest = try f.indexPageDigest(bytes) }});
    defer allocator.free(interior);
    var store = Store{};
    defer store.deinit();
    // Empty root allocates only the bounded cache, never historical offsets.
    var index = try ix.Index.init(allocator, store.reader(), identity, .{}, f.index_cache_bytes);
    defer index.deinit();
}
test "all allocation failures preserve ownership" {
    try t.checkAllAllocationFailures(a, allocationScenario, .{});
}

fn diskRows(count: usize, fixture_seed: u64) ![]ix.Location {
    const rows = try a.alloc(ix.Location, count);
    var rng = std.Random.DefaultPrng.init(fixture_seed);
    var offset: u64 = 0;
    var segment: u32 = 1;
    for (rows, 0..) |*row, i| {
        if (i != 0 and i % 4096 == 0) {
            segment += 1;
            offset = 0;
        }
        const len = rng.random().intRangeAtMost(u32, 64, 320);
        var hash: f.Hash = .{ 0x12, 0x20 } ++ .{0} ** 32;
        rng.random().bytes(hash[2..]);
        row.* = .{ .seq = i + 1, .segment = segment, .offset = offset, .frame_len = len, .receipt_hash = hash };
        offset += len;
    }
    return rows;
}
fn diskOracle(fs: *ix.Filesystem, root: f.IndexRoot, rows: []const ix.Location) !void {
    var index = try ix.Index.init(a, fs.reader(), identity, root, f.index_cache_bytes);
    defer index.deinit();
    var out: [257]ix.Location = undefined;
    var start: usize = 0;
    while (start < rows.len) {
        const n = try index.range(rows[start].seq, root.boundary.seq, &out);
        try t.expect(n != 0);
        for (out[0..n], rows[start..][0..n]) |actual, expected| try equalRow(expected, actual);
        start += n;
        try t.expect(index.cacheBytes() <= f.index_cache_bytes);
    }
    try t.expectEqual(rows.len, start);
    std.debug.print("R-04b disk oracle: rows={d}, height={d}, cache={d}\n", .{ rows.len, root.height, index.cacheBytes() });
}
fn assertNoCommit(dir: std.Io.Dir) !void {
    try t.expectError(error.FileNotFound, dir.openFile(t.io, "COMMIT", .{}));
    try t.expectError(error.FileNotFound, dir.openFile(t.io, "log/local/COMMIT", .{}));
    try t.expectError(error.FileNotFound, dir.openFile(t.io, "log/local/COMMIT.A", .{}));
    try t.expectError(error.FileNotFound, dir.openFile(t.io, "log/local/COMMIT.B", .{}));
}

test "seeded 10k and million disk extensions reopen every appended row and preserve old roots" {
    for ([_]struct { count: usize, initial: usize, seed: u64 }{
        .{ .count = 10_000, .initial = 127, .seed = 0x523034620010000 },
        .{ .count = 1_000_000, .initial = 16384, .seed = 0x523034620100000 },
    }) |fixture| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const rows = try diskRows(fixture.count, fixture.seed);
        defer a.free(rows);
        var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
        const old = try ix.extend(a, &fs, identity, .{}, rows[0..fixture.initial]);
        fs.counters = .{};
        const next = try ix.extend(a, &fs, identity, old, rows[fixture.initial..]);
        const counters = fs.counters;
        // Fresh filesystem reader: no in-memory staged pages or old cache.
        var reopened = try ix.Filesystem.init(t.io, tmp.dir, identity);
        try diskOracle(&reopened, next, rows);
        try diskOracle(&reopened, old, rows[0..fixture.initial]);
        try t.expectEqual(@as(u64, old.height), counters.page_reads);
        try t.expect(counters.peak_scratch_bytes <= 2 * (@as(usize, old.height) + 1) * f.index_page_bytes);
        try assertNoCommit(tmp.dir);
        std.debug.print("R-04b fixture: seed=0x{x}, rows={d}, initial={d}, reads={d}, pages_written={d}, bytes_written={d}, scratch={d}, old_page_writes=0, COMMIT_writes=0\n", .{ fixture.seed, fixture.count, fixture.initial, counters.page_reads, counters.pages_written, counters.bytes_written, counters.peak_scratch_bytes });
    }
}

test "one row append split bounds and empty extension writes no pages" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try diskRows(17001, 0x5230346201);
    defer a.free(rows);
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    var root = f.IndexRoot{};
    const stops = [_]usize{ 0, 1, 127, 128, 129, 16383, 16384, 16385, 17000 };
    var have: usize = 0;
    var max_reads: u64 = 0;
    var max_pages: u64 = 0;
    var max_bytes: u64 = 0;
    for (stops) |count| {
        if (count > have) root = try ix.extend(a, &fs, identity, root, rows[have..count]);
        const old = root;
        fs.counters = .{};
        try t.expectEqualDeep(old, try ix.extend(a, &fs, identity, old, &.{}));
        try t.expectEqualDeep(ix.PublishCounters{}, fs.counters);
        root = try ix.extend(a, &fs, identity, old, rows[count .. count + 1]);
        const c = fs.counters;
        try t.expect(c.page_reads <= @as(u64, old.height) + 1);
        try t.expect(c.pages_written <= 2 * @as(u64, old.height) + 1);
        try t.expect(c.bytes_written <= (2 * @as(u64, old.height) + 1) * f.index_page_bytes);
        try t.expect(c.peak_scratch_bytes <= 2 * (@as(usize, old.height) + 1) * f.index_page_bytes);
        max_reads = @max(max_reads, c.page_reads);
        max_pages = @max(max_pages, c.pages_written);
        max_bytes = @max(max_bytes, c.bytes_written);
        var index = try ix.Index.init(a, fs.reader(), identity, old, 0);
        defer index.deinit();
        if (count != 0) try equalRow(rows[count - 1], try index.lookup(count));
        have = count + 1;
        std.debug.print("R-04b single: old_rows={d}, old_height={d}, new_height={d}, reads={d}, writes={d}, bytes={d}, scratch={d}\n", .{ count, old.height, root.height, c.page_reads, c.pages_written, c.bytes_written, c.peak_scratch_bytes });
    }
    try assertNoCommit(tmp.dir);
    std.debug.print("R-04b single maxima: reads={d}, pages={d}, bytes={d}; empty=0 reads/allocations/writes\n", .{ max_reads, max_pages, max_bytes });
}

const CutSchedule = struct {
    target: ?usize = null,
    calls: usize = 0,
    seen: [6][2]usize = .{.{ 0, 0 }} ** 6,
    fn visit(ctx: *anyopaque, cut: ix.Cut, after: bool) !void {
        const self: *CutSchedule = @ptrCast(@alignCast(ctx));
        self.seen[@intFromEnum(cut)][@intFromBool(after)] += 1;
        const n = self.calls;
        self.calls += 1;
        if (self.target == n) return error.InjectedFailure;
    }
    fn hook(self: *CutSchedule) ix.Faults {
        return .{ .context = self, .visit = visit };
    }
};

test "every filesystem cut returns no candidate retains old root and permits retry" {
    const rows = try diskRows(16385, 0x52303462c07);
    defer a.free(rows);
    // Empty-store directory creation and a full height-2 root split.
    for ([_]usize{ 0, 16384 }) |prior_count| {
        var baseline = t.tmpDir(.{});
        defer baseline.cleanup();
        var fs = try ix.Filesystem.init(t.io, baseline.dir, identity);
        const old = try ix.extend(a, &fs, identity, .{}, rows[0..prior_count]);
        var schedule = CutSchedule{};
        fs.faults = schedule.hook();
        _ = try ix.extend(a, &fs, identity, old, rows[prior_count .. prior_count + 1]);
        const total = schedule.calls;
        for (schedule.seen) |pair| {
            try t.expect(pair[0] > 0);
            try t.expectEqual(pair[0], pair[1]);
        }
        for (0..total) |cut| {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            var publisher = try ix.Filesystem.init(t.io, tmp.dir, identity);
            const prior = try ix.extend(a, &publisher, identity, .{}, rows[0..prior_count]);
            var failure = CutSchedule{ .target = cut };
            publisher.faults = failure.hook();
            try t.expectError(error.InjectedFailure, ix.extend(a, &publisher, identity, prior, rows[prior_count .. prior_count + 1]));
            publisher.faults = null;
            var reader = try ix.Index.init(a, publisher.reader(), identity, prior, 0);
            defer reader.deinit();
            for ([_]usize{ 0, 127, 128, 16383 }) |n| {
                if (n < prior_count) try equalRow(rows[n], try reader.lookup(n + 1));
            }
            const recovered = try ix.extend(a, &publisher, identity, prior, rows[prior_count .. prior_count + 1]);
            var next = try ix.Index.init(a, publisher.reader(), identity, recovered, 0);
            defer next.deinit();
            try equalRow(rows[prior_count], try next.lookup(prior_count + 1));
            try assertNoCommit(tmp.dir);
        }
        std.debug.print("R-04b filesystem cuts: old_rows={d}, {d}/{d} injected before/after boundaries; six kinds; old root holds, retry succeeds, zero candidate returns at each failure\n", .{ prior_count, total, total });
    }
}

test "empty store streams a million rows within the height-zero scratch bound" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try diskRows(1_000_000, 0x52303462e000);
    defer a.free(rows);
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    const root = try ix.extend(a, &fs, identity, .{}, rows);
    try t.expectEqual(@as(u8, 3), root.height);
    try t.expectEqual(@as(u64, 0), fs.counters.page_reads);
    try t.expect(fs.counters.peak_scratch_bytes <= 32768);
    try diskOracle(&fs, root, rows);
    std.debug.print("R-04b empty million: reads={d}, writes={d}, bytes={d}, scratch={d}\n", .{ fs.counters.page_reads, fs.counters.pages_written, fs.counters.bytes_written, fs.counters.peak_scratch_bytes });
}

fn extendAllocation(allocator: std.mem.Allocator, fs: *ix.Filesystem, old: f.IndexRoot, rows: []const ix.Location) !void {
    _ = try ix.extend(allocator, fs, identity, old, rows);
}
test "extension allocation cuts and malformed batches preserve prior publication" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try diskRows(130, 0x52303462a110c);
    defer a.free(rows);
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    const old = try ix.extend(a, &fs, identity, .{}, rows[0..128]);
    try t.checkAllAllocationFailures(a, extendAllocation, .{ &fs, old, rows[128..] });
    var invalid = rows[128];
    invalid.seq += 1;
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, &.{invalid}));
    invalid = rows[128];
    invalid.offset = 0;
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, &.{invalid}));
    invalid = rows[128];
    invalid.receipt_hash = f.genesis;
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, &.{invalid}));
    var index = try ix.Index.init(a, fs.reader(), identity, old, 0);
    defer index.deinit();
    try equalRow(rows[127], try index.lookup(128));
    std.debug.print("R-04b allocation cuts: 1/1 bounded scratch allocation; invalid batches=3\n", .{});
}

test "filesystem existing digests verify refuse damage and never overwrite; missing old path refuses" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try diskRows(130, 0x52303462bad);
    defer a.free(rows);
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    const old = try ix.extend(a, &fs, identity, .{}, rows[0..128]);
    const candidate = try ix.extend(a, &fs, identity, old, rows[128..]);
    fs.counters = .{};
    try t.expectEqualDeep(candidate, try ix.extend(a, &fs, identity, old, rows[128..]));
    try t.expectEqual(@as(u64, 0), fs.counters.pages_written);
    try t.expect(fs.counters.existing_verified != 0);
    var path_buffer: [112]u8 = undefined;
    const path = try fs.pagePath(candidate.digest, &path_buffer);
    const damaged = try tmp.dir.createFile(t.io, path, .{});
    try damaged.writePositionalAll(t.io, "damaged digest collision", 0);
    damaged.close(t.io);
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[128..]));
    const retained = try tmp.dir.openFile(t.io, path, .{});
    defer retained.close(t.io);
    try t.expectEqual(@as(u64, 24), (try retained.stat(t.io)).size);
    const old_path = try fs.pagePath(old.digest, &path_buffer);
    const old_file = try tmp.dir.openFile(t.io, old_path, .{ .mode = .read_write });
    try old_file.writePositionalAll(t.io, "X", 0);
    old_file.close(t.io);
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[128..]));
    try tmp.dir.deleteFile(t.io, old_path);
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[128..]));
    try assertNoCommit(tmp.dir);
}

test "old right-spine children and checkpoint boundary refuse without fallback" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try diskRows(130, 0x52303462c11d);
    defer a.free(rows);
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    const old = try ix.extend(a, &fs, identity, .{}, rows[0..129]);
    var buffer: [f.index_page_bytes]u8 = undefined;
    const reader = fs.reader();
    const n = try reader.read(reader.context, old.digest, &buffer);
    const root_page = try ix.decode(buffer[0..n], old.digest, identity);
    const child = root_page.children()[root_page.count - 1];
    var path_buffer: [112]u8 = undefined;
    const path = try fs.pagePath(child.digest, &path_buffer);
    const leaf = try tmp.dir.openFile(t.io, path, .{ .mode = .read_write });
    const len = try leaf.readPositionalAll(t.io, &buffer, 0);
    try leaf.writePositionalAll(t.io, "X", 0);
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[129..]));
    try leaf.writePositionalAll(t.io, buffer[0..len], 0);
    leaf.close(t.io);
    var bad = old;
    bad.boundary.hash[2] ^= 1;
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, bad, rows[129..]));
    try tmp.dir.deleteFile(t.io, path);
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[129..]));
    try assertNoCommit(tmp.dir);
}

test "filesystem rejects symlink parents symlink pages and nonregular digest entries" {
    const rows = try diskRows(2, 0x5230346251);
    defer a.free(rows);
    for ([_][]const u8{ "log", "log/local", "log/local/index" }) |path| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.createDirPath(t.io, "elsewhere");
        const parent = std.fs.path.dirname(path) orelse ".";
        try tmp.dir.createDirPath(t.io, parent);
        const dir = try tmp.dir.openDir(t.io, parent, .{});
        defer dir.close(t.io);
        try dir.symLink(t.io, ".", std.fs.path.basename(path), .{ .is_directory = true });
        var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
        try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, .{}, rows[0..1]));
    }
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    const old = try ix.extend(a, &fs, identity, .{}, rows[0..1]);
    var path_buffer: [112]u8 = undefined;
    const path = try fs.pagePath(old.digest, &path_buffer);
    try tmp.dir.rename(path, tmp.dir, "saved-page", t.io);
    try tmp.dir.symLink(t.io, "../../../saved-page", path, .{});
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[1..]));
    try tmp.dir.deleteFile(t.io, path);
    try tmp.dir.createDirPath(t.io, path);
    try t.expectError(error.Corrupt, ix.extend(a, &fs, identity, old, rows[1..]));
}

test "every existing-candidate verification sync cut retains prior root" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try diskRows(130, 0x52303462ded0);
    defer a.free(rows);
    var fs = try ix.Filesystem.init(t.io, tmp.dir, identity);
    const old = try ix.extend(a, &fs, identity, .{}, rows[0..128]);
    const candidate = try ix.extend(a, &fs, identity, old, rows[128..]);
    var baseline = CutSchedule{};
    fs.faults = baseline.hook();
    fs.counters = .{};
    try t.expectEqualDeep(candidate, try ix.extend(a, &fs, identity, old, rows[128..]));
    try t.expectEqual(@as(u64, 0), fs.counters.pages_written);
    try t.expectEqual(@as(u64, 2), fs.counters.existing_verified);
    for (0..baseline.calls) |cut| {
        var failure = CutSchedule{ .target = cut };
        fs.faults = failure.hook();
        try t.expectError(error.InjectedFailure, ix.extend(a, &fs, identity, old, rows[128..]));
        fs.faults = null;
        var index = try ix.Index.init(a, fs.reader(), identity, old, 0);
        defer index.deinit();
        try equalRow(rows[127], try index.lookup(128));
        try t.expectEqualDeep(candidate, try ix.extend(a, &fs, identity, old, rows[128..]));
    }
    try assertNoCommit(tmp.dir);
    std.debug.print("R-04b existing-candidate cuts: {d}/{d}; verified_files=2, page_writes=0\n", .{ baseline.calls, baseline.calls });
}
