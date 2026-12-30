//! Canopy CV-02 tests: `rural.canopy.vector-truth/1` codec (truth_segment.zig), V-MERKLE part root
//! cross-check (src/query/vector_merkle.zig:142), format registry cross-check
//! (src/query/vector_formats.zig), refusals, and seeded decoder fuzzing (>= 10^5 inputs).
//! Frozen bytes below were produced by an independent Python encoder (struct + hashlib).
const std = @import("std");
const rural = @import("rural");
const ts = rural.canopy_vector_truth_segment;
const vm = rural.vector_merkle;
const vf = rural.vector_formats;
const Sha256 = std.crypto.hash.sha2.Sha256;
const own_source = @embedFile("truth_segment.zig");

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(2_000_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

const space = hexBytes("01" ++ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

const fx1_bytes = hexBytes(
    "1b727572616c2e63616e6f70792e766563746f722d74727574682f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "0300000001020000000000000001000000" ++
        "00000000000000000200000001402b93a5d93d3f9a3475b05695ea982541b998a1554d70a772c432bf9b6e676f" ++
        "000000000500000009000000" ++
        "01000000000000000200000000000000" ++
        "616c70686162657461" ++
        "00000000000000000000000000000000000000000000000000000000000000" ++
        "0000803f00000080000020c00000000000005040000080bf" ++
        "01135c00f593fa6b79490522e2d6c168c159be6f8c5bb66b54fe7b140c7e0e483d",
);

const fx2_bytes = hexBytes(
    "1b727572616c2e63616e6f70792e766563746f722d74727574682f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "0200000001030000000200000002000000" ++
        "0200000000000000010000000131a89de6e627921f020afeed22c088d1620f5cd37fd64392962b943e1af6133d" ++
        "0900000001000000020000000148bbab81cf6f41bdaa9afef8f2c4e1a272fada401e25498ce344fa42d5243e0d" ++
        "00000000050000000a0000000f000000" ++
        "070000000000000003000000000000000400000000000000" ++
        "050064656c2f310500000000000000050064656c2f320600000000000000" ++
        "646f632f62646f632f61646f632f63" ++
        "00000000" ++
        "003f000000bf0000c03f00000040000040c000008040" ++
        "01eeaa4744c6de565a2875c7332398769e544b88e842a9104fec1f3d21d76d8660",
);

fn restampDigest(buf: []u8) void {
    const body_len = buf.len - ts.digest_bytes;
    buf[body_len] = ts.alg_sha256;
    var h: [32]u8 = undefined;
    Sha256.hash(buf[0..body_len], &h, .{});
    @memcpy(buf[body_len + 1 ..], &h);
}

fn checkPartRootsAgainstVectorMerkle(alloc: std.mem.Allocator, seg: ts.Segment) !void {
    const scratch = try alloc.alloc(vm.Hash, seg.row_count);
    defer alloc.free(scratch);
    const entries = try alloc.alloc(vm.Entry, seg.row_count);
    defer alloc.free(entries);
    const vecs = try alloc.alloc(f32, @as(usize, seg.row_count) * seg.dims);
    defer alloc.free(vecs);

    for (0..seg.partCount()) |p| {
        const pe = seg.partAt(p);
        for (0..pe.row_count) |k| {
            const r = pe.first_row + k;
            const dst = vecs[k * seg.dims ..][0..seg.dims];
            _ = seg.readRowVector(r, dst);
            entries[k] = .{
                .id = seg.rowId(r),
                .revision = seg.rowRevision(r),
                .vector = dst,
            };
        }
        const expected = try vm.root(seg.space_id, entries[0..pe.row_count], scratch[0..pe.row_count]);
        try std.testing.expect(vm.eql(expected, pe.merkle_root));
    }
}

fn reencodeSegment(alloc: std.mem.Allocator, seg: ts.Segment) ![]u8 {
    const rows = try alloc.alloc(ts.Row, seg.row_count);
    defer alloc.free(rows);
    const vecs = try alloc.alloc(f32, @as(usize, seg.row_count) * seg.dims);
    defer alloc.free(vecs);
    const tombs = try alloc.alloc(ts.Tombstone, seg.tomb_count);
    defer alloc.free(tombs);

    for (0..seg.partCount()) |p| {
        const pe = seg.partAt(p);
        for (0..pe.row_count) |k| {
            const r = pe.first_row + k;
            const dst = vecs[r * seg.dims ..][0..seg.dims];
            _ = seg.readRowVector(r, dst);
            rows[r] = .{
                .partition = pe.partition,
                .id = seg.rowId(r),
                .revision = seg.rowRevision(r),
                .vector = dst,
            };
        }
    }
    var it = seg.tombstones();
    var ti: usize = 0;
    while (it.next()) |t| : (ti += 1) tombs[ti] = t;
    try std.testing.expectEqual(@as(usize, seg.tomb_count), ti);

    const input: ts.Input = .{
        .space_id = seg.space_id,
        .dims = seg.dims,
        .rows = rows,
        .tombstones = tombs,
    };
    const need = try ts.encodedLen(input);
    const out = try alloc.alloc(u8, need);
    errdefer alloc.free(out);
    const written = try ts.encode(input, out);
    try std.testing.expectEqual(need, written.len);
    return out;
}

test "frozen fixtures: exact bytes, -0 preserved, part lookup, Merkle roots, round trip" {
    const alloc = std.testing.allocator;
    // Fixture 1: single part, -0.0 and +0.0 distinct bit patterns
    const v1_a = [_]f32{ 1.0, @bitCast(@as(u32, 0x8000_0000)), -2.5 };
    const v1_b = [_]f32{ @bitCast(@as(u32, 0x0000_0000)), 3.25, -1.0 };
    const rows1 = [_]ts.Row{
        .{ .partition = 0, .id = "alpha", .revision = 1, .vector = &v1_a },
        .{ .partition = 0, .id = "beta", .revision = 2, .vector = &v1_b },
    };
    const in1: ts.Input = .{ .space_id = space, .dims = 3, .rows = &rows1 };
    var buf1: [512]u8 = undefined;
    try std.testing.expectEqual(fx1_bytes.len, try ts.encodedLen(in1));
    const enc1 = try ts.encode(in1, &buf1);
    try std.testing.expectEqualSlices(u8, &fx1_bytes, enc1);

    const dec1 = try ts.decode(enc1);
    try std.testing.expectEqual(@as(u32, 3), dec1.dims);
    try std.testing.expectEqual(@as(u32, 2), dec1.row_count);
    try std.testing.expectEqual(@as(u32, 0), dec1.tomb_count);
    try std.testing.expectEqual(@as(u32, 1), dec1.part_count);
    try std.testing.expectEqual(@as(usize, 0), dec1.vector_table_offset % 64);
    try std.testing.expectEqual(@as(u32, 0x8000_0000), dec1.rowCoordBits(0, 1)); // -0.0 kept
    try std.testing.expectEqual(@as(u32, 0x0000_0000), dec1.rowCoordBits(1, 0)); // +0.0 kept
    try std.testing.expect(dec1.findPart(0) != null);
    try std.testing.expect(dec1.findPart(1) == null);
    try checkPartRootsAgainstVectorMerkle(alloc, dec1);
    const re1 = try reencodeSegment(alloc, dec1);
    defer alloc.free(re1);
    try std.testing.expectEqualSlices(u8, &fx1_bytes, re1);

    // Fixture 2: 2 parts, 3 rows, 2 tombstones
    const v2_0 = [_]f32{ 0.5, -0.5 };
    const v2_1 = [_]f32{ 1.5, 2.0 };
    const v2_2 = [_]f32{ -3.0, 4.0 };
    const rows2 = [_]ts.Row{
        .{ .partition = 2, .id = "doc/b", .revision = 7, .vector = &v2_0 },
        .{ .partition = 9, .id = "doc/a", .revision = 3, .vector = &v2_1 },
        .{ .partition = 9, .id = "doc/c", .revision = 4, .vector = &v2_2 },
    };
    const tombs2 = [_]ts.Tombstone{
        .{ .id = "del/1", .revision = 5 },
        .{ .id = "del/2", .revision = 6 },
    };
    const in2: ts.Input = .{ .space_id = space, .dims = 2, .rows = &rows2, .tombstones = &tombs2 };
    var buf2: [512]u8 = undefined;
    try std.testing.expectEqual(fx2_bytes.len, try ts.encodedLen(in2));
    const enc2 = try ts.encode(in2, &buf2);
    try std.testing.expectEqualSlices(u8, &fx2_bytes, enc2);

    const dec2 = try ts.decode(enc2);
    try std.testing.expectEqual(@as(usize, 0), dec2.vector_table_offset % 64);
    const p2 = dec2.findPart(2) orelse return error.MissingPart;
    try std.testing.expectEqual(@as(u32, 0), p2.first_row);
    try std.testing.expectEqual(@as(u32, 1), p2.row_count);
    const p9 = dec2.findPart(9) orelse return error.MissingPart;
    try std.testing.expectEqual(@as(u32, 1), p9.first_row);
    try std.testing.expectEqual(@as(u32, 2), p9.row_count);
    try std.testing.expect(dec2.findPart(0) == null);
    try std.testing.expect(dec2.findPart(5) == null);
    try std.testing.expect(dec2.findPart(10) == null);
    var tit = dec2.tombstones();
    const t0 = tit.next() orelse return error.MissingTomb;
    try std.testing.expectEqualStrings("del/1", t0.id);
    try std.testing.expectEqual(@as(u64, 5), t0.revision);
    const t1 = tit.next() orelse return error.MissingTomb;
    try std.testing.expectEqualStrings("del/2", t1.id);
    try std.testing.expectEqual(@as(u64, 6), t1.revision);
    try std.testing.expect(tit.next() == null);
    try checkPartRootsAgainstVectorMerkle(alloc, dec2);
    const re2 = try reencodeSegment(alloc, dec2);
    defer alloc.free(re2);
    try std.testing.expectEqualSlices(u8, &fx2_bytes, re2);
}

test "seeded round trips: 1..1000 rows, 1..8 parts, tombstones, dims 1..1024, Merkle cross-check" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xCA709_0002);
    const rnd = prng.random();

    const Shape = struct { rows: usize, parts: usize, tombs: usize, dims: u32 };
    const shapes = [_]Shape{
        .{ .rows = 1, .parts = 1, .tombs = 0, .dims = 1 },
        .{ .rows = 7, .parts = 3, .tombs = 4, .dims = 5 },
        .{ .rows = 31, .parts = 5, .tombs = 12, .dims = 64 },
        .{ .rows = 128, .parts = 8, .tombs = 25, .dims = 128 },
        .{ .rows = 1000, .parts = 8, .tombs = 50, .dims = 16 },
        .{ .rows = 32, .parts = 4, .tombs = 8, .dims = 1024 },
        .{ .rows = 1000, .parts = 4, .tombs = 10, .dims = 1024 },
    };

    for (shapes, 0..) |sh, si| {
        const rows = try alloc.alloc(ts.Row, sh.rows);
        defer alloc.free(rows);
        const vecs = try alloc.alloc(f32, sh.rows * sh.dims);
        defer alloc.free(vecs);
        const id_store = try alloc.alloc([24]u8, sh.rows);
        defer alloc.free(id_store);
        const tombs = try alloc.alloc(ts.Tombstone, sh.tombs);
        defer alloc.free(tombs);
        const tomb_store = try alloc.alloc([24]u8, sh.tombs);
        defer alloc.free(tomb_store);

        // Build strictly ascending partitions
        var part_ids: [8]u32 = undefined;
        var cur_p: u32 = rnd.uintLessThan(u32, 5);
        for (0..sh.parts) |p| {
            cur_p += 1 + rnd.uintLessThan(u32, 100);
            part_ids[p] = cur_p;
        }

        // Distribute rows across parts (at least 1 per part)
        var r_idx: usize = 0;
        for (0..sh.parts) |p| {
            const rem_parts = sh.parts - p;
            const rem_rows = sh.rows - r_idx;
            const take = if (rem_parts == 1)
                rem_rows
            else
                1 + rnd.uintLessThan(usize, rem_rows - rem_parts + 1);
            for (0..take) |k| {
                // Zero-padded formatted id guarantees strict ascending order within part and global uniqueness
                const id_slice = try std.fmt.bufPrint(&id_store[r_idx], "p{d:0>2}/r{d:0>5}", .{ p, k });
                const vdst = vecs[r_idx * sh.dims ..][0..sh.dims];
                for (vdst, 0..) |*slot, d| {
                    if ((r_idx + d) % 97 == 0) {
                        slot.* = @bitCast(@as(u32, 0x8000_0000)); // -0.0
                    } else {
                        slot.* = (rnd.float(f32) - 0.5) * 100.0;
                    }
                }
                rows[r_idx] = .{
                    .partition = part_ids[p],
                    .id = id_slice,
                    .revision = 1 + rnd.uintLessThan(u64, 1_000_000),
                    .vector = vdst,
                };
                r_idx += 1;
            }
        }
        try std.testing.expectEqual(sh.rows, r_idx);

        for (0..sh.tombs) |t| {
            const tid = try std.fmt.bufPrint(&tomb_store[t], "tomb/{d:0>5}", .{t});
            tombs[t] = .{ .id = tid, .revision = 1 + rnd.uintLessThan(u64, 1_000_000) };
        }

        var sp = space;
        sp[1] = @intCast(si);
        const input: ts.Input = .{ .space_id = sp, .dims = sh.dims, .rows = rows, .tombstones = tombs };
        const need = try ts.encodedLen(input);
        const buf = try alloc.alloc(u8, need);
        defer alloc.free(buf);
        const encoded = try ts.encode(input, buf);
        try std.testing.expectEqual(need, encoded.len);

        const seg = try ts.decode(encoded);
        try std.testing.expectEqual(sh.dims, seg.dims);
        try std.testing.expectEqual(@as(u32, @intCast(sh.rows)), seg.row_count);
        try std.testing.expectEqual(@as(u32, @intCast(sh.tombs)), seg.tomb_count);
        try std.testing.expectEqual(@as(u32, @intCast(sh.parts)), seg.part_count);
        try std.testing.expectEqual(@as(usize, 0), seg.vector_table_offset % 64);

        // Verify findPart for every present partition and missing neighbours
        for (0..sh.parts) |p| {
            const pe = seg.findPart(part_ids[p]) orelse return error.MissingPart;
            try std.testing.expectEqual(part_ids[p], pe.partition);
            if (p == 0 and part_ids[0] > 0) try std.testing.expect(seg.findPart(part_ids[0] - 1) == null);
        }
        try std.testing.expect(seg.findPart(part_ids[sh.parts - 1] + 1) == null);

        // Verify every row's id, revision, and exact vector bit pattern
        for (rows, 0..) |r, i| {
            try std.testing.expectEqualStrings(r.id, seg.rowId(i));
            try std.testing.expectEqual(r.revision, seg.rowRevision(i));
            for (r.vector, 0..) |x, d| {
                try std.testing.expectEqual(@as(u32, @bitCast(x)), seg.rowCoordBits(i, d));
            }
        }

        // Verify every part's Merkle root matches src/query/vector_merkle.zig:142
        try checkPartRootsAgainstVectorMerkle(alloc, seg);
    }
}

test "refusal: unsorted rows (partition and id order)" {
    const v = [_]f32{ 1.0, 2.0 };
    var buf: [512]u8 = undefined;
    // Encode: unsorted ids in same part
    const bad_id_order = [_]ts.Row{
        .{ .partition = 1, .id = "b", .revision = 1, .vector = &v },
        .{ .partition = 1, .id = "a", .revision = 1, .vector = &v },
    };
    try std.testing.expectError(error.UnsortedRows, ts.encode(.{ .space_id = space, .dims = 2, .rows = &bad_id_order }, &buf));

    // Encode: descending partition
    const bad_part_order = [_]ts.Row{
        .{ .partition = 5, .id = "a", .revision = 1, .vector = &v },
        .{ .partition = 2, .id = "b", .revision = 1, .vector = &v },
    };
    try std.testing.expectError(error.UnsortedRows, ts.encode(.{ .space_id = space, .dims = 2, .rows = &bad_part_order }, &buf));

    // Decode: mutate fixture 1 so row 0 id ("alpha") becomes "zlpha" > "beta", restamp digest
    var mut = fx1_bytes;
    const dec = try ts.decode(&fx1_bytes);
    mut[dec.id_heap_offset] = 'z';
    restampDigest(&mut);
    try std.testing.expectError(error.UnsortedRows, ts.decode(&mut));
}

test "refusal: duplicate id (row/row same part, row/row cross part, row/tombstone, tomb/tomb)" {
    const v = [_]f32{ 1.0, 2.0 };
    var buf: [512]u8 = undefined;
    // Same part row/row
    const dup_same = [_]ts.Row{
        .{ .partition = 0, .id = "dup", .revision = 1, .vector = &v },
        .{ .partition = 0, .id = "dup", .revision = 2, .vector = &v },
    };
    try std.testing.expectError(error.DuplicateId, ts.encode(.{ .space_id = space, .dims = 2, .rows = &dup_same }, &buf));

    // Cross part row/row
    const dup_cross = [_]ts.Row{
        .{ .partition = 0, .id = "same", .revision = 1, .vector = &v },
        .{ .partition = 1, .id = "same", .revision = 2, .vector = &v },
    };
    try std.testing.expectError(error.DuplicateId, ts.encode(.{ .space_id = space, .dims = 2, .rows = &dup_cross }, &buf));

    // Row/tombstone
    const ok_rows = [_]ts.Row{
        .{ .partition = 0, .id = "hit", .revision = 1, .vector = &v },
    };
    const dup_tomb = [_]ts.Tombstone{
        .{ .id = "hit", .revision = 2 },
    };
    try std.testing.expectError(error.DuplicateId, ts.encode(.{ .space_id = space, .dims = 2, .rows = &ok_rows, .tombstones = &dup_tomb }, &buf));

    // Tomb/tomb
    const dup_tombs = [_]ts.Tombstone{
        .{ .id = "x", .revision = 1 },
        .{ .id = "x", .revision = 2 },
    };
    try std.testing.expectError(error.DuplicateId, ts.encode(.{ .space_id = space, .dims = 2, .rows = &ok_rows, .tombstones = &dup_tombs }, &buf));

    // Decode: row/row cross-part duplicate in fixture 2 ("doc/b" in part 2, change "doc/a" in part 9 to "doc/b")
    var mut_rr = fx2_bytes;
    const dec2 = try ts.decode(&fx2_bytes);
    mut_rr[dec2.id_heap_offset + 9] = 'b'; // "doc/a" -> "doc/b" (still < "doc/c" in part 9)
    restampDigest(&mut_rr);
    try std.testing.expectError(error.DuplicateId, ts.decode(&mut_rr));

    // Decode: row/tombstone duplicate in fixture 2 (change tombstone 1 from "del/2" to "doc/b", which keeps the order)
    var mut_rt = fx2_bytes;
    const tomb1_id_off = dec2.tombstones_offset + (2 + 5 + 8) + 2;
    @memcpy(mut_rt[tomb1_id_off..][0..5], "doc/b");
    restampDigest(&mut_rt);
    try std.testing.expectError(error.DuplicateId, ts.decode(&mut_rt));
}

test "refusal: NaN, +Inf, -Inf (encode and decode)" {
    var buf: [512]u8 = undefined;
    const nan_v = [_]f32{ 1.0, std.math.nan(f32) };
    const pinf_v = [_]f32{ 1.0, std.math.inf(f32) };
    const ninf_v = [_]f32{ -std.math.inf(f32), 1.0 };

    const cases = [_][]const f32{ &nan_v, &pinf_v, &ninf_v };
    for (cases) |vec| {
        const rows = [_]ts.Row{.{ .partition = 0, .id = "a", .revision = 1, .vector = vec }};
        try std.testing.expectError(error.NonFinite, ts.encode(.{ .space_id = space, .dims = 2, .rows = &rows }, &buf));
    }

    const dec1 = try ts.decode(&fx1_bytes);
    const bad_bits = [_]u32{ 0x7fc0_0000, 0x7f80_0000, 0xff80_0000 }; // NaN, +Inf, -Inf
    for (bad_bits) |bits| {
        var mut = fx1_bytes;
        std.mem.writeInt(u32, mut[dec1.vector_table_offset..][0..4], bits, .little);
        restampDigest(&mut);
        try std.testing.expectError(error.NonFinite, ts.decode(&mut));
    }
}

test "refusal: bad digest, non-zero padding, trailing byte, truncation" {
    // Bad digest (flipped bit in digest, and flipped bit in body)
    var bad_dig = fx1_bytes;
    bad_dig[bad_dig.len - 1] ^= 0x01;
    try std.testing.expectError(error.BadDigest, ts.decode(&bad_dig));

    var bad_body = fx1_bytes;
    bad_body[ts.header_bytes] ^= 0x01;
    try std.testing.expectError(error.BadDigest, ts.decode(&bad_body));

    // Wrong digest alg_id
    var bad_alg = fx1_bytes;
    bad_alg[bad_alg.len - ts.digest_bytes] = 2;
    try std.testing.expectError(error.WrongAlg, ts.decode(&bad_alg));

    // Non-zero padding (with valid restamped digest)
    const dec1 = try ts.decode(&fx1_bytes);
    var bad_pad = fx1_bytes;
    const pad_at = dec1.id_heap_offset + dec1.id_heap_len;
    try std.testing.expect(pad_at < dec1.vector_table_offset);
    bad_pad[pad_at] = 0x55;
    restampDigest(&bad_pad);
    try std.testing.expectError(error.NonZeroPadding, ts.decode(&bad_pad));

    // Trailing byte
    var trail: [fx1_bytes.len + 1]u8 = undefined;
    @memcpy(trail[0..fx1_bytes.len], &fx1_bytes);
    trail[fx1_bytes.len] = 0x00;
    try std.testing.expectError(error.TrailingByte, ts.decode(&trail));

    // Truncation at every byte length
    for (0..fx1_bytes.len) |n| {
        if (ts.decode(fx1_bytes[0..n])) |_| return error.TruncationAccepted else |_| {}
    }

    // Short output buffer on encode
    const v = [_]f32{ 1.0, 2.0 };
    const rows = [_]ts.Row{.{ .partition = 0, .id = "a", .revision = 1, .vector = &v }};
    const need = try ts.encodedLen(.{ .space_id = space, .dims = 2, .rows = &rows });
    var short_buf: [512]u8 = @splat(0xAA);
    try std.testing.expectError(error.Truncated, ts.encode(.{ .space_id = space, .dims = 2, .rows = &rows }, short_buf[0 .. need - 1]));
    try std.testing.expectEqual(@as(u8, 0xAA), short_buf[0]); // untouched on error
}

test "refusal: part directory not ascending or not covering rows, and bad merkle root" {
    const dec2 = try ts.decode(&fx2_bytes);

    // Part directory not ascending: make part 1 partition equal to part 0 partition (2)
    var eq_part = fx2_bytes;
    std.mem.writeInt(u32, eq_part[dec2.part_dir_offset + ts.part_entry_bytes ..][0..4], 2, .little);
    restampDigest(&eq_part);
    try std.testing.expectError(error.InvalidPartDirectory, ts.decode(&eq_part));

    // Part directory descending: part 0 partition = 10 > part 1 partition = 9
    var desc_part = fx2_bytes;
    std.mem.writeInt(u32, desc_part[dec2.part_dir_offset..][0..4], 10, .little);
    restampDigest(&desc_part);
    try std.testing.expectError(error.InvalidPartDirectory, ts.decode(&desc_part));

    // Part directory does not cover rows: part 1 row_count = 1 instead of 2 (leaves row 2 uncovered)
    var short_cov = fx2_bytes;
    std.mem.writeInt(u32, short_cov[dec2.part_dir_offset + ts.part_entry_bytes + 8 ..][0..4], 1, .little);
    restampDigest(&short_cov);
    try std.testing.expectError(error.InvalidPartDirectory, ts.decode(&short_cov));

    // Part directory first_row != 0
    var bad_first = fx2_bytes;
    std.mem.writeInt(u32, bad_first[dec2.part_dir_offset + 4 ..][0..4], 1, .little);
    restampDigest(&bad_first);
    try std.testing.expectError(error.InvalidPartDirectory, ts.decode(&bad_first));

    // Bad merkle root (flip 1 bit in part 0 root and restamp outer digest)
    var bad_root = fx2_bytes;
    bad_root[dec2.part_dir_offset + 13] ^= 0x80;
    restampDigest(&bad_root);
    try std.testing.expectError(error.BadMerkleRoot, ts.decode(&bad_root));
}

test "refusal: framing, element_type, dims, empty segment, revision 0, invalid id" {
    var mut = fx1_bytes;
    mut[0] = 26;
    try std.testing.expectError(error.WrongDomain, ts.decode(&mut));
    mut = fx1_bytes;
    mut[27] = '2';
    try std.testing.expectError(error.WrongDomain, ts.decode(&mut));
    mut = fx1_bytes;
    mut[28] = 2;
    try std.testing.expectError(error.WrongAlg, ts.decode(&mut));
    mut = fx1_bytes;
    mut[66] = 2; // unknown element_type
    try std.testing.expectError(error.UnknownCode, ts.decode(&mut));

    var buf: [512]u8 = undefined;
    const v = [_]f32{1.0};
    try std.testing.expectError(error.EmptySegment, ts.encode(.{ .space_id = space, .dims = 1, .rows = &.{} }, &buf));
    const r_ok = [_]ts.Row{.{ .partition = 0, .id = "a", .revision = 1, .vector = &v }};
    try std.testing.expectError(error.InvalidDims, ts.encode(.{ .space_id = space, .dims = 0, .rows = &r_ok }, &buf));
    try std.testing.expectError(error.InvalidDims, ts.encode(.{ .space_id = space, .dims = ts.max_dims + 1, .rows = &r_ok }, &buf));

    const r_rev0 = [_]ts.Row{.{ .partition = 0, .id = "a", .revision = 0, .vector = &v }};
    try std.testing.expectError(error.InvalidRevision, ts.encode(.{ .space_id = space, .dims = 1, .rows = &r_rev0 }, &buf));

    const r_empty_id = [_]ts.Row{.{ .partition = 0, .id = "", .revision = 1, .vector = &v }};
    try std.testing.expectError(error.InvalidId, ts.encode(.{ .space_id = space, .dims = 1, .rows = &r_empty_id }, &buf));

    const r_bad_utf8 = [_]ts.Row{.{ .partition = 0, .id = "\xff\xfe", .revision = 1, .vector = &v }};
    try std.testing.expectError(error.InvalidId, ts.encode(.{ .space_id = space, .dims = 1, .rows = &r_bad_utf8 }, &buf));

    const long_id: [161]u8 = @splat('a');
    const r_long_id = [_]ts.Row{.{ .partition = 0, .id = &long_id, .revision = 1, .vector = &v }};
    try std.testing.expectError(error.InvalidId, ts.encode(.{ .space_id = space, .dims = 1, .rows = &r_long_id }, &buf));
}

test "registry: rural.canopy.vector-truth/1 accepted and cross-checked" {
    const f = vf.find("canopy.vector-truth") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(ts.domain, f.domain.?);
    try std.testing.expectEqual(ts.alg_sha256, f.alg_id.?);
    try std.testing.expectEqual(@as(u32, 1), f.version);
    try std.testing.expect(f.status == .accepted and f.area == .canopy and f.kind == .digest);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/truth_segment.zig", f.file);
    try std.testing.expect(std.mem.startsWith(u8, f.source, f.file));
    try std.testing.expectEqualStrings("canopy.vector-truth", vf.byDomain(ts.domain).?.key);

    var needle: [96]u8 = undefined;
    const dom_decl = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{f.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, dom_decl) != null);
    const alg_decl = try std.fmt.bufPrint(&needle, "pub const alg_sha256: u8 = {d};", .{f.alg_id.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, alg_decl) != null);
}

test "fuzz: 100000 seeded decoder inputs, no crash, every accept re-encodes identically" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xCA709_F002);
    const rnd = prng.random();
    var accepted: usize = 0;
    var buf: [512]u8 = undefined;

    for (0..100_000) |i| {
        const slice: []const u8 = switch (i % 4) {
            0 => blk: { // pure noise
                const n = rnd.uintLessThan(usize, buf.len);
                rnd.bytes(buf[0..n]);
                break :blk buf[0..n];
            },
            1 => blk: { // noise behind valid framing
                const n = ts.framing_bytes + rnd.uintLessThan(usize, buf.len - ts.framing_bytes);
                rnd.bytes(buf[0..n]);
                @memcpy(buf[0..ts.framing_bytes], fx1_bytes[0..ts.framing_bytes]);
                break :blk buf[0..n];
            },
            2 => blk: { // mutated fixture (with occasional restamped digest to exercise deep checks)
                const src: []const u8 = if (rnd.boolean()) &fx1_bytes else &fx2_bytes;
                var n = src.len;
                @memcpy(buf[0..n], src);
                for (0..rnd.intRangeAtMost(usize, 1, 3)) |_| {
                    buf[rnd.uintLessThan(usize, n)] = rnd.int(u8);
                }
                if (rnd.uintLessThan(u8, 4) == 0 and n >= ts.digest_bytes) {
                    restampDigest(buf[0..n]);
                }
                switch (rnd.uintLessThan(u8, 4)) {
                    0 => n -|= rnd.uintLessThan(usize, 8),
                    1 => if (n < buf.len) {
                        buf[n] = rnd.int(u8);
                        n += 1;
                    },
                    else => {},
                }
                break :blk buf[0..n];
            },
            else => blk: { // valid small segment (1..3 rows, 1..2 dims)
                const dims: u32 = rnd.intRangeAtMost(u32, 1, 2);
                const v0 = [_]f32{ (rnd.float(f32) - 0.5) * 10.0, (rnd.float(f32) - 0.5) * 10.0 };
                const v1 = [_]f32{ (rnd.float(f32) - 0.5) * 10.0, (rnd.float(f32) - 0.5) * 10.0 };
                const rows = [_]ts.Row{
                    .{ .partition = 0, .id = "a", .revision = 1 + rnd.uintLessThan(u64, 100), .vector = v0[0..dims] },
                    .{ .partition = rnd.uintLessThan(u32, 2), .id = "b", .revision = 1 + rnd.uintLessThan(u64, 100), .vector = v1[0..dims] },
                };
                const rcnt: usize = rnd.intRangeAtMost(usize, 1, 2);
                const enc = try ts.encode(.{ .space_id = space, .dims = dims, .rows = rows[0..rcnt] }, &buf);
                break :blk enc;
            },
        };

        const seg = ts.decode(slice) catch continue;
        accepted += 1;
        // Every accepted input must re-encode to the exact same bytes
        const again = try reencodeSegment(alloc, seg);
        defer alloc.free(again);
        try std.testing.expectEqualSlices(u8, slice, again);
    }
    try std.testing.expect(accepted >= 25_000);
}
