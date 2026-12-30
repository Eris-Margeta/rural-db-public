//! Canopy CV-03 tests: `rural.canopy.vector-manifest/1` (manifest.zig) and
//! `rural.canopy.vector-derived/1` (derived_catalog.zig) codecs, format registry cross-check
//! (src/query/vector_formats.zig), refusals, and seeded decoder fuzzing (>= 10^5 inputs per codec).
//! Frozen bytes below were produced by an independent Python encoder (struct + hashlib).
const std = @import("std");
const rural = @import("rural");
const mf = rural.canopy_vector_manifest;
const dc = rural.canopy_vector_derived_catalog;
const vf = rural.vector_formats;
const Sha256 = std.crypto.hash.sha2.Sha256;
const manifest_source = @embedFile("manifest.zig");
const derived_source = @embedFile("derived_catalog.zig");

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(2_000_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

fn makeAddr(code: u8, seed: u8) mf.Addr {
    var a: mf.Addr = mf.zero_addr;
    a[0] = code;
    a[1] = 32;
    for (0..32) |i| a[2 + i] = seed +% @as(u8, @intCast(i));
    return a;
}

fn makeDigest(seed: u8) mf.Digest {
    var d: mf.Digest = undefined;
    d[0] = mf.alg_sha256;
    for (0..32) |i| d[1 + i] = seed +% @as(u8, @intCast(i));
    return d;
}

const fx_space_id = makeDigest(0x00);
const fx_def_id = makeDigest(0xa0);

const fx_m0_bytes = hexBytes(
    "1e727572616c2e63616e6f70792e766563746f722d6d616e69666573742f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "01a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
        "0000000000000000000000000000000000000000",
);
const fx_m0_id = hexBytes("01af11adac2e210223800c94beb03efead8de71e251dd52ef27ff3a5b6156b008b");

const fx_m2_bytes = hexBytes(
    "1e727572616c2e63616e6f70792e766563746f722d6d616e69666573742f3101" ++
        "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" ++
        "01a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
        "07000000000000002c0100000000000002000000" ++
        "1e20101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f0000" ++
        "01202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
        "01000000000000006400000000000000320000000200000003000000" ++
        "1e20303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f0000" ++
        "1220404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0000" ++
        "01505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f" ++
        "6500000000000000fa00000000000000780000000000000000000000" ++
        "000000000000000000000000000000000000000000000000000000000000000000000000",
);
const fx_m2_id = hexBytes("0198c0710b78f8d055607d9c377c8ce7dfd36a57f8356a62a46d6811245f76eaa7");

const fx_dc_q8_bytes = hexBytes(
    "1d727572616c2e63616e6f70792e766563746f722d646572697665642f3101" ++
        "01202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
        "01a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
        "01" ++
        "1e20606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f0000" ++
        "01707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
);

const fx_dc_bits_bytes = hexBytes(
    "1d727572616c2e63616e6f70792e766563746f722d646572697665642f3101" ++
        "01202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
        "01a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
        "02" ++
        "1e20808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f0000" ++
        "01909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
);

const fx_dc_graph_bytes = hexBytes(
    "1d727572616c2e63616e6f70792e766563746f722d646572697665642f3101" ++
        "01202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" ++
        "01a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" ++
        "03" ++
        "1e20b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf0000" ++
        "01c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
);

fn fxM2Segments() [2]mf.SegmentEntry {
    return .{
        .{
            .truth_addr = makeAddr(0x1e, 0x10),
            .truth_digest = makeDigest(0x20),
            .seq_lo = 1,
            .seq_hi = 100,
            .rows = 50,
            .tombs = 2,
            .dead_count = 3,
            .dead_addr = makeAddr(0x1e, 0x30),
        },
        .{
            .truth_addr = makeAddr(0x12, 0x40),
            .truth_digest = makeDigest(0x50),
            .seq_lo = 101,
            .seq_hi = 250,
            .rows = 120,
            .tombs = 0,
            .dead_count = 0,
            .dead_addr = mf.zero_addr,
        },
    };
}

test "frozen fixtures: manifest exact bytes, manifest_id vectors, decode round trip" {
    var buf: [512]u8 = undefined;

    // 0-segment manifest
    const m0_in: mf.Input = .{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 0,
        .sealed_through = 0,
        .segments = &.{},
    };
    const m0_enc = try mf.encode(m0_in, &buf);
    try std.testing.expectEqualSlices(u8, &fx_m0_bytes, m0_enc);
    try std.testing.expectEqual(fx_m0_bytes.len, try mf.encodedLen(m0_in));
    try std.testing.expectEqualSlices(u8, &fx_m0_id, &(try mf.manifestId(m0_in)));
    const m0_dec = try mf.decode(&fx_m0_bytes);
    try std.testing.expectEqualSlices(u8, &fx_m0_id, &m0_dec.manifest_id);
    try std.testing.expectEqual(@as(usize, 0), m0_dec.segmentCount());
    try std.testing.expectEqual(@as(u64, 0), m0_dec.generation);
    try std.testing.expectEqual(@as(u64, 0), m0_dec.sealed_through);

    // 2-segment manifest
    const segs = fxM2Segments();
    const m2_in: mf.Input = .{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 300,
        .segments = &segs,
    };
    const m2_enc = try mf.encode(m2_in, &buf);
    try std.testing.expectEqualSlices(u8, &fx_m2_bytes, m2_enc);
    try std.testing.expectEqual(fx_m2_bytes.len, try mf.encodedLen(m2_in));
    try std.testing.expectEqualSlices(u8, &fx_m2_id, &(try mf.manifestId(m2_in)));
    const m2_dec = try mf.decode(&fx_m2_bytes);
    try std.testing.expectEqualSlices(u8, &fx_m2_id, &m2_dec.manifest_id);
    try std.testing.expectEqual(@as(usize, 2), m2_dec.segmentCount());
    try std.testing.expectEqual(@as(u64, 7), m2_dec.generation);
    try std.testing.expectEqual(@as(u64, 300), m2_dec.sealed_through);
    try std.testing.expect(mf.eqlEntry(segs[0], m2_dec.segmentAt(0)));
    try std.testing.expect(mf.eqlEntry(segs[1], m2_dec.segmentAt(1)));

    // Verify manifest_id == alg_id || SHA-256(record)
    var h: [32]u8 = undefined;
    Sha256.hash(&fx_m2_bytes, &h, .{});
    try std.testing.expectEqual(@as(u8, mf.alg_sha256), m2_dec.manifest_id[0]);
    try std.testing.expectEqualSlices(u8, &h, m2_dec.manifest_id[1..]);
}

test "frozen fixtures: derived catalogue exact bytes and decode round trip for every component" {
    const cases = [_]struct { rec: dc.Record, bytes: []const u8 }{
        .{
            .rec = .{
                .truth_digest = makeDigest(0x20),
                .definition_id = fx_def_id,
                .component = .q8,
                .blob_addr = makeAddr(0x1e, 0x60),
                .blob_digest = makeDigest(0x70),
            },
            .bytes = &fx_dc_q8_bytes,
        },
        .{
            .rec = .{
                .truth_digest = makeDigest(0x20),
                .definition_id = fx_def_id,
                .component = .bits,
                .blob_addr = makeAddr(0x1e, 0x80),
                .blob_digest = makeDigest(0x90),
            },
            .bytes = &fx_dc_bits_bytes,
        },
        .{
            .rec = .{
                .truth_digest = makeDigest(0x20),
                .definition_id = fx_def_id,
                .component = .graph,
                .blob_addr = makeAddr(0x1e, 0xb0),
                .blob_digest = makeDigest(0xc0),
            },
            .bytes = &fx_dc_graph_bytes,
        },
    };
    for (cases) |c| {
        var buf: [dc.encoded_bytes]u8 = undefined;
        const enc = try dc.encode(c.rec, &buf);
        try std.testing.expectEqualSlices(u8, c.bytes, enc);
        try std.testing.expectEqual(dc.encoded_bytes, try dc.encodedLen(c.rec));
        const dec = try dc.decode(c.bytes);
        try std.testing.expect(dc.eql(c.rec, dec));
        var again: [dc.encoded_bytes]u8 = undefined;
        try std.testing.expectEqualSlices(u8, c.bytes, try dc.encode(dec, &again));
    }
}

test "manifest round trip for 0..64 segments" {
    var seg_buf: [64]mf.SegmentEntry = undefined;
    var copy_buf: [64]mf.SegmentEntry = undefined;
    var enc_buf: [mf.header_bytes + 64 * mf.segment_entry_bytes]u8 = undefined;
    var re_buf: [mf.header_bytes + 64 * mf.segment_entry_bytes]u8 = undefined;

    for (0..65) |count| {
        var seq: u64 = 1;
        for (0..count) |i| {
            const span: u64 = @intCast(i % 5); // includes single-seq ranges (seq_lo == seq_hi)
            const has_dead = (i % 3) == 1;
            const rows: u32 = @intCast(10 + i);
            const dead_count: u32 = if (has_dead) @intCast(1 + (i % 5)) else 0;
            seg_buf[i] = .{
                .truth_addr = makeAddr(if (i % 2 == 0) 0x1e else 0x12, @intCast(i)),
                .truth_digest = makeDigest(@intCast(i +% 17)),
                .seq_lo = seq,
                .seq_hi = seq + span,
                .rows = rows,
                .tombs = @intCast(i % 7),
                .dead_count = dead_count,
                .dead_addr = if (has_dead) makeAddr(0x1e, @intCast(i +% 99)) else mf.zero_addr,
            };
            seq = seq + span + 1 + @as(u64, @intCast(i % 3));
        }
        const sealed: u64 = if (count == 0) 0 else seg_buf[count - 1].seq_hi + 10;
        const input: mf.Input = .{
            .space_id = fx_space_id,
            .definition_id = fx_def_id,
            .generation = count,
            .sealed_through = sealed,
            .segments = seg_buf[0..count],
        };
        const enc = try mf.encode(input, &enc_buf);
        const id = try mf.manifestId(input);
        const dec = try mf.decode(enc);
        try std.testing.expectEqualSlices(u8, &id, &dec.manifest_id);
        try std.testing.expectEqual(count, dec.segmentCount());
        const copied = try dec.copySegments(&copy_buf);
        try std.testing.expectEqual(count, copied.len);
        for (0..count) |i| try std.testing.expect(mf.eqlEntry(seg_buf[i], copied[i]));

        const re = try mf.encode(.{
            .space_id = dec.space_id,
            .definition_id = dec.definition_id,
            .generation = dec.generation,
            .sealed_through = dec.sealed_through,
            .segments = copied,
        }, &re_buf);
        try std.testing.expectEqualSlices(u8, enc, re);
    }
}

// ---- Refusal tests (manifest) -------------------------------------------------------------------

test "refusal: descending seq_lo" {
    var segs = fxM2Segments();
    // Swap segment 0 and segment 1 so seg[1].seq_lo < seg[0].seq_lo
    const tmp = segs[0];
    segs[0] = segs[1];
    segs[1] = tmp;

    var buf: [512]u8 = undefined;
    try std.testing.expectError(error.UnsortedSegments, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 300,
        .segments = &segs,
    }, &buf));

    // Mutate valid wire bytes directly: swap the two 133-byte segment entries
    var raw = fx_m2_bytes;
    var s0: [mf.segment_entry_bytes]u8 = undefined;
    @memcpy(&s0, raw[mf.header_bytes..][0..mf.segment_entry_bytes]);
    @memcpy(raw[mf.header_bytes..][0..mf.segment_entry_bytes], raw[mf.header_bytes + mf.segment_entry_bytes ..][0..mf.segment_entry_bytes]);
    @memcpy(raw[mf.header_bytes + mf.segment_entry_bytes ..][0..mf.segment_entry_bytes], &s0);
    try std.testing.expectError(error.UnsortedSegments, mf.decode(&raw));
}

test "refusal: overlapping seq ranges" {
    // Case A: touching boundary seg[1].seq_lo == seg[0].seq_hi (100)
    var segs = fxM2Segments();
    segs[1].seq_lo = 100;
    var buf: [512]u8 = undefined;
    try std.testing.expectError(error.OverlappingSeqRange, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 300,
        .segments = &segs,
    }, &buf));

    var raw = fx_m2_bytes;
    const seg1_seq_lo_off = mf.header_bytes + mf.segment_entry_bytes + 69;
    std.mem.writeInt(u64, raw[seg1_seq_lo_off..][0..8], 100, .little);
    try std.testing.expectError(error.OverlappingSeqRange, mf.decode(&raw));

    // Case B: interior overlap seg[1].seq_lo = 50 inside [1, 100]
    std.mem.writeInt(u64, raw[seg1_seq_lo_off..][0..8], 50, .little);
    try std.testing.expectError(error.OverlappingSeqRange, mf.decode(&raw));
}

test "refusal: seq_hi < seq_lo" {
    var segs = fxM2Segments();
    segs[0].seq_lo = 100;
    segs[0].seq_hi = 99;
    var buf: [512]u8 = undefined;
    try std.testing.expectError(error.InvalidSeqRange, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 300,
        .segments = &segs,
    }, &buf));

    var raw = fx_m2_bytes;
    const seg0_seq_lo_off = mf.header_bytes + 69;
    const seg0_seq_hi_off = mf.header_bytes + 77;
    std.mem.writeInt(u64, raw[seg0_seq_lo_off..][0..8], 100, .little);
    std.mem.writeInt(u64, raw[seg0_seq_hi_off..][0..8], 99, .little);
    try std.testing.expectError(error.InvalidSeqRange, mf.decode(&raw));
}

test "refusal: seq_hi > sealed_through" {
    const segs = fxM2Segments();
    var buf: [512]u8 = undefined;
    try std.testing.expectError(error.SeqExceedsSealedThrough, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 249, // seg[1].seq_hi is 250
        .segments = &segs,
    }, &buf));

    var raw = fx_m2_bytes;
    const sealed_off = mf.framing_bytes + 2 * mf.digest_bytes + 8;
    std.mem.writeInt(u64, raw[sealed_off..][0..8], 249, .little);
    try std.testing.expectError(error.SeqExceedsSealedThrough, mf.decode(&raw));
}

test "refusal: zero dead addr with dead_count > 0" {
    var segs = fxM2Segments();
    segs[0].dead_addr = mf.zero_addr; // dead_count is 3
    var buf: [512]u8 = undefined;
    try std.testing.expectError(error.MissingDeadAddr, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 300,
        .segments = &segs,
    }, &buf));

    var raw = fx_m2_bytes;
    const seg0_dead_addr_off = mf.header_bytes + 97;
    @memset(raw[seg0_dead_addr_off..][0..mf.addr_bytes], 0);
    try std.testing.expectError(error.MissingDeadAddr, mf.decode(&raw));
}

test "refusal: non-zero dead addr with dead_count = 0" {
    var segs = fxM2Segments();
    segs[1].dead_addr = makeAddr(0x1e, 0xaa); // dead_count is 0
    var buf: [512]u8 = undefined;
    try std.testing.expectError(error.UnexpectedDeadAddr, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 7,
        .sealed_through = 300,
        .segments = &segs,
    }, &buf));

    var raw = fx_m2_bytes;
    const seg1_dead_addr_off = mf.header_bytes + mf.segment_entry_bytes + 97;
    raw[seg1_dead_addr_off] = 0x1e;
    try std.testing.expectError(error.UnexpectedDeadAddr, mf.decode(&raw));
}

test "refusal: unknown component code in derived catalogue" {
    for ([_]u8{ 0, 4, 255 }) |bad| {
        var raw = fx_dc_q8_bytes;
        const comp_off = dc.framing_bytes + 2 * dc.digest_bytes;
        raw[comp_off] = bad;
        try std.testing.expectError(error.UnknownCode, dc.decode(&raw));
    }
}

test "refusal: bad digest in manifest and derived catalogue" {
    // Manifest: bad space_id alg_id
    {
        var raw = fx_m2_bytes;
        raw[mf.framing_bytes] = 2;
        try std.testing.expectError(error.BadDigest, mf.decode(&raw));
    }
    // Manifest: bad definition_id alg_id
    {
        var raw = fx_m2_bytes;
        raw[mf.framing_bytes + mf.digest_bytes] = 0;
        try std.testing.expectError(error.BadDigest, mf.decode(&raw));
    }
    // Manifest: bad segment truth_digest alg_id
    {
        var raw = fx_m2_bytes;
        raw[mf.header_bytes + mf.addr_bytes] = 9;
        try std.testing.expectError(error.BadDigest, mf.decode(&raw));
    }
    // Derived catalogue: bad truth_digest, definition_id, blob_digest alg_id
    {
        var raw = fx_dc_bits_bytes;
        raw[dc.framing_bytes] = 0;
        try std.testing.expectError(error.BadDigest, dc.decode(&raw));
    }
    {
        var raw = fx_dc_bits_bytes;
        raw[dc.framing_bytes + dc.digest_bytes] = 2;
        try std.testing.expectError(error.BadDigest, dc.decode(&raw));
    }
    {
        var raw = fx_dc_bits_bytes;
        raw[dc.framing_bytes + 2 * dc.digest_bytes + 1 + dc.addr_bytes] = 0xff;
        try std.testing.expectError(error.BadDigest, dc.decode(&raw));
    }
}

test "refusal: trailing byte in manifest and derived catalogue" {
    var m_ext: [fx_m2_bytes.len + 1]u8 = undefined;
    @memcpy(m_ext[0..fx_m2_bytes.len], &fx_m2_bytes);
    m_ext[fx_m2_bytes.len] = 0;
    try std.testing.expectError(error.TrailingByte, mf.decode(&m_ext));

    var d_ext: [fx_dc_graph_bytes.len + 1]u8 = undefined;
    @memcpy(d_ext[0..fx_dc_graph_bytes.len], &fx_dc_graph_bytes);
    d_ext[fx_dc_graph_bytes.len] = 0x42;
    try std.testing.expectError(error.TrailingByte, dc.decode(&d_ext));
}

test "refusal: framing, truncation, address, and row count checks" {
    // Wrong domain & wrong framing alg
    {
        var raw = fx_m0_bytes;
        raw[1] = 'X';
        try std.testing.expectError(error.WrongDomain, mf.decode(&raw));
    }
    {
        var raw = fx_m0_bytes;
        raw[mf.framing_bytes - 1] = 2;
        try std.testing.expectError(error.WrongAlg, mf.decode(&raw));
    }
    {
        var raw = fx_dc_q8_bytes;
        raw[0] = 28;
        try std.testing.expectError(error.WrongDomain, dc.decode(&raw));
    }
    {
        var raw = fx_dc_q8_bytes;
        raw[dc.framing_bytes - 1] = 0;
        try std.testing.expectError(error.WrongAlg, dc.decode(&raw));
    }
    // Truncated decode & short encode buffer
    try std.testing.expectError(error.Truncated, mf.decode(fx_m2_bytes[0 .. fx_m2_bytes.len - 1]));
    try std.testing.expectError(error.Truncated, dc.decode(fx_dc_q8_bytes[0 .. fx_dc_q8_bytes.len - 1]));
    var tiny: [10]u8 = undefined;
    try std.testing.expectError(error.Truncated, mf.encode(.{
        .space_id = fx_space_id,
        .definition_id = fx_def_id,
        .generation = 0,
        .sealed_through = 0,
        .segments = &.{},
    }, &tiny));
    try std.testing.expectError(error.Truncated, dc.encode(.{
        .truth_digest = makeDigest(0x20),
        .definition_id = fx_def_id,
        .component = .q8,
        .blob_addr = makeAddr(0x1e, 0x60),
        .blob_digest = makeDigest(0x70),
    }, &tiny));
    // Malformed RF-109 address (non-zero pad byte / len > 34 / all-zero blob_addr)
    {
        var raw = fx_m2_bytes;
        raw[mf.header_bytes + 35] = 1; // non-zero pad in truth_addr
        try std.testing.expectError(error.InvalidAddress, mf.decode(&raw));
    }
    {
        var raw = fx_dc_q8_bytes;
        const addr_off = dc.framing_bytes + 2 * dc.digest_bytes + 1;
        @memset(raw[addr_off..][0..dc.addr_bytes], 0);
        try std.testing.expectError(error.InvalidAddress, dc.decode(&raw));
    }
    {
        var raw = fx_dc_q8_bytes;
        const addr_off = dc.framing_bytes + 2 * dc.digest_bytes + 1;
        raw[addr_off + 1] = 35; // len > 34
        try std.testing.expectError(error.InvalidAddress, dc.decode(&raw));
    }
    // rows == 0 and dead_count > rows
    {
        var raw = fx_m2_bytes;
        const seg1_rows_off = mf.header_bytes + mf.segment_entry_bytes + 85;
        std.mem.writeInt(u32, raw[seg1_rows_off..][0..4], 0, .little);
        try std.testing.expectError(error.InvalidRowCount, mf.decode(&raw));
    }
    {
        var raw = fx_m2_bytes;
        const seg0_dead_off = mf.header_bytes + 93;
        std.mem.writeInt(u32, raw[seg0_dead_off..][0..4], 51, .little); // rows is 50
        try std.testing.expectError(error.DeadCountExceedsRows, mf.decode(&raw));
    }
}

// ---- Registry cross-check -----------------------------------------------------------------------

test "registry: manifest and derived catalogue accepted and cross-checked" {
    // 1. rural.canopy.vector-manifest/1
    {
        const f = vf.find("canopy.vector-manifest") orelse return error.MissingFormat;
        try std.testing.expectEqualStrings(mf.domain, f.domain.?);
        try std.testing.expectEqual(mf.alg_sha256, f.alg_id.?);
        try std.testing.expectEqual(@as(u32, 1), f.version);
        try std.testing.expect(f.status == .accepted and f.area == .canopy and f.kind == .digest);
        try std.testing.expectEqualStrings("src/modalities/canopy/vector/manifest.zig", f.file);
        try std.testing.expect(std.mem.startsWith(u8, f.source, f.file));
        try std.testing.expectEqualStrings("canopy.vector-manifest", vf.byDomain(mf.domain).?.key);

        var needle: [96]u8 = undefined;
        const dom_decl = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{f.domain.?});
        try std.testing.expect(std.mem.indexOf(u8, manifest_source, dom_decl) != null);
        const alg_decl = try std.fmt.bufPrint(&needle, "pub const alg_sha256: u8 = {d};", .{f.alg_id.?});
        try std.testing.expect(std.mem.indexOf(u8, manifest_source, alg_decl) != null);
    }

    // 2. rural.canopy.vector-derived/1
    {
        const f = vf.find("canopy.vector-derived") orelse return error.MissingFormat;
        try std.testing.expectEqualStrings(dc.domain, f.domain.?);
        try std.testing.expect(f.alg_id == null);
        try std.testing.expectEqual(@as(u32, 1), f.version);
        try std.testing.expect(f.status == .accepted and f.area == .canopy and f.kind == .encoding);
        try std.testing.expectEqualStrings("src/modalities/canopy/vector/derived_catalog.zig", f.file);
        try std.testing.expect(std.mem.startsWith(u8, f.source, f.file));
        try std.testing.expectEqualStrings("canopy.vector-derived", vf.byDomain(dc.domain).?.key);

        var needle: [96]u8 = undefined;
        const dom_decl = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{f.domain.?});
        try std.testing.expect(std.mem.indexOf(u8, derived_source, dom_decl) != null);
    }
}

// ---- Seeded decoder fuzz (>= 10^5 inputs per codec) ---------------------------------------------

test "fuzz: 100000 seeded manifest decoder inputs, no crash, every accept re-encodes identically" {
    var prng = std.Random.DefaultPrng.init(0xCA709_F003);
    const rnd = prng.random();
    var accepted: usize = 0;
    var buf: [mf.header_bytes + 4 * mf.segment_entry_bytes + 8]u8 = undefined;
    var re_buf: [mf.header_bytes + 4 * mf.segment_entry_bytes + 8]u8 = undefined;
    var seg_buf: [4]mf.SegmentEntry = undefined;
    var copy_buf: [4]mf.SegmentEntry = undefined;

    for (0..100_000) |i| {
        const slice: []const u8 = switch (i % 4) {
            0 => blk: { // pure noise
                const n = rnd.uintLessThan(usize, buf.len);
                rnd.bytes(buf[0..n]);
                break :blk buf[0..n];
            },
            1 => blk: { // noise behind valid framing
                const n = mf.framing_bytes + rnd.uintLessThan(usize, buf.len - mf.framing_bytes);
                rnd.bytes(buf[0..n]);
                @memcpy(buf[0..mf.framing_bytes], fx_m0_bytes[0..mf.framing_bytes]);
                break :blk buf[0..n];
            },
            2 => blk: { // mutated fixture
                const src: []const u8 = if (rnd.boolean()) &fx_m0_bytes else &fx_m2_bytes;
                var n = src.len;
                @memcpy(buf[0..n], src);
                for (0..rnd.intRangeAtMost(usize, 1, 3)) |_| {
                    buf[rnd.uintLessThan(usize, n)] = rnd.int(u8);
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
            else => blk: { // valid random manifest (0..3 segments)
                const cnt = rnd.uintLessThan(usize, 4);
                var seq: u64 = rnd.uintLessThan(u64, 100);
                for (0..cnt) |s| {
                    const span = rnd.uintLessThan(u64, 50);
                    const rows = rnd.intRangeAtMost(u32, 1, 1000);
                    const has_dead = rnd.boolean();
                    const dead_count = if (has_dead) rnd.intRangeAtMost(u32, 1, rows) else 0;
                    seg_buf[s] = .{
                        .truth_addr = makeAddr(0x1e, rnd.int(u8)),
                        .truth_digest = makeDigest(rnd.int(u8)),
                        .seq_lo = seq,
                        .seq_hi = seq + span,
                        .rows = rows,
                        .tombs = rnd.uintLessThan(u32, 100),
                        .dead_count = dead_count,
                        .dead_addr = if (has_dead) makeAddr(0x1e, rnd.int(u8)) else mf.zero_addr,
                    };
                    seq = seq + span + 1 + rnd.uintLessThan(u64, 20);
                }
                const sealed = if (cnt == 0) rnd.int(u64) else seg_buf[cnt - 1].seq_hi + rnd.uintLessThan(u64, 100);
                const enc = try mf.encode(.{
                    .space_id = makeDigest(rnd.int(u8)),
                    .definition_id = makeDigest(rnd.int(u8)),
                    .generation = rnd.int(u64),
                    .sealed_through = sealed,
                    .segments = seg_buf[0..cnt],
                }, &buf);
                break :blk enc;
            },
        };

        const m = mf.decode(slice) catch continue;
        accepted += 1;
        if (m.segmentCount() <= copy_buf.len) {
            const copied = try m.copySegments(&copy_buf);
            const again = try mf.encode(.{
                .space_id = m.space_id,
                .definition_id = m.definition_id,
                .generation = m.generation,
                .sealed_through = m.sealed_through,
                .segments = copied,
            }, &re_buf);
            try std.testing.expectEqualSlices(u8, slice, again);
        }
    }
    try std.testing.expect(accepted >= 25_000);
}

test "fuzz: 100000 seeded derived catalogue decoder inputs, no crash, every accept re-encodes identically" {
    var prng = std.Random.DefaultPrng.init(0xCA709_D003);
    const rnd = prng.random();
    var accepted: usize = 0;
    var buf: [dc.encoded_bytes + 8]u8 = undefined;
    var re_buf: [dc.encoded_bytes]u8 = undefined;
    const fixtures = [_][]const u8{ &fx_dc_q8_bytes, &fx_dc_bits_bytes, &fx_dc_graph_bytes };
    const comps = [_]dc.Component{ .q8, .bits, .graph };

    for (0..100_000) |i| {
        const slice: []const u8 = switch (i % 4) {
            0 => blk: { // pure noise
                const n = rnd.uintLessThan(usize, buf.len);
                rnd.bytes(buf[0..n]);
                break :blk buf[0..n];
            },
            1 => blk: { // noise behind valid framing
                const n = dc.framing_bytes + rnd.uintLessThan(usize, buf.len - dc.framing_bytes);
                rnd.bytes(buf[0..n]);
                @memcpy(buf[0..dc.framing_bytes], fx_dc_q8_bytes[0..dc.framing_bytes]);
                break :blk buf[0..n];
            },
            2 => blk: { // mutated fixture
                const src = fixtures[rnd.uintLessThan(usize, fixtures.len)];
                var n = src.len;
                @memcpy(buf[0..n], src);
                for (0..rnd.intRangeAtMost(usize, 1, 3)) |_| {
                    buf[rnd.uintLessThan(usize, n)] = rnd.int(u8);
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
            else => blk: { // valid random record
                const enc = try dc.encode(.{
                    .truth_digest = makeDigest(rnd.int(u8)),
                    .definition_id = makeDigest(rnd.int(u8)),
                    .component = comps[rnd.uintLessThan(usize, comps.len)],
                    .blob_addr = makeAddr(if (rnd.boolean()) 0x1e else 0x12, rnd.int(u8)),
                    .blob_digest = makeDigest(rnd.int(u8)),
                }, &buf);
                break :blk enc;
            },
        };

        const r = dc.decode(slice) catch continue;
        accepted += 1;
        const again = try dc.encode(r, &re_buf);
        try std.testing.expectEqualSlices(u8, slice, again);
    }
    try std.testing.expect(accepted >= 25_000);
}
