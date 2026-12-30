//! Property and hostile suite for the PF12 event codecs:
//! src/storage/event_segments.zig (row-segment header + checksummed payload)
//! and src/storage/event_manifest.zig (manifest header + coverage oracle).
//! Pure buffers, no IO. Root test file at src/ so relative imports stay inside
//! the module path (precedent: src/vector_binding_root_test.zig); does NOT
//! import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_event_codec_test.zig
const std = @import("std");
const testing = std.testing;
const seg = @import("storage/event_segments.zig");
const man = @import("storage/event_manifest.zig");

// ---------------------------------------------------------------- segments

fn writeSegHeader(out: []u8, h: seg.Header) void {
    @memset(out[0..seg.header_size], 0);
    @memcpy(out[0..8], &seg.magic);
    std.mem.writeInt(u16, out[8..10], seg.format_version, .little);
    std.mem.writeInt(u16, out[10..12], seg.header_length, .little);
    @memcpy(out[16..32], &h.store_id);
    std.mem.writeInt(u64, out[32..40], h.generation, .little);
    std.mem.writeInt(u64, out[40..48], h.schema_routing_id, .little);
    std.mem.writeInt(i64, out[48..56], h.event_time_start_ms, .little);
    std.mem.writeInt(i64, out[56..64], h.event_time_end_ms, .little);
    std.mem.writeInt(u64, out[64..72], h.sequence_start, .little);
    std.mem.writeInt(u64, out[72..80], h.sequence_end_exclusive, .little);
    std.mem.writeInt(u32, out[80..84], h.row_count, .little);
    std.mem.writeInt(u32, out[84..88], h.payload_length, .little);
}

/// Test-local encoder (the module ships decode only). Caller frees.
fn encodeSeg(a: std.mem.Allocator, h: seg.Header, payload: []const u8) ![]u8 {
    const total = seg.header_size + payload.len;
    const out = try a.alloc(u8, total + seg.checksum_size);
    writeSegHeader(out, h);
    @memcpy(out[seg.header_size..total], payload);
    reseal(out);
    return out;
}

fn reseal(bytes: []u8) void {
    const total = bytes.len - seg.checksum_size;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..total], bytes[total..][0..32], .{});
}

fn randomSegHeader(r: std.Random, payload_len: u32) seg.Header {
    const start = r.int(i64);
    const span = 1 + r.uintAtMost(u64, std.math.maxInt(i64));
    const end = std.math.add(i64, start, @intCast(span)) catch std.math.maxInt(i64);
    var id: [16]u8 = undefined;
    r.bytes(&id);
    const seq_a = r.int(u64);
    const seq_b = r.int(u64);
    const seq_lo = @min(seq_a, seq_b);
    const seq_hi = @max(seq_a, seq_b);
    return .{
        .store_id = id,
        .generation = r.int(u64),
        .schema_routing_id = r.int(u64),
        .event_time_start_ms = if (end > start) start else start - 1,
        .event_time_end_ms = end,
        .sequence_start = seq_lo,
        .sequence_end_exclusive = seq_hi,
        .row_count = if (payload_len == 0) 0 else 1 + r.uintLessThan(u32, seg.max_rows_per_segment),
        .payload_length = payload_len,
    };
}

test "segments: random valid segments round-trip and borrow the input" {
    var prng = std.Random.DefaultPrng.init(0x5e6);
    const r = prng.random();
    var payload: [2048]u8 = undefined;
    for (0..1500) |_| {
        const len = if (r.uintLessThan(u8, 8) == 0) 0 else r.uintAtMost(u32, payload.len);
        r.bytes(payload[0..len]);
        const h = randomSegHeader(r, len);
        const bytes = try encodeSeg(testing.allocator, h, payload[0..len]);
        defer testing.allocator.free(bytes);
        const d = try seg.decode(bytes);
        try testing.expectEqual(h, d.header);
        try testing.expectEqual(h, try seg.decodeHeader(bytes));
        try testing.expectEqualSlices(u8, payload[0..len], d.payload);
        try testing.expectEqual(@intFromPtr(bytes.ptr) + seg.header_size, @intFromPtr(d.payload.ptr));
    }
}

test "segments: every single-bit flip and every truncation or extension is refused" {
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    var payload: [37]u8 = undefined;
    r.bytes(&payload);
    const h = randomSegHeader(r, payload.len);
    const good = try encodeSeg(testing.allocator, h, &payload);
    defer testing.allocator.free(good);
    _ = try seg.decode(good);
    for (0..good.len * 8) |bit| {
        good[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        if (seg.decode(good)) |_| {
            std.debug.print("bit {d} accepted\n", .{bit});
            return error.TestUnexpectedResult;
        } else |_| {}
        good[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
    }
    for (0..good.len) |len| try testing.expectError(error.Incomplete, seg.decode(good[0..len]));
    const longer = try testing.allocator.alloc(u8, good.len + 64);
    defer testing.allocator.free(longer);
    @memcpy(longer[0..good.len], good);
    @memset(longer[good.len..], 0);
    for (good.len + 1..longer.len + 1) |len| try testing.expectError(error.Incomplete, seg.decode(longer[0..len]));
}

test "segments: hostile headers are refused by kind even when resealed" {
    const a = testing.allocator;
    var base: seg.Header = .{ .store_id = @splat(1), .generation = 1, .schema_routing_id = 2, .event_time_start_ms = 10, .event_time_end_ms = 11, .sequence_start = 0, .sequence_end_exclusive = 1, .row_count = 1, .payload_length = 4 };
    const good = try encodeSeg(a, base, "abcd");
    defer a.free(good);
    _ = try seg.decode(good);
    const Patch = struct { at: usize, byte: u8, err: anyerror };
    const patches = [_]Patch{
        .{ .at = 0, .byte = 'r', .err = error.InvalidMagic },
        .{ .at = 7, .byte = 0, .err = error.InvalidMagic },
        .{ .at = 8, .byte = 2, .err = error.UnsupportedVersion },
        .{ .at = 9, .byte = 1, .err = error.UnsupportedVersion },
        .{ .at = 10, .byte = 95, .err = error.HeaderLengthMismatch },
        .{ .at = 11, .byte = 1, .err = error.HeaderLengthMismatch },
        .{ .at = 12, .byte = 1, .err = error.NonZeroReserved },
        .{ .at = 15, .byte = 0x80, .err = error.NonZeroReserved },
        .{ .at = 88, .byte = 1, .err = error.NonZeroReserved },
        .{ .at = 95, .byte = 0x80, .err = error.NonZeroReserved },
    };
    for (patches) |p| {
        const b = try a.dupe(u8, good);
        defer a.free(b);
        b[p.at] = p.byte;
        reseal(b);
        try testing.expectError(p.err, seg.decode(b));
        try testing.expectError(p.err, seg.decodeHeader(b));
    }
    const Case = struct { h: seg.Header, payload: []const u8, err: anyerror };
    const imin = std.math.minInt(i64);
    const imax = std.math.maxInt(i64);
    var cases: [9]Case = undefined;
    for (&cases) |*c| c.* = .{ .h = base, .payload = "abcd", .err = undefined };
    cases[0].h.event_time_end_ms = 10;
    cases[0].err = error.InvalidTimeRange;
    cases[1].h.event_time_end_ms = 9;
    cases[1].err = error.InvalidTimeRange;
    cases[2].h.event_time_start_ms = imax;
    cases[2].h.event_time_end_ms = imin;
    cases[2].err = error.InvalidTimeRange;
    cases[3].h.event_time_start_ms = imin;
    cases[3].h.event_time_end_ms = imin;
    cases[3].err = error.InvalidTimeRange;
    cases[4].h.payload_length = seg.max_segment_payload + 1;
    cases[4].err = error.LengthOverflow;
    cases[5].h.payload_length = std.math.maxInt(u32);
    cases[5].err = error.LengthOverflow;
    cases[6].h.row_count = seg.max_rows_per_segment + 1;
    cases[6].err = error.CountMismatch;
    cases[7].h.row_count = 0;
    cases[7].err = error.CountMismatch; // rows 0 with payload
    cases[8].h.payload_length = 0;
    cases[8].payload = "";
    cases[8].err = error.CountMismatch; // rows with empty payload
    for (cases) |c| {
        const b = try encodeSeg(a, c.h, c.payload);
        defer a.free(b);
        try testing.expectError(c.err, seg.decode(b));
    }
    // Full-range time spans and the row cap itself are fine.
    base.event_time_start_ms = imin;
    base.event_time_end_ms = imax;
    base.row_count = seg.max_rows_per_segment;
    const edge = try encodeSeg(a, base, "abcd");
    defer a.free(edge);
    try testing.expectEqual(base, (try seg.decode(edge)).header);
    // A payload_length that disagrees with the buffer is Incomplete, never a read past the end.
    const b = try a.dupe(u8, good);
    defer a.free(b);
    std.mem.writeInt(u32, b[84..88], 5, .little);
    try testing.expectError(error.Incomplete, seg.decode(b));
    std.mem.writeInt(u32, b[84..88], 3, .little);
    try testing.expectError(error.Incomplete, seg.decode(b));
}

test "segments: inverted sequence ranges are refused at decode" {
    const a = testing.allocator;
    const umax = std.math.maxInt(u64);
    const base: seg.Header = .{ .store_id = @splat(3), .generation = 7, .schema_routing_id = 8, .event_time_start_ms = 0, .event_time_end_ms = 1, .sequence_start = 5, .sequence_end_exclusive = 6, .row_count = 1, .payload_length = 2 };
    const Range = struct { start: u64, end: u64 };
    const bad = [_]Range{ .{ .start = 6, .end = 5 }, .{ .start = 1, .end = 0 }, .{ .start = umax, .end = 0 }, .{ .start = umax, .end = umax - 1 } };
    for (bad) |rg| {
        var h = base;
        h.sequence_start = rg.start;
        h.sequence_end_exclusive = rg.end;
        const b = try encodeSeg(a, h, "xy");
        defer a.free(b);
        try testing.expectError(error.InvalidSequenceRange, seg.decodeHeader(b));
        try testing.expectError(error.InvalidSequenceRange, seg.decode(b));
    }
    // Ordered and empty ranges, including the u64 extremes, still decode.
    const good = [_]Range{ .{ .start = 5, .end = 6 }, .{ .start = 5, .end = 5 }, .{ .start = 0, .end = umax }, .{ .start = umax, .end = umax } };
    for (good) |rg| {
        var h = base;
        h.sequence_start = rg.start;
        h.sequence_end_exclusive = rg.end;
        const b = try encodeSeg(a, h, "xy");
        defer a.free(b);
        try testing.expectEqual(h, (try seg.decode(b)).header);
    }
    // Property: any random header with start > end is refused, whatever else it carries.
    var prng = std.Random.DefaultPrng.init(0x5e90);
    const r = prng.random();
    for (0..5000) |_| {
        var h = randomSegHeader(r, 2);
        const hi = 1 + r.uintAtMost(u64, umax - 1);
        h.sequence_start = hi;
        h.sequence_end_exclusive = r.uintLessThan(u64, hi);
        const b = try encodeSeg(a, h, "xy");
        defer a.free(b);
        try testing.expectError(error.InvalidSequenceRange, seg.decode(b));
    }
}

test "segments: the payload cap is exact" {
    const a = testing.allocator;
    const payload = try a.alloc(u8, seg.max_segment_payload);
    defer a.free(payload);
    @memset(payload, 0x5c);
    const h: seg.Header = .{ .store_id = @splat(9), .generation = 0, .schema_routing_id = 0, .event_time_start_ms = 0, .event_time_end_ms = 1, .sequence_start = 0, .sequence_end_exclusive = 1, .row_count = 1, .payload_length = seg.max_segment_payload };
    const bytes = try encodeSeg(a, h, payload);
    defer a.free(bytes);
    try testing.expectEqual(seg.max_segment_payload, (try seg.decode(bytes)).payload.len);
    try seg.refuseOversizedPayload(0);
    try seg.refuseOversizedPayload(seg.max_segment_payload);
    try testing.expectError(error.PayloadTooLarge, seg.refuseOversizedPayload(seg.max_segment_payload + 1));
    try testing.expectError(error.PayloadTooLarge, seg.refuseOversizedPayload(std.math.maxInt(usize)));
}

test "segments: random hostile buffers never panic; accepted ones are canonical" {
    var prng = std.Random.DefaultPrng.init(0xf022);
    const r = prng.random();
    var buf: [seg.header_size + 64 + seg.checksum_size]u8 = undefined;
    var accepted: usize = 0;
    for (0..30000) |_| {
        const len = r.uintAtMost(usize, buf.len);
        r.bytes(buf[0..len]);
        if (len >= seg.header_size and r.boolean()) {
            // Plausible header with random fields; often a matching length and seal.
            @memcpy(buf[0..8], &seg.magic);
            std.mem.writeInt(u16, buf[8..10], seg.format_version, .little);
            std.mem.writeInt(u16, buf[10..12], seg.header_length, .little);
            if (r.boolean()) @memset(buf[12..16], 0);
            if (r.boolean()) @memset(buf[88..96], 0);
            if (r.boolean()) std.mem.writeInt(u32, buf[80..84], r.uintAtMost(u32, 3), .little);
            const plen = len -| (seg.header_size + seg.checksum_size);
            if (r.boolean()) std.mem.writeInt(u32, buf[84..88], @intCast(plen), .little);
            if (len >= seg.header_size + seg.checksum_size and r.boolean()) reseal(buf[0..len]);
        }
        const d = seg.decode(buf[0..len]) catch {
            _ = seg.decodeHeader(buf[0..len]) catch {};
            continue;
        };
        accepted += 1;
        const again = try encodeSeg(testing.allocator, d.header, d.payload);
        defer testing.allocator.free(again);
        try testing.expectEqualSlices(u8, buf[0..len], again);
    }
    try testing.expect(accepted > 0);
}

// ---------------------------------------------------------------- manifest

fn manHeader(store: [16]u8, generation: u64, count: u32) [man.header_size]u8 {
    var out: [man.header_size]u8 = @splat(0);
    @memcpy(out[0..8], &man.magic);
    std.mem.writeInt(u16, out[8..10], man.format_version, .little);
    std.mem.writeInt(u16, out[10..12], man.header_length, .little);
    @memcpy(out[16..32], &store);
    std.mem.writeInt(u64, out[32..40], generation, .little);
    std.mem.writeInt(u32, out[40..44], count, .little);
    return out;
}

test "manifest header: valid, entry cap, short and hostile inputs" {
    const id: [16]u8 = @splat(0x42);
    for ([_]u32{ 0, 1, 255, man.max_entries }) |n| {
        const h = try man.decodeHeader(&manHeader(id, 77, n));
        try testing.expectEqual(n, h.segment_entry_count);
        try testing.expectEqual(@as(u64, 77), h.generation);
        try testing.expectEqualSlices(u8, &id, &h.store_id);
    }
    for ([_]u32{ man.max_entries + 1, std.math.maxInt(u32) }) |n|
        try testing.expectError(error.TooManyEntries, man.decodeHeader(&manHeader(id, 0, n)));
    const good = manHeader(id, 1, 3);
    for (0..man.header_size) |len| try testing.expectError(error.Incomplete, man.decodeHeader(good[0..len]));
    // Trailing bytes (entries follow the header) are not the header's business.
    var longer: [man.header_size + man.entry_size]u8 = @splat(0xff);
    @memcpy(longer[0..man.header_size], &good);
    _ = try man.decodeHeader(&longer);
    const Patch = struct { at: usize, byte: u8, err: anyerror };
    for ([_]Patch{
        .{ .at = 0, .byte = 0, .err = error.InvalidMagic },
        .{ .at = 7, .byte = 'n', .err = error.InvalidMagic },
        .{ .at = 8, .byte = 0, .err = error.UnsupportedVersion },
        .{ .at = 9, .byte = 1, .err = error.UnsupportedVersion },
        .{ .at = 10, .byte = 47, .err = error.HeaderLengthMismatch },
        .{ .at = 11, .byte = 1, .err = error.HeaderLengthMismatch },
        .{ .at = 12, .byte = 1, .err = error.NonZeroReserved },
        .{ .at = 15, .byte = 0x80, .err = error.NonZeroReserved },
        .{ .at = 44, .byte = 1, .err = error.NonZeroReserved },
        .{ .at = 47, .byte = 0x80, .err = error.NonZeroReserved },
    }) |p| {
        var b = good;
        b[p.at] = p.byte;
        try testing.expectError(p.err, man.decodeHeader(&b));
    }
    var prng = std.Random.DefaultPrng.init(0x3a4);
    const r = prng.random();
    for (0..20000) |_| {
        var b: [man.header_size]u8 = undefined;
        r.bytes(&b);
        if (r.boolean()) @memcpy(b[0..12], good[0..12]);
        if (r.boolean()) @memset(b[12..16], 0);
        if (r.boolean()) @memset(b[44..48], 0);
        if (man.decodeHeader(&b)) |h| try testing.expect(h.segment_entry_count <= man.max_entries) else |_| {}
    }
}

fn entry(start: u64, end: u64) man.Entry {
    return .{ .event_time_start_ms = 0, .event_time_end_ms = 1, .sequence_start = start, .sequence_end_exclusive = end };
}

/// Independent oracle: ok iff every sequence in [min, max) is covered exactly
/// once and the claimed end (if any) equals max. Entries live in [0, 64).
fn oracle(entries: []const man.Entry, claimed: ?u64) bool {
    if (entries.len == 0) return claimed == null or claimed.? == 0;
    var count: [64]u8 = @splat(0);
    var lo: u64 = 64;
    var hi: u64 = 0;
    for (entries) |e| {
        lo = @min(lo, e.sequence_start);
        hi = @max(hi, e.sequence_end_exclusive);
        for (e.sequence_start..e.sequence_end_exclusive) |s| count[s] += 1;
    }
    for (lo..hi) |s| if (count[s] != 1) return false;
    return claimed == null or claimed.? == hi;
}

test "manifest coverage: random entry sets agree with a counting oracle" {
    var prng = std.Random.DefaultPrng.init(0xc0e);
    const r = prng.random();
    var entries: [12]man.Entry = undefined;
    var oks: usize = 0;
    for (0..40000) |_| {
        const n = r.uintAtMost(usize, entries.len);
        if (r.boolean()) {
            // Contiguous partition of [s, e), shuffled, then maybe mutated.
            var cursor: u64 = r.uintLessThan(u64, 8);
            for (entries[0..n]) |*e| {
                const w = 1 + r.uintLessThan(u64, 4);
                e.* = entry(cursor, cursor + w);
                cursor += w;
            }
            r.shuffle(man.Entry, entries[0..n]);
            if (n > 0 and r.uintLessThan(u8, 3) == 0) {
                const i = r.uintLessThan(usize, n);
                if (r.boolean()) entries[i].sequence_end_exclusive += 1 else entries[i].sequence_start -|= 1;
                if (entries[i].sequence_start >= entries[i].sequence_end_exclusive) entries[i].sequence_start = entries[i].sequence_end_exclusive - 1;
            }
        } else for (entries[0..n]) |*e| {
            const s = r.uintLessThan(u64, 48);
            e.* = entry(s, s + 1 + r.uintLessThan(u64, 6));
        }
        var hi: u64 = 0;
        for (entries[0..n]) |e| hi = @max(hi, e.sequence_end_exclusive);
        const claimed: ?u64 = switch (r.uintLessThan(u8, 4)) {
            0 => null,
            1 => hi + 1,
            2 => hi -| 1,
            else => hi,
        };
        const want = oracle(entries[0..n], claimed);
        const got = if (man.validateCoverage(entries[0..n], claimed)) |_| true else |err| blk: {
            try testing.expect(err == error.Overlap or err == error.CoverageGap);
            break :blk false;
        };
        if (want != got) {
            std.debug.print("n={d} claimed={?d} want={} got={}\n", .{ n, claimed, want, got });
            return error.TestUnexpectedResult;
        }
        if (got) oks += 1;
    }
    try testing.expect(oks > 1000);
}

test "manifest coverage: entry ranges, empty manifests, cap and extremes" {
    try man.validateCoverage(&.{}, null);
    try man.validateCoverage(&.{}, 0);
    try testing.expectError(error.CoverageGap, man.validateCoverage(&.{}, 1));
    var bad = entry(3, 3);
    try testing.expectError(error.InvalidEntryRange, man.validateCoverage(&.{bad}, null));
    bad = entry(4, 3);
    try testing.expectError(error.InvalidEntryRange, man.validateCoverage(&.{ entry(0, 4), bad }, 4));
    bad = entry(0, 4);
    bad.event_time_end_ms = bad.event_time_start_ms;
    try testing.expectError(error.InvalidEntryRange, man.validateCoverage(&.{bad}, 4));
    bad.event_time_start_ms = std.math.maxInt(i64);
    bad.event_time_end_ms = std.math.minInt(i64);
    try testing.expectError(error.InvalidEntryRange, man.validateCoverage(&.{bad}, 4));
    const max = std.math.maxInt(u64);
    try man.validateCoverage(&.{ entry(max - 1, max), entry(0, max - 1) }, max);
    try man.validateCoverage(&.{entry(5, 9)}, 9);
    try testing.expectError(error.CoverageGap, man.validateCoverage(&.{entry(5, 9)}, 4));
    try testing.expectError(error.Overlap, man.validateCoverage(&.{ entry(0, 2), entry(0, 2) }, 2));
    try testing.expectError(error.Overlap, man.validateCoverage(&.{ entry(0, 3), entry(2, 4) }, null));
    try testing.expectError(error.CoverageGap, man.validateCoverage(&.{ entry(0, 2), entry(3, 4) }, null));
    // Exactly the cap is fine; one more is refused without overrunning the index buffer.
    var many: [man.max_entries + 1]man.Entry = undefined;
    for (&many, 0..) |*e, i| e.* = entry(i, i + 1);
    std.mem.reverse(man.Entry, many[0..man.max_entries]);
    try man.validateCoverage(many[0..man.max_entries], man.max_entries);
    try testing.expectError(error.TooManyEntries, man.validateCoverage(&many, null));
}
