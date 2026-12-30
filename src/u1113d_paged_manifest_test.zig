//! Property and hostile suite for src/storage/paged_manifest.zig (fixed
//! 256-byte root descriptor codec, limits validation and admission).
//! Pure buffers, no IO. Root test file at src/ so relative imports stay inside
//! the module path (precedent: src/vector_binding_root_test.zig); does NOT
//! import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_paged_manifest_test.zig
const std = @import("std");
const testing = std.testing;
const pm = @import("storage/paged_manifest.zig");
const pc = @import("storage/paged_cache.zig");

const page_size: u64 = pc.page_size;
const umax = std.math.maxInt(u64);

/// Test-local writer of the documented layout that skips validation, so a
/// hostile manifest can be sealed with a correct digest.
fn rawEncode(m: pm.Manifest) [pm.encoded_size]u8 {
    var b: [pm.encoded_size]u8 = @splat(0);
    @memcpy(b[0..8], pm.magic);
    std.mem.writeInt(u32, b[8..12], pm.format_version, .little);
    std.mem.writeInt(u32, b[12..16], pc.page_size, .little);
    @memcpy(b[16..32], &m.root.store_id);
    @memcpy(b[32..48], &m.root.incarnation);
    const values = [_]u64{ m.root.generation, m.root.branch_id, m.root.head, m.root.sequence, m.root.receipt_epoch, m.root.receipt_floor, m.records, m.file_bytes };
    for (values, 0..) |v, i| std.mem.writeInt(u64, b[48 + i * 8 ..][0..8], v, .little);
    @memcpy(b[112..144], &m.root.digest);
    std.mem.writeInt(u32, b[144..148], m.limits.max_key_bytes, .little);
    std.mem.writeInt(u32, b[148..152], m.limits.max_value_bytes, .little);
    std.mem.writeInt(u64, b[152..160], m.limits.max_records, .little);
    std.mem.writeInt(u64, b[160..168], m.limits.max_file_bytes, .little);
    std.mem.writeInt(u64, b[168..176], m.limits.max_read_bytes, .little);
    std.mem.writeInt(u64, b[176..184], m.limits.max_write_bytes, .little);
    std.mem.writeInt(u64, b[184..192], m.root.receipt_sequence_floor, .little);
    reseal(&b);
    return b;
}

fn reseal(b: *[pm.encoded_size]u8) void {
    std.crypto.hash.sha2.Sha256.hash(b[0..224], b[224..256], .{});
}

fn expectedFileBytes(records: u64, limits: pm.Limits) !u64 {
    const slots = try std.math.mul(u64, records, try limits.slotPages());
    return std.math.mul(u64, slots + 1, page_size);
}

fn nonZeroId(r: std.Random) [16]u8 {
    var id: [16]u8 = undefined;
    r.bytes(&id);
    id[r.uintLessThan(usize, 16)] |= 1;
    return id;
}

fn randomLimits(r: std.Random) pm.Limits {
    return .{
        .max_key_bytes = 1 + r.uintLessThan(u32, pc.payload_size - 16),
        .max_value_bytes = 1 + r.uintLessThan(u32, 8 * 1024 * 1024),
        .max_records = 1 + r.uintLessThan(u64, 1 << 20),
        .max_file_bytes = page_size, // raised by randomValid once file_bytes is known
        .max_read_bytes = page_size + r.uintAtMost(u64, umax - page_size),
        .max_write_bytes = page_size + r.uintAtMost(u64, umax - page_size),
    };
}

fn randomValid(r: std.Random) !pm.Manifest {
    var limits = randomLimits(r);
    const records = r.uintAtMost(u64, @min(limits.max_records, 4096));
    const file_bytes = try expectedFileBytes(records, limits);
    limits.max_file_bytes = file_bytes + r.uintAtMost(u64, std.math.maxInt(i64) - file_bytes);
    const sequence = r.int(u64);
    const epoch = 1 + r.uintAtMost(u64, umax - 1);
    var digest: [32]u8 = undefined;
    r.bytes(&digest);
    const seq_floor = if (sequence != umax and r.uintLessThan(u8, 4) == 0) sequence + 1 else 1 + r.uintAtMost(u64, @max(sequence, 1) - 1);
    return .{
        .root = .{
            .store_id = nonZeroId(r),
            .incarnation = nonZeroId(r),
            .generation = 1 + r.uintAtMost(u64, umax - 1),
            .digest = digest,
            .branch_id = 1 + r.uintAtMost(u64, umax - 1),
            .head = r.uintAtMost(u64, sequence),
            .sequence = sequence,
            .receipt_epoch = epoch,
            .receipt_floor = 1 + r.uintAtMost(u64, epoch - 1),
            .receipt_sequence_floor = if (sequence == 0) 1 else seq_floor,
        },
        .records = records,
        .file_bytes = file_bytes,
        .limits = limits,
    };
}

fn baseManifest() !pm.Manifest {
    const limits: pm.Limits = .{};
    return .{
        .root = .{ .store_id = @splat(1), .incarnation = @splat(2), .generation = 1, .digest = @splat(3), .branch_id = 1, .head = 4, .sequence = 5, .receipt_epoch = 2, .receipt_floor = 1 },
        .records = 3,
        .file_bytes = try expectedFileBytes(3, limits),
        .limits = limits,
    };
}

test "paged manifest: random valid manifests round-trip and match the raw layout" {
    var prng = std.Random.DefaultPrng.init(0x9a6e);
    const r = prng.random();
    for (0..4000) |_| {
        const m = try randomValid(r);
        const bytes = try pm.encode(m);
        try testing.expectEqualSlices(u8, &rawEncode(m), &bytes);
        const back = try pm.decode(&bytes);
        try testing.expectEqual(m, back);
        try testing.expectEqualSlices(u8, &bytes, &(try pm.encode(back)));
    }
}

test "paged manifest: every single-bit flip is refused" {
    var prng = std.Random.DefaultPrng.init(0xb17f);
    const r = prng.random();
    for (0..8) |_| {
        const good = try pm.encode(try randomValid(r));
        for (0..pm.encoded_size * 8) |bit| {
            var b = good;
            b[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            const want: anyerror = if (bit / 8 < 16) error.UnsupportedFormat else error.InvalidManifest;
            try testing.expectError(want, pm.decode(&b));
        }
    }
}

test "paged manifest: hostile header and reserved bytes are refused even when resealed" {
    const good = try pm.encode(try baseManifest());
    const Patch = struct { at: usize, byte: u8, err: anyerror };
    const patches = [_]Patch{
        .{ .at = 0, .byte = 'r', .err = error.UnsupportedFormat },
        .{ .at = 7, .byte = '2', .err = error.UnsupportedFormat },
        .{ .at = 8, .byte = 2, .err = error.UnsupportedFormat },
        .{ .at = 11, .byte = 1, .err = error.UnsupportedFormat },
        .{ .at = 12, .byte = 1, .err = error.UnsupportedFormat },
        .{ .at = 13, .byte = 0x20, .err = error.UnsupportedFormat },
        .{ .at = 192, .byte = 1, .err = error.InvalidManifest },
        .{ .at = 223, .byte = 0x80, .err = error.InvalidManifest },
    };
    for (patches) |p| {
        var b = good;
        b[p.at] = p.byte;
        reseal(&b);
        try testing.expectError(p.err, pm.decode(&b));
    }
}

test "paged manifest: hostile fields are refused by encode and by decode of a resealed buffer" {
    const base = try baseManifest();
    const Case = struct { m: pm.Manifest, err: anyerror };
    var cases: [22]Case = undefined;
    for (&cases) |*c| c.* = .{ .m = base, .err = error.InvalidManifest };
    cases[0].m.root.store_id = @splat(0);
    cases[1].m.root.incarnation = @splat(0);
    cases[2].m.root.generation = 0;
    cases[3].m.root.branch_id = 0;
    cases[4].m.root.receipt_floor = 0;
    cases[5].m.root.receipt_floor = 3; // > epoch 2
    cases[6].m.root.receipt_sequence_floor = 0;
    cases[7].m.root.receipt_sequence_floor = 7; // > sequence + 1
    cases[8].m.root.head = 6; // > sequence
    cases[9].m.records = base.limits.max_records + 1;
    cases[10].m.file_bytes = base.file_bytes + 1;
    cases[11].m.file_bytes = base.file_bytes - page_size;
    cases[12].m.limits.max_file_bytes = base.file_bytes - 1;
    cases[13].m.limits.max_key_bytes = 0;
    cases[13].err = error.InvalidLimits;
    cases[14].m.limits.max_key_bytes = pc.payload_size - 15;
    cases[14].err = error.InvalidLimits;
    cases[15].m.limits.max_value_bytes = 8 * 1024 * 1024 + 1;
    cases[15].err = error.InvalidLimits;
    cases[16].m.limits.max_records = 0;
    cases[16].err = error.InvalidLimits;
    cases[17].m.limits.max_file_bytes = page_size - 1;
    cases[17].err = error.InvalidLimits;
    cases[18].m.limits.max_file_bytes = @as(u64, std.math.maxInt(i64)) + 1;
    cases[18].err = error.InvalidLimits;
    cases[19].m.limits.max_read_bytes = page_size - 1;
    cases[19].err = error.InvalidLimits;
    cases[20].m.limits.max_write_bytes = 0;
    cases[20].err = error.InvalidLimits;
    // records * slotPages overflows u64: typed refusal, never a wrap.
    cases[21].m.records = umax;
    cases[21].m.limits.max_records = umax;
    cases[21].err = error.Overflow;
    for (cases) |c| {
        try testing.expectError(c.err, pm.encode(c.m));
        try testing.expectError(c.err, pm.decode(&rawEncode(c.m)));
    }
    // Edge values that must stay accepted.
    var edge = base;
    edge.root.receipt_sequence_floor = edge.root.sequence + 1;
    edge.root.head = edge.root.sequence;
    edge.root.receipt_floor = edge.root.receipt_epoch;
    _ = try pm.decode(&try pm.encode(edge));
    edge.root.sequence = umax;
    edge.root.head = umax;
    edge.root.receipt_sequence_floor = umax;
    _ = try pm.decode(&try pm.encode(edge));
    edge.root.receipt_sequence_floor = 1;
    edge.records = 0;
    edge.file_bytes = page_size;
    _ = try pm.decode(&try pm.encode(edge));
    edge.limits.max_key_bytes = pc.payload_size - 16;
    edge.limits.max_value_bytes = 8 * 1024 * 1024;
    edge.limits.max_file_bytes = std.math.maxInt(i64);
    edge.limits.max_read_bytes = page_size;
    edge.limits.max_write_bytes = page_size;
    _ = try pm.decode(&try pm.encode(edge));
}

test "paged manifest: random 256-byte buffers never panic; accepted ones are canonical" {
    var prng = std.Random.DefaultPrng.init(0x2561);
    const r = prng.random();
    var accepted: usize = 0;
    for (0..30000) |i| {
        var b: [pm.encoded_size]u8 = undefined;
        if (i % 2 == 0) {
            r.bytes(&b);
            reseal(&b);
        } else {
            // Plausible: valid prefix, random body fields, zero reserved, resealed.
            b = try pm.encode(try randomValid(r));
            const at = 16 + r.uintLessThan(usize, 192 - 16);
            b[at] = r.int(u8);
            reseal(&b);
        }
        const m = pm.decode(&b) catch continue;
        accepted += 1;
        try testing.expectEqualSlices(u8, &b, &(try pm.encode(m)));
    }
    try testing.expect(accepted > 0);
}

test "paged manifest: slotPages is the exact page ceiling and admit is per-field monotone" {
    var prng = std.Random.DefaultPrng.init(0xad17);
    const r = prng.random();
    try testing.expectError(error.InvalidLimits, (pm.Limits{ .max_key_bytes = 0 }).slotPages());
    for (0..5000) |_| {
        var l = randomLimits(r);
        l.max_file_bytes = page_size + r.uintAtMost(u64, std.math.maxInt(i64) - page_size);
        const pages = try l.slotPages();
        const need = 16 + @as(u64, l.max_key_bytes) + l.max_value_bytes;
        try testing.expect(pages * pc.payload_size >= need);
        try testing.expect((pages - 1) * pc.payload_size < need);
        try l.admit(l);
        // A trusted profile at least as large admits; any one larger field refuses.
        var trusted = l;
        trusted.max_records +|= r.uintAtMost(u64, 10);
        try l.admit(trusted);
        var over = l;
        switch (r.uintLessThan(u8, 6)) {
            0 => over.max_key_bytes = if (l.max_key_bytes < pc.payload_size - 16) l.max_key_bytes + 1 else continue,
            1 => over.max_value_bytes = if (l.max_value_bytes < 8 * 1024 * 1024) l.max_value_bytes + 1 else continue,
            2 => over.max_records = if (l.max_records < umax) l.max_records + 1 else continue,
            3 => over.max_file_bytes = if (l.max_file_bytes < std.math.maxInt(i64)) l.max_file_bytes + 1 else continue,
            4 => over.max_read_bytes = if (l.max_read_bytes < umax) l.max_read_bytes + 1 else continue,
            else => over.max_write_bytes = if (l.max_write_bytes < umax) l.max_write_bytes + 1 else continue,
        }
        try testing.expectError(error.ProfileLimit, over.admit(l));
        // Invalid on either side is InvalidLimits, not ProfileLimit.
        var bad = l;
        bad.max_records = 0;
        try testing.expectError(error.InvalidLimits, bad.admit(l));
        try testing.expectError(error.InvalidLimits, l.admit(bad));
    }
}
