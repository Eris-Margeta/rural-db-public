//! Property and hostile suite for src/storage/nm2_catalog_codec.zig (NM2
//! catalog summary and branch row codecs). Pure: no IO, no allocation.
//! Root test file at src/ so relative imports stay inside the module path
//! (precedent: src/vector_binding_root_test.zig); does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_nm2_catalog_codec_test.zig
const std = @import("std");
const testing = std.testing;
const codec = @import("storage/nm2_catalog_codec.zig");

const Summary = codec.Summary;
const BranchRow = codec.BranchRow;
const RootId = codec.RootId;

fn rootFor(receipt_count: u64, head: u64) RootId {
    return .{
        .store_id = @splat(0x11),
        .incarnation = @splat(0x22),
        .generation = 7,
        .digest = @splat(0x33),
        .branch_id = 1,
        .head = head,
        .sequence = receipt_count,
        .receipt_epoch = 1,
        .receipt_floor = 1,
        .receipt_sequence_floor = 1,
    };
}

fn randomSummary(r: std.Random) Summary {
    const receipts = r.uintAtMost(u64, 128);
    const branch_cap = @min(receipts + 1, codec.max_branches);
    return .{
        .data_records = r.int(u64),
        .receipt_count = receipts,
        .branch_count = 1 + r.uintAtMost(u64, branch_cap - 1),
    };
}

/// Write raw words and reseal the digest: an attacker who knows the format.
fn forge(words: [5]u64) [codec.summary_size]u8 {
    var out: [codec.summary_size]u8 = @splat(0);
    @memcpy(out[0..8], "RURALNM2");
    std.mem.writeInt(u32, out[8..12], 2, .little);
    for (words, 0..) |w, i| std.mem.writeInt(u64, out[16 + i * 8 ..][0..8], w, .little);
    reseal(&out);
    return out;
}

fn reseal(b: *[codec.summary_size]u8) void {
    std.crypto.hash.sha2.Sha256.hash(b[0..224], b[224..256], .{});
}

test "summary: random valid summaries round-trip exactly" {
    var prng = std.Random.DefaultPrng.init(0x4e4d32);
    const r = prng.random();
    for (0..2000) |_| {
        const s = randomSummary(r);
        const bytes = try codec.encodeSummary(s);
        const root = rootFor(s.receipt_count, r.uintAtMost(u64, s.receipt_count));
        const back = try codec.decodeSummary(&bytes, root, 128, codec.max_branches);
        try testing.expectEqual(s, back);
        // Encoding is deterministic.
        try testing.expectEqualSlices(u8, &bytes, &(try codec.encodeSummary(back)));
    }
}

test "summary: every single-bit flip is refused" {
    const s: Summary = .{ .data_records = 42, .receipt_count = 9, .branch_count = 3 };
    const good = try codec.encodeSummary(s);
    const root = rootFor(9, 9);
    _ = try codec.decodeSummary(&good, root, 128, 128);
    for (0..codec.summary_size * 8) |bit| {
        var b = good;
        b[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        if (codec.decodeSummary(&b, root, 128, 128)) |_| {
            std.debug.print("bit {d} accepted\n", .{bit});
            return error.TestUnexpectedResult;
        } else |err| switch (err) {
            error.UnsupportedFormat, error.UnsupportedCatalogVersion, error.InvalidMetadata => {},
            else => return err,
        }
    }
}

test "summary: wrong lengths and truncations are UnsupportedFormat" {
    const good = try codec.encodeSummary(.{});
    const root = rootFor(0, 0);
    _ = try codec.decodeSummary(&good, root, 0, 1);
    var big: [512]u8 = @splat(0);
    @memcpy(big[0..256], &good);
    for (0..big.len + 1) |len| {
        if (len == codec.summary_size) continue;
        try testing.expectError(error.UnsupportedFormat, codec.decodeSummary(big[0..len], root, 128, 128));
    }
    var v = good;
    std.mem.writeInt(u32, v[8..12], 1, .little);
    try testing.expectError(error.UnsupportedCatalogVersion, codec.decodeSummary(&v, root, 128, 128));
}

test "summary: resealed nonzero padding is still refused" {
    const root = rootFor(0, 0);
    for ([_]usize{ 12, 13, 15, 56, 100, 223 }) |at| {
        var b = try codec.encodeSummary(.{});
        b[at] = 0x80;
        reseal(&b);
        try testing.expectError(error.InvalidMetadata, codec.decodeSummary(&b, root, 128, 128));
    }
}

test "summary: resealed hostile counts and contexts are refused by kind" {
    const root0 = rootFor(0, 0);
    const Case = struct { words: [5]u64, root: RootId, err: anyerror };
    const max = std.math.maxInt(u64);
    const cases = [_]Case{
        .{ .words = .{ 2, 1, 0, 0, 1 }, .root = root0, .err = error.UnsupportedCatalogProfile },
        .{ .words = .{ 1, 0, 0, 0, 1 }, .root = root0, .err = error.UnsupportedCatalogProfile },
        .{ .words = .{ max, max, 0, 0, 1 }, .root = root0, .err = error.UnsupportedCatalogProfile },
        .{ .words = .{ 1, 1, 0, 129, 1 }, .root = rootFor(129, 0), .err = error.InvalidMetadata },
        .{ .words = .{ 1, 1, 0, max, 1 }, .root = rootFor(max, 0), .err = error.InvalidMetadata },
        .{ .words = .{ 1, 1, 0, 0, 0 }, .root = root0, .err = error.InvalidMetadata },
        .{ .words = .{ 1, 1, 0, 0, 2 }, .root = root0, .err = error.InvalidMetadata },
        .{ .words = .{ 1, 1, 0, 128, 129 }, .root = rootFor(128, 0), .err = error.InvalidMetadata },
        .{ .words = .{ 1, 1, 0, 3, max }, .root = rootFor(3, 0), .err = error.InvalidMetadata },
        // receipt_count must equal the root sequence.
        .{ .words = .{ 1, 1, 0, 3, 1 }, .root = rootFor(4, 0), .err = error.InvalidMetadata },
    };
    for (cases) |c| {
        const b = forge(c.words);
        try testing.expectError(c.err, codec.decodeSummary(&b, c.root, 128, 128));
    }
}

test "summary: root profile, head and capacity limits" {
    const b = try codec.encodeSummary(.{ .receipt_count = 5, .branch_count = 4 });
    var r = rootFor(5, 5);
    _ = try codec.decodeSummary(&b, r, 5, 4);
    try testing.expectError(error.InvalidMetadata, codec.decodeSummary(&b, r, 4, 4));
    try testing.expectError(error.CatalogCapacity, codec.decodeSummary(&b, r, 5, 3));
    try testing.expectError(error.CatalogCapacity, codec.decodeSummary(&b, r, 5, 0));
    r.head = 6;
    try testing.expectError(error.InvalidMetadata, codec.decodeSummary(&b, r, 128, 128));
    r = rootFor(5, 5);
    r.branch_id = 2;
    try testing.expectError(error.InvalidMetadata, codec.decodeSummary(&b, r, 128, 128));
    inline for (.{ "receipt_epoch", "receipt_floor", "receipt_sequence_floor" }) |field| {
        for ([_]u64{ 0, 2, std.math.maxInt(u64) }) |v| {
            r = rootFor(5, 5);
            @field(r, field) = v;
            try testing.expectError(error.UnsupportedCatalogProfile, codec.decodeSummary(&b, r, 128, 128));
        }
    }
}

test "summary: encode refuses what decode would refuse on counts" {
    const max = std.math.maxInt(u64);
    const bad = [_]Summary{
        .{ .context = .{ .authorization_epoch = 2, .catalog_version = 1 } },
        .{ .context = .{ .authorization_epoch = 1, .catalog_version = 0 } },
        .{ .receipt_count = 129, .branch_count = 1 },
        .{ .receipt_count = max, .branch_count = 1 },
        .{ .branch_count = 0 },
        .{ .receipt_count = 0, .branch_count = 2 },
        .{ .receipt_count = 128, .branch_count = 129 },
    };
    for (bad) |s| {
        if (codec.encodeSummary(s)) |_| return error.TestUnexpectedResult else |_| {}
    }
}

test "summary: random resealed bodies either refuse or decode canonically" {
    var prng = std.Random.DefaultPrng.init(0xc0dec);
    const r = prng.random();
    var accepted: usize = 0;
    for (0..20000) |_| {
        var words: [5]u64 = undefined;
        for (&words) |*w| w.* = switch (r.uintLessThan(u8, 4)) {
            0 => r.int(u64),
            1 => r.uintAtMost(u64, 3),
            2 => r.uintAtMost(u64, 130),
            else => std.math.maxInt(u64) - r.uintAtMost(u64, 2),
        };
        const b = forge(words);
        const root = rootFor(words[3], r.uintAtMost(u64, 2));
        const s = codec.decodeSummary(&b, root, 128, 128) catch continue;
        accepted += 1;
        try testing.expectEqualSlices(u8, &b, &(try codec.encodeSummary(s)));
    }
    try testing.expect(accepted > 0);
}

fn randomBranch(r: std.Random) BranchRow {
    const deleted = r.boolean();
    if (r.uintLessThan(u8, 4) == 0) {
        const head = r.int(u64);
        return .{ .id = 1, .head = head, .records = if (head == 0 or deleted) 0 else r.int(u64), .deleted = deleted };
    }
    const id = 2 + r.uintAtMost(u64, std.math.maxInt(u64) - 2);
    var parent = 1 + r.uintAtMost(u64, std.math.maxInt(u64) - 1);
    if (parent == id) parent = 1;
    const created = 1 + r.uintAtMost(u64, std.math.maxInt(u64) - 1);
    return .{
        .id = id,
        .parent = parent,
        .base_head = r.uintLessThan(u64, created),
        .created = created,
        .head = created + r.uintAtMost(u64, std.math.maxInt(u64) - created),
        .records = if (deleted) 0 else r.int(u64),
        .deleted = deleted,
    };
}

test "branch: random valid rows round-trip under their own key" {
    var prng = std.Random.DefaultPrng.init(0xb4a2c4);
    const r = prng.random();
    for (0..5000) |_| {
        const row = randomBranch(r);
        const bytes = try codec.encodeBranch(row);
        const key = codec.branchKey(row.id);
        try testing.expectEqual(row, try codec.decodeBranch(&key, &bytes));
        // Any other id's key is refused.
        const other = codec.branchKey(row.id +% 1);
        try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&other, &bytes));
    }
}

test "branch: keys are big-endian so byte order equals id order" {
    var prng = std.Random.DefaultPrng.init(0x6b6579);
    const r = prng.random();
    for (0..5000) |_| {
        const a = r.int(u64);
        const b = if (r.boolean()) r.int(u64) else a +% r.uintAtMost(u64, 3);
        const ka = codec.branchKey(a);
        const kb = codec.branchKey(b);
        try testing.expectEqual(@as(u8, 6), ka[0]);
        try testing.expectEqual(std.math.order(a, b), std.mem.order(u8, &ka, &kb));
    }
}

test "branch: hostile keys, lengths, magic and flag bytes" {
    const row: BranchRow = .{ .id = 5, .parent = 1, .base_head = 2, .created = 3, .head = 4, .records = 1 };
    const good = try codec.encodeBranch(row);
    const key = codec.branchKey(5);
    _ = try codec.decodeBranch(&key, &good);
    var big: [128]u8 = @splat(0);
    @memcpy(big[0..64], &good);
    for (0..big.len + 1) |len| {
        if (len == codec.branch_size) continue;
        try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&key, big[0..len]));
    }
    var long_key: [10]u8 = undefined;
    @memcpy(long_key[0..9], &key);
    long_key[9] = 0;
    try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&long_key, &good));
    try testing.expectError(error.InvalidMetadata, codec.decodeBranch(key[0..8], &good));
    try testing.expectError(error.InvalidMetadata, codec.decodeBranch("", &good));
    for (0..256) |tag| {
        if (tag == 6) continue;
        var k = key;
        k[0] = @intCast(tag);
        try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&k, &good));
    }
    for (0..8 * 8) |bit| { // magic
        var b = good;
        b[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try testing.expectError(if (bit / 8 == 7) error.UnsupportedCatalogVersion else error.InvalidMetadata, codec.decodeBranch(&key, &b));
    }
    for (2..256) |flag| {
        var b = good;
        b[56] = @intCast(flag);
        try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&key, &b));
    }
    for (57..64) |at| {
        var b = good;
        b[at] = 1;
        try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&key, &b));
    }
    // deleted flag with live records is refused; with zero records it decodes.
    var del = good;
    del[56] = 1;
    try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&key, &del));
    std.mem.writeInt(u64, del[48..56], 0, .little);
    try testing.expect((try codec.decodeBranch(&key, &del)).deleted);
}

test "branch: structural rules refused on both encode and decode" {
    const max = std.math.maxInt(u64);
    const bad = [_]BranchRow{
        .{ .id = 0 },
        .{ .id = 1, .created = 1, .head = 0 },
        .{ .id = 1, .parent = 2 },
        .{ .id = 1, .base_head = 1 },
        .{ .id = 1, .created = 1, .head = 1 },
        .{ .id = 1, .head = 0, .records = 1 },
        .{ .id = 1, .head = 3, .records = 1, .deleted = true },
        .{ .id = 2, .parent = 0, .base_head = 0, .created = 1, .head = 1 },
        .{ .id = 2, .parent = 2, .base_head = 0, .created = 1, .head = 1 },
        .{ .id = 2, .parent = 1, .base_head = 0, .created = 0, .head = 0 },
        .{ .id = 2, .parent = 1, .base_head = 1, .created = 1, .head = 1 },
        .{ .id = 2, .parent = 1, .base_head = max, .created = max, .head = max },
        .{ .id = 2, .parent = 1, .base_head = 0, .created = 5, .head = 4 },
        .{ .id = max, .parent = max, .base_head = 0, .created = 1, .head = 1 },
    };
    for (bad) |row| {
        try testing.expectError(error.InvalidMetadata, codec.encodeBranch(row));
        // Hand-built bytes with the same fields are refused on decode too.
        var b: [codec.branch_size]u8 = @splat(0);
        @memcpy(b[0..8], "RURALBR2");
        const words = [_]u64{ row.id, row.parent, row.base_head, row.created, row.head, row.records };
        for (words, 0..) |w, i| std.mem.writeInt(u64, b[8 + i * 8 ..][0..8], w, .little);
        b[56] = @intFromBool(row.deleted);
        const k = codec.branchKey(row.id);
        try testing.expectError(error.InvalidMetadata, codec.decodeBranch(&k, &b));
    }
}

test "branch: random hostile bytes either refuse or decode canonically" {
    var prng = std.Random.DefaultPrng.init(0x686f7374);
    const r = prng.random();
    var accepted: usize = 0;
    for (0..50000) |_| {
        var b: [codec.branch_size]u8 = @splat(0);
        @memcpy(b[0..8], "RURALBR2");
        for (0..6) |i| {
            const w: u64 = switch (r.uintLessThan(u8, 3)) {
                0 => r.int(u64),
                1 => r.uintAtMost(u64, 4),
                else => std.math.maxInt(u64) - r.uintAtMost(u64, 1),
            };
            std.mem.writeInt(u64, b[8 + i * 8 ..][0..8], w, .little);
        }
        b[56] = r.uintAtMost(u8, 2);
        if (r.uintLessThan(u8, 8) == 0) b[57 + r.uintLessThan(usize, 7)] = r.int(u8);
        const id = std.mem.readInt(u64, b[8..16], .little);
        const k = codec.branchKey(if (r.uintLessThan(u8, 16) == 0) r.int(u64) else id);
        const row = codec.decodeBranch(&k, &b) catch continue;
        accepted += 1;
        try testing.expectEqualSlices(u8, &b, &(try codec.encodeBranch(row)));
        try testing.expectEqualSlices(u8, &k, &codec.branchKey(row.id));
    }
    try testing.expect(accepted > 0);
}
