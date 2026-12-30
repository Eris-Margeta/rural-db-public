//! Property and hostile suite for the pure parts of
//! src/storage/paged_receipts.zig: the 128-byte receipt value codec and the
//! logical/sequence/identity key builders. Pure buffers, no IO. Root test file
//! at src/ so relative imports stay inside the module path (precedent:
//! src/vector_binding_root_test.zig); does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_paged_receipts_test.zig
const std = @import("std");
const testing = std.testing;
const pr = @import("storage/paged_receipts.zig");
const image = @import("engine/checkpoint_image.zig");

const Receipt = pr.Receipt;
const Kind = image.Kind;
const umax = std.math.maxInt(u64);

fn isControl(k: Kind) bool {
    return k == .advance_versions or k == .rotate_receipts;
}

/// Test-local writer of the layout that skips validation.
fn rawEncode(r: Receipt) [pr.encoded_size]u8 {
    var b: [pr.encoded_size]u8 = @splat(0);
    std.mem.writeInt(u64, b[0..8], r.receipt_epoch, .little);
    std.mem.writeInt(u64, b[8..16], r.sequence, .little);
    std.mem.writeInt(u64, b[16..24], r.branch_id, .little);
    std.mem.writeInt(u64, b[24..32], r.head, .little);
    @memcpy(b[32..48], &r.request_id);
    @memcpy(b[48..80], &r.request_hash);
    if (r.logical_request_hash) |h| {
        @memcpy(b[80..112], &h);
        b[113] = 1;
    }
    b[112] = @intFromEnum(r.kind);
    return b;
}

fn randomValid(r: std.Random) Receipt {
    const kinds = std.enums.values(Kind);
    const kind = kinds[r.uintLessThan(usize, kinds.len)];
    const sequence = 1 + r.uintAtMost(u64, umax - 1);
    var id: [16]u8 = undefined;
    r.bytes(&id);
    var hash: [32]u8 = undefined;
    r.bytes(&hash);
    var logical: [32]u8 = undefined;
    r.bytes(&logical);
    // A present all-zero logical hash is legal and must survive the flag byte.
    if (r.uintLessThan(u8, 16) == 0) logical = @splat(0);
    return .{
        .receipt_epoch = 1 + r.uintAtMost(u64, umax - 1),
        .sequence = sequence,
        .branch_id = if (isControl(kind)) 0 else 1 + r.uintAtMost(u64, umax - 1),
        .head = if (isControl(kind)) 0 else sequence,
        .kind = kind,
        .request_id = id,
        .request_hash = hash,
        .logical_request_hash = if (r.boolean()) logical else null,
    };
}

test "paged receipts: random valid receipts round-trip and match the raw layout" {
    var prng = std.Random.DefaultPrng.init(0x7ec1);
    const r = prng.random();
    for (0..20000) |_| {
        const rc = randomValid(r);
        const bytes = try pr.encode(rc);
        try testing.expectEqualSlices(u8, &rawEncode(rc), &bytes);
        const back = try pr.decode(&bytes);
        try testing.expectEqual(rc, back);
        try testing.expectEqualSlices(u8, &bytes, &(try pr.encode(back)));
    }
}

test "paged receipts: semantic violations are refused by encode and by decode" {
    const base: Receipt = .{ .receipt_epoch = 1, .sequence = 9, .branch_id = 4, .head = 9, .kind = .batch, .request_id = @splat(1), .request_hash = @splat(2), .logical_request_hash = null };
    const control: Receipt = .{ .receipt_epoch = 1, .sequence = 9, .branch_id = 0, .head = 0, .kind = .rotate_receipts, .request_id = @splat(1), .request_hash = @splat(2), .logical_request_hash = null };
    var cases: [10]Receipt = .{ base, base, base, base, base, control, control, control, control, control };
    cases[0].receipt_epoch = 0;
    cases[1].sequence = 0;
    cases[1].head = 0;
    cases[2].branch_id = 0; // data receipt without a branch
    cases[3].head = 8; // data head must equal sequence
    cases[4].head = 10;
    cases[5].branch_id = 1; // control receipt on a branch
    cases[6].head = 9; // control head must be zero
    cases[7].kind = .advance_versions;
    cases[7].head = 1;
    cases[8].receipt_epoch = 0;
    cases[9].sequence = 0;
    for (cases) |c| {
        try testing.expectError(error.InvalidReceipt, pr.encode(c));
        try testing.expectError(error.InvalidReceipt, pr.decode(&rawEncode(c)));
    }
    // Every data kind needs a branch; every control kind refuses one.
    for (std.enums.values(Kind)) |k| {
        var c = base;
        c.kind = k;
        if (isControl(k)) {
            try testing.expectError(error.InvalidReceipt, pr.encode(c));
            c.branch_id = 0;
            c.head = 0;
        }
        _ = try pr.decode(&try pr.encode(c));
    }
}

test "paged receipts: hostile framing bytes are refused" {
    const good = try pr.encode(.{ .receipt_epoch = 3, .sequence = 7, .branch_id = 2, .head = 7, .kind = .fork, .request_id = @splat(5), .request_hash = @splat(6), .logical_request_hash = null });
    _ = try pr.decode(&good);
    // Wrong lengths, both shorter and longer (no over-read, no partial accept).
    var long: [2 * pr.encoded_size]u8 = @splat(0);
    @memcpy(long[0..pr.encoded_size], &good);
    for (0..long.len + 1) |len| {
        if (len == pr.encoded_size) continue;
        try testing.expectError(error.InvalidReceipt, pr.decode(long[0..len]));
    }
    // Presence flag must be 0 or 1.
    for (2..256) |v| {
        var b = good;
        b[113] = @intCast(v);
        try testing.expectError(error.InvalidReceipt, pr.decode(&b));
    }
    // Reserved tail must be zero, every byte and every bit.
    for (114..128) |at| for (0..8) |bit| {
        var b = good;
        b[at] = @as(u8, 1) << @intCast(bit);
        try testing.expectError(error.InvalidReceipt, pr.decode(&b));
    };
    // Unknown kinds.
    for (0..256) |v| {
        if (std.enums.fromInt(Kind, @as(u8, @intCast(v))) != null) continue;
        var b = good;
        b[112] = @intCast(v);
        try testing.expectError(error.InvalidReceipt, pr.decode(&b));
    }
    // Absent logical hash with any nonzero hash byte is non-canonical.
    for (80..112) |at| {
        var b = good;
        b[at] = 0x40;
        try testing.expectError(error.InvalidReceipt, pr.decode(&b));
        b[113] = 1;
        const rc = try pr.decode(&b);
        try testing.expect(rc.logical_request_hash != null);
        try testing.expectEqualSlices(u8, &b, &(try pr.encode(rc)));
    }
}

test "paged receipts: random buffers never panic; accepted ones are canonical" {
    var prng = std.Random.DefaultPrng.init(0xb0f5);
    const r = prng.random();
    var accepted: usize = 0;
    for (0..40000) |i| {
        var b: [pr.encoded_size]u8 = undefined;
        if (i % 2 == 0) {
            r.bytes(&b);
        } else {
            b = try pr.encode(randomValid(r));
            const flips = 1 + r.uintLessThan(usize, 3);
            for (0..flips) |_| b[r.uintLessThan(usize, b.len)] ^= @as(u8, 1) << r.int(u3);
        }
        const rc = pr.decode(&b) catch continue;
        accepted += 1;
        try testing.expectEqualSlices(u8, &b, &(try pr.encode(rc)));
    }
    try testing.expect(accepted > 0);
}

test "paged receipts: key builders refuse bad input and keep numeric order" {
    var buf: [9 + pr.logical_key_capacity]u8 = undefined;
    const name = "a" ** pr.logical_key_capacity;
    try testing.expectError(error.LogicalKeyLimit, pr.logicalKey(0, "x", &buf));
    try testing.expectError(error.LogicalKeyLimit, pr.logicalKey(1, "", &buf));
    try testing.expectError(error.LogicalKeyLimit, pr.logicalKey(1, name ++ "a", &buf));
    try testing.expectError(error.BufferTooSmall, pr.logicalKey(1, "abc", buf[0..11]));
    const full = try pr.logicalKey(umax, name, &buf);
    try testing.expectEqual(@as(usize, 9 + pr.logical_key_capacity), full.len);
    try testing.expectEqual(@as(u8, 1), full[0]);
    try testing.expectEqualSlices(u8, &[_]u8{0xff} ** 8, full[1..9]);
    try testing.expectEqualSlices(u8, "abc", (try pr.logicalKey(1, "abc", buf[0..12]))[9..]);

    var prng = std.Random.DefaultPrng.init(0x4e75);
    const r = prng.random();
    for (0..20000) |_| {
        const a = r.int(u64);
        const b = r.int(u64);
        const ka = pr.sequenceKey(a);
        const kb = pr.sequenceKey(b);
        try testing.expectEqual(@as(u8, 2), ka[0]);
        try testing.expectEqual(std.math.order(a, b), std.mem.order(u8, &ka, &kb));
        var ida: [16]u8 = undefined;
        var idb: [16]u8 = undefined;
        r.bytes(&ida);
        r.bytes(&idb);
        const ea = if (r.boolean()) a else b;
        const ia = pr.identityKey(ea, ida);
        const ib = pr.identityKey(b, idb);
        try testing.expectEqual(@as(u8, 3), ia[0]);
        const want = switch (std.math.order(ea, b)) {
            .eq => std.mem.order(u8, &ida, &idb),
            else => |o| o,
        };
        try testing.expectEqual(want, std.mem.order(u8, &ia, &ib));
        // Logical keys of one family sort by branch first, then by name bytes.
        var la: [9 + 8]u8 = undefined;
        var lb: [9 + 8]u8 = undefined;
        var na: [8]u8 = undefined;
        r.bytes(&na);
        const ba = 1 + r.uintAtMost(u64, umax - 1);
        const bb = 1 + r.uintAtMost(u64, umax - 1);
        const ka2 = try pr.logicalKey(ba, &na, &la);
        const kb2 = try pr.logicalKey(bb, &na, &lb);
        try testing.expectEqual(std.math.order(ba, bb), std.mem.order(u8, ka2, kb2));
    }
    // Families never collide: tag bytes are distinct and fixed.
    try testing.expect(pr.sequenceKey(0)[0] != pr.identityKey(0, @splat(0))[0]);
    try testing.expect((try pr.logicalKey(1, "x", &buf))[0] < pr.sequenceKey(0)[0]);
}
