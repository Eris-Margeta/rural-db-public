const std = @import("std");
const wire = @import("service/peer_objects.zig");
const media = @import("storage/large_object.zig");
const arena = @import("storage/arena.zig");

const e = std.testing;
const unit = media.min_part_size;
const zeroes = [_]u8{0} ** unit;
const ref_bytes = wire.want_bytes - 4 * @sizeOf(u64);

fn reference(length: u64) wire.Ref {
    return .{
        .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
        .root = arena.blake3Multihash("root"),
        .generation = 0x1122334455667788,
        .length = length,
        .part_size = unit,
        .raw_blake3 = @splat(4),
        .class = .media,
    };
}

test "RLO1 transfer Want canonical little-endian whole last part" {
    const want: wire.Want = .{
        .ref = reference(@as(u64, unit) * media.fanout + 13),
        .index = media.fanout,
        .visits = 3,
        .bytes = 0x8877665544332211,
    };
    var out: [wire.want_bytes]u8 = undefined;
    const raw = try want.encode(&out);
    try e.expectEqual(2, raw[0]);
    try e.expectEqualSlices(u8, "\x88\x77\x66\x55\x44\x33\x22\x11", raw[83..91]);
    try e.expectEqualSlices(u8, "\x00\x00\x08\x00\x00\x00\x00\x00", raw[ref_bytes..][0..8]);
    try e.expectEqualSlices(u8, "\x0d\x00\x08\x00\x00\x00\x00\x00", raw[ref_bytes + 8 ..][0..8]);
    try e.expectEqualDeep(want, try wire.Want.decode(raw));
    try e.expectError(error.BufferTooSmall, want.encode(out[0 .. out.len - 1]));
    try e.expectError(error.Malformed, wire.Want.decode(raw[0 .. raw.len - 1]));
    try e.expectError(error.Malformed, wire.Want.decode(&(out ++ [_]u8{0})));

    var bad = want;
    bad.ref.length = 0;
    try bad.ref.validate(); // The empty object exists but has no transferable part.
    try e.expectError(error.Malformed, bad.encode(&out));
    bad = want;
    bad.index = std.math.maxInt(u64);
    try e.expectError(error.Malformed, bad.encode(&out));
    bad = want;
    bad.visits = 0;
    try e.expectError(error.Malformed, bad.encode(&out));
    bad = want;
    bad.bytes = 0;
    try e.expectError(error.Malformed, bad.encode(&out));

    const before = try want.encode(&out);
    for ([_]usize{ 0, 49, ref_bytes - 1, ref_bytes, ref_bytes + 8 }) |offset| {
        var changed = before[0..wire.want_bytes].*;
        changed[offset] ^= 0xff;
        try e.expectError(error.Malformed, wire.Want.decode(&changed));
    }
    var changed = before[0..wire.want_bytes].*;
    @memset(changed[83..91], 0);
    try e.expectError(error.Malformed, wire.Want.decode(&changed));
}

test "RLO1 transfer source identity binds every descriptor field" {
    const ref = reference(unit);
    const changes: wire.Ref = .{
        .scope = .{ .store_id = @splat(9), .tenant_id = @splat(8), .domain_id = @splat(7) },
        .root = arena.blake3Multihash("other root"),
        .generation = ref.generation + 1,
        .length = ref.length + 1,
        .part_size = 2 * ref.part_size,
        .raw_blake3 = @splat(9),
        .class = .file,
    };
    inline for (std.meta.fields(wire.Ref)) |field| {
        var changed = ref;
        @field(changed, field.name) = @field(changes, field.name);
        try changed.validate();
        try e.expect(!std.mem.eql(u8, &ref.identity(), &changed.identity()));
    }
}

test "RLO1 transfer Part borrows a partial right spine and refuses malformed data" {
    const payload = "verified leaf";
    const address = arena.blake3Multihash(payload);
    const logical_len = @as(u64, unit) * media.fanout + payload.len;
    var right: [media.max_page_bytes]u8 = undefined;
    const right_page = try media.encode(&right, .{ .level = 0, .part_size = unit, .length = payload.len }, &.{address}, .nonroot);
    var root: [media.max_page_bytes]u8 = undefined;
    const root_page = try media.encode(&root, .{ .level = 1, .part_size = unit, .length = logical_len }, &.{ arena.blake3Multihash("left"), arena.blake3Multihash(right_page) }, .root);
    var ref = reference(logical_len);
    ref.root = arena.blake3Multihash(root_page);
    const part: wire.Part = .{ .ref = ref, .index = media.fanout, .address = address, .pages = &.{ root_page, right_page }, .payload = payload };
    var out: [1024]u8 = undefined;
    const raw = try part.encode(&out);
    var scratch: [wire.max_pages][]const u8 = undefined;
    const decoded = try wire.Part.decode(raw, &scratch);
    try e.expectEqualDeep(part, decoded);
    try e.expectEqualSlices(u8, &.{ 2, 1, 0 }, raw[ref_bytes..][0..3]);
    try e.expectEqual(@intFromPtr(&scratch[0]), @intFromPtr(decoded.pages.ptr));
    try e.expectEqual(@intFromPtr(raw.ptr + raw.len - payload.len), @intFromPtr(decoded.payload.ptr));
    try e.expectError(error.BufferTooSmall, part.encode(out[0 .. raw.len - 1]));
    try e.expectError(error.Malformed, wire.Part.decode(raw[0 .. raw.len - 1], &scratch));

    const address_at = ref_bytes + 3;
    const page_at = address_at + 34 + 1 + 8 + 4 + 2;
    for ([_]usize{
        ref_bytes, // number of parents
        ref_bytes + 1, // child index
        address_at, // multihash type
        address_at + 4, // leaf hash differs from parent pointer
        address_at + 34, // leaf type
        address_at + 35, // unaligned offset
        address_at + 43, // payload length
        page_at - 2, // page length prefix
        page_at + 4, // page level
    }) |offset| {
        var changed: [1024]u8 = undefined;
        @memcpy(changed[0..raw.len], raw);
        changed[offset] ^= 1;
        try e.expectError(error.Malformed, wire.Part.decode(changed[0..raw.len], &scratch));
    }
    out[raw.len] = 0;
    try e.expectError(error.Malformed, wire.Part.decode(out[0 .. raw.len + 1], &scratch));

    var malformed = part;
    malformed.pages = &.{ right_page, root_page };
    try e.expectError(error.Malformed, malformed.encode(&out));
    malformed = part;
    malformed.payload = payload[1..];
    try e.expectError(error.Malformed, malformed.encode(&out));
}

test "RLO1 transfer largest logical range uses eight proof pages without overflow" {
    const total = std.math.maxInt(u64);
    const index = (total - 1) / @as(u64, unit);
    const offset = index * @as(u64, unit);
    const final_bytes = total - offset;
    const payload = zeroes[0..final_bytes];
    const address = arena.blake3Multihash(payload);
    const level = try media.rootLevel(unit, total);
    try e.expectEqual(7, level);
    var buffer: [wire.max_pages][media.max_page_bytes]u8 = undefined;
    var pages: [wire.max_pages][]const u8 = undefined;
    var length: u64 = total;
    var within: u64 = offset;
    for (0..@as(usize, level) + 1) |i| {
        const height: u8 = level - @as(u8, @intCast(i));
        const shift: u6 = @intCast(@as(u16, height) * 7);
        const span = @as(u64, unit) << shift;
        const count: usize = @intCast(1 + (length - 1) / span);
        const entries: [media.fanout]media.Hash = @splat(address);
        pages[i] = try media.encode(&buffer[i], .{ .level = height, .part_size = unit, .length = length }, entries[0..count], if (i == 0) .root else .nonroot);
        const base = (within / span) * span;
        length = @min(length - base, span);
        within -= base;
    }
    const ref = reference(total);
    var want_storage: [wire.want_bytes]u8 = undefined;
    const want: wire.Want = .{ .ref = ref, .index = index, .visits = 9, .bytes = final_bytes };
    try e.expectEqualDeep(want, try wire.Want.decode(try want.encode(&want_storage)));

    const part: wire.Part = .{ .ref = ref, .index = index, .address = address, .pages = pages[0..8], .payload = payload };
    var out: [8 * media.max_page_bytes + unit + 1024]u8 = undefined;
    const raw = try part.encode(&out);
    var scratch: [wire.max_pages][]const u8 = undefined;
    try e.expectEqualDeep(part, try wire.Part.decode(raw, &scratch));
    var extra = part;
    extra.pages = pages[0..9];
    try e.expectError(error.Malformed, extra.encode(&out));
}
