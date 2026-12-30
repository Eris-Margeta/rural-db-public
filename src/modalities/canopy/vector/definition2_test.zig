//! Canopy CV-01 tests: `rural.vector-definition/2` codec (definition2.zig) and the registry rows of the
//! Canopy domains (src/query/vector_formats.zig). The library is reached as @import("rural") (build.zig
//! testModule); the only relative import is this directory's own source for the declaration-text check.
//! Frozen bytes below were produced by an independent Python encoder (struct + hashlib), not by this codec.
const std = @import("std");
const rural = @import("rural");
const d2 = rural.canopy_vector_definition2;
const vf = rural.vector_formats;
const own_source = @embedFile("definition2.zig");

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(1_000_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

const space = hexBytes("01" ++ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

fn emptyBits() d2.Bits {
    return .{ .layout = .mixed, .block_count = 0, .block_sizes = @splat(0), .planes = 1, .level_count = 0, .levels = @splat(.{ .prefix = 0, .planes = 0 }) };
}

fn bitsOf(layout: d2.Layout, blocks: []const u32, planes: u8, levels: []const d2.Level) d2.Bits {
    var b = emptyBits();
    b.layout = layout;
    b.block_count = @intCast(blocks.len);
    @memcpy(b.block_sizes[0..blocks.len], blocks);
    b.planes = planes;
    b.level_count = @intCast(levels.len);
    @memcpy(b.levels[0..levels.len], levels);
    return b;
}

const Fixture = struct { name: []const u8, d: d2.Definition, record: []const u8, id: []const u8 };

fn fixtureTable() [3]Fixture {
    return .{
        .{
            .name = "min_exact",
            .d = .{ .space_id = space, .budget_class = .unspecified, .retention = .unspecified, .locator = "", .seed = 1, .default_class = .exact, .default_delta_log2 = 10, .q8 = false, .bits = null, .graph = null, .query = .{ .b_q = 1, .l_search = 1, .gamma_num = 0, .gamma_den = 1 } },
            .record = &hexBytes("19727572616c2e766563746f722d646566696e6974696f6e2f320101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000100000000000000010a00000001010000000100"),
            .id = &hexBytes("012edcb7dde4d5281eafc9036a568cd9c4d5f1a2859d2c154d8ab7d22acd7294d0"),
        },
        .{
            .name = "bits_mixed",
            .d = .{ .space_id = space, .budget_class = .mid, .retention = .not_retained, .locator = "", .seed = 0x5eed, .default_class = .bounded, .default_delta_log2 = 20, .q8 = true, .bits = bitsOf(.mixed, &.{}, 4, &.{ .{ .prefix = 128, .planes = 1 }, .{ .prefix = 256, .planes = 1 }, .{ .prefix = 1024, .planes = 4 } }), .graph = null, .query = .{ .b_q = 8, .l_search = 64, .gamma_num = 0, .gamma_den = 1 } },
            .record = &hexBytes("19727572616c2e766563746f722d646566696e6974696f6e2f320101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0202ed5e0000000000000214010101000004038000000001000100000100040000040008400000000100"),
            .id = &hexBytes("01946d2f274982d94bc95e77c270499a375c82dcd0d59d3665ab5031e12cdf1431"),
        },
        .{
            .name = "full_nested_graph",
            .d = .{ .space_id = space, .budget_class = .server, .retention = .retained, .locator = "docs.embedding", .seed = 0xffffffffffffffff, .default_class = .approximate, .default_delta_log2 = 64, .q8 = true, .bits = bitsOf(.nested, &.{ 512, 512 }, 2, &.{ .{ .prefix = 512, .planes = 1 }, .{ .prefix = 1024, .planes = 2 } }), .graph = .{ .r = 32, .l_build = 64, .alpha_num = 12, .alpha_den = 10, .min_rows = 1000 }, .query = .{ .b_q = 12, .l_search = 128, .gamma_num = 3, .gamma_den = 2 } },
            .record = &hexBytes("19727572616c2e766563746f722d646566696e6974696f6e2f320101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f03010e00646f63732e656d62656464696e67ffffffffffffffff03400101020200000200000002000002020002000001000400000201200040000c000a00e80300000c800003000200"),
            .id = &hexBytes("012486209d067dae07848c8dea3e54b6ae198e7b3f2a3bda4b3ca7cf2f8440f1a7"),
        },
    };
}

const fx_all = fixtureTable();

/// A mutable copy of fixture `idx` record.
fn recordCopy(comptime idx: usize) [fx_all[idx].record.len]u8 {
    var out: [fx_all[idx].record.len]u8 = undefined;
    @memcpy(&out, fx_all[idx].record);
    return out;
}

test "frozen fixtures: exact record bytes, definition_id, decode round trip" {
    for (fx_all) |f| {
        var buf: [d2.max_encoding_bytes]u8 = undefined;
        const rec = try d2.encode(f.d, &buf);
        try std.testing.expectEqualSlices(u8, f.record, rec);
        try std.testing.expectEqual(f.record.len, try d2.encodedLen(f.d));
        const id = try d2.definitionId(f.d);
        try std.testing.expectEqualSlices(u8, f.id, &id);
        const back = try d2.decode(f.record);
        try std.testing.expect(d2.eql(f.d, back));
        var again: [d2.max_encoding_bytes]u8 = undefined;
        try std.testing.expectEqualSlices(u8, f.record, try d2.encode(back, &again));
    }
}

test "definition_id is alg_id || SHA-256 of the record and changes with every field" {
    const base = fx_all[2];
    const base_id = try d2.definitionId(base.d);
    try std.testing.expectEqual(@as(u8, 1), base_id[0]);
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(base.record, &h, .{});
    try std.testing.expectEqualSlices(u8, &h, base_id[1..]);
    var m = base.d;
    m.seed -= 1;
    try std.testing.expect(!std.mem.eql(u8, &base_id, &(try d2.definitionId(m))));
    m = base.d;
    m.graph.?.min_rows += 1;
    try std.testing.expect(!std.mem.eql(u8, &base_id, &(try d2.definitionId(m))));
    m = base.d;
    m.query.gamma_den += 1;
    try std.testing.expect(!std.mem.eql(u8, &base_id, &(try d2.definitionId(m))));
}

/// Deterministic table of valid definitions covering every field combination class.
fn tableEntry(i: usize, locator_buf: *[255]u8) d2.Definition {
    const budgets = [_]d2.BudgetClass{ .unspecified, .tiny, .mid, .server };
    const rets = [_]d2.Retention{ .unspecified, .retained, .not_retained };
    var d: d2.Definition = .{ .space_id = space, .budget_class = budgets[i % 4], .retention = rets[(i / 4) % 3], .locator = "", .seed = i + 1, .default_class = .exact, .default_delta_log2 = @intCast(1 + i % 64), .q8 = false, .bits = null, .graph = null, .query = .{ .b_q = @intCast(1 + i % 16), .l_search = @intCast(1 + i), .gamma_num = @intCast(i), .gamma_den = @intCast(1 + i % 7) } };
    if (d.retention == .retained) {
        const n = 1 + (i * 37) % 255;
        @memset(locator_buf[0..n], 'a' + @as(u8, @intCast(i % 26)));
        d.locator = locator_buf[0..n];
    }
    const shape = (i / 12) % 6; // 0 none, 1 q8, 2 mixed, 3 nested-default, 4 nested-declared, 5 nested-declared + graph
    if (shape >= 1) d.q8 = true;
    if (shape >= 2) {
        const planes: u8 = @intCast(1 + i % 4);
        const levels = [_]d2.Level{ .{ .prefix = 64, .planes = 1 }, .{ .prefix = 64, .planes = planes }, .{ .prefix = 4096, .planes = planes } };
        const lv: []const d2.Level = if (planes == 1) levels[1..] else levels[0..];
        d.bits = switch (shape) {
            2 => bitsOf(.mixed, &.{}, planes, lv),
            3 => bitsOf(.nested, &.{}, planes, lv),
            else => bitsOf(.nested, &.{ 64, 4032 }, planes, lv),
        };
        d.default_class = if (i % 2 == 0) .bounded else .approximate;
    }
    if (shape == 5) d.graph = .{ .r = @intCast(1 + i % 64), .l_build = @intCast(64 + i % 64), .alpha_num = @intCast(10 + i % 5), .alpha_den = 10, .min_rows = @intCast(1 + i) };
    return d;
}

test "round trip of every combination in the table (re-encode is byte-identical, id stable)" {
    var locator: [255]u8 = undefined;
    var seen_shapes: [6]bool = @splat(false);
    for (0..12 * 6 * 4) |i| {
        const d = tableEntry(i, &locator);
        seen_shapes[(i / 12) % 6] = true;
        var buf: [d2.max_encoding_bytes]u8 = undefined;
        const rec = try d2.encode(d, &buf);
        const back = try d2.decode(rec);
        try std.testing.expect(d2.eql(d, back));
        var buf2: [d2.max_encoding_bytes]u8 = undefined;
        try std.testing.expectEqualSlices(u8, rec, try d2.encode(back, &buf2));
        try std.testing.expectEqualSlices(u8, &(try d2.definitionId(d)), &(try d2.definitionId(back)));
        try std.testing.expect(rec.len >= d2.min_encoding_bytes and rec.len <= d2.max_encoding_bytes);
    }
    for (seen_shapes) |s| try std.testing.expect(s);
}

test "bounds: minimum record length, maximum record length is reached and not exceeded" {
    const min = fx_all[0];
    try std.testing.expectEqual(d2.min_encoding_bytes, min.record.len);
    var d = fx_all[2].d;
    var loc: [255]u8 = @splat('x');
    d.locator = &loc;
    var sizes: [d2.max_blocks]u32 = @splat(256);
    var levels: [d2.max_levels]d2.Level = undefined;
    for (&levels, 0..) |*l, i| l.* = .{ .prefix = @intCast(256 * (i + 1)), .planes = 2 };
    d.bits = bitsOf(.nested, &sizes, 4, &levels);
    var buf: [d2.max_encoding_bytes]u8 = undefined;
    const rec = try d2.encode(d, &buf);
    try std.testing.expectEqual(d2.max_encoding_bytes, rec.len);
    try std.testing.expect(d2.eql(d, try d2.decode(rec)));
}

fn mutated(comptime idx: usize, at: usize, byte: u8) [fx_all[idx].record.len]u8 {
    var out: [fx_all[idx].record.len]u8 = undefined;
    @memcpy(&out, fx_all[idx].record);
    out[at] = byte;
    return out;
}

// Offsets in fixtures 0 and 1 (no locator): framing 0..27, space 27..60, budget 60, retention 61, seed 62..70,
// class 70, delta 71, q8 72, bits_on 73; fixture 1: layout 74, block_count 75..77, planes 77, level_count 78, levels 79.
// Fixture 2 (locator 14 bytes): level 1 planes at 112, graph_on at 113, graph 114..126, query 126..
test "refusal: unknown code" {
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(0, 60, 4)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(0, 61, 3)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(0, 70, 0)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(0, 70, 4)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(0, 72, 2)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(0, 73, 2)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(1, 74, 0)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(1, 74, 3)));
    try std.testing.expectError(error.UnknownCode, d2.decode(&mutated(2, 113, 2)));
}

test "refusal: zero seed" {
    var rec = recordCopy(0);
    @memset(rec[62..70], 0);
    try std.testing.expectError(error.ZeroSeed, d2.decode(&rec));
    var d = fx_all[0].d;
    d.seed = 0;
    var buf: [d2.max_encoding_bytes]u8 = undefined;
    try std.testing.expectError(error.ZeroSeed, d2.encode(d, &buf));
    try std.testing.expectError(error.ZeroSeed, d2.definitionId(d));
}

test "refusal: planes above 4 (record and level) and zero planes" {
    try std.testing.expectError(error.PlanesOutOfRange, d2.decode(&mutated(1, 77, 5)));
    try std.testing.expectError(error.PlanesOutOfRange, d2.decode(&mutated(1, 77, 0)));
    // a level above the record's planes: change the planes byte of the last level of fixture 2
    var rec = recordCopy(2);
    const level_planes_at = 112;
    try std.testing.expectEqual(@as(u8, 2), rec[level_planes_at]);
    rec[level_planes_at] = 3;
    try std.testing.expectError(error.PlanesOutOfRange, d2.decode(&rec));
}

test "refusal: non-canonical length, order and unused fields" {
    // mixed layout with a declared block: the count is not the canonical 0 (also changes the length)
    var buf: [d2.max_encoding_bytes]u8 = undefined;
    var d = fx_all[1].d;
    d.bits.?.block_count = 1;
    d.bits.?.block_sizes[0] = 1024;
    try std.testing.expectError(error.NonCanonical, d2.encode(d, &buf));
    // block_count above the cap on the wire
    var rec = recordCopy(1);
    rec[75] = 0xff;
    rec[76] = 0xff;
    try std.testing.expectError(error.NonCanonical, d2.decode(&rec));
    // level_count 0 and level_count above the cap
    try std.testing.expectError(error.NonCanonical, d2.decode(&mutated(1, 78, 0)));
    try std.testing.expectError(error.NonCanonical, d2.decode(&mutated(1, 78, 65)));
    // levels out of order: swap prefix 128 and 256 bytes of the first two levels
    var swapped = recordCopy(1);
    swapped[79] = 0x00;
    swapped[80] = 0x02; // first prefix 512 > second 256
    try std.testing.expectError(error.NonCanonical, d2.decode(&swapped));
    // duplicate level
    d = fx_all[1].d;
    d.bits.?.levels[1] = d.bits.?.levels[0];
    try std.testing.expectError(error.NonCanonical, d2.encode(d, &buf));
    // retained with an empty locator, and a locator on a not-retained record
    d = fx_all[2].d;
    d.locator = "";
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[1].d;
    d.locator = "x";
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
}

test "refusal: dependencies and ranges" {
    var buf: [d2.max_encoding_bytes]u8 = undefined;
    var d = fx_all[1].d;
    d.q8 = false; // bits need q8
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[0].d;
    d.default_class = .bounded; // bounded needs bits
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[2].d;
    d.bits = null; // graph needs bits
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[0].d;
    d.default_delta_log2 = 0;
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d.default_delta_log2 = 65;
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[2].d;
    d.graph.?.l_build = 31; // below R
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[2].d;
    d.graph.?.alpha_num = 9; // alpha < 1
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[2].d;
    d.bits.?.levels[0].prefix = 100; // not a block boundary
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[0].d;
    d.query.b_q = 17;
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[0].d;
    d.query.gamma_den = 0;
    try std.testing.expectError(error.InvalidField, d2.encode(d, &buf));
    d = fx_all[0].d;
    d.space_id[0] = 2;
    try std.testing.expectError(error.WrongAlg, d2.encode(d, &buf));
}

test "refusal: trailing byte and truncation at every length" {
    for (fx_all) |f| {
        var long: [d2.max_encoding_bytes + 1]u8 = undefined;
        @memcpy(long[0..f.record.len], f.record);
        long[f.record.len] = 0;
        try std.testing.expectError(error.TrailingByte, d2.decode(long[0 .. f.record.len + 1]));
        for (0..f.record.len) |n| {
            if (d2.decode(f.record[0..n])) |_| return error.TruncationAccepted else |_| {}
        }
        var short: [d2.max_encoding_bytes]u8 = undefined;
        try std.testing.expectError(error.Truncated, d2.encode(f.d, short[0 .. f.record.len - 1]));
    }
    try std.testing.expectError(error.Truncated, d2.decode(""));
}

test "refusal: wrong domain, /1 lineage record, wrong alg_id" {
    try std.testing.expectError(error.WrongDomain, d2.decode(&mutated(0, 0, 24)));
    try std.testing.expectError(error.WrongDomain, d2.decode(&mutated(0, 25, '1'))); // rural.vector-definition/1
    try std.testing.expectError(error.WrongDomain, d2.decode(&mutated(0, 5, 'X')));
    // a real /1 record (a frozen fixture) is not accepted
    const v1 = hexBytes("19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6700");
    try std.testing.expectError(error.WrongDomain, d2.decode(&v1));
    try std.testing.expectError(error.WrongAlg, d2.decode(&mutated(0, 26, 2)));
    try std.testing.expectError(error.WrongAlg, d2.decode(&mutated(0, 26, 0)));
}

test "registry: definition/2 accepted, seven Canopy domains leased, all cross-checked" {
    const f = vf.find("vector-definition/2") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(d2.domain, f.domain.?);
    try std.testing.expectEqual(d2.alg_sha256, f.alg_id.?);
    try std.testing.expectEqual(@as(u32, 2), f.version);
    try std.testing.expect(f.status == .accepted and f.area == .canopy and f.kind == .digest);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/definition2.zig", f.file);
    try std.testing.expect(std.mem.startsWith(u8, f.source, f.file));
    var needle: [96]u8 = undefined;
    const text = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{f.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, text) != null);
    const alg = try std.fmt.bufPrint(&needle, "pub const alg_sha256: u8 = {d};", .{f.alg_id.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, alg) != null);
    // the frozen /1 row is untouched
    try std.testing.expectEqualStrings("rural.vector-definition/1", vf.find("vector-definition").?.domain.?);
    try std.testing.expect(vf.byDomain("rural.vector-definition/1").?.area == .query);
    try std.testing.expectEqualStrings("vector-definition/2", vf.byDomain(d2.domain).?.key);

    const leased = [_]struct { key: []const u8, domain: []const u8, section: []const u8, digest: bool }{
        .{ .key = "canopy.vector-truth", .domain = "rural.canopy.vector-truth/1", .section = "VEC-1 section 5.1", .digest = true },
        .{ .key = "canopy.vector-manifest", .domain = "rural.canopy.vector-manifest/1", .section = "VEC-1 section 5.2", .digest = true },
        .{ .key = "canopy.vector-derived", .domain = "rural.canopy.vector-derived/1", .section = "VEC-1 section 5.3", .digest = false },
        .{ .key = "canopy.vector-rotation", .domain = "rural.canopy.vector-rotation/1", .section = "VEC-1 section 5.4", .digest = true },
        .{ .key = "canopy.vector-q8", .domain = "rural.canopy.vector-q8/1", .section = "VEC-1 section 5.4", .digest = true },
        // CV-13: bits accepted (bits.zig, bits_test.zig).
        .{ .key = "canopy.vector-bits", .domain = "rural.canopy.vector-bits/1", .section = "VEC-1 section 5.4", .digest = true },
        // CV-11: graph accepted (graph_build.zig, graph_build_test.zig).
        .{ .key = "canopy.vector-graph", .domain = "rural.canopy.vector-graph/1", .section = "VEC-1 section 5.4", .digest = true },
        // CV-07 (Q3): accepted, defined in store.zig, cross-checked in store_test.zig.
        .{ .key = "canopy.vector-dead", .domain = "rural.canopy.vector-dead/1", .section = "VEC-1 section 5.7", .digest = true },
        .{ .key = "canopy.vector-tail", .domain = "rural.canopy.vector-tail/1", .section = "VEC-1 section 5.8", .digest = false },
        // CV-10 (Q7): rotation accepted (rotation.zig, rotation_test.zig), stream accepted (prng.zig, prng_test.zig).
        .{ .key = "canopy.stream", .domain = "rural.canopy.stream/1", .section = "VEC-1 section 4.6", .digest = false },
    };
    for (leased) |l| {
        const row = vf.find(l.key) orelse return error.MissingFormat;
        try std.testing.expectEqualStrings(l.domain, row.domain.?);
        try std.testing.expectEqual(@as(u32, 1), row.version);
        try std.testing.expect(row.area == .canopy);
        if (row.status == .leased) {
            try std.testing.expect(std.mem.startsWith(u8, row.source, l.section));
        } else {
            try std.testing.expect(std.mem.startsWith(u8, row.file, "src/"));
            try std.testing.expect(std.mem.startsWith(u8, row.source, row.file));
        }
        try std.testing.expectEqual(l.digest, row.kind == .digest);
        try std.testing.expectEqualStrings(row.key, vf.byDomain(l.domain).?.key);
    }
    var accepted: usize = 0;
    var leased_n: usize = 0;
    for (vf.formats) |row| {
        if (row.area != .canopy or row.kind == .rule) continue;
        if (row.status == .accepted) accepted += 1 else leased_n += 1;
    }
    try std.testing.expect(accepted >= 1);
    try std.testing.expectEqual(@as(usize, 11), accepted + leased_n);
}

// ---- seeded fuzz ---------------------------------------------------------------------------------

fn randomDefinition(rnd: std.Random, locator: *[255]u8) d2.Definition {
    var d: d2.Definition = .{ .space_id = space, .budget_class = @enumFromInt(rnd.uintLessThan(u8, 4)), .retention = @enumFromInt(rnd.uintLessThan(u8, 3)), .locator = "", .seed = rnd.int(u64) | 1, .default_class = .exact, .default_delta_log2 = rnd.intRangeAtMost(u8, 1, 64), .q8 = rnd.boolean(), .bits = null, .graph = null, .query = .{ .b_q = rnd.intRangeAtMost(u8, 1, 16), .l_search = rnd.intRangeAtMost(u16, 1, 65535), .gamma_num = rnd.int(u16), .gamma_den = rnd.intRangeAtMost(u16, 1, 65535) } };
    d.space_id[1 + rnd.uintLessThan(usize, 32)] = rnd.int(u8);
    if (d.retention == .retained) {
        const n = rnd.intRangeAtMost(usize, 1, 255);
        for (locator[0..n]) |*c| c.* = rnd.intRangeAtMost(u8, 'a', 'z');
        d.locator = locator[0..n];
    }
    if (d.q8 and rnd.boolean()) {
        const planes = rnd.intRangeAtMost(u8, 1, 4);
        const layout: d2.Layout = if (rnd.boolean()) .mixed else .nested;
        var blocks: [8]u32 = undefined;
        var nb: usize = 0;
        if (layout == .nested and rnd.boolean()) {
            nb = rnd.intRangeAtMost(usize, 1, 8);
            for (blocks[0..nb]) |*s| s.* = rnd.intRangeAtMost(u32, 1, 8192);
        }
        var levels: [d2.max_levels]d2.Level = undefined;
        var nl: usize = 0;
        if (nb > 0) {
            var edge: u32 = 0;
            for (blocks[0..nb]) |s| {
                edge += s;
                if (rnd.boolean() or nl == 0) {
                    levels[nl] = .{ .prefix = edge, .planes = rnd.intRangeAtMost(u8, 1, planes) };
                    nl += 1;
                }
            }
        } else {
            var prefix: u32 = 0;
            const want = rnd.intRangeAtMost(usize, 1, 12);
            while (nl < want and prefix < 60000) {
                prefix += rnd.intRangeAtMost(u32, 1, 4000);
                levels[nl] = .{ .prefix = prefix, .planes = rnd.intRangeAtMost(u8, 1, planes) };
                nl += 1;
            }
        }
        d.bits = bitsOf(layout, blocks[0..nb], planes, levels[0..nl]);
        d.default_class = @enumFromInt(1 + rnd.uintLessThan(u8, 3));
        if (rnd.boolean()) {
            const r = rnd.intRangeAtMost(u16, 1, 200);
            const den = rnd.intRangeAtMost(u16, 1, 100);
            d.graph = .{ .r = r, .l_build = rnd.intRangeAtMost(u16, r, 65535), .alpha_den = den, .alpha_num = rnd.intRangeAtMost(u16, den, 65535), .min_rows = rnd.intRangeAtMost(u32, 1, 1 << 30) };
        }
    }
    return d;
}

/// Every accepted input re-encodes to the same bytes; every refusal is typed.
fn checkInput(bytes: []const u8, accepted: *usize) !void {
    const d = d2.decode(bytes) catch return;
    accepted.* += 1;
    var buf: [d2.max_encoding_bytes]u8 = undefined;
    const again = try d2.encode(d, &buf);
    try std.testing.expectEqualSlices(u8, bytes, again);
    const back = try d2.decode(again);
    try std.testing.expect(d2.eql(d, back));
    _ = try d2.definitionId(d);
}

test "fuzz: 100000 seeded inputs, no crash, every accept re-encodes to the same bytes" {
    var prng = std.Random.DefaultPrng.init(0xCA709_0001);
    const rnd = prng.random();
    var accepted: usize = 0;
    var buf: [d2.max_encoding_bytes + 8]u8 = undefined;
    var locator: [255]u8 = undefined;
    const fx = fx_all;
    for (0..100_000) |i| {
        switch (i % 4) {
            0 => { // pure noise
                const n = rnd.uintLessThan(usize, buf.len);
                rnd.bytes(buf[0..n]);
                try checkInput(buf[0..n], &accepted);
            },
            1 => { // noise behind a valid framing so the decoder gets past the domain
                const n = 27 + rnd.uintLessThan(usize, buf.len - 27);
                rnd.bytes(buf[0..n]);
                const head = fx[0].record[0..27];
                @memcpy(buf[0..27], head);
                try checkInput(buf[0..n], &accepted);
            },
            2 => { // byte flips, truncations and growth of a valid record
                const f = fx[rnd.uintLessThan(usize, fx.len)];
                var n = f.record.len;
                @memcpy(buf[0..n], f.record);
                for (0..rnd.intRangeAtMost(usize, 1, 3)) |_| buf[rnd.uintLessThan(usize, n)] = rnd.int(u8);
                switch (rnd.uintLessThan(u8, 3)) {
                    0 => n -= rnd.uintLessThan(usize, 4),
                    1 => {
                        buf[n] = rnd.int(u8);
                        n += 1;
                    },
                    else => {},
                }
                try checkInput(buf[0..n], &accepted);
            },
            else => { // random valid definitions always round trip
                const d = randomDefinition(rnd, &locator);
                const rec = try d2.encode(d, &buf);
                try std.testing.expect(d2.eql(d, try d2.decode(rec)));
                try checkInput(rec, &accepted);
            },
        }
    }
    try std.testing.expect(accepted >= 25_000); // the 25,000 valid definitions are all accepted
}
