//! V-P7-DEF r2 tests (lease ROOT-20261010T2258; r2 per ROOT-20261010T2312 and ROOT-20261010T2316).
//! Every expected value is PROVISIONAL: Bot04's own oracle reviews/Bot04/V-P7-DEF/vd7_oracle-r2.py ->
//! VD7-ORACLE-r2.json. Bot05 re-derives its golden vectors against r2 (DR-VP7-4); its current vectors
//! (VP7-DEF-GOLDEN-r2.json) use the r1 layout and do not apply. space_id values are the V-SPACE-DESC
//! S1/S2 fixtures, which Bot05 recomputed independently.
const std = @import("std");
const vd = @import("vector_definition.zig");
const vs = @import("vector_space.zig");

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

const Fixture = struct { name: []const u8, d: vd.Definition, record: []const u8, id: []const u8 };
const FIXTURES_PROVISIONAL = [_]Fixture{
    .{ .name = "F1_hnsw_base", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 32, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701080020000000ed5e000000000000", .id = "01aa19d4dc092ca9bdac3b7aba619c3338bdb20945a6e507ceaff4504d6efc3be1" },
    .{ .name = "F2_flat", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .flat }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6700", .id = "012b115a00202d94338fed69304204f4a90c7126b6f092a29509966cf63a4c8634" },
    .{ .name = "F3_all_unspecified_flat", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .unspecified, .quantizer = .unspecified, .quant_rule = 0, .retention = .unspecified, .locator = "", .index = .flat }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc70000000000000000", .id = "019b789884f203272c4fe2028f25de89c9d6e258faf0fd1572911592be84bdf1c9" },
    .{ .name = "F4_not_retained_hnsw", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .not_retained, .locator = "", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 32, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc70202010000000201080020000000ed5e000000000000", .id = "01a03a57104892ea4c8062024ba119470032992b81c260d0c8b1a4dcfe20a9bfbf" },
    .{ .name = "F5_space2", .d = .{ .space_id = hexBytes("015a503cdc2dcf024acf57ebde022c0ff91137ab27d3bf18d49ea7e76605cbad3d"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 32, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f31015a503cdc2dcf024acf57ebde022c0ff91137ab27d3bf18d49ea7e76605cbad3d020201000000010e00646f63732e656d62656464696e6701080020000000ed5e000000000000", .id = "01a51a74ab85fc220762b029e1c7d10d7ed381c468ea5d034e00e9fa2bda2d68bc" },
    .{ .name = "F6_seed", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 32, .seed = 0x5eee } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701080020000000ee5e000000000000", .id = "017c5caa0d45d23d083dbc2052e1bbf4f700bc564f0b45609d4996a2ab19a4c481" },
    .{ .name = "F7_m", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 16, .ef_construction = 32, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701100020000000ed5e000000000000", .id = "01aa296a79e7a85d97902d84ce434ac76a1b2d73d0e8240408c7484f61536c9301" },
    .{ .name = "F8_ef", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 64, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701080040000000ed5e000000000000", .id = "0174917a78e9c1107a38f6b6a01c23016af44e289b0322f719f981306e121fce98" },
    .{ .name = "F9_hnsw_min", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 1, .ef_construction = 1, .seed = 0x1 } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e67010100010000000100000000000000", .id = "01755d6eb8ec4486ecd6740450e95b6ed1c8891341336f906b200ea1ac807d62e1" },
    .{ .name = "F10_hnsw_max", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 65535, .ef_construction = 4294967295, .seed = 0xffffffffffffffff } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701ffffffffffffffffffffffffffff", .id = "016af063ab9972c04062a3ffe3667e60e03e88e01ba155e9f89c5d4eaef1eb70c3" },
    .{ .name = "F11_locator_utf8", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .mid, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "zbirka-\u{10d}/\u{fc}", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 32, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010c007a6269726b612dc48d2fc3bc01080020000000ed5e000000000000", .id = "01222cb8a2acb613d0eb25bc9e397e9db69f25a5afb2b8c2e6ef71111d88ab43bd" },
    .{ .name = "F12_quant_none_server", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .server, .quantizer = .none, .quant_rule = 0, .retention = .retained, .locator = "docs.embedding", .index = .{ .hnsw = .{ .m = 8, .ef_construction = 32, .seed = 0x5eed } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7030100000000010e00646f63732e656d62656464696e6701080020000000ed5e000000000000", .id = "01bf2c7a5b0b75fe63c2f0a0ce4ce4b5eb17e001a983200242e3ac503cc33a4a48" },
    .{ .name = "F13_max", .d = .{ .space_id = hexBytes("0148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7"), .budget_class = .server, .quantizer = .int8, .quant_rule = 1, .retention = .retained, .locator = "x" ** 255, .index = .{ .hnsw = .{ .m = 65535, .ef_construction = 4294967295, .seed = 0xffffffffffffffff } } }, .record = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc703020100000001ff0078787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787801ffffffffffffffffffffffffffff", .id = "01878c41c9abd8846e878f4db4c8c96068571b76160c48bbaaa4a7d7e9db9ffbad" },
};
const DecodeReject = struct { name: []const u8, bytes: []const u8 };
const DECODE_REJECTIONS_PROVISIONAL = [_]DecodeReject{
    .{ .name = "empty", .bytes = "" },
    .{ .name = "r1_P1_record", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7ed5e000000000000020201000000010e00646f63732e656d62656464696e67" },
    .{ .name = "not_retained_followed_by_locator", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc70202010000000201007801080020000000ed5e000000000000" },
    .{ .name = "flat_trailing", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7000000000000000000" },
    .{ .name = "hnsw_trailing", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701080020000000ed5e00000000000000" },
    .{ .name = "hnsw_truncated", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701080020000000ed5e0000000000" },
    .{ .name = "kind_2", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc70000000000000002" },
    .{ .name = "missing_kind", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc700000000000000" },
    .{ .name = "locator_overrun", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc702020100000001c800646f63732e656d62656464696e6701080020000000ed5e000000000000" },
    .{ .name = "hnsw_ef_lt_m", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e6701080007000000ed5e000000000000" },
    .{ .name = "hnsw_seed0", .bytes = "19727572616c2e766563746f722d646566696e6974696f6e2f310148d951830f2ce254f14a106047e46a597106004d3affc3329050a4d39034ffc7020201000000010e00646f63732e656d62656464696e67010800200000000000000000000000" },
};

const base = FIXTURES_PROVISIONAL[0].d;
comptime {
    std.debug.assert(std.mem.eql(u8, FIXTURES_PROVISIONAL[0].name, "F1_hnsw_base"));
}

test "constants: domain 25 bytes, record 67..338, int8 quant_rule 1" {
    try std.testing.expectEqualStrings("rural.vector-definition/1", vd.domain);
    try std.testing.expectEqual(@as(usize, 25), vd.domain.len);
    try std.testing.expectEqual(@as(usize, 67), vd.min_encoding_bytes);
    try std.testing.expectEqual(@as(usize, 338), vd.max_encoding_bytes);
    try std.testing.expectEqual(@as(u32, 1), vd.quant_rule_int8_v1);
    try std.testing.expectEqual(vs.alg_sha256, vd.alg_sha256);
}

test "fixtures: exact record bytes, strict decode round trip, definition_id (PROVISIONAL)" {
    var buffer: [vd.max_encoding_bytes]u8 = undefined;
    inline for (FIXTURES_PROVISIONAL) |f| {
        errdefer std.debug.print("fixture {s}\n", .{f.name});
        const want = hexBytes(f.record);
        const got = try vd.encode(f.d, &buffer);
        try std.testing.expectEqualSlices(u8, &want, got);
        try std.testing.expectEqual(@as(usize, want.len), try vd.encodedLen(f.d));
        const back = try vd.decode(&want);
        try std.testing.expect(vd.eql(f.d, back));
        var again: [vd.max_encoding_bytes]u8 = undefined;
        try std.testing.expectEqualSlices(u8, &want, try vd.encode(back, &again));
        const id = try vd.definitionId(f.d);
        try std.testing.expectEqualSlices(u8, &hexBytes(f.id), &id);
    }
}

test "space_id is the V-SPACE-DESC id: F1 uses spaceId of the V-SPACE-DESC S1 descriptor (PROVISIONAL)" {
    const s1: vs.Descriptor = .{ .model_id = "example-embed", .model_version = "2026-01", .weights = .unavailable, .preprocessing_version = "tok-v1", .dims = 1536, .metric = .cosine, .normalization = .unit_l2 };
    try std.testing.expectEqualSlices(u8, &(try vs.spaceId(s1)), &base.space_id);
}

test "record bounds 67 and 338 bytes; all definition_ids distinct (PROVISIONAL)" {
    const last = FIXTURES_PROVISIONAL[FIXTURES_PROVISIONAL.len - 1];
    try std.testing.expectEqualStrings("F13_max", last.name);
    try std.testing.expectEqual(vd.max_encoding_bytes, try vd.encodedLen(last.d));
    const flat = FIXTURES_PROVISIONAL[2];
    try std.testing.expectEqualStrings("F3_all_unspecified_flat", flat.name);
    try std.testing.expectEqual(vd.min_encoding_bytes, try vd.encodedLen(flat.d));
    inline for (FIXTURES_PROVISIONAL, 0..) |a, i| {
        inline for (FIXTURES_PROVISIONAL[i + 1 ..]) |b| try std.testing.expect(!std.mem.eql(u8, a.id, b.id));
    }
}

fn expectInvalid(d: vd.Definition) !void {
    try std.testing.expectError(error.InvalidDefinition, vd.validate(d));
    var buffer: [vd.max_encoding_bytes]u8 = undefined;
    try std.testing.expectError(error.InvalidDefinition, vd.encode(d, &buffer));
    try std.testing.expectError(error.InvalidDefinition, vd.definitionId(d));
}

test "DR-VP7-6 hnsw block: M != 0, ef_construction >= M, seed != 0, no defaults" {
    for ([_]vd.Hnsw{ .{ .m = 0, .ef_construction = 32, .seed = 1 }, .{ .m = 1, .ef_construction = 0, .seed = 1 }, .{ .m = 8, .ef_construction = 7, .seed = 1 }, .{ .m = 8, .ef_construction = 32, .seed = 0 } }) |g| {
        var d = base;
        d.index = .{ .hnsw = g };
        try expectInvalid(d);
    }
}

test "DR-VP7-5 locator iff retained: P10 (not_retained with locator) is now invalid" {
    var d = base;
    d.retention = .not_retained;
    d.locator = "archive/2026";
    try expectInvalid(d);
    d.retention = .unspecified;
    try expectInvalid(d);
    d = base;
    d.locator = "";
    try expectInvalid(d);
}

test "validation refusals: alg 2, quant_rule mismatch, locator bytes" {
    var d = base;
    d.space_id[0] = 2;
    try expectInvalid(d);
    for ([_]struct { q: vd.Quantizer, rule: u32 }{ .{ .q = .int8, .rule = 0 }, .{ .q = .int8, .rule = 2 }, .{ .q = .none, .rule = 1 }, .{ .q = .unspecified, .rule = 1 } }) |c| {
        d = base;
        d.quantizer = c.q;
        d.quant_rule = c.rule;
        try expectInvalid(d);
    }
    for ([_][]const u8{ "\xff", "\xc0\xaf", "\xed\xa0\x80", "a\x00b", "x" ** 256 }) |bad| {
        d = base;
        d.locator = bad;
        try expectInvalid(d);
    }
}

test "decode refusals: locator after non-retained, unknown kind, trailing, truncated, r1 layout (PROVISIONAL)" {
    inline for (DECODE_REJECTIONS_PROVISIONAL) |c| {
        errdefer std.debug.print("case {s}\n", .{c.name});
        try std.testing.expectError(error.InvalidDefinition, vd.decode(&hexBytes(c.bytes)));
    }
}

test "encode into a short buffer is refused and leaves it untouched" {
    var small: [40]u8 = .{0x5a} ** 40;
    try std.testing.expectError(error.InvalidDefinition, vd.encode(base, &small));
    for (small) |b| try std.testing.expectEqual(@as(u8, 0x5a), b);
}
