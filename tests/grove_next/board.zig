const std = @import("std");
const b = @import("subject");
const t = std.testing;
const a = t.allocator;
const Fixture = struct { kind: b.Kind, shape: []const u8, address: []const u8, record: []const u8, json: []const u8 };
// Independent Python struct/hashlib fixtures; generator retained in raw logs.
const fixtures = [_]Fixture{
    .{ .kind = .board, .shape = "010b010007746872656164730907", .address = "1220e2f1ff5ac0a40ca8242caff5b27dac10ca0801650723b8bfca1f0df0e0f1e9f50000", .record = "080000002c0000000100000000000000122000000000000000000000000000000000000000000000000000000000000000000000", .json = "{\"shape\":\"board@1\",\"value\":{\"threads\":[\"122000000000000000000000000000000000000000000000000000000000000000000000\"]}}" },
    .{ .kind = .thread, .shape = "010b010005706f7374730907", .address = "122051bf181547ee9f27703c0c81e4e6448e3986e130e960bb4bd0151e80166d70e40000", .record = "080000002c00000001000000000000001e2011111111111111111111111111111111111111111111111111111111111111110000", .json = "{\"shape\":\"thread@1\",\"value\":{\"posts\":[\"1e2011111111111111111111111111111111111111111111111111111111111111110000\"]}}" },
    .{ .kind = .post, .shape = "010b010004626f64790c0204626c6f620706696e6c696e6506", .address = "12206d7f2256bd77622ffac0cd5243471cd1f0f3d508bf0e45c687ab22841940a7f70000", .record = "080000001600000001000000000000001800000006000000636166c3a90a", .json = "{\"shape\":\"post@1\",\"value\":{\"body\":{\"inline\":\"café\\n\"}}}" },
    .{ .kind = .task, .shape = "010b03000468656164070473706563060673746174757306", .address = "12200c57d399ebebdfcc1436f2373858c4ee10b043ad0b5d5a1e8b0ddea3fc9c99780000", .record = "1220000000000000000000000000000000000000000000000000000000000000000000000000000038000000040000003c000000070000007370656370656e64696e67", .json = "{\"shape\":\"task@1\",\"value\":{\"head\":\"122000000000000000000000000000000000000000000000000000000000000000000000\",\"spec\":\"spec\",\"status\":\"pending\"}}" },
    .{ .kind = .claim, .shape = "010b0300056167656e74070d65787065637465645f6865616407047461736b07", .address = "1220408c1f113721695447dc61280af5a5d806afaa680c8c440c7d97deb8c77cff890000", .record = "1220000000000000000000000000000000000000000000000000000000000000000000001e2011111111111111111111111111111111111111111111111111111111111111110000122000000000000000000000000000000000000000000000000000000000000000000000", .json = "{\"shape\":\"claim@1\",\"value\":{\"agent\":\"122000000000000000000000000000000000000000000000000000000000000000000000\",\"expected_head\":\"1e2011111111111111111111111111111111111111111111111111111111111111110000\",\"task\":\"122000000000000000000000000000000000000000000000000000000000000000000000\"}}" },
    .{ .kind = .result, .shape = "010b02000961727469666163747309070872656365697074730907", .address = "12208f0b82137b9a046ce1a5a8c14acc8ea94f60980fab39455dc29f06864c6b6bcc0000", .record = "100000002c000000400000002c00000001000000000000001e2011111111111111111111111111111111111111111111111111111111111111110000000000000100000000000000122000000000000000000000000000000000000000000000000000000000000000000000", .json = "{\"shape\":\"result@1\",\"value\":{\"artifacts\":[\"1e2011111111111111111111111111111111111111111111111111111111111111110000\"],\"receipts\":[\"122000000000000000000000000000000000000000000000000000000000000000000000\"]}}" },
    .{ .kind = .artifact_manifest, .shape = "010b04000a6368756e6b5f6c69737407076c6963656e6365060473697a650209747265655f726f6f7407", .address = "1220ffc957704fa4b756e4474c16839894891637e5a6aa302f11298a6763ee54632b0000", .record = "1e2011111111111111111111111111111111111111111111111111111111111111110000000000005c0000000300000000100000000000001220000000000000000000000000000000000000000000000000000000000000000000004d4954", .json = "{\"shape\":\"artifact-manifest@1\",\"value\":{\"chunk_list\":\"1e2011111111111111111111111111111111111111111111111111111111111111110000\",\"licence\":\"MIT\",\"size\":4096,\"tree_root\":\"122000000000000000000000000000000000000000000000000000000000000000000000\"}}" },
    .{ .kind = .artifact_ref, .shape = "010b0100076164647265737307", .address = "12202ea0864c9dcad7f4414edaafb4a756bc451c6e720607af15c4de79b62d4bace60000", .record = "1e2011111111111111111111111111111111111111111111111111111111111111110000", .json = "{\"shape\":\"artifact-ref@1\",\"value\":{\"address\":\"1e2011111111111111111111111111111111111111111111111111111111111111110000\"}}" },
    .{ .kind = .review, .shape = "010b0100077665726469637407", .address = "12209572d23351004088c5cc72f11c0c690c73a4e30b0efd493e9fe8c535dd2f216c0000", .record = "122000000000000000000000000000000000000000000000000000000000000000000000", .json = "{\"shape\":\"review@1\",\"value\":{\"verdict\":\"122000000000000000000000000000000000000000000000000000000000000000000000\"}}" },
    .{ .kind = .card, .shape = "010b0d00066275646765740b070005627974657302056370755f730205696e73747202036d656d020f70726f76696465725f746f6b656e730208726563656970747302097573645f63656e74730205636c6173730c04086465636973696f6e010d64657465726d696e6973746963010865787465726e616c01086865726d65746963010464657073090704657869740602696406046c616e650c0d014201014601014701014901014b01014c01014d01014f010150010152010153010157010159010a6d696e5f776f726b65720c0805617374726101056661626c6501046672656501056c6f63616c01046f70757301056f776e65720103736f6c0106736f6e6e657401046f776e73090605706861736506087072696f72697479020473697a650c05014c01014d010150010153010258530106737461747573070574657374730906", .address = "12205c9b070b486942467e24e03fcda1111c51d3a921184d5045587147af8edb69670000", .record = "8800000038000000c000000009000000d00000002c000000fc0000000500000001010000040000000801000009000000180100000900000028010000190000004101000002000000070000000000000048010000090000001220000000000000000000000000000000000000000000000000000000000000000000000000000058010000180000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000000001000000000000000100000000000000122000000000000000000000000000000000000000000000000000000000000000000000677265656e422d30310000000000000000000000010000000000000006000000000000000100000000000000010000000000000038010000090000007372632f782e7a69673161000000000001000000000000000100000000000000010000000000000068010000080000007a69672074657374", .json = "{\"shape\":\"card@1\",\"value\":{\"budget\":{\"bytes\":0,\"cpu_s\":0,\"instr\":0,\"mem\":0,\"provider_tokens\":0,\"receipts\":0,\"usd_cents\":0},\"class\":\"hermetic\",\"deps\":[\"122000000000000000000000000000000000000000000000000000000000000000000000\"],\"exit\":\"green\",\"id\":\"B-01\",\"lane\":\"B\",\"min_worker\":\"sol\",\"owns\":[\"src/x.zig\"],\"phase\":\"1a\",\"priority\":7,\"size\":\"M\",\"status\":\"122000000000000000000000000000000000000000000000000000000000000000000000\",\"tests\":[\"zig test\"]}}" },
    .{ .kind = .checkpoint, .shape = "010b0200056e6f7465730609747265655f726f6f7407", .address = "1220ea1a3edb3d1b660fb8260b9fa3bd46a6c77b67fe9a416be2481b75126d3a7b0a0000", .record = "2c00000006000000122000000000000000000000000000000000000000000000000000000000000000000000726573756d65", .json = "{\"shape\":\"checkpoint@1\",\"value\":{\"notes\":\"resume\",\"tree_root\":\"122000000000000000000000000000000000000000000000000000000000000000000000\"}}" },
    .{ .kind = .verdict, .shape = "010b04000963616e646964617465070865766964656e636507076f7574636f6d650c03046661696c0104706173730107756e6b6e6f776e010d72756c65735f6170706c6965640907", .address = "12204a0c0af5d1c9f5f05a50737c2cee6f440564f7e2565001526459db12e24652b40000", .record = "1220000000000000000000000000000000000000000000000000000000000000000000001e20111111111111111111111111111111111111111111111111111111111111111100005800000009000000680000002c000000010000000000000001000000000000000100000000000000122000000000000000000000000000000000000000000000000000000000000000000000", .json = "{\"shape\":\"verdict@1\",\"value\":{\"candidate\":\"122000000000000000000000000000000000000000000000000000000000000000000000\",\"evidence\":\"1e2011111111111111111111111111111111111111111111111111111111111111110000\",\"outcome\":\"pass\",\"rules_applied\":[\"122000000000000000000000000000000000000000000000000000000000000000000000\"]}}" },
    .{ .kind = .decision, .shape = "010b020006616e7377657206046361726407", .address = "122019b4aa5cbe18eef50563af11da4a9a01bfda23020493cc928429d1ac79c905860000", .record = "2c00000003000000122000000000000000000000000000000000000000000000000000000000000000000000796573", .json = "{\"shape\":\"decision@1\",\"value\":{\"answer\":\"yes\",\"card\":\"122000000000000000000000000000000000000000000000000000000000000000000000\"}}" },
    .{ .kind = .starved, .shape = "010b020004636172640706726561736f6e06", .address = "122089c7009d135885cfc2c5c258ee7c1c51881ac24abecb553b150e6d055bd809f00000", .record = "1220000000000000000000000000000000000000000000000000000000000000000000000000000030000000080000006361706163697479", .json = "{\"shape\":\"starved@1\",\"value\":{\"card\":\"122000000000000000000000000000000000000000000000000000000000000000000000\",\"reason\":\"capacity\"}}" },
};

fn unhex(hex: []const u8) ![]u8 {
    const bytes = try a.alloc(u8, hex.len / 2);
    errdefer a.free(bytes);
    _ = try std.fmt.hexToBytes(bytes, hex);
    return bytes;
}
fn expectHex(hex: []const u8, bytes: []const u8) !void {
    const expected = try unhex(hex);
    defer a.free(expected);
    try t.expectEqualSlices(u8, expected, bytes);
}
test "all fourteen shape payloads addresses records and embedded JSON fixtures" {
    try t.expectEqual(b.schemas.len, fixtures.len);
    for (fixtures) |f| {
        try t.expectEqual(f.kind, try b.kindForId(b.schema(f.kind).id));
        const payload = try b.shapeBytes(a, f.kind);
        defer a.free(payload);
        try expectHex(f.shape, payload);
        const address = try b.shapeAddress(a, f.kind);
        try expectHex(f.address, &address);
        var decoded = try b.codec.decodeShape(a, payload);
        defer decoded.deinit();
        const reencoded = try b.codec.encodeShape(a, decoded.type);
        defer a.free(reencoded);
        try t.expectEqualSlices(u8, payload, reencoded);
        var imported = try b.importTest(a, f.json);
        defer imported.deinit(a);
        try t.expectEqual(f.kind, imported.record.kind);
        try expectHex(f.record, imported.record.bytes);
        const json = try b.encodeJson(a, f.kind, imported.record.bytes);
        defer a.free(json);
        try t.expectEqualStrings(f.json, json);
        const encoded = try unhex(f.record);
        defer a.free(encoded);
        const from_binary = try b.encodeJson(a, f.kind, encoded);
        defer a.free(from_binary);
        try t.expectEqualStrings(f.json, from_binary);
        try t.expectEqualSlices(u8, &b.blobAddress(encoded), &imported.address);
    }
}

const Generator = struct {
    arena: std.mem.Allocator,
    random: std.Random,
    fn value(self: Generator, shape: b.codec.Type) anyerror!b.Value {
        return switch (shape) {
            .u64 => .{ .u64 = switch (self.random.uintLessThan(u8, 5)) {
                0 => 0,
                1 => b.max_safe_integer,
                else => self.random.uintLessThan(u64, b.max_safe_integer + 1),
            } },
            .text => blk: {
                const samples = [_][]const u8{ "", "x", "café", "\"\\\n\t\r\x00\x01\x08\x0b\x0c\x1f", "한글", "😀", "a\xcc\x85\xcc\x81", "x\xef\xbb\xbf", "src/storage/file.zig" };
                break :blk .{ .text = samples[self.random.uintLessThan(usize, samples.len)] };
            },
            .boolean => .{ .boolean = true },
            .addr => blk: {
                var addr: b.Address = .{0} ** 36;
                addr[0] = if (self.random.boolean()) 0x12 else 0x1e;
                addr[1] = 32;
                self.random.bytes(addr[2..34]);
                break :blk .{ .addr = addr };
            },
            .list => |child| blk: {
                const values = try self.arena.alloc(b.Value, self.random.uintLessThan(usize, 5));
                for (values) |*v| v.* = try self.value(child.*);
                break :blk .{ .list = values };
            },
            .record => |fs| blk: {
                const values = try self.arena.alloc(b.Value, fs.len);
                for (values, fs) |*v, f| v.* = try self.value(f.type);
                break :blk .{ .record = values };
            },
            .one_of => |fs| blk: {
                const i = self.random.uintLessThan(usize, fs.len);
                const child = try self.arena.create(b.Value);
                child.* = try self.value(fs[i].type);
                break :blk .{ .one_of = .{ .index = @intCast(i), .value = child } };
            },
            else => error.UnexpectedType,
        };
    }
};
test "15000 seeded random cards claims results roundtrip byte equally with stable addresses" {
    var prng = std.Random.DefaultPrng.init(0x52423031615eed01);
    for ([_]b.Kind{ .card, .claim, .result }) |kind| {
        for (0..5000) |_| {
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const g = Generator{ .arena = arena.allocator(), .random = prng.random() };
            const value = try g.value(b.schema(kind).type);
            const bytes = try b.encodeRecord(a, kind, value);
            defer a.free(bytes);
            const json = try b.encodeJson(a, kind, bytes);
            defer a.free(json);
            var imported = try b.importTest(a, json);
            defer imported.deinit(a);
            try t.expectEqual(kind, imported.record.kind);
            try t.expectEqualSlices(u8, bytes, imported.record.bytes);
            const exported = try b.encodeJson(a, kind, imported.record.bytes);
            defer a.free(exported);
            try t.expectEqualSlices(u8, json, exported);
            try t.expectEqualSlices(u8, &try b.recordAddress(kind, bytes), &imported.address);
        }
    }
    std.debug.print("Board roundtrips: cards=5000 claims=5000 results=5000 total=15000 seed=0x52423031615eed01\n", .{});
}

test "5000 seeded single byte JSON mutations refuse or represent a different value without panic" {
    var prng = std.Random.DefaultPrng.init(0x52423031616d7574);
    const random = prng.random();
    var accepted: usize = 0;
    var refused: usize = 0;
    for (0..5000) |i| {
        const f = fixtures[([_]usize{ 9, 4, 5 })[i % 3]];
        const mutated = try a.dupe(u8, f.json);
        defer a.free(mutated);
        const index = random.uintLessThan(usize, mutated.len);
        mutated[index] ^= random.intRangeAtMost(u8, 1, 255);
        if (b.importTest(a, mutated)) |result| {
            var imported = result;
            defer imported.deinit(a);
            const original = try unhex(f.record);
            defer a.free(original);
            try t.expect(imported.record.kind != f.kind or !std.mem.eql(u8, original, imported.record.bytes));
            const exported = try b.encodeJson(a, imported.record.kind, imported.record.bytes);
            defer a.free(exported);
            try t.expectEqualSlices(u8, mutated, exported);
            try t.expect(!std.mem.eql(u8, f.json, exported));
            accepted += 1;
        } else |_| refused += 1;
    }
    try t.expectEqual(@as(usize, 5000), accepted + refused);
    try t.expect(accepted > 0 and refused > 0);
    std.debug.print("Board JSON mutations: total=5000 different={d} refused={d} panics=0 seed=0x52423031616d7574\n", .{ accepted, refused });
}

fn refuse(json: []const u8) !void {
    if (b.decodeJson(a, json)) |result| {
        var record = result;
        record.deinit(a);
        return error.AcceptedNoncanonicalJson;
    } else |_| {}
}
fn refuseReplacement(source: []const u8, needle: []const u8, replacement: []const u8) !void {
    try t.expect(std.mem.indexOf(u8, source, needle) != null);
    const changed = try std.mem.replaceOwned(u8, a, source, needle, replacement);
    defer a.free(changed);
    try refuse(changed);
}
test "strict canonical JSON refuses whitespace sorting duplicates unknown fields versions floats and aliases" {
    const good = "{\"shape\":\"board@1\",\"value\":{\"threads\":[]}}";
    for ([_][]const u8{
        "",                                     "null",                                                 "[]",                                                   "{}",                                                 "true",                                                                          "{",                                                          "\xef\xbb\xbf" ++ good,
        " " ++ good,                            good ++ "\n",                                           good ++ "x",                                            "{\"value\":{\"threads\":[]},\"shape\":\"board@1\"}", "{\"shape\":\"board@1\",\"value\":{\"threads\":[]},\"value\":{\"threads\":[]}}", "{\"shape\":\"board@1\",\"value\":{\"threads\":[],\"x\":0}}", "{\"shape\":\"board@1\",\"value\":{\"threads\":[],\"threads\":[]}}",
        "{\"shape\":\"board@1\",\"value\":{}}", "{\"shape\":\"board@1\",\"value\":{\"threads\":null}}", "{\"shape\":\"board@1\",\"value\":{\"threads\":[[]]}}",
    }) |bad| try refuse(bad);
    try refuseReplacement(good, ":", ": ");
    try refuseReplacement(good, "board@1", "board@2");
    try refuseReplacement(good, "threads", "thre\\u0061ds");
    for ([_][]const u8{ "7.0", "7e0", "7E0", "07", "+7", "-0", "-1", "9007199254740992", "18446744073709551616", "true", "null", "\"7\"", "NaN", "Infinity" }) |n| {
        const replacement = try std.fmt.allocPrint(a, "\"priority\":{s}", .{n});
        defer a.free(replacement);
        try refuseReplacement(fixtures[9].json, "\"priority\":7", replacement);
    }
    try refuseReplacement(fixtures[9].json, "\"size\":\"M\"", "\"size\":\"XXL\"");
    try refuseReplacement(fixtures[9].json, "\"lane\":\"B\"", "\"lane\":\"Z\"");
    try refuseReplacement(fixtures[9].json, "\"min_worker\":\"sol\"", "\"min_worker\":\"unknown\"");
    try refuseReplacement(fixtures[9].json, "\"class\":\"hermetic\"", "\"class\":\"public\"");
    try refuseReplacement(fixtures[9].json, "\"exit\":\"green\",\"id\":\"B-01\"", "\"id\":\"B-01\",\"exit\":\"green\"");
    try refuseReplacement(fixtures[2].json, "café", "cafe\xcc\x81");
    try refuseReplacement(fixtures[2].json, "café", "caf\\u00e9");
    try refuseReplacement(fixtures[2].json, "café", "\xff");
    try refuseReplacement(fixtures[2].json, "café", "\xef\xbb\xbfhello");
    try refuseReplacement(fixtures[2].json, "\\n", "\\u000a");
    try refuseReplacement(fixtures[2].json, "\\n", "\n");
    try refuseReplacement(fixtures[2].json, "inline", "unknown");
    try refuseReplacement(fixtures[2].json, "café", "caf\\/é");
    try refuseReplacement(fixtures[7].json, "1e20", "1E20");
    try refuseReplacement(fixtures[7].json, "1e20", "1e");
    // Nonzero address-slot padding is rejected by grove_shape.
    const padded = try a.dupe(u8, fixtures[7].json);
    defer a.free(padded);
    padded[padded.len - 5] = '1';
    try refuse(padded);
    // Every truncated fixture, including cuts within UTF-8 and escapes, refuses.
    for (fixtures) |f| for (0..f.json.len) |n| try refuse(f.json[0..n]);
}

test "integer endpoints all enum variants and all schema shapes support the JSON domain" {
    var prng = std.Random.DefaultPrng.init(0x5242303161636f76);
    for (std.meta.tags(b.Kind)) |kind| {
        for (0..100) |_| {
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const g = Generator{ .arena = arena.allocator(), .random = prng.random() };
            const value = try g.value(b.schema(kind).type);
            const bytes = try b.encodeRecord(a, kind, value);
            defer a.free(bytes);
            const json = try b.encodeJson(a, kind, bytes);
            defer a.free(json);
            var imported = try b.importTest(a, json);
            defer imported.deinit(a);
            try t.expectEqualSlices(u8, bytes, imported.record.bytes);
        }
    }
    // Pin both inclusive endpoints independently of random generation.
    for ([_][]const u8{ "0", "9007199254740991" }) |n| {
        const replacement = try std.fmt.allocPrint(a, "\"priority\":{s}", .{n});
        defer a.free(replacement);
        const json = try std.mem.replaceOwned(u8, a, fixtures[9].json, "\"priority\":7", replacement);
        defer a.free(json);
        var imported = try b.importTest(a, json);
        defer imported.deinit(a);
    }
    std.debug.print("Board additional schema roundtrips: 14*100=1400\n", .{});
}

test "whole byte BLAKE3 address agrees with published empty vector" {
    try expectHex("1e20af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f32620000", &b.blobAddress(""));
    // Shape namespaces still use the normative domain-separated SHA-256 rule.
    try t.expectEqual(@as(u8, 0x12), (try b.shapeAddress(a, .card))[0]);
}

test "binary corruption refuses and JSON export does not silently coerce unsafe values" {
    const f = fixtures[6];
    const bytes = try unhex(f.record);
    defer a.free(bytes);
    // artifact-manifest size slot @48.
    std.mem.writeInt(u64, bytes[48..56], b.max_safe_integer + 1, .little);
    try t.expectError(error.UnsafeInteger, b.encodeJson(a, f.kind, bytes));
    try t.expectError(error.OutOfRange, b.recordAddress(f.kind, bytes[0..1]));
    const card = try unhex(fixtures[9].record);
    defer a.free(card);
    const view = try b.codec.decodeRecord(b.schema(.card).type, card, .{});
    const class = try (try view.field("class")).?.variant();
    card[class.value.pos] = 0;
    try t.expectError(error.InvalidEnum, b.encodeJson(a, .card, card));
    for (fixtures) |fx| {
        const canonical = try unhex(fx.record);
        defer a.free(canonical);
        const extra = try a.alloc(u8, canonical.len + 1);
        defer a.free(extra);
        @memcpy(extra[0..canonical.len], canonical);
        extra[canonical.len] = 0;
        try t.expectError(error.NonCanonical, b.encodeJson(a, fx.kind, extra));
    }
}

test "allocation failure cleanup through import decode encode and address lifecycle" {
    const Check = struct {
        fn run(alloc: std.mem.Allocator) !void {
            var imported = try b.importTest(alloc, fixtures[9].json);
            defer imported.deinit(alloc);
            const json = try b.encodeJson(alloc, imported.record.kind, imported.record.bytes);
            defer alloc.free(json);
            const shape = try b.shapeBytes(alloc, .card);
            defer alloc.free(shape);
            _ = try b.shapeAddress(alloc, .card);
        }
    };
    try t.checkAllAllocationFailures(a, Check.run, .{});
}

test "all declared enum tags and both post body variants import without coercion" {
    const cases = [_]struct { kind: b.Kind, fixture: usize, field: []const u8, old: []const u8, type: b.codec.Type }{
        .{ .kind = .card, .fixture = 9, .field = "size", .old = "M", .type = b.size_type },
        .{ .kind = .card, .fixture = 9, .field = "lane", .old = "B", .type = b.lane_type },
        .{ .kind = .card, .fixture = 9, .field = "class", .old = "hermetic", .type = b.class_type },
        .{ .kind = .card, .fixture = 9, .field = "min_worker", .old = "sol", .type = b.worker_type },
        .{ .kind = .verdict, .fixture = 11, .field = "outcome", .old = "pass", .type = b.schema(.verdict).type.record[2].type },
    };
    for (cases) |c| for (c.type.one_of) |variant| {
        const old = try std.fmt.allocPrint(a, "\"{s}\":\"{s}\"", .{ c.field, c.old });
        defer a.free(old);
        const new = try std.fmt.allocPrint(a, "\"{s}\":\"{s}\"", .{ c.field, variant.name });
        defer a.free(new);
        const json = try std.mem.replaceOwned(u8, a, fixtures[c.fixture].json, old, new);
        defer a.free(json);
        var imported = try b.importTest(a, json);
        defer imported.deinit(a);
        try t.expectEqual(c.kind, imported.record.kind);
        const view = try b.codec.decodeRecord(b.schema(c.kind).type, imported.record.bytes, .{});
        const tagged = try (try view.field(c.field)).?.variant();
        try t.expectEqualStrings(variant.name, c.type.one_of[tagged.index].name);
        try t.expect(try tagged.value.boolean());
    };
    const blob = "{\"shape\":\"post@1\",\"value\":{\"body\":{\"blob\":\"1e2011111111111111111111111111111111111111111111111111111111111111110000\"}}}";
    var imported = try b.importTest(a, blob);
    defer imported.deinit(a);
    try t.expectEqual(b.Kind.post, imported.record.kind);
    // The inline variant is already independently pinned in fixture 2.
}

test "inline record and worst case JSON escape boundaries remain bounded" {
    const body = try a.alloc(u8, 65536);
    defer a.free(body);
    @memset(body, 1); // Six JSON bytes per inline text byte.
    const inline_value: b.Value = .{ .text = body[0..65512] };
    const value: b.Value = .{ .record = &.{.{ .one_of = .{ .index = 1, .value = &inline_value } }} };
    const bytes = try b.encodeRecord(a, .post, value);
    defer a.free(bytes);
    try t.expectEqual(@as(usize, 65536), bytes.len);
    const json = try b.encodeJson(a, .post, bytes);
    defer a.free(json);
    try t.expect(json.len <= b.json_limit);
    var imported = try b.importTest(a, json);
    defer imported.deinit(a);
    try t.expectEqualSlices(u8, bytes, imported.record.bytes);
    for ([_]usize{ 65513, 65536 }) |length| {
        const large: b.Value = .{ .text = body[0..length] };
        const invalid: b.Value = .{ .record = &.{.{ .one_of = .{ .index = 1, .value = &large } }} };
        try t.expectError(error.TooLarge, b.encodeRecord(a, .post, invalid));
    }
    const oversized = try a.alloc(u8, b.json_limit + 1);
    defer a.free(oversized);
    @memset(oversized, ' ');
    try t.expectError(error.TooLarge, b.decodeJson(a, oversized));
}
