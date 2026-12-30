//! Codec, cursor and real storage enumeration qualification.
const std = @import("std");
const subject = @import("subject");
const f = @import("grove_format");
const s = subject.Scan(f);
const a = std.testing.allocator;
const t = std.testing;
const digest: f.Hash = .{ 0x12, 0x20 } ++ .{0x11} ** 32;
const address: f.Hash = .{ 0x1e, 0x20 } ++ .{0x11} ** 32;
const ciphertext: f.Hash = .{ 0x1e, 0x20 } ++ .{0x80} ** 32;
const seed: u64 = 0x523139610004;

fn expectHex(expected: []const u8, bytes: []const u8) !void {
    const hex = try a.alloc(u8, bytes.len * 2);
    defer a.free(hex);
    const chars = "0123456789abcdef";
    for (bytes, 0..) |byte, i| {
        hex[2 * i] = chars[byte >> 4];
        hex[2 * i + 1] = chars[byte & 15];
    }
    try t.expectEqualStrings(expected, hex);
}

fn proof(audit_seq: u64, allocator: std.mem.Allocator) ![]u8 {
    const event = f.RecoveryEvent{ .id = .{1} ** 32, .node = "peer", .segment = 1, .last_good = .{}, .bytes_dropped = 17 };
    const predecessor = f.Boundary{ .seq = audit_seq - 1, .hash = if (audit_seq == 1) f.genesis else digest, .end = if (audit_seq == 1) 0 else 64 };
    const audit = try f.makeAudit(allocator, event, "local", predecessor, "1970-01-01T00:00:00Z".*);
    defer audit.deinit(allocator);
    return f.encodeRecoveryProof(allocator, .{ .event_id = event.id, .predecessor = predecessor.hash, .receipt = audit.receipt });
}

test "kinds 1 2 and 3 have exact golden row bytes" {
    const cas = try s.encodeRows(a, .cas, &.{.{ .key = "ref/é", .value = &digest }});
    defer a.free(cas);
    try expectHex("060000007265662fc3a9220000001220" ++ "11" ** 32, cas);
    const node = try s.encodeRows(a, .nodes, &.{.{ .key = "local", .value = "" }});
    defer a.free(node);
    try expectHex("050000006c6f63616c00000000", node);
    const live = try s.encodeRows(a, .blobs, &.{.{ .key = &address, .value = &.{0} }});
    defer a.free(live);
    try expectHex("220000001e20" ++ "11" ** 32 ++ "0100000000", live);
    const stub_value = .{1} ++ ciphertext;
    const stub = try s.encodeRows(a, .blobs, &.{.{ .key = &address, .value = &stub_value }});
    defer a.free(stub);
    try expectHex("220000001e20" ++ "11" ** 32 ++ "23000000011e20" ++ "80" ** 32, stub);
    inline for (.{ .{ subject.Kind.cas, cas }, .{ subject.Kind.nodes, node }, .{ subject.Kind.blobs, live }, .{ subject.Kind.blobs, stub } }) |case| {
        const decoded = try s.decodeRows(a, case[0], case[1]);
        defer decoded.deinit(a);
        try t.expectEqual(@as(usize, 1), decoded.items.len);
        const encoded = try s.encodeRows(a, case[0], decoded.items);
        defer a.free(encoded);
        try t.expectEqualSlices(u8, case[1], encoded);
    }
}

test "kind 4 full golden row and big endian numeric cursor order" {
    // Independent R-01 peer-event golden proof, framed as a scan row.
    const event = f.RecoveryEvent{ .id = undefined, .node = "peer", .segment = 1, .last_good = .{}, .bytes_dropped = 17 };
    const id = try f.eventId(.{1} ** 16, event, 17);
    const audit = try f.makeAudit(a, event, "local", .{}, "1970-01-01T00:00:00Z".*);
    defer audit.deinit(a);
    const value = try f.encodeRecoveryProof(a, .{ .event_id = id, .predecessor = f.genesis, .receipt = audit.receipt });
    defer a.free(value);
    const key = try f.proofScanKey(1);
    const bytes = try s.encodeRows(a, .recovery, &.{.{ .key = &key, .value = value }});
    defer a.free(bytes);
    try expectHex("08000000000000000000000165010000" ++
        "52475256303030320200050035010000f10ad1f208d22821c59f0608d59679a47c3f8d57c3f202d567dcab4e607104c812200000000000000000000000000000000000000000000000000000000000000000ef0000007b226174223a22313937302d30312d30315430303a30303a30305a222c22626f6479223a7b2262797465735f64726f70706564223a31372c227365676d656e74223a226c6f672f706565722f7365672d3030303030312e6c6f67222c22736571223a307d2c2268617368223a2236333834373861346530353333366131383239336231633330613635353663613266366661636437613130323430663062346634373462653531323835346138222c226b696e64223a22746f726e5f7461696c222c226e6f6465223a226c6f63616c222c22707265765f68617368223a2247454e45534953222c22736571223a317d64c36c76f8e022faf9d5bb1dfd8e0e88e75b105b7f3e892919488d3a2e0ef79b", bytes);
    var source = s.Source.init(a);
    defer source.deinit();
    for ([_]u64{ 65536, 256, 1, 255, 65535, f.max_json_integer }) |seq| {
        const k = try f.proofScanKey(seq);
        const v = try proof(seq, a);
        defer a.free(v);
        try source.put(4, .{ .key = &k, .value = v });
    }
    var generation: u64 = 0;
    var cursor = try f.proofScanKey(255);
    for ([_]u64{ 256, 65535, 65536, f.max_json_integer }) |seq| {
        const page = try source.scan(a, 4, &cursor, 1, &generation);
        defer page.deinit(a);
        const rows = try s.decodeRows(a, .recovery, page.records);
        defer rows.deinit(a);
        try t.expectEqual(@as(usize, 1), page.count);
        try t.expectEqual(seq != f.max_json_integer, page.more);
        try t.expectEqual(seq, std.mem.readInt(u64, rows.items[0].key[0..8], .big));
        cursor = rows.items[0].key[0..8].*;
    }
}

test "codec and source reject malformed typed rows without mutation" {
    const invalid = [_]struct { kind: subject.Kind, row: s.Row }{
        .{ .kind = .cas, .row = .{ .key = "", .value = &digest } },
        .{ .kind = .cas, .row = .{ .key = "x" ** 513, .value = &digest } },
        .{ .kind = .cas, .row = .{ .key = "\xff", .value = &digest } },
        .{ .kind = .cas, .row = .{ .key = "x", .value = &([_]u8{0} ** 34) } },
        .{ .kind = .cas, .row = .{ .key = "x", .value = digest[0..33] } },
        .{ .kind = .nodes, .row = .{ .key = "x" ** 33, .value = "" } },
        .{ .kind = .nodes, .row = .{ .key = "bad/node", .value = "" } },
        .{ .kind = .nodes, .row = .{ .key = "local", .value = "x" } },
        .{ .kind = .blobs, .row = .{ .key = &([_]u8{0} ** 34), .value = &.{0} } },
        .{ .kind = .blobs, .row = .{ .key = &digest, .value = &.{0} } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = &(.{1} ++ digest) } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = "" } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = &.{2} } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = &.{ 0, 0 } } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = &.{1} } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = &(.{1} ++ address) } },
        .{ .kind = .blobs, .row = .{ .key = &address, .value = &([_]u8{1} ++ [_]u8{0} ** 34) } },
        .{ .kind = .recovery, .row = .{ .key = &([_]u8{0} ** 8), .value = "" } },
        .{ .kind = .recovery, .row = .{ .key = &([_]u8{0xff} ** 8), .value = "" } },
        .{ .kind = .recovery, .row = .{ .key = "short", .value = "" } },
    };
    var source = s.Source.init(a);
    defer source.deinit();
    for (invalid) |case| {
        try t.expectError(error.Corrupt, s.encodeRows(a, case.kind, &.{case.row}));
        try t.expectError(error.Corrupt, source.put(@intFromEnum(case.kind), case.row));
        try t.expectEqual(@as(u64, 1), source.generation);
        if (case.row.key.len > 0 and case.row.key.len <= 512) {
            const raw = try f.encodeScanRow(a, case.row);
            defer a.free(raw);
            try t.expectError(error.Corrupt, s.decodeRows(a, case.kind, raw));
        }
    }
    const v = try proof(1, a);
    defer a.free(v);
    const wrong_key = try f.proofScanKey(2);
    try t.expectError(error.Corrupt, source.put(4, .{ .key = &wrong_key, .value = v }));
    v[v.len - 1] ^= 1;
    const key = try f.proofScanKey(1);
    try t.expectError(error.Corrupt, source.put(4, .{ .key = &key, .value = v }));
    try t.expectEqual(@as(u64, 1), source.generation);
}

test "framing refuses every nonempty truncation oversized lengths and trailing bytes" {
    const kinds = [_]subject.Kind{ .cas, .nodes, .blobs, .recovery };
    const v = try proof(1, a);
    defer a.free(v);
    const key = try f.proofScanKey(1);
    const rows = [_]s.Row{ .{ .key = "key", .value = &digest }, .{ .key = "local", .value = "" }, .{ .key = &address, .value = &.{0} }, .{ .key = &key, .value = v } };
    for (kinds, rows) |kind, row| {
        const bytes = try s.encodeRows(a, kind, &.{row});
        defer a.free(bytes);
        for (1..bytes.len) |end| try t.expectError(error.Corrupt, s.decodeRows(a, kind, bytes[0..end]));
        const extra = try std.mem.concat(a, u8, &.{ bytes, &.{0} });
        defer a.free(extra);
        try t.expectError(error.Corrupt, s.decodeRows(a, kind, extra));
        const bad = try a.dupe(u8, bytes);
        defer a.free(bad);
        std.mem.writeInt(u32, bad[0..4], std.math.maxInt(u32), .little);
        try t.expectError(error.Corrupt, s.decodeRows(a, kind, bad));
        @memcpy(bad, bytes);
        std.mem.writeInt(u32, bad[4 + row.key.len ..][0..4], std.math.maxInt(u32), .little);
        try t.expectError(error.Corrupt, s.decodeRows(a, kind, bad));
        const empty = try s.decodeRows(a, kind, "");
        defer empty.deinit(a);
        try t.expectEqual(@as(usize, 0), empty.items.len);
    }
}

test "strict unsigned byte sorting rejects duplicates inversions and signed order" {
    const keys = [_][]const u8{ "a", "a\x00", "z", "é", "😀" };
    var source = s.Source.init(a);
    defer source.deinit();
    var i = keys.len;
    while (i != 0) {
        i -= 1;
        try source.put(1, .{ .key = keys[i], .value = &digest });
    }
    var generation: u64 = 0;
    const page = try source.scan(a, 1, "", 1024, &generation);
    defer page.deinit(a);
    const decoded = try s.decodeRows(a, .cas, page.records);
    defer decoded.deinit(a);
    for (keys, decoded.items) |key, row| try t.expectEqualStrings(key, row.key);
    const row1 = s.Row{ .key = "a", .value = &digest };
    const row2 = s.Row{ .key = "é", .value = &digest };
    for ([_][2]s.Row{ .{ row1, row1 }, .{ row2, row1 } }) |bad_rows| {
        try t.expectError(error.Corrupt, s.encodeRows(a, .cas, &bad_rows));
        const first = try f.encodeScanRow(a, bad_rows[0]);
        defer a.free(first);
        const second = try f.encodeScanRow(a, bad_rows[1]);
        defer a.free(second);
        const bytes = try std.mem.concat(a, u8, &.{ first, second });
        defer a.free(bytes);
        try t.expectError(error.Corrupt, s.decodeRows(a, .cas, bytes));
    }
}

test "empty starts generation and invalid arguments leave generation unchanged" {
    var source = s.Source.init(a);
    defer source.deinit();
    var generation: u64 = 0;
    for (1..5) |kind| {
        const page = try source.scan(a, @intCast(kind), "", 1, &generation);
        defer page.deinit(a);
        try t.expectEqual(@as(usize, 0), page.count);
        try t.expectEqual(@as(usize, 0), page.records.len);
        try t.expect(!page.more);
        try t.expectEqual(@as(u64, 1), generation);
    }
    generation = 0;
    for ([_]u32{ 0, 5, std.math.maxInt(u32) }) |kind| {
        try t.expectError(error.InvalidScan, source.scan(a, kind, "", 1, &generation));
        try t.expectError(error.InvalidScan, source.put(kind, .{ .key = "key", .value = &digest }));
        try t.expectError(error.InvalidScan, source.remove(kind, "key"));
    }
    for ([_]u32{ 0, 1025, std.math.maxInt(u32) }) |limit| try t.expectError(error.InvalidScan, source.scan(a, 1, "", limit, &generation));
    try t.expectError(error.InvalidScan, source.scan(a, 1, "x" ** 513, 1, &generation));
    try t.expectEqual(@as(u64, 0), generation);
}

test "exclusive after handles prefixes absent keys and end of stream" {
    var source = s.Source.init(a);
    defer source.deinit();
    for ([_][]const u8{ "a", "aa", "c" }) |key| try source.put(1, .{ .key = key, .value = &digest });
    const cases = [_]struct { after: []const u8, expected: []const u8, count: usize, more: bool }{
        .{ .after = "", .expected = "a", .count = 1, .more = true },
        .{ .after = "a", .expected = "aa", .count = 1, .more = true },
        .{ .after = "a\x00", .expected = "aa", .count = 1, .more = true },
        .{ .after = "b", .expected = "c", .count = 1, .more = false },
        .{ .after = "c", .expected = "", .count = 0, .more = false },
        .{ .after = "\xff", .expected = "", .count = 0, .more = false },
    };
    for (cases) |case| {
        var generation: u64 = 0;
        const page = try source.scan(a, 1, case.after, 1, &generation);
        defer page.deinit(a);
        try t.expectEqual(case.count, page.count);
        try t.expectEqual(case.more, page.more);
        const decoded = try s.decodeRows(a, .cas, page.records);
        defer decoded.deinit(a);
        if (case.count != 0) try t.expectEqualStrings(case.expected, decoded.items[0].key);
    }
}

test "limit 1024 and exact page boundaries report more correctly" {
    var source = s.Source.init(a);
    defer source.deinit();
    for (0..1025) |i| {
        var key: [4]u8 = undefined;
        _ = try std.fmt.bufPrint(&key, "{d:0>4}", .{i});
        try source.put(1, .{ .key = &key, .value = &digest });
    }
    var generation: u64 = 0;
    const first = try source.scan(a, 1, "", 1024, &generation);
    defer first.deinit(a);
    try t.expectEqual(@as(usize, 1024), first.count);
    try t.expect(first.more);
    const second = try source.scan(a, 1, "1023", 1024, &generation);
    defer second.deinit(a);
    try t.expectEqual(@as(usize, 1), second.count);
    try t.expect(!second.more);
    const exact = try source.scan(a, 1, "0000", 1024, &generation);
    defer exact.deinit(a);
    try t.expectEqual(@as(usize, 1024), exact.count);
    try t.expect(!exact.more);
    const rows = try s.decodeRows(a, .cas, first.records);
    defer rows.deinit(a);
    try t.expectEqualStrings("0000", rows.items[0].key);
    try t.expectEqualStrings("1023", rows.items[1023].key);
    const one = try f.encodeScanRow(a, .{ .key = "1024", .value = &digest });
    defer a.free(one);
    const too_many = try std.mem.concat(a, u8, &.{ first.records, one });
    defer a.free(too_many);
    try t.expectError(error.Corrupt, s.decodeRows(a, .cas, too_many));
}

fn expectChanged(source: *s.Source, generation: *u64) !void {
    const saved = generation.*;
    var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try t.expectError(error.ScanChanged, source.scan(fail.allocator(), 1, "a", 1, generation));
    try t.expect(!fail.has_induced_failure); // Refuses before row allocation.
    try t.expectEqual(saved, generation.*);
    generation.* = 0;
    const restarted = try source.scan(a, 1, "", 1024, generation);
    defer restarted.deinit(a);
    try t.expectEqual(source.generation, generation.*);
}

test "any intervening mutation refuses before rows and zero explicitly restarts" {
    var source = s.Source.init(a);
    defer source.deinit();
    try source.put(1, .{ .key = "a", .value = &digest });
    var generation: u64 = 0;
    const initial = try source.scan(a, 1, "", 1, &generation);
    defer initial.deinit(a);
    try source.put(1, .{ .key = "b", .value = &digest });
    try expectChanged(&source, &generation);
    try source.put(1, .{ .key = "a", .value = &ciphertext });
    try expectChanged(&source, &generation);
    try t.expect(try source.remove(1, "a"));
    try expectChanged(&source, &generation);
    try source.put(2, .{ .key = "peer", .value = "" });
    try expectChanged(&source, &generation);
    try source.invalidate();
    try expectChanged(&source, &generation);
    const saved = generation;
    try source.put(1, .{ .key = "b", .value = &digest });
    try t.expect(!try source.remove(1, "absent"));
    try t.expectEqual(saved, source.generation);
    var future = source.generation + 1;
    try t.expectError(error.ScanChanged, source.scan(a, 1, "", 1, &future));
}

test "generation cannot wrap and exhaustion cannot publish a mutation" {
    var source = s.Source.init(a);
    defer source.deinit();
    try source.put(1, .{ .key = "a", .value = &digest });
    source.generation = std.math.maxInt(u64);
    try t.expectError(error.GenerationExhausted, source.invalidate());
    try t.expectError(error.GenerationExhausted, source.put(1, .{ .key = "b", .value = &digest }));
    try t.expectError(error.GenerationExhausted, source.put(1, .{ .key = "a", .value = &ciphertext }));
    try t.expectError(error.GenerationExhausted, source.remove(1, "a"));
    var generation: u64 = 0;
    const page = try source.scan(a, 1, "", 1, &generation);
    defer page.deinit(a);
    try t.expectEqual(std.math.maxInt(u64), generation);
    try t.expectEqual(@as(usize, 1), page.count);
    const rows = try s.decodeRows(a, .cas, page.records);
    defer rows.deinit(a);
    try t.expectEqualSlices(u8, &digest, rows.items[0].value);
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    var source = s.Source.init(allocator);
    defer source.deinit();
    try source.put(1, .{ .key = "b", .value = &digest });
    try source.put(1, .{ .key = "a", .value = &digest });
    try source.put(1, .{ .key = "b", .value = &ciphertext });
    const v = try proof(1, allocator);
    defer allocator.free(v);
    const key = try f.proofScanKey(1);
    try source.put(4, .{ .key = &key, .value = v });
    for ([_]u32{ 1, 4 }) |kind| {
        var generation: u64 = 0;
        const page = try source.scan(allocator, kind, "", 1024, &generation);
        defer page.deinit(allocator);
        const rows = try s.decodeRows(allocator, @enumFromInt(kind), page.records);
        defer rows.deinit(allocator);
    }
    _ = try source.remove(1, "a");
}

test "allocation failure sweep frees partial row proof source and page allocations" {
    try t.checkAllAllocationFailures(a, allocationScenario, .{});
}

test "failed mutation and scan allocation preserve rows and caller generation" {
    for (0..3) |fail_index| {
        var fail = std.testing.FailingAllocator.init(a, .{});
        var source = s.Source.init(fail.allocator());
        defer source.deinit();
        // Insertion needs key, value and list growth allocations.
        fail.fail_index = fail.alloc_index + fail_index;
        try t.expectError(error.OutOfMemory, source.put(1, .{ .key = "a", .value = &digest }));
        try t.expectEqual(@as(u64, 1), source.generation);
        var generation: u64 = 0;
        const empty = try source.scan(a, 1, "", 1, &generation);
        defer empty.deinit(a);
        try t.expectEqual(@as(usize, 0), empty.count);
    }
    var source = s.Source.init(a);
    defer source.deinit();
    try source.put(1, .{ .key = "a", .value = &digest });
    var fail = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var generation: u64 = 0;
    try t.expectError(error.OutOfMemory, source.scan(fail.allocator(), 1, "", 1, &generation));
    try t.expectEqual(@as(u64, 0), generation);
}

test "source pages and decoded rows own their bytes independently" {
    var source = s.Source.init(a);
    defer source.deinit();
    var key = "key".*;
    var value = digest;
    try source.put(1, .{ .key = &key, .value = &value });
    @memset(&key, 'x');
    @memset(&value, 0);
    var generation: u64 = 0;
    const page = try source.scan(a, 1, "", 1, &generation);
    defer page.deinit(a);
    const rows = try s.decodeRows(a, .cas, page.records);
    defer rows.deinit(a);
    _ = try source.remove(1, "key");
    try t.expectEqualStrings("key", rows.items[0].key);
    @memset(page.records, 0);
    try t.expectEqualSlices(u8, &digest, rows.items[0].value);
}

fn rowLess(_: void, x: s.Row, y: s.Row) bool {
    return std.mem.order(u8, x.key, y.key) == .lt;
}

test "10000 seeded cursor walks across all four kinds never duplicate or skip" {
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var source = s.Source.init(a);
    defer source.deinit();
    var oracle: [4]std.ArrayList(s.Row) = [_]std.ArrayList(s.Row){.empty} ** 4;
    defer for (&oracle) |*rows| {
        for (rows.items) |row| row.deinit(a);
        rows.deinit(a);
    };
    for (1..5) |kind| {
        const n: usize = if (kind == 4) 8 else 40;
        for (0..n) |i| {
            const key: []u8 = switch (kind) {
                1 => try std.fmt.allocPrint(a, "ref/{d:0>3}/é", .{i * 2}),
                2 => try std.fmt.allocPrint(a, "node-{d:0>3}", .{i * 2}),
                3 => blk: {
                    var h = address;
                    random.bytes(h[2..]);
                    h[2] = @intCast(i * 2);
                    break :blk try a.dupe(u8, &h);
                },
                4 => try a.dupe(u8, &(try f.proofScanKey(1 + i * 255))),
                else => unreachable,
            };
            errdefer a.free(key);
            const value = switch (kind) {
                1 => try a.dupe(u8, &digest),
                2 => try a.dupe(u8, ""),
                3 => try a.dupe(u8, if (i % 2 == 0) &.{0} else &(.{1} ++ ciphertext)),
                4 => try proof(1 + i * 255, a),
                else => unreachable,
            };
            errdefer a.free(value);
            try oracle[kind - 1].append(a, .{ .key = key, .value = value });
        }
        // Deliberately randomize insertion; the independent oracle sorts once.
        random.shuffle(s.Row, oracle[kind - 1].items);
        for (oracle[kind - 1].items) |row| try source.put(@intCast(kind), row);
        std.mem.sort(s.Row, oracle[kind - 1].items, {}, rowLess);
    }
    for (0..10000) |iteration| {
        const kind: u32 = @intCast(iteration % 4 + 1);
        const expected = oracle[kind - 1].items;
        var cursor_buf: [512]u8 = undefined;
        var after: []const u8 = switch (iteration % 5) {
            0 => "",
            1 => expected[random.uintLessThan(usize, expected.len)].key,
            2 => "\xff",
            3 => "\x00",
            else => blk: {
                const len = random.uintLessThan(usize, 40) + 1;
                random.bytes(cursor_buf[0..len]);
                break :blk cursor_buf[0..len];
            },
        };
        var index: usize = 0;
        // Linear oracle, independent of the source's binary seek.
        while (index < expected.len and std.mem.order(u8, expected[index].key, after) != .gt) : (index += 1) {}
        var generation: u64 = 0;
        while (true) {
            const limit: u32 = if (iteration % 7 == 0) 1 else random.uintLessThan(u32, 1024) + 1;
            const page = try source.scan(a, kind, after, limit, &generation);
            defer page.deinit(a);
            const rows = try s.decodeRows(a, @enumFromInt(kind), page.records);
            defer rows.deinit(a);
            const count = @min(@as(usize, limit), expected.len - index);
            try t.expectEqual(count, page.count);
            try t.expectEqual(count, rows.items.len);
            for (rows.items) |row| {
                try t.expect(std.mem.order(u8, row.key, after) == .gt);
                try t.expectEqualSlices(u8, expected[index].key, row.key);
                try t.expectEqualSlices(u8, expected[index].value, row.value);
                index += 1;
            }
            try t.expectEqual(index < expected.len, page.more);
            if (!page.more) break;
            try t.expect(count > 0);
            const last = rows.items[count - 1].key;
            @memcpy(cursor_buf[0..last.len], last);
            after = cursor_buf[0..last.len];
        }
        try t.expectEqual(expected.len, index);
    }
}

const ar = subject.arena;
const rl = subject.receipt_log;
const Log = rl.Format2(f);
const identity: f.Format = .{ .store_id = .{1} ** 16, .node = "local" };

fn write(dir: std.Io.Dir, path: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(t.io, path, .{});
    defer file.close(t.io);
    try file.writePositionalAll(t.io, bytes, 0);
}
fn fixture(dir: std.Io.Dir) !void {
    const marker = try f.encodeFormat(a, identity);
    defer a.free(marker);
    try write(dir, "FORMAT", marker);
    try dir.createDirPath(t.io, "log/local");
    try write(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const commit = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
    defer a.free(commit);
    try write(dir, "log/local/COMMIT.A", commit);
}
const Meter = struct {
    used: usize = 0,
    peak: usize = 0,
    cap: usize = 128 * 1024,
    fn allocator(self: *Meter) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Meter = @ptrCast(@alignCast(ctx));
        if (len > self.cap - self.used) return null;
        const ptr = a.rawAlloc(len, alignment, ra) orelse return null;
        self.used += len;
        self.peak = @max(self.peak, self.used);
        return ptr;
    }
    fn resize(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *Meter = @ptrCast(@alignCast(ctx));
        if (n > self.cap - self.used + bytes.len) return false;
        if (!a.rawResize(bytes, alignment, n, ra)) return false;
        self.used = self.used - bytes.len + n;
        self.peak = @max(self.peak, self.used);
        return true;
    }
    fn remap(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *Meter = @ptrCast(@alignCast(ctx));
        if (n > self.cap - self.used + bytes.len) return null;
        const ptr = a.rawRemap(bytes, alignment, n, ra) orelse return null;
        self.used = self.used - bytes.len + n;
        self.peak = @max(self.peak, self.used);
        return ptr;
    }
    fn free(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *Meter = @ptrCast(@alignCast(ctx));
        a.rawFree(bytes, alignment, ra);
        self.used -= bytes.len;
    }
};
fn hashLess(_: void, x: ar.Hash, y: ar.Hash) bool {
    return std.mem.order(u8, &x, &y) == .lt;
}

test "storage inventory 10003 objects bounded pages and reopen cursors" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var log = try Log.open(a, t.io, tmp.dir, identity, .{});
    defer log.close();
    var blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = identity.store_id });
    defer blobs.close();
    const expected = try a.alloc(ar.Hash, 10003);
    defer a.free(expected);
    for (expected[0..10000], 0..) |*hash, i| {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, i, .little);
        hash.* = try blobs.put(&bytes);
    }
    expected[10000] = try blobs.putChunked("chunked inventory object");
    expected[10001] = try blobs.putSealed("sealed ciphertext", .{ .key_id = "k", .bucketed_size = 4096 });
    expected[10002] = ar.blake3Multihash("absent plaintext restored as a stub");
    try blobs.importRedaction(expected[10002], expected[10001]);
    const stub = expected[10002];
    const target = expected[10001];
    try blobs.redact(expected[0], target);
    const redacted = expected[0];
    // Unpublished ordinary/chunk staging and seal metadata must not be rows.
    try write(blobs.dir, "tmp-0123456789abcdef", "staging");
    const staging = ar.blake3Multihash("rootless staging");
    try blobs.dir.createDir(t.io, &ar.chunked.path(staging), .default_dir);
    std.mem.sort(ar.Hash, expected, {}, hashLess);
    var source = s.StorageSource{ .blobs = &blobs, .log = &log };
    var cursor: ar.Hash = undefined;
    var after: []const u8 = "";
    var generation: u64 = 0;
    var index: usize = 0;
    var pages: usize = 0;
    var peak: usize = 0;
    while (true) {
        var meter: Meter = .{};
        const page = try source.scan(meter.allocator(), 3, after, 256, &generation);
        peak = @max(peak, meter.peak);
        const rows = try s.decodeRows(a, .blobs, page.records);
        defer rows.deinit(a);
        try t.expectEqual(@min(@as(usize, 256), expected.len - index), rows.items.len);
        for (rows.items) |row| {
            try t.expectEqualSlices(u8, &expected[index], row.key);
            if (std.mem.eql(u8, row.key, &stub) or std.mem.eql(u8, row.key, &redacted)) {
                try t.expectEqualSlices(u8, &(.{1} ++ target), row.value);
            } else try t.expectEqualSlices(u8, &.{0}, row.value);
            index += 1;
        }
        const more = page.more;
        try t.expectEqual(index < expected.len, more);
        page.deinit(meter.allocator());
        try t.expectEqual(@as(usize, 0), meter.used);
        pages += 1;
        if (!more) break;
        cursor = rows.items[rows.items.len - 1].key[0..34].*;
        after = &cursor;
        // Every page resumes with the persistent cursor through a fresh handle.
        blobs.close();
        blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = identity.store_id });
        generation = 0;
    }
    try t.expectEqual(expected.len, index);
    // Exact, absent and short binary cursors after reopen, limits 1 and 256.
    for (0..64) |i| {
        const key = expected[(i * 157) % expected.len];
        for ([_]usize{ 2, 17, 34 }) |len| {
            var next: usize = 0;
            while (next < expected.len and std.mem.order(u8, &expected[next], key[0..len]) != .gt) : (next += 1) {}
            generation = 0;
            const page = try source.scan(a, 3, key[0..len], 1, &generation);
            defer page.deinit(a);
            const rows = try s.decodeRows(a, .blobs, page.records);
            defer rows.deinit(a);
            try t.expectEqual(@as(usize, @intFromBool(next < expected.len)), rows.items.len);
            if (next < expected.len) try t.expectEqualSlices(u8, &expected[next], rows.items[0].key);
        }
    }
    try t.expectError(error.Redacted, blobs.get(a, redacted, null));
    std.debug.print("R-19c inventory: objects={d} pages={d} limit=256 reopen_resumes={d} arbitrary_cursors=192 peak_heap={d} cap=131072 bytes; duplicates=0 omissions=0\n", .{ index, pages, pages - 1, peak });
}

test "storage 10003 objects resume through full reopen under 48 KiB including arena scratch" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const expected = try a.alloc(ar.Hash, 10003);
    defer a.free(expected);
    var redacted: [256]ar.Hash = undefined;
    {
        var blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = identity.store_id });
        defer blobs.close();
        for (expected[0..10000], 0..) |*hash, i| {
            var bytes: [8]u8 = undefined;
            std.mem.writeInt(u64, &bytes, 10000 - i, .little);
            hash.* = try blobs.put(&bytes);
        }
        std.mem.sort(ar.Hash, expected[0..10000], {}, hashLess);
        redacted = expected[0..256].*;
        expected[10000] = try blobs.putSealed("bounded scan ciphertext", .{ .key_id = "k", .bucketed_size = 4096 });
        expected[10001] = try blobs.putChunked("bounded scan chunk");
        expected[10002] = ar.blake3Multihash("bounded scan imported stub");
        try blobs.importRedaction(expected[10002], expected[10000]);
        for (redacted) |hash| try blobs.redact(hash, expected[10000]);
    }
    const target = expected[10000];
    const stub = expected[10002];
    std.mem.sort(ar.Hash, expected, {}, hashLess);
    var meter: Meter = .{ .cap = 48 * 1024 };
    var cursor: ar.Hash = undefined;
    var after: []const u8 = "";
    var index: usize = 0;
    var pages: usize = 0;
    while (true) {
        // Both handles and the generation token are fresh for every page.
        // Arena's own chunk-reader allocations share the enforced scan cap.
        var log = try Log.open(a, t.io, tmp.dir, identity, .{});
        defer log.close();
        var blobs = try ar.Arena.open(meter.allocator(), t.io, tmp.dir, "arena", .{ .sync = false, .store_id = identity.store_id });
        defer blobs.close();
        const source = s.StorageSource{ .blobs = &blobs, .log = &log };
        var generation: u64 = 0;
        const page = try source.scan(meter.allocator(), 3, after, 256, &generation);
        const more = page.more;
        {
            defer page.deinit(meter.allocator());
            const rows = try s.decodeRows(a, .blobs, page.records);
            defer rows.deinit(a);
            const count = @min(@as(usize, 256), expected.len - index);
            try t.expectEqual(count, page.count);
            try t.expectEqual(count, rows.items.len);
            for (rows.items) |row| {
                try t.expectEqualSlices(u8, &expected[index], row.key);
                const is_redacted = blk: {
                    if (std.mem.eql(u8, row.key, &stub)) break :blk true;
                    for (redacted) |hash| {
                        if (std.mem.eql(u8, row.key, &hash)) break :blk true;
                    }
                    break :blk false;
                };
                try t.expectEqualSlices(u8, if (is_redacted) &(.{1} ++ target) else &.{0}, row.value);
                index += 1;
            }
            try t.expectEqual(source.generation, generation);
            try t.expectEqual(index < expected.len, more);
            if (count != 0) cursor = rows.items[count - 1].key[0..34].*;
        }
        try t.expectEqual(@as(usize, 0), meter.used);
        pages += 1;
        if (!more) break;
        after = &cursor;
    }
    try t.expectEqual(expected.len, index);
    try t.expectEqual(@as(usize, 40), pages);
    // A saved terminal cursor stays exhausted through another full reopen.
    {
        var log = try Log.open(a, t.io, tmp.dir, identity, .{});
        defer log.close();
        var blobs = try ar.Arena.open(meter.allocator(), t.io, tmp.dir, "arena", .{ .sync = false, .store_id = identity.store_id });
        defer blobs.close();
        const source = s.StorageSource{ .blobs = &blobs, .log = &log };
        var generation: u64 = 0;
        const page = try source.scan(meter.allocator(), 3, &cursor, 256, &generation);
        defer page.deinit(meter.allocator());
        try t.expectEqual(@as(usize, 0), page.count);
        try t.expectEqual(@as(usize, 0), page.records.len);
        try t.expect(!page.more);
    }
    try t.expectEqual(@as(usize, 0), meter.used);
    std.debug.print("RN-06 inventory: objects={d} pages={d} limit=256 full_reopen_resumes={d} redacted=257 peak_heap={d} cap=49152 bytes (including Arena scratch); terminal_cursor=empty; duplicates=0 omissions=0\n", .{ index, pages, pages - 1, meter.peak });
}

test "storage CAS and durable nodes complete after reopen with stale refusal" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var log = try Log.open(a, t.io, tmp.dir, identity, .{});
    defer log.close();
    var blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer blobs.close();
    const hash = try blobs.put("CAS target");
    // One atomic publication, out of order, unset absent key excluded.
    _ = try log.casAll(&.{ .{ .key = "z", .expected = null, .new = hash }, .{ .key = "é", .expected = null, .new = digest }, .{ .key = "a", .expected = null, .new = hash }, .{ .key = "absent", .expected = null, .new = null } });
    for ([_][]const u8{ "z-peer", "a-peer", "local" }) |node| {
        const r = try log.append(node, "t", "1970-01-01T00:00:00Z", "{}");
        rl.freeReceipt(a, r);
    }
    log.close();
    log = try Log.open(a, t.io, tmp.dir, identity, .{});
    var source = s.StorageSource{ .blobs = &blobs, .log = &log };
    for ([_]u32{ 1, 2 }) |kind| {
        const names: []const []const u8 = if (kind == 1) &.{ "a", "z", "é" } else &.{ "a-peer", "local", "z-peer" };
        var generation: u64 = 0;
        var after: []const u8 = "";
        for (names, 0..) |name, i| {
            const page = try source.scan(a, kind, after, 1, &generation);
            defer page.deinit(a);
            const rows = try s.decodeRows(a, @enumFromInt(kind), page.records);
            defer rows.deinit(a);
            try t.expectEqual(@as(usize, 1), rows.items.len);
            try t.expectEqualStrings(name, rows.items[0].key);
            try t.expectEqual(i + 1 < names.len, page.more);
            if (kind == 1) try t.expectEqualSlices(u8, if (i == 2) &digest else &hash, rows.items[0].value) else try t.expectEqual(@as(usize, 0), rows.items[0].value.len);
            after = name;
        }
        try source.invalidate();
        var fail = t.FailingAllocator.init(a, .{ .fail_index = 0 });
        const saved = generation;
        try t.expectError(error.ScanChanged, source.scan(fail.allocator(), kind, "", 1, &generation));
        try t.expectEqual(saved, generation);
        try t.expect(!fail.has_induced_failure);
    }
    var generation: u64 = 0;
    const empty = try source.scan(a, 4, "", 1, &generation);
    defer empty.deinit(a);
    try t.expectEqual(@as(usize, 0), empty.count);
    try t.expect(!empty.more);
    source.generation = std.math.maxInt(u64);
    try t.expectError(error.GenerationExhausted, source.invalidate());
    std.debug.print("R-19c CAS/nodes: 3/3 keys, 3/3 committed nodes; paged after reopen; stale tokens refuse before allocation\n", .{});
}

fn storageAllocation(allocator: std.mem.Allocator, source: *s.StorageSource, kind: u32) !void {
    var generation: u64 = 0;
    const page = try source.scan(allocator, kind, "", 1, &generation);
    defer page.deinit(allocator);
    try t.expectEqual(source.generation, generation);
}

test "storage corrupt later row frees encoded prefix and preserves generation" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var log = try Log.open(a, t.io, tmp.dir, identity, .{});
    defer log.close();
    var meter: Meter = .{ .cap = 48 * 1024 };
    var blobs = try ar.Arena.open(meter.allocator(), t.io, tmp.dir, "arena", .{ .sync = false });
    defer blobs.close();
    var hashes = [_]ar.Hash{ try blobs.put("first"), try blobs.put("second"), try blobs.put("third") };
    std.mem.sort(ar.Hash, &hashes, {}, hashLess);
    const target = try blobs.putSealed("corrupt-row ciphertext", .{ .key_id = "k", .bucketed_size = 4096 });
    try blobs.redact(hashes[2], target);
    const hex = ar.hexName(hashes[2]);
    var path: [71]u8 = undefined;
    _ = try std.fmt.bufPrint(&path, "{s}/{s}", .{ hex[4..6], hex });
    const file = try blobs.dir.openFile(t.io, &path, .{ .mode = .read_write });
    defer file.close(t.io);
    var record: [ar.metadata.redaction_bytes]u8 = undefined;
    try t.expectEqual(record.len, try file.readPositionalAll(t.io, &record, 0));
    record[record.len - 1] ^= 1;
    try file.writePositionalAll(t.io, &record, 0);
    const source = s.StorageSource{ .blobs = &blobs, .log = &log, .generation = 7 };
    for ([_]u64{ 0, 7 }) |initial| {
        var generation = initial;
        try t.expectError(error.Corrupt, source.scan(meter.allocator(), 3, "", 256, &generation));
        try t.expectEqual(initial, generation);
        try t.expectEqual(@as(usize, 0), meter.used);
    }
    var unchanged: [ar.metadata.redaction_bytes]u8 = undefined;
    try t.expectEqual(record.len, try file.readPositionalAll(t.io, &unchanged, 0));
    try t.expectEqualSlices(u8, &record, &unchanged);
}

test "storage blob scan refuses the whole page when chunk redaction links disagree" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var log = try Log.open(a, t.io, tmp.dir, identity, .{});
    defer log.close();
    var blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false, .store_id = identity.store_id });
    defer blobs.close();

    // The two sealed targets double as live rows on either side of the chunk.
    const first = try blobs.putSealed("other\n\x1b\"", .{ .key_id = "k", .bucketed_size = 32 });
    const last = try blobs.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 32 });
    const bytes = try a.alloc(u8, ar.chunked.group_size + 1);
    defer a.free(bytes);
    @memset(bytes, 'q');
    const chunk = try blobs.putChunked(bytes);
    try t.expect(hashLess({}, first, chunk) and hashLess({}, chunk, last));
    try blobs.redactChunkGroup(chunk, 0, last);
    try blobs.redactChunkGroup(chunk, 1, last);

    const source = s.StorageSource{ .blobs = &blobs, .log = &log };
    var meter: Meter = .{};
    const allocator = meter.allocator();
    var generation: u64 = 0;
    {
        const page = try source.scan(allocator, 3, "", 3, &generation);
        defer page.deinit(allocator);
        try t.expectEqual(@as(usize, 3), page.count);
        try t.expect(!page.more);
        const rows = try s.decodeRows(a, .blobs, page.records);
        defer rows.deinit(a);
        try t.expectEqual(page.count, rows.items.len);
        for (rows.items, [_]ar.Hash{ first, chunk, last }) |row, key| {
            try t.expectEqualSlices(u8, &key, row.key);
        }
        try t.expectEqualSlices(u8, &.{0}, rows.items[0].value);
        try t.expectEqualSlices(u8, &(.{1} ++ last), rows.items[1].value);
        try t.expectEqualSlices(u8, &.{0}, rows.items[2].value);
    }
    try t.expectEqual(@as(usize, 0), meter.used);

    // Replace only the second group's stub with an authenticated link to first.
    const dir = try blobs.dir.openDir(t.io, &ar.chunked.path(chunk), .{});
    defer dir.close(t.io);
    const conflict = try ar.metadata.encodeRedaction(a, .{ .address = chunk, .ciphertext = first });
    defer a.free(conflict);
    try write(dir, "00000001", conflict);
    generation = 0;
    if (source.scan(allocator, 3, "", 3, &generation)) |page| {
        defer page.deinit(allocator);
        return error.ExpectedPageRefusal;
    } else |err| try t.expectEqual(error.UnrepresentableRedaction, err);
    try t.expectEqual(@as(u64, 0), generation);
    try t.expectEqual(@as(usize, 0), meter.used);

    const suffix = try source.scan(allocator, 3, &chunk, 3, &generation);
    defer suffix.deinit(allocator);
    try t.expectEqual(@as(usize, 1), suffix.count);
    try t.expect(!suffix.more);
    const rows = try s.decodeRows(a, .blobs, suffix.records);
    defer rows.deinit(a);
    try t.expectEqual(suffix.count, rows.items.len);
    try t.expectEqualSlices(u8, &last, rows.items[0].key);
    try t.expectEqualSlices(u8, &.{0}, rows.items[0].value);
}

test "storage page allocation failures leave generation and storage unchanged" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var log = try Log.open(a, t.io, tmp.dir, identity, .{});
    defer log.close();
    var blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer blobs.close();
    const hash = try blobs.put("immutable");
    _ = try log.cas("key", null, hash);
    var source = s.StorageSource{ .blobs = &blobs, .log = &log };
    for ([_]u32{ 0, 5, 0xffffffff }) |kind| {
        var generation: u64 = 0;
        try t.expectError(error.InvalidScan, source.scan(a, kind, "", 1, &generation));
        try t.expectEqual(@as(u64, 0), generation);
    }
    for ([_]u32{ 0, 1025 }) |limit| {
        var generation: u64 = 0;
        try t.expectError(error.InvalidScan, source.scan(a, 3, "", limit, &generation));
        try t.expectEqual(@as(u64, 0), generation);
    }
    for ([_]u32{ 1, 2, 3, 4 }) |kind| {
        try t.checkAllAllocationFailures(a, storageAllocation, .{ &source, kind });
        var fail = t.FailingAllocator.init(a, .{ .fail_index = 0 });
        var generation: u64 = 0;
        try t.expectError(error.OutOfMemory, source.scan(fail.allocator(), kind, "", 1, &generation));
        try t.expectEqual(@as(u64, 0), generation);
    }
    // A failed log mutation closes admission for Arena scans too.
    log.base.poisoned = true;
    for ([_]u32{ 1, 2, 3, 4 }) |kind| {
        var generation: u64 = 0;
        var fail = t.FailingAllocator.init(a, .{ .fail_index = 0 });
        try t.expectError(error.AppendOutcomeUnknown, source.scan(fail.allocator(), kind, "", 1, &generation));
        try t.expect(!fail.has_induced_failure);
        try t.expectEqual(@as(u64, 0), generation);
    }
    log.base.poisoned = false;
    const got = try blobs.get(a, hash, null);
    defer a.free(got);
    try t.expectEqualStrings("immutable", got);
    try t.expectEqualSlices(u8, &hash, &(try log.getKey("key")).?);
}

test "storage recovery scan seeks committed proofs across 255 256 and arbitrary cursors" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    const lock = try tmp.dir.createFile(t.io, "LOCK", .{});
    defer lock.close(t.io);
    try t.expect(try lock.tryLock(t.io, .exclusive));
    {
        var log = try Log.open(a, t.io, tmp.dir, identity, .{});
        defer log.close();
        var receipts: [254]rl.Receipt = undefined;
        var prev = rl.genesis;
        for (&receipts, 0..) |*r, i| {
            r.* = .{ .seq = i + 1, .prev = prev, .hash = try rl.v1.chainHash(a, "local", i + 1, prev, "t", "1970-01-01T00:00:00Z", "{}"), .kind = "t", .at = "1970-01-01T00:00:00Z", .body = "{}" };
            prev = r.hash;
        }
        _ = try log.importSegment("local", &receipts);
        for ([_][]const u8{ "a", "b", "c" }) |node| {
            const r = try log.append(node, "t", "1970-01-01T00:00:00Z", "{}");
            rl.freeReceipt(a, r);
        }
    }
    for ([_][]const u8{ "a", "b", "c", "local" }) |node| {
        const path = try std.fmt.allocPrint(a, "log/{s}/seg-000001.log", .{node});
        defer a.free(path);
        const file = try tmp.dir.createFile(t.io, path, .{ .truncate = false });
        defer file.close(t.io);
        try file.writePositionalAll(t.io, "x", (try file.stat(t.io)).size);
        try file.sync(t.io);
    }
    try t.expectError(error.RecoveryRequired, Log.open(a, t.io, tmp.dir, identity, .{}));
    var driver = rl.Recovery2(f){ .a = a, .io = t.io, .store = tmp.dir, .expected = identity, .fence = .writer_and_txlog_held };
    var recovered = try driver.recoverAndOpen();
    recovered.close();
    var log = try Log.open(a, t.io, tmp.dir, identity, .{});
    defer log.close();
    var blobs = try ar.Arena.open(a, t.io, tmp.dir, "arena", .{ .sync = false });
    defer blobs.close();
    var source = s.StorageSource{ .blobs = &blobs, .log = &log };
    var cursor: [8]u8 = .{0} ** 8;
    var generation: u64 = 0;
    for (255..259) |seq| {
        const page = try source.scan(a, 4, &cursor, 1, &generation);
        defer page.deinit(a);
        const rows = try s.decodeRows(a, .recovery, page.records);
        defer rows.deinit(a);
        try t.expectEqual(@as(usize, 1), rows.items.len);
        cursor = rows.items[0].key[0..8].*;
        try t.expectEqual(@as(u64, seq), std.mem.readInt(u64, &cursor, .big));
        try t.expectEqual(seq != 258, page.more);
        const proof_value = try f.decodeRecoveryProof(a, rows.items[0].value);
        defer proof_value.deinit(a);
        const rs = try log.read(a, "local", seq, 1);
        defer rl.freeReceipts(a, rs);
        const text = try rl.v1.receiptText(a, "local", rs[0]);
        defer a.free(text);
        try t.expectEqualSlices(u8, text, proof_value.receipt);
    }
    // Independent unsigned-byte oracle for every prefix and oversized key.
    const seek = try f.proofScanKey(256);
    const longer = seek ++ .{0};
    for ([_][]const u8{ "", seek[0..1], seek[0..7], &seek, &longer, "\xff" }) |after| {
        var expected_seq: u64 = 255;
        while (expected_seq <= 258) : (expected_seq += 1) {
            const key = try f.proofScanKey(expected_seq);
            if (std.mem.order(u8, &key, after) == .gt) break;
        }
        generation = 0;
        const page = try source.scan(a, 4, after, 2, &generation);
        defer page.deinit(a);
        const rows = try s.decodeRows(a, .recovery, page.records);
        defer rows.deinit(a);
        const count = @min(@as(u64, 2), 259 - expected_seq);
        try t.expectEqual(@as(usize, @intCast(count)), rows.items.len);
        for (rows.items) |row| {
            try t.expectEqual(expected_seq, std.mem.readInt(u64, row.key[0..8], .big));
            expected_seq += 1;
        }
        try t.expectEqual(expected_seq <= 258, page.more);
    }
    std.debug.print("R-19c recovery: 4/4 committed proofs (255..258), 4 pages, 6 arbitrary cursors; reopened and receipt-byte matched\n", .{});
}
