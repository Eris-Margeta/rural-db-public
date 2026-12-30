//! RU-07 exact bytes. Also the fixture of
//! replica_check_test.zig: test keys made from public text, and a signer for them.
const std = @import("std");
const codec = @import("replica_codec.zig");
const t = std.testing;
const P256 = std.crypto.ecc.P256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

/// The three hex blocks of section 11.
pub const example_head = hex(
    "727572616c2f686561642f31000000003cf42dfec250bc8b1e754b0dab93951f038b35a1e2e5e6f4a15102bd82da4e58" ++
        "8a440f3f10806bbd798cac33fd263777980561746c617300000000000000000000000000000000000000000000000000" ++
        "00002a0000000000000012203338abcbdb1b2d8286dee07992fc0861752aa59efefbc3b323b2b94291b6f3bf5ac7cfd8" ++
        "303706f28b58d36f6b963038bc814da1a7ad5446d7186b1bae4a0de31f4cae0f806b86e1f2c510fba31d066dbbefc486" ++
        "4d0c9dcab6325388af5c06ec",
);
pub const example_table = hex(
    "727572616c2f7461626c652f310000003cf42dfec250bc8b1e754b0dab93951f070000000000000003f1428eb2d2ca39" ++
        "ed7174749746cbf807535479fca7eec2d2c18babe23d79d5d603f1428eb2d2ca39ed7174749746cbf807535479fca7ee" ++
        "c2d2c18babe23d79d5d60300727572616c2f726f772f310000000000070000000000000001010561746c617300000000" ++
        "0000000000000000000000000000000000000000000000038b35a1e2e5e6f4a15102bd82da4e588a440f3f10806bbd79" ++
        "8cac33fd26377798edf89627fda07b1d98567d6b4d3cffd304686f6d6500000000000000000000000000000000000000" ++
        "000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000" ++
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
        "000000000000000000000000000000000000000000000000000000727572616c2f726f772f3100000000000700000000" ++
        "000000010206686172626f7200000000000000000000000000000000000000000000000000000257540b4aa955c862b4" ++
        "2c4ea32c8e60ad48f3813e77518e16b9e0c25e2461b486d56b68875226b718586bc48b8dbd1ca2066f66666963650000" ++
        "000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000" ++
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000727572616c2f" ++
        "726f772f31000000000007000000000000000201076f6c642d6d61630000000000000000000000000000000000000000" ++
        "000000000002958972a18ff92b3489c8e04c06eb2b652cc7d5eb793a80e761186f2ba6a2433830481b1b12414c5baa33" ++
        "07e1bb26c4a804686f6d6500000000000000000000000000000000000000000000000000000000030000000000000011" ++
        "0000000000000012200e709b821c1ba9068b0b3dc5564c07e6395fe5d8ace3361da5da29bba138469f1f791c80b8dc4c" ++
        "8c958d711761441c2229f65d142f2bd5c5df50efe718153a120addfdb14999f5727b41440f2956555dd14cd63079d557" ++
        "45e0a86e24f274bc9edfeef7d1681259bb5d7c1bab8f428b832087fffc30fb220244d4f3db266bafc876e703f9574525" ++
        "08fac267e895c56fc2356dcaae344168827d897f6dd9a7d4ac",
);
pub const example_held = hex(
    "727572616c2f68656c642f31000000003cf42dfec250bc8b1e754b0dab93951f0257540b4aa955c862b42c4ea32c8e60" ++
        "ad48f3813e77518e16b9e0c25e2461b48606686172626f72000000000000000000000000000000000000000000000000" ++
        "00000561746c61730000000000000000000000000000000000000000000000000000002a0000000000000012203338ab" ++
        "cbdb1b2d8286dee07992fc0861752aa59efefbc3b323b2b94291b6f3bfa6b1d87a9a8b77ac0b446449d44d6dcac44179" ++
        "de77b8b8a65253bfcf47161daf74eccdbf2d50b7b1955ed5cc1248210d153136ba4344bff34c01aada128b42f8",
);

pub fn sha(text: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(text, &out, .{});
    return out;
}

/// A test identity of the document's script. Never enrol one.
pub const Id = struct {
    d: [32]u8,
    key: codec.Key,

    pub fn init(comptime who: []const u8) !Id {
        const d = sha("rural RU-07 test key: " ++ who);
        return .{ .d = d, .key = (try P256.basePoint.mul(d, .big)).toCompressedSec1() };
    }

    /// ECDSA with the nonce of RFC 6979; S as it comes out, high or low.
    pub fn signAnyS(id: Id, message: []const u8) !codec.Signature {
        const Scalar = P256.scalar.Scalar;
        var wide: [48]u8 = @splat(0);
        wide[16..].* = sha(message);
        const e = Scalar.fromBytes48(wide, .big);
        const d = try Scalar.fromBytes(id.d, .big);
        var k: [32]u8 = @splat(0);
        var v: [32]u8 = @splat(1);
        for ([_]u8{ 0, 1 }) |tag| {
            var mac = Hmac.init(&k);
            mac.update(&v);
            mac.update(&.{tag});
            mac.update(&id.d);
            mac.update(&e.toBytes(.big));
            mac.final(&k);
            Hmac.create(&v, &v, &k);
        }
        Hmac.create(&v, &v, &k);
        const nonce = try Scalar.fromBytes(v, .big);
        const point = (try P256.basePoint.mul(v, .big)).affineCoordinates();
        wide[16..].* = point.x.toBytes(.big);
        const r = Scalar.fromBytes48(wide, .big);
        const s = nonce.invert().mul(e.add(r.mul(d)));
        return r.toBytes(.big) ++ s.toBytes(.big);
    }

    pub fn sign(id: Id, message: []const u8) !codec.Signature {
        const raw = try id.signAnyS(message);
        const other = otherS(raw);
        return if (std.mem.order(u8, raw[32..], other[32..]) == .lt) raw else other;
    }
};

/// The same signature with `n - S`.
pub fn otherS(raw: codec.Signature) codec.Signature {
    return raw[0..32].* ++ (P256.scalar.neg(raw[32..].*, .big) catch unreachable);
}

pub const store_id: codec.StoreId = hex("3cf42dfec250bc8b1e754b0dab93951f");

pub fn name(text: []const u8) codec.Name {
    return codec.Name.init(text) catch unreachable;
}
pub fn machine(comptime n: []const u8) codec.Machine {
    return sha("rural RU-07 example machine " ++ n)[0..16].*;
}
pub fn at(seq: u64, comptime text: []const u8) codec.Position {
    return .{ .seq = seq, .hash = .{ 0x12, 0x20 } ++ sha(text) };
}
pub const row42 = "example: row 42 of atlas";
pub const row17 = "example: row 17 of old-mac";

pub fn closingOf(id: Id, node: []const u8, end: codec.Position) !codec.Closing {
    const head: codec.Head = .{ .store_id = store_id, .key = id.key, .node = name(node), .at = end };
    return .{ .at = end, .signature = try id.sign(&try head.message()) };
}

/// The rows of example 2.
pub fn exampleRows() ![3]codec.Row {
    const old_mac = try Id.init("old-mac");
    return .{
        .{ .role = .member, .node = name("atlas"), .key = (try Id.init("atlas")).key, .machine = machine("1"), .site = name("home"), .classes = 3 },
        .{ .role = .keeper, .node = name("harbor"), .key = (try Id.init("harbor")).key, .machine = machine("2"), .site = name("office"), .classes = 1 },
        .{ .role = .member, .node = name("old-mac"), .key = old_mac.key, .machine = machine("3"), .site = name("home"), .classes = 3, .closing = try closingOf(old_mac, "old-mac", at(17, row17)) },
    };
}

test "RU-07 codec: example 1, the head statement, byte for byte" {
    const atlas = try Id.init("atlas");
    const head: codec.Head = .{ .store_id = store_id, .key = atlas.key, .node = name("atlas"), .at = at(42, row42) };
    const message = try head.message();
    try t.expectEqualSlices(u8, &example_head, &(message ++ try atlas.sign(&message)));
    try t.expectEqualDeep(head, try codec.Head.decode(&example_head));
}

test "RU-07 codec: example 2, the replica table, byte for byte" {
    const admin = try Id.init("administrator");
    const rows = try exampleRows();
    const header: codec.Table.Header = .{ .store_id = store_id, .version = 7, .signed_by = admin.key, .admin_key = admin.key };
    var buffer: [codec.max_table_len]u8 = undefined;
    const message = try codec.Table.encodeMessage(&buffer, header, &rows);
    const signature = try admin.sign(message);
    try t.expectEqualSlices(u8, &example_table, try std.mem.concat(arena(), u8, &.{ message, &signature }));

    const table = try codec.Table.decode(&example_table);
    try table.checkRows();
    try t.expectEqual(header, codec.Table.Header{ .store_id = table.storeId(), .version = table.version(), .signed_by = table.signedBy(), .admin_key = table.adminKey() });
    try t.expectEqual(3, table.len());
    for (rows, 0..) |row, i| try t.expectEqualDeep(row, try table.row(i));
    try t.expectError(error.NoSpaceLeft, codec.Table.encodeMessage(buffer[0 .. message.len - 1], header, &rows));
}

test "RU-07 codec: example 3, the held statement, byte for byte" {
    const harbor = try Id.init("harbor");
    const held: codec.Held = .{ .store_id = store_id, .key = harbor.key, .holder = name("harbor"), .node = name("atlas"), .at = at(42, row42) };
    const message = try held.message();
    try t.expectEqualSlices(u8, &example_held, &(message ++ try harbor.sign(&message)));
    try t.expectEqualDeep(held, try codec.Held.decode(&example_held));
}

var arena_state: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
/// Scratch for tests; lives as long as the test process.
pub fn arena() std.mem.Allocator {
    return arena_state.allocator();
}

test "RU-07 codec: the domain strings are those of section 3" {
    const want = [_][]const u8{ "727572616c2f726f772f310000000000", "727572616c2f7461626c652f31000000", "727572616c2f686561642f3100000000", "727572616c2f68656c642f3100000000" };
    for (std.enums.values(codec.Domain), want) |domain, text| try t.expectEqualSlices(u8, text, &std.fmt.bytesToHex(domain.tag(), .lower));
}

test "RU-07 codec: another number is UnknownVersion, another domain is Malformed" {
    var bytes = example_head;
    for ([_][]const u8{ "rural/head/2", "rural/head/10", "rural/head/0", "rural/table/2", "rural/row/99999" }) |text| {
        @memset(bytes[0..16], 0);
        @memcpy(bytes[0..text.len], text);
        try t.expectError(error.UnknownVersion, codec.Head.decode(&bytes));
    }
    for ([_][]const u8{ "rural/row/1", "rural/table/1", "rural/held/1", "rural/head/", "rural/head/x", "rural/head/1x", "rural/head/2\x001", "rural/heat/2", "grove-head/1" }) |text| {
        @memset(bytes[0..16], 0);
        @memcpy(bytes[0..text.len], text);
        try t.expectError(error.Malformed, codec.Head.decode(&bytes));
    }
}

test "RU-07 codec: names" {
    const longest = "abcdefghijklmnopqrstuvwxyz-_0189";
    try t.expectEqualStrings(longest, name(longest).slice());
    for ([_][]const u8{ "", longest ++ "x", "a b", "a/b", "a\x00", "\xc3\xa9" }) |text| try t.expectError(error.Malformed, codec.Name.init(text));
    var raw = name("atlas").raw;
    raw[32] = 'x'; // behind the name
    try t.expectError(error.Malformed, codec.Name.decode(&raw));
    raw = name("atlas").raw;
    raw[0] = 33;
    try t.expectError(error.Malformed, codec.Name.decode(&raw));
}

test "RU-07 codec: positions" {
    const good = [_]codec.Position{ .empty, at(1, "x"), at(codec.max_sequence, "x") };
    for (good) |p| try t.expectEqual(p, try codec.Position.decode(&try p.encode()));
    var wrong_hash = at(1, "x");
    wrong_hash.hash[0] = 0x1e;
    const bad = [_]codec.Position{ at(0, "x"), .{ .seq = 1, .hash = codec.Position.empty.hash }, at(codec.max_sequence + 1, "x"), wrong_hash };
    for (bad) |p| try t.expectError(error.Malformed, p.encode());
}

test "RU-07 codec: every rule of a row" {
    const raw = codec.Table.decode(&example_table) catch unreachable;
    const active = raw.rowBytes(0).*;
    const retired = raw.rowBytes(2).*;
    _ = try codec.Row.decode(&active, 7);
    _ = try codec.Row.decode(&retired, 7);
    try t.expectError(error.Malformed, codec.Row.decode(&active, 8));
    const Change = struct { from: usize, bytes: []const u8 };
    // One wrong field each: domain, version, state, role, node, machine, site, closing fields.
    for ([_]Change{
        .{ .from = 6, .bytes = "x" },          .{ .from = 16, .bytes = "\x08" },
        .{ .from = 24, .bytes = "\x00" },      .{ .from = 24, .bytes = "\x03" },
        .{ .from = 25, .bytes = "\x00" },      .{ .from = 25, .bytes = "\x04" },
        .{ .from = 26, .bytes = "\x00" },      .{ .from = 92, .bytes = &@as([16]u8, @splat(0)) },
        .{ .from = 108, .bytes = "\x21" },     .{ .from = 149, .bytes = "\x01" },
        .{ .from = 157, .bytes = "\x12\x20" }, .{ .from = 254, .bytes = "\x01" },
    }) |change| {
        var bytes = active;
        @memcpy(bytes[change.from..][0..change.bytes.len], change.bytes);
        try t.expectError(error.Malformed, codec.Row.decode(&bytes, 7));
    }
    // Retired without a head: the empty-log hash and no signature.
    var bytes = retired;
    @memset(bytes[149..255], 0);
    try t.expectError(error.Malformed, codec.Row.decode(&bytes, 7));
    bytes[157..159].* = .{ 0x12, 0x20 };
    try t.expectEqual(0, (try codec.Row.decode(&bytes, 7)).closing.?.at.seq);
    bytes[200] = 1;
    try t.expectError(error.Malformed, codec.Row.decode(&bytes, 7));
}

test "RU-07 codec: encoders refuse what decoders refuse" {
    var buffer: [codec.max_table_len]u8 = undefined;
    var rows = try exampleRows();
    const key = rows[0].key;
    const good: codec.Table.Header = .{ .store_id = store_id, .version = 7, .signed_by = key, .admin_key = key };
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, good, &.{}));
    var header = good;
    header.version = 0;
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, header, &rows));
    header.version = codec.max_sequence + 1;
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, header, &rows));
    header = good;
    header.store_id = @splat(0);
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, header, &rows));
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, good, &.{ rows[1], rows[0] }));
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, good, &.{ rows[0], rows[0] }));
    rows[0].machine = @splat(0);
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, good, &rows));

    var held = try codec.Held.decode(&example_held);
    held.at = .empty;
    try t.expectError(error.Malformed, held.message());
    held = try codec.Held.decode(&example_held);
    held.node = held.holder;
    try t.expectError(error.Malformed, held.message());
}

test "RU-07 codec: 256 rows fit one envelope, 257 are refused" {
    try t.expectEqual(65_452, codec.max_table_len);
    try t.expect(codec.max_table_len <= @import("grove_format.zig").max_payload);
    const rows = try arena().alloc(codec.Row, codec.max_rows + 1);
    const one = (try exampleRows())[0];
    for (rows, 0..) |*row, i| {
        row.* = one;
        row.node = name(try std.fmt.allocPrint(arena(), "n{d:0>3}", .{i}));
    }
    const header: codec.Table.Header = .{ .store_id = store_id, .version = 1, .signed_by = one.key, .admin_key = one.key };
    var buffer: [codec.max_table_len + codec.row_len]u8 = @splat(0);
    _ = try codec.Table.encodeMessage(&buffer, header, rows[0..codec.max_rows]);
    const table = try codec.Table.decode(buffer[0..codec.max_table_len]);
    try table.checkRows();
    try t.expectEqual(codec.max_rows, table.len());
    try t.expectError(error.Malformed, codec.Table.encodeMessage(&buffer, header, rows));
    std.mem.writeInt(u16, buffer[106..108], codec.max_rows + 1, .little);
    try t.expectError(error.Malformed, codec.Table.decode(&buffer));
    std.mem.writeInt(u16, buffer[106..108], 0, .little);
    try t.expectError(error.Malformed, codec.Table.decode(buffer[0 .. codec.table_header_len + codec.signature_len]));
}

fn decodeAll(bytes: []const u8) usize {
    var accepted: usize = 0;
    if (codec.Head.decode(bytes)) |head| {
        const message = head.message() catch @panic("a decoded head does not encode");
        if (!std.mem.eql(u8, &message, bytes[0..message.len])) @panic("a head has two encodings");
        accepted += 1;
    } else |_| {}
    if (codec.Held.decode(bytes)) |held| {
        const message = held.message() catch @panic("a decoded held statement does not encode");
        if (!std.mem.eql(u8, &message, bytes[0..message.len])) @panic("a held statement has two encodings");
        accepted += 1;
    } else |_| {}
    if (codec.Table.decode(bytes)) |table| {
        for (0..table.len()) |i| {
            const row = table.row(i) catch continue;
            const again = row.encode(table.version()) catch @panic("a decoded row does not encode");
            if (!std.mem.eql(u8, &again, table.rowBytes(i))) @panic("a row has two encodings");
            accepted += 1;
        }
        table.checkRows() catch {};
    } else |_| {}
    return accepted;
}

test "RU-07 codec: every cut and every added byte is refused, nothing is read beyond the end" {
    inline for (.{ &example_head, &example_table, &example_held }) |whole| {
        for (0..whole.len + 1) |n| {
            // An allocation of exactly n bytes: a read beyond it is a fault here.
            const cut = try t.allocator.dupe(u8, whole[0..n]);
            defer t.allocator.free(cut);
            try t.expectEqual(n == whole.len, decodeAll(cut) != 0);
        }
        try t.expectEqual(0, decodeAll(whole ++ "\x00"));
    }
}

test "RU-07 codec: fuzz, no decoder crashes and no bytes have two readings" {
    var random_state: std.Random.DefaultPrng = .init(0x5eed_0207);
    const random = random_state.random();
    const corpus = [_][]const u8{ &example_head, &example_table, &example_held };
    var buffer: [example_table.len + 8]u8 = undefined;
    var accepted: usize = 0;
    for (0..60_000) |_| {
        const seed = corpus[random.uintLessThan(usize, corpus.len)];
        @memset(&buffer, 0);
        @memcpy(buffer[0..seed.len], seed);
        var n = seed.len;
        if (random.uintLessThan(u8, 4) == 0) n = random.uintAtMost(usize, buffer.len);
        if (random.uintLessThan(u8, 16) == 0) random.bytes(buffer[@min(16, n)..n]) else for (0..random.uintAtMost(u8, 3)) |_| {
            buffer[random.uintLessThan(usize, buffer.len)] = random.int(u8);
        }
        accepted += decodeAll(buffer[0..n]);
    }
    try t.expect(accepted > 1000); // the run got behind the first check
}
