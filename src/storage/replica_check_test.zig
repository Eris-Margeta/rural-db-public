//! RU-07 decisions: one test per refusal with an
//! input that fails only there, the three examples under every changed bit, and the five broken
//! variants of formal/RuralSignedHeads.tla, each caught by the scenario with its name.
const std = @import("std");
const codec = @import("replica_codec.zig");
const check = @import("replica_check.zig");
const receipts = @import("receipt_log.zig");
const fx = @import("replica_codec_test.zig");
const t = std.testing;
const Id = fx.Id;
const Row = codec.Row;
const Position = codec.Position;
const name = fx.name;
const at = fx.at;
const store = fx.store_id;
const other_store: codec.StoreId = @splat(9);

fn dupe(bytes: []const u8) []u8 {
    return fx.arena().dupe(u8, bytes) catch @panic("out of memory");
}

/// The bytes of a table with a true signature by `signer`.
fn signTable(signer: Id, header: codec.Table.Header, rows: []const Row) ![]u8 {
    const buffer = try fx.arena().alloc(u8, codec.table_header_len + rows.len * codec.row_len + codec.signature_len);
    const message = try codec.Table.encodeMessage(buffer, header, rows);
    try resign(signer, buffer[0 .. message.len + codec.signature_len]);
    return buffer;
}
/// Puts a true signature behind bytes that an encoder would refuse to write.
fn resign(signer: Id, bytes: []u8) !void {
    const split = bytes.len - codec.signature_len;
    bytes[split..][0..64].* = try signer.sign(bytes[0..split]);
}

const Ids = struct {
    admin: Id,
    admin2: Id,
    atlas: Id,
    atlas2: Id,
    harbor: Id,
    old_mac: Id,
    stranger: Id,

    fn init() !Ids {
        return .{
            .admin = try Id.init("administrator"),
            .admin2 = try Id.init("administrator 2"),
            .atlas = try Id.init("atlas"),
            .atlas2 = try Id.init("atlas 2"),
            .harbor = try Id.init("harbor"),
            .old_mac = try Id.init("old-mac"),
            .stranger = try Id.init("stranger"),
        };
    }

    fn pin(ids: Ids) check.Pin {
        return .{ .admin_key = ids.admin.key, .floor = 1 };
    }
    fn header(ids: Ids, version: u64) codec.Table.Header {
        return .{ .store_id = store, .version = version, .signed_by = ids.admin.key, .admin_key = ids.admin.key };
    }
    fn table(ids: Ids, version: u64, rows: []const Row) ![]u8 {
        return signTable(ids.admin, ids.header(version), rows);
    }
};

/// Example 2 in force.
fn example() !check.InForce {
    return check.tableFromDisk(store, &fx.example_table);
}

fn take(ids: Ids, bytes: []const u8, held: ?check.InForce) check.TableError!check.InForce {
    return switch (try check.checkTable(store, bytes, ids.pin(), held)) {
        .accepted => |in_force| in_force,
        .unchanged => held.?,
    };
}

fn headBytes(id: Id, node: []const u8, end: Position) ![codec.head_len]u8 {
    const head: codec.Head = .{ .store_id = store, .key = id.key, .node = name(node), .at = end };
    const message = try head.message();
    return message ++ try id.sign(&message);
}
fn heldBytes(id: Id, holder: []const u8, node: []const u8, end: Position) ![codec.held_len]u8 {
    const held: codec.Held = .{ .store_id = store, .key = id.key, .holder = name(holder), .node = name(node), .at = end };
    const message = try held.message();
    return message ++ try id.sign(&message);
}

/// `n` chained records of `node`. Two different bodies make two different logs.
fn chain(node: []const u8, comptime n: usize, body: []const u8) ![n]receipts.Receipt {
    const when = "2026-12-25T00:00:00Z";
    var out: [n]receipts.Receipt = undefined;
    var prev = receipts.genesis;
    for (&out, 1..) |*r, seq| {
        r.* = .{ .seq = seq, .prev = prev, .hash = try receipts.v1.chainHash(fx.arena(), node, seq, prev, "t", when, body), .kind = "t", .at = when, .body = body };
        prev = r.hash;
    }
    return out;
}
fn endOf(records: []const receipts.Receipt) Position {
    const last = records[records.len - 1];
    return .{ .seq = last.seq, .hash = last.hash };
}

// ---------------------------------------------------------------------------------------------
// Signatures and keys

test "RU-07 check: high S is refused although std.crypto accepts it" {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const ids = try Ids.init();
    const message = fx.example_head[0..codec.head_message_len];
    const low = fx.example_head[codec.head_message_len..][0..64].*;
    const high = fx.otherS(low);
    try Ecdsa.Signature.fromBytes(high).verify(message, try Ecdsa.PublicKey.fromSec1(&ids.atlas.key));
    try check.checkSignature(ids.atlas.key, message, low);
    try t.expectError(error.HighS, check.checkSignature(ids.atlas.key, message, high));
    try t.expectEqual(low, try check.finishSignature(message, high, ids.atlas.key));
    try t.expectEqual(low, try check.finishSignature(message, low, ids.atlas.key));
    try t.expectError(error.SignerWrongKey, check.finishSignature(message, low, ids.harbor.key));
}

test "RU-07 check: r and s at their limits" {
    const ids = try Ids.init();
    var order: [32]u8 = undefined;
    std.mem.writeInt(u256, &order, std.crypto.ecc.P256.scalar.field_order, .big);
    var half: [32]u8 = undefined;
    std.mem.writeInt(u256, &half, std.crypto.ecc.P256.scalar.field_order / 2, .big);
    var over: [32]u8 = undefined;
    std.mem.writeInt(u256, &over, std.crypto.ecc.P256.scalar.field_order / 2 + 1, .big);
    const zero: [32]u8 = @splat(0);
    const good = fx.example_head[codec.head_message_len..][0..64].*;
    const Case = struct { r: [32]u8, s: [32]u8, want: anyerror };
    for ([_]Case{
        .{ .r = zero, .s = good[32..].*, .want = error.BadSignature },
        .{ .r = order, .s = good[32..].*, .want = error.BadSignature },
        .{ .r = @splat(0xff), .s = good[32..].*, .want = error.BadSignature },
        .{ .r = good[0..32].*, .s = zero, .want = error.BadSignature },
        .{ .r = good[0..32].*, .s = half, .want = error.BadSignature },
        .{ .r = good[0..32].*, .s = over, .want = error.HighS },
        .{ .r = good[0..32].*, .s = order, .want = error.HighS },
        .{ .r = good[0..32].*, .s = @splat(0xff), .want = error.HighS },
    }) |case| {
        const message = fx.example_head[0..codec.head_message_len];
        try t.expectError(case.want, check.checkSignature(ids.atlas.key, message, case.r ++ case.s));
        try t.expectError(error.SignerWrongKey, check.finishSignature(message, case.r ++ case.s, ids.atlas.key));
    }
}

/// 02 and an x that is on no point of the curve.
fn offCurve() codec.Key {
    var key: codec.Key = @splat(0);
    key[0] = 2;
    while (true) {
        key[32] += 1;
        check.checkKey(&key) catch return key;
    }
}

test "RU-07 check: what is no key" {
    const ids = try Ids.init();
    try check.checkKey(&ids.atlas.key);
    var long: [65]u8 = undefined;
    long = (try std.crypto.ecc.P256.fromSec1(&ids.atlas.key)).toUncompressedSec1();
    try t.expectError(error.KeyInvalid, check.checkKey(&long));
    try t.expectError(error.KeyInvalid, check.checkKey(&.{0})); // std.crypto takes this one
    try t.expectError(error.KeyInvalid, check.checkKey(&.{}));
    try t.expectError(error.KeyInvalid, check.checkKey(ids.atlas.key[0..32]));
    var bytes = ids.atlas.key;
    for ([_]u8{ 0, 1, 4, 5, 0xff }) |first| {
        bytes[0] = first;
        try t.expectError(error.KeyInvalid, check.checkKey(&bytes));
    }
    // x = p + 5 is the point with x = 5 written a second way.
    bytes[0] = 2;
    std.mem.writeInt(u256, bytes[1..33], std.crypto.ecc.P256.Fe.field_order + 5, .big);
    try t.expectError(error.KeyInvalid, check.checkKey(&bytes));
    const off = offCurve();
    try t.expectError(error.KeyInvalid, std.crypto.ecc.P256.fromSec1(&off) catch error.KeyInvalid);
}

// ---------------------------------------------------------------------------------------------
// Table

test "RU-07 table: the example is accepted, once" {
    const ids = try Ids.init();
    const in_force = try take(ids, &fx.example_table, null);
    try t.expectEqual(3, in_force.table.len());
    try t.expect((try check.checkTable(store, &fx.example_table, ids.pin(), in_force)) == .unchanged);
    // Another good signature over the same bytes changes nothing, also without a pin.
    try t.expect((try check.checkTable(store, &fx.example_table, null, in_force)) == .unchanged);
}

test "RU-07 table: T1 UnknownVersion, T2 Malformed" {
    const ids = try Ids.init();
    var bytes = dupe(&fx.example_table);
    bytes[12] = '2';
    try t.expectError(error.UnknownVersion, take(ids, bytes, null));
    bytes = dupe(&fx.example_table);
    bytes[0..16].* = codec.Domain.head.tag();
    try resign(ids.admin, bytes);
    try t.expectError(error.Malformed, take(ids, bytes, null));
    for ([_]u64{ 0, codec.max_sequence + 1 }) |version| {
        bytes = dupe(&fx.example_table);
        std.mem.writeInt(u64, bytes[32..40], version, .little);
        try resign(ids.admin, bytes);
        try t.expectError(error.Malformed, take(ids, bytes, null));
    }
}

test "RU-07 table: T3 WrongStore, T4 NoPin" {
    const ids = try Ids.init();
    try t.expectError(error.WrongStore, check.checkTable(other_store, &fx.example_table, ids.pin(), null));
    try t.expectError(error.NoPin, check.checkTable(store, &fx.example_table, null, null));
    try t.expectError(error.WrongStore, check.tableFromDisk(other_store, &fx.example_table));
}

test "RU-07 table: T5 AdminKeyUnknown, T6 HighS, T7 BadSignature: a forged table" {
    const ids = try Ids.init();
    const rows = try fx.exampleRows();
    var head = ids.header(8);
    head.signed_by = ids.stranger.key;
    head.admin_key = ids.stranger.key;
    try t.expectError(error.AdminKeyUnknown, take(ids, try signTable(ids.stranger, head, &rows), null));
    // The same forger, but he names the true administrator.
    try t.expectError(error.BadSignature, take(ids, try signTable(ids.stranger, ids.header(8), &rows), null));
    const bytes = try ids.table(8, &rows);
    const tail = bytes[bytes.len - 64 ..][0..64];
    tail.* = fx.otherS(tail.*);
    try t.expectError(error.HighS, take(ids, bytes, null));
}

test "RU-07 table: T8 TableReplayed, below the floor and below the held one" {
    const ids = try Ids.init();
    const rows = try fx.exampleRows();
    const seven = try example();
    try t.expectError(error.TableReplayed, take(ids, try ids.table(6, &rows), seven));
    const pin: check.Pin = .{ .admin_key = ids.admin.key, .floor = 8 };
    try t.expectError(error.TableReplayed, check.checkTable(store, &fx.example_table, pin, null));
    try t.expect((try check.checkTable(store, try ids.table(8, &rows), pin, null)) == .accepted);
    try t.expectEqual(9, (try take(ids, try ids.table(9, &rows), seven)).table.version()); // 8 skipped
}

test "RU-07 table: T9 TableForked" {
    const ids = try Ids.init();
    var rows = try fx.exampleRows();
    rows[1].classes = 3;
    try t.expectError(error.TableForked, take(ids, try ids.table(7, &rows), try example()));
}

test "RU-07 table: T10 Malformed row or order, signed by the administrator" {
    const ids = try Ids.init();
    var bytes = dupe(&fx.example_table);
    bytes[codec.table_header_len + 25] = 9; // role
    try resign(ids.admin, bytes);
    try t.expectError(error.Malformed, take(ids, bytes, null));
    bytes = dupe(&fx.example_table);
    bytes[codec.table_header_len + 16] = 6; // a row of another version
    try resign(ids.admin, bytes);
    try t.expectError(error.Malformed, take(ids, bytes, null));
    bytes = dupe(&fx.example_table);
    const rows = bytes[codec.table_header_len..];
    std.mem.swap([codec.row_len]u8, rows[0..codec.row_len], rows[codec.row_len..][0..codec.row_len]);
    try resign(ids.admin, bytes);
    try t.expectError(error.Malformed, take(ids, bytes, null));
}

test "RU-07 table: T11 KeyInvalid, in a row and as the next administrator" {
    const ids = try Ids.init();
    var rows = try fx.exampleRows();
    rows[1].key = offCurve();
    try t.expectError(error.KeyInvalid, take(ids, try ids.table(7, &rows), null));
    rows[1].key = ids.harbor.key;
    rows[1].key[0] = 4;
    try t.expectError(error.KeyInvalid, take(ids, try ids.table(7, &rows), null));
    var head = ids.header(7);
    head.admin_key = offCurve();
    try t.expectError(error.KeyInvalid, take(ids, try signTable(ids.admin, head, &try fx.exampleRows()), null));
}

test "RU-07 table: T12 DuplicateKey" {
    const ids = try Ids.init();
    for ([_]codec.Key{ ids.atlas.key, ids.old_mac.key, ids.admin.key, ids.admin2.key }) |key| {
        var rows = try fx.exampleRows();
        rows[1].key = key;
        var head = ids.header(7);
        head.admin_key = ids.admin2.key;
        try t.expectError(error.DuplicateKey, take(ids, try signTable(ids.admin, head, &rows), null));
    }
}

test "RU-07 table: T13 BadClosingHead" {
    const ids = try Ids.init();
    const good = try fx.exampleRows();
    const Bad = struct { closing: codec.Closing };
    const end17 = at(17, fx.row17);
    var elsewhere = good[2].closing.?;
    elsewhere.at.seq = 18; // the signature is for 17
    var high = good[2].closing.?;
    high.signature = fx.otherS(high.signature);
    for ([_]Bad{
        .{ .closing = try fx.closingOf(ids.atlas, "old-mac", end17) }, // another node's key
        .{ .closing = try fx.closingOf(ids.old_mac, "atlas", end17) }, // another node's log
        .{ .closing = .{ .at = end17, .signature = @splat(0) } },
        .{ .closing = elsewhere },
        .{ .closing = high },
    }) |bad| {
        var rows = good;
        rows[2].closing = bad.closing;
        try t.expectError(error.BadClosingHead, take(ids, try ids.table(7, &rows), null));
    }
    var rows = good;
    rows[2].closing = .{ .at = .empty, .signature = @splat(0) }; // it never signed a head
    _ = try take(ids, try ids.table(7, &rows), null);
}

test "RU-07 table: T14 NodeDropped, T15 RetiredRowChanged" {
    const ids = try Ids.init();
    const held = try example();
    var rows = try fx.exampleRows();
    try t.expectError(error.NodeDropped, take(ids, try ids.table(8, rows[0..2]), held));
    try t.expectError(error.NodeDropped, take(ids, try ids.table(8, rows[1..3]), held));
    // A retired node may not come back, get other machines, or another end.
    const closing = rows[2].closing;
    rows[2].closing = null;
    try t.expectError(error.RetiredRowChanged, take(ids, try ids.table(8, &rows), held));
    rows[2].closing = closing;
    rows[2].classes = 1;
    try t.expectError(error.RetiredRowChanged, take(ids, try ids.table(8, &rows), held));
    rows[2].classes = 3;
    rows[2].closing = try fx.closingOf(ids.old_mac, "old-mac", at(18, "later"));
    try t.expectError(error.RetiredRowChanged, take(ids, try ids.table(8, &rows), held));
    // An active row may change: another key, machine and class set, and retirement.
    rows[2].closing = closing;
    rows[0].key = ids.atlas2.key;
    rows[0].machine = fx.machine("9");
    rows[1].closing = try fx.closingOf(ids.harbor, "harbor", at(3, "x"));
    _ = try take(ids, try ids.table(8, &rows), held);
}

test "RU-07 table: the administrator key is handed over, in order only" {
    const ids = try Ids.init();
    const rows = try fx.exampleRows();
    var head5 = ids.header(5);
    head5.admin_key = ids.admin2.key;
    const five = try signTable(ids.admin, head5, &rows);
    var head9 = ids.header(9);
    head9.signed_by = ids.admin2.key;
    head9.admin_key = ids.admin2.key;
    const nine = try signTable(ids.admin2, head9, &rows);
    const four = try take(ids, try ids.table(4, &rows), null);
    try t.expectError(error.AdminKeyUnknown, take(ids, nine, four));
    const after = try take(ids, five, four);
    try t.expectError(error.AdminKeyUnknown, take(ids, try ids.table(10, &rows), after)); // the old key rests
    const last = try take(ids, nine, after);
    try t.expectEqual(9, last.table.version());
    // After a restart the store reads the same table from its own disk.
    try t.expectEqual(9, (try check.tableFromDisk(store, nine)).table.version());
    // Pinned again above everything: the pin is in force, not the held table's key.
    const pin: check.Pin = .{ .admin_key = ids.admin.key, .floor = 10 };
    try t.expect((try check.checkTable(store, try ids.table(10, &rows), pin, last)) == .accepted);
}

// ---------------------------------------------------------------------------------------------
// Head and held statement

test "RU-07 head: the example is accepted; H1 to H3" {
    const table = try example();
    const head = try check.checkHead(store, &fx.example_head, table, .{ .kept = at(42, fx.row42), .own = at(42, fx.row42) });
    try t.expectEqual(42, head.at.seq);
    _ = try check.checkHead(store, &fx.example_head, table, .{ .kept = at(41, "older") });
    var bytes = fx.example_head;
    bytes[11] = '2';
    try t.expectError(error.UnknownVersion, check.checkHead(store, &bytes, table, .{}));
    try t.expectError(error.Malformed, check.checkHead(store, &fx.example_held, table, .{}));
    try t.expectError(error.WrongStore, check.checkHead(other_store, &fx.example_head, table, .{}));
    try t.expectError(error.NoTable, check.checkHead(store, &fx.example_head, null, .{}));
    var foreign = codec.Head.decode(&fx.example_head) catch unreachable;
    foreign.store_id = other_store;
    const message = try foreign.message();
    const signed = message ++ try (try Id.init("atlas")).sign(&message);
    try t.expectError(error.WrongStore, check.checkHead(store, &signed, table, .{}));
    try t.expectError(error.WrongStore, check.checkHead(other_store, &signed, table, .{})); // a foreign table
}

test "RU-07 head: H4 NodeNotEnrolled, H5 NodeRetired, H6 KeyOfAnotherNode" {
    const ids = try Ids.init();
    const table = try example();
    try t.expectError(error.NodeNotEnrolled, check.checkHead(store, &try headBytes(ids.atlas, "nobody", at(1, "x")), table, .{}));
    try t.expectError(error.NodeRetired, check.checkHead(store, &try headBytes(ids.old_mac, "old-mac", at(17, fx.row17)), table, .{}));
    try t.expectError(error.KeyOfAnotherNode, check.checkHead(store, &try headBytes(ids.harbor, "atlas", at(42, fx.row42)), table, .{}));
}

test "RU-07 head: H7 KeyNotEnrolled: a head signed by a key that is not in the table" {
    try strangerRefused(check);
    const ids = try Ids.init();
    // The key was in the table and was taken out: also its old, true heads count for nothing.
    var rows = try fx.exampleRows();
    rows[0].key = ids.atlas2.key;
    const next = try take(ids, try ids.table(8, &rows), try example());
    try t.expectError(error.KeyNotEnrolled, check.checkHead(store, &fx.example_head, next, .{}));
    _ = try check.checkHead(store, &try headBytes(ids.atlas2, "atlas", at(42, fx.row42)), next, .{});
    // The administrator is no node.
    try t.expectError(error.KeyNotEnrolled, check.checkHead(store, &try headBytes(ids.admin, "atlas", at(42, fx.row42)), next, .{}));
}

test "RU-07 head: H8 HighS and BadSignature" {
    const ids = try Ids.init();
    const table = try example();
    var bytes = fx.example_head;
    bytes[140..204].* = fx.otherS(bytes[140..204].*);
    try t.expectError(error.HighS, check.checkHead(store, &bytes, table, .{}));
    // A stranger names atlas's key.
    bytes[140..204].* = try ids.stranger.sign(bytes[0..140]);
    try t.expectError(error.BadSignature, check.checkHead(store, &bytes, table, .{}));
}

test "RU-07 head: H9 HeadForked, H10 HeadConflict" {
    const table = try example();
    const same = at(42, fx.row42);
    const fork = at(42, "another row 42");
    try t.expectError(error.HeadForked, check.checkHead(store, &fx.example_head, table, .{ .kept = fork, .own = fork }));
    try t.expectError(error.HeadConflict, check.checkHead(store, &fx.example_head, table, .{ .kept = same, .own = fork }));
    try t.expectError(error.HeadConflict, check.checkHead(store, &fx.example_head, table, .{ .own = at(41, fx.row42) }));
}

test "RU-07 head: a signature over another kind of message is no head" {
    // The true key of atlas over 140 bytes that differ from a head only in the domain string.
    // Everything but the domain check would let them through.
    const ids = try Ids.init();
    const table = try example();
    for ([_]codec.Domain{ .row, .table, .held }) |domain| {
        var bytes = fx.example_head;
        bytes[0..16].* = domain.tag();
        bytes[140..204].* = try ids.atlas.sign(bytes[0..140]);
        try check.checkSignature(ids.atlas.key, bytes[0..140], bytes[140..204].*);
        try t.expectError(error.Malformed, check.checkHead(store, &bytes, table, .{}));
    }
    // A signature over the bytes of a replica row, under a head: refused as well.
    var bytes = fx.example_head;
    bytes[140..204].* = try ids.atlas.sign(table.table.rowBytes(0));
    try t.expectError(error.BadSignature, check.checkHead(store, &bytes, table, .{}));
}

test "RU-07 held: the example is accepted; every refusal" {
    const ids = try Ids.init();
    const table = try example();
    const row = at(42, fx.row42);
    const held = try check.checkHeld(store, &fx.example_held, table, row);
    try t.expectEqualStrings("harbor", held.holder.slice());
    try t.expectError(error.NotComparable, check.checkHeld(store, &fx.example_held, table, null));
    try t.expectError(error.NotComparable, check.checkHeld(store, &fx.example_held, table, at(42, "x")));

    var bytes = fx.example_held;
    bytes[11] = '3';
    try t.expectError(error.UnknownVersion, check.checkHeld(store, &bytes, table, row));
    try t.expectError(error.Malformed, check.checkHeld(store, &fx.example_head, table, row));
    bytes = fx.example_held;
    bytes[98..131].* = bytes[65..98].*; // the holder's own log
    bytes[173..237].* = try ids.harbor.sign(bytes[0..173]);
    try t.expectError(error.Malformed, check.checkHeld(store, &bytes, table, row));
    bytes = fx.example_held;
    bytes[131..173].* = try Position.empty.encode();
    bytes[173..237].* = try ids.harbor.sign(bytes[0..173]);
    try t.expectError(error.Malformed, check.checkHeld(store, &bytes, table, .empty));

    try t.expectError(error.WrongStore, check.checkHeld(other_store, &fx.example_held, table, row));
    try t.expectError(error.NoTable, check.checkHeld(store, &fx.example_held, null, row));
    try t.expectError(error.NodeNotEnrolled, check.checkHeld(store, &try heldBytes(ids.harbor, "nobody", "atlas", row), table, row));
    try t.expectError(error.NodeNotEnrolled, check.checkHeld(store, &try heldBytes(ids.harbor, "harbor", "nobody", row), table, row));
    try t.expectError(error.NodeRetired, check.checkHeld(store, &try heldBytes(ids.old_mac, "old-mac", "atlas", row), table, row));
    try t.expectError(error.KeyOfAnotherNode, check.checkHeld(store, &try heldBytes(ids.atlas, "harbor", "atlas", row), table, row));
    try t.expectError(error.KeyNotEnrolled, check.checkHeld(store, &try heldBytes(ids.stranger, "harbor", "atlas", row), table, row));
    bytes = fx.example_held;
    bytes[173..237].* = fx.otherS(bytes[173..237].*);
    try t.expectError(error.HighS, check.checkHeld(store, &bytes, table, row));
    bytes[173..237].* = try ids.atlas.sign(bytes[0..173]);
    try t.expectError(error.BadSignature, check.checkHeld(store, &bytes, table, row));
    // A keeper may go on stating what it holds of a retired node.
    const old = at(17, fx.row17);
    _ = try check.checkHeld(store, &try heldBytes(ids.harbor, "harbor", "old-mac", old), table, old);
}

// ---------------------------------------------------------------------------------------------
// Every cut, every bit

fn accepts(which: enum { head, table, held }, ids: Ids, in_force: check.InForce, bytes: []const u8) bool {
    switch (which) {
        .head => _ = check.checkHead(store, bytes, in_force, .{}) catch return false,
        .table => {
            _ = check.checkTable(store, bytes, ids.pin(), null) catch return false;
        },
        .held => _ = check.checkHeld(store, bytes, in_force, at(42, fx.row42)) catch return false,
    }
    return true;
}

test "RU-07 check: every cut length of the examples is refused" {
    const ids = try Ids.init();
    const in_force = try example();
    inline for (.{ .{ .head, &fx.example_head }, .{ .table, &fx.example_table }, .{ .held, &fx.example_held } }) |case| {
        for (0..case[1].len + 1) |n| {
            const cut = try t.allocator.dupe(u8, case[1][0..n]);
            defer t.allocator.free(cut);
            try t.expectEqual(n == case[1].len, accepts(case[0], ids, in_force, cut));
        }
    }
}

test "RU-07 check: every changed bit of the examples is refused" {
    const ids = try Ids.init();
    const in_force = try example();
    var refused = std.atomic.Value(usize).init(0);
    const Worker = struct {
        fn run(first: usize, step: usize, i: Ids, f: check.InForce, count: *std.atomic.Value(usize)) void {
            inline for (.{ .{ .head, &fx.example_head }, .{ .table, &fx.example_table }, .{ .held, &fx.example_held } }) |case| {
                var bytes = case[1].*;
                var bit = first;
                while (bit < bytes.len * 8) : (bit += step) {
                    const mask = @as(u8, 1) << @intCast(bit % 8);
                    bytes[bit / 8] ^= mask;
                    if (!accepts(case[0], i, f, &bytes)) _ = count.fetchAdd(1, .monotonic);
                    bytes[bit / 8] ^= mask;
                }
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*thread, n| thread.* = try std.Thread.spawn(.{}, Worker.run, .{ n, threads.len, ids, in_force, &refused });
    for (threads) |thread| thread.join();
    try t.expectEqual(8 * (fx.example_head.len + fx.example_table.len + fx.example_held.len), refused.load(.monotonic));
}

// ---------------------------------------------------------------------------------------------
// Receipts

const local = "harbor"; // the store that receives in these tests

fn slice(table: ?check.InForce, node: []const u8, proof: check.Proof, records: []const receipts.Receipt, own: check.OwnCopy) check.SliceError!check.Accepted {
    return check.checkSlice(store, name(local), name(node), table, proof, records, own);
}

test "RU-07 slice: from N itself, and from anybody up to a head" {
    const ids = try Ids.init();
    const table = try example();
    const log = try chain("atlas", 5, "{}");
    const head = try headBytes(ids.atlas, "atlas", endOf(&log));
    const by_head: check.Proof = .{ .head = .{ .bytes = &head } };
    for ([_]check.Proof{ by_head, .{ .session = ids.atlas.key } }) |proof| {
        const all = try slice(table, "atlas", proof, &log, .{});
        try t.expectEqual(5, all.new.len);
        try t.expectEqual(endOf(&log), all.end);
        // The store has 1 to 3 already: a slice from 2 on brings 4 and 5, one from 4 on too.
        const own = endOf(log[0..3]);
        try t.expectEqual(log[3..].ptr, (try slice(table, "atlas", proof, log[1..], .{ .end = own, .overlap = &.{ log[1].hash, log[2].hash } })).new.ptr);
        try t.expectEqual(2, (try slice(table, "atlas", proof, log[3..], .{ .end = own })).new.len);
        // Everything is here already.
        const hashes = [_]codec.Hash{ log[3].hash, log[4].hash };
        try t.expectEqual(0, (try slice(table, "atlas", proof, log[3..], .{ .end = endOf(&log), .overlap = &hashes })).new.len);
    }
    // N itself may stop before its head; the answer says where.
    try t.expectEqual(2, (try slice(table, "atlas", .{ .session = ids.atlas.key }, log[0..2], .{})).end.seq);
    try t.expectEqual(0, (try slice(table, "atlas", .{ .session = ids.atlas.key }, &.{}, .{})).new.len);
}

test "RU-07 slice: I1 OwnLog, I2 SourceNotProven, I3 the head's refusal, I4 SessionKeyNotEnrolled" {
    const ids = try Ids.init();
    const table = try example();
    const log = try chain("atlas", 2, "{}");
    const own_log = try chain(local, 2, "{}");
    const session: check.Proof = .{ .session = ids.atlas.key };
    try t.expectError(error.OwnLog, slice(table, local, .{ .session = ids.harbor.key }, &own_log, .{}));
    try t.expectError(error.SourceNotProven, slice(table, "atlas", .none, &log, .{}));
    try t.expectError(error.SourceNotProven, slice(null, "atlas", .none, &log, .{}));

    var bytes = try headBytes(ids.atlas, "atlas", endOf(&log));
    try t.expectError(error.NoTable, slice(null, "atlas", .{ .head = .{ .bytes = &bytes } }, &log, .{}));
    try t.expectError(error.HeadConflict, slice(table, "atlas", .{ .head = .{ .bytes = &bytes, .known = .{ .own = at(2, "x") } } }, &log, .{}));
    bytes[203] ^= 1;
    try t.expectError(error.BadSignature, slice(table, "atlas", .{ .head = .{ .bytes = &bytes } }, &log, .{}));
    bytes = try headBytes(ids.stranger, "atlas", endOf(&log));
    try t.expectError(error.KeyNotEnrolled, slice(table, "atlas", .{ .head = .{ .bytes = &bytes } }, &log, .{}));

    try t.expectError(error.SessionKeyNotEnrolled, slice(table, "atlas", .{ .session = ids.harbor.key }, &log, .{}));
    try t.expectError(error.SessionKeyNotEnrolled, slice(table, "atlas", .{ .session = ids.stranger.key }, &log, .{}));
    try t.expectError(error.SessionKeyNotEnrolled, slice(null, "atlas", session, &log, .{}));
    try t.expectError(error.SessionKeyNotEnrolled, slice(table, "nobody", session, &try chain("nobody", 2, "{}"), .{}));
    try t.expectError(error.SessionKeyNotEnrolled, slice(table, "old-mac", .{ .session = ids.old_mac.key }, &try chain("old-mac", 2, "{}"), .{}));
    try t.expectError(error.WrongStore, check.checkSlice(other_store, name(local), name("atlas"), table, session, &log, .{}));
}

test "RU-07 slice: a true head of another node proves nothing" {
    const ids = try Ids.init();
    const table = try example();
    const log = try chain("harbor", 2, "{}");
    const bytes = try headBytes(ids.atlas, "atlas", endOf(&log));
    try t.expectError(error.SourceNotProven, check.checkSlice(store, name("third"), name("harbor"), table, .{ .head = .{ .bytes = &bytes } }, &log, .{}));
}

test "RU-07 slice: I5 ChainBroken" {
    const ids = try Ids.init();
    const table = try example();
    const log = try chain("atlas", 5, "{}");
    const fork = try chain("atlas", 5, "{\"x\":1}");
    const proof: check.Proof = .{ .session = ids.atlas.key };
    var gap = log;
    gap[2] = log[3];
    var body = log;
    body[2].body = "{\"changed\":1}";
    var hash = log;
    hash[4].hash[33] ^= 1;
    var zero = log;
    zero[0].seq = 0;
    for ([_][]const receipts.Receipt{ &gap, &body, &hash, &zero, log[1..], &try chain("other", 5, "{}") }) |bad|
        try t.expectError(error.ChainBroken, slice(table, "atlas", proof, bad, .{}));
    const own: Position = endOf(log[0..3]);
    const hashes = [_]codec.Hash{ log[0].hash, log[1].hash, log[2].hash };
    // Another history: over records that are here, and on top of them.
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, &fork, .{ .end = own, .overlap = &hashes }));
    // Also when the slice ends below the store's last record.
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, fork[0..2], .{ .end = own, .overlap = hashes[0..2] }));
    try t.expectEqual(0, (try slice(table, "atlas", proof, log[0..2], .{ .end = own, .overlap = hashes[0..2] })).new.len);
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, fork[3..], .{ .end = own }));
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, log[4..], .{ .end = own }));
    // The caller's own hashes do not cover the overlap, or do not agree with its last record.
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, &log, .{ .end = own }));
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, &log, .{ .end = own, .overlap = hashes[0..2] }));
    try t.expectError(error.ChainBroken, slice(table, "atlas", proof, &log, .{ .end = endOf(fork[0..3]), .overlap = &hashes }));
    _ = try slice(table, "atlas", proof, &log, .{ .end = own, .overlap = &hashes });
}

test "RU-07 slice: I6 HeadNotReached, I7 BeyondSignedHead, I8 HeadMismatch" {
    const ids = try Ids.init();
    const table = try example();
    const log = try chain("atlas", 5, "{}");
    const bytes = try headBytes(ids.atlas, "atlas", endOf(log[0..4]));
    const proof: check.Proof = .{ .head = .{ .bytes = &bytes } };
    try t.expectError(error.HeadNotReached, slice(table, "atlas", proof, log[0..3], .{}));
    try t.expectError(error.HeadNotReached, slice(table, "atlas", proof, &.{}, .{}));
    try t.expectError(error.BeyondSignedHead, slice(table, "atlas", proof, &log, .{}));
    try t.expectEqual(4, (try slice(table, "atlas", proof, log[0..4], .{})).new.len);
    try forgedReceiptRefused(check);
}

test "RU-07 slice: a retired node, only up to its closing head, from anybody" {
    const ids = try Ids.init();
    const log = try chain("old-mac", 5, "{}");
    var rows = try fx.exampleRows();
    rows[2].closing = try fx.closingOf(ids.old_mac, "old-mac", endOf(log[0..4]));
    const table = try take(ids, try ids.table(7, &rows), null);
    try t.expectEqual(4, (try slice(table, "old-mac", .none, log[0..4], .{})).new.len);
    try t.expectError(error.HeadNotReached, slice(table, "old-mac", .none, log[0..3], .{}));
    try t.expectError(error.BeyondSignedHead, slice(table, "old-mac", .none, &log, .{}));
    try t.expectError(error.HeadMismatch, slice(table, "old-mac", .none, &try chain("old-mac", 4, "{\"x\":1}"), .{}));
    // Another head of it is not looked at, though the key is the one in the row.
    const later = try headBytes(ids.old_mac, "old-mac", endOf(&log));
    try t.expectError(error.BeyondSignedHead, slice(table, "old-mac", .{ .head = .{ .bytes = &later } }, &log, .{}));
    // It never signed: nothing of it comes in.
    rows[2].closing = .{ .at = .empty, .signature = @splat(0) };
    const silent = try take(ids, try ids.table(7, &rows), null);
    try t.expectError(error.BeyondSignedHead, slice(silent, "old-mac", .none, log[0..1], .{}));
}

// ---------------------------------------------------------------------------------------------
// Counting machines

/// atlas, harbor and reef are active, old-mac is retired; reef shares harbor's machine.
fn sharedMachine(ids: Ids) !check.InForce {
    const e = try fx.exampleRows();
    var reef = e[1];
    reef.node = name("reef");
    reef.key = ids.atlas2.key;
    return take(ids, try ids.table(7, &.{ e[0], e[1], e[2], reef }), null);
}

test "RU-07 count: two names on one machine count once, in any order" {
    try oneMachineCountsOnce(check);
    const ids = try Ids.init();
    const table = try sharedMachine(ids);
    const row = at(42, fx.row42);
    const by_reef = try heldBytes(ids.atlas2, "reef", "atlas", row);
    const by_old = try heldBytes(ids.old_mac, "old-mac", "atlas", row);
    var damaged = fx.example_held;
    damaged[200] ^= 1;
    const atlas: check.Claim = .{ .kind = .head, .bytes = &fx.example_head, .own = row };
    const harbor: check.Claim = .{ .kind = .held, .bytes = &fx.example_held, .own = row };
    const reef: check.Claim = .{ .kind = .held, .bytes = &by_reef, .own = row };
    const count = struct {
        fn count(f: check.InForce, seq: u64, who: []const u8, durable: Position, claims: []const check.Claim) !usize {
            return check.countMachines(store, f, name("atlas"), seq, name(who), durable, claims);
        }
    }.count;
    try t.expectEqual(2, try count(table, 42, "third", .empty, &.{ atlas, harbor, reef }));
    try t.expectEqual(2, try count(table, 42, "third", .empty, &.{ reef, harbor, atlas, atlas }));
    // The local store counts itself once, through its own row, up to its durable mark.
    try t.expectEqual(2, try count(table, 42, "harbor", row, &.{ atlas, harbor }));
    try t.expectEqual(1, try count(table, 42, "harbor", at(41, "x"), &.{atlas}));
    try t.expectEqual(1, try count(table, 42, "third", row, &.{atlas}));
    try t.expectEqual(1, try count(table, 42, "old-mac", row, &.{atlas}));
    // Not counted: too short, not here, another record here, retired, damaged, the wrong log.
    try t.expectEqual(0, try count(table, 43, "third", .empty, &.{ atlas, harbor }));
    try t.expectEqual(2, try count(table, 1, "third", .empty, &.{ atlas, harbor }));
    try t.expectEqual(0, try count(table, 42, "third", .empty, &.{
        .{ .kind = .head, .bytes = &fx.example_head, .own = null },
        .{ .kind = .head, .bytes = &fx.example_head, .own = at(42, "x") },
        .{ .kind = .held, .bytes = &fx.example_held, .own = null },
        .{ .kind = .held, .bytes = &fx.example_held, .own = at(42, "x") },
        .{ .kind = .held, .bytes = &by_old, .own = row },
        .{ .kind = .held, .bytes = &damaged, .own = row },
        .{ .kind = .head, .bytes = &fx.example_held, .own = row }, // a keeper is no author
        .{ .kind = .held, .bytes = &fx.example_head, .own = row },
    }));
    try t.expectEqual(0, try check.countMachines(store, table, name("harbor"), 42, name("third"), .empty, &.{ atlas, harbor }));
    try t.expectError(error.NoTable, check.countMachines(store, null, name("atlas"), 42, name("harbor"), row, &.{}));
    try t.expectError(error.WrongStore, check.countMachines(other_store, table, name("atlas"), 42, name("harbor"), row, &.{}));
}

// ---------------------------------------------------------------------------------------------
// Signing

/// A program's signer. The key stays in here.
const TestSigner = struct {
    id: Id,
    calls: usize = 0,
    answer: enum { low, high, fails, garbage } = .low,

    fn signer(self: *TestSigner, public_key: codec.Key) check.Signer {
        return .{ .ctx = self, .sign = call, .public_key = public_key };
    }
    fn call(ctx: ?*anyopaque, message: []const u8, out: *codec.Signature) i32 {
        const self: *TestSigner = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const low = self.id.sign(message) catch return 7;
        out.* = switch (self.answer) {
            .low, .fails => low,
            .high => fx.otherS(low),
            .garbage => @splat(0xff),
        };
        return if (self.answer == .fails) 1 else 0;
    }
};

fn logAt(durable: Position) check.LogState {
    return .{ .durable = durable, .newest = durable, .fenced = false };
}

test "RU-07 sign: head and held are the examples, also from a token with a high S" {
    const ids = try Ids.init();
    const table = try example();
    const log = logAt(at(42, fx.row42));
    for ([_]bool{ false, true }) |high| {
        var atlas: TestSigner = .{ .id = ids.atlas, .answer = if (high) .high else .low };
        const head = try check.signHead(store, name("atlas"), table, log, atlas.signer(ids.atlas.key));
        try t.expectEqualSlices(u8, &fx.example_head, &head.bytes);
        try t.expect(head.enrolled);
        var harbor: TestSigner = .{ .id = ids.harbor, .answer = if (high) .high else .low };
        const held = try check.signHeld(store, name("harbor"), name("atlas"), table, log, harbor.signer(ids.harbor.key));
        try t.expectEqualSlices(u8, &fx.example_held, &held.bytes);
        try t.expect(held.enrolled);
    }
    // Before joining: signed, and said to be unknown to the peers.
    var stranger: TestSigner = .{ .id = ids.stranger };
    for ([_]?check.InForce{ null, table }) |held_table| {
        const head = try check.signHead(store, name("newcomer"), held_table, logAt(.empty), stranger.signer(ids.stranger.key));
        try t.expect(!head.enrolled);
        try t.expectError(error.NodeNotEnrolled, check.checkHead(store, &head.bytes, table, .{}));
    }
    try t.expect(!(try check.signHead(store, name("atlas"), table, log, stranger.signer(ids.stranger.key))).enrolled);
}

test "RU-07 sign: S1 to S8" {
    const ids = try Ids.init();
    const table = try example();
    const log = logAt(at(42, fx.row42));
    var fenced = log;
    fenced.fenced = true;
    var atlas: TestSigner = .{ .id = ids.atlas };
    const good = atlas.signer(ids.atlas.key);
    try t.expectError(error.NoSigner, check.signHead(store, name("atlas"), table, log, null));
    try t.expectError(error.KeyInvalid, check.signHead(store, name("atlas"), table, log, atlas.signer(offCurve())));
    try t.expectError(error.NodeRetired, check.signHead(store, name("old-mac"), table, log, good));
    try t.expectError(error.OutcomeUnknown, check.signHead(store, name("atlas"), table, fenced, good));
    try t.expectError(error.WrongStore, check.signHead(other_store, name("atlas"), table, log, good));
    try t.expectError(error.OwnLog, check.signHeld(store, name("atlas"), name("atlas"), table, log, good));
    try t.expectError(error.NothingHeld, check.signHeld(store, name("atlas"), name("harbor"), table, logAt(.empty), good));
    try t.expectError(error.Malformed, check.signHead(store, name("atlas"), table, logAt(at(0, "x")), good));
    try t.expectEqual(0, atlas.calls); // all of these before the signer is asked
    try t.expectError(error.SignerWrongKey, check.signHead(store, name("atlas"), table, log, atlas.signer(ids.harbor.key)));
    atlas.answer = .fails;
    try t.expectError(error.SignerFailed, check.signHead(store, name("atlas"), table, log, good));
    atlas.answer = .garbage;
    try t.expectError(error.SignerWrongKey, check.signHead(store, name("atlas"), table, log, good));
    try t.expectEqual(3, atlas.calls);
}

// ---------------------------------------------------------------------------------------------
// The five broken variants of the model. A scenario takes the module or a broken variant of it.

fn refuses(want: anyerror, result: anytype) !void {
    if (result) |_| return error.Accepted else |got| if (got != want) return error.OtherRefusal;
}

fn forgedReceiptRefused(comptime c: type) !void {
    const ids = try Ids.init();
    const truth = try chain("atlas", 4, "{}");
    const forged = try chain("atlas", 4, "{\"forged\":true}"); // a whole, valid log that atlas never wrote
    const bytes = try headBytes(ids.atlas, "atlas", endOf(&truth));
    try refuses(error.HeadMismatch, c.checkSlice(store, name(local), name("atlas"), try example(), .{ .head = .{ .bytes = &bytes } }, &forged, .{}));
}

fn strangerRefused(comptime c: type) !void {
    const ids = try Ids.init();
    const bytes = try headBytes(ids.stranger, "atlas", at(42, fx.row42));
    try refuses(error.KeyNotEnrolled, c.checkHead(store, &bytes, try example(), .{}));
}

fn oneMachineCountsOnce(comptime c: type) !void {
    const ids = try Ids.init();
    const row = at(42, fx.row42);
    const by_reef = try heldBytes(ids.atlas2, "reef", "atlas", row);
    const machines = try c.countMachines(store, try sharedMachine(ids), name("atlas"), 42, name("third"), .empty, &.{
        .{ .kind = .held, .bytes = &fx.example_held, .own = row },
        .{ .kind = .held, .bytes = &by_reef, .own = row },
    });
    if (machines != 1) return error.Accepted;
}

fn headStopsAtDurableMark(comptime c: type) !void {
    const ids = try Ids.init();
    const log = try chain("atlas", 5, "{}");
    var atlas: TestSigner = .{ .id = ids.atlas };
    const state: check.LogState = .{ .durable = endOf(log[0..3]), .newest = endOf(&log), .fenced = false };
    const head = try c.signHead(store, name("atlas"), try example(), state, atlas.signer(ids.atlas.key));
    if (!(try codec.Head.decode(&head.bytes)).at.eql(state.durable)) return error.Accepted;
}

fn oldTableRefused(comptime c: type) !void {
    const ids = try Ids.init();
    const six = try ids.table(6, &try fx.exampleRows());
    try refuses(error.TableReplayed, c.checkTable(store, six, ids.pin(), try example()));
}

test "RU-07 sign: a head never names a row above the durable mark" {
    try headStopsAtDurableMark(check);
}

test "RU-07 table: an old table does not come back" {
    try oldTableRefused(check);
}

test "RU-07 broken variants: each is caught by the scenario with its name, and by no other" {
    inline for (comptime std.enums.values(check.Broken)) |broken| {
        const c = check.Checks(broken);
        const results = [_]anyerror!void{ forgedReceiptRefused(c), strangerRefused(c), oneMachineCountsOnce(c), headStopsAtDurableMark(c), oldTableRefused(c) };
        for (results, 1..) |result, i| {
            if (i == @intFromEnum(broken)) try t.expectError(error.Accepted, result) else try result;
        }
    }
}
