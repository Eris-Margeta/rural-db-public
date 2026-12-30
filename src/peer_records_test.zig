const std = @import("std");
const e = std.testing;
const wire = @import("service/peer_records.zig");
const codec = @import("storage/replica_codec.zig");
const fx = @import("storage/replica_codec_test.zig");
const check = @import("storage/replica_check.zig");
const receipts = @import("storage/receipt_log.zig");

const log: wire.Log = .{
    .scope = .{ .store_id = fx.store_id, .tenant_id = @splat(0x24), .domain_id = @splat(0x42) },
    .author = .{ .raw = .{5} ++ "atlas".* ++ .{0} ** 27 },
    .writer_epoch = 0x0807060504030201,
};
const at = "2026-12-25T00:00:00Z";

fn proof(end: codec.Position) ![codec.head_len]u8 {
    const author = try fx.Id.init("atlas");
    const head: codec.Head = .{ .store_id = fx.store_id, .key = author.key, .node = log.author, .at = end };
    const message = try head.message();
    return message ++ try author.sign(&message);
}

fn makeRows(out: []receipts.Receipt, body: []const u8) !void {
    var prev = receipts.genesis;
    for (out, 1..) |*row, i| {
        const hash = try receipts.v1.chainHash(e.allocator, "atlas", i, prev, "t", at, body);
        row.* = .{ .seq = i, .prev = prev, .hash = hash, .kind = "t", .at = at, .body = body };
        prev = hash;
    }
}

fn endOf(row: receipts.Receipt) codec.Position {
    return .{ .seq = row.seq, .hash = row.hash };
}

test "RU-09 import wire Have and Fetch exact fixtures, truncation and malformed tuples" {
    const empty = try proof(.empty);
    const snapshot = [2]u8{ 0x1e, 0x20 } ++ [1]u8{0x9a} ** 32;
    const identity = fx.store_id ++ [1]u8{0x24} ** 16 ++ [1]u8{0x42} ** 16 ++
        "\x05atlas".* ++ [1]u8{0} ** 27 ++ "\x01\x02\x03\x04\x05\x06\x07\x08".*;
    const have: wire.Have = .{ .log = log, .proof = &empty, .lower = 1, .snapshot = snapshot };
    var have_buffer: [wire.max_have_bytes + 1]u8 = @splat(0xde);
    const body = try have.encode(&have_buffer);
    try e.expectEqualSlices(u8, &(identity ++ empty ++ "\x01\x00\x00\x00\x00\x00\x00\x00\x01".* ++ snapshot), body);
    try e.expectEqual(@as(u8, 0xde), have_buffer[body.len]);
    const parsed = try wire.Have.decode(body);
    try e.expectEqualDeep(have.log, parsed.log);
    try e.expectEqual(have.snapshot, parsed.snapshot);
    try e.expect(parsed.proof == body[89..][0..codec.head_len]);
    for (0..body.len) |i| try e.expectError(error.Malformed, wire.Have.decode(body[0..i]));
    try e.expectError(error.Malformed, wire.Have.decode(&have_buffer));
    have_buffer[301] = 2;
    try e.expectError(error.Malformed, wire.Have.decode(body));
    _ = try have.encode(&have_buffer);
    have_buffer[302] = 0x13;
    try e.expectError(error.Malformed, wire.Have.decode(body));
    var no_snapshot = have;
    no_snapshot.snapshot = null;
    const bare = try no_snapshot.encode(&have_buffer);
    try e.expectEqual(@as(usize, 302), bare.len);
    try e.expectEqual(@as(?receipts.Hash, null), (try wire.Have.decode(bare)).snapshot);
    no_snapshot.lower = 2;
    try e.expectError(error.Malformed, no_snapshot.encode(&have_buffer));
    no_snapshot.lower = 1;
    no_snapshot.log.scope.store_id[0] ^= 1;
    try e.expectError(error.Malformed, no_snapshot.encode(&have_buffer));
    no_snapshot.log = log;
    no_snapshot.log.author = fx.name("harbor");
    try e.expectError(error.Malformed, no_snapshot.encode(&have_buffer));

    const fetch: wire.Fetch = .{ .log = log, .next = 1, .prev = receipts.genesis, .max_rows = 255, .credit = 0x0807060504030201 };
    var fetch_buffer: [wire.fetch_bytes + 1]u8 = @splat(0xde);
    const request = try fetch.encode(&fetch_buffer);
    try e.expectEqualSlices(u8, &(identity ++ "\x01\x00\x00\x00\x00\x00\x00\x00".* ++ receipts.genesis ++
        "\xff\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08".*), request);
    try e.expectEqualDeep(fetch, try wire.Fetch.decode(request));
    for (0..request.len) |i| try e.expectError(error.Malformed, wire.Fetch.decode(request[0..i]));
    try e.expectError(error.Malformed, wire.Fetch.decode(&fetch_buffer));
    for ([_]usize{ 54, 89, 97, 99, 132 }) |offset| {
        const byte = fetch_buffer[offset];
        fetch_buffer[offset] = 0xff;
        try e.expectError(error.Malformed, wire.Fetch.decode(request));
        fetch_buffer[offset] = byte;
    }
    @memset(fetch_buffer[81..89], 0);
    try e.expectError(error.Malformed, wire.Fetch.decode(request));
    var invalid = fetch;
    invalid.credit = 0;
    try e.expectError(error.Malformed, invalid.encode(&fetch_buffer));
    try e.expectError(error.BufferTooSmall, fetch.encode(fetch_buffer[0 .. wire.fetch_bytes - 1]));
}

test "RU-09 import wire Records exact row envelope and independently verified proof" {
    var rows: [2]receipts.Receipt = undefined;
    try makeRows(&rows, "{}");
    const signed = try proof(endOf(rows[1]));
    const suffix: wire.Records = .{ .request = 0x0807060504030201, .first = 2, .prev = rows[0].hash, .proof = &signed, .rows = rows[1..] };
    var scratch: [255]receipts.Receipt = undefined;
    var buffer: [1024]u8 = @splat(0xde);
    const body = try suffix.encode(&buffer);
    const row = try receipts.encode(e.allocator, rows[1]);
    defer e.allocator.free(row);
    const expected = "\x01\x02\x03\x04\x05\x06\x07\x08\x02\x00\x00\x00\x00\x00\x00\x00".* ++ rows[0].hash ++ signed ++
        "\x01\x00\x00\x00\x6f\x00\x00\x00".*;
    try e.expectEqualSlices(u8, &expected, body[0..expected.len]);
    try e.expectEqualSlices(u8, row, body[expected.len..]);
    try e.expectEqual(@as(usize, 258 + 115), try suffix.encodedLen());
    try e.expectEqual(@as(u8, 0xde), buffer[body.len]);
    const parsed = try wire.Records.decode(body, &scratch);
    try e.expectEqual(suffix.request, parsed.request);
    try e.expectEqual(suffix.first, parsed.first);
    try e.expectEqual(suffix.prev, parsed.prev);
    try e.expectEqualDeep(suffix.rows[0], parsed.rows[0]);
    try e.expect(parsed.rows.ptr == scratch[0..].ptr);
    try e.expect(parsed.rows[0].body.ptr == body[body.len - 2 ..].ptr);
    const pin: check.Pin = .{ .floor = 7, .admin_key = (try fx.Id.init("administrator")).key };
    const table = (try check.checkTable(fx.store_id, &fx.example_table, pin, null)).accepted;
    const verified = try check.checkSlice(fx.store_id, fx.name("harbor"), log.author, table, .{ .head = .{ .bytes = parsed.proof } }, parsed.rows, .{ .end = endOf(rows[0]) });
    try e.expect(verified.end.eql(endOf(rows[1])));
    // Signature bytes belong to the authenticated import stage.
    buffer[50 + codec.head_message_len] ^= 1;
    const bad_signature = try wire.Records.decode(body, &scratch);
    try e.expectError(error.BadSignature, check.checkSlice(fx.store_id, fx.name("harbor"), log.author, table, .{ .head = .{ .bytes = bad_signature.proof } }, bad_signature.rows, .{ .end = endOf(rows[0]) }));
}

test "RU-09 import wire Records rejects cuts, row and proof corruption, noncanonical body and invalid lengths" {
    var rows: [2]receipts.Receipt = undefined;
    try makeRows(&rows, "{}");
    const signed = try proof(endOf(rows[1]));
    const pair: wire.Records = .{ .request = 1, .first = 1, .prev = receipts.genesis, .proof = &signed, .rows = &rows };
    var scratch: [255]receipts.Receipt = undefined;
    var buffer: [1024]u8 = @splat(0);
    const body = try pair.encode(&buffer);
    for (0..body.len) |i| try e.expectError(error.Malformed, wire.Records.decode(body[0..i], &scratch));
    try e.expectError(error.Malformed, wire.Records.decode(buffer[0 .. body.len + 1], &scratch));
    for ([_]usize{ 0, 8, 16, 50, 115, 148, 158, 255, 258, 261, 262, 270, 304, 370, 377 }) |offset| {
        buffer[offset] ^= 1;
        try e.expectError(error.Malformed, wire.Records.decode(body, &scratch));
        buffer[offset] ^= 1;
    }
    // A row's declared length cannot hide trailing bytes, even if the body is long enough.
    buffer[258] += 1;
    try e.expectError(error.Malformed, wire.Records.decode(body, &scratch));
    buffer[258] -= 1;
    const too_large = try e.allocator.alloc(u8, wire.max_records_bytes + 1);
    defer e.allocator.free(too_large);
    try e.expectError(error.Malformed, wire.Records.decode(too_large, &scratch));
    var invalid = pair;
    invalid.rows = rows[0..1];
    try e.expectError(error.Malformed, invalid.encodedLen());
    invalid.rows = &rows;
    try makeRows(&rows, "{\"z\":1,\"a\":2}");
    const noncanonical = try proof(endOf(rows[1]));
    invalid.proof = &noncanonical;
    try e.expectError(error.Malformed, invalid.encode(&buffer));
    // Produce a validly signed noncanonical transfer directly via the legacy row codec.
    @memcpy(buffer[50..][0..codec.head_len], &noncanonical);
    var off: usize = wire.records_header_bytes;
    for (rows) |row| {
        const len = receipts.encodedLen(row);
        std.mem.writeInt(u32, buffer[off..][0..4], @intCast(len), .little);
        off += 4;
        receipts.encodeInto(buffer[off..][0..len], row);
        off += len;
    }
    try e.expectError(error.Malformed, wire.Records.decode(buffer[0..off], &scratch));
}

test "RU-09 import wire Records enforces bounded row counts" {
    var rows: [256]receipts.Receipt = undefined;
    try makeRows(&rows, "{}");
    const signed = try proof(endOf(rows[254]));
    var range: wire.Records = .{ .request = 1, .first = 1, .prev = receipts.genesis, .proof = &signed, .rows = rows[0..255] };
    const length = try range.encodedLen();
    const out = try e.allocator.alloc(u8, length);
    defer e.allocator.free(out);
    @memset(out, 0xda);
    try e.expectError(error.BufferTooSmall, range.encode(out[0 .. length - 1]));
    try e.expectEqual(@as(u8, 0xda), out[0]);
    const body = try range.encode(out);
    var scratch: [255]receipts.Receipt = undefined;
    const parsed = try wire.Records.decode(body, &scratch);
    try e.expectEqual(@as(usize, 255), parsed.rows.len);
    try e.expectEqualDeep(rows[254], parsed.rows[254]);
    std.mem.writeInt(u32, out[254..258], 256, .little);
    try e.expectError(error.Malformed, wire.Records.decode(body, &scratch));
    range.rows = &rows;
    try e.expectError(error.Malformed, range.encodedLen());
}
