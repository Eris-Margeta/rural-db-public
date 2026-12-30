//! Canopy CV-07 tests: the arena BlobPort binding (port_arena.zig) over src/storage/arena.zig and the
//! RF-109 address slot helpers of ports.zig. The library is reached as @import("rural") (build.zig
//! testModule). Every test that touches files uses its own std.testing.tmpDir.
const std = @import("std");
const rural = @import("rural");
const ports = rural.canopy_vector_ports;
const pa = rural.canopy_vector_port_arena;
const arena_mod = rural.grove_arena;
const t = std.testing;
const io = t.io;

const store_id: [16]u8 = .{0x5a} ** 16;

fn options() arena_mod.Options {
    return .{ .store_id = store_id };
}

fn seededBytes(buf: []u8, seed: u64) []u8 {
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(buf);
    return buf;
}

fn exists(dir: std.Io.Dir, path: []const u8) bool {
    dir.access(io, path, .{}) catch return false;
    return true;
}

test "port-arena: lazy open, no directory until the first call" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", options());
    try t.expect(!blob.isOpen());
    blob.deinit();
    try t.expect(!exists(tmp.dir, "arena"));
}

test "port-arena: whole-file put, RF-109 slot, get, ranged get, has, idempotent put" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", options());
    defer blob.deinit();
    const port = blob.port();
    var buf: [4096]u8 = undefined;
    const bytes = seededBytes(&buf, 1);
    const addr = try port.put(bytes);
    // RF-109 slot = the 34-byte arena multihash (1E 20 || BLAKE3) plus two zero bytes (chapter 02 section 2).
    const expect_hash = arena_mod.blake3Multihash(bytes);
    try t.expectEqualSlices(u8, &expect_hash, addr[0..34]);
    try t.expectEqual(@as(u8, 0x1e), addr[0]);
    try t.expectEqual(@as(u8, 32), addr[1]);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, addr[34..36]);
    try t.expect(rural.canopy_vector_manifest.isValidAddr(addr));
    // whole-file blob, not chunked
    const hex = arena_mod.hexName(expect_hash);
    var path: [71]u8 = undefined;
    path[0..2].* = hex[4..6].*;
    path[2] = '/';
    path[3..].* = hex;
    const arena_dir = try tmp.dir.openDir(io, "arena", .{});
    defer arena_dir.close(io);
    try t.expect(exists(arena_dir, &path));
    try t.expect(!exists(arena_dir, &arena_mod.chunked.path(expect_hash)));
    try t.expect(try port.has(addr));
    const got = try port.get(t.allocator, addr, null);
    defer t.allocator.free(got);
    try t.expectEqualSlices(u8, bytes, got);
    const part = try port.get(t.allocator, addr, .{ .start = 100, .end = 300 });
    defer t.allocator.free(part);
    try t.expectEqualSlices(u8, bytes[100..300], part);
    // idempotent: the same bytes give the same address
    try t.expectEqualSlices(u8, &addr, &(try port.put(bytes)));
}

test "port-arena: a blob above 64 KiB is stored chunked and ranged gets return the exact bytes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", options());
    defer blob.deinit();
    const port = blob.port();
    const big = try t.allocator.alloc(u8, pa.chunk_threshold + 12_345);
    defer t.allocator.free(big);
    _ = seededBytes(big, 2);
    const addr = try port.put(big);
    const hash = arena_mod.blake3Multihash(big);
    try t.expectEqualSlices(u8, &hash, addr[0..34]);
    const arena_dir = try tmp.dir.openDir(io, "arena", .{});
    defer arena_dir.close(io);
    const chunk_dir = arena_mod.chunked.path(hash);
    try t.expect(exists(arena_dir, &chunk_dir));
    try t.expect(try port.has(addr));
    const whole = try port.get(t.allocator, addr, null);
    defer t.allocator.free(whole);
    try t.expectEqualSlices(u8, big, whole);
    var prng = std.Random.DefaultPrng.init(0xc07);
    const r = prng.random();
    for (0..64) |_| {
        const start = r.uintLessThan(usize, big.len);
        const end = start + r.uintAtMost(usize, big.len - start);
        const got = try port.get(t.allocator, addr, .{ .start = start, .end = end });
        defer t.allocator.free(got);
        try t.expectEqualSlices(u8, big[start..end], got);
    }
    // exactly at the threshold: whole-file
    const edge = try port.put(big[0..pa.chunk_threshold]);
    const edge_hash = arena_mod.blake3Multihash(big[0..pa.chunk_threshold]);
    try t.expectEqualSlices(u8, &edge_hash, edge[0..34]);
    try t.expect(!exists(arena_dir, &arena_mod.chunked.path(edge_hash)));
}

test "port-arena: refusals are typed" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_id, .max_blob_bytes = 1000 });
    defer blob.deinit();
    const port = blob.port();
    var buf: [600]u8 = undefined;
    const bytes = seededBytes(&buf, 3);
    const addr = try port.put(bytes);
    // unknown address
    var other = addr;
    other[5] ^= 1;
    try t.expectError(error.NotFound, port.get(t.allocator, other, null));
    try t.expect(!(try port.has(other)));
    // malformed slots and a non-arena code (SHA-256 multihash 12 20)
    var bad = addr;
    bad[0] = 0;
    try t.expectError(error.InvalidAddress, port.get(t.allocator, bad, null));
    bad = addr;
    bad[35] = 1;
    try t.expectError(error.InvalidAddress, port.has(bad));
    bad = addr;
    bad[0] = 0x12;
    try t.expectError(error.InvalidAddress, port.get(t.allocator, bad, null));
    bad = addr;
    bad[1] = 31;
    try t.expectError(error.InvalidAddress, port.get(t.allocator, bad, null));
    // range past the end
    try t.expectError(error.InvalidRange, port.get(t.allocator, addr, .{ .start = 601, .end = 700 }));
    // size limit
    var large: [1001]u8 = undefined;
    try t.expectError(error.BlobTooLarge, port.put(&large));
    // a damaged stored blob is Corrupt, never returned
    const hex = arena_mod.hexName(arena_mod.blake3Multihash(bytes));
    var path: [77]u8 = undefined;
    @memcpy(path[0..6], "arena/");
    path[6..8].* = hex[4..6].*;
    path[8] = '/';
    path[9..].* = hex;
    const file = try tmp.dir.openFile(io, &path, .{ .mode = .read_write });
    try file.writePositionalAll(io, &.{bytes[7] ^ 0xff}, 7);
    file.close(io);
    try t.expectError(error.Corrupt, port.get(t.allocator, addr, null));
}

test "port-arena: error mapping is total and typed" {
    try t.expectEqual(error.NotFound, pa.mapError(error.FileNotFound));
    try t.expectEqual(error.NotFound, pa.mapError(error.NotFound));
    try t.expectEqual(error.Corrupt, pa.mapError(error.Corrupt));
    try t.expectEqual(error.OutOfMemory, pa.mapError(error.OutOfMemory));
    try t.expectEqual(error.NoSpaceLeft, pa.mapError(error.NoSpaceLeft));
    try t.expectEqual(error.Redacted, pa.mapError(error.Redacted));
    try t.expectEqual(error.InputOutput, pa.mapError(error.AccessDenied));
}

test "port-arena: seeded fuzz of the RF-109 slot parser (10^5 inputs)" {
    var prng = std.Random.DefaultPrng.init(0x109);
    const r = prng.random();
    var accepted: usize = 0;
    for (0..100_000) |i| {
        var addr: ports.Addr = undefined;
        r.bytes(&addr);
        if (i % 3 == 0) {
            addr[0] = 0x1e;
            addr[1] = 32;
            if (i % 2 == 0) addr[34..36].* = .{ 0, 0 };
        }
        if (pa.arenaHash(addr)) |h| {
            accepted += 1;
            // accepted iff the canonical shape; round-trips exactly
            try t.expect(addr[0] == 0x1e and addr[1] == 32 and addr[34] == 0 and addr[35] == 0);
            try t.expectEqualSlices(u8, &addr, &ports.addrFromHash34(h));
            try t.expect(rural.canopy_vector_manifest.isValidAddr(addr));
        } else |err| {
            try t.expectEqual(error.InvalidAddress, err);
            try t.expect(!(addr[0] == 0x1e and addr[1] == 32 and addr[34] == 0 and addr[35] == 0));
        }
    }
    try t.expect(accepted > 10_000);
}
