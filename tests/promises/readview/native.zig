const std = @import("std");
const s = @import("subject");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const uuid = [_]u8{7} ** 16;

fn leaf(text: []const u8) s.Leaf {
    var result = [_]u8{0} ** 48;
    result[1..35].* = s.arena.blake3Multihash(text);
    std.mem.writeInt(u32, result[35..39], 0o100644, .little);
    return result;
}
fn root(store: *s.arena.Arena) !s.Hash {
    const empty = try store.put(&.{ 0, 0, 0, 0, 0 });
    const tree = s.map.ArenaTree{ .allocator = a, .source = store, .root = empty };
    var fork = try tree.fork();
    defer fork.deinit();
    try fork.set("dir/one", leaf("one"));
    try fork.set("two", leaf("two"));
    return fork.seal();
}
fn blobPath(hash: s.Hash) [71]u8 {
    const hex = s.arena.hexName(hash);
    return hex[4..6].* ++ "/".* ++ hex;
}
fn pins(store: *s.arena.Arena) usize {
    store.read_gate.lockUncancelable(io);
    defer store.read_gate.unlock(io);
    return store.read_pins;
}

fn descriptorCount() !usize {
    const dir = try std.Io.Dir.cwd().openDir(io, "/proc/self/fd", .{ .iterate = true });
    defer dir.close(io);
    var iterator = dir.iterate();
    var count: usize = 0;
    while (try iterator.next(io)) |_| count += 1;
    return count;
}

test "readview owns directory and caller bounded results without writer allocator" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    const hash = try root(&store);
    const blob = try store.put("payload");
    var scratch: [16384]u8 = undefined;
    var view = try s.Root.capture(&store, uuid, hash, &scratch);
    defer view.release();
    // A descriptor, not a pathname or borrowed writer descriptor, identifies
    // the source even after the directory's name has been replaced.
    try tmp.dir.rename("arena", tmp.dir, "moved", io);
    try tmp.dir.createDir(io, "arena", .default_dir);
    var fails = t.FailingAllocator.init(a, .{ .fail_index = 0 });
    store.allocator = fails.allocator();
    try t.expectEqual(@as(u64, 2), try view.len(&scratch));
    try t.expectEqual(leaf("one"), (try view.get(&scratch, "dir/one")).?);
    try t.expectEqual(null, try view.get(&scratch, "missing"));
    const listing = try view.list(&scratch, "");
    try t.expectEqual(@as(usize, 2), listing.entries.len);
    try t.expectEqualStrings("dir", listing.entries[0].name);
    try t.expectEqualStrings("two", listing.entries[1].name);
    try t.expectEqualStrings("ayl", try view.blob(&scratch, blob, .{ .start = 1, .end = 4 }));
    try t.expectEqual(@as(usize, 0), fails.allocations);
    try t.expectError(error.OutOfMemory, view.list(&.{}, ""));
    try t.expectError(error.OutOfMemory, view.blob(&.{}, blob, null));
    try t.expectError(error.InvalidPath, view.get(&scratch, "../bad"));
}

test "readview failed preparation releases pins at every scratch capacity" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    const hash = try root(&store);
    var scratch: [1024]u8 = undefined;
    const descriptors_before = try descriptorCount();
    var failures: usize = 0;
    var successes: usize = 0;
    for (0..scratch.len + 1) |capacity| {
        if (s.Root.capture(&store, uuid, hash, scratch[0..capacity])) |value| {
            var view = value;
            try t.expectEqual(@as(usize, 1), pins(&store));
            view.release();
            successes += 1;
        } else |err| {
            try t.expectEqual(error.OutOfMemory, err);
            failures += 1;
        }
        try t.expectEqual(@as(usize, 0), pins(&store));
    }
    try t.expect(failures > 0 and successes > 0);
    try t.expectError(error.IdentityMismatch, s.Root.capture(&store, .{8} ** 16, hash, &scratch));
    try t.expectError(error.NotFound, s.Root.capture(&store, uuid, s.arena.blake3Multihash("missing"), &scratch));
    const malformed = try store.put("not a map node");
    try t.expectError(error.Corrupt, s.Root.capture(&store, uuid, malformed, &scratch));
    try t.expectEqual(@as(usize, 0), pins(&store));
    try t.expectEqual(descriptors_before, try descriptorCount());
    // Inject only the directory-open syscall failure. This also exercises the
    // pin acquired before descriptor preparation; no owner is destroyed here.
    const Failure = struct {
        fn open(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.OpenOptions) std.Io.Dir.OpenError!std.Io.Dir {
            return error.ProcessFdQuotaExceeded;
        }
    };
    var failed_vtable = io.vtable.*;
    failed_vtable.dirOpenDir = Failure.open;
    store.io.vtable = &failed_vtable;
    defer store.io = io;
    try t.expectError(error.ProcessFdQuotaExceeded, s.Root.capture(&store, uuid, hash, &scratch));
    try t.expectEqual(@as(usize, 0), pins(&store));
    try t.expectEqual(descriptors_before, try descriptorCount());
}

test "readview authenticates bytes and missing descendants keep corruption class" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    const empty = try store.put(&.{ 0, 0, 0, 0, 0 });
    var fork = try (s.map.ArenaTree{ .allocator = a, .source = &store, .root = empty }).fork();
    defer fork.deinit();
    for (0..300) |i| {
        var path: [32]u8 = undefined;
        try fork.set(try std.fmt.bufPrint(&path, "d/f{d:0>4}", .{i}), leaf("v"));
    }
    const hash = try fork.seal();
    var scratch: [65536]u8 = undefined;
    var view = try s.Root.capture(&store, uuid, hash, &scratch);
    defer view.release();
    const raw = try store.get(a, hash, null);
    defer a.free(raw);
    try t.expect(raw[0] > 0);
    const key_len = std.mem.readInt(u16, raw[5..7], .little);
    const child = raw[7 + key_len ..][0..34].*;
    const saved = try store.get(a, child, null);
    defer a.free(saved);
    try store.dir.deleteFile(io, &blobPath(child));
    try t.expectError(error.Corrupt, view.get(&scratch, "d/f0000"));
    _ = try store.put(saved);
    const damaged = try store.dir.createFile(io, &blobPath(child), .{});
    try damaged.writePositionalAll(io, "damage", 0);
    damaged.close(io);
    try t.expectError(error.Corrupt, view.get(&scratch, "d/f0000"));
    try t.expectEqual(@as(u64, 300), try view.len(&scratch)); // lazy summary only
    const damaged_root = try store.dir.createFile(io, &blobPath(hash), .{});
    try damaged_root.writePositionalAll(io, "damage", 0);
    damaged_root.close(io);
    try t.expectError(error.Corrupt, view.len(&scratch));
}

// Stops the actual read after opening/statting/checking the old descriptor and
// before allocating its byte buffer. The redactor can now win the pathname.
const AllocGate = struct {
    entered: std.Io.Event = .unset,
    proceed: std.Io.Event = .unset,
    source: s.arena.ReadSource,
    hash: s.Hash,
    result: ?[]u8 = null,
    failure: ?anyerror = null,
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (!self.entered.isSet()) {
            self.entered.set(io);
            self.proceed.waitUncancelable(io);
        }
        return a.rawAlloc(len, alignment, ra);
    }
    fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        return a.rawResize(memory, alignment, len, ra);
    }
    fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        return a.rawRemap(memory, alignment, len, ra);
    }
    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        a.rawFree(memory, alignment, ra);
    }
    fn run(self: *@This()) void {
        const allocator: std.mem.Allocator = .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        self.result = self.source.get(allocator, self.hash, null) catch |err| {
            self.failure = err;
            return;
        };
    }
};

test "readview redaction before open refuses and after open may finish" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    const hash = try root(&store);
    const plain = try store.put("original plaintext");
    const cipher = try store.putSealed("ciphertext", .{ .key_id = "k", .bucketed_size = 4096 });
    var scratch: [16384]u8 = undefined;
    var view = try s.Root.capture(&store, uuid, hash, &scratch);
    defer view.release();
    var gate = AllocGate{ .source = view.reader.source, .hash = plain };
    const reader = try std.Thread.spawn(.{}, AllocGate.run, .{&gate});
    var joined = false;
    defer if (!joined) {
        gate.proceed.set(io);
        reader.join();
        if (gate.result) |bytes| a.free(bytes);
    };
    gate.entered.waitUncancelable(io);
    try store.redact(plain, cipher);
    try t.expectError(error.Redacted, view.blob(&scratch, plain, null));
    gate.proceed.set(io);
    reader.join();
    joined = true;
    try t.expectEqual(null, gate.failure);
    const bytes = gate.result.?;
    defer a.free(bytes);
    try t.expectEqualStrings("original plaintext", bytes);
    try t.expectError(error.Redacted, view.blob(&scratch, plain, null));
    // Root nodes are not a plaintext cache exempt from redaction.
    try store.redact(hash, cipher);
    try t.expectError(error.Redacted, view.len(&scratch));
}

fn allocationRead(allocator: std.mem.Allocator, store: *s.arena.Arena, hash: s.Hash) !void {
    var reader = try store.retainReader(uuid);
    defer reader.release();
    const bytes = try reader.source.get(allocator, hash, null);
    defer allocator.free(bytes);
}

test "readview allocation unwind whole and chunked paths including UUID damage" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    const whole = try store.put("whole");
    try t.checkAllAllocationFailures(a, allocationRead, .{ &store, whole });
    try t.expectEqual(@as(usize, 0), pins(&store));
    const chunk = try store.putChunked("chunk");
    try t.checkAllAllocationFailures(a, allocationRead, .{ &store, chunk });
    try t.expectEqual(@as(usize, 0), pins(&store));
    var reader = try store.retainReader(uuid);
    defer reader.release();
    var wrong = reader.source;
    wrong.options.store_id = .{9} ** 16;
    try t.expectError(error.Corrupt, wrong.get(a, chunk, null));
    const cipher = try store.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 4096 });
    try store.redactChunkGroup(chunk, 0, cipher);
    try t.expectError(error.Redacted, reader.source.get(a, chunk, null));
    const dir = try store.dir.openDir(io, &s.arena.chunked.path(chunk), .{});
    defer dir.close(io);
    const damaged = try dir.createFile(io, "00000000", .{});
    try damaged.writePositionalAll(io, "damaged stub", 0);
    damaged.close(io);
    try t.expectError(error.Corrupt, reader.source.get(a, chunk, null));
}

fn boundaryInput() ![]u8 {
    const G = s.arena.chunked.group_size;
    const input = try a.alloc(u8, G + 2);
    @memset(input[0 .. G - 1], 'x');
    @memcpy(input[G - 1 ..], "\n\x1b\"");
    return input;
}

test "readview authenticates the exact chunk group boundary" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();

    const G = s.arena.chunked.group_size;
    // Keep the crossing range strictly inside the object, away from EOF checks.
    const input = try boundaryInput();
    defer a.free(input);
    const hash = try store.putChunked(input);
    try t.expectError(error.FileNotFound, store.dir.access(io, &blobPath(hash), .{}));
    const dir = try store.dir.openDir(io, &s.arena.chunked.path(hash), .{});
    defer dir.close(io);

    const scratch = try a.alloc(u8, 2 * G);
    defer a.free(scratch);
    var view = try s.Root.capture(&store, uuid, try root(&store), scratch);
    defer view.release();
    const empty = s.arena.Range{ .start = G, .end = G };
    const before = s.arena.Range{ .start = G - 1, .end = G };
    const after = s.arena.Range{ .start = G, .end = G + 1 };
    const crossing = s.arena.Range{ .start = G - 1, .end = G + 1 };
    try t.expectEqualSlices(u8, input[G..G], try view.blob(scratch, hash, empty));
    try t.expectEqualSlices(u8, input[G .. G + 1], try view.blob(scratch, hash, after));
    for ([_]s.arena.Range{ before, crossing }) |range| {
        try t.expectError(error.OutOfMemory, view.blob(scratch[0..4096], hash, range));
        try t.expectEqualSlices(u8, input[G - 1 .. @intCast(range.end)], try view.blob(scratch, hash, range));
    }

    // Damage outside the requested bytes without changing either group's size.
    {
        const left = try dir.openFile(io, "00000000", .{ .mode = .write_only });
        defer left.close(io);
        try left.writePositionalAll(io, "!", 0);
        try t.expectError(error.Corrupt, view.blob(scratch, hash, before));
        try t.expectEqualSlices(u8, input[G..G], try view.blob(scratch, hash, empty));
        try left.writePositionalAll(io, input[0..1], 0);
    }
    const right = "00000001";
    try dir.writeFile(io, .{ .sub_path = right, .data = "\x1b!" });
    try t.expectError(error.Corrupt, view.blob(scratch, hash, empty));
    try t.expectError(error.Corrupt, view.blob(scratch, hash, after));

    try dir.deleteFile(io, right);
    try t.expectEqualSlices(u8, input[G - 1 .. G], try view.blob(scratch, hash, before));
    try t.expectError(error.Corrupt, view.blob(scratch, hash, crossing));

    try dir.writeFile(io, .{ .sub_path = right, .data = input[G..] });
    const cipher = try store.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 4096 });
    try store.redactChunkGroup(hash, 1, cipher);
    try t.expectEqualSlices(u8, input[G - 1 .. G], try view.blob(scratch, hash, before));
    try t.expectError(error.Redacted, view.blob(scratch, hash, crossing));
}

test "readview authenticates empty and partial tails at EOF" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    var scratch: [16384]u8 = undefined;
    var view = try s.Root.capture(&store, uuid, try root(&store), &scratch);
    defer view.release();

    const max = std.math.maxInt(u64);
    const empty = try store.putChunked("");
    try t.expectError(error.FileNotFound, store.dir.access(io, &blobPath(empty), .{}));
    const empty_reads = [_]?s.arena.Range{ null, .{ .start = 0, .end = 0 }, .{ .start = 0, .end = max } };
    for (empty_reads) |range|
        try t.expectEqual(@as(usize, 0), (try view.blob(&scratch, empty, range)).len);

    const empty_dir = try store.dir.openDir(io, &s.arena.chunked.path(empty), .{});
    defer empty_dir.close(io);
    const group_zero = try empty_dir.openFile(io, "00000000", .{ .mode = .write_only });
    defer group_zero.close(io);
    try group_zero.writePositionalAll(io, "!", 0);
    for (empty_reads) |range|
        try t.expectError(error.Corrupt, view.blob(&scratch, empty, range));

    const input = try boundaryInput();
    defer a.free(input);
    const hash = try store.putChunked(input);
    try t.expectError(error.FileNotFound, store.dir.access(io, &blobPath(hash), .{}));
    const eof = input.len;
    const reads = [_]s.arena.Range{
        .{ .start = eof - 1, .end = eof },
        .{ .start = eof - 1, .end = max },
        .{ .start = eof, .end = eof },
        .{ .start = eof, .end = max },
    };
    for (reads) |range|
        try t.expect(std.mem.eql(u8, input[@intCast(range.start)..], try view.blob(&scratch, hash, range)));

    const invalid_at_eof = [_]s.arena.Range{
        .{ .start = eof + 1, .end = max },
        .{ .start = eof, .end = eof - 1 },
    };
    const reversed_inside = s.arena.Range{ .start = eof - 1, .end = eof - 2 };
    for (invalid_at_eof) |range|
        try t.expectError(error.InvalidRange, view.blob(&scratch, hash, range));
    try t.expectError(error.InvalidRange, view.blob(&scratch, hash, reversed_inside));

    // Change the unrequested first byte of the two-byte tail, preserving its size.
    const dir = try store.dir.openDir(io, &s.arena.chunked.path(hash), .{});
    defer dir.close(io);
    const tail = try dir.openFile(io, "00000001", .{ .mode = .write_only });
    defer tail.close(io);
    try tail.writePositionalAll(io, "!", 0);
    for (reads) |range|
        try t.expectError(error.Corrupt, view.blob(&scratch, hash, range));
    for (invalid_at_eof) |range|
        try t.expectError(error.Corrupt, view.blob(&scratch, hash, range));
    try t.expectError(error.InvalidRange, view.blob(&scratch, hash, reversed_inside));
}

// Qualified sparse commitments from tests/grove_next/chunk.zig. Only the last
// two groups have payloads, with each byte equal to its absolute offset mod 251.
const penultimate_cv = "2143c891d96573a79c56590d3250be4c2c71f267846c1cc29db78118b2ba1703";
const external_root = "4871ca0e1bb98f101d94ad3c85113f1cab7fd0947816598d23d003f6df2a559f";
const external_levels = [_]struct { common: []const u8, tail: []const u8 }{
    .{ .common = "0707070707070707070707070707070707070707070707070707070707070707", .tail = "de3bc09a138f3d8df05cc90b70713c25855634975f6b845ce8efb9bf5fa37f47" },
    .{ .common = "df3d02fbb1f51967efeb49f3159bfb82bd7d56710ea0f9a33025c05637e68ae0", .tail = "ee630694ce5d420972e2ec9d82d4521c59e7be7c00bd0c591bb66295b6b76370" },
    .{ .common = "7c107067ec5373dfbe0ac6e0483c9218b23856d32a4b8bda2b663ec2cc7aa6da", .tail = "916119a174dbca1dc5bef820a786a2140bc214bfd41c9bb135d985bbc2d4a1b1" },
    .{ .common = "7c9e494e5533f20a60c410277e68f5ce7d157da0b9bea2ec55a5808b290d21b8", .tail = "8c92fc4eae30ebf59229344ecaba3aa2ae61cd083eb9da90695fc9318b0e5e6e" },
    .{ .common = "d58710bcb93d5a26eec083d7bd9aaa0bf06f955d456b41f5c5065e74e9a97e06", .tail = "85961171a36af9546779f6ceab785709f92caef92915747b4e9f76cc6f1bfa4b" },
    .{ .common = "3524aca4871c79cad71a8196178c28b609410438fc4c01c1f1e2efd856bf7048", .tail = "7bd78000714b4918b0b360dc041a905b0e2f70b18f4f005f2216c560c55a71f7" },
    .{ .common = "fb25a6ca82cf13313b6037db56b2c3dc3314838d5c7d209bb90324ee7eafc233", .tail = "d4b730e828f591b9bc91fa6fe7c095a2db40853789cfe55bc330e2530ec12c4f" },
    .{ .common = "bcc6275e70e2758cd102fd1c1f9e4c7943166e4cdf1bc6b029411365e036b48e", .tail = "7a39212a006308e5fd127e53ca61df630a1e579c8e4fcf52e39c6d92d2251377" },
    .{ .common = "36ce515c0e32593a2203be02070c7fd97037db2fdcf5fcf9e87af04b47e0673a", .tail = "9f26d6cce1ccd45facd715e4140294833ed054deb3578bc7b980834cdc1e3b64" },
    .{ .common = "568de978d6255a0b85b9418aa1e51d842d83f6ff15df491d685508ab8f25a402", .tail = "bb73fc3935b38ecaf911fb427a37cdf2ade415fc2c3f5b47ae605cd4923744ab" },
};
fn externalNodes(out: []u8, height: usize, tail: bool) void {
    if (height == 0) return;
    const level = external_levels[height - 1];
    const left = if (tail and height == 1) penultimate_cv else level.common;
    _ = std.fmt.hexToBytes(out[0..32], left) catch unreachable;
    _ = std.fmt.hexToBytes(out[32..64], if (tail) level.tail else level.common) catch unreachable;
    const left_len = ((@as(usize, 1) << @intCast(height - 1)) - 1) * 64;
    externalNodes(out[64..][0..left_len], height - 1, false);
    externalNodes(out[64 + left_len ..], height - 1, tail);
}

test "readview authenticates sparse external proof ranges" {
    const chunk = s.arena.chunked;
    const G = chunk.group_size;
    const boundary: u64 = 1023 * G;
    const eof = boundary + 65;

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{
        .sync = false,
        .store_id = uuid,
        .max_blob_bytes = eof,
    });
    defer store.close();

    const proof = try a.alloc(u8, try chunk.outboardLen(eof));
    defer a.free(proof);
    std.mem.writeInt(u64, proof[0..8], eof, .little);
    externalNodes(proof[8..], external_levels.len, true);
    const proof_hash = try store.put(proof);

    var hash: s.Hash = undefined;
    hash[0..2].* = .{ 0x1e, 0x20 };
    _ = try std.fmt.hexToBytes(hash[2..], external_root);
    const raw = try chunk.encodeRoot(a, uuid, hash, eof, 1, &(proof_hash ++ .{ 0, 0 }));
    defer a.free(raw);
    const dir = try store.dir.createDirPathOpen(io, &chunk.path(hash), .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "root", .data = raw });
    const leaves = try a.alloc(u8, G + 65);
    defer a.free(leaves);
    for (leaves, 0..) |*byte, i| byte.* = @intCast((boundary - G + i) % 251);
    try dir.writeFile(io, .{ .sub_path = "00001022", .data = leaves[0..G] });
    try dir.writeFile(io, .{ .sub_path = "00001023", .data = leaves[G..] });

    const scratch = try a.alloc(u8, 2 * G);
    defer a.free(scratch);
    var view = try s.Root.capture(&store, uuid, try root(&store), scratch);
    defer view.release();
    const max = std.math.maxInt(u64);
    const tail = s.arena.Range{ .start = eof - 1, .end = eof };
    const crossing = s.arena.Range{ .start = boundary - 1, .end = boundary + 1 };
    try t.expect(std.mem.eql(u8, "\x1d", try view.blob(scratch, hash, .{ .start = boundary, .end = boundary + 1 })));
    try t.expect(std.mem.eql(u8, "\x5d", try view.blob(scratch, hash, tail)));
    try t.expect(std.mem.eql(u8, "\x5d", try view.blob(scratch, hash, .{ .start = eof - 1, .end = max })));
    try t.expect(std.mem.eql(u8, "", try view.blob(scratch, hash, .{ .start = eof, .end = max })));
    try t.expect(std.mem.eql(u8, "\x1c\x1d", try view.blob(scratch, hash, crossing)));

    // The first byte of the crossing still authenticates when its second group is missing.
    try dir.deleteFile(io, "00001023");
    try t.expectError(error.Corrupt, view.blob(scratch, hash, crossing));
    try dir.writeFile(io, .{ .sub_path = "00001023", .data = leaves[G..] });
    try t.expect(std.mem.eql(u8, "\x5d", try view.blob(scratch, hash, tail)));

    // Change a commitment outside the selected tail path, keeping the proof length.
    const proof_path = blobPath(proof_hash);
    {
        const file = try store.dir.openFile(io, &proof_path, .{ .mode = .write_only });
        defer file.close(io);
        try file.writePositionalAll(io, "\n\x1b\"", 100);
    }
    try t.expectError(error.Corrupt, view.blob(scratch, hash, tail));
    try store.dir.writeFile(io, .{ .sub_path = &proof_path, .data = proof[0 .. proof.len - 1] });
    try t.expectError(error.Corrupt, view.blob(scratch, hash, tail));
}

test "readview concurrent operations use independent caller memory" {
    const Worker = struct {
        fn run(view: *const s.Root, result: *bool) void {
            var scratch: [8192]u8 = undefined;
            const got = view.get(&scratch, "two") catch return;
            result.* = std.mem.eql(u8, &(got orelse return), &leaf("two"));
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var store = try s.arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid });
    defer store.close();
    var scratch: [8192]u8 = undefined;
    var view = try s.Root.capture(&store, uuid, try root(&store), &scratch);
    defer view.release();
    var results = [_]bool{false} ** 3;
    var threads: [3]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (threads[0..spawned]) |thread| thread.join();
    for (&results, 0..) |*result, i| {
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{ &view, result });
        spawned += 1;
    }
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    for (results) |ok| try t.expect(ok);
}
