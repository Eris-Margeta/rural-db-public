//! Scaled GROVE substrate conformance, SPEC sections 2–4 and 9.
//! Uses public RURAL storage APIs; deterministic fixtures bound all work.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const io = std.testing.io;
const arena = rural.grove_arena;
const seal = rural.grove_tree_seal;
const log = rural.grove_receipt_log;
const Map = rural.persistent_map.Map;

fn key(i: usize) [8]u8 {
    var result: [8]u8 = undefined;
    std.mem.writeInt(u64, &result, @intCast(i), .big);
    return result;
}
fn leaf(i: usize) [48]u8 {
    var result = [_]u8{0} ** 48;
    result[0..8].* = key(i);
    return result;
}
fn put(map: *Map, k: []const u8, value: []const u8) !void {
    const next = try map.put(k, value);
    map.deinit();
    map.* = next;
}
fn fixture(n: usize) !Map {
    var map = Map.init(a);
    errdefer map.deinit();
    for (0..n) |i| try put(&map, &key(i), &leaf(i));
    return map;
}

test "arena 10000 deterministic round trips and multihashes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false });
    defer store.close();
    var prng = std.Random.DefaultPrng.init(0x080a);
    const random = prng.random();
    var buffer: [1000]u8 = undefined;
    for (0..10_000) |_| {
        const bytes = buffer[0..random.intRangeAtMost(usize, 0, 1000)];
        random.bytes(bytes);
        var expected: arena.Hash = undefined;
        expected[0..2].* = .{ 0x1e, 0x20 };
        std.crypto.hash.Blake3.hash(bytes, expected[2..34], .{});
        const hash = try store.put(bytes);
        try std.testing.expectEqual(expected, hash);
        try std.testing.expectEqual(hash, try store.put(bytes));
        const got = try store.get(a, hash, null);
        defer a.free(got);
        try std.testing.expectEqualSlices(u8, bytes, got);
    }
}

test "100 persistent forks seal distinctly and undo to base" {
    var base = try fixture(1000);
    defer base.deinit();
    const root = try seal.sealRoot(a, &base);
    var roots: [100]seal.Hash = undefined;
    for (0..100) |i| {
        var fork = base.clone();
        defer fork.deinit();
        try put(&fork, &key(i), &leaf(i + 1000));
        roots[i] = try seal.sealRoot(a, &fork);
        try std.testing.expect(!std.mem.eql(u8, &root, &roots[i]));
        for (roots[0..i]) |previous| try std.testing.expect(!std.mem.eql(u8, &previous, &roots[i]));
        try put(&fork, &key(i), &leaf(i));
        try std.testing.expectEqual(root, try seal.sealRoot(a, &fork));
    }
}

test "20000 entry diff skips equal chunks" {
    var base = try fixture(20_000);
    defer base.deinit();
    var before = try seal.seal(a, &base);
    defer before.deinit(a);
    var fork = base.clone();
    defer fork.deinit();
    try put(&fork, &key(10_000), &leaf(30_000));
    var after = try seal.seal(a, &fork);
    defer after.deinit(a);
    var changes: std.ArrayList(seal.Change) = .empty;
    defer changes.deinit(a);
    const stats = try seal.diff(a, &base, &before, &fork, &after, &changes);
    try std.testing.expectEqual(@as(usize, 1), changes.items.len);
    try std.testing.expect(stats.chunks_visited <= 4);
    try std.testing.expectEqualSlices(u8, &key(10_000), changes.items[0].key);
    try put(&fork, &key(10_000), &leaf(10_000));
    for (0..1000) |i| try put(&fork, &key(i), &leaf(i + 20_000));
    var many = try seal.seal(a, &fork);
    defer many.deinit(a);
    changes.clearRetainingCapacity();
    _ = try seal.diff(a, &base, &before, &fork, &many, &changes);
    try std.testing.expectEqual(@as(usize, 1000), changes.items.len);
    for (changes.items, 0..) |change, i| try std.testing.expectEqualSlices(u8, &key(i), change.key);
}

test "sync arena duplicate preserves file content and forged receipt preserves head" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = true });
    defer store.close();
    const hash = try store.put("append-only bytes");
    const hex = arena.hexName(hash);
    var path_buffer: [80]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buffer, "arena/{s}/{s}", .{ hex[4..6], hex });
    const before = try tmp.dir.readFileAlloc(io, path, a, .limited(1000));
    defer a.free(before);
    try std.testing.expectEqual(hash, try store.put("append-only bytes"));
    const after = try tmp.dir.readFileAlloc(io, path, a, .limited(1000));
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
    var receipts = try log.ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer receipts.close();
    const receipt = try receipts.append("src", "test", "fixed", "original");
    defer log.freeReceipt(a, receipt);
    _ = try receipts.importSegment("dst", &.{receipt});
    var forged = receipt;
    forged.body = "forged";
    try std.testing.expectError(error.ChainBroken, receipts.importSegment("dst", &.{forged}));
    try std.testing.expectEqual(@as(u64, 1), try receipts.head("dst"));
}

test "200 shuffled duplicated receipts import identically" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var receipts = try log.ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer receipts.close();
    for (0..200) |i| {
        const receipt = try receipts.append("src", "test", "fixed", &key(i));
        log.freeReceipt(a, receipt);
    }
    const source = try receipts.read(a, "src", 1, 200);
    defer log.freeReceipts(a, source);
    var shuffled: [400]log.Receipt = undefined;
    for (0..200) |i| {
        shuffled[2 * i] = source[i];
        shuffled[2 * i + 1] = source[i];
    }
    var prng = std.Random.DefaultPrng.init(0x200);
    prng.random().shuffle(log.Receipt, &shuffled);
    try std.testing.expectEqual(@as(u64, 200), try receipts.importSegment("dst", &shuffled));
    try std.testing.expectEqual(@as(u64, 200), try receipts.head("dst"));
    const destination = try receipts.read(a, "dst", 1, 200);
    defer log.freeReceipts(a, destination);
    try std.testing.expectEqual(@as(usize, 200), destination.len);
    for (source, destination) |src, dst| {
        const expected = try log.encode(a, src);
        defer a.free(expected);
        const actual = try log.encode(a, dst);
        defer a.free(actual);
        try std.testing.expectEqualSlices(u8, expected, actual);
    }
}

const Racer = struct {
    receipts: *log.ReceiptLog,
    start: *std.atomic.Value(bool),
    value: log.Hash,
    swapped: bool = false,
    failure: ?anyerror = null,
    fn run(self: *Racer) void {
        while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
        const result = self.receipts.cas("winner", null, self.value) catch |err| {
            self.failure = err;
            return;
        };
        self.swapped = result == .swapped;
    }
};

test "eight concurrent CAS attempts elect exactly one winner" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var receipts = try log.ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = false });
    defer receipts.close();
    var start = std.atomic.Value(bool).init(false);
    var racers: [8]Racer = undefined;
    var threads: [8]std.Thread = undefined;
    var spawned: usize = 0;
    errdefer {
        start.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
    }
    for (&racers, 0..) |*racer, i| {
        racer.* = .{ .receipts = &receipts, .start = &start, .value = arena.blake3Multihash(&key(i)) };
        threads[i] = try std.Thread.spawn(.{}, Racer.run, .{racer});
        spawned += 1;
    }
    start.store(true, .release);
    for (threads) |thread| thread.join();
    var winners: usize = 0;
    var winner: log.Hash = undefined;
    for (racers) |racer| {
        if (racer.failure) |err| return err;
        if (racer.swapped) {
            winners += 1;
            winner = racer.value;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), winners);
    try std.testing.expectEqual(winner, (try receipts.getKey("winner")).?);
}

const WriteStop = struct {
    threadlocal var cut: usize = 0;
    threadlocal var calls: usize = 0;
    threadlocal var fired: bool = false;

    fn stop() bool {
        calls += 1;
        fired = fired or calls >= cut;
        return fired;
    }

    fn failure(comptime E: type) E {
        const errors = @typeInfo(E).error_set.?;
        inline for (.{ "InputOutput", "NoSpaceLeft", "HardwareFailure" }) |preferred| {
            inline for (errors) |entry| {
                if (comptime std.mem.eql(u8, entry.name, preferred)) return @field(E, preferred);
            }
        }
        return @field(E, errors[0].name);
    }

    fn operate(userdata: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .file_write_streaming and stop())
            return .{ .file_write_streaming = failure(std.Io.Operation.FileWriteStreaming.Error) };
        return io.vtable.operate(userdata, op);
    }

    fn write(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        if (stop()) return failure(std.Io.File.WritePositionalError);
        return io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn writeFile(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, reader: *std.Io.File.Reader, limit: std.Io.Limit) std.Io.File.Writer.WriteFileError!usize {
        if (stop()) return failure(std.Io.File.Writer.WriteFileError);
        return io.vtable.fileWriteFileStreaming(userdata, file, header, reader, limit);
    }

    fn writeFileAt(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, reader: *std.Io.File.Reader, limit: std.Io.Limit, offset: u64) std.Io.File.WriteFilePositionalError!usize {
        if (stop()) return failure(std.Io.File.WriteFilePositionalError);
        return io.vtable.fileWriteFilePositional(userdata, file, header, reader, limit, offset);
    }

    // Directory descriptors use this same fileSync entry in Zig 0.16.
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (stop()) return failure(std.Io.File.SyncError);
        return io.vtable.fileSync(userdata, file);
    }

    fn rename(userdata: ?*anyopaque, old: std.Io.Dir, old_path: []const u8, new: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        if (stop()) return failure(std.Io.Dir.RenameError);
        return io.vtable.dirRename(userdata, old, old_path, new, new_path);
    }

    fn renamePreserve(userdata: ?*anyopaque, old: std.Io.Dir, old_path: []const u8, new: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenamePreserveError!void {
        if (stop()) return failure(std.Io.Dir.RenamePreserveError);
        return io.vtable.dirRenamePreserve(userdata, old, old_path, new, new_path);
    }

    fn run(fault_io: std.Io, dir: std.Io.Dir, blob: []const u8, value: log.Hash) !void {
        var store = try arena.Arena.open(a, fault_io, dir, "arena", .{ .sync = true });
        defer store.close();
        var receipts = try log.ReceiptLog.open(a, fault_io, dir, "log", .{ .sync = true });
        defer receipts.close();
        _ = try store.put(blob);
        for (0..2) |_| {
            const receipt = try receipts.append("n", "test", "fixed", "body");
            log.freeReceipt(a, receipt);
        }
        _ = try receipts.cas("k", null, value);
    }
};

test "grove substrate survives a stop at every write phase" {
    // In-process failures of persistent effects stand here instead of a
    // child-process kill at the same write/sync/rename cut points.
    var vtable = io.vtable.*;
    vtable.operate = WriteStop.operate;
    vtable.fileWritePositional = WriteStop.write;
    vtable.fileWriteFileStreaming = WriteStop.writeFile;
    vtable.fileWriteFilePositional = WriteStop.writeFileAt;
    vtable.fileSync = WriteStop.sync;
    vtable.dirRename = WriteStop.rename;
    vtable.dirRenamePreserve = WriteStop.renamePreserve;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    const blob = "blob A survives every persistence cut";
    const hash = arena.blake3Multihash(blob);
    const value = arena.blake3Multihash("X");
    var completed = false;
    for (1..201) |k| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        WriteStop.cut = k;
        WriteStop.calls = 0;
        WriteStop.fired = false;
        var failed = false;
        WriteStop.run(fault_io, tmp.dir, blob, value) catch |err| {
            if (!WriteStop.fired) return err;
            failed = true;
        };
        try std.testing.expectEqual(WriteStop.fired, failed);
        var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = true });
        defer store.close();
        if (try store.has(hash)) {
            const actual = try store.get(a, hash, null);
            defer a.free(actual);
            try std.testing.expectEqualSlices(u8, blob, actual);
        }
        const stray = try tmp.dir.createFile(io, "arena/tmp-r08c", .{});
        defer stray.close(io);
        try stray.writeStreamingAll(io, "absent random hash 0x08c");
        try std.testing.expect(!try store.has(arena.blake3Multihash("absent random hash 0x08c")));
        var receipts = try log.ReceiptLog.open(a, io, tmp.dir, "log", .{ .sync = true });
        defer receipts.close();
        const head = try receipts.head("n");
        try std.testing.expect(head <= 2);
        const chain = try receipts.read(a, "n", 1, head);
        defer log.freeReceipts(a, chain);
        try std.testing.expectEqual(@as(usize, @intCast(head)), chain.len);
        // Import verifies every sequence and hash starting from genesis.
        var verifier = try log.ReceiptLog.open(a, io, tmp.dir, "verify", .{ .sync = false });
        defer verifier.close();
        try std.testing.expectEqual(head, try verifier.importSegment("n", chain));
        if (try receipts.getKey("k")) |actual| try std.testing.expectEqual(value, actual);
        if (!failed) {
            try std.testing.expect(try store.has(hash));
            try std.testing.expectEqual(@as(u64, 2), head);
            try std.testing.expectEqual(value, (try receipts.getKey("k")).?);
            completed = true;
            break;
        }
    }
    try std.testing.expect(completed);
}
