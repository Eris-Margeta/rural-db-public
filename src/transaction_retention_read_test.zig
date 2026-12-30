const std = @import("std");
const arena = @import("storage/arena.zig");
const loose = @import("storage/transaction_loose.zig");
const retention = @import("storage/transaction_retention.zig");
const Batch = @import("storage/transaction_batch.zig").Batch;
const e = std.testing;
const a = e.allocator;
const io = e.io;

const payload = "only resident in the keeper snapshot";

fn held() !*retention.Snapshot {
    var builder = retention.Builder.init(a, .{ .objects = 1, .bytes = payload.len });
    defer builder.deinit();
    try builder.put(arena.blake3Multihash(payload), payload);
    return builder.finish();
}

fn open(dir: std.Io.Dir) !arena.Arena {
    return arena.Arena.open(a, io, dir, "objects", .{ .transaction = .{}, .sync = false, .redaction = false });
}

const Observer = struct {
    calls: usize = 0,
    size: u64 = 0,
    last: ?arena.Hash = null,
    reject: bool = false,

    fn record(context: *anyopaque, hash: arena.Hash, size: u64) !void {
        const self: *Observer = @ptrCast(@alignCast(context));
        self.calls += 1;
        self.size += size;
        self.last = hash;
        if (self.reject) return error.TestObserverRefused;
    }

    fn meter(self: *Observer, visits: u64, bytes: u64) loose.Meter {
        return .{ .visits = visits, .bytes = bytes, .observe = .{ .context = self, .visit = record } };
    }
};

test "transaction retention read meters complete payload for size verify full and ranged hits" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const snapshot = try held();
    defer snapshot.release();
    var store = try open(tmp.dir);
    defer store.close();
    const hash = arena.blake3Multihash(payload);
    try e.expectError(error.NotFound, store.get(a, hash, null));

    var seen: Observer = .{};
    var meter = seen.meter(4, 4 * payload.len);
    store.options.transaction = .{ .retained = snapshot, .meter = &meter };
    const bytes = try store.get(a, hash, null);
    defer a.free(bytes);
    try e.expectEqualStrings(payload, bytes);
    bytes[0] ^= 1;
    try e.expectEqual(payload.len, try store.looseBlobSize(hash));
    try store.verifyLooseBlob(hash);
    const selected = try store.get(a, hash, .{ .start = 5, .end = 13 });
    defer a.free(selected);
    try e.expectEqualStrings(payload[5..13], selected);
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(0, meter.bytes);
    try e.expectEqual(4, seen.calls);
    try e.expectEqual(4 * payload.len, seen.size);
    try e.expectEqual(hash, seen.last.?);
}

test "transaction retention read meters a disk fallback once and writes stay durable" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const snapshot = try held();
    defer snapshot.release();
    var store = try open(tmp.dir);
    defer store.close();
    const disk = "new durable transaction object";
    const hash = arena.blake3Multihash(disk);
    var seen: Observer = .{};
    var meter = seen.meter(2, disk.len);
    store.options.transaction = .{ .retained = snapshot, .meter = &meter };
    try e.expectEqual(hash, try store.put(disk));
    // The existing retained address must also be written through to disk.
    const retained_hash = arena.blake3Multihash(payload);
    try e.expectEqual(retained_hash, try store.put(payload));
    const bytes = try store.get(a, hash, null);
    defer a.free(bytes);
    try e.expectEqualStrings(disk, bytes);
    try e.expectEqual(1, meter.visits);
    try e.expectEqual(0, meter.bytes);
    try e.expectEqual(1, seen.calls);
    try e.expectEqual(hash, seen.last.?);
    try e.expectError(error.NotFound, store.get(a, arena.blake3Multihash("neither on disk nor resident"), null));
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(1, seen.calls);

    store.options.transaction = .{};
    const persisted = try store.get(a, retained_hash, null);
    defer a.free(persisted);
    try e.expectEqualStrings(payload, persisted);
}

test "transaction retention read refuses work before copying if visits bytes or observer deny" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const snapshot = try held();
    defer snapshot.release();
    var store = try open(tmp.dir);
    defer store.close();
    const hash = arena.blake3Multihash(payload);
    var seen: Observer = .{};
    var meter = seen.meter(0, payload.len);
    store.options.transaction = .{ .retained = snapshot, .meter = &meter };
    var failing = e.FailingAllocator.init(a, .{ .fail_index = 0 });

    try e.expectError(error.OverBudget, store.get(failing.allocator(), hash, null));
    try e.expect(meter.exhausted);
    try e.expectEqual(payload.len, meter.bytes);
    try e.expectEqual(0, seen.calls);

    meter = seen.meter(1, payload.len - 1);
    try e.expectError(error.OverBudget, store.verifyLooseBlob(hash));
    try e.expect(meter.exhausted);
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(payload.len - 1, meter.bytes);
    try e.expectEqual(0, seen.calls);

    meter = seen.meter(1, payload.len);
    meter.stop_at = hash;
    try e.expectError(error.TargetReached, store.looseBlobSize(hash));
    try e.expect(meter.reached and !meter.exhausted);
    try e.expectEqual(payload.len, meter.bytes);
    try e.expectEqual(0, seen.calls);

    meter = seen.meter(1, payload.len);
    seen.reject = true;
    try e.expectError(error.TestObserverRefused, store.get(failing.allocator(), hash, .{ .start = 1, .end = 2 }));
    try e.expectEqual(0, meter.bytes);
    try e.expectEqual(1, seen.calls);
    try e.expect(!failing.has_induced_failure);
}

test "transaction retention read checks address after metering and bounds retained size" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const snapshot = try held();
    defer snapshot.release();
    var store = try open(tmp.dir);
    defer store.close();
    const hash = arena.blake3Multihash(payload);
    var seen: Observer = .{};
    var meter = seen.meter(1, payload.len);
    store.options.transaction = .{ .retained = snapshot, .meter = &meter };
    const original_limit = store.options.max_blob_bytes;
    store.options.max_blob_bytes = payload.len - 1;
    try e.expectError(error.Corrupt, store.looseBlobSize(hash));
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(payload.len, meter.bytes);
    try e.expectEqual(0, seen.calls);
    store.options.max_blob_bytes = original_limit;

    // Fault injection into the fixture's owned bytes. No other reader can
    // borrow this snapshot during the test.
    @constCast(snapshot.lookup(hash).?)[0] ^= 1;
    meter = seen.meter(2, 2 * payload.len);
    seen.reject = true;
    try e.expectError(error.TestObserverRefused, store.verifyLooseBlob(hash));
    seen.reject = false;
    try e.expectError(error.Corrupt, store.verifyLooseBlob(hash));
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(0, meter.bytes);
    try e.expectEqual(2, seen.calls);
}

test "transaction retention read keeper-only mode rejects disk fallback and writes" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const snapshot = try held();
    defer snapshot.release();
    var store = try open(tmp.dir);
    defer store.close();
    const disk = try store.put("on disk only");
    store.options.transaction = .{ .retained = snapshot, .retained_only = true };
    try store.verifyLooseBlob(arena.blake3Multihash(payload));
    try e.expectError(error.Corrupt, store.get(a, disk, null));
    try e.expectError(error.Corrupt, store.looseBlobSize(disk));
    try e.expectError(error.Corrupt, store.verifyLooseBlob(disk));
    try e.expectError(error.Corrupt, store.put("forbidden during keeper replay"));
}

fn forbiddenPull(_: *anyopaque, _: arena.Hash) !void {
    return error.TestUnexpectedProviderCall;
}

fn forbiddenMiss(context: *anyopaque, hash: arena.Hash, _: u64) !void {
    return forbiddenPull(context, hash);
}

test "transaction retention read rejects incompatible profiles before disk or callbacks" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const snapshot = try held();
    defer snapshot.release();
    var store = try open(tmp.dir);
    defer store.close();
    var batch = Batch.init(a);
    defer batch.deinit();
    var context: u8 = 0;
    const provider: loose.Pull = .{ .context = &context, .fetch = forbiddenPull };
    const hash = arena.blake3Multihash(payload);
    for ([_]loose.Profile{
        .{ .retained = snapshot, .batch = &batch },
        .{ .retained = snapshot, .pull = .{ .context = &context, .fetch = forbiddenMiss } },
        .{ .retained = snapshot, .authorize = provider },
        .{ .retained = snapshot, .guarded = true },
        .{ .retained_only = true },
    }) |profile| {
        store.options.transaction = profile;
        try e.expectError(error.InvalidProfile, store.get(a, hash, null));
        try e.expectError(error.InvalidProfile, store.get(a, arena.blake3Multihash("no resident copy"), null));
        try e.expectError(error.InvalidProfile, store.put(payload));
    }
}
