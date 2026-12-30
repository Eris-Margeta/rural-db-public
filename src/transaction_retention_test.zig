const std = @import("std");
const arena = @import("storage/arena.zig");
const retained = @import("storage/transaction_retention.zig");
const e = std.testing;
const a = e.allocator;

fn hash(bytes: []const u8) retained.Hash {
    return arena.blake3Multihash(bytes);
}

test "transaction retention keeps independent copies and counts a duplicate once" {
    var builder = retained.Builder.init(a, .{ .objects = 2, .bytes = 9 });
    defer builder.deinit();
    var original = [_]u8{ 'a', 'l', 'p', 'h', 'a' };
    const alpha = hash(&original);
    const beta = hash("beta");
    try builder.put(alpha, &original);
    @memset(&original, 'x');
    try builder.put(beta, "beta");
    try builder.put(alpha, "alpha");
    try e.expect(builder.contains(alpha));
    try e.expect(builder.contains(beta));
    try e.expect(!builder.contains(hash("gamma")));
    try e.expectError(error.HashMismatch, builder.put(alpha, &original));

    const snapshot = try builder.finish();
    defer snapshot.release();
    try e.expectEqual(retained.Limits{ .objects = 2, .bytes = 9 }, snapshot.stats());
    try e.expectEqualStrings("alpha", snapshot.lookup(alpha).?);
    try e.expectEqualStrings("beta", snapshot.lookup(beta).?);
    try e.expectEqual(@as(?[]const u8, null), snapshot.lookup(hash("gamma")));
    try e.expect(!builder.contains(alpha));
    try builder.put(hash("gamma"), "gamma");
    try e.expectEqual(@as(?[]const u8, null), snapshot.lookup(hash("gamma")));
}

test "transaction retention enforces separate object and byte limits before transfer" {
    var objects = retained.Builder.init(a, .{ .objects = 1, .bytes = 100 });
    defer objects.deinit();
    const empty = hash("");
    try objects.put(empty, "");
    try objects.put(empty, "");
    try e.expectError(error.RetentionLimit, objects.put(hash("a"), "a"));
    const snapshot = try objects.finish();
    defer snapshot.release();
    try e.expectEqual(retained.Limits{ .objects = 1, .bytes = 0 }, snapshot.stats());
    try e.expectEqualStrings("", snapshot.lookup(empty).?);

    var bytes = retained.Builder.init(a, .{ .objects = 5, .bytes = 4 });
    defer bytes.deinit();
    try e.expectError(error.RetentionLimit, bytes.put(hash("oversize"), "oversize"));
    try e.expectError(error.HashMismatch, bytes.put(hash("other"), "data"));
    try e.expect(!bytes.contains(hash("other")));
    try bytes.put(hash("data"), "data");
    try bytes.put(empty, "");
    try e.expectError(error.RetentionLimit, bytes.put(hash("b"), "b"));
    const complete = try bytes.finish();
    defer complete.release();
    try e.expectEqual(retained.Limits{ .objects = 2, .bytes = 4 }, complete.stats());
}

test "transaction retention opens an empty snapshot with zero limits" {
    var builder = retained.Builder.init(a, .{ .objects = 0, .bytes = 0 });
    defer builder.deinit();
    const empty = hash("");
    try e.expectError(error.RetentionLimit, builder.put(empty, ""));
    const snapshot = try builder.finish();
    defer snapshot.release();
    try e.expectEqual(retained.Limits{ .objects = 0, .bytes = 0 }, snapshot.stats());
    try e.expectEqual(@as(?[]const u8, null), snapshot.lookup(empty));
    try e.expectEqual(@as(?retained.Record, null), snapshot.at(0));
}

test "transaction retention orders the immutable snapshot by the complete hash" {
    const count = 97;
    var builder = retained.Builder.init(a, .{ .objects = count, .bytes = count * 8 });
    defer builder.deinit();
    var buffer: [8]u8 = undefined;
    for (0..count) |i| {
        std.mem.writeInt(u64, &buffer, count - i, .little);
        try builder.put(hash(&buffer), &buffer);
    }
    const snapshot = try builder.finish();
    defer snapshot.release();
    var prior: ?retained.Hash = null;
    for (0..count) |i| {
        const record = snapshot.at(i).?;
        if (prior) |old| try e.expectEqual(.lt, std.mem.order(u8, &old, &record.hash));
        try e.expectEqual(record.hash, hash(record.bytes));
        try e.expectEqualSlices(u8, record.bytes, snapshot.lookup(record.hash).?);
        prior = record.hash;
    }
    try e.expectEqual(@as(?retained.Record, null), snapshot.at(count));
    try e.expectEqual(@as(?retained.Record, null), snapshot.at(std.math.maxInt(usize)));
    try e.expect(snapshot.lookup(hash("missing")) == null);
}

fn exerciseAllocationFailures(allocator: std.mem.Allocator) !void {
    var builder = retained.Builder.init(allocator, .{ .objects = 3, .bytes = 10 });
    defer builder.deinit();
    try builder.put(hash("keep"), "keep");
    try builder.put(hash("both"), "both");
    try builder.put(hash("keep"), "keep");
    const snapshot = try builder.finish();
    defer snapshot.release();
    try e.expectEqualStrings("keep", snapshot.lookup(hash("keep")).?);
}

test "transaction retention allocation failures do not leak copied or transferred content" {
    try e.checkAllAllocationFailures(a, exerciseAllocationFailures, .{});
}

test "transaction retention failed finish leaves all copies available for retry" {
    var failing = e.FailingAllocator.init(a, .{});
    var builder = retained.Builder.init(failing.allocator(), .{ .objects = 2, .bytes = 8 });
    defer builder.deinit();
    try builder.put(hash("one"), "one");
    try builder.put(hash("two"), "two");
    for (0..2) |offset| {
        failing.fail_index = failing.alloc_index + offset;
        try e.expectError(error.OutOfMemory, builder.finish());
        try e.expect(builder.contains(hash("one")));
        try e.expect(builder.contains(hash("two")));
    }
    failing.fail_index = std.math.maxInt(usize);
    const snapshot = try builder.finish();
    defer snapshot.release();
    try e.expectEqual(retained.Limits{ .objects = 2, .bytes = 6 }, snapshot.stats());
    try e.expectEqualStrings("one", snapshot.lookup(hash("one")).?);
    try e.expectEqualStrings("two", snapshot.lookup(hash("two")).?);
}

test "transaction retention clears backing content only when the last reference is released" {
    var backing: [4096]u8 = @splat(0xaa);
    var storage = std.heap.FixedBufferAllocator.init(&backing);
    const bytes = "checkpoint contents";
    const address = hash(bytes);
    const snapshot = held: {
        var builder = retained.Builder.init(storage.allocator(), .{ .objects = 1, .bytes = bytes.len });
        defer builder.deinit();
        try builder.put(address, bytes);
        break :held try builder.finish();
    };
    var refs: u8 = 1;
    defer for (0..refs) |_| snapshot.release();
    try snapshot.retain();
    refs += 1;
    const offset = @intFromPtr(snapshot.lookup(address).?.ptr) - @intFromPtr(&backing);
    snapshot.release();
    refs -= 1;
    try e.expectEqualStrings(bytes, backing[offset..][0..bytes.len]);
    try e.expectEqualStrings(bytes, snapshot.lookup(address).?);
    snapshot.release();
    refs -= 1;
    try e.expect(std.mem.allEqual(u8, backing[offset..][0..bytes.len], 0));
}

const Reader = struct {
    snapshot: *retained.Snapshot,
    good: bool = false,

    fn run(self: *Reader) void {
        defer self.snapshot.release();
        const address = hash("shared");
        for (0..256) |_| {
            self.snapshot.retain() catch return;
            defer self.snapshot.release();
            const bytes = self.snapshot.lookup(address) orelse return;
            if (!std.mem.eql(u8, bytes, "shared")) return;
        }
        self.good = true;
    }

    fn start(self: *Reader) !std.Thread {
        try self.snapshot.retain();
        errdefer self.snapshot.release();
        return std.Thread.spawn(.{}, run, .{self});
    }
};

test "transaction retention references and lookups survive concurrent readers" {
    var builder = retained.Builder.init(a, .{ .objects = 1, .bytes = 6 });
    defer builder.deinit();
    try builder.put(hash("shared"), "shared");
    const snapshot = try builder.finish();
    var owned = true;
    defer if (owned) snapshot.release();
    var first: Reader = .{ .snapshot = snapshot };
    var second = first;
    {
        const first_thread = try first.start();
        defer first_thread.join();
        const second_thread = try second.start();
        defer second_thread.join();
        snapshot.release();
        owned = false;
    }
    try e.expect(first.good);
    try e.expect(second.good);
}
