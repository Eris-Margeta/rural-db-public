//! Ephemeral immutable staging for one transaction reduction. Indexed by
//! full content address and retained in insertion order for publication.
const std = @import("std");
const arena = @import("arena.zig");

pub const max_objects = 131_072;
pub const max_payload_bytes = 64 << 20;

pub const Entry = struct {
    hash: [34]u8,
    bytes: []const u8,
};

const Limits = struct {
    objects: usize = max_objects,
    bytes: usize = max_payload_bytes,
};

pub const Batch = struct {
    a: std.mem.Allocator,
    limits: Limits = .{},
    objects: std.ArrayList(Entry) = .empty,
    by_hash: std.AutoHashMapUnmanaged([34]u8, u32) = .empty,
    payload_bytes: usize = 0,

    pub fn init(a: std.mem.Allocator) Batch {
        return .{ .a = a };
    }

    pub fn deinit(self: *Batch) void {
        for (self.objects.items) |entry| self.a.free(entry.bytes);
        self.objects.deinit(self.a);
        self.by_hash.deinit(self.a);
        self.* = undefined;
    }

    /// Keep a private copy of new bytes. Exact duplicates use no new credit.
    /// On failure the entries, their order, and all lookup results are unchanged.
    pub fn put(self: *Batch, bytes: []const u8) ![34]u8 {
        if (bytes.len > self.limits.bytes) return error.PlanTooLarge;
        const hash = arena.blake3Multihash(bytes);
        if (self.lookup(hash)) |prior| {
            if (!std.mem.eql(u8, prior, bytes)) return error.Corrupt;
            return hash;
        }
        if (self.objects.items.len >= self.limits.objects or bytes.len > self.limits.bytes - self.payload_bytes)
            return error.PlanTooLarge;

        const owned = try self.a.dupe(u8, bytes);
        errdefer self.a.free(owned);
        try self.by_hash.ensureUnusedCapacity(self.a, 1);
        // Keep the entry slice valid on failure. After growing it, inserting
        // into both reserved containers is infallible.
        try self.objects.ensureUnusedCapacity(self.a, 1);

        const index: u32 = @intCast(self.objects.items.len);
        self.objects.appendAssumeCapacity(.{ .hash = hash, .bytes = owned });
        self.by_hash.putAssumeCapacityNoClobber(hash, index);
        self.payload_bytes += bytes.len;
        return hash;
    }

    /// Retained bytes stay valid until deinit.
    pub fn lookup(self: *const Batch, hash: [34]u8) ?[]const u8 {
        const index = self.by_hash.get(hash) orelse return null;
        return self.objects.items[index].bytes;
    }

    /// Borrow the insertion-ordered entries until the next successful new put
    /// or deinit. The byte slices themselves remain valid until deinit.
    pub fn entries(self: *const Batch) []const Entry {
        return self.objects.items;
    }
};

const testing = std.testing;

test "transaction batch owns scratch bytes and deduplicates in insertion order" {
    var batch = Batch.init(testing.allocator);
    defer batch.deinit();

    var scratch = "first object".*;
    const first = try batch.put(&scratch);
    @memset(&scratch, 'x');
    const second = try batch.put(&scratch);

    try testing.expectEqual(arena.blake3Multihash("first object"), first);
    try testing.expectEqual(arena.blake3Multihash(&scratch), second);
    try testing.expectEqual(first, try batch.put("first object"));
    try testing.expectEqual(second, try batch.put(&scratch));
    @memset(&scratch, 'z');

    try testing.expectEqual(2, batch.entries().len);
    try testing.expectEqual(first, batch.entries()[0].hash);
    try testing.expectEqual(second, batch.entries()[1].hash);
    try testing.expectEqualStrings("first object", batch.lookup(first).?);
    try testing.expectEqualStrings("xxxxxxxxxxxx", batch.lookup(second).?);
    try testing.expectEqual(null, batch.lookup(arena.blake3Multihash(&scratch)));
}

test "transaction batch refuses excess payload and object count without charging duplicates" {
    var batch = Batch.init(testing.allocator);
    defer batch.deinit();
    batch.limits = .{ .objects = 2, .bytes = 4 };

    try testing.expectError(error.PlanTooLarge, batch.put("large"));
    try testing.expectEqual(0, batch.entries().len);
    const first = try batch.put("abc");
    try testing.expectError(error.PlanTooLarge, batch.put("de"));
    try testing.expectEqual(1, batch.entries().len);
    const second = try batch.put("d");
    try testing.expectError(error.PlanTooLarge, batch.put(""));
    try testing.expectEqual(first, try batch.put("abc"));
    try testing.expectEqual(second, try batch.put("d"));
    try testing.expectEqual(2, batch.entries().len);
    try testing.expectEqual(4, batch.payload_bytes);

    var object_limit = Batch.init(testing.allocator);
    defer object_limit.deinit();
    object_limit.limits.objects = 1;
    _ = try object_limit.put("a");
    try testing.expectError(error.PlanTooLarge, object_limit.put("b"));
    try testing.expectEqual(null, object_limit.lookup(arena.blake3Multihash("b")));
}

test "transaction batch accepts a single empty object with zero payload credit" {
    var batch = Batch.init(testing.allocator);
    defer batch.deinit();
    batch.limits = .{ .objects = 1, .bytes = 0 };

    const empty = try batch.put("");
    try testing.expectEqual(arena.blake3Multihash(""), empty);
    try testing.expectEqual(empty, try batch.put(""));
    try testing.expectEqualStrings("", batch.lookup(empty).?);
    try testing.expectEqual(1, batch.entries().len);
    try testing.expectEqual(0, batch.payload_bytes);
    try testing.expectError(error.PlanTooLarge, batch.put("nonempty"));
}

fn exerciseAllocations(a: std.mem.Allocator) !void {
    var batch = Batch.init(a);
    defer batch.deinit();
    for (0..32) |i| {
        var bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &bytes, @intCast(i), .little);
        const before = batch.entries();
        _ = batch.put(&bytes) catch |err| {
            try testing.expectEqual(i, batch.entries().len);
            try testing.expectEqual(before.ptr, batch.entries().ptr);
            try testing.expectEqual(4 * i, batch.payload_bytes);
            try testing.expectEqual(null, batch.lookup(arena.blake3Multihash(&bytes)));
            for (before, 0..) |entry, j| {
                try testing.expectEqual(j, std.mem.readInt(u32, entry.bytes[0..4], .little));
                try testing.expectEqualSlices(u8, entry.bytes, batch.lookup(entry.hash).?);
            }
            return err;
        };
    }
}

test "transaction batch allocation failures leave staged entries and lookup unchanged" {
    try testing.checkAllAllocationFailures(testing.allocator, exerciseAllocations, .{});
}
