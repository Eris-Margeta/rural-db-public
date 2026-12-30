const std = @import("std");
const testing = std.testing;
const cache_module = @import("storage/paged_cache.zig");
const manifest = @import("storage/paged_manifest.zig");
const receipts = @import("storage/paged_receipts.zig");
const disk = @import("storage/paged_store.zig");

const io = testing.io;
const root: disk.RootId = .{
    .store_id = @splat(1),
    .incarnation = @splat(2),
    .generation = 1,
    .digest = @splat(0),
    .branch_id = 1,
    .head = 1,
    .sequence = 1,
    .receipt_epoch = 1,
    .receipt_floor = 1,
};
const limits: disk.Limits = .{};
const cache_pages = 8;
const arena_budget = 64 * 1024;
const resident_cap = 256 * 1024;
// Same fixed-stack allowance as the independent paged-storage proof.
const stack_allowance = 128 * 1024;
const record_count = 512;
const Value = [limits.max_value_bytes]u8;

const receipt: receipts.Receipt = .{
    .receipt_epoch = 1,
    .sequence = 1,
    .branch_id = 1,
    .head = 1,
    .kind = .batch,
    .request_id = @splat(3),
    .request_hash = @splat(4),
    .logical_request_hash = @splat(5),
};

fn dataKey(index: usize) ![13]u8 {
    var key: [13]u8 = undefined;
    var number: [4]u8 = undefined;
    std.mem.writeInt(u32, &number, @intCast(index), .big);
    _ = try receipts.logicalKey(root.branch_id, &number, &key);
    return key;
}

fn expectResidentBound(cache: *const cache_module.Cache, arena: *const std.heap.FixedBufferAllocator) !void {
    const counters = cache.counters;
    try testing.expect(counters.peak_payload_bytes <= counters.allocated_bytes);
    try testing.expect(counters.allocated_bytes <= arena.end_index);
    try testing.expect(arena.end_index + stack_allowance <= resident_cap);
}

test "paged residency: reopen and serve four MiB through a bounded cache" {
    const value_seed: u64 = 0x1118;
    const read_seed: u64 = 0x5041474544;
    errdefer std.debug.print("paged proof value seed=0x{x}, read seed=0x{x}\n", .{ value_seed, read_seed });

    // The test oracle has its own allocator. The cache and reopened run share
    // a hard-capped arena, including any transient allocations during open.
    const reference = try testing.allocator.alloc(Value, record_count);
    defer testing.allocator.free(reference);
    var value_prng = std.Random.DefaultPrng.init(value_seed);
    const receipt_bytes = try receipts.encode(receipt);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var writer = try disk.Writer.create(io, tmp.dir, "run", root, limits);
        defer writer.deinit();
        var written: usize = 0;
        for (reference, 0..) |*value, index| {
            value_prng.random().bytes(value);
            const key = try dataKey(index);
            try writer.append(.{ .key = &key, .value = value });
            written += value.len;
        }
        try testing.expect(written >= 4 * 1024 * 1024);
        const sequence_key = receipts.sequenceKey(receipt.sequence);
        const identity_key = receipts.identityKey(receipt.receipt_epoch, receipt.request_id);
        try writer.append(.{ .key = &sequence_key, .value = &receipt_bytes });
        try writer.append(.{ .key = &identity_key, .value = &receipt_bytes });
        const encoded = try manifest.encode(try writer.finish());
        const current = try tmp.dir.createFile(io, "CURRENT", .{ .exclusive = true });
        defer current.close(io);
        try current.writePositionalAll(io, &encoded, 0);
    }

    const descriptor = blk: {
        const current = try tmp.dir.openFile(io, "CURRENT", .{});
        defer current.close(io);
        var encoded: [manifest.encoded_size]u8 = undefined;
        try testing.expectEqual(encoded.len, try current.readPositionalAll(io, &encoded, 0));
        break :blk try manifest.decode(&encoded);
    };
    var backing: [arena_budget]u8 = undefined;
    var arena = std.heap.FixedBufferAllocator.init(&backing);
    try testing.expect(arena.buffer.len + stack_allowance <= resident_cap);
    try testing.expect(resident_cap < 1024 * 1024);
    var cache = try cache_module.Cache.init(arena.allocator(), cache_pages);
    defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var view = try disk.openRun(arena.allocator(), io, tmp.dir, "run", descriptor, limits, &cache, &pins, 1, null);
    defer view.deinit();
    try testing.expectEqual(@as(u64, record_count + 2), view.recordCount());
    try expectResidentBound(&cache, &arena);

    var value: Value = undefined;
    {
        var iter = try view.range(.{});
        defer iter.deinit();
        var key_buf: [25]u8 = undefined;
        for (reference, 0..) |*expected, index| {
            const entry = (try iter.nextInto(&key_buf, &value, null)) orelse return error.MissingRecord;
            try testing.expectEqualSlices(u8, &(try dataKey(index)), entry.key);
            try testing.expectEqualSlices(u8, expected, entry.value);
            try expectResidentBound(&cache, &arena);
        }
        const receipt_keys: []const []const u8 = &.{
            &receipts.sequenceKey(receipt.sequence),
            &receipts.identityKey(receipt.receipt_epoch, receipt.request_id),
        };
        for (receipt_keys) |expected| {
            const entry = (try iter.nextInto(&key_buf, &value, null)) orelse return error.MissingReceipt;
            try testing.expectEqualSlices(u8, expected, entry.key);
            try testing.expectEqualDeep(receipt, try receipts.decode(entry.value));
        }
        try testing.expect((try iter.nextInto(&key_buf, &value, null)) == null);
    }
    try receipts.validate(&view, 1, null, null);
    try expectResidentBound(&cache, &arena);

    const reads_before = cache.counters.reads;
    const hits_before = cache.counters.hits;
    var read_prng = std.Random.DefaultPrng.init(read_seed);
    const random = read_prng.random();
    for (0..1024) |trial| {
        const index = random.uintLessThan(usize, reference.len);
        errdefer std.debug.print("paged proof random read {d}, record {d}\n", .{ trial, index });
        const key = try dataKey(index);
        const found = (try view.getInto(&key, &value, null)) orelse return error.MissingRecord;
        try testing.expectEqualSlices(u8, &reference[index], found);
        try expectResidentBound(&cache, &arena);
    }
    // The scan already visited every page. Further misses reload evicted
    // pages, while the same workload also exercises actual cache hits.
    try testing.expect(cache.counters.reads - reads_before > cache_pages);
    try testing.expect(cache.counters.hits > hits_before);
    const replay = try receipts.lookupInto(&view, view.identity(), receipt.receipt_epoch, receipt.request_id, &value, null);
    try testing.expectEqualDeep(@as(?receipts.Receipt, receipt), replay);
    try expectResidentBound(&cache, &arena);
}

test "paged residency: zero and sub-page cache budgets refuse allocation" {
    var backing: [cache_module.page_size - 1]u8 = undefined;
    for ([_]usize{ 0, backing.len }) |budget| {
        var arena = std.heap.FixedBufferAllocator.init(backing[0..budget]);
        try testing.expectError(error.OutOfMemory, cache_module.Cache.init(arena.allocator(), 1));
        try testing.expectEqual(@as(usize, 0), arena.end_index);
    }
    try testing.expectError(error.InvalidLimits, cache_module.Cache.init(testing.allocator, 0));
}

test "paged residency: reader pins recover after cancel and release" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const descriptor = blk: {
        var writer = try disk.Writer.create(io, tmp.dir, "run", root, limits);
        defer writer.deinit();
        break :blk try writer.finish();
    };
    var cache = try cache_module.Cache.init(testing.allocator, 1);
    defer cache.deinit();
    var pins: disk.PinBudget = .{ .max = 2 };
    {
        var view = try disk.openRun(testing.allocator, io, tmp.dir, "run", descriptor, limits, &cache, &pins, 1, null);
        defer view.deinit();
        const pending = try pins.reserve(io);
        defer _ = pending.cancel(io);
        try testing.expectError(error.PinCapacity, pins.reserve(io));
        try testing.expectError(error.PinCapacity, view.clone());
        try testing.expectError(error.PinCapacity, view.range(.{}));
        try testing.expectEqual(@as(usize, 0), pins.iterators.load(.acquire));
        try testing.expect(pending.cancel(io));

        const resumed = try pins.reserve(io);
        defer _ = resumed.cancel(io);
        {
            var reader = try view.cloneReserved(resumed, root.branch_id, root.head);
            defer reader.deinit();
            try testing.expect(!resumed.cancel(io));
            try testing.expectError(error.PinCapacity, pins.reserve(io));
        }
        var iter = try view.range(.{});
        defer iter.deinit();
        var key: [1]u8 = undefined;
        var value: [1]u8 = undefined;
        try testing.expect((try iter.nextInto(&key, &value, null)) == null);
    }
    try testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
    try testing.expect(!try pins.isPinned(io, descriptor.root));
}
