//! Independent disk-leaf proof; canonical Database/Application composition is separate.
const std = @import("std");
const rural = @import("rural");
const disk = rural.paged_store;
const cache_module = rural.paged_cache;
const codec = rural.paged_manifest;
const receipts_disk = rural.paged_receipts;
const history_disk = rural.paged_history;
const io = std.testing.io;
const a = std.testing.allocator;
fn root(generation: u64) disk.RootId {
    return .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .generation = generation, .digest = .{0} ** 32,
        .branch_id = 1, .head = 1, .sequence = 1, .receipt_epoch = 1, .receipt_floor = 1, .receipt_sequence_floor = 1 };
}

test "sealed producer adoption consumes one validated file and refuses incomplete changed or corrupt writers" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var writer = try disk.Writer.create(io, tmp.dir, "adopted", root(1), .{}); defer writer.deinit();
    const reservation = try pins.reserve(io); defer _ = reservation.cancel(io);
    try std.testing.expectError(error.WriterUnfinished, writer.adoptFinished(a, &cache, &pins, reservation, 1));
    try std.testing.expectEqual(@as(usize, 1), pins.count.load(.acquire));
    try writer.append(.{ .key = "a", .value = "one" });
    _ = try writer.finish();
    try std.testing.expectError(error.WriterFinished, writer.append(.{ .key = "b", .value = "two" }));
    var view = try writer.adoptFinished(a, &cache, &pins, reservation, 1); defer view.deinit();
    try std.testing.expect(!reservation.cancel(io));
    try std.testing.expectError(error.WriterAdopted, writer.adoptFinished(a, &cache, &pins, reservation, 1));
    var value: [16]u8 = undefined;
    try std.testing.expectEqualStrings("one", (try view.getInto("a", &value, null)).?);
    var changed = try disk.Writer.create(io, tmp.dir, "post-seal-change", root(2), .{}); defer changed.deinit();
    try changed.append(.{ .key = "a", .value = "one" });
    const sealed = try changed.finish();
    try changed.file.writePositionalAll(io, "x", sealed.file_bytes);
    const another = try pins.reserve(io); defer _ = another.cancel(io);
    try std.testing.expectError(error.RunChanged, changed.adoptFinished(a, &cache, &pins, another, 2));
    try std.testing.expect(!another.cancel(io));
    try std.testing.expectEqual(@as(usize, 1), pins.count.load(.acquire));
    var corrupt = try disk.Writer.create(io, tmp.dir, "readback-corrupt", root(3), .{}); defer corrupt.deinit();
    try corrupt.append(.{ .key = "a", .value = "one" });
    try corrupt.append(.{ .key = "b", .value = "two" });
    var page: [4096]u8 = undefined;
    const offset = @as(u64, 4 * 4096); // Default three-page slots; second first page.
    try std.testing.expectEqual(@as(usize, 4096), try corrupt.file.readPositionalAll(io, &page, offset));
    page[16] = 'a'; cache_module.seal(&page); // Valid checksum, duplicate key.
    try corrupt.file.writePositionalAll(io, &page, offset);
    try std.testing.expectError(error.UnsortedRun, corrupt.finish());
    const refused = try pins.reserve(io); defer _ = refused.cancel(io);
    try std.testing.expectError(error.WriterFailed, corrupt.adoptFinished(a, &cache, &pins, refused, 3));
    try std.testing.expect(refused.cancel(io));
}

test "prewrite pin reservation cannot be stolen and stale cancellation has no effect" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{ .max = 2 };
    var writer = try disk.Writer.create(io, tmp.dir, "reserved", root(1), .{}); defer writer.deinit();
    try writer.append(.{ .key = "a", .value = "one" });
    const descriptor = try writer.finish();
    var old = try disk.openRun(a, io, tmp.dir, "reserved", descriptor, .{}, &cache, &pins, 1, null); defer old.deinit();
    const reserved = try pins.reserve(io);
    defer _ = reserved.cancel(io);
    try std.testing.expectEqual(@as(usize, 2), pins.count.load(.acquire));
    try std.testing.expectError(error.PinCapacity, old.clone());
    var next = try disk.openRunReserved(a, io, tmp.dir, "reserved", descriptor, .{}, &cache, &pins, 2, null, reserved);
    try std.testing.expectEqual(@as(usize, 2), pins.count.load(.acquire));
    try std.testing.expect(!reserved.cancel(io));
    next.deinit();
    const later = try pins.reserve(io);
    defer _ = later.cancel(io);
    try std.testing.expect(later.nonce != reserved.nonce);
    try std.testing.expect(!reserved.cancel(io));
    try std.testing.expectEqual(@as(usize, 2), pins.count.load(.acquire));
    var no_read: disk.OpenWork = .{};
    try std.testing.expectError(error.FileNotFound, disk.openRunReserved(a, io, tmp.dir, "missing", descriptor, .{}, &cache, &pins, 3, &no_read, later));
    try std.testing.expectEqual(@as(u64, 0), no_read.reserved_read_bytes);
    try std.testing.expect(!later.cancel(io));
    try std.testing.expectEqual(@as(usize, 1), pins.count.load(.acquire));
    const fresh = try pins.reserve(io);
    try std.testing.expect(!later.cancel(io));
    try std.testing.expect(fresh.cancel(io));
    try std.testing.expect(!fresh.cancel(io));
}

test "canonical disk receipt sequence and identity rows form a bounded bijection" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var selected = root(1);
    selected.head = 2; selected.sequence = 2; selected.receipt_epoch = 2;
    selected.receipt_floor = 2; selected.receipt_sequence_floor = 2;
    const receipt: receipts_disk.Receipt = .{ .receipt_epoch = 2, .sequence = 2, .branch_id = 1, .head = 2,
        .kind = .batch, .request_id = .{3} ** 16, .request_hash = .{7} ** 32, .logical_request_hash = .{9} ** 32 };
    const encoded = try receipts_disk.encode(receipt);
    const seq_key = receipts_disk.sequenceKey(2);
    const id_key = receipts_disk.identityKey(2, receipt.request_id);
    var writer = try disk.Writer.create(io, tmp.dir, "receipts", selected, .{}); defer writer.deinit();
    try writer.append(.{ .key = &seq_key, .value = &encoded });
    try writer.append(.{ .key = &id_key, .value = &encoded });
    var view = try disk.openRun(a, io, tmp.dir, "receipts", try writer.finish(), .{}, &cache, &pins, 1, null); defer view.deinit();
    var work: receipts_disk.Work = .{}; var navigation: disk.Counters = .{};
    try receipts_disk.validate(&view, 8, &navigation, &work);
    try std.testing.expectEqual(@as(u64, 1), work.sequence_rows);
    try std.testing.expectEqual(@as(u64, 1), work.identity_rows);
    try std.testing.expectEqual(@as(u64, 2), work.point_checks);
    var buffer: [128]u8 = undefined;
    const found = (try receipts_disk.lookupInto(&view, view.identity(), 2, receipt.request_id, &buffer, &navigation)).?;
    try std.testing.expectEqual(@as(u64, 2), found.sequence);
    const expected_hash = [_]u8{9} ** 32;
    try std.testing.expectEqualSlices(u8, &expected_hash, &found.logical_request_hash.?);
    const before = navigation.seeks;
    var stale = view.identity(); stale.generation += 1;
    try std.testing.expectError(error.ReceiptExpired, receipts_disk.lookupInto(&view, stale, 1, receipt.request_id, &buffer, &navigation));
    try std.testing.expectError(error.FutureEpoch, receipts_disk.lookupInto(&view, stale, 3, receipt.request_id, &buffer, &navigation));
    try std.testing.expectError(error.StaleAdmissionRoot, receipts_disk.lookupInto(&view, stale, 2, receipt.request_id, &buffer, &navigation));
    try std.testing.expectEqual(before, navigation.seeks);
    try std.testing.expectError(error.ReceiptCapacity, receipts_disk.validate(&view, 0, &navigation, null));
    try std.testing.expectEqual(before, navigation.seeks);
    var missing = try disk.Writer.create(io, tmp.dir, "missing-identity", selected, .{}); defer missing.deinit();
    try missing.append(.{ .key = &seq_key, .value = &encoded });
    var broken = try disk.openRun(a, io, tmp.dir, "missing-identity", try missing.finish(), .{}, &cache, &pins, 2, null); defer broken.deinit();
    var failure_work: receipts_disk.Work = .{};
    try std.testing.expectError(error.InvalidReceipt, receipts_disk.validate(&broken, 8, null, &failure_work));
    try std.testing.expectEqual(@as(u64, 1), failure_work.point_checks);
    try std.testing.expectEqual(@as(u64, 0), failure_work.sequence_rows);
    var divergent = try disk.Writer.create(io, tmp.dir, "divergent-identity", selected, .{}); defer divergent.deinit();
    var other_receipt = receipt; other_receipt.request_hash = .{8} ** 32;
    const other_encoded = try receipts_disk.encode(other_receipt);
    try divergent.append(.{ .key = &seq_key, .value = &encoded });
    try divergent.append(.{ .key = &id_key, .value = &other_encoded });
    var differing = try disk.openRun(a, io, tmp.dir, "divergent-identity", try divergent.finish(), .{}, &cache, &pins, 3, null); defer differing.deinit();
    try std.testing.expectError(error.InvalidReceipt, receipts_disk.validate(&differing, 8, null, null));
    var malformed = encoded; malformed[127] = 1;
    try std.testing.expectError(error.InvalidReceipt, receipts_disk.decode(&malformed));
    var physical: [256]u8 = undefined;
    const logical = [_]u8{'x'} ** 247;
    try std.testing.expectEqual(@as(usize, 256), (try receipts_disk.logicalKey(1, &logical, &physical)).len);
    const excess = [_]u8{'x'} ** 248;
    try std.testing.expectError(error.LogicalKeyLimit, receipts_disk.logicalKey(1, &excess, &physical));
    try std.testing.expectEqual(@as(u8, 1), physical[0]);
}

test "streaming rewrite keeps old readers and literal sorted mutations independent" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var original = try disk.Writer.create(io, tmp.dir, "before", root(1), .{ .max_value_bytes = 16 }); defer original.deinit();
    try original.append(.{ .key = "a", .value = "one" });
    try original.append(.{ .key = "c", .value = "three" });
    try original.append(.{ .key = "e", .value = "five" });
    const old_descriptor = try original.finish();
    var old = try disk.openRun(a, io, tmp.dir, "before", old_descriptor, .{}, &cache, &pins, 1, null); defer old.deinit();
    var retained = try old.range(.{}); defer retained.deinit();
    // Mutation bytes are stable literals, disjoint from iteration scratch.
    const changes = [_]disk.Mutation{
        .{ .key = "a", .value = "ONE" }, .{ .key = "b", .value = "two" },
        .{ .key = "c", .value = null }, .{ .key = "z", .value = "last" },
    };
    var key: [32]u8 = undefined; var value: [16]u8 = undefined;
    var rewritten = try disk.Writer.create(io, tmp.dir, "after", root(2), .{ .max_value_bytes = 16 }); defer rewritten.deinit();
    try disk.rewriteInto(&rewritten, &old, &changes, &key, &value);
    const next_descriptor = try rewritten.finish();
    var next = try disk.openRun(a, io, tmp.dir, "after", next_descriptor, .{}, &cache, &pins, 2, null); defer next.deinit();
    var rows = try next.range(.{}); defer rows.deinit();
    const expected_keys = [_][]const u8{ "a", "b", "e", "z" };
    const expected_values = [_][]const u8{ "ONE", "two", "five", "last" };
    for (expected_keys, expected_values) |expected_key, expected_value| {
        const row = (try rows.nextInto(&key, &value, null)).?;
        try std.testing.expectEqualStrings(expected_key, row.key);
        try std.testing.expectEqualStrings(expected_value, row.value);
    }
    try std.testing.expect((try rows.nextInto(&key, &value, null)) == null);
    const old_keys = [_][]const u8{ "a", "c", "e" };
    const old_values = [_][]const u8{ "one", "three", "five" };
    for (old_keys, old_values) |expected_key, expected_value| {
        const row = (try retained.nextInto(&key, &value, null)).?;
        try std.testing.expectEqualStrings(expected_key, row.key);
        try std.testing.expectEqualStrings(expected_value, row.value);
    }
    try std.testing.expect((try retained.nextInto(&key, &value, null)) == null);
    var failed = try disk.Writer.create(io, tmp.dir, "failed-unselected", root(3), .{ .max_value_bytes = 16, .max_write_bytes = 8192 }); defer failed.deinit();
    try std.testing.expectError(error.WriteBudget, disk.rewriteInto(&failed, &old, &changes, &key, &value));
    try std.testing.expectEqualStrings("one", (try old.getInto("a", &value, null)).?);
    try std.testing.expectEqualStrings("ONE", (try next.getInto("a", &value, null)).?);
    var over = try disk.Writer.create(io, tmp.dir, "too-many-effects", root(4), .{ .max_value_bytes = 16 }); defer over.deinit();
    const excess: [21]disk.Mutation = @splat(.{ .key = "a", .value = "x" });
    try std.testing.expectError(error.MutationLimit, disk.rewriteInto(&over, &old, &excess, &key, &value));
    try std.testing.expectEqual(@as(u64, 4096), (try over.file.stat(io)).size);
    // This leaf writes immutable runs only; canonical selection and fault publication are not tested here.
}

test "four MiB logical run remains disk resident across eviction and retained iteration" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var tracked = std.testing.FailingAllocator.init(a, .{});
    var cache = try cache_module.Cache.init(tracked.allocator(), 8); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var writer = try disk.Writer.create(io, tmp.dir, "run1", root(1), .{}); defer writer.deinit();
    var value: [8192]u8 = undefined;
    var key: [32]u8 = undefined;
    var logical_bytes: usize = 0;
    // Stream generation and literal expectations; no corpus/expected-row array.
    for (0..512) |i| {
        const id = try std.fmt.bufPrint(&key, "record/{d:0>4}", .{i});
        @memset(&value, @intCast(i % 251));
        try writer.append(.{ .key = id, .value = &value }); logical_bytes += id.len + value.len;
    }
    const descriptor = try writer.finish();
    try std.testing.expect(logical_bytes >= 4 * 1024 * 1024);
    try std.testing.expectEqual(@as(u64, 512), descriptor.records);
    try std.testing.expectEqual(@as(u64, 6_295_552), descriptor.file_bytes);
    const encoded = try codec.encode(descriptor);
    const restored = try codec.decode(&encoded);
    var open_work: disk.OpenWork = .{};
    var view = try disk.openRun(tracked.allocator(), io, tmp.dir, "run1", restored, .{}, &cache, &pins, 1, &open_work);
    var counters: disk.Counters = .{};
    const last = (try view.getInto("record/0511", &value, &counters)).?;
    try std.testing.expectEqual(@as(usize, 8192), last.len);
    try std.testing.expect(std.mem.allEqual(u8, last, 9)); // 511 modulo 251.
    try std.testing.expect((try view.getInto("record/9999", value[0..0], &counters)) == null);
    try std.testing.expect((try view.getInto("record/0000a", value[0..0], &counters)) == null);
    try std.testing.expectError(error.BufferTooSmall, view.getInto("record/0001", value[0..8191], &counters));
    var iterator = try view.range(.{}); defer iterator.deinit();
    view.deinit(); // Iterator independently owns the file/root lifetime.
    var index: usize = 0;
    while (try iterator.nextInto(&key, &value, &counters)) |entry| {
        var expected_key: [32]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_key, "record/{d:0>4}", .{index});
        try std.testing.expectEqualStrings(expected, entry.key);
        try std.testing.expect(std.mem.allEqual(u8, entry.value, @intCast(index % 251)));
        index += 1;
    }
    try std.testing.expectEqual(@as(usize, 512), index);
    try std.testing.expectEqual(@as(usize, 1), pins.count.load(.acquire));
    try std.testing.expect(cache.counters.reads > 8);
    try std.testing.expect(open_work.reserved_read_bytes <= 64 * 1024 * 1024);
    try std.testing.expect(writer.reservedWriteBytes() <= 16 * 1024 * 1024);
    try std.testing.expect(cache.counters.allocated_bytes > 32768);
    try std.testing.expectEqual(@as(usize, 32768), cache.counters.peak_payload_bytes);
    // Cumulative allocated bytes upper-bound live allocation for this closure.
    // Fixed stacks are separately bounded, conservatively charged 128 KiB here.
    try std.testing.expect(tracked.allocated_bytes + 128 * 1024 < 1024 * 1024);
    std.debug.print("paged leaf: logical={d} physical={d} allocator-total={d} fixed-stack-bound=131072 cache={d} reads={d}\n", .{
        logical_bytes, descriptor.file_bytes, tracked.allocated_bytes, cache.counters.peak_payload_bytes, cache.counters.reads });
}

test "pins iterator bounds and streaming prewrite refusal preserve the old run" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{ .max = 2, .max_iterators = 1 };
    var writer = try disk.Writer.create(io, tmp.dir, "original", root(1), .{ .max_value_bytes = 16 }); defer writer.deinit();
    try writer.append(.{ .key = "a", .value = "seven" });
    try writer.append(.{ .key = "b", .value = "nine" });
    const descriptor = try writer.finish();
    try std.testing.expectError(error.ProfileLimit, disk.openRun(a, io, tmp.dir, "original", descriptor, .{ .max_key_bytes = 128 }, &cache, &pins, 1, null));
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
    var view = try disk.openRun(a, io, tmp.dir, "original", descriptor, .{}, &cache, &pins, 1, null); defer view.deinit();
    var iterator = try view.range(.{ .lower = "b", .upper = "c" });
    try std.testing.expectError(error.PinCapacity, view.clone());
    try std.testing.expectError(error.IteratorCapacity, view.range(.{}));
    var key: [16]u8 = undefined; var value: [16]u8 = undefined;
    const entry = (try iterator.nextInto(&key, &value, null)).?;
    try std.testing.expectEqualStrings("b", entry.key); try std.testing.expectEqualStrings("nine", entry.value);
    try std.testing.expect((try iterator.nextInto(&key, &value, null)) == null);
    iterator.deinit();
    try std.testing.expectEqual(@as(usize, 1), pins.count.load(.acquire));
    var limited = try disk.Writer.create(io, tmp.dir, "unselected", root(2), .{ .max_value_bytes = 16, .max_write_bytes = 8192 }); defer limited.deinit();
    try std.testing.expectError(error.WriteBudget, limited.append(.{ .key = "a", .value = "changed" }));
    try std.testing.expectEqual(@as(u64, 4096), (try limited.file.stat(io)).size);
    try std.testing.expectEqualStrings("seven", (try view.getInto("a", &value, null)).?);
    var missing_range = try view.range(.{ .lower = "c", .upper = "d" }); defer missing_range.deinit();
    try std.testing.expect((try missing_range.nextInto(key[0..0], value[0..0], null)) == null);
}

test "reopen rejects page corruption before minting a root pin" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var writer = try disk.Writer.create(io, tmp.dir, "corrupt", root(1), .{ .max_value_bytes = 16 }); defer writer.deinit();
    try writer.append(.{ .key = "a", .value = "seven" });
    const descriptor = try writer.finish();
    try writer.file.writePositionalAll(io, "X", 4096 + 16);
    var failed_open: disk.OpenWork = .{};
    try std.testing.expectError(error.CorruptPage, disk.openRun(a, io, tmp.dir, "corrupt", descriptor, .{}, &cache, &pins, 1, &failed_open));
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
    try std.testing.expectEqual(@as(u64, 8192), failed_open.reserved_read_bytes);
}

test "closing root admission blocks opens and clones while existing readers drain" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    const descriptor = block: {
        var writer = try disk.Writer.create(io, tmp.dir, "retired", root(1), .{ .max_value_bytes = 16 }); defer writer.deinit();
        try writer.append(.{ .key = "a", .value = "seven" });
        break :block try writer.finish();
    };
    var view = try disk.openRun(a, io, tmp.dir, "retired", descriptor, .{}, &cache, &pins, 1, null);
    var before_close = try view.clone();
    var work: disk.Counters = .{};
    var started = try view.rangeObserved(.{ .lower = "a", .upper = "b" }, &work);
    try std.testing.expectEqual(@as(u64, 2), work.seeks);
    try std.testing.expect(work.navigation_steps > 0);
    try pins.closeRootAdmission(io, descriptor.root);
    try std.testing.expect(try pins.isPinned(io, descriptor.root));
    try std.testing.expectError(error.RootBusy, pins.releaseRetiredSlot(io, descriptor.root));
    try std.testing.expectError(error.RootRetired, view.clone());
    var refused_range: disk.Counters = .{};
    try std.testing.expectError(error.RootRetired, view.rangeObserved(.{ .lower = "a", .upper = "b" }, &refused_range));
    try std.testing.expectEqual(@as(u64, 0), refused_range.seeks);
    var refused: disk.OpenWork = .{};
    try std.testing.expectError(error.RootRetired, disk.openRun(a, io, tmp.dir, "retired", descriptor, .{}, &cache, &pins, 1, &refused));
    try std.testing.expectEqual(@as(u64, 0), refused.reserved_read_bytes);
    // Changing logical branch metadata cannot bypass physical-generation closing.
    var alias = descriptor; alias.root.branch_id = 2;
    try std.testing.expectError(error.RootRetired, disk.openRun(a, io, tmp.dir, "retired", alias, .{}, &cache, &pins, 2, null));
    var key: [16]u8 = undefined; var value: [16]u8 = undefined;
    try std.testing.expectEqualStrings("seven", (try before_close.getInto("a", &value, null)).?);
    try std.testing.expectEqualStrings("seven", (try started.nextInto(&key, &value, null)).?.value);
    view.deinit(); before_close.deinit(); started.deinit();
    try std.testing.expect(!(try pins.isPinned(io, descriptor.root)));
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), pins.iterators.load(.acquire));
    try cache.invalidateRoot(io, .{ .store = descriptor.root.store_id, .incarnation = descriptor.root.incarnation,
        .generation = descriptor.root.generation, .digest = descriptor.root.digest, .page = 0 });
    // This temporary fixture represents a confirmed owned unlink.
    // Canonical reachability/publication and crash cuts are not tested here.
    try tmp.dir.deleteFile(io, "retired");
    const directory = try tmp.dir.openFile(io, ".", .{ .allow_directory = true }); defer directory.close(io);
    try directory.sync(io);
    try pins.releaseRetiredSlot(io, descriptor.root);
    try std.testing.expectError(error.UnknownRoot, pins.releaseRetiredSlot(io, descriptor.root));
    try std.testing.expectError(error.FileNotFound, disk.openRun(a, io, tmp.dir, "retired", descriptor, .{}, &cache, &pins, 1, null));
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
}

test "literal record and page arithmetic refuses before allocation or IO" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    const boundary: disk.Manifest = .{ .root = root(1), .records = 1365, .file_bytes = 16777216, .limits = .{} };
    try boundary.validate(); // Exactly fills 16 MiB in 3-page record slots.
    var beyond = boundary; beyond.records = 1366; beyond.file_bytes = 16789504;
    var observed: disk.OpenWork = .{};
    try std.testing.expectError(error.InvalidManifest, disk.openRun(a, io, tmp.dir, "never-opened", beyond, .{}, &cache, &pins, 1, &observed));
    try std.testing.expectEqual(@as(u64, 0), observed.reserved_read_bytes);
    var overflow = boundary; overflow.limits.max_records = 18446744073709551615;
    overflow.records = 18446744073709551615;
    try std.testing.expectError(error.Overflow, overflow.validate());
    overflow.records = 6148914691236517205; // Three slots multiply to u64 max; + header overflows.
    try std.testing.expectError(error.Overflow, overflow.validate());
    var unsupported: disk.Limits = .{}; unsupported.max_file_bytes = 9223372036854775808;
    try std.testing.expectError(error.InvalidLimits, disk.Writer.create(io, tmp.dir, "never-created", root(2), unsupported));
    var writer = try disk.Writer.create(io, tmp.dir, "tiny", root(2), .{ .max_value_bytes = 16 }); defer writer.deinit();
    var out: [4096]u8 = undefined; var remaining: u64 = 4096;
    const invalid_page: cache_module.Key = .{ .store = .{1} ** 16, .incarnation = .{2} ** 16, .generation = 2,
        .digest = .{0} ** 32, .page = 4503599627370496 }; // * 4096 overflows u64.
    try std.testing.expectError(error.InvalidOffset, cache.copyInto(io, writer.file, invalid_page, &out, &remaining));
    var signed_domain = invalid_page; signed_domain.page = 2251799813685248; // Offset2^63.
    try std.testing.expectError(error.InvalidOffset, cache.copyInto(io, writer.file, signed_domain, &out, &remaining));
    try std.testing.expectEqual(@as(u64, 4096), remaining);
    try std.testing.expectEqual(@as(u64, 0), cache.counters.attempted_reads);
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
}

fn nativeRequest(id: u8, epoch: u64, command: rural.state_engine.Command) rural.state_engine.Request {
    return .{ .receipt_epoch = epoch, .context = .{ .authorization_epoch = 1, .catalog_version = 1 },
        .request_id = .{id} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command };
}
test "canonical native owner admits eight data effects replays rotates and reopens without a RAM map" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    const options: backend.Options = .{ .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    var owner = try backend.NativeBackend.open(a, io, tmp.dir, "native", options);
    var owner_live = true; defer if (owner_live) owner.close() catch {};
    const mutations = [_]rural.state_engine.Mutation{
        .{ .create = .{ .key = "a", .value = "one" } }, .{ .create = .{ .key = "b", .value = "two" } },
        .{ .create = .{ .key = "c", .value = "three" } }, .{ .create = .{ .key = "d", .value = "four" } },
        .{ .create = .{ .key = "e", .value = "five" } }, .{ .create = .{ .key = "f", .value = "six" } },
        .{ .create = .{ .key = "g", .value = "seven" } }, .{ .create = .{ .key = "h", .value = "eight" } },
    };
    const first = nativeRequest(1, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } });
    const committed = try owner.transact(options.incarnation, first);
    try std.testing.expect(!committed.replay);
    try std.testing.expectEqual(@as(u64, 1), committed.receipt.sequence);
    try std.testing.expectEqual(@as(u64, 8), (try owner.status()).data_records);
    const writes = owner.provider.write_bytes;
    const excess: [9]rural.state_engine.Mutation = @splat(.{ .put = .{ .key = "z", .value = "nine" } });
    try std.testing.expectError(error.MutationLimit, owner.transact(options.incarnation,
        nativeRequest(2, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &excess } })));
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    const replayed = try owner.transact(options.incarnation, first);
    try std.testing.expect(replayed.replay);
    try std.testing.expectEqual(@as(u64, 1), replayed.receipt.sequence);
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    var pinned = try owner.readView(1); var pin_live = true; defer if (pin_live) pinned.deinit();
    const rotate = nativeRequest(3, 1, .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } });
    try std.testing.expectError(error.PinsBusy, owner.transact(options.incarnation, rotate));
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    try owner.compact(first.context);
    var physical: [256]u8 = undefined; var value: [8192]u8 = undefined;
    const key = try receipts_disk.logicalKey(1, "a", &physical);
    try std.testing.expectEqualStrings("one", (try pinned.getInto(key, &value, null)).?);
    pinned.deinit(); pin_live = false;
    try owner.reclaim();
    _ = try owner.transact(options.incarnation, rotate);
    const lost_ack = try owner.transact(options.incarnation, rotate);
    try std.testing.expect(lost_ack.replay); // BEFORE expected-active CAS.
    _ = try owner.transact(options.incarnation, nativeRequest(4, 2,
        .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } }));
    const reads_before_expired = owner.provider.read_bytes;
    try std.testing.expectError(error.ReceiptExpired, owner.transact(options.incarnation, first));
    try std.testing.expectEqual(reads_before_expired, owner.provider.read_bytes);
    var closing_pin = try owner.readView(1);
    var closing_pin_live = true; defer if (closing_pin_live) closing_pin.deinit();
    try std.testing.expectError(error.CloseBusy, owner.close());
    try std.testing.expectError(error.Closing, owner.readView(1));
    try std.testing.expectEqualStrings("one", (try closing_pin.getInto(key, &value, null)).?);
    closing_pin.deinit(); closing_pin_live = false; try owner.close(); owner_live = false;
    var existing = options; existing.mode = .existing;
    owner = try backend.NativeBackend.open(a, io, tmp.dir, "native", existing); owner_live = true;
    const status = try owner.status();
    try std.testing.expectEqual(@as(u64, 3), status.root.sequence);
    try std.testing.expectEqual(@as(u64, 1), status.root.head);
    try std.testing.expectEqual(@as(u64, 3), status.root.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 2), status.root.receipt_floor);
    try std.testing.expectEqual(@as(u64, 3), status.root.receipt_sequence_floor);
    try std.testing.expectEqual(@as(u64, 1), status.receipts);
    var reopened = try owner.readView(1); defer reopened.deinit();
    try std.testing.expectEqualStrings("one", (try reopened.getInto(key, &value, null)).?);
    const second = try receipts_disk.logicalKey(1, "h", &physical);
    try std.testing.expectEqualStrings("eight", (try reopened.getInto(second, &value, null)).?);
}

test "canonical native reopen rejects checksum valid false counts and unknown physical tags" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    for (0..2) |case| {
        const directory_name = if (case == 0) "false-count" else "unknown-tag";
        try tmp.dir.createDir(io, directory_name, .fromMode(0o700));
        const directory = try tmp.dir.openDir(io, directory_name, .{}); defer directory.close(io);
        var identity = root(1);
        identity.head = if (case == 0) 0 else 1; identity.sequence = identity.head;
        identity.receipt_sequence_floor = identity.sequence + 1;
        var metadata = backend.Metadata.initial();
        if (case == 1) { metadata.data_records = 1; metadata.branches[0].records = 1; metadata.branches[0].head = 1; }
        const encoded = try backend.encodeMetadata(metadata);
        var writer = try disk.Writer.create(io, directory, "stage-literal", identity, .{}); defer writer.deinit();
        const logical: [10]u8 = .{ 1, 0, 0, 0, 0, 0, 0, 0, 1, 'a' };
        if (case == 0) try writer.append(.{ .key = &logical, .value = "one" });
        try writer.append(.{ .key = &backend.metadata_key, .value = &encoded });
        if (case == 1) try writer.append(.{ .key = &.{6}, .value = "one" });
        const descriptor = try writer.finish();
        const digest = std.fmt.bytesToHex(descriptor.root.digest, .lower);
        var name_buffer: [96]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buffer, "run-1-{s}", .{digest});
        try std.Io.Dir.renamePreserve(directory, "stage-literal", directory, name, io);
        const current = try directory.createFile(io, "CURRENT", .{ .read = true, .exclusive = true }); defer current.close(io);
        const bytes = try codec.encode(descriptor); try current.writePositionalAll(io, &bytes, 0); try current.sync(io);
        const options: backend.Options = .{ .mode = .existing, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
            .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
        if (case == 0) try std.testing.expectError(error.InvalidMetadata, backend.NativeBackend.open(a, io, tmp.dir, directory_name, options))
        else try std.testing.expectError(error.InvalidNamespace, backend.NativeBackend.open(a, io, tmp.dir, directory_name, options));
        try std.testing.expectEqual(@as(u64, 256), (try current.stat(io)).size);
        var conserved: [256]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 256), try current.readPositionalAll(io, &conserved, 0));
        try std.testing.expectEqualSlices(u8, &bytes, &conserved);
    }
}

test "native metadata binds creation ordering without requiring parent IDs to sort before child IDs" {
    const backend = rural.native_backend;
    var identity = root(1); identity.head = 0; identity.sequence = 2; identity.receipt_sequence_floor = 3;
    var metadata = backend.Metadata.initial(); metadata.branch_count = 3;
    metadata.branches[1] = .{ .id = 2, .parent = 3, .created = 2, .head = 2 };
    metadata.branches[2] = .{ .id = 3, .parent = 1, .created = 1, .head = 1 };
    const valid = try backend.encodeMetadata(metadata);
    _ = try backend.decodeMetadata(&valid, identity, 64);
    // Cycle has a valid checksum but cannot have strictly earlier parents.
    metadata.branches[2].parent = 2;
    const cycle = try backend.encodeMetadata(metadata);
    try std.testing.expectError(error.InvalidMetadata, backend.decodeMetadata(&cycle, identity, 64));
    metadata = backend.Metadata.initial(); metadata.data_records = 1; metadata.branches[0].records = 1;
    const head_zero = try backend.encodeMetadata(metadata);
    try std.testing.expectError(error.InvalidMetadata, backend.decodeMetadata(&head_zero, identity, 64));
}

fn failOnC(_: *const anyopaque, entry: disk.Entry) anyerror!bool {
    if (std.mem.eql(u8, entry.key, "c")) return error.FilterFault;
    return true;
}
test "failed streaming predicate cannot seal or adopt a partially rewritten root" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var source_writer = try disk.Writer.create(io, tmp.dir, "filter-before", root(1), .{ .max_value_bytes = 16 }); defer source_writer.deinit();
    try source_writer.append(.{ .key = "a", .value = "one" });
    try source_writer.append(.{ .key = "c", .value = "three" });
    const descriptor = try source_writer.finish();
    var source = try disk.openRun(a, io, tmp.dir, "filter-before", descriptor, .{}, &cache, &pins, 1, null); defer source.deinit();
    var output = try disk.Writer.create(io, tmp.dir, "filter-failed", root(2), .{ .max_value_bytes = 16 }); defer output.deinit();
    var key: [32]u8 = undefined; var value: [16]u8 = undefined; const context: u8 = 0;
    try std.testing.expectError(error.FilterFault, disk.rewriteFiltered(&output, &source, &.{}, &key, &value,
        .{ .context = &context, .retain = failOnC }));
    try std.testing.expectEqual(@as(u64, 8192), (try output.file.stat(io)).size);
    try std.testing.expectError(error.WriterFailed, output.finish());
    const reserved = try pins.reserve(io); defer _ = reserved.cancel(io);
    try std.testing.expectError(error.WriterFailed, output.adoptFinished(a, &cache, &pins, reserved, 2));
    try std.testing.expectEqualStrings("one", (try source.getInto("a", &value, null)).?);
    try std.testing.expectEqualStrings("three", (try source.getInto("c", &value, null)).?);
}

fn nativeNamedRequest(id: [16]u8, epoch: u64, command: rural.state_engine.Command) rural.state_engine.Request {
    var request = nativeRequest(1, epoch, command); request.request_id = id; return request;
}
test "native canonical fork profile and independent branch copies survive receipt retirement and reopen" {
    const backend = rural.native_backend; const engine = rural.state_engine;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "profile", .fromMode(0o700));
    const options: backend.Options = .{ .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    var owner = try backend.NativeBackend.open(a, io, tmp.dir, "profile", options);
    var owner_live = true; defer if (owner_live) owner.close() catch {};
    const fork = nativeNamedRequest(engine.profile_fork_id, 1, engine.profile_fork_command);
    _ = try owner.transact(options.incarnation, fork);
    const writes = owner.provider.write_bytes;
    try std.testing.expectError(error.InitializationIncomplete, owner.transact(options.incarnation,
        nativeRequest(40, 1, .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } })));
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    const initialize = nativeNamedRequest(engine.profile_init_id, 1, .{ .complete_profile = options.incarnation });
    const initialized = try owner.transact(options.incarnation, initialize);
    try std.testing.expectEqual(@as(u64, 2), initialized.receipt.sequence);
    try owner.validateProfileAnchor();
    try std.testing.expect((try owner.transact(options.incarnation, initialize)).replay);
    var control = try owner.readView(2); var control_live = true; defer if (control_live) control.deinit();
    try std.testing.expectEqual(@as(u64, 2), control.identity().branch_id);
    try std.testing.expectEqual(@as(u64, 2), control.identity().head);
    var cloned = try control.clone(); var cloned_live = true; defer if (cloned_live) cloned.deinit();
    control.deinit(); control_live = false;
    try std.testing.expectEqual(@as(u64, 2), cloned.identity().branch_id);
    var key: [256]u8 = undefined; var value: [8192]u8 = undefined;
    const marker = try receipts_disk.logicalKey(2, engine.profile_marker_key, &key);
    try std.testing.expectEqualStrings("rural.service-profile/7", (try cloned.getInto(marker, &value, null)).?);
    cloned.deinit(); cloned_live = false;
    const write_main = nativeRequest(41, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = "alpha", .value = "one" } }, .{ .create = .{ .key = "bravo", .value = "two" } },
    } } });
    _ = try owner.transact(options.incarnation, write_main);
    var historical = try owner.readView(1); var historical_live = true; defer if (historical_live) historical.deinit();
    _ = try owner.transact(options.incarnation, nativeRequest(42, 1,
        .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 3 } }));
    _ = try owner.transact(options.incarnation, nativeRequest(43, 1,
        .{ .batch = .{ .branch_id = 3, .expected_head = 4, .mutations = &.{ .{ .put = .{ .key = "alpha", .value = "three" } } } } }));
    var copied = try owner.readView(3); var copied_live = true; defer if (copied_live) copied.deinit();
    const alpha_copy = try receipts_disk.logicalKey(3, "alpha", &key);
    try std.testing.expectEqualStrings("three", (try copied.getInto(alpha_copy, &value, null)).?);
    const bravo_copy = try receipts_disk.logicalKey(3, "bravo", &key);
    try std.testing.expectEqualStrings("two", (try copied.getInto(bravo_copy, &value, null)).?);
    const alpha_main = try receipts_disk.logicalKey(1, "alpha", &key);
    try std.testing.expectEqualStrings("one", (try historical.getInto(alpha_main, &value, null)).?);
    try std.testing.expectEqual(@as(u64, 3), (try owner.status()).root.head);
    try std.testing.expectEqual(@as(u64, 5), (try owner.status()).data_records);
    copied.deinit(); copied_live = false; historical.deinit(); historical_live = false;
    _ = try owner.transact(options.incarnation, nativeRequest(44, 1,
        .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } }));
    _ = try owner.transact(options.incarnation, nativeRequest(45, 2,
        .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } }));
    try owner.validateProfileAnchor();
    try std.testing.expectError(error.ReceiptExpired, owner.transact(options.incarnation, initialize));
    try owner.close(); owner_live = false;
    var existing = options; existing.mode = .existing;
    owner = try backend.NativeBackend.open(a, io, tmp.dir, "profile", existing); owner_live = true;
    try owner.validateProfileAnchor();
    const status = try owner.status();
    try std.testing.expectEqual(@as(u64, 7), status.root.sequence);
    try std.testing.expectEqual(@as(u64, 7), status.root.receipt_sequence_floor);
    try std.testing.expectEqual(@as(u64, 1), status.receipts);
    var reopened = try owner.readView(3); defer reopened.deinit();
    try std.testing.expectEqual(@as(u64, 5), reopened.identity().head);
    const reopened_key = try receipts_disk.logicalKey(3, "alpha", &key);
    try std.testing.expectEqualStrings("three", (try reopened.getInto(reopened_key, &value, null)).?);
    var captured = try owner.captureRead(3); defer captured.view.deinit();
    try std.testing.expectEqual(@as(u64, 1), captured.context.authorization_epoch);
    try std.testing.expectEqual(@as(u64, 7), captured.view.identity().sequence);
    try std.testing.expectEqual(@as(u64, 5), captured.view.identity().head);
    const metadata = try owner.metadataSnapshot(captured.context);
    try std.testing.expectEqual(@as(usize, 3), metadata.branch_count);
    const reads = owner.provider.read_bytes;
    try std.testing.expectError(error.ReceiptExpired, owner.lookupReceipt(options.incarnation, 1, engine.profile_init_id, captured.context, false));
    try std.testing.expectError(error.FutureEpoch, owner.lookupReceipt(options.incarnation, 4, .{99} ** 16, captured.context, false));
    try std.testing.expectEqual(reads, owner.provider.read_bytes);
    try std.testing.expectError(error.AuthorizationEpochMismatch, owner.metadataSnapshot(.{ .authorization_epoch = 2, .catalog_version = 1 }));
    try std.testing.expectError(error.SealedEpoch, owner.lookupReceipt(options.incarnation, 2, .{99} ** 16, captured.context, false));
    const retained_control = (try owner.lookupReceipt(options.incarnation, 2, .{45} ** 16, captured.context, false)).?;
    try std.testing.expectEqual(@as(u64, 7), retained_control.sequence);
    try std.testing.expect((try owner.lookupReceipt(options.incarnation, 3, .{99} ** 16, captured.context, false)) == null);
}

fn directoryEntries(dir: std.Io.Dir) !usize {
    var iterator = dir.iterate(); var count: usize = 0;
    while (try iterator.next(io)) |_| count += 1;
    return count;
}
test "canonical cursor admission refuses before private writes and releases partial fork leases" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "cursor-cap", .fromMode(0o700));
    const options: backend.Options = .{ .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024 };
    var owner = try backend.NativeBackend.open(a, io, tmp.dir, "cursor-cap", options);
    defer owner.close() catch {};
    var view = try owner.readView(1); var view_live = true; defer if (view_live) view.deinit();
    var cursors: [8]disk.NativeIterator = undefined; var active: usize = 0;
    defer while (active != 0) { active -= 1; cursors[active].deinit(); };
    while (active < cursors.len) : (active += 1) cursors[active] = try view.range(.{});
    const writes = owner.provider.write_bytes;
    const files = try directoryEntries(owner.dir);
    const write = nativeRequest(70, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{ .{ .create = .{ .key = "a", .value = "one" } } } } });
    try std.testing.expectError(error.IteratorCapacity, owner.transact(options.incarnation, write));
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    try std.testing.expectEqual(files, try directoryEntries(owner.dir));
    try std.testing.expectEqual(@as(u64, 0), (try owner.status()).root.sequence);
    active -= 1; cursors[active].deinit();
    const fork = nativeRequest(71, 1, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 0 } });
    try std.testing.expectError(error.IteratorCapacity, owner.transact(options.incarnation, fork));
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    try std.testing.expectEqual(files, try directoryEntries(owner.dir));
    try std.testing.expectEqual(@as(usize, 7), owner.pins.iterators.load(.acquire));
    while (active != 0) { active -= 1; cursors[active].deinit(); }
    view.deinit(); view_live = false;
    _ = try owner.transact(options.incarnation, write);
    try std.testing.expectEqual(@as(u64, 1), (try owner.status()).root.sequence);
    try std.testing.expectEqual(@as(u64, 1), (try owner.status()).data_records);
}

test "reserved sealed clone transfers one pin without allocating or reacquiring capacity" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{ .max = 2 };
    var writer = try disk.Writer.create(io, tmp.dir, "reserved-clone", root(1), .{}); defer writer.deinit();
    try writer.append(.{ .key = "a", .value = "one" }); _ = try writer.finish();
    const first = try pins.reserve(io); defer _ = first.cancel(io);
    var view = try writer.adoptFinished(a, &cache, &pins, first, 99); defer view.deinit();
    const reserved = try pins.reserve(io); defer _ = reserved.cancel(io);
    try std.testing.expectError(error.PinCapacity, view.clone());
    try std.testing.expectError(error.InvalidBranch, view.cloneReserved(reserved, 0, 1));
    try std.testing.expectEqual(@as(usize, 2), pins.count.load(.acquire));
    var clone = try view.cloneReserved(reserved, 3, 1); defer clone.deinit();
    try std.testing.expect(!reserved.cancel(io));
    try std.testing.expectEqual(@as(usize, 2), pins.count.load(.acquire));
    try std.testing.expectEqual(@as(u64, 3), clone.identity().branch_id);
    try std.testing.expectEqual(@as(u64, 99), clone.custodyNonce());
    try std.testing.expectError(error.InvalidReservation, view.cloneReserved(reserved, 3, 1));
    var value: [16]u8 = undefined;
    try std.testing.expectEqualStrings("one", (try clone.getInto("a", &value, null)).?);
}

const NativeObserverOracle = struct {
    mode: enum { accept, prepare_core_failure, prepare_optional_busy, bind_failure } = .accept,
    prepared: usize = 0, published: usize = 0, cancelled: usize = 0,
    expected_branch: u64 = 1, expected_head: ?u64 = null,
    retained: ?disk.NativeReadView = null,
    cancellation_dir: ?std.Io.Dir = null, cancellation_files: ?usize = null,
    cancellation_budget: ?*disk.PinBudget = null, cancellation_pin_drained: ?bool = null,
    fn prepare(raw: *anyopaque, before: *const disk.NativeReadView, request: *const rural.state_engine.Request) anyerror!?rural.native_backend.Candidate {
        const self: *@This() = @ptrCast(@alignCast(raw));
        _ = request; if (before.identity().branch_id != self.expected_branch) return error.BadBefore;
        if (self.expected_head) |head| if (before.identity().head != head) return error.BadBeforeHead;
        self.prepared += 1;
        if (self.mode == .prepare_core_failure) return error.InvalidCanonicalEffects;
        if (self.mode == .prepare_optional_busy) return error.Busy;
        return .{ .context = raw, .nonce = 7 };
    }
    fn bind(raw: *anyopaque, candidate: rural.native_backend.Candidate, after: *?disk.NativeReadView) anyerror!bool {
        const self: *@This() = @ptrCast(@alignCast(raw));
        if (candidate.nonce != 7) return error.BadToken;
        if (self.mode == .bind_failure) return error.InvalidCanonicalEffects;
        self.retained = after.*; after.* = null; return true;
    }
    fn publish(raw: *anyopaque, candidate: rural.native_backend.Candidate) void {
        const self: *@This() = @ptrCast(@alignCast(raw)); _ = candidate; self.published += 1;
    }
    fn cancel(raw: *anyopaque, candidate: rural.native_backend.Candidate) void {
        const self: *@This() = @ptrCast(@alignCast(raw)); _ = candidate; self.cancelled += 1;
        if (self.retained) |*view| {
            const physical_root = view.physicalIdentity();
            view.deinit();
            if (self.cancellation_budget) |budget| self.cancellation_pin_drained = !(budget.isPinned(io, physical_root) catch true);
        }
        self.retained = null;
        if (self.cancellation_dir) |dir| self.cancellation_files = directoryEntries(dir) catch null;
    }
    fn hooks(self: *@This()) rural.native_backend.PublicationObserver {
        return .{ .context = self, .prepare = prepare, .bind = bind, .publish = publish, .cancel = cancel };
    }
};
test "native observer mandatory refusal conserves root while optional custody busy commits without proof" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "observer", .fromMode(0o700));
    const options: backend.Options = .{ .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 128 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    var owner = try backend.NativeBackend.open(a, io, tmp.dir, "observer", options); defer owner.close() catch {};
    var oracle: NativeObserverOracle = .{};
    defer if (oracle.retained) |*view| view.deinit();
    const request = nativeRequest(80, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{ .{ .create = .{ .key = "a", .value = "one" } } } } });
    const original_root = (try owner.status()).root;
    const writes = owner.provider.write_bytes;
    oracle.mode = .prepare_core_failure;
    try std.testing.expectError(error.InvalidCanonicalEffects, owner.transactObserved(options.incarnation, request, (try owner.status()).root, oracle.hooks()));
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    try std.testing.expectEqual(@as(u64, 0), (try owner.status()).root.sequence);
    oracle.mode = .bind_failure;
    try std.testing.expectError(error.InvalidCanonicalEffects, owner.transactObserved(options.incarnation, request, (try owner.status()).root, oracle.hooks()));
    try std.testing.expectEqual(@as(u64, 0), (try owner.status()).root.sequence);
    try std.testing.expectEqual(@as(usize, 1), oracle.cancelled);
    try std.testing.expectEqual(@as(usize, 1), owner.pins.count.load(.acquire));
    oracle.mode = .accept;
    _ = try owner.transactObserved(options.incarnation, request, (try owner.status()).root, oracle.hooks());
    try std.testing.expectEqual(@as(usize, 1), oracle.published);
    try std.testing.expectEqual(@as(u64, 1), oracle.retained.?.identity().head);
    var value: [16]u8 = undefined; var key: [256]u8 = undefined;
    const physical = try receipts_disk.logicalKey(1, "a", &key);
    try std.testing.expectEqualStrings("one", (try oracle.retained.?.getInto(physical, &value, null)).?);
    oracle.retained.?.deinit(); oracle.retained = null;
    const stale = original_root;
    oracle.mode = .prepare_optional_busy;
    const unchanged_writes = owner.provider.write_bytes;
    try std.testing.expectError(error.StaleLoweringRoot, owner.transactObserved(options.incarnation,
        nativeRequest(82, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 1,
            .mutations = &.{ .{ .put = .{ .key = "a", .value = "bad" } } } } }), stale, oracle.hooks()));
    try std.testing.expectEqual(unchanged_writes, owner.provider.write_bytes);
    _ = try owner.transactObserved(options.incarnation, nativeRequest(81, 1, .{ .batch = .{ .branch_id = 1,
        .expected_head = 1, .mutations = &.{ .{ .put = .{ .key = "a", .value = "two" } } } } }), (try owner.status()).root, oracle.hooks());
    try std.testing.expectEqual(@as(u64, 2), (try owner.status()).root.sequence);
    try std.testing.expectEqual(@as(usize, 1), oracle.published);
    try std.testing.expectEqual(@as(usize, 1), owner.pins.count.load(.acquire));
    _ = try owner.transact(options.incarnation, nativeRequest(83, 1, .{ .fork = .{
        .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 2 } }));
    var captured = try owner.captureRead(3); defer captured.view.deinit();
    try std.testing.expectEqual(@as(u64, 1), captured.branch.records);
    try std.testing.expectEqual(@as(u64, 1), captured.selected_root.branch_id);
    oracle.mode = .accept; oracle.expected_branch = 3; oracle.expected_head = 3;
    _ = try owner.transactObserved(options.incarnation, nativeRequest(84, 1, .{ .batch = .{ .branch_id = 3,
        .expected_head = 3, .mutations = &.{ .{ .put = .{ .key = "a", .value = "child" } } } } }), captured.selected_root, oracle.hooks());
    try std.testing.expectEqual(@as(u64, 3), oracle.retained.?.identity().branch_id);
    try std.testing.expectEqual(@as(u64, 4), oracle.retained.?.identity().head);
    try std.testing.expectEqual(@as(usize, 2), oracle.published);
}

const PublicationFaultOracle = struct {
    point: rural.native_backend.PublicationPoint, armed: bool = false,
    fn inject(raw: *anyopaque, point: rural.native_backend.PublicationPoint) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        if (self.armed and self.point == point) return error.InjectedPublicationFault;
    }
};
test "synthetic CURRENT faults cancel custody preserve old pins and validate selected reopen" {
    const backend = rural.native_backend;
    for ([_]backend.PublicationPoint{ .before_replace, .after_replace_before_directory_sync }) |point| {
        var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
        try tmp.dir.createDir(io, "fault", .fromMode(0o700));
        var fault: PublicationFaultOracle = .{ .point = point };
        // Reopen reserves two configured 64 MiB read ceilings plus CURRENT and
        // point/navigation overhead; 256 MiB admits that conservative equation.
        // Actual provider bytes remain the tiny literal fixture workload.
        var options: backend.Options = .{ .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
            .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024,
            .publication_fault = .{ .context = &fault, .inject = PublicationFaultOracle.inject } };
        var owner = try backend.NativeBackend.open(a, io, tmp.dir, "fault", options);
        var live = true; defer if (live) owner.close() catch {};
        var historical = try owner.readView(1); var historical_live = true;
        defer if (historical_live) historical.deinit();
        var oracle: NativeObserverOracle = .{ .cancellation_dir = owner.dir, .cancellation_budget = &owner.pins }; defer if (oracle.retained) |*view| view.deinit();
        const original_files = try directoryEntries(owner.dir);
        fault.armed = true;
        const request = nativeRequest(90, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
            .mutations = &.{ .{ .create = .{ .key = "a", .value = "one" } } } } });
        if (point == .before_replace) {
            try std.testing.expectError(error.InjectedPublicationFault, owner.transactObserved(options.incarnation, request, historical.physicalIdentity(), oracle.hooks()));
            try std.testing.expectEqual(@as(u64, 0), (try owner.status()).root.sequence);
        } else {
            try std.testing.expectError(error.PublicationUnknown, owner.transactObserved(options.incarnation, request, historical.physicalIdentity(), oracle.hooks()));
            try std.testing.expectError(error.RecoveryRequired, owner.status());
            try std.testing.expectError(error.RecoveryRequired, owner.reclaim());
        }
        try std.testing.expectEqual(@as(usize, 1), oracle.cancelled);
        // Candidate cancellation observes the still-owned new generation:
        // transferred file pins drain before definite unselected unlink.
        try std.testing.expect(oracle.cancellation_pin_drained.?);
        try std.testing.expect(oracle.cancellation_files.? > original_files);
        try std.testing.expectEqual(@as(usize, 0), oracle.published);
        try std.testing.expect(oracle.retained == null);
        var key: [256]u8 = undefined; var value: [16]u8 = undefined;
        const physical = try receipts_disk.logicalKey(1, "a", &key);
        try std.testing.expectEqual(@as(?[]const u8, null), try historical.getInto(physical, &value, null));
        historical.deinit(); historical_live = false;
        try owner.close(); live = false;
        fault.armed = false; options.mode = .existing;
        owner = try backend.NativeBackend.open(a, io, tmp.dir, "fault", options); live = true;
        var selected = try owner.readView(1); defer selected.deinit();
        if (point == .before_replace) {
            try std.testing.expectEqual(@as(u64, 0), (try owner.status()).root.sequence);
            try std.testing.expectEqual(@as(?[]const u8, null), try selected.getInto(physical, &value, null));
        } else {
            // Injection occurs after an actual rename; this validates that
            // selected recovery, not a crash-persistence/old-or-new guarantee.
            try std.testing.expectEqual(@as(u64, 1), (try owner.status()).root.sequence);
            try std.testing.expectEqualStrings("one", (try selected.getInto(physical, &value, null)).?);
            try std.testing.expect((try owner.transact(options.incarnation, request)).replay);
        }
    }
}

test "PG3 physical facts preserve immutable semantics and refuse PG1 or CURRENT mismatch" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var original = root(7);
    original.branch_id = 3; original.head = 9; original.sequence = 11;
    original.receipt_epoch = 4; original.receipt_floor = 2; original.receipt_sequence_floor = 6;
    var writer = try disk.Writer.create(io, tmp.dir, "pg2", original, .{}); defer writer.deinit();
    try writer.append(.{ .key = "a", .value = "one" });
    const descriptor = try writer.finish();
    var header: [4096]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4096), try writer.file.readPositionalAll(io, &header, 0));
    const physical = try disk.decodePhysicalHeader(&header, descriptor.root.digest, .{});
    try std.testing.expectEqualDeep(descriptor, physical);
    var old = header; @memcpy(old[0..8], "RURALPG1"); std.mem.writeInt(u32, old[8..12], 1, .little); cache_module.seal(&old);
    try std.testing.expectError(error.InvalidRun, disk.decodePhysicalHeader(&old, descriptor.root.digest, .{}));
    var pg2 = header; @memcpy(pg2[0..8], "RURALPG2"); std.mem.writeInt(u32, pg2[8..12], 2, .little); cache_module.seal(&pg2);
    try std.testing.expectError(error.InvalidRun, disk.decodePhysicalHeader(&pg2, descriptor.root.digest, .{}));
    var cache = try cache_module.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var mismatch = descriptor; mismatch.root.head = 8;
    try std.testing.expectError(error.InvalidRun, disk.openRun(a, io, tmp.dir, "pg2", mismatch, .{}, &cache, &pins, 1, null));
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
}

fn nativeRunCount(dir: std.Io.Dir) !usize {
    var entries = dir.iterate(); var count: usize = 0;
    while (try entries.next(io)) |entry| if (std.mem.startsWith(u8, entry.name, "run-")) { count += 1; };
    return count;
}
const RecoverySyncFault = struct {
    var armed: bool = false;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try io.vtable.fileSync(userdata, file);
        if (armed) return error.InputOutput;
    }
};
test "reopened PG3 orphan intrinsic audit reclaims only after complete classification" {
    const backend = rural.native_backend;
    var vtable = io.vtable.*; vtable.fileSync = RecoverySyncFault.sync;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    defer RecoverySyncFault.armed = false;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "recovered", .fromMode(0o700));
    // Scheduled admission, not actual provider I/O: prior 512.5354 MiB +
    // <=5 audits*4 receipts*10 points*32768B (6.25MiB) +
    // <=5 audits*4 history rows*12288B (0.234375MiB) +
    // <=7 added rewrite slots*12288B (0.08203125MiB) +
    // bounded nonhistory navigation < 0.1 MiB = < 519.25 MiB; ceiling 520 MiB.
    var options: backend.Options = .{ .mode = .create, .store_id = .{31} ** 16, .incarnation = .{32} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 520 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    var owner = try backend.NativeBackend.open(a, fault_io, tmp.dir, "recovered", options);
    var live = true; defer if (live) owner.close() catch {};
    const store = try tmp.dir.openDir(io, "recovered", .{ .iterate = true }); defer store.close(io);
    for (0..4) |turn| {
        const status = try owner.status();
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = status.root.head,
            .mutations = &.{.{ .put = .{ .key = "a", .value = "one" } }} } };
        _ = try owner.transact(options.incarnation, .{ .receipt_epoch = 1, .context = status.context,
            .request_id = .{@as(u8, @intCast(80 + turn))} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
        try owner.close(); live = false;
        options.mode = .existing; owner = try backend.NativeBackend.open(a, fault_io, tmp.dir, "recovered", options); live = true;
        try std.testing.expectEqual(@as(usize, 2), try nativeRunCount(store));
        if (turn == 0) {
            const current = try store.openFile(io, "CURRENT", .{ .mode = .read_write }); defer current.close(io);
            var original: [codec.encoded_size]u8 = undefined;
            try std.testing.expectEqual(original.len, try current.readPositionalAll(io, &original, 0));
            var altered = try codec.decode(&original); altered.limits.max_records -= 1;
            const bytes = try codec.encode(altered); try current.writePositionalAll(io, &bytes, 0);
            try std.testing.expectError(error.InvalidCurrent, owner.reclaimRecovered());
            try std.testing.expectEqual(@as(usize, 2), try nativeRunCount(store));
            try current.writePositionalAll(io, &original, 0); try current.sync(io);
        }
        const unknown = try store.createFile(io, "stage-unknown", .{ .exclusive = true }); unknown.close(io);
        try std.testing.expectError(error.UnrecognizedNativeEntry, owner.reclaimRecovered());
        try std.testing.expectEqual(@as(usize, 2), try nativeRunCount(store));
        try store.deleteFile(io, "stage-unknown"); // exact fixture-owned refusal marker
        if (turn == 1) {
            RecoverySyncFault.armed = true;
            try std.testing.expectError(error.InputOutput, owner.reclaimRecovered());
            try std.testing.expectEqual(@as(usize, 2), try nativeRunCount(store));
            RecoverySyncFault.armed = false;
        }
        if (turn == 2) {
            var foreign = root(99); foreign.store_id = .{99} ** 16; foreign.head = 0; foreign.sequence = 0;
            var writer = try disk.Writer.create(fault_io, store, "foreign-fixture", foreign, options.limits);
            var writer_live = true; defer if (writer_live) writer.deinit();
            const metadata = try backend.encodeMetadata(backend.Metadata.initial());
            try writer.append(.{ .key = &.{4}, .value = &metadata });
            const descriptor = try writer.finish();
            var name_buffer: [96]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buffer, "run-{d}-{s}", .{descriptor.root.generation, std.fmt.bytesToHex(descriptor.root.digest, .lower)});
            try std.Io.Dir.renamePreserve(store, "foreign-fixture", store, name, io);
            try std.testing.expectError(error.ForeignStore, owner.reclaimRecovered());
            try std.testing.expectEqual(@as(usize, 3), try nativeRunCount(store));
            writer.deinit(); writer_live = false; try store.deleteFile(io, name);
        }
        if (turn == 3) {
            const current_root = (try owner.status()).root;
            var selected_buffer: [96]u8 = undefined;
            const selected_name = try std.fmt.bufPrint(&selected_buffer, "run-{d}-{s}", .{current_root.generation, std.fmt.bytesToHex(current_root.digest, .lower)});
            var entries = store.iterate();
            while (try entries.next(io)) |entry| {
                if (!std.mem.startsWith(u8, entry.name, "run-") or std.mem.eql(u8, entry.name, selected_name)) continue;
                const file = try store.openFile(io, entry.name, .{ .mode = .read_write }); defer file.close(io);
                var original: [4096]u8 = undefined;
                try std.testing.expectEqual(original.len, try file.readPositionalAll(io, &original, 0));
                var corrupt = original; corrupt[200] = 1; cache_module.seal(&corrupt);
                try file.writePositionalAll(io, &corrupt, 0);
                try std.testing.expectError(error.InvalidRun, owner.reclaimRecovered());
                try std.testing.expectEqual(@as(usize, 2), try nativeRunCount(store));
                try file.writePositionalAll(io, &original, 0); try file.sync(io); break;
            }
        }
        var pin = try owner.readView(1); defer pin.deinit();
        try owner.reclaimRecovered();
        try std.testing.expectEqual(@as(usize, 1), try nativeRunCount(store));
        var key: [256]u8 = undefined; var value: [16]u8 = undefined;
        const physical = try receipts_disk.logicalKey(1, "a", &key);
        try std.testing.expectEqualStrings("one", (try pin.getInto(physical, &value, null)).?);
        try std.testing.expectEqual(@as(u64, turn + 1), (try owner.status()).root.sequence);
    }
}

test "restart audit cannot reclaim a generation with an existing historical pin" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "pinned-recovery", .fromMode(0o700));
    const options: backend.Options = .{ .mode = .create, .store_id = .{41} ** 16, .incarnation = .{42} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 512 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    const owner = try backend.NativeBackend.open(a, io, tmp.dir, "pinned-recovery", options);
    defer owner.close() catch {};
    var old = try owner.readView(1); var old_live = true; defer if (old_live) old.deinit();
    const status = try owner.status();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "a", .value = "one" } }} } };
    _ = try owner.transact(options.incarnation, .{ .receipt_epoch = 1, .context = status.context,
        .request_id = .{91} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const directory = try tmp.dir.openDir(io, "pinned-recovery", .{ .iterate = true }); defer directory.close(io);
    try owner.reclaimRecovered();
    try std.testing.expectEqual(@as(usize, 2), try nativeRunCount(directory));
    try std.testing.expectError(error.RootRetired, old.clone());
    var key: [256]u8 = undefined; var value: [16]u8 = undefined;
    const physical = try receipts_disk.logicalKey(1, "a", &key);
    try std.testing.expectEqual(@as(?[]const u8, null), try old.getInto(physical, &value, null));
    old.deinit(); old_live = false;
    try owner.reclaimRecovered();
    try std.testing.expectEqual(@as(usize, 1), try nativeRunCount(directory));
}

test "native intrinsic suffix binds nonmain terminal head and preserves prefloor facts" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    for ([_]u64{1, 2, 4}) |floor_sequence| {
        var directory_buffer: [32]u8 = undefined;
        const directory_name = try std.fmt.bufPrint(&directory_buffer, "timeline-{d}", .{floor_sequence});
        try tmp.dir.createDir(io, directory_name, .fromMode(0o700));
        const directory = try tmp.dir.openDir(io, directory_name, .{}); defer directory.close(io);
        var identity = root(1); identity.head = 1; identity.sequence = 3; identity.receipt_sequence_floor = floor_sequence;
        var metadata = backend.Metadata.initial(); metadata.branch_count = 2;
        metadata.branches[0].head = 1;
        metadata.branches[1] = .{ .id = 3, .parent = 1, .base_head = 1, .created = 2,
            .head = if (floor_sequence == 4) 2 else 3 };
        metadata.receipt_count = 4 - floor_sequence;
        const encoded = try backend.encodeMetadata(metadata);
        // Literal framing oracle, not evidence of a journal rotation schedule.
        var rows = [_]receipts_disk.Receipt{
            .{ .receipt_epoch = 1, .sequence = 1, .branch_id = 1, .head = 1, .kind = .batch,
                .request_id = .{1} ** 16, .request_hash = .{9} ** 32, .logical_request_hash = null },
            .{ .receipt_epoch = 1, .sequence = 2, .branch_id = 3, .head = 2, .kind = .fork,
                .request_id = .{2} ** 16, .request_hash = .{8} ** 32, .logical_request_hash = null },
            .{ .receipt_epoch = 1, .sequence = 3, .branch_id = 0, .head = 0, .kind = .rotate_receipts,
                .request_id = .{3} ** 16, .request_hash = .{7} ** 32, .logical_request_hash = null },
        };
        const commands = [_]rural.state_engine.Command{
            .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{} } },
            .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } },
            .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } },
        };
        for (&rows, commands) |*row, command| row.request_hash = rural.state_engine.Engine.hashCommand(command);
        var writer = try disk.Writer.create(io, directory, "timeline-stage", identity, .{}); defer writer.deinit();
        for (rows) |row| if (row.sequence >= floor_sequence) {
            const key = receipts_disk.sequenceKey(row.sequence); const value = try receipts_disk.encode(row);
            try writer.append(.{ .key = &key, .value = &value });
        };
        for (rows) |row| if (row.sequence >= floor_sequence) {
            const key = receipts_disk.identityKey(row.receipt_epoch, row.request_id); const value = try receipts_disk.encode(row);
            try writer.append(.{ .key = &key, .value = &value });
        };
        try writer.append(.{ .key = &backend.metadata_key, .value = &encoded });
        for (rows, commands) |row, command| if (row.sequence >= floor_sequence) {
            var framed = try history_disk.encode(a, .{ .receipt_epoch = row.receipt_epoch, .context = metadata.context,
                .request_id = row.request_id, .request_hash = row.request_hash, .command = command }, row.sequence);
            defer framed.deinit();
            for (0..framed.count) |ordinal| {
                const history_key = history_disk.key(row.sequence, @intCast(ordinal));
                try writer.append(.{ .key = &history_key, .value = framed.chunk(ordinal) });
            }
        };
        const descriptor = try writer.finish();
        var name_buffer: [96]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buffer, "run-1-{s}", .{std.fmt.bytesToHex(descriptor.root.digest, .lower)});
        try std.Io.Dir.renamePreserve(directory, "timeline-stage", directory, name, io);
        const current = try directory.createFile(io, "CURRENT", .{ .read = true, .exclusive = true }); defer current.close(io);
        const bytes = try codec.encode(descriptor); try current.writePositionalAll(io, &bytes, 0); try current.sync(io);
        const options: backend.Options = .{ .mode = .existing, .store_id = identity.store_id, .incarnation = identity.incarnation,
            .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
        if (floor_sequence != 4) {
            if (backend.NativeBackend.open(a, io, tmp.dir, directory_name, options)) |unexpected| {
                try unexpected.close();
                return error.ExpectedInvalidCheckpoint;
            } else |err| try std.testing.expectEqual(@as(anyerror, error.InvalidCheckpoint), err);
            var conserved: [256]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 256), try current.readPositionalAll(io, &conserved, 0));
            try std.testing.expectEqualSlices(u8, &bytes, &conserved);
        } else {
            const owner = try backend.NativeBackend.open(a, io, tmp.dir, directory_name, options); defer owner.close() catch {};
            const facts = try owner.metadataSnapshot(metadata.context);
            try std.testing.expectEqual(@as(u64, 1), facts.branches[0].head);
            try std.testing.expectEqual(@as(u64, 2), facts.branches[1].head);
        }
    }
}

test "saved typed custody gates new work but never resurrects or suppresses receipt replay" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "typed-retry", .fromMode(0o700));
    const options: backend.Options = .{ .mode = .create, .store_id = .{51} ** 16, .incarnation = .{52} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    const owner = try backend.NativeBackend.open(a, io, tmp.dir, "typed-retry", options); defer owner.close() catch {};
    const saved_root = (try owner.status()).root;
    const saved = nativeRequest(101, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "a", .value = "one" } }} } });
    const committed = try owner.transactObserved(options.incarnation, saved, saved_root, null);
    const writes = owner.provider.write_bytes;
    const replay = try owner.transactObserved(options.incarnation, saved, saved_root, null);
    try std.testing.expect(replay.replay);
    try std.testing.expectEqualDeep(committed.receipt, replay.receipt);
    try std.testing.expectEqual(writes, owner.provider.write_bytes);
    var revoked = saved; revoked.context.authorization_epoch = 2;
    const reads = owner.provider.read_bytes;
    try std.testing.expectError(error.AuthorizationEpochMismatch, owner.transactObserved(options.incarnation, revoked, saved_root, null));
    try std.testing.expectEqual(reads, owner.provider.read_bytes);
    const changed = nativeRequest(101, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "a", .value = "other" } }} } });
    try std.testing.expectError(error.IdempotencyConflict, owner.transactObserved(options.incarnation, changed, saved_root, null));
    _ = try owner.transact(options.incarnation, nativeRequest(102, 1, .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } }));
    const unknown_sealed = nativeRequest(103, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 1,
        .mutations = &.{.{ .put = .{ .key = "a", .value = "bad" } }} } });
    try std.testing.expectError(error.SealedEpoch, owner.transactObserved(options.incarnation, unknown_sealed, saved_root, null));
    const unknown_active = nativeRequest(104, 2, .{ .batch = .{ .branch_id = 1, .expected_head = 1,
        .mutations = &.{.{ .put = .{ .key = "a", .value = "bad" } }} } });
    const before_stale = owner.provider.write_bytes;
    try std.testing.expectError(error.StaleLoweringRoot, owner.transactObserved(options.incarnation, unknown_active, saved_root, null));
    try std.testing.expectEqual(before_stale, owner.provider.write_bytes);
    _ = try owner.transact(options.incarnation, nativeRequest(105, 2, .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } }));
    const before_expired_reads = owner.provider.read_bytes;
    const before_expired_writes = owner.provider.write_bytes;
    try std.testing.expectError(error.ReceiptExpired, owner.transactObserved(options.incarnation, saved, saved_root, null));
    try std.testing.expectEqual(before_expired_reads, owner.provider.read_bytes);
    try std.testing.expectEqual(before_expired_writes, owner.provider.write_bytes);
}

test "PG3 canonical chunk history captures whole intents and expires retired prefixes" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: backend.Options = .{ .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
        .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
    try tmp.dir.createDir(io, "history", .fromMode(0o700));
    const owner = try backend.NativeBackend.open(a, io, tmp.dir, "history", options); defer owner.close() catch {};
    const value: [8192]u8 = @splat(7);
    const mutations = [_]rural.state_engine.Mutation{ .{ .put = .{ .key = "a", .value = &value } } };
    const request = nativeRequest(110, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } });
    _ = try owner.transact(options.incarnation, request);
    {
        var framed = try history_disk.encode(a, request, 1); defer framed.deinit();
        try std.testing.expectEqual(@as(usize, 8192), framed.chunk(0).len);
        try std.testing.expectEqual(@as(usize, 278), framed.chunk(1).len);
        const first_key = history_disk.key(1, 0);
        try history_disk.validateChunk(&first_key, framed.chunk(0), (try owner.status()).root);
    }
    try std.testing.expectEqual(@as(usize, 9), try history_disk.chunkCount(67724));
    try std.testing.expectError(error.InvalidHistory, history_disk.chunkCount(67725));
    var captured = try owner.captureHistory(1, request.context, 0, 80 * 1024);
    var captured_live = true; defer if (captured_live) captured.deinit();
    const frame = (try captured.reader.next()).?;
    try std.testing.expectEqual(@as(u64, 1), frame.sequence);
    try std.testing.expectEqual(@as(usize, 8342), frame.payload.len);
    {
        var decoded = try rural.intent_codec.decode(a, frame.payload, history_disk.limits); defer decoded.deinit();
        try std.testing.expectEqualDeep(request, decoded.request);
    }
    try std.testing.expect((try captured.reader.next()) == null);
    try std.testing.expectEqualDeep(captured.selected_root, captured.view.physicalIdentity());
    captured.deinit(); captured_live = false;
    _ = try owner.transact(options.incarnation, nativeRequest(111, 1, .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } }));
    _ = try owner.transact(options.incarnation, nativeRequest(112, 2, .{ .rotate_receipts = .{ .expected_active = 2, .new_floor = 2 } }));
    const before = owner.provider.read_calls;
    try std.testing.expectError(error.ReceiptExpired, owner.captureHistory(1, request.context, 0, 80 * 1024));
    try std.testing.expectEqual(before, owner.provider.read_calls);
    var current = try owner.captureHistory(1, request.context, 2, 80 * 1024); defer current.deinit();
    const control = (try current.reader.next()).?;
    try std.testing.expectEqual(@as(u64, 3), control.sequence);
    var control_decoded = try rural.intent_codec.decode(a, control.payload, history_disk.limits); defer control_decoded.deinit();
    try std.testing.expectEqual(@as(u64, 2), control_decoded.request.receipt_epoch);
    try std.testing.expectEqual(@as(u64, 2), control_decoded.request.command.rotate_receipts.new_floor);
}

test "PG3 checksum-valid history omissions divergence and prior-root mismatches refuse selection" {
    const backend = rural.native_backend;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    for (0..6) |case| {
        var dir_bytes: [32]u8 = undefined;
        const dir_name = try std.fmt.bufPrint(&dir_bytes, "history-negative-{d}", .{case});
        try tmp.dir.createDir(io, dir_name, .fromMode(0o700));
        const directory = try tmp.dir.openDir(io, dir_name, .{}); defer directory.close(io);
        const body: [8192]u8 = @splat(7);
        const effects = [_]rural.state_engine.Mutation{ .{ .put = .{ .key = "a", .value = &body } } };
        var request = nativeRequest(120, 1, .{ .batch = .{ .branch_id = 1, .expected_head = if (case == 5) 1 else 0, .mutations = &effects } });
        if (case == 4) request.context.catalog_version = 2;
        const receipt: receipts_disk.Receipt = .{ .receipt_epoch = 1, .sequence = 1, .branch_id = 1, .head = 1,
            .kind = .batch, .request_id = request.request_id, .request_hash = request.request_hash, .logical_request_hash = null };
        var metadata = backend.Metadata.initial(); metadata.receipt_count = 1; metadata.data_records = 1;
        metadata.branches[0].head = 1; metadata.branches[0].records = 1;
        const metadata_bytes = try backend.encodeMetadata(metadata);
        const receipt_bytes = try receipts_disk.encode(receipt);
        const seq_key = receipts_disk.sequenceKey(1); const id_key = receipts_disk.identityKey(1, receipt.request_id);
        var framed = try history_disk.encode(a, request, 1); defer framed.deinit();
        if (case == 1) framed.bytes[history_disk.frame_size + 200] ^= 1;
        if (case == 2) framed.bytes[8192 + 32] ^= 1;
        var writer = try disk.Writer.create(io, directory, "stage", root(1), .{}); defer writer.deinit();
        const physical_key = [_]u8{1, 0, 0, 0, 0, 0, 0, 0, 1, 'a'};
        try writer.append(.{ .key = &physical_key, .value = &body });
        try writer.append(.{ .key = &seq_key, .value = &receipt_bytes });
        try writer.append(.{ .key = &id_key, .value = &receipt_bytes });
        try writer.append(.{ .key = &backend.metadata_key, .value = &metadata_bytes });
        for (0..framed.count) |ordinal| {
            if (case == 0 and ordinal == 1) continue;
            const address = history_disk.key(1, @intCast(ordinal));
            try writer.append(.{ .key = &address, .value = framed.chunk(ordinal) });
        }
        if (case == 3) {
            var extra: [8192]u8 = undefined; const original = framed.chunk(1);
            @memcpy(extra[0..original.len], original);
            std.mem.writeInt(u16, extra[30..32], 2, .little);
            const address = history_disk.key(1, 2);
            try writer.append(.{ .key = &address, .value = extra[0..original.len] });
        }
        const descriptor = try writer.finish();
        var name_bytes: [96]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_bytes, "run-1-{s}", .{std.fmt.bytesToHex(descriptor.root.digest, .lower)});
        try std.Io.Dir.renamePreserve(directory, "stage", directory, name, io);
        const current = try directory.createFile(io, "CURRENT", .{ .read = true, .exclusive = true }); defer current.close(io);
        const selected = try codec.encode(descriptor); try current.writePositionalAll(io, &selected, 0); try current.sync(io);
        const options: backend.Options = .{ .mode = .existing, .store_id = .{1} ** 16, .incarnation = .{2} ** 16,
            .receipt_cap = 64, .max_total_read_bytes = 256 * 1024 * 1024, .max_total_write_bytes = 64 * 1024 * 1024 };
        if (case == 4) try std.testing.expectError(error.CatalogVersionMismatch, backend.NativeBackend.open(a, io, tmp.dir, dir_name, options))
        else if (case == 5) try std.testing.expectError(error.InvalidCheckpoint, backend.NativeBackend.open(a, io, tmp.dir, dir_name, options))
        else try std.testing.expectError(error.InvalidHistory, backend.NativeBackend.open(a, io, tmp.dir, dir_name, options));
        var conserved: [256]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 256), try current.readPositionalAll(io, &conserved, 0));
        try std.testing.expectEqualSlices(u8, &selected, &conserved);
    }
}
