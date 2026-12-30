//! Functional fairness/retention evidence for the service.
const std = @import("std");
const rural = @import("rural");
const load = @import("load_functional");

test "durable probe records identities separately from unqualified UI metrics" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const report = try load.runDurableJournalProbe(std.testing.allocator, std.testing.io, tmp.dir, "fairness", .{ .total_events = 128 });
    try std.testing.expectEqual(@as(u64, 256), report.counters.attempted);
    try std.testing.expectEqual(@as(u64, 128), report.counters.accepted);
    try std.testing.expectEqual(@as(u64, 128), report.counters.duplicate);
    try std.testing.expectEqual(@as(u64, 0), report.counters.pending);
    try std.testing.expectEqual(@as(usize, 128), report.records_after_restart);
    try std.testing.expectEqual(@as(u64, 1), report.committed_batches);
    try std.testing.expect(report.ui_input_p95_ns == null);
    try std.testing.expect(report.frame_p95_ns == null);
    try std.testing.expect(report.read_p95_ns == null);
}

test "latency evidence clamps backwards timestamps without unsigned wrap" {
    var collector = rural.visual_telemetry.Collector{};
    const sink = collector.sink();
    sink.record(sink.context, .{ .input_started_ns = 9, .visible_applied_ns = 4, .frame_duration_ns = 3 });
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "frame_draw_ns=0") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "184467") == null);
}

const Database = rural.database.Database;
const state = rural.state_engine;

/// Thread-safe live/peak byte accounting around the database allocator.
const LiveBytes = struct {
    backing: std.mem.Allocator,
    live: std.atomic.Value(usize) = .init(0),
    peak: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *LiveBytes) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn owner(raw: *anyopaque) *LiveBytes {
        return @ptrCast(@alignCast(raw));
    }
    fn grow(self: *LiveBytes, by: usize) void {
        const now = self.live.fetchAdd(by, .acq_rel) + by;
        _ = self.peak.fetchMax(now, .acq_rel);
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self = owner(raw);
        const ptr = self.backing.rawAlloc(len, alignment, ra) orelse return null;
        self.grow(len);
        return ptr;
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self = owner(raw);
        if (!self.backing.rawResize(memory, alignment, new_len, ra)) return false;
        if (new_len > memory.len) self.grow(new_len - memory.len) else _ = self.live.fetchSub(memory.len - new_len, .acq_rel);
        return true;
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self = owner(raw);
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ra) orelse return null;
        if (new_len > memory.len) self.grow(new_len - memory.len) else _ = self.live.fetchSub(memory.len - new_len, .acq_rel);
        return ptr;
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self = owner(raw);
        _ = self.live.fetchSub(memory.len, .acq_rel);
        self.backing.rawFree(memory, alignment, ra);
    }
};

const Driver = struct {
    db: *Database,
    next_id: u64 = 1,

    fn run(self: *Driver, command: state.Command) !state.Receipt {
        var id: [16]u8 = .{0xa5} ** 16;
        std.mem.writeInt(u64, id[0..8], self.next_id, .little);
        self.next_id += 1;
        const result = try self.db.transact(self.db.store_id, .{ .receipt_epoch = (try self.db.status()).receipt_epoch, .context = (try self.db.status()).context, .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
        try std.testing.expect(!result.replayed);
        return result.receipt;
    }
    fn head(self: *Driver, branch: state.BranchId) !u64 {
        return (try self.db.branchInfo(branch, (try self.db.status()).context)).head;
    }
    fn batch(self: *Driver, branch: state.BranchId, mutations: []const state.Mutation) !state.Receipt {
        return self.run(.{ .batch = .{ .branch_id = branch, .expected_head = try self.head(branch), .mutations = mutations } });
    }
    fn fork(self: *Driver, source: state.BranchId, target: state.BranchId) !state.Receipt {
        return self.run(.{ .fork = .{ .source_branch_id = source, .target_branch_id = target, .expected_source_head = try self.head(source) } });
    }
    fn drop(self: *Driver, branch: state.BranchId) !state.Receipt {
        return self.run(.{ .drop = .{ .branch_id = branch, .expected_head = try self.head(branch) } });
    }
};

/// Deterministic analytical digest over a pinned snapshot: count, bytes, FNV-1a.
const Digest = struct { records: usize, value_bytes: usize, hash: u64 };
fn digest(snapshot: *const state.Snapshot) Digest {
    var result: Digest = .{ .records = 0, .value_bytes = 0, .hash = 0xcbf29ce484222325 };
    var it = snapshot.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        result.records += 1;
        result.value_bytes += entry.value.len;
        for (entry.key) |byte| result.hash = (result.hash ^ byte) *% 0x100000001b3;
        for (entry.value) |byte| result.hash = (result.hash ^ byte) *% 0x100000001b3;
    }
    return result;
}

/// Seeds `count` candidate records on branch 1 in atomic batches of 64.
fn seedCandidates(a: std.mem.Allocator, driver: *Driver, count: usize) !void {
    var done: usize = 0;
    while (done < count) {
        const n = @min(64, count - done);
        const mutations = try a.alloc(state.Mutation, n);
        for (mutations, 0..) |*m, i| m.* = .{ .create = .{ .key = try std.fmt.allocPrint(a, "cand/{d:0>6}", .{done + i}), .value = try std.fmt.allocPrint(a, "{{\"title\":\"candidate {d}\",\"x\":{d},\"y\":{d}}}", .{ done + i, (done + i) % 37, (done + i) % 41 }) } };
        _ = try driver.batch(1, mutations);
        done += n;
    }
}

test "L05 pinned reader and 100 fork edit drop cycles keep retention bounded" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cap: usize = 128; // configured branch cap; tombstones count toward it.
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 64 * 1024 * 1024 }, .state = .{ .max_branches = cap } };
    var counting: LiveBytes = .{ .backing = std.testing.allocator };
    var db = try Database.open(counting.allocator(), std.testing.io, tmp.dir, "l05", options);
    var open = true;
    defer if (open) db.close();
    var driver: Driver = .{ .db = &db };
    try seedCandidates(a, &driver, 1000);

    // Surviving descendants: child 2 (edited) and later grandchild 3.
    _ = try driver.fork(1, 2);
    _ = try driver.batch(2, &.{.{ .put = .{ .key = "survivor/child", .value = "child-edit" } }});

    var pinned = try db.snapshot(1, (try db.status()).context);
    var pinned_open = true;
    defer if (pinned_open) pinned.deinit();
    const before = digest(&pinned);
    try std.testing.expectEqual(@as(usize, 1000), before.records);

    const edit_value = try a.alloc(u8, 512);
    @memset(edit_value, 'e');
    const edit_keys = try a.alloc([]const u8, 64);
    for (edit_keys, 0..) |*k, i| k.* = try std.fmt.allocPrint(a, "edit/{d:0>2}", .{i});
    const edits = try a.alloc(state.Mutation, 64);
    for (edits, edit_keys) |*m, k| m.* = .{ .put = .{ .key = k, .value = edit_value } };

    var live_after_10: usize = 0;
    for (0..100) |i| {
        const target: state.BranchId = 10 + @as(state.BranchId, @intCast(i));
        _ = try driver.fork(1, target);
        _ = try driver.batch(target, edits); // 64 x 512-byte edits (~32 KiB) per cycle
        var fork_view = try db.snapshot(target, (try db.status()).context);
        try std.testing.expectEqual(1000 + i + 64, fork_view.count()); // candidates + prior progress + edits
        fork_view.deinit();
        _ = try driver.drop(target);
        try std.testing.expectError(error.BranchDeleted, db.snapshot(target, (try db.status()).context));
        // Writes progress on main while the reader stays pinned.
        _ = try driver.batch(1, &.{.{ .create = .{ .key = try std.fmt.allocPrint(a, "progress/{d:0>3}", .{i}), .value = "tick" } }});
        if (i == 50) {
            _ = try driver.fork(2, 3);
            _ = try driver.batch(3, &.{.{ .put = .{ .key = "survivor/grandchild", .value = "grandchild-edit" } }});
        }
        if (i == 9) live_after_10 = counting.live.load(.acquire);
    }
    const live_after_100 = counting.live.load(.acquire);

    // Reader result is stable; dropped fork data was released (a leak would
    // retain >= 90 x 32 KiB); declared per-cycle bound is 8 KiB of metadata
    // (receipts, tombstone, progress record, map path copies).
    const after = digest(&pinned);
    try std.testing.expectEqualDeep(before, after);
    const growth = live_after_100 -| live_after_10;
    try std.testing.expect(growth <= 90 * 8 * 1024);
    pinned.deinit();
    pinned_open = false;
    const live_released = counting.live.load(.acquire);
    try std.testing.expect(live_released <= live_after_100);

    var main_now = try db.snapshot(1, (try db.status()).context);
    try std.testing.expectEqual(@as(usize, 1100), main_now.count());
    main_now.deinit();
    var grandchild = try db.snapshot(3, (try db.status()).context);
    try std.testing.expectEqualStrings("child-edit", grandchild.get("survivor/child").?);
    try std.testing.expectEqualStrings("grandchild-edit", grandchild.get("survivor/grandchild").?);
    try std.testing.expect(grandchild.get("edit/00") == null);
    grandchild.deinit();
    const status = try db.status();
    try std.testing.expectEqual(@as(usize, 1 + 2 + 100), status.branch_slots);
    std.debug.print("L05 evidence: cycles=100 live_after_10={d} live_after_100={d} growth={d} live_after_release={d} peak={d} branch_slots={d} sequence={d}\n", .{ live_after_10, live_after_100, growth, live_released, counting.peak.load(.acquire), status.branch_slots, status.sequence });

    // Restart: replay reproduces survivors, tombstones and main exactly.
    db.close();
    open = false;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "l05", options);
    open = true;
    driver.db = &db;
    try std.testing.expectEqual(status.sequence, (try db.status()).sequence);
    var reopened = try db.snapshot(3, (try db.status()).context);
    try std.testing.expectEqualStrings("grandchild-edit", reopened.get("survivor/grandchild").?);
    reopened.deinit();
    try std.testing.expectError(error.BranchDeleted, db.snapshot(42, (try db.status()).context));
    var reopened_main = try db.snapshot(1, (try db.status()).context);
    try std.testing.expectEqual(@as(usize, 1100), reopened_main.count());
    reopened_main.deinit();

    // Capacity is explicit: fill to the cap, then the next fork is refused.
    var next: state.BranchId = 200;
    while ((try db.status()).branch_slots < cap) : (next += 1) _ = try driver.fork(1, next);
    try std.testing.expectError(error.BranchLimit, driver.fork(1, next));
    try std.testing.expectEqual(cap, (try db.status()).branch_slots);
}
