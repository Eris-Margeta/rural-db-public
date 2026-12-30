//! Timing-only L03 durable latency evidence. Excluded from the functional lane.
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;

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

const Distribution = struct { samples: usize, p50: u64, p95: u64, p99: u64, max: u64 };
fn percentile(sorted: []const u64, per_mille: usize) u64 {
    const rank = (sorted.len * per_mille + 999) / 1000;
    return sorted[@max(rank, 1) - 1];
}
fn distribution(samples: []u64) Distribution {
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    return .{ .samples = samples.len, .p50 = percentile(samples, 500), .p95 = percentile(samples, 950), .p99 = percentile(samples, 990), .max = samples[samples.len - 1] };
}

test "L03 headless durable mutation and bounded read latency after warm-up" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 64 * 1024 * 1024 } };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "l03", options);
    var open = true;
    defer if (open) db.close();
    var driver: Driver = .{ .db = &db };
    try seedCandidates(a, &driver, 1000);

    // Baseline pacing: one 64-event batch per 128 ms slot (500 events/s),
    // a bounded read every 4th slot (~2/s), a CRUD update every 8th (~1/s).
    const slot_ms: i64 = 128;
    const warmup_slots: usize = 40; // 5.12 s
    const measured_slots: usize = 80; // 10.24 s
    var batch_ns = std.array_list.Managed(u64).init(a);
    var crud_ns = std.array_list.Managed(u64).init(a);
    var read_ns = std.array_list.Managed(u64).init(a);
    var events: usize = 0;
    var late_slots: usize = 0;
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    for (0..warmup_slots + measured_slots) |slot| {
        const measuring = slot >= warmup_slots;
        const mutations = try a.alloc(state.Mutation, 64);
        for (mutations, 0..) |*m, i| m.* = .{ .create = .{ .key = try std.fmt.allocPrint(a, "evt/{d:0>7}", .{events + i}), .value = try std.fmt.allocPrint(a, "{{\"source\":\"fixture\",\"seq\":{d},\"v\":{d}}}", .{ events + i, (events + i) % 97 }) } };
        var t0 = std.Io.Clock.Timestamp.now(io, .awake);
        _ = try driver.batch(1, mutations);
        var elapsed: u64 = @intCast(t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
        if (measuring) try batch_ns.append(elapsed);
        events += 64;
        if (slot % 8 == 0) {
            t0 = std.Io.Clock.Timestamp.now(io, .awake);
            _ = try driver.batch(1, &.{.{ .put = .{ .key = "crud/record", .value = try std.fmt.allocPrint(a, "{{\"edit\":{d}}}", .{slot}) } }});
            elapsed = @intCast(t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
            if (measuring) try crud_ns.append(elapsed);
        }
        if (slot % 4 == 0) {
            // Bounded viewport plan: pin, count candidates, select first 50.
            t0 = std.Io.Clock.Timestamp.now(io, .awake);
            var view = try db.snapshot(1, (try db.status()).context);
            var it = view.iterator();
            var selected: usize = 0;
            var candidates: usize = 0;
            while (it.next()) |entry| {
                if (!std.mem.startsWith(u8, entry.key, "cand/")) continue;
                candidates += 1;
                if (selected < 50) selected += 1;
            }
            it.deinit();
            view.deinit();
            elapsed = @intCast(t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
            try std.testing.expectEqual(@as(usize, 1000), candidates);
            try std.testing.expectEqual(@as(usize, 50), selected);
            if (measuring) try read_ns.append(elapsed);
        }
        const due_ms: i64 = @as(i64, @intCast(slot + 1)) * slot_ms;
        const now_ms: i64 = @intCast(@divTrunc(start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds, std.time.ns_per_ms));
        if (now_ms < due_ms) try std.Io.sleep(io, .fromMilliseconds(due_ms - now_ms), .awake) else late_slots += 1;
    }
    const batches = distribution(batch_ns.items);
    const cruds = distribution(crud_ns.items);
    const reads = distribution(read_ns.items);
    std.debug.print("L03 evidence: events={d} late_slots={d} batch64_ns samples={d} p50={d} p95={d} p99={d} max={d}; crud_ns samples={d} p50={d} p95={d} p99={d} max={d}; read_ns samples={d} p50={d} p95={d} p99={d} max={d}\n", .{ events, late_slots, batches.samples, batches.p50, batches.p95, batches.p99, batches.max, cruds.samples, cruds.p50, cruds.p95, cruds.p99, cruds.max, reads.samples, reads.p50, reads.p95, reads.p99, reads.max });
    try std.testing.expect(batches.p95 <= 200 * std.time.ns_per_ms);
    try std.testing.expect(cruds.p95 <= 200 * std.time.ns_per_ms);
    try std.testing.expect(reads.p95 <= 250 * std.time.ns_per_ms);

    // Post-drain restart: every acknowledged event identity is durable.
    const sequence = (try db.status()).sequence;
    db.close();
    open = false;
    db = try Database.open(std.testing.allocator, io, tmp.dir, "l03", options);
    open = true;
    try std.testing.expectEqual(sequence, (try db.status()).sequence);
    var after = try db.snapshot(1, (try db.status()).context);
    defer after.deinit();
    try std.testing.expectEqual(@as(usize, 1000 + events + 1), after.count());
    try std.testing.expect(after.get("evt/0000000") != null);
    try std.testing.expect(after.get(try std.fmt.allocPrint(a, "evt/{d:0>7}", .{events - 1})) != null);
}
