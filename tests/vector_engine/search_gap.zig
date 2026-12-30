//! Snapshot grants, replay, and allocator bounds.
//! The literals below are the frozen oracle values.
const std = @import("std");
const r = @import("rural");
const b = r.hnsw_counted_builder;
const s = r.hnsw_counted_source;
const q = r.hnsw_counted_query;
const e = r.hnsw_counted_experiment;
const v = r.vector_search;

const filter = [_]u8{4} ** 32;

const Census = struct {
    parent: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,
    fn allocator(self: *Census) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn note(self: *Census, before: usize, after: usize) void {
        if (after >= before) {
            self.live += after - before;
            if (self.live > self.peak) self.peak = self.live;
        } else self.live -= before - after;
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *Census = @ptrCast(@alignCast(raw));
        const result = self.parent.rawAlloc(len, alignment, ret) orelse return null;
        self.note(0, len);
        return result;
    }
    fn resize(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *Census = @ptrCast(@alignCast(raw));
        if (!self.parent.rawResize(bytes, alignment, len, ret)) return false;
        self.note(bytes.len, len);
        return true;
    }
    fn free(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *Census = @ptrCast(@alignCast(raw));
        self.note(bytes.len, 0);
        self.parent.rawFree(bytes, alignment, ret);
    }
};

fn bind() v.Binding {
    return .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 10, .policy_epoch = 7, .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2 };
}
fn callerOf(rows: []const v.Candidate) usize {
    var ids: usize = 0;
    var coords: usize = 0;
    for (rows) |row| {
        ids += row.id.len;
        coords += row.coordinates.len * @sizeOf(f32);
    }
    return rows.len * @sizeOf(v.Candidate) + ids + coords;
}
fn retained(allowed: []const q.Allowed, query_len: usize) usize {
    var total = allowed.len * @sizeOf(q.Allowed) + query_len * @sizeOf(f32);
    for (allowed) |item| total += item.id.len;
    return total;
}
fn audit(denied_reads: u64, ids: []const []const u8, denied_ids: []const []const u8) bool {
    if (denied_reads != 0) return false;
    for (ids) |id| for (denied_ids) |denied| if (std.mem.eql(u8, id, denied)) return false;
    return true;
}

test "unprotected publish keeps today's search and zero permission counters" {
    const A = std.testing.allocator;
    const rows = [_]v.Candidate{ .{ .id = "near", .revision = 1, .coordinates = &.{ 0, 0 } }, .{ .id = "mid", .revision = 1, .coordinates = &.{ 1, 0 } } };
    var gen: b.Generation = .{ .allocator = A };
    defer gen.deinit();
    try gen.publish(bind(), filter, &rows, 1, .{}, callerOf(&rows));
    try std.testing.expect(!gen.source.?.protected);
    try std.testing.expectEqual(@as(usize, 0), gen.source.?.query_allowed.len);
    try std.testing.expectEqual(@as(u64, 0), gen.source.?.allowed_reads);
    try std.testing.expectEqual(@as(u64, 0), gen.source.?.denied_reads);
    const both = [_]q.Allowed{ .{ .id = "near", .revision = 1 }, .{ .id = "mid", .revision = 1 } };
    var work: q.Work = .{};
    const found = try q.search(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &both, 2, .{}, retained(&both, 2), &work);
    try std.testing.expectEqualStrings("near", found.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0), found.hits[0].score);
    try std.testing.expectEqualStrings("mid", found.hits[1].id);
    try std.testing.expectEqual(@as(f64, 0x1.0000000000000p+0), found.hits[1].score);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    var copied = [_]f32{ 7, 9 };
    const rec = try gen.graph.?.borrow.getInto(bind(), 0, &copied, gen.source.?.read_ceiling);
    try std.testing.expect(rec.revision != 0);
    try std.testing.expectEqual(calls + 1, gen.source.?.calls);
    try std.testing.expectEqual(bytes + 8, gen.source.?.copied_bytes);
    try std.testing.expectEqual(@as(u64, 0), gen.source.?.allowed_reads);
    try std.testing.expectEqual(@as(u64, 0), gen.source.?.denied_reads);
    var absent_work: q.Work = .{};
    const far = [_]q.Allowed{.{ .id = "far", .revision = 1 }};
    try std.testing.expectError(error.InvalidCandidate, q.search(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &far, 1, .{}, retained(&far, 2), &absent_work));
    try std.testing.expectError(error.PartitionRefused, q.searchPartition(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &far, 1, .{}, retained(&far, 2), &absent_work));
    try std.testing.expectEqual(@as(u64, 0), absent_work.score_calls);
    const all = [_]q.Allowed{ .{ .id = "mid", .revision = 1 }, .{ .id = "near", .revision = 1 } };
    var beam: e.Work = .{};
    const walked = try e.search(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &all, 1, .partition_base_beam, 1, try e.defaultLimits(2), retained(&all, 2), &beam);
    try std.testing.expect(walked.result.count >= 1);
    try std.testing.expectEqual(@as(u64, 0), gen.source.?.denied_reads);
}

test "sealed grants match the frozen permission literals" {
    const A = std.testing.allocator;
    const rows = [_]b.Granted{
        .{ .id = "near", .revision = 1, .coordinates = &.{ 0, 0 }, .construction_allowed = true, .query_allowed = false },
        .{ .id = "mid", .revision = 1, .coordinates = &.{ 1, 0 }, .construction_allowed = true, .query_allowed = true },
        .{ .id = "far", .revision = 1, .coordinates = &.{ 2, 0 }, .construction_allowed = false, .query_allowed = true },
        .{ .id = "other", .revision = 1, .coordinates = &.{ 3, 0 }, .construction_allowed = false, .query_allowed = false },
    };
    var owned_ids: usize = 0;
    var owned_coords: usize = 0;
    for (rows) |row| {
        owned_ids += row.id.len;
        owned_coords += row.coordinates.len * @sizeOf(f32);
    }
    const caller = rows.len * @sizeOf(b.Granted) + owned_ids + owned_coords;
    var gen: b.Generation = .{ .allocator = A };
    defer gen.deinit();
    try gen.publishGranted(bind(), filter, &rows, 1, .{}, caller);
    try std.testing.expect(gen.source.?.protected);
    try std.testing.expectEqual(@as(usize, 2), gen.graph.?.nodes.len);
    var saw_near = false;
    var saw_mid = false;
    var near_index: usize = 0;
    for (gen.graph.?.nodes, 0..) |node, i| {
        if (std.mem.eql(u8, node.id, "near")) {
            saw_near = true;
            near_index = i;
        } else if (std.mem.eql(u8, node.id, "mid")) saw_mid = true else return error.TestExpectedEqual;
    }
    try std.testing.expect(saw_near and saw_mid);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    var sentinel = [_]f32{ 7, 9 };
    const mid = [_]q.Allowed{.{ .id = "mid", .revision = 1 }};
    var work: q.Work = .{};
    const permitted = try q.searchPartition(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &mid, 1, .{}, retained(&mid, 2), &work);
    try std.testing.expectEqual(@as(usize, 1), permitted.count);
    try std.testing.expectEqualStrings("mid", permitted.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0x1.0000000000000p+0), permitted.hits[0].score);
    try std.testing.expectEqual(@as(u64, 1), work.score_calls);
    try std.testing.expectEqual(calls + 1, gen.source.?.calls);
    try std.testing.expectEqual(bytes + 8, gen.source.?.copied_bytes);
    try std.testing.expectEqual(@as(u64, 1), gen.source.?.allowed_reads);
    try std.testing.expectEqual(@as(u64, 0), gen.source.?.denied_reads);
    try std.testing.expect(audit(gen.source.?.denied_reads, &.{permitted.hits[0].id}, &.{ "near", "other" }));
    const mark_calls = gen.source.?.calls;
    const mark_bytes = gen.source.?.copied_bytes;
    const mark_allowed = gen.source.?.allowed_reads;
    const mark_denied = gen.source.?.denied_reads;
    const mixed = [_]q.Allowed{ .{ .id = "mid", .revision = 1 }, .{ .id = "near", .revision = 1 } };
    try std.testing.expectError(error.PartitionRefused, q.searchPartition(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &mixed, 2, .{}, retained(&mixed, 2), &work));
    try std.testing.expectError(error.PartitionRefused, q.search(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &[_]q.Allowed{.{ .id = "near", .revision = 1 }}, 1, .{}, retained(&mid, 2), &work));
    try std.testing.expectError(error.InvalidCandidate, q.searchPartition(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &[_]q.Allowed{.{ .id = "near", .revision = 2 }}, 1, .{}, retained(&mid, 2), &work));
    try std.testing.expectError(error.PartitionRefused, q.searchPartition(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &[_]q.Allowed{.{ .id = "far", .revision = 1 }}, 1, .{}, retained(&mid, 2), &work));
    var beam: e.Work = .{};
    try std.testing.expectError(error.PartitionRefused, e.search(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &mixed, 1, .partition_base_beam, 1, try e.defaultLimits(2), retained(&mixed, 2), &beam));
    try std.testing.expectEqual(mark_calls, gen.source.?.calls);
    try std.testing.expectEqual(mark_bytes, gen.source.?.copied_bytes);
    try std.testing.expectEqual(mark_allowed, gen.source.?.allowed_reads);
    try std.testing.expectEqual(mark_denied, gen.source.?.denied_reads);
    try std.testing.expectEqual(@as(u64, 0), work.score_calls);
    try std.testing.expectEqual(@as(f32, 7), sentinel[0]);
    try std.testing.expectEqual(@as(f32, 9), sentinel[1]);
    try std.testing.expectError(error.DeniedCoordinateRead, gen.graph.?.borrow.getInto(bind(), near_index, &sentinel, gen.source.?.read_ceiling));
    try std.testing.expectEqual(mark_calls, gen.source.?.calls);
    try std.testing.expectEqual(mark_bytes, gen.source.?.copied_bytes);
    try std.testing.expectEqual(mark_allowed, gen.source.?.allowed_reads);
    try std.testing.expectEqual(mark_denied + 1, gen.source.?.denied_reads);
    try std.testing.expectEqual(@as(f32, 7), sentinel[0]);
    try std.testing.expectEqual(@as(f32, 9), sentinel[1]);
    try std.testing.expect(!audit(gen.source.?.denied_reads, &.{}, &.{"near"}));
    var second = [_]f32{ 7, 9 };
    try std.testing.expectError(error.DeniedCoordinateRead, q.readGrant(gen.graph.?, "near", 1, &second));
    try std.testing.expectEqual(mark_denied + 2, gen.source.?.denied_reads);
    try std.testing.expectEqual(mark_calls, gen.source.?.calls);
    try std.testing.expectEqual(@as(f32, 7), second[0]);
    try std.testing.expectEqual(@as(f32, 9), second[1]);
    try std.testing.expectError(error.PartitionRefused, q.readGrant(gen.graph.?, "far", 1, &second));
    try std.testing.expectError(error.InvalidCandidate, q.readGrant(gen.graph.?, "near", 2, &second));
    try std.testing.expectEqual(mark_denied + 2, gen.source.?.denied_reads);
    gen.source.?.denied_reads = std.math.maxInt(u64);
    try std.testing.expectError(error.Overflow, q.readGrant(gen.graph.?, "near", 1, &second));
    try std.testing.expectEqual(std.math.maxInt(u64), gen.source.?.denied_reads);
    try std.testing.expectEqual(@as(f32, 7), second[0]);
    try std.testing.expectEqual(@as(f32, 9), second[1]);
    const epoch = gen.epoch;
    try gen.restart(.{});
    try std.testing.expectEqual(epoch + 1, gen.epoch);
    try std.testing.expect(gen.source.?.protected);
    try std.testing.expectError(error.PartitionRefused, q.search(gen.graph.?, bind(), bind(), filter, &.{ 0, 0 }, &[_]q.Allowed{.{ .id = "near", .revision = 1 }}, 1, .{}, retained(&mid, 2), &work));
}

test "scripted freshness replays through the product api" {
    var census = Census{ .parent = std.testing.allocator };
    const A = census.allocator();
    var gen: b.Generation = .{ .allocator = A };
    defer gen.deinit();
    const binding = bind();
    var duplicates: usize = 0;
    const inserted = try gen.apply(.{ .op_id = "op-1", .kind = "insert", .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } });
    try std.testing.expectEqual(b.ApplyEffect.insert, inserted.effect);
    _ = try gen.apply(.{ .op_id = "op-2", .kind = "insert", .id = "b", .revision = 1, .coordinates = &.{ 1, 0 } });
    try std.testing.expectEqual(@as(u64, 2), gen.store_generation);
    var early: q.Work = .{};
    var stale_binding = binding;
    stale_binding.generation += 1;
    try std.testing.expectError(error.GenerationMismatch, q.currentSearch(&gen, binding, stale_binding, filter, &.{ 0, 0 }, 2, .{}, 4096, &early));
    try std.testing.expectError(error.StaleGeneration, q.currentSearch(&gen, binding, binding, filter, &.{ 0, 0 }, 2, .{}, 4096, &early));
    const first = try gen.rebuild(binding, filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, first.response);
    try std.testing.expectEqual(@as(u64, 1), gen.epoch);
    try std.testing.expectEqual(@as(u64, 2), gen.accepted_generation.?);
    const before_dup = census.live;
    const dup = try gen.apply(.{ .op_id = "op-2", .kind = "insert", .id = "b", .revision = 1, .coordinates = &.{ 1, 0 } });
    try std.testing.expectEqual(b.ApplyResponse.duplicate_noop, dup.response);
    try std.testing.expectEqual(b.ApplyEffect.none, dup.effect);
    try std.testing.expectEqual(@as(u64, 2), dup.store_generation);
    try std.testing.expectEqual(before_dup, census.live);
    duplicates += 1;
    const updated = try gen.apply(.{ .op_id = "op-3", .kind = "update", .id = "a", .revision = 2, .coordinates = &.{ 3, 0 } });
    try std.testing.expectEqual(b.ApplyEffect.update, updated.effect);
    try std.testing.expectEqual(@as(u64, 3), gen.store_generation);
    const before_conflict = census.live;
    try std.testing.expectError(error.Conflict, gen.apply(.{ .op_id = "op-3", .kind = "update", .id = "a", .revision = 2, .coordinates = &.{ 9, 0 } }));
    try std.testing.expectEqual(@as(u64, 3), gen.store_generation);
    try std.testing.expectEqual(before_conflict, census.live);
    var wrong = filter;
    wrong[0] = 9;
    try std.testing.expectError(error.InvalidBinding, q.currentSearch(&gen, binding, binding, wrong, &.{ 0, 0 }, 2, .{}, 4096, &early));
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    try std.testing.expectError(error.StaleGeneration, q.currentSearch(&gen, binding, binding, filter, &.{ 0, 0 }, 2, .{}, 4096, &early));
    try std.testing.expectError(error.GenerationMismatch, q.currentSearch(&gen, binding, stale_binding, filter, &.{ 0, 0 }, 2, .{}, 4096, &early));
    try std.testing.expectEqual(calls, gen.source.?.calls);
    try std.testing.expectEqual(bytes, gen.source.?.copied_bytes);
    const saved_epoch = gen.epoch;
    const saved_accepted = gen.accepted_generation;
    // Two installed nodes: 256 header + 2*256 node + 32 digest.
    var saved: [800]u8 = undefined;
    const encoded = try gen.graph.?.encode(&saved);
    try std.testing.expectEqual(@as(usize, 800), encoded.len);
    const kept = try A.alloc(u8, encoded.len);
    defer A.free(kept);
    @memcpy(kept, encoded);
    var oversized: [1056]u8 = undefined;
    try std.testing.expectError(error.InvalidLimits, gen.graph.?.encode(&oversized));
    const failed = try gen.rebuild(binding, filter, 1, true);
    try std.testing.expectEqual(b.RebuildResponse.failed, failed.response);
    try std.testing.expectEqual(saved_epoch, gen.epoch);
    try std.testing.expectEqual(saved_accepted, gen.accepted_generation);
    try std.testing.expectEqual(@as(u64, 1), gen.failure_count);
    try std.testing.expectEqualSlices(u8, kept, try gen.graph.?.encode(&saved));
    const second = try gen.rebuild(binding, filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, second.response);
    try std.testing.expectEqual(@as(u64, 2), gen.epoch);
    try std.testing.expectEqual(@as(u64, 3), gen.accepted_generation.?);
    const removed = try gen.apply(.{ .op_id = "op-4", .kind = "delete", .id = "b", .revision = 2 });
    try std.testing.expectEqual(b.ApplyEffect.delete, removed.effect);
    const dup_delete = try gen.apply(.{ .op_id = "op-4", .kind = "delete", .id = "b", .revision = 2 });
    try std.testing.expectEqual(b.ApplyResponse.duplicate_noop, dup_delete.response);
    duplicates += 1;
    const before_fail = gen.epoch;
    _ = try gen.rebuild(binding, filter, 1, true);
    try std.testing.expectEqual(before_fail, gen.epoch);
    try std.testing.expectEqual(@as(u64, 2), gen.failure_count);
    const third = try gen.rebuild(binding, filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, third.response);
    try std.testing.expectEqual(@as(u64, 3), gen.epoch);
    try std.testing.expectEqual(@as(u64, 4), gen.store_generation);
    try std.testing.expectEqual(@as(u64, 4), gen.accepted_generation.?);
    var final_work: q.Work = .{};
    const final = try q.currentSearch(&gen, binding, binding, filter, &.{ 0, 0 }, 2, .{}, 4096, &final_work);
    try std.testing.expectEqual(@as(usize, 1), final.count);
    try std.testing.expectEqualStrings("a", final.hits[0].id);
    try std.testing.expectEqual(@as(u64, 2), final.hits[0].revision);
    try std.testing.expectEqual(@as(f64, 0x1.2000000000000p+3), final.hits[0].score);
    try std.testing.expectEqual(@as(usize, 2), duplicates);
}

test "failed apply frees only the new blocks" {
    var census = Census{ .parent = std.testing.allocator };
    var fault = std.testing.FailingAllocator.init(census.allocator(), .{ .fail_index = std.math.maxInt(usize) });
    var gen: b.Generation = .{ .allocator = fault.allocator() };
    defer gen.deinit();
    const first = try gen.apply(.{ .op_id = "op-1", .kind = "insert", .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } });
    try std.testing.expectEqual(b.ApplyResponse.accepted, first.response);
    try std.testing.expect(census.live > 0);
    const mark = census.live;
    fault.fail_index = fault.alloc_index + 2;
    try std.testing.expectError(error.OutOfMemory, gen.apply(.{ .op_id = "op-2", .kind = "insert", .id = "b", .revision = 1, .coordinates = &.{ 1, 0 } }));
    try std.testing.expectEqual(@as(u64, 1), gen.store_generation);
    try std.testing.expectEqual(@as(usize, 1), gen.record_ptr.len);
    try std.testing.expectEqual(@as(usize, 1), gen.journal_ptr.len);
    try std.testing.expectEqual(mark, census.live);
    try std.testing.expectEqual(fault.allocated_bytes, fault.freed_bytes + mark);
}
