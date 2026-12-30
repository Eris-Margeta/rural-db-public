//! Generation-scoped permitted-search oracle for the permitted-search interface.
//! Expectations are the search_gap freshness literals and its precedence rules.
//! They are not taken from currentSearchPermitted.
//! No recall, latency, or product claim.
const std = @import("std");
const r = @import("rural");
const b = r.hnsw_counted_builder;
const s = r.hnsw_counted_source;
const q = r.hnsw_counted_query;
const e = r.hnsw_counted_experiment;
const v = r.vector_search;

const filter = [_]u8{4} ** 32;
const query = [_]f32{ 0, 0 };
const extra: usize = 4096;
const literal_score: f64 = 0x1.2000000000000p+3;

fn bind() v.Binding {
    return .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 10, .policy_epoch = 7, .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2 };
}
fn callerOfGranted(rows: []const b.Granted) usize {
    var ids: usize = 0;
    var coords: usize = 0;
    for (rows) |row| {
        ids += row.id.len;
        coords += row.coordinates.len * @sizeOf(f32);
    }
    return rows.len * @sizeOf(b.Granted) + ids + coords;
}
fn dirty(work: *e.Work) void {
    work.* = .{ .score_calls = 4, .edge_inspections = 4, .visited = 4, .queue_insertions = 4, .expansions = 4 };
}
fn expectZero(work: e.Work) !void {
    try std.testing.expectEqual(@as(u64, 0), work.score_calls);
    try std.testing.expectEqual(@as(u64, 0), work.edge_inspections);
    try std.testing.expectEqual(@as(u64, 0), work.visited);
    try std.testing.expectEqual(@as(u64, 0), work.queue_insertions);
    try std.testing.expectEqual(@as(u64, 0), work.expansions);
}
fn expectStill(source: *const s.Snapshot, calls: u64, bytes: u64, denied: u64) !void {
    try std.testing.expectEqual(calls, source.calls);
    try std.testing.expectEqual(bytes, source.copied_bytes);
    try std.testing.expectEqual(denied, source.denied_reads);
}
fn ask(gen: *b.Generation, current: v.Binding, digest: [32]u8, allowed: []const q.Allowed, limit: usize, width: usize, node_count: usize, work: *e.Work) !e.PermittedOutcome {
    return e.currentSearchPermitted(gen, bind(), current, digest, &query, allowed, limit, width, try e.defaultLimits(node_count), extra, work);
}
fn insertPair(gen: *b.Generation) !void {
    const inserted = try gen.apply(.{ .op_id = "op-1", .kind = "insert", .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } });
    try std.testing.expectEqual(b.ApplyEffect.insert, inserted.effect);
    _ = try gen.apply(.{ .op_id = "op-2", .kind = "insert", .id = "b", .revision = 1, .coordinates = &.{ 1, 0 } });
    try std.testing.expectEqual(@as(u64, 2), gen.store_generation);
}
fn fencePair(gen: *b.Generation) !void {
    const fenced = try gen.rebuild(bind(), filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, fenced.response);
    try std.testing.expect(gen.fence);
    try std.testing.expectEqual(gen.store_generation, gen.accepted_generation.?);
}
fn updateA(gen: *b.Generation) !void {
    const updated = try gen.apply(.{ .op_id = "op-3", .kind = "update", .id = "a", .revision = 2, .coordinates = &.{ 3, 0 } });
    try std.testing.expectEqual(b.ApplyEffect.update, updated.effect);
    try std.testing.expectEqual(@as(u64, 3), gen.store_generation);
    try std.testing.expect(gen.accepted_generation.? != gen.store_generation);
}
fn deleteB(gen: *b.Generation) !void {
    const removed = try gen.apply(.{ .op_id = "op-4", .kind = "delete", .id = "b", .revision = 2 });
    try std.testing.expectEqual(b.ApplyEffect.delete, removed.effect);
}
fn oneNodeLiteral(gen: *b.Generation) !void {
    try insertPair(gen);
    try fencePair(gen);
    try updateA(gen);
    _ = try gen.rebuild(bind(), filter, 1, false);
    try deleteB(gen);
    const fenced = try gen.rebuild(bind(), filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, fenced.response);
    try std.testing.expectEqual(@as(u64, 4), gen.store_generation);
    try std.testing.expectEqual(@as(u64, 4), gen.accepted_generation.?);
    try std.testing.expect(gen.fence);
}

test "update_before_rebuild" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    const binding = bind();
    var stale = binding;
    stale.generation += 1;
    var work: e.Work = .{};
    dirty(&work);
    // Preamble precedes a null graph. A wrong digest is not compared yet.
    try std.testing.expectError(error.GenerationMismatch, ask(&gen, stale, filter, &.{}, 1, 1, 1, &work));
    try expectZero(work);
    var wrong = filter;
    wrong[0] = 9;
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, binding, wrong, &.{}, 1, 1, 1, &work));
    try expectZero(work);
    try insertPair(&gen);
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, binding, filter, &.{}, 1, 1, 1, &work));
    try expectZero(work);
    try fencePair(&gen);
    try updateA(&gen);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    dirty(&work);
    try std.testing.expectError(error.InvalidBinding, ask(&gen, binding, wrong, &.{}, 1, 1, 2, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
    dirty(&work);
    try std.testing.expectError(error.GenerationMismatch, ask(&gen, stale, filter, &.{}, 1, 1, 2, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
    const allowed = [_]q.Allowed{.{ .id = "a", .revision = 2 }};
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, binding, filter, &allowed, 1, 1, 2, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
    // Raw searchPermitted still sees the installed pre-update row. That hit is not acceptance.
    var raw: e.Work = .{};
    const witness = try e.searchPermitted(gen.graph.?, binding, binding, filter, &query, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, try e.defaultLimits(2), extra, &raw);
    try std.testing.expectEqual(@as(usize, 1), witness.result.count);
    try std.testing.expectEqualStrings("a", witness.result.hits[0].id);
    try std.testing.expectEqual(@as(u64, 1), witness.result.hits[0].revision);
    try std.testing.expectEqual(@as(f64, 0), witness.result.hits[0].score);
}

test "delete_before_rebuild" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    try insertPair(&gen);
    try fencePair(&gen);
    try updateA(&gen);
    _ = try gen.rebuild(bind(), filter, 1, false);
    try deleteB(&gen);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    var work: e.Work = .{};
    dirty(&work);
    const allowed = [_]q.Allowed{.{ .id = "b", .revision = 2 }};
    try std.testing.expectError(error.StaleGeneration, ask(&gen, bind(), filter, &allowed, 1, 1, 2, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
}

test "rebuild_failure" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    try insertPair(&gen);
    try fencePair(&gen);
    try updateA(&gen);
    const saved_epoch = gen.epoch;
    const saved_accepted = gen.accepted_generation;
    var saved: [800]u8 = undefined;
    const encoded = try gen.graph.?.encode(&saved);
    try std.testing.expectEqual(@as(usize, 800), encoded.len);
    const failed = try gen.rebuild(bind(), filter, 1, true);
    try std.testing.expectEqual(b.RebuildResponse.failed, failed.response);
    try std.testing.expectEqual(saved_epoch, gen.epoch);
    try std.testing.expectEqual(saved_accepted, gen.accepted_generation);
    try std.testing.expectEqual(@as(u64, 1), gen.failure_count);
    try std.testing.expectEqualSlices(u8, encoded, try gen.graph.?.encode(&saved));
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    var work: e.Work = .{};
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, bind(), filter, &.{}, 1, 1, 2, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
    _ = try gen.rebuild(bind(), filter, 1, false);
    try deleteB(&gen);
    const before_fail = gen.epoch;
    const before_accepted = gen.accepted_generation;
    _ = try gen.rebuild(bind(), filter, 1, true);
    try std.testing.expectEqual(before_fail, gen.epoch);
    try std.testing.expectEqual(before_accepted, gen.accepted_generation);
    try std.testing.expectEqual(@as(u64, 2), gen.failure_count);
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, bind(), filter, &.{}, 1, 1, 2, &work));
    try expectZero(work);

    var steady: b.Generation = .{ .allocator = std.testing.allocator };
    defer steady.deinit();
    _ = try steady.apply(.{ .op_id = "op-1", .kind = "insert", .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } });
    const fenced = try steady.rebuild(bind(), filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, fenced.response);
    const epoch = steady.epoch;
    const accepted = steady.accepted_generation;
    const store = steady.store_generation;
    const failures = steady.failure_count;
    var image: [544]u8 = undefined;
    const before = try steady.graph.?.encode(&image);
    try std.testing.expectEqual(@as(usize, 544), before.len);
    const kept = try gen.allocator.alloc(u8, before.len);
    defer gen.allocator.free(kept);
    @memcpy(kept, before);
    const again = try steady.rebuild(bind(), filter, 1, true);
    try std.testing.expectEqual(b.RebuildResponse.failed, again.response);
    try std.testing.expectEqual(epoch, steady.epoch);
    try std.testing.expectEqual(accepted, steady.accepted_generation);
    try std.testing.expectEqual(store, steady.store_generation);
    try std.testing.expectEqual(failures + 1, steady.failure_count);
    try std.testing.expectEqualSlices(u8, kept, try steady.graph.?.encode(&image));
    const readable = try ask(&steady, bind(), filter, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, 1, &work);
    try std.testing.expectEqual(e.PermittedRoute.permitted_beam, readable.route);
    try std.testing.expectEqual(@as(usize, 1), readable.result.count);
    try std.testing.expectEqualStrings("a", readable.result.hits[0].id);
    try std.testing.expectEqual(@as(u64, 1), readable.result.hits[0].revision);
    try std.testing.expectEqual(@as(f64, 0), readable.result.hits[0].score);
}

test "rebuild_success" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    try oneNodeLiteral(&gen);
    const allowed = [_]q.Allowed{.{ .id = "a", .revision = 2 }};
    var work: e.Work = .{};
    const outcome = try ask(&gen, bind(), filter, &allowed, 1, 1, 1, &work);
    try std.testing.expectEqual(e.PermittedRoute.permitted_beam, outcome.route);
    try std.testing.expect(outcome.complete);
    try std.testing.expectEqual(@as(usize, 1), outcome.result.count);
    try std.testing.expectEqual(@as(usize, 1), outcome.scored_nodes);
    try std.testing.expectEqualStrings("a", outcome.result.hits[0].id);
    try std.testing.expectEqual(@as(u64, 2), outcome.result.hits[0].revision);
    try std.testing.expectEqual(literal_score, outcome.result.hits[0].score);
    try std.testing.expectEqual(@as(u64, 1), work.score_calls);
    try std.testing.expectEqual(@as(u64, 1), gen.source.?.calls);
    try std.testing.expectEqual(@as(u64, 8), gen.source.?.copied_bytes);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    dirty(&work);
    try std.testing.expectError(error.PartitionRefused, ask(&gen, bind(), filter, &[_]q.Allowed{.{ .id = "b", .revision = 2 }}, 1, 1, 1, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
    dirty(&work);
    try std.testing.expectError(error.InvalidCandidate, ask(&gen, bind(), filter, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, 1, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
}

test "restart" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    _ = try gen.apply(.{ .op_id = "op-1", .kind = "insert", .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } });
    const fenced = try gen.rebuild(bind(), filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, fenced.response);
    const epoch = gen.epoch;
    const accepted = gen.accepted_generation;
    const store = gen.store_generation;
    try std.testing.expectError(error.InvalidLimits, gen.restart(.{ .total_peak_limit = s.peak_max + 1 }));
    try std.testing.expectEqual(epoch, gen.epoch);
    try std.testing.expectEqual(accepted, gen.accepted_generation);
    try std.testing.expectEqual(store, gen.store_generation);
    try std.testing.expect(gen.fence);
    try gen.restart(.{});
    try std.testing.expectEqual(epoch + 1, gen.epoch);
    try std.testing.expect(!gen.fence);
    try std.testing.expect(gen.accepted_generation == null);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    var work: e.Work = .{};
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, bind(), filter, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, 1, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);
    const restored = try gen.rebuild(bind(), filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, restored.response);
    try std.testing.expect(gen.fence);
    try std.testing.expectEqual(gen.store_generation, gen.accepted_generation.?);
    const outcome = try ask(&gen, bind(), filter, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, 1, &work);
    try std.testing.expectEqual(e.PermittedRoute.permitted_beam, outcome.route);
    try std.testing.expectEqualStrings("a", outcome.result.hits[0].id);
    try std.testing.expectEqual(@as(u64, 1), outcome.result.hits[0].revision);
}

test "revoked_grant" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    const rows = [_]b.Granted{
        .{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 }, .construction_allowed = true, .query_allowed = false },
    };
    try gen.publishGranted(bind(), filter, &rows, 1, .{}, callerOfGranted(&rows));
    try std.testing.expect(gen.source.?.protected);
    try std.testing.expect(!gen.fence);
    try std.testing.expect(gen.accepted_generation == null);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    var work: e.Work = .{};
    dirty(&work);
    try std.testing.expectError(error.StaleGeneration, ask(&gen, bind(), filter, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, 1, &work));
    try expectZero(work);
    try expectStill(gen.source.?, calls, bytes, denied);

    var fenced: b.Generation = .{ .allocator = std.testing.allocator };
    defer fenced.deinit();
    _ = try fenced.apply(.{ .op_id = "op-1", .kind = "insert", .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } });
    const built = try fenced.rebuild(bind(), filter, 1, false);
    try std.testing.expectEqual(b.RebuildResponse.fenced, built.response);
    try std.testing.expect(fenced.source.?.protected);
    try std.testing.expectEqual(@as(usize, 1), fenced.source.?.query_allowed.len);
    try std.testing.expect(fenced.source.?.query_allowed[0]);
    fenced.source.?.query_allowed[0] = false;
    const sealed_calls = fenced.source.?.calls;
    const sealed_bytes = fenced.source.?.copied_bytes;
    const sealed_denied = fenced.source.?.denied_reads;
    dirty(&work);
    try std.testing.expectError(error.PartitionRefused, ask(&fenced, bind(), filter, &[_]q.Allowed{.{ .id = "a", .revision = 1 }}, 1, 1, 1, &work));
    try expectZero(work);
    try expectStill(fenced.source.?, sealed_calls, sealed_bytes, sealed_denied);
    var census: q.Work = .{};
    const skipped = try q.currentSearch(&fenced, bind(), bind(), filter, &query, 1, .{}, extra, &census);
    try std.testing.expectEqual(@as(usize, 0), skipped.count);
    try std.testing.expectEqual(@as(u64, 0), census.score_calls);
    try expectStill(fenced.source.?, sealed_calls, sealed_bytes, sealed_denied);
}

test "exact_fallback" {
    var gen: b.Generation = .{ .allocator = std.testing.allocator };
    defer gen.deinit();
    try oneNodeLiteral(&gen);
    const calls = gen.source.?.calls;
    const bytes = gen.source.?.copied_bytes;
    const denied = gen.source.?.denied_reads;
    var work: e.Work = .{};
    const fallback = try ask(&gen, bind(), filter, &.{}, 1, 1, 1, &work);
    try std.testing.expectEqual(e.PermittedRoute.exact_fallback, fallback.route);
    try std.testing.expect(fallback.complete);
    try std.testing.expectEqual(@as(usize, 0), fallback.result.count);
    try std.testing.expectEqual(@as(u64, 0), fallback.inspected_edges);
    try std.testing.expectEqual(@as(usize, 0), fallback.frontier_len);
    try std.testing.expectEqual(@as(u64, 0), work.score_calls);
    try expectStill(gen.source.?, calls, bytes, denied);
    var census: q.Work = .{};
    const sealed = try q.currentSearch(&gen, bind(), bind(), filter, &query, 1, .{}, extra, &census);
    try std.testing.expectEqual(@as(usize, 1), sealed.count);
    try std.testing.expectEqualStrings("a", sealed.hits[0].id);
    try std.testing.expectEqual(@as(u64, 2), sealed.hits[0].revision);
    try std.testing.expectEqual(literal_score, sealed.hits[0].score);
}
