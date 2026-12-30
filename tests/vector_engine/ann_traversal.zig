//! Literal permitted-traversal fixtures.
//! Expected ids, scores, and counters are the frozen contract literals.
//! They are not taken from searchPermitted output. No recall or speed claim.
const std = @import("std");
const r = @import("rural");
const e = r.hnsw_counted_experiment;
const b = r.hnsw_counted_builder;
const s = r.hnsw_counted_source;
const q = r.hnsw_counted_query;
const v = r.vector_search;
const h = r.hnsw;
const c = r.hnsw_counted_codec;

const filter = [_]u8{4} ** 32;
const line_xy = [8][2]f32{
    .{ 0, 0 }, .{ 1, 0 }, .{ 2, 0 }, .{ 3, 0 }, .{ 4, 0 }, .{ 5, 0 }, .{ 6, 0 }, .{ 7, 0 },
};
const p0 = [_]f32{ 0, 0 };
const p1 = [_]f32{ 1, 0 };
const p3 = [_]f32{ 3, 0 };
const p4 = [_]f32{ 4, 0 };
const p5 = [_]f32{ 5, 0 };
const p9 = [_]f32{ 9, 0 };
const p100 = [_]f32{ 100, 0 };
const EntryShape = struct { index: u16, score: f64 };
const ControlShape = struct {
    graph: *b.Graph,
    work: *e.Work,
    limits: e.Limits,
    frontier: []EntryShape,
    beam: []EntryShape,
    visited: []bool,
    permitted: []bool,
    base_expanded: []bool,
    scores: []f64,
    coordinates: []f32,
    frontier_len: usize,
    beam_len: usize,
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
fn retained(allowed: []const q.Allowed) usize {
    var total = allowed.len * @sizeOf(q.Allowed) + 2 * @sizeOf(f32);
    for (allowed) |item| total += item.id.len;
    return total;
}
fn begin(source: *s.Snapshot, graph: *b.Graph, rows: []const v.Candidate, seed: u64) !void {
    source.* = try s.create(std.testing.allocator, bind(), filter, rows, callerOf(rows), .{});
    errdefer source.close() catch unreachable;
    var built: b.Work = .{};
    graph.* = try b.build(std.testing.allocator, source, seed, .{}, 0, &built);
}
fn clear(graph: *b.Graph) void {
    for (graph.nodes) |*node| {
        node.degrees = .{0} ** 4;
        node.edges = .{0} ** 40;
    }
}
fn prove(graph: *b.Graph) !void {
    const bytes = try std.testing.allocator.alloc(u8, try c.encodedLen(graph.nodes.len));
    defer std.testing.allocator.free(bytes);
    _ = try graph.encode(bytes);
}
fn protect(source: *s.Snapshot, bits: []const bool) !void {
    try std.testing.expectEqual(source.revisions.len, bits.len);
    const flags = try std.testing.allocator.alloc(bool, bits.len);
    @memcpy(flags, bits);
    source.query_allowed = flags;
    source.protected = true;
}
fn expectLevels(seed: u64, ids: []const []const u8, levels: []const u8) !void {
    try std.testing.expectEqual(ids.len, levels.len);
    for (ids, levels) |id, level| try std.testing.expectEqual(level, h.levelFor(seed, id));
}
fn lineRows() [8]v.Candidate {
    return .{
        .{ .id = "a0", .revision = 1, .coordinates = &line_xy[0] },
        .{ .id = "a1", .revision = 1, .coordinates = &line_xy[1] },
        .{ .id = "a2", .revision = 1, .coordinates = &line_xy[2] },
        .{ .id = "a3", .revision = 1, .coordinates = &line_xy[3] },
        .{ .id = "a4", .revision = 1, .coordinates = &line_xy[4] },
        .{ .id = "a5", .revision = 1, .coordinates = &line_xy[5] },
        .{ .id = "a6", .revision = 1, .coordinates = &line_xy[6] },
        .{ .id = "a7", .revision = 1, .coordinates = &line_xy[7] },
    };
}
fn wireLine(graph: *b.Graph) !void {
    clear(graph);
    graph.header.entry = 7;
    graph.header.max_level = 0;
    graph.nodes[7].degrees[0] = 1;
    graph.nodes[7].edges[0] = 6;
    try prove(graph);
}
fn ask(graph: *b.Graph, allowed: []const q.Allowed, query: []const f32, limit: usize, width: usize, limits: e.Limits, extra: usize, work: *e.Work) !e.PermittedOutcome {
    return e.searchPermitted(graph, graph.header.binding, graph.header.binding, filter, query, allowed, limit, width, limits, extra, work);
}
fn expectOne(result: v.Result, id: []const u8, score: f64) !void {
    try std.testing.expectEqual(@as(usize, 1), result.count);
    try std.testing.expectEqualStrings(id, result.hits[0].id);
    try std.testing.expectEqual(score, result.hits[0].score);
}
fn expectMany(result: v.Result, ids: []const []const u8, scores: []const f64) !void {
    try std.testing.expectEqual(ids.len, result.count);
    for (ids, scores, 0..) |id, score, i| {
        try std.testing.expectEqualStrings(id, result.hits[i].id);
        try std.testing.expectEqual(score, result.hits[i].score);
    }
}
fn expectBeam(outcome: e.PermittedOutcome, work: e.Work, complete: bool, score_calls: u64, visited: u64, queue: u64, edges: u64, expansions: u64, frontier_len: usize) !void {
    try std.testing.expectEqual(e.PermittedRoute.permitted_beam, outcome.route);
    try std.testing.expectEqual(complete, outcome.complete);
    try std.testing.expectEqual(@as(usize, @intCast(score_calls)), outcome.scored_nodes);
    try std.testing.expectEqual(edges, outcome.inspected_edges);
    try std.testing.expectEqual(frontier_len, outcome.frontier_len);
    try std.testing.expectEqual(score_calls, work.score_calls);
    try std.testing.expectEqual(visited, work.visited);
    try std.testing.expectEqual(queue, work.queue_insertions);
    try std.testing.expectEqual(edges, work.edge_inspections);
    try std.testing.expectEqual(expansions, work.expansions);
}
fn expectStill(source: *const s.Snapshot, calls: u64, bytes: u64, denied: u64, call_delta: u64, byte_delta: u64) !void {
    try std.testing.expectEqual(calls + call_delta, source.calls);
    try std.testing.expectEqual(bytes + byte_delta, source.copied_bytes);
    try std.testing.expectEqual(denied, source.denied_reads);
}

test "line8 strict stop expands the selected entry" {
    const ids = [_][]const u8{ "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7" };
    try expectLevels(5, &ids, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 });
    const rows = lineRows();
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 5);
    defer source.close() catch unreachable;
    defer graph.deinit();
    try wireLine(&graph);
    const all = [_]q.Allowed{
        .{ .id = "a0", .revision = 1 }, .{ .id = "a1", .revision = 1 }, .{ .id = "a2", .revision = 1 }, .{ .id = "a3", .revision = 1 },
        .{ .id = "a4", .revision = 1 }, .{ .id = "a5", .revision = 1 }, .{ .id = "a6", .revision = 1 }, .{ .id = "a7", .revision = 1 },
    };
    const exact = try v.search(bind(), bind(), &.{ 0, 0 }, &rows, 1);
    try expectOne(exact, "a0", 0);
    const limits = try e.defaultLimits(8);
    const extra = retained(&all);
    const legacy_quote = try e.quote(&graph, &.{ 0, 0 }, &all, 1, 1, limits, extra);
    try std.testing.expectEqual(graph.nodes.len * @sizeOf(EntryShape), legacy_quote.frontier_bytes);
    const permitted_quote = try e.quotePermitted(&graph, &.{ 0, 0 }, &all, 1, 1, limits, extra);
    try std.testing.expectEqual(@as(usize, 1) * @sizeOf(EntryShape), permitted_quote.frontier_bytes);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    var legacy_work: e.Work = .{};
    const legacy = try e.search(&graph, graph.header.binding, graph.header.binding, filter, &.{ 0, 0 }, &all, 1, .partition_base_beam, 1, limits, extra, &legacy_work);
    try expectOne(legacy.result, "a7", 49);
    try std.testing.expectEqual(@as(u64, 0), legacy.inspected_edges);
    try std.testing.expectEqual(@as(u64, 1), legacy_work.score_calls);
    try expectStill(&source, calls, bytes, 0, 1, 8);
    const mid_calls = source.calls;
    const mid_bytes = source.copied_bytes;
    var work: e.Work = .{};
    const found = try ask(&graph, &all, &.{ 0, 0 }, 1, 1, limits, extra, &work);
    try expectOne(found.result, "a6", 36);
    try expectBeam(found, work, false, 2, 2, 2, 1, 2, 0);
    try expectStill(&source, mid_calls, mid_bytes, 0, 2, 16);
}

test "line8 selectivity does not copy the denied neighbor" {
    const rows = lineRows();
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 5);
    defer source.close() catch unreachable;
    defer graph.deinit();
    try wireLine(&graph);
    try protect(&source, &.{ true, false, false, false, false, false, false, true });
    const allowed = [_]q.Allowed{ .{ .id = "a0", .revision = 1 }, .{ .id = "a7", .revision = 1 } };
    const exact_rows = [_]v.Candidate{ rows[0], rows[7] };
    const exact = try v.search(bind(), bind(), &.{ 0, 0 }, &exact_rows, 1);
    try expectOne(exact, "a0", 0);
    const limits = try e.defaultLimits(8);
    const extra = retained(&allowed);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    const denied = source.denied_reads;
    var legacy_work: e.Work = .{};
    try std.testing.expectError(error.PartitionRefused, e.search(&graph, graph.header.binding, graph.header.binding, filter, &.{ 0, 0 }, &allowed, 1, .partition_base_beam, 1, limits, extra, &legacy_work));
    try expectStill(&source, calls, bytes, denied, 0, 0);
    var work: e.Work = .{};
    const found = try ask(&graph, &allowed, &.{ 0, 0 }, 1, 1, limits, extra, &work);
    try expectOne(found.result, "a7", 49);
    try expectBeam(found, work, false, 1, 1, 1, 1, 1, 0);
    try expectStill(&source, calls, bytes, denied, 1, 8);
    var exact_work: q.Work = .{};
    const scanned = try q.search(&graph, graph.header.binding, graph.header.binding, filter, &.{ 0, 0 }, &allowed, 1, .{ .total_peak_limit = limits.total_peak_limit, .score_calls = limits.score_calls }, extra, &exact_work);
    try expectOne(scanned, "a0", 0);
    try std.testing.expectEqual(@as(u64, 2), exact_work.score_calls);
}

test "entry outside the permitted set is exact fallback without copying it" {
    const rows = lineRows();
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 5);
    defer source.close() catch unreachable;
    defer graph.deinit();
    try wireLine(&graph);
    try protect(&source, &.{ true, false, false, false, false, false, false, false });
    const allowed = [_]q.Allowed{.{ .id = "a0", .revision = 1 }};
    const limits = try e.defaultLimits(8);
    const extra = retained(&allowed);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    const denied = source.denied_reads;
    var work: e.Work = .{};
    const found = try ask(&graph, &allowed, &.{ 0, 0 }, 1, 1, limits, extra, &work);
    try std.testing.expectEqual(e.PermittedRoute.exact_fallback, found.route);
    try std.testing.expect(found.complete);
    try expectOne(found.result, "a0", 0);
    try std.testing.expectEqual(@as(u64, 0), found.inspected_edges);
    try std.testing.expectEqual(@as(u64, 1), work.score_calls);
    try std.testing.expectEqual(@as(u64, 0), work.queue_insertions);
    try std.testing.expectEqual(@as(u64, 0), work.edge_inspections);
    try std.testing.expectEqual(@as(u64, 0), work.visited);
    try std.testing.expectEqual(@as(usize, 0), found.frontier_len);
    try expectStill(&source, calls, bytes, denied, 1, 8);
}

test "empty permitted list does not read the entry" {
    const rows = lineRows();
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 5);
    defer source.close() catch unreachable;
    defer graph.deinit();
    try wireLine(&graph);
    try protect(&source, &.{ false, false, false, false, false, false, false, false });
    const allowed: [0]q.Allowed = .{};
    const limits = try e.defaultLimits(8);
    const extra = retained(&allowed);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    const denied = source.denied_reads;
    var work: e.Work = .{};
    const found = try ask(&graph, &allowed, &.{ 0, 0 }, 1, 1, limits, extra, &work);
    try std.testing.expectEqual(e.PermittedRoute.exact_fallback, found.route);
    try std.testing.expect(found.complete);
    try std.testing.expectEqual(@as(usize, 0), found.result.count);
    try std.testing.expectEqual(@as(usize, 0), found.scored_nodes);
    try std.testing.expectEqual(@as(u64, 0), work.score_calls);
    try std.testing.expectEqual(@as(u64, 0), work.queue_insertions);
    try std.testing.expectEqual(@as(u64, 0), work.edge_inspections);
    try std.testing.expectEqual(@as(usize, 0), found.frontier_len);
    try expectStill(&source, calls, bytes, denied, 0, 0);
}

test "upper tourists stay scored in the beam and are not base-expanded" {
    const ids = [_][]const u8{ "a", "b", "m", "z" };
    try expectLevels(69, &ids, &[_]u8{ 1, 0, 1, 1 });
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p0 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
        .{ .id = "m", .revision = 1, .coordinates = &p3 },
        .{ .id = "z", .revision = 1, .coordinates = &p100 },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 69);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 1;
    graph.nodes[0].degrees[1] = 2;
    graph.nodes[0].edges[16] = 2;
    graph.nodes[0].edges[17] = 3;
    graph.nodes[2].degrees[0] = 1;
    graph.nodes[2].edges[0] = 1;
    try prove(&graph);
    const all = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 }, .{ .id = "m", .revision = 1 }, .{ .id = "z", .revision = 1 } };
    const exact = try v.search(bind(), bind(), &.{ 1, 0 }, &rows, 1);
    try expectOne(exact, "b", 0);
    const limits = try e.defaultLimits(4);
    const extra = retained(&all);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    var work: e.Work = .{};
    const top = try ask(&graph, &all, &.{ 1, 0 }, 1, 3, limits, extra, &work);
    try expectOne(top.result, "a", 1);
    try expectBeam(top, work, false, 3, 3, 1, 2, 1, 0);
    try expectStill(&source, calls, bytes, 0, 3, 24);
    var kept: e.Work = .{};
    const retained_hits = try ask(&graph, &all, &.{ 1, 0 }, 3, 3, limits, extra, &kept);
    try expectMany(retained_hits.result, &.{ "a", "m", "z" }, &.{ 1, 4, 9801 });
    try expectBeam(retained_hits, kept, false, 3, 3, 1, 2, 1, 0);
    var legacy_work: e.Work = .{};
    const legacy = try e.search(&graph, graph.header.binding, graph.header.binding, filter, &.{ 1, 0 }, &all, 1, .partition_base_beam, 3, limits, extra, &legacy_work);
    try expectOne(legacy.result, "b", 0);
}

test "denied bridge does not inspect past the denied neighbor" {
    const ids = [_][]const u8{ "a", "b", "d" };
    try expectLevels(2, &ids, &[_]u8{ 0, 0, 0 });
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p0 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
        .{ .id = "d", .revision = 1, .coordinates = &line_xy[2] },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 1;
    graph.nodes[0].edges[0] = 2;
    graph.nodes[2].degrees[0] = 1;
    graph.nodes[2].edges[0] = 1;
    try prove(&graph);
    try protect(&source, &.{ true, true, false });
    const allowed = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 } };
    const exact_rows = [_]v.Candidate{ rows[0], rows[1] };
    const exact = try v.search(bind(), bind(), &.{ 1, 0 }, &exact_rows, 1);
    try expectOne(exact, "b", 0);
    const limits = try e.defaultLimits(3);
    const extra = retained(&allowed);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    const denied = source.denied_reads;
    var legacy_work: e.Work = .{};
    try std.testing.expectError(error.PartitionRefused, e.search(&graph, graph.header.binding, graph.header.binding, filter, &.{ 1, 0 }, &allowed, 1, .partition_base_beam, 2, limits, extra, &legacy_work));
    try expectStill(&source, calls, bytes, denied, 0, 0);
    var work: e.Work = .{};
    const found = try ask(&graph, &allowed, &.{ 1, 0 }, 1, 2, limits, extra, &work);
    try expectOne(found.result, "a", 1);
    try expectBeam(found, work, false, 1, 1, 1, 1, 1, 0);
    try expectStill(&source, calls, bytes, denied, 1, 8);
    var exact_work: q.Work = .{};
    const scanned = try q.search(&graph, graph.header.binding, graph.header.binding, filter, &.{ 1, 0 }, &allowed, 1, .{ .total_peak_limit = limits.total_peak_limit, .score_calls = limits.score_calls }, extra, &exact_work);
    try expectOne(scanned, "b", 0);
    try std.testing.expectEqual(@as(u64, 2), exact_work.score_calls);
}

test "denied sibling matches the exact permitted top-k" {
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p0 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
        .{ .id = "d", .revision = 1, .coordinates = &p9 },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 2;
    graph.nodes[0].edges[0] = 1;
    graph.nodes[0].edges[1] = 2;
    try prove(&graph);
    try protect(&source, &.{ true, true, false });
    const allowed = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 } };
    const exact_rows = [_]v.Candidate{ rows[0], rows[1] };
    const exact = try v.search(bind(), bind(), &.{ 1, 0 }, &exact_rows, 2);
    try expectMany(exact, &.{ "b", "a" }, &.{ 0, 1 });
    const limits = try e.defaultLimits(3);
    const extra = retained(&allowed);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    const denied = source.denied_reads;
    var work: e.Work = .{};
    const found = try ask(&graph, &allowed, &.{ 1, 0 }, 1, 2, limits, extra, &work);
    try expectOne(found.result, "b", 0);
    try expectBeam(found, work, true, 2, 2, 2, 2, 2, 0);
    try expectStill(&source, calls, bytes, denied, 2, 16);
    var both: e.Work = .{};
    const ranked = try ask(&graph, &allowed, &.{ 1, 0 }, 2, 2, limits, extra, &both);
    try expectMany(ranked.result, &.{ "b", "a" }, &.{ 0, 1 });
    try std.testing.expect(ranked.complete);
    try std.testing.expectEqual(@as(u64, 2), both.score_calls);
}

test "equal scores keep the lesser id" {
    const ids = [_][]const u8{ "a", "b" };
    try expectLevels(2, &ids, &[_]u8{ 0, 0 });
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p1 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 1;
    graph.nodes[0].edges[0] = 1;
    try prove(&graph);
    const all = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 } };
    const exact = try v.search(bind(), bind(), &.{ 1, 0 }, &rows, 2);
    try expectMany(exact, &.{ "a", "b" }, &.{ 0, 0 });
    const limits = try e.defaultLimits(2);
    const extra = retained(&all);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    var work: e.Work = .{};
    const found = try ask(&graph, &all, &.{ 1, 0 }, 2, 2, limits, extra, &work);
    try expectMany(found.result, &.{ "a", "b" }, &.{ 0, 0 });
    try expectBeam(found, work, true, 2, 2, 2, 1, 2, 0);
    try expectStill(&source, calls, bytes, 0, 2, 16);
}

test "a cycle expands each endpoint once" {
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p1 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 1;
    graph.nodes[0].edges[0] = 1;
    graph.nodes[1].degrees[0] = 1;
    graph.nodes[1].edges[0] = 0;
    try prove(&graph);
    const all = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 } };
    const limits = try e.defaultLimits(2);
    const extra = retained(&all);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    var work: e.Work = .{};
    const found = try ask(&graph, &all, &.{ 1, 0 }, 2, 2, limits, extra, &work);
    try expectMany(found.result, &.{ "a", "b" }, &.{ 0, 0 });
    try expectBeam(found, work, true, 2, 2, 2, 2, 2, 0);
    try expectStill(&source, calls, bytes, 0, 2, 16);
    try std.testing.expectEqual(@as(u64, 0), source.denied_reads);
}

test "frontier replacement follows unsorted edge slots 2 then 1" {
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p5 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
        .{ .id = "d", .revision = 1, .coordinates = &p4 },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 2;
    graph.nodes[0].edges[0] = 2;
    graph.nodes[0].edges[1] = 1;
    try std.testing.expectEqual(@as(u16, 2), graph.nodes[0].edges[0]);
    try std.testing.expectEqual(@as(u16, 1), graph.nodes[0].edges[1]);
    try prove(&graph);
    const all = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 }, .{ .id = "d", .revision = 1 } };
    const exact = try v.search(bind(), bind(), &.{ 0, 0 }, &rows, 1);
    try expectOne(exact, "b", 1);
    const limits = try e.defaultLimits(3);
    const extra = retained(&all);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    var work: e.Work = .{};
    const found = try ask(&graph, &all, &.{ 0, 0 }, 1, 1, limits, extra, &work);
    try expectOne(found.result, "b", 1);
    // Three placements into a width-1 frontier: a, then d, then b replaces d.
    // Occupancy at that replacement is 1. b is still expanded, so the returned length is 0.
    try expectBeam(found, work, true, 3, 3, 3, 2, 2, 0);
    try expectStill(&source, calls, bytes, 0, 3, 24);
}

test "listed denial is refused before any coordinate copy" {
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p0 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
        .{ .id = "d", .revision = 1, .coordinates = &line_xy[2] },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 1;
    graph.nodes[0].edges[0] = 2;
    graph.nodes[2].degrees[0] = 1;
    graph.nodes[2].edges[0] = 1;
    try prove(&graph);
    try protect(&source, &.{ true, true, false });
    const listed = [_]q.Allowed{ .{ .id = "d", .revision = 1 }, .{ .id = "a", .revision = 1 } };
    const limits = try e.defaultLimits(3);
    const extra = retained(&listed);
    const calls = source.calls;
    const bytes = source.copied_bytes;
    const denied = source.denied_reads;
    var work: e.Work = .{};
    try std.testing.expectError(error.PartitionRefused, ask(&graph, &listed, &.{ 1, 0 }, 1, 2, limits, extra, &work));
    try expectStill(&source, calls, bytes, denied, 0, 0);
    try std.testing.expectEqual(@as(u64, 0), work.score_calls);
}

test "score edge and queue quotas return no hits" {
    const rows = lineRows();
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 5);
    defer source.close() catch unreachable;
    defer graph.deinit();
    try wireLine(&graph);
    const all = [_]q.Allowed{
        .{ .id = "a0", .revision = 1 }, .{ .id = "a1", .revision = 1 }, .{ .id = "a2", .revision = 1 }, .{ .id = "a3", .revision = 1 },
        .{ .id = "a4", .revision = 1 }, .{ .id = "a5", .revision = 1 }, .{ .id = "a6", .revision = 1 }, .{ .id = "a7", .revision = 1 },
    };
    const limits = try e.defaultLimits(8);
    const extra = retained(&all);
    var score_limit = limits;
    score_limit.score_calls = 1;
    const score_calls = source.calls;
    const score_bytes = source.copied_bytes;
    var score_work: e.Work = .{};
    try std.testing.expectError(error.BudgetExceeded, ask(&graph, &all, &.{ 0, 0 }, 1, 1, score_limit, extra, &score_work));
    try std.testing.expectEqual(@as(u64, 1), score_work.score_calls);
    try std.testing.expectEqual(@as(u64, 1), score_work.visited);
    try std.testing.expectEqual(@as(u64, 1), score_work.queue_insertions);
    try std.testing.expectEqual(@as(u64, 1), score_work.edge_inspections);
    try expectStill(&source, score_calls, score_bytes, 0, 1, 8);
    var edge_limit = limits;
    edge_limit.edge_inspections = 0;
    const edge_calls = source.calls;
    const edge_bytes = source.copied_bytes;
    var edge_work: e.Work = .{};
    try std.testing.expectError(error.BudgetExceeded, ask(&graph, &all, &.{ 0, 0 }, 1, 1, edge_limit, extra, &edge_work));
    try std.testing.expectEqual(@as(u64, 1), edge_work.score_calls);
    try std.testing.expectEqual(@as(u64, 0), edge_work.edge_inspections);
    try expectStill(&source, edge_calls, edge_bytes, 0, 1, 8);
    var queue_limit = limits;
    queue_limit.queue = 1;
    const queue_calls = source.calls;
    const queue_bytes = source.copied_bytes;
    var queue_work: e.Work = .{};
    try std.testing.expectError(error.BudgetExceeded, ask(&graph, &all, &.{ 0, 0 }, 1, 1, queue_limit, extra, &queue_work));
    try std.testing.expectEqual(@as(u64, 2), queue_work.score_calls);
    try std.testing.expectEqual(@as(u64, 1), queue_work.queue_insertions);
    try std.testing.expectEqual(@as(u64, 1), queue_work.edge_inspections);
    try expectStill(&source, queue_calls, queue_bytes, 0, 2, 16);
}

test "quote refusal copies nothing" {
    const rows = [_]v.Candidate{
        .{ .id = "a", .revision = 1, .coordinates = &p1 },
        .{ .id = "b", .revision = 1, .coordinates = &p1 },
    };
    var source: s.Snapshot = undefined;
    var graph: b.Graph = undefined;
    try begin(&source, &graph, &rows, 2);
    defer source.close() catch unreachable;
    defer graph.deinit();
    clear(&graph);
    graph.header.entry = 0;
    graph.header.max_level = 0;
    graph.nodes[0].degrees[0] = 1;
    graph.nodes[0].edges[0] = 1;
    try prove(&graph);
    const all = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 } };
    const limits = try e.defaultLimits(2);
    const extra = retained(&all);
    const quoted = try e.quotePermitted(&graph, &.{ 1, 0 }, &all, 2, 2, limits, extra);
    const base = try q.quoteQuery(&graph, &all, &.{ 1, 0 }, extra, .{ .total_peak_limit = s.peak_max, .score_calls = 4096 });
    const n = graph.nodes.len;
    const width: usize = 2;
    const controls = @sizeOf(ControlShape) + @sizeOf(e.Work) + @sizeOf(e.PermittedOutcome) + @sizeOf(e.PermittedQuote) + @sizeOf(EntryShape) + (@alignOf(ControlShape) - 1) + (@alignOf(e.Work) - 1) + (@alignOf(e.PermittedOutcome) - 1) + (@alignOf(e.PermittedQuote) - 1) + (@alignOf(EntryShape) - 1) + (@alignOf(f64) - 1);
    const expected = base.total + 2 * width * @sizeOf(EntryShape) + 3 * n * @sizeOf(bool) + n * @sizeOf(f64) + controls;
    try std.testing.expectEqual(expected, quoted.total);
    try std.testing.expectEqual(base.total, quoted.base_total);
    try std.testing.expectEqual(width * @sizeOf(EntryShape), quoted.frontier_bytes);
    try std.testing.expectEqual(width * @sizeOf(EntryShape), quoted.beam_bytes);
    try std.testing.expectEqual(3 * n * @sizeOf(bool), quoted.flag_bytes);
    try std.testing.expectEqual(n * @sizeOf(f64), quoted.score_bytes);
    var short = limits;
    short.total_peak_limit = quoted.total - 1;
    const calls = source.calls;
    const bytes = source.copied_bytes;
    var work: e.Work = .{};
    try std.testing.expectError(error.BudgetExceeded, ask(&graph, &all, &.{ 1, 0 }, 2, 2, short, extra, &work));
    try expectStill(&source, calls, bytes, 0, 0, 0);
    try std.testing.expectEqual(@as(u64, 0), work.score_calls);
}
