//! Vector quality oracle. This file does not raise 16MiB or claim recall.
const std = @import("std");
const r = @import("rural");
const b = r.hnsw_counted_builder;
const s = r.hnsw_counted_source;
const c = r.hnsw_counted_codec;
const q = r.hnsw_counted_query;
const e = r.hnsw_counted_experiment;
const v = r.vector_search;
const h = r.hnsw;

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

const Grid = struct { ids: []u8, coords: []f32, rows: []v.Candidate, caller: usize };

fn baseBinding(dim: usize, metric: v.Metric) v.Binding {
    return .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 10, .policy_epoch = 7, .space = 1, .generation = 1, .dimension = dim, .metric = metric };
}
fn retained(allowed: []const q.Allowed, query_len: usize) usize {
    var total = allowed.len * @sizeOf(q.Allowed) + query_len * @sizeOf(f32);
    for (allowed) |item| total += item.id.len;
    return total;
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
fn putHex4(out: []u8, index: usize) void {
    const digits = "0123456789abcdef";
    out[0] = digits[(index >> 12) & 0xf];
    out[1] = digits[(index >> 8) & 0xf];
    out[2] = digits[(index >> 4) & 0xf];
    out[3] = digits[index & 0xf];
}
fn load(A: std.mem.Allocator, n: usize, dim: usize, grid: bool) !Grid {
    const ids = try A.alloc(u8, n * 4);
    errdefer A.free(ids);
    const coords = try A.alloc(f32, n * dim);
    errdefer A.free(coords);
    const rows = try A.alloc(v.Candidate, n);
    errdefer A.free(rows);
    for (0..n) |i| {
        putHex4(ids[i * 4 ..][0..4], i);
        const row = coords[i * dim ..][0..dim];
        @memset(row, @as(f32, 0));
        if (grid) {
            row[0] = @as(f32, @floatFromInt(i % 64));
            row[1] = @as(f32, @floatFromInt(i / 64));
        }
        rows[i] = .{ .id = ids[i * 4 ..][0..4], .revision = i + 1, .coordinates = row };
    }
    return .{ .ids = ids, .coords = coords, .rows = rows, .caller = ids.len + coords.len * @sizeOf(f32) + rows.len * @sizeOf(v.Candidate) };
}
fn findSeed(pattern: [3]u8) !u64 {
    var seed: u64 = 1;
    while (seed <= 10000) : (seed += 1) {
        if (h.levelFor(seed, "a") == pattern[0] and h.levelFor(seed, "b") == pattern[1] and h.levelFor(seed, "c") == pattern[2]) return seed;
    }
    return error.InvalidInput;
}
fn wire(g: *b.Graph, upper: bool) !void {
    for (g.nodes) |*node| {
        node.degrees = .{0} ** 4;
        node.edges = .{0} ** 40;
    }
    g.header.entry = 0;
    g.nodes[0].degrees[0] = 1;
    g.nodes[0].edges[0] = 1;
    g.nodes[1].degrees[0] = 1;
    g.nodes[1].edges[0] = 0;
    if (upper) {
        g.header.max_level = 1;
        g.nodes[0].degrees[1] = 1;
        g.nodes[0].edges[16] = 2;
        g.nodes[2].degrees[1] = 1;
        g.nodes[2].edges[16] = 0;
    } else g.header.max_level = 0;
    var bytes: [1056]u8 = undefined;
    _ = try g.encode(&bytes);
}

test "layout pins and exact metric literals" {
    const ScratchShape = struct { left: [256]f32, right: [256]f32, indices: [17]u16, scores: [17]f64 };
    const ConstructionShape = struct { graph: *b.Graph, scratch: *ScratchShape, limits: b.Limits, work: *b.Work };
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(v.Candidate));
    try std.testing.expectEqual(@as(usize, 120), @sizeOf(v.Binding));
    try std.testing.expectEqual(@as(usize, 112), @sizeOf(c.Node));
    // Align-8 fields are 280 bytes. filter, closed, and protected add 34. 314 padded to 8 is 320.
    try std.testing.expectEqual(@as(usize, 320), @sizeOf(s.Snapshot));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(s.Borrow));
    try std.testing.expectEqual(@as(usize, 2224), @sizeOf(ScratchShape));
    try std.testing.expectEqual(@as(usize, 240), @sizeOf(b.Graph));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(b.Work));
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(ConstructionShape));
    try std.testing.expectEqual(@as(usize, 34), @sizeOf([17]u16));
    const source_align = (@alignOf(f32) - 1) + (@alignOf(u8) - 1) + (@alignOf(u32) - 1) + (@alignOf(u64) - 1) + (@alignOf(u16) - 1) + (@alignOf(s.Snapshot) - 1) + (@alignOf(s.Borrow) - 1);
    const build_align = (@alignOf(c.Node) - 1) + (@alignOf(ScratchShape) - 1) + (@alignOf(b.Graph) - 1) + (@alignOf(b.Work) - 1) + (@alignOf(ConstructionShape) - 1) + (@alignOf([17]u16) - 1);
    try std.testing.expectEqual(@as(usize, 28), source_align);
    try std.testing.expectEqual(@as(usize, 36), build_align);
    // 320 + Borrow 16.
    try std.testing.expectEqual(@as(usize, 336), @sizeOf(s.Snapshot) + @sizeOf(s.Borrow));
    const fixed = @sizeOf(ScratchShape) + @sizeOf(b.Graph) + @sizeOf(s.Borrow) + @sizeOf(b.Work) + @sizeOf(ConstructionShape) + @sizeOf([17]u16) + build_align;
    try std.testing.expectEqual(@as(usize, 2614), fixed);
    try std.testing.expectEqual(@as(usize, 16 * 1024 * 1024), s.peak_max);
    try std.testing.expectEqual(@as(u64, 35545088), (b.Limits{}).distance_calls);
    try std.testing.expectEqual(@as(u64, 2 * 35545088 + 4096), s.calls_max);
    const bind = baseBinding(2, .squared_l2);
    try std.testing.expectEqual(@as(f64, 25), try v.score(.squared_l2, &.{ 1, 2 }, &.{ 4, 6 }));
    try std.testing.expectEqual(@as(f64, 100), try v.score(.squared_l2, &.{ 2, 4 }, &.{ 8, 12 }));
    try std.testing.expectEqual(@as(f64, 2), try v.score(.dot, &.{ 1, 2 }, &.{ 4, -1 }));
    try std.testing.expectEqual(@as(f64, 8), try v.score(.dot, &.{ 2, 4 }, &.{ 8, -2 }));
    const cosine = try v.score(.cosine, &.{ 1, 0 }, &.{ 3, 4 });
    try std.testing.expectApproxEqAbs(@as(f64, 0.6), cosine, 1e-15);
    try std.testing.expectApproxEqAbs(cosine, try v.score(.cosine, &.{ 2, 0 }, &.{ 6, 8 }), 1e-15);
    const tied = [_]v.Candidate{ .{ .id = "b", .revision = 1, .coordinates = &.{ 1, 0 } }, .{ .id = "a", .revision = 1, .coordinates = &.{ 1, 0 } } };
    const dot = baseBinding(2, .dot);
    const ties = try v.search(dot, dot, &.{ 1, 0 }, &tied, 2);
    try std.testing.expectEqualStrings("a", ties.hits[0].id);
    try std.testing.expectEqualStrings("b", ties.hits[1].id);
    try std.testing.expectError(error.ZeroNorm, v.score(.cosine, &.{ 0, 0 }, &.{ 1, 0 }));
    try std.testing.expectError(error.NonFinite, v.score(.dot, &.{ std.math.nan(f32) }, &.{1}));
    var stale = bind;
    stale.policy_epoch = 8;
    const malformed = [_]v.Candidate{.{ .id = "", .revision = 0, .coordinates = &.{} }};
    try std.testing.expectError(error.PolicyMismatch, v.search(bind, stale, &.{ 1, 0 }, &malformed, 1));
}

test "upper-layer descent keeps the layer-0 miss and the masked exact fallback" {
    const rows = [_]v.Candidate{ .{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } }, .{ .id = "b", .revision = 1, .coordinates = &.{ 5, 0 } }, .{ .id = "c", .revision = 1, .coordinates = &.{ 1, 0 } } };
    const all = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 1 }, .{ .id = "c", .revision = 1 } };
    const bind = baseBinding(2, .squared_l2);
    const exact = try v.search(bind, bind, &.{ 1, 0 }, &rows, 1);
    try std.testing.expectEqualStrings("c", exact.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0), exact.hits[0].score);
    const A = std.testing.allocator;
    const caller = callerOf(&rows);
    var flat_source = try s.create(A, bind, filter, &rows, caller, .{});
    defer flat_source.close() catch unreachable;
    var work: b.Work = .{};
    var flat = try b.build(A, &flat_source, try findSeed(.{ 0, 0, 0 }), .{}, 0, &work);
    defer flat.deinit();
    try wire(&flat, false);
    const limits = try e.defaultLimits(3);
    const extra = retained(&all, 2);
    var beam_work: e.Work = .{};
    const missed = try e.search(&flat, bind, bind, filter, &.{ 1, 0 }, &all, 1, .partition_base_beam, 1, limits, extra, &beam_work);
    try std.testing.expectEqual(e.Route.partition_base_beam, missed.route);
    try std.testing.expect(!missed.complete);
    try std.testing.expectEqual(@as(u64, 0), missed.inspected_edges);
    try std.testing.expectEqualStrings("a", missed.result.hits[0].id);
    try std.testing.expectEqual(@as(f64, 1), missed.result.hits[0].score);
    var upper_source = try s.create(A, bind, filter, &rows, caller, .{});
    defer upper_source.close() catch unreachable;
    var upper = try b.build(A, &upper_source, try findSeed(.{ 1, 0, 1 }), .{}, flat.admitted_peak, &work);
    defer upper.deinit();
    try wire(&upper, true);
    const found = try e.search(&upper, bind, bind, filter, &.{ 1, 0 }, &all, 1, .partition_base_beam, 1, limits, extra + flat.admitted_peak, &beam_work);
    try std.testing.expectEqual(e.Route.partition_base_beam, found.route);
    try std.testing.expect(!found.complete);
    try std.testing.expect(found.inspected_edges > 0);
    try std.testing.expectEqualStrings("c", found.result.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0), found.result.hits[0].score);
    const only_b = [_]q.Allowed{.{ .id = "b", .revision = 1 }};
    const calls = upper_source.calls;
    const bytes = upper_source.copied_bytes;
    const masked = try e.search(&upper, bind, bind, filter, &.{ 1, 0 }, &only_b, 1, .partition_base_beam, 1, limits, retained(&only_b, 2) + flat.admitted_peak + upper.admitted_peak, &beam_work);
    try std.testing.expectEqual(e.Route.exact_fallback, masked.route);
    try std.testing.expectEqual(@as(u64, 0), masked.inspected_edges);
    try std.testing.expectEqual(@as(usize, 1), masked.scored_nodes);
    try std.testing.expectEqualStrings("b", masked.result.hits[0].id);
    try std.testing.expectEqual(@as(f64, 16), masked.result.hits[0].score);
    try std.testing.expectEqual(calls + 1, upper_source.calls);
    try std.testing.expectEqual(bytes + 8, upper_source.copied_bytes);
}

test "failed replacement and restart keep the accepted generation" {
    const A = std.testing.allocator;
    const bind = baseBinding(2, .squared_l2);
    const old = [_]v.Candidate{ .{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } }, .{ .id = "b", .revision = 2, .coordinates = &.{ 1, 0 } }, .{ .id = "c", .revision = 3, .coordinates = &.{ 2, 0 } } };
    const next = [_]v.Candidate{ .{ .id = "a", .revision = 4, .coordinates = &.{ 3, 0 } }, .{ .id = "c", .revision = 3, .coordinates = &.{ 2, 0 } }, .{ .id = "d", .revision = 1, .coordinates = &.{ 0, 0 } } };
    const caller = callerOf(&old);
    try std.testing.expectEqual(caller, callerOf(&next));
    var gen: b.Generation = .{ .allocator = A };
    defer gen.deinit();
    try gen.publish(bind, filter, &old, 1, .{}, caller);
    try std.testing.expectEqual(@as(u64, 1), gen.epoch);
    try std.testing.expectEqual(@as(usize, 1056), gen.graph.?.encoder_capacity);
    var saved: [1056]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1056), (try gen.graph.?.encode(&saved)).len);
    const old_allowed = [_]q.Allowed{ .{ .id = "a", .revision = 1 }, .{ .id = "b", .revision = 2 }, .{ .id = "c", .revision = 3 } };
    var query_work: q.Work = .{};
    const before = try q.search(gen.graph.?, bind, bind, filter, &.{ 0, 0 }, &old_allowed, 3, .{}, retained(&old_allowed, 2), &query_work);
    try std.testing.expectEqualStrings("a", before.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0), before.hits[0].score);
    try std.testing.expectEqualStrings("b", before.hits[1].id);
    try std.testing.expectEqual(@as(f64, 1), before.hits[1].score);
    try std.testing.expectEqualStrings("c", before.hits[2].id);
    try std.testing.expectEqual(@as(f64, 4), before.hits[2].score);
    const tight = b.Limits{ .total_peak_limit = gen.graph.?.admitted_peak };
    try std.testing.expectError(error.BudgetExceeded, gen.publish(bind, filter, &next, 1, tight, caller));
    try std.testing.expectEqual(@as(u64, 1), gen.epoch);
    var again: [1056]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &saved, try gen.graph.?.encode(&again));
    try gen.restart(.{});
    try std.testing.expectEqual(@as(u64, 2), gen.epoch);
    var restarted: [1056]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &saved, try gen.graph.?.encode(&restarted));
    const rerun = try q.search(gen.graph.?, bind, bind, filter, &.{ 0, 0 }, &old_allowed, 3, .{}, retained(&old_allowed, 2) + gen.graph.?.admitted_peak, &query_work);
    try std.testing.expectEqualStrings("a", rerun.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0), rerun.hits[0].score);
    try gen.publish(bind, filter, &next, 1, .{}, caller);
    try std.testing.expectEqual(@as(u64, 3), gen.epoch);
    const new_allowed = [_]q.Allowed{ .{ .id = "d", .revision = 1 }, .{ .id = "c", .revision = 3 }, .{ .id = "a", .revision = 4 } };
    const after = try q.search(gen.graph.?, bind, bind, filter, &.{ 0, 0 }, &new_allowed, 3, .{}, retained(&new_allowed, 2), &query_work);
    try std.testing.expectEqualStrings("d", after.hits[0].id);
    try std.testing.expectEqual(@as(f64, 0), after.hits[0].score);
    try std.testing.expectEqual(@as(u64, 1), after.hits[0].revision);
    try std.testing.expectEqualStrings("c", after.hits[1].id);
    try std.testing.expectEqual(@as(f64, 4), after.hits[1].score);
    try std.testing.expectEqualStrings("a", after.hits[2].id);
    try std.testing.expectEqual(@as(f64, 9), after.hits[2].score);
    try std.testing.expectEqual(@as(u64, 4), after.hits[2].revision);
    var current: [1056]u8 = undefined;
    try std.testing.expect(!std.mem.eql(u8, &saved, try gen.graph.?.encode(&current)));
}

test "cosine all-zero refuses and dot zero remains legal" {
    const A = std.testing.allocator;
    var gen: b.Generation = .{ .allocator = A };
    defer gen.deinit();
    const zeros = [_]v.Candidate{.{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } }};
    const caller = callerOf(&zeros);
    try std.testing.expectError(error.ZeroNorm, gen.publish(baseBinding(2, .cosine), filter, &zeros, 1, .{}, caller));
    try std.testing.expectEqual(@as(u64, 0), gen.epoch);
    try std.testing.expect(gen.graph == null);
    try std.testing.expect(gen.source == null);
    try gen.publish(baseBinding(2, .dot), filter, &zeros, 1, .{}, caller);
    try std.testing.expectEqual(@as(u64, 1), gen.epoch);
    try std.testing.expect(gen.graph != null);
    try gen.publish(baseBinding(2, .squared_l2), filter, &zeros, 1, .{}, caller);
    try std.testing.expectEqual(@as(u64, 2), gen.epoch);
}

test "4096 dimension-2 construction and one overlap stay inside 16MiB" {
    var counter = Census{ .parent = std.testing.allocator };
    const A = counter.allocator();
    const loaded = try load(A, 4096, 2, true);
    defer A.free(loaded.ids);
    defer A.free(loaded.coords);
    defer A.free(loaded.rows);
    try std.testing.expectEqual(@as(usize, 212992), loaded.caller);
    var gen: b.Generation = .{ .allocator = A };
    defer gen.deinit();
    const bind = baseBinding(2, .squared_l2);
    const n_cap: usize = 4096;
    const snapshot_blocks: usize = 320 + n_cap * 2 * 4 + n_cap * 4 + (n_cap + 1) * 4 + n_cap * 8;
    const graph_blocks: usize = 240 + n_cap * 112;
    const steady: usize = snapshot_blocks + graph_blocks;
    const build_heap: usize = steady + 2224 + (n_cap * 256 + 288);
    const first_high_water: usize = build_heap + 212992;
    const live_after_publish: usize = steady + 212992;
    const second_high_water: usize = build_heap + 212992 + steady;
    try std.testing.expectEqual(@as(usize, 98628), snapshot_blocks);
    try std.testing.expectEqual(@as(usize, 458992), graph_blocks);
    try std.testing.expectEqual(@as(usize, 557620), steady);
    try std.testing.expectEqual(@as(usize, 1608708), build_heap);
    try std.testing.expectEqual(@as(usize, 1821700), first_high_water);
    try std.testing.expectEqual(@as(usize, 770612), live_after_publish);
    // Two retained Snapshots: 1608708 + 212992 + 557620 = 2379320.
    try std.testing.expectEqual(@as(usize, 2379320), second_high_water);
    try gen.publish(bind, filter, loaded.rows, 1, .{}, loaded.caller);
    try std.testing.expectEqual(@as(u64, 1), gen.epoch);
    try std.testing.expectEqual(@as(usize, 4096), gen.graph.?.nodes.len);
    try std.testing.expectEqual(live_after_publish, counter.live);
    try std.testing.expectEqual(first_high_water, counter.peak);
    try std.testing.expect(gen.last_distance_calls > 0);
    try std.testing.expect(gen.last_distance_calls <= 35545088);
    var digest: [32]u8 = undefined;
    {
        const buf = try A.alloc(u8, gen.graph.?.encoder_capacity);
        defer A.free(buf);
        const encoded = try gen.graph.?.encode(buf);
        const view = try c.decode(encoded);
        try std.testing.expectEqual(@as(u16, 4096), view.header.node_count);
        std.crypto.hash.sha2.Sha256.hash(encoded, &digest, .{});
    }
    const expected_ids = [_][]const u8{ "0000", "0001", "0040", "0041", "0002", "0080", "0042", "0081", "0082", "0003", "00c0", "0043", "00c1", "0083", "00c2", "0004" };
    const expected_scores = [_]f64{ 0, 1, 1, 2, 4, 4, 5, 5, 8, 9, 9, 10, 10, 13, 13, 16 };
    const expected_revs = [_]u64{ 1, 2, 65, 66, 3, 129, 67, 130, 131, 4, 193, 68, 194, 132, 195, 5 };
    {
        const allowed = try A.alloc(q.Allowed, 4096);
        defer A.free(allowed);
        for (gen.graph.?.nodes, 0..) |node, i| allowed[i] = .{ .id = node.id, .revision = node.revision };
        const extra = retained(allowed, 2);
        var exact_work: q.Work = .{};
        const exact = try q.search(gen.graph.?, bind, bind, filter, &.{ 0, 0 }, allowed, 16, .{}, extra, &exact_work);
        try std.testing.expectEqual(@as(usize, 16), exact.count);
        try std.testing.expectEqual(@as(usize, 4096), exact.evaluated);
        for (expected_ids, expected_scores, expected_revs, 0..) |id, score, revision, i| {
            try std.testing.expectEqualStrings(id, exact.hits[i].id);
            try std.testing.expectEqual(score, exact.hits[i].score);
            try std.testing.expectEqual(revision, exact.hits[i].revision);
        }
        var beam_work: e.Work = .{};
        const beam = try e.search(gen.graph.?, bind, bind, filter, &.{ 0, 0 }, allowed, 16, .partition_base_beam, 64, try e.defaultLimits(4096), extra, &beam_work);
        try std.testing.expectEqual(e.Route.partition_base_beam, beam.route);
        try std.testing.expect(beam.result.count >= 1);
        try std.testing.expect(beam.result.count <= 16);
        const one = [_]q.Allowed{allowed[0]};
        const mark_calls = gen.source.?.calls;
        const mark_bytes = gen.source.?.copied_bytes;
        var masked_work: e.Work = .{};
        const masked = try e.search(gen.graph.?, bind, bind, filter, &.{ 0, 0 }, &one, 1, .partition_base_beam, 1, try e.defaultLimits(4096), retained(&one, 2), &masked_work);
        try std.testing.expectEqual(e.Route.exact_fallback, masked.route);
        try std.testing.expectEqual(@as(u64, 0), masked.inspected_edges);
        try std.testing.expectEqualStrings("0000", masked.result.hits[0].id);
        try std.testing.expectEqual(@as(f64, 0), masked.result.hits[0].score);
        try std.testing.expectEqual(mark_calls + 1, gen.source.?.calls);
        try std.testing.expectEqual(mark_bytes + 8, gen.source.?.copied_bytes);
    }
    const tight = b.Limits{ .total_peak_limit = build_heap };
    try std.testing.expectError(error.BudgetExceeded, gen.publish(bind, filter, loaded.rows, 1, tight, loaded.caller));
    try std.testing.expectEqual(@as(u64, 1), gen.epoch);
    try std.testing.expectEqual(live_after_publish, counter.live);
    try std.testing.expectEqual(first_high_water, counter.peak);
    {
        const buf = try A.alloc(u8, gen.graph.?.encoder_capacity);
        defer A.free(buf);
        var again: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(try gen.graph.?.encode(buf), &again, .{});
        try std.testing.expectEqualSlices(u8, &digest, &again);
    }
    try gen.publish(bind, filter, loaded.rows, 1, .{}, loaded.caller);
    try std.testing.expectEqual(@as(u64, 2), gen.epoch);
    try std.testing.expectEqual(@as(usize, 4096), gen.graph.?.nodes.len);
    try std.testing.expect(gen.last_distance_calls > 0);
    try std.testing.expect(gen.last_distance_calls <= 35545088);
    try std.testing.expectEqual(second_high_water, counter.peak);
    try std.testing.expect(counter.peak <= s.peak_max);
    try std.testing.expectEqual(live_after_publish, counter.live);
}

test "dimension 203 overlap quote refuses and does not construct" {
    const A = std.testing.allocator;
    const loaded = try load(A, 4096, 203, false);
    defer A.free(loaded.ids);
    defer A.free(loaded.coords);
    defer A.free(loaded.rows);
    var source = try s.create(A, baseBinding(203, .squared_l2), filter, loaded.rows, loaded.caller, .{});
    defer source.close() catch unreachable;
    const quoted = try b.quoteBuild(&source, .{}, 0);
    const n203: usize = 4096;
    const dim203: usize = 203;
    const payload203 = n203 * dim203 * 4 + n203 * 4 + (n203 + 1) * 4 + n203 * 8;
    const align203 = (@alignOf(f32) - 1) + (@alignOf(u8) - 1) + (@alignOf(u32) - 1) + (@alignOf(u64) - 1) + (@alignOf(u16) - 1) + (@alignOf(s.Snapshot) - 1) + (@alignOf(s.Borrow) - 1);
    const ScratchShape = struct { left: [256]f32, right: [256]f32, indices: [17]u16, scores: [17]f64 };
    const ConstructionShape = struct { graph: *b.Graph, scratch: *ScratchShape, limits: b.Limits, work: *b.Work };
    const build_align = (@alignOf(c.Node) - 1) + (@alignOf(ScratchShape) - 1) + (@alignOf(b.Graph) - 1) + (@alignOf(b.Work) - 1) + (@alignOf(ConstructionShape) - 1) + (@alignOf([17]u16) - 1);
    const graph_bytes = n203 * @sizeOf(c.Node) + (n203 * 256 + 288) + @sizeOf(ScratchShape) + @sizeOf(b.Graph) + @sizeOf(s.Borrow) + @sizeOf(b.Work) + @sizeOf(ConstructionShape) + @sizeOf([17]u16) + build_align;
    const expected203 = payload203 + n203 * 2 + @sizeOf(s.Snapshot) + @sizeOf(s.Borrow) + align203 + loaded.caller + graph_bytes;
    // Snapshot 320 plus Borrow 16. This quote literal is 8416454.
    try std.testing.expectEqual(@as(usize, 8416454), expected203);
    try std.testing.expectEqual(expected203, quoted.total);
    try std.testing.expect(quoted.total <= s.peak_max);
    try std.testing.expectEqual(@as(u64, 35545088), quoted.distance_bound);
    try std.testing.expectError(error.BudgetExceeded, b.quoteBuild(&source, .{}, quoted.total));
    try std.testing.expectEqual(@as(usize, 0), source.borrows);
    try std.testing.expectEqual(@as(u64, 0), source.calls);
}
