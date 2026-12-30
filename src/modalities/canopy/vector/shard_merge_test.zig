//! Canopy CD-01 tests (master spec chapter 21 section 9.3, 16 items 2-4, acceptance test 7 exact
//! part): shard merge equals one unsplit search on >= 10^3 seeded stores split into 2 and 5 shards
//! (plain and with threshold forwarding), class composition table, refusals, seeded fuzz against a
//! sort-and-truncate reference. Every seed is fixed; no wall-clock, no files.
const std = @import("std");
const rural = @import("rural");
const sm = rural.canopy_vector_shard_merge;
const se = rural.canopy_vector_search_exact;
const ts = rural.canopy_vector_truth_segment;
const q8 = rural.canopy_vector_q8;
const vea = se.exact_acc;
const Allocator = std.mem.Allocator;

const seed_base: u64 = 0x5eed_c0de_cd01;
const space_id: ts.SpaceId = [_]u8{1} ++ [_]u8{0x5a} ** 32;
const names: se.Names = .{
    .space_id = space_id,
    .definition_id = [_]u8{1} ++ [_]u8{0x11} ** 32,
    .generation = 7,
    .manifest_id = [_]u8{1} ++ [_]u8{0x22} ** 32,
};
const authorised = [_]u32{ 0, 1, 2 };

fn metricQ(m: se.Metric) q8.Metric {
    return switch (m) {
        .dot => .dot,
        .squared_l2 => .squared_l2,
        .cosine => .cosine,
    };
}

fn randVec(r: std.Random, out: []f32, metric: se.Metric) void {
    for (out) |*x| {
        if (r.uintLessThan(u32, 100) < 45) {
            const v: f32 = @floatFromInt(r.intRangeAtMost(i32, -3, 3)); // small ints: ties
            x.* = v;
        } else {
            const bits: u32 = (@as(u32, r.intRangeAtMost(u32, 117, 137)) << 23) | r.uintLessThan(u32, 1 << 23);
            x.* = @bitCast(bits | (if (r.boolean()) @as(u32, 0x8000_0000) else 0));
        }
    }
    if (metric == .cosine) {
        for (out) |x| if (x != 0) return;
        out[r.uintLessThan(usize, out.len)] = 1.0;
    }
}

fn randDims(r: std.Random) usize {
    return switch (r.uintLessThan(u32, 100)) {
        0...69 => r.intRangeAtMost(usize, 1, 12),
        70...94 => r.intRangeAtMost(usize, 13, 64),
        else => r.intRangeAtMost(usize, 65, 256),
    };
}

/// One store: segment rows (one segment) and tail rows. `owner[i]` is the shard of id i.
const Store = struct {
    metric: se.Metric,
    dims: usize,
    query: []f32,
    seg_rows: []ts.Row,
    tail_rows: []se.TailRow,
};

/// id-hash range split: shard = floor(hash64(id) * S / 2^64).
fn shardOf(id: []const u8, shards: usize) usize {
    const h = std.hash.Wyhash.hash(0x1d, id);
    return @intCast((@as(u128, h) * shards) >> 64);
}

fn lessRow(_: void, x: ts.Row, y: ts.Row) bool {
    if (x.partition != y.partition) return x.partition < y.partition;
    return std.mem.order(u8, x.id, y.id) == .lt;
}

const SegBuilt = struct { seg: ts.Segment, q8blob: ?q8.Blob, dead: []u64 };

fn buildSeg(a: Allocator, metric: se.Metric, dims: usize, rows: []ts.Row, with_q8: bool) !SegBuilt {
    std.sort.pdq(ts.Row, rows, {}, lessRow);
    const input: ts.Input = .{ .space_id = space_id, .dims = @intCast(dims), .rows = rows };
    const bytes = try a.alloc(u8, try ts.encodedLen(input));
    _ = try ts.encode(input, bytes);
    const seg = try ts.decode(bytes);
    var blob: ?q8.Blob = null;
    if (with_q8) {
        const qt = try a.alloc(u8, try q8.encodedLen(metricQ(metric), seg.dims, seg.row_count, seg.part_count));
        _ = try q8.buildFromSegment(seg, metricQ(metric), qt);
        blob = try q8.decode(qt);
    }
    const dead = try a.alloc(u64, (rows.len + 63) / 64);
    @memset(dead, 0);
    return .{ .seg = seg, .q8blob = blob, .dead = dead };
}

const Run = struct { result: se.Result, hits: []se.Hit };

fn runSearch(a: Allocator, input: se.Input) !Run {
    const sz = try se.sizes(input);
    const work: se.Work = .{
        .u_codes = try a.alloc(i16, sz.dims),
        .rows4 = try a.alloc(f32, 4 * sz.dims),
        .candidates = try a.alloc(se.Candidate, sz.candidates),
        .scored = try a.alloc(se.Scored, sz.keep),
        .heap = try a.alloc(u32, sz.keep),
        .q8_off = try a.alloc(bool, sz.segments),
    };
    const hits = try a.alloc(se.Hit, sz.keep);
    const res = try se.search(input, .{}, work, hits);
    return .{ .result = res, .hits = hits[0..res.count] };
}

/// Search one shard's rows (segment + tail) with an optional seed.
fn searchShard(a: Allocator, st: Store, which: usize, shards: usize, k: usize, with_q8: bool, seed: ?vea.Exact) !Run {
    var rows: std.ArrayList(ts.Row) = .empty;
    for (st.seg_rows) |row| if (shardOf(row.id, shards) == which) try rows.append(a, row);
    var tail: std.ArrayList(se.TailRow) = .empty;
    for (st.tail_rows) |t| if (shardOf(t.id, shards) == which) try tail.append(a, t);
    var segs: std.ArrayList(se.SegmentInput) = .empty;
    if (rows.items.len > 0) {
        const b = try buildSeg(a, st.metric, st.dims, rows.items, with_q8);
        try segs.append(a, .{ .segment = b.seg, .q8 = b.q8blob, .dead = b.dead });
    }
    return runSearch(a, .{
        .names = names,
        .metric = st.metric,
        .query = st.query,
        .k = k,
        .segments = segs.items,
        .authorised = &authorised,
        .tail = tail.items,
        .seed = seed,
    });
}

fn sameHits(x: []const se.Hit, y: []const sm.Merged) bool {
    if (x.len != y.len) return false;
    for (x, y) |a, m| {
        const b = m.hit;
        if (!std.mem.eql(u8, a.id, b.id)) return false;
        if (@as(u64, @bitCast(a.label)) != @as(u64, @bitCast(b.label)) or a.position != b.position) return false;
        if (vea.compareScore(a.score, b.score) != .eq) return false;
    }
    return true;
}

fn randomStore(a: Allocator, r: std.Random, case_no: usize) !Store {
    const metric: se.Metric = @enumFromInt(r.uintLessThan(u8, 3));
    const dims = randDims(r);
    const n = r.uintLessThan(usize, 31);
    var pool: std.ArrayList([]f32) = .empty;
    var rows: std.ArrayList(ts.Row) = .empty;
    var tail: std.ArrayList(se.TailRow) = .empty;
    for (0..n) |i| {
        const v = try a.alloc(f32, dims);
        if (pool.items.len > 0 and r.uintLessThan(u32, 4) == 0) {
            @memcpy(v, pool.items[r.uintLessThan(usize, pool.items.len)]); // equal vector, other id: tie by id
        } else randVec(r, v, metric);
        try pool.append(a, v);
        const id = try std.fmt.allocPrint(a, "c{d}-{d:0>3}", .{ case_no % 5, i });
        if (r.uintLessThan(u32, 5) == 0) {
            try tail.append(a, .{ .id = id, .partition = r.uintLessThan(u32, 3), .vector = v });
        } else {
            try rows.append(a, .{ .partition = r.uintLessThan(u32, 3), .id = id, .revision = 1, .vector = v });
        }
    }
    const q = try a.alloc(f32, dims);
    if (pool.items.len > 0 and r.uintLessThan(u32, 4) == 0) {
        @memcpy(q, pool.items[r.uintLessThan(usize, pool.items.len)]);
    } else randVec(r, q, metric);
    return .{ .metric = metric, .dims = dims, .query = q, .seg_rows = rows.items, .tail_rows = tail.items };
}

// ---------------------------------------------------------------------------------------------
// (a) + (b): shard merge equals the unsplit search

test "exact end to end: 1,100 seeded stores split into 2 and 5 shards equal the unsplit search, plain and with forwarding" {
    var prng = std.Random.DefaultPrng.init(seed_base);
    const r = prng.random();
    var forwarded_nonempty: usize = 0;
    var mismatches: usize = 0;
    for (0..1100) |case_no| {
        var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const st = try randomStore(a, r, case_no);
        const total = st.seg_rows.len + st.tail_rows.len;
        const k: usize = switch (r.uintLessThan(u32, 4)) {
            0 => 1,
            1 => total + r.uintLessThan(usize, 3), // k >= n
            else => r.intRangeAtMost(usize, 1, total + 2),
        };
        const with_q8 = r.boolean();

        // The unsplit store: one shard holding everything (S = 1).
        const whole = try searchShard(a, st, 0, 1, k, with_q8, null);

        for ([_]usize{ 2, 5 }) |nshards| {
            const results = try a.alloc(sm.ShardResult, nshards);
            const seeded = try a.alloc(sm.ShardResult, nshards);
            const cur = try a.alloc(usize, nshards);
            const out = try a.alloc(sm.Merged, k + total + 1);
            for (0..nshards) |i| {
                const run = try searchShard(a, st, i, nshards, k, with_q8, null);
                results[i] = .{ .class = .exact, .complete = run.result.complete, .hits = run.hits };
            }
            const got = try sm.merge(k, results, cur, out);
            if (!sameHits(whole.hits, out[0..got.count]) or got.complete != whole.result.complete or got.class != .exact) mismatches += 1;
            try std.testing.expect(sm.Class.eql(got.class, .exact));

            // (b) forwarding: shard i gets the tau of shards < i.
            for (0..nshards) |i| {
                var seed: ?vea.Exact = null;
                if (i > 0) {
                    const part = try sm.merge(k, seeded[0..i], cur, out);
                    seed = sm.tauAfter(out[0..part.count], k);
                    if (seed != null) forwarded_nonempty += 1;
                }
                const run = try searchShard(a, st, i, nshards, k, with_q8, seed);
                seeded[i] = .{ .class = .exact, .complete = run.result.complete, .hits = run.hits };
            }
            const got2 = try sm.merge(k, seeded, cur, out);
            if (!sameHits(whole.hits, out[0..got2.count]) or got2.complete != whole.result.complete) mismatches += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), mismatches);
    try std.testing.expect(forwarded_nonempty > 100); // the forwarding path is really exercised
}

// ---------------------------------------------------------------------------------------------
// Synthetic hits for unit tests: real accumulator scores, owned vectors.

const Syn = struct {
    arena: std.heap.ArenaAllocator,
    fn deinit(s: *Syn) void {
        s.arena.deinit();
    }
    fn hit(s: *Syn, metric: se.Metric, q: []const f32, id: []const u8, v: []const f32) !se.Hit {
        const sc = try vea.score(metric, q, v);
        const lab = try se.label_rne.ofExact(sc);
        _ = s;
        return .{ .ref = .{ .segment = 0, .row = 0 }, .id = id, .label = lab.value, .position = lab.position, .score = sc };
    }
};

fn rankLessHit(_: void, x: se.Hit, y: se.Hit) bool {
    return vea.rank(x.score, x.id, y.score, y.id) == .lt;
}

test "fixtures: order by D1, ties by lesser id bytes, labels carried, metrics" {
    const q = [_]f32{ 1, 2 };
    var syn: Syn = .{ .arena = .init(std.testing.allocator) };
    defer syn.deinit();
    // dot: scores 5 (a), 5 (b), 3 (c), 1 (d)
    const a1 = try syn.hit(.dot, &q, "b", &.{ 1, 2 });
    const a2 = try syn.hit(.dot, &q, "c", &.{ 1, 1 });
    const b1 = try syn.hit(.dot, &q, "a", &.{ 1, 2 });
    const b2 = try syn.hit(.dot, &q, "d", &.{ 1, 0 });
    const s0 = [_]se.Hit{ a1, a2 };
    const s1 = [_]se.Hit{ b1, b2 };
    const shards = [_]sm.ShardResult{
        .{ .class = .exact, .complete = true, .hits = &s0 },
        .{ .class = .exact, .complete = true, .hits = &s1 },
    };
    var cur: [2]usize = undefined;
    var out: [4]sm.Merged = undefined;
    const o = try sm.merge(3, &shards, &cur, &out);
    try std.testing.expectEqual(@as(usize, 3), o.count);
    try std.testing.expectEqualStrings("a", out[0].hit.id);
    try std.testing.expectEqualStrings("b", out[1].hit.id);
    try std.testing.expectEqualStrings("c", out[2].hit.id);
    try std.testing.expectEqual(@as(u32, 1), out[0].shard);
    try std.testing.expectEqual(@as(u32, 0), out[1].shard);
    try std.testing.expectEqual(@as(u64, @bitCast(a2.label)), @as(u64, @bitCast(out[2].hit.label)));
    try std.testing.expect(o.complete and o.class == .exact);
    // k beyond the rows: all four
    const o4 = try sm.merge(9, &shards, &cur, &out);
    try std.testing.expectEqual(@as(usize, 4), o4.count);
    try std.testing.expectEqualStrings("d", out[3].hit.id);
    // k = 0: nothing, and shards must hold nothing
    try std.testing.expectError(error.TooManyHits, sm.merge(0, &shards, &cur, &out));
    const empty = [_]sm.ShardResult{.{ .class = .exact, .complete = true, .hits = &.{} }};
    try std.testing.expectEqual(@as(usize, 0), (try sm.merge(0, &empty, &cur, &out)).count);
    // squared_l2 ranks ascending
    const l1 = try syn.hit(.squared_l2, &q, "x", &.{ 1, 2 }); // 0
    const l2 = try syn.hit(.squared_l2, &q, "y", &.{ 3, 2 }); // 4
    const l3 = try syn.hit(.squared_l2, &q, "z", &.{ 2, 2 }); // 1
    const t0 = [_]se.Hit{ l1, l2 };
    const t1 = [_]se.Hit{l3};
    const lsh = [_]sm.ShardResult{
        .{ .class = .exact, .complete = true, .hits = &t0 },
        .{ .class = .exact, .complete = true, .hits = &t1 },
    };
    _ = try sm.merge(3, &lsh, &cur, &out);
    try std.testing.expectEqualStrings("x", out[0].hit.id);
    try std.testing.expectEqualStrings("z", out[1].hit.id);
    try std.testing.expectEqualStrings("y", out[2].hit.id);
}

test "tauAfter: the k-th best exact score once k rows are merged, else none" {
    const q = [_]f32{ 1, 2 };
    var syn: Syn = .{ .arena = .init(std.testing.allocator) };
    defer syn.deinit();
    const h = [_]se.Hit{
        try syn.hit(.dot, &q, "a", &.{ 1, 2 }),
        try syn.hit(.dot, &q, "b", &.{ 1, 1 }),
        try syn.hit(.dot, &q, "c", &.{ 1, 0 }),
    };
    const shards = [_]sm.ShardResult{.{ .class = .exact, .complete = true, .hits = &h }};
    var cur: [1]usize = undefined;
    var out: [3]sm.Merged = undefined;
    const o = try sm.merge(3, &shards, &cur, &out);
    try std.testing.expect(sm.tauAfter(out[0..o.count], 4) == null);
    try std.testing.expect(sm.tauAfter(out[0..o.count], 0) == null);
    try std.testing.expect(vea.compareScore(sm.tauAfter(out[0..o.count], 3).?, h[2].score) == .eq);
    try std.testing.expect(vea.compareScore(sm.tauAfter(out[0..o.count], 1).?, h[0].score) == .eq);
    try std.testing.expect(sm.tauAfter(out[0..0], 1) == null);
}

// ---------------------------------------------------------------------------------------------
// (c) composition table

fn expectedClass(cs: []const sm.Class) ?sm.Class {
    var any_approx = false;
    var delta: ?u8 = null;
    for (cs) |c| switch (c) {
        .exact => {},
        .approximate => any_approx = true,
        .bounded => |d| {
            if (delta != null and delta.? != d) return null; // refused
            delta = d;
        },
    };
    if (any_approx) return .approximate;
    if (delta) |d| return .{ .bounded = d };
    return .exact;
}

test "composition table: every combination of exact, bounded(2^-20), bounded(2^-30), approximate over 1..3 shards" {
    const kinds = [_]sm.Class{ .exact, .{ .bounded = 20 }, .{ .bounded = 30 }, .approximate };
    const q = [_]f32{1};
    var syn: Syn = .{ .arena = .init(std.testing.allocator) };
    defer syn.deinit();
    const ids = [_][]const u8{ "p", "q", "r" };
    var hits: [3][1]se.Hit = undefined;
    for (&hits, ids) |*h, id| h[0] = try syn.hit(.dot, &q, id, &.{@as(f32, @floatFromInt(id[0]))});
    var cur: [3]usize = undefined;
    var out: [3]sm.Merged = undefined;
    var cases: usize = 0;
    for (1..4) |n| {
        var total: usize = 1;
        for (0..n) |_| total *= kinds.len;
        for (0..total) |code| {
            for (0..(@as(usize, 1) << @intCast(n))) |cmask| {
                var cls: [3]sm.Class = undefined;
                var shards: [3]sm.ShardResult = undefined;
                var c = code;
                var want_complete = true;
                for (0..n) |i| {
                    cls[i] = kinds[c % kinds.len];
                    c /= kinds.len;
                    const comp = (cmask >> @intCast(i)) & 1 == 1;
                    want_complete = want_complete and comp;
                    shards[i] = .{ .class = cls[i], .complete = comp, .hits = &hits[i] };
                }
                cases += 1;
                const want = expectedClass(cls[0..n]);
                if (want) |w| {
                    try std.testing.expect(sm.Class.eql(try sm.composeClass(cls[0..n]), w));
                    const o = try sm.merge(5, shards[0..n], &cur, &out);
                    try std.testing.expect(sm.Class.eql(o.class, w));
                    try std.testing.expectEqual(want_complete, o.complete);
                    try std.testing.expectEqual(n, o.count);
                } else {
                    try std.testing.expectError(error.MixedDelta, sm.composeClass(cls[0..n]));
                    try std.testing.expectError(error.MixedDelta, sm.merge(5, shards[0..n], &cur, &out));
                }
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 584), cases);
}

test "composeClass: the spec rows" {
    const E: sm.Class = .exact;
    const B: sm.Class = .{ .bounded = 20 };
    const A: sm.Class = .approximate;
    try std.testing.expect((try sm.composeClass(&.{ E, E })) == .exact);
    try std.testing.expect(sm.Class.eql(try sm.composeClass(&.{ E, B }), B));
    try std.testing.expect(sm.Class.eql(try sm.composeClass(&.{ B, B, B }), B));
    try std.testing.expect((try sm.composeClass(&.{ E, B, A })) == .approximate);
    try std.testing.expect((try sm.composeClass(&.{A})) == .approximate);
    try std.testing.expectError(error.NoShards, sm.composeClass(&.{}));
    try std.testing.expectError(error.InvalidDelta, sm.composeClass(&.{.{ .bounded = 0 }}));
    try std.testing.expectError(error.InvalidDelta, sm.composeClass(&.{.{ .bounded = 65 }}));
    try std.testing.expectError(error.MixedDelta, sm.composeClass(&.{ B, .{ .bounded = 21 }, A }));
}

// ---------------------------------------------------------------------------------------------
// (d) refusals

test "refusals are typed and leave out untouched" {
    const q = [_]f32{ 1, 2 };
    var syn: Syn = .{ .arena = .init(std.testing.allocator) };
    defer syn.deinit();
    const h1 = try syn.hit(.dot, &q, "a", &.{ 1, 2 });
    const h2 = try syn.hit(.dot, &q, "b", &.{ 1, 1 });
    const h3 = try syn.hit(.dot, &q, "c", &.{ 1, 0 });
    var cur: [3]usize = undefined;
    var out: [8]sm.Merged = undefined;
    const sentinel: sm.Merged = .{ .shard = 0xdead, .hit = h1 };
    @memset(&out, sentinel);

    const l0 = [_]se.Hit{h1};
    const l1 = [_]se.Hit{h2};
    const l2 = [_]se.Hit{h3};

    // no shards
    try std.testing.expectError(error.NoShards, sm.merge(3, &.{}, &cur, &out));
    // duplicate id across shards (also past the cut: k = 2 never emits "c" twice)
    const dup0 = [_]se.Hit{ h1, h3 };
    const dup1 = [_]se.Hit{h3};
    try std.testing.expectError(error.DuplicateId, sm.merge(2, &.{
        .{ .class = .exact, .complete = true, .hits = &dup0 },
        .{ .class = .exact, .complete = true, .hits = &dup1 },
    }, &cur, &out));
    // duplicate id inside one shard with different scores
    const dup2 = [_]se.Hit{ h1, try syn.hit(.dot, &q, "a", &.{ 1, 0 }) };
    try std.testing.expectError(error.DuplicateId, sm.merge(3, &.{.{ .class = .exact, .complete = true, .hits = &dup2 }}, &cur, &out));
    // mixed delta
    try std.testing.expectError(error.MixedDelta, sm.merge(3, &.{
        .{ .class = .{ .bounded = 20 }, .complete = true, .hits = &l0 },
        .{ .class = .{ .bounded = 21 }, .complete = true, .hits = &l1 },
    }, &cur, &out));
    // invalid delta
    try std.testing.expectError(error.InvalidDelta, sm.merge(3, &.{.{ .class = .{ .bounded = 0 }, .complete = true, .hits = &l0 }}, &cur, &out));
    // k mismatch: a shard returned more than k
    const two = [_]se.Hit{ h1, h2 };
    try std.testing.expectError(error.TooManyHits, sm.merge(1, &.{.{ .class = .exact, .complete = true, .hits = &two }}, &cur, &out));
    // unsorted shard list, and equal rank (same row twice is a duplicate, caught as unsorted first)
    const bad = [_]se.Hit{ h2, h1 };
    try std.testing.expectError(error.UnsortedShard, sm.merge(3, &.{.{ .class = .exact, .complete = true, .hits = &bad }}, &cur, &out));
    const same = [_]se.Hit{ h1, h1 };
    try std.testing.expectError(error.UnsortedShard, sm.merge(3, &.{.{ .class = .exact, .complete = true, .hits = &same }}, &cur, &out));
    // short buffers
    try std.testing.expectError(error.InvalidInput, sm.merge(3, &.{
        .{ .class = .exact, .complete = true, .hits = &l0 },
        .{ .class = .exact, .complete = true, .hits = &l1 },
        .{ .class = .exact, .complete = true, .hits = &l2 },
    }, cur[0..2], &out));
    try std.testing.expectError(error.InvalidInput, sm.merge(3, &.{
        .{ .class = .exact, .complete = true, .hits = &l0 },
        .{ .class = .exact, .complete = true, .hits = &l1 },
    }, &cur, out[0..1]));
    // metric mismatch
    const lh = try syn.hit(.squared_l2, &q, "z", &.{ 1, 2 });
    const lz = [_]se.Hit{lh};
    try std.testing.expectError(error.MetricMismatch, sm.merge(3, &.{
        .{ .class = .exact, .complete = true, .hits = &l0 },
        .{ .class = .exact, .complete = true, .hits = &lz },
    }, &cur, &out));
    // cosine with another query norm
    const q2 = [_]f32{ 3, 4 };
    const c0 = [_]se.Hit{try syn.hit(.cosine, &q, "u", &.{ 1, 1 })};
    const c1 = [_]se.Hit{try syn.hit(.cosine, &q2, "v", &.{ 1, 1 })};
    try std.testing.expectError(error.QueryMismatch, sm.merge(3, &.{
        .{ .class = .exact, .complete = true, .hits = &c0 },
        .{ .class = .exact, .complete = true, .hits = &c1 },
    }, &cur, &out));
    // cosine with one query merges
    const c2 = [_]se.Hit{try syn.hit(.cosine, &q, "w", &.{ 2, 1 })};
    const oc = try sm.merge(3, &.{
        .{ .class = .exact, .complete = true, .hits = &c0 },
        .{ .class = .exact, .complete = true, .hits = &c2 },
    }, &cur, &out);
    try std.testing.expectEqual(@as(usize, 2), oc.count);

    // no refusal wrote a row: re-run the refusals above on a fresh sentinel buffer
    @memset(&out, sentinel);
    _ = sm.merge(3, &.{
        .{ .class = .{ .bounded = 20 }, .complete = true, .hits = &l0 },
        .{ .class = .{ .bounded = 21 }, .complete = true, .hits = &l1 },
    }, &cur, &out) catch {};
    _ = sm.merge(2, &.{
        .{ .class = .exact, .complete = true, .hits = &dup0 },
        .{ .class = .exact, .complete = true, .hits = &dup1 },
    }, &cur, &out) catch {};
    for (out) |m| try std.testing.expectEqual(@as(u32, 0xdead), m.shard);
}

test "complete is the AND of the shards, and an empty shard changes nothing" {
    const q = [_]f32{1};
    var syn: Syn = .{ .arena = .init(std.testing.allocator) };
    defer syn.deinit();
    const l = [_]se.Hit{try syn.hit(.dot, &q, "a", &.{1})};
    var cur: [3]usize = undefined;
    var out: [3]sm.Merged = undefined;
    const o = try sm.merge(2, &.{
        .{ .class = .exact, .complete = true, .hits = &l },
        .{ .class = .exact, .complete = false, .hits = &.{} },
        .{ .class = .exact, .complete = true, .hits = &.{} },
    }, &cur, &out);
    try std.testing.expect(!o.complete);
    try std.testing.expectEqual(@as(usize, 1), o.count);
}

// ---------------------------------------------------------------------------------------------
// Seeded fuzz against the scalar reference: sort the union, take k.

test "fuzz: 3,000 seeded shard lists merge to sort-and-truncate of the union" {
    var prng = std.Random.DefaultPrng.init(seed_base ^ 0xf022);
    const r = prng.random();
    for (0..3000) |case_no| {
        var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const metric: se.Metric = @enumFromInt(r.uintLessThan(u8, 3));
        const dims = r.intRangeAtMost(usize, 1, 4);
        const q = try a.alloc(f32, dims);
        randVec(r, q, metric);
        const nshards = r.intRangeAtMost(usize, 1, 5);
        const k = r.intRangeAtMost(usize, 1, 12);
        var union_all: std.ArrayList(se.Hit) = .empty;
        const shards = try a.alloc(sm.ShardResult, nshards);
        var next_id: usize = 0;
        var syn: Syn = .{ .arena = .init(a) };
        for (shards) |*s| {
            const n = r.uintLessThan(usize, 9);
            var list: std.ArrayList(se.Hit) = .empty;
            for (0..n) |_| {
                const v = try a.alloc(f32, dims);
                randVec(r, v, metric);
                // ids in random order so ties exercise the id rule
                const id = try std.fmt.allocPrint(a, "i{d:0>4}", .{(next_id * 7919) % 10007});
                next_id += 1;
                try list.append(a, try syn.hit(metric, q, id, v));
            }
            std.sort.pdq(se.Hit, list.items, {}, rankLessHit);
            const cut = @min(list.items.len, k);
            try union_all.appendSlice(a, list.items[0..cut]);
            s.* = .{ .class = .exact, .complete = true, .hits = list.items[0..cut] };
        }
        std.sort.pdq(se.Hit, union_all.items, {}, rankLessHit);
        const cur = try a.alloc(usize, nshards);
        const out = try a.alloc(sm.Merged, sm.outLen(k, shards));
        const o = try sm.merge(k, shards, cur, out);
        const want = union_all.items[0..@min(k, union_all.items.len)];
        try std.testing.expectEqual(want.len, o.count);
        for (want, out[0..o.count]) |w, m| {
            try std.testing.expectEqualStrings(w.id, m.hit.id);
            try std.testing.expect(vea.compareScore(w.score, m.hit.score) == .eq);
            try std.testing.expectEqual(@as(u64, @bitCast(w.label)), @as(u64, @bitCast(m.hit.label)));
        }
        _ = case_no;
    }
}
